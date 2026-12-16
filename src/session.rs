use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::ops::Deref;
use std::path::Path;
use std::sync::MutexGuard;

use crate::ast::{
    AutocommitValue, BinaryOp, CreateTableStmt, DeleteStmt, Expr, ExprKind, Ident, InsertStmt,
    SelectItem, SelectStmt, SetStmt, SortDirection, Statement, UpdateStmt, WhereEq,
};
use crate::catalog::{Catalog, ColumnDef, SharedCatalog, Table, TableSchema, TableStorage};
use crate::error::{ErrorCategory, Span, SqlError};
use crate::parser::parse_statement;
use crate::storage::format::{MAX_KEY_BYTES, StorageError, encode_i32_key, encode_i64_key};
use crate::storage::tx::{TxOverlay, WriteLockGuard};
use crate::storage::{KeyedRow, PersistentStore};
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

/// Session configuration controlling SQL mode, row-count mode, and parser bounds.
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
enum ActiveTxState {
    /// Transaction opened (`BEGIN` / `START TRANSACTION` / `autocommit=0`), no writes yet.
    /// Does not hold `WriteGate` or allocate a dirty-page overlay until the first mutating stmt.
    ReadOnly,
    /// Persistent transaction holding optional `WriteLockGuard` (for `SharedCatalog`) + private `TxOverlay`.
    Persistent {
        write_guard: Option<WriteLockGuard>,
        overlay: Box<TxOverlay>,
    },
    /// In-memory transaction holding optional `WriteLockGuard` (for `SharedCatalog`) + private table snapshot.
    InMemory {
        write_guard: Option<WriteLockGuard>,
        tables: BTreeMap<String, Table>,
        has_writes: bool,
    },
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

    fn holds_write_guard(&self) -> bool {
        match &self.state {
            ActiveTxState::ReadOnly => false,
            ActiveTxState::Persistent { write_guard, .. }
            | ActiveTxState::InMemory { write_guard, .. } => write_guard.is_some(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EvalCtx<'a> {
    config: &'a SessionConfig,
    autocommit: bool,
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
        }
    }

    /// Creates a session owning an existing `Catalog` (in-memory or persistent).
    pub fn with_owned_catalog(config: SessionConfig, catalog: Catalog) -> Self {
        Self {
            config,
            catalog: CatalogBackend::Owned(catalog),
            autocommit: true,
            active_tx: None,
            last_warnings: Vec::new(),
            last_info: None,
        }
    }

    /// Opens or initializes a persistent session backed by `data_dir` with default config.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, SqlError> {
        Self::open_with_config(SessionConfig::default(), data_dir)
    }

    /// Opens or initializes a persistent session backed by `data_dir` with `config`.
    pub fn open_with_config(
        config: SessionConfig,
        data_dir: impl AsRef<Path>,
    ) -> Result<Self, SqlError> {
        let catalog = Catalog::open(data_dir)?;
        Ok(Self::with_owned_catalog(config, catalog))
    }

    /// Creates a session backed by a thread-safe `SharedCatalog` so multiple connections
    /// share committed tables and rows while retaining independent `SessionConfig` state.
    pub fn with_shared_catalog(config: SessionConfig, catalog: SharedCatalog) -> Self {
        Self {
            config,
            catalog: CatalogBackend::Shared(catalog),
            autocommit: true,
            active_tx: None,
            last_warnings: Vec::new(),
            last_info: None,
        }
    }

    pub fn config(&self) -> &SessionConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut SessionConfig {
        &mut self.config
    }

    /// Returns whether this session is currently in `autocommit = 1` mode.
    pub fn autocommit(&self) -> bool {
        self.autocommit
    }

    /// Returns whether this session currently has an active (explicit or implicit) transaction.
    pub fn in_transaction(&self) -> bool {
        self.active_tx.is_some()
    }

    fn acquire_write_guard(&self) -> Option<WriteLockGuard> {
        match &self.catalog {
            CatalogBackend::Owned(_) => None,
            CatalogBackend::Shared(sc) => Some(sc.write_gate().acquire()),
        }
    }

    /// Runs a read-only closure against the underlying catalog (locking if shared).
    pub fn with_catalog<R>(&self, f: impl FnOnce(&Catalog) -> R) -> R {
        match &self.catalog {
            CatalogBackend::Owned(c) => f(c),
            CatalogBackend::Shared(sc) => {
                let guard = sc.lock();
                f(&guard)
            }
        }
    }

    /// Runs a mutable closure against the underlying catalog (locking if shared).
    pub fn with_catalog_mut<R>(&mut self, f: impl FnOnce(&mut Catalog) -> R) -> R {
        match &mut self.catalog {
            CatalogBackend::Owned(c) => f(c),
            CatalogBackend::Shared(sc) => {
                let mut guard = sc.lock();
                f(&mut guard)
            }
        }
    }

    /// Flushes and checkpoints committed pages if this session is backed by a persistent catalog.
    pub fn flush(&mut self) -> Result<(), SqlError> {
        match &mut self.catalog {
            CatalogBackend::Owned(c) => c.flush(),
            CatalogBackend::Shared(sc) => {
                if self
                    .active_tx
                    .as_ref()
                    .is_some_and(ActiveTx::holds_write_guard)
                {
                    return Ok(());
                }
                sc.flush()
            }
        }
    }

    /// Returns a guard dereferencing to the session's `Catalog` (locking if shared).
    pub fn catalog(&self) -> CatalogGuard<'_> {
        match &self.catalog {
            CatalogBackend::Owned(c) => CatalogGuard::Owned(c),
            CatalogBackend::Shared(sc) => CatalogGuard::Shared(sc.lock()),
        }
    }

    /// Returns the shared catalog handle if this session uses one.
    pub fn shared_catalog(&self) -> Option<&SharedCatalog> {
        match &self.catalog {
            CatalogBackend::Owned(_) => None,
            CatalogBackend::Shared(sc) => Some(sc),
        }
    }

    /// Returns warnings/errors captured from the most recent statement (used by `SHOW WARNINGS`).
    pub fn last_warnings(&self) -> &[WarningEntry] {
        &self.last_warnings
    }

    /// Returns optional MySQL `OK` packet info text for the most recent DML statement (e.g. `UPDATE`).
    pub fn last_info(&self) -> Option<&str> {
        self.last_info.as_deref()
    }

    /// Rolls back any uncommitted transaction and clears all tables while preserving `SessionConfig`.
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
            ActiveTxState::InMemory {
                write_guard,
                tables,
                has_writes,
            } => {
                if has_writes {
                    match &mut self.catalog {
                        CatalogBackend::Owned(c) => {
                            if let Some(dst) = c.in_memory_tables_mut() {
                                *dst = tables;
                            }
                        }
                        CatalogBackend::Shared(sc) => {
                            let mut cat = sc.lock();
                            if let Some(dst) = cat.in_memory_tables_mut() {
                                *dst = tables;
                            }
                        }
                    }
                }
                drop(write_guard);
                Ok(())
            }
            ActiveTxState::Persistent {
                write_guard,
                overlay,
            } => match &mut self.catalog {
                CatalogBackend::Owned(cat) => cat
                    .persistent_store_mut()
                    .expect("persistent tx implies persistent catalog")
                    .commit_overlay_owned(*overlay)
                    .map_err(SqlError::from),
                CatalogBackend::Shared(sc) => {
                    let ticket = {
                        let mut cat = sc.lock();
                        cat.persistent_store_mut()
                            .expect("persistent tx implies persistent catalog")
                            .stage_commit(*overlay)
                            .map_err(SqlError::from)?
                    };
                    // Release WriteGate (L1) BEFORE waiting on WAL sync so other writers batch!
                    drop(write_guard);
                    if let Some(ticket) = ticket {
                        sc.commit_staged_ticket(ticket).map_err(SqlError::from)?;
                    }
                    Ok(())
                }
            },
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

        let write_guard = self.acquire_write_guard();
        let new_state = match &self.catalog {
            CatalogBackend::Owned(cat) => {
                if let Some(store) = cat.persistent_store() {
                    let overlay = store.begin_overlay().map_err(SqlError::from)?;
                    ActiveTxState::Persistent {
                        write_guard,
                        overlay: Box::new(overlay),
                    }
                } else {
                    let tables = cat.in_memory_tables().expect("in-memory catalog").clone();
                    ActiveTxState::InMemory {
                        write_guard,
                        tables,
                        has_writes: false,
                    }
                }
            }
            CatalogBackend::Shared(sc) => {
                let cat = sc.lock();
                if let Some(store) = cat.persistent_store() {
                    let overlay = store.begin_overlay().map_err(SqlError::from)?;
                    ActiveTxState::Persistent {
                        write_guard,
                        overlay: Box::new(overlay),
                    }
                } else {
                    let tables = cat.in_memory_tables().expect("in-memory catalog").clone();
                    ActiveTxState::InMemory {
                        write_guard,
                        tables,
                        has_writes: false,
                    }
                }
            }
        };

        if let Some(tx) = self.active_tx.as_mut() {
            tx.state = new_state;
        }
        Ok(())
    }

    /// Validates and selects the current database (`USE <db>` / `COM_INIT_DB`).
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

    /// Parses, binds, validates, and executes a single SQL statement without parameters.
    pub fn execute_one(&mut self, sql: &str) -> Result<QueryOutput, SqlError> {
        self.execute_with_params(sql, &[])
    }

    /// Parses, binds, validates, and executes a single SQL statement with positional `?` parameters.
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

    /// Executes an already-parsed statement against the session catalog.
    pub fn execute_statement(
        &mut self,
        stmt: &Statement<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        self.last_info = None;
        if matches!(stmt, Statement::ShowWarnings) {
            return Ok(self.exec_show_warnings());
        }

        let result = match stmt {
            Statement::Select(s) => self.exec_select_stmt(s, params),
            Statement::CreateTable(c) => self.exec_create_table_stmt(c),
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
                self.active_tx = Some(ActiveTx::read_only());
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
            SetStmt::TransactionIsolation { level, span } => {
                if level != "REPEATABLE READ" {
                    return Err(SqlError::invalid_setting(
                        "transaction_isolation",
                        level,
                        "only REPEATABLE READ is supported",
                        Some(*span),
                    ));
                }
            }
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
        }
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

    fn exec_select_stmt(
        &mut self,
        stmt: &SelectStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
        };
        let Some(from_ident) = &stmt.from else {
            let mut columns = Vec::with_capacity(stmt.projection.len());
            let mut row = Vec::with_capacity(stmt.projection.len());
            for item in &stmt.projection {
                let meta = resolve_select_meta(item, None, ctx, params)?;
                let val = eval_projected_value(&item.expr, None, ctx, params, "field list")?;
                columns.push(meta);
                row.push(val);
            }
            let mut rows = vec![row];
            if let Some(lim) = stmt.limit {
                rows.truncate(lim);
            }
            return Ok(QueryOutput::Rows { columns, rows });
        };

        match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => {
                exec_select_in_memory(tables, ctx, stmt, from_ident, params)
            }
            Some(ActiveTxState::Persistent { overlay, .. }) => match &mut self.catalog {
                CatalogBackend::Owned(cat) => {
                    let store = cat.persistent_store_mut().expect("persistent catalog");
                    exec_select_persistent(store, Some(overlay), ctx, stmt, from_ident, params)
                }
                CatalogBackend::Shared(sc) => {
                    let mut cat = sc.lock();
                    let store = cat.persistent_store_mut().expect("persistent catalog");
                    exec_select_persistent(store, Some(overlay), ctx, stmt, from_ident, params)
                }
            },
            _ => match &mut self.catalog {
                CatalogBackend::Owned(cat) => {
                    if let Some(store) = cat.persistent_store_mut() {
                        exec_select_persistent(store, None, ctx, stmt, from_ident, params)
                    } else {
                        let tables = cat.in_memory_tables().expect("in-memory catalog");
                        exec_select_in_memory(tables, ctx, stmt, from_ident, params)
                    }
                }
                CatalogBackend::Shared(sc) => {
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        exec_select_persistent(store, None, ctx, stmt, from_ident, params)
                    } else {
                        let tables = cat.in_memory_tables().expect("in-memory catalog");
                        exec_select_in_memory(tables, ctx, stmt, from_ident, params)
                    }
                }
            },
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

        let write_guard = self.acquire_write_guard();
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
                let maybe_ticket = {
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
                drop(write_guard);
                if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket(ticket).map_err(SqlError::from)?;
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

        if self.active_tx.is_none() && self.autocommit {
            return self.exec_autocommit_dml(
                |tables, ctx| exec_insert_in_memory(tables, ctx, strict_mode, stmt, params),
                |store, overlay, ctx| {
                    exec_insert_persistent(store, overlay, ctx, strict_mode, stmt, params)
                },
            );
        }

        self.exec_tx_dml(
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
        if self.active_tx.is_none() && self.autocommit {
            return self.exec_autocommit_dml(
                |tables, ctx| exec_update_in_memory(tables, ctx, stmt, params),
                |store, overlay, ctx| exec_update_persistent(store, overlay, ctx, stmt, params),
            );
        }

        self.exec_tx_dml(
            |tables, ctx| exec_update_in_memory(tables, ctx, stmt, params),
            |store, overlay, ctx| exec_update_persistent(store, overlay, ctx, stmt, params),
        )
    }

    fn exec_delete_stmt(
        &mut self,
        stmt: &DeleteStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        if self.active_tx.is_none() && self.autocommit {
            return self.exec_autocommit_dml(
                |tables, ctx| exec_delete_in_memory(tables, ctx, stmt, params),
                |store, overlay, ctx| exec_delete_persistent(store, overlay, ctx, stmt, params),
            );
        }

        self.exec_tx_dml(
            |tables, ctx| exec_delete_in_memory(tables, ctx, stmt, params),
            |store, overlay, ctx| exec_delete_persistent(store, overlay, ctx, stmt, params),
        )
    }

    fn exec_autocommit_dml<FMem, FPers>(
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
        let write_guard = self.acquire_write_guard();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
        };
        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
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
            CatalogBackend::Shared(sc) => {
                let (output, maybe_ticket) = {
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let output = f_pers(store, &mut overlay, ctx)?;
                        let ticket = store.stage_commit(overlay).map_err(SqlError::from)?;
                        (output, ticket)
                    } else {
                        let tables = cat.in_memory_tables_mut().expect("in-memory catalog");
                        let output = f_mem(tables, ctx)?;
                        (output, None)
                    }
                };
                // Release WriteGate (L1) BEFORE waiting on WAL group-commit sync!
                drop(write_guard);
                if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket(ticket).map_err(SqlError::from)?;
                }
                Ok(output)
            }
        }
    }

    fn exec_tx_dml<FMem, FPers>(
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

        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
        };
        let res = match &mut self.active_tx.as_mut().expect("active tx").state {
            ActiveTxState::Persistent { overlay, .. } => {
                overlay.begin_statement();
                let exec_res = match &mut self.catalog {
                    CatalogBackend::Owned(cat) => {
                        let store = cat.persistent_store_mut().expect("persistent catalog");
                        f_pers(store, overlay, ctx)
                    }
                    CatalogBackend::Shared(sc) => {
                        let mut cat = sc.lock();
                        let store = cat.persistent_store_mut().expect("persistent catalog");
                        f_pers(store, overlay, ctx)
                    }
                };
                match exec_res {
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
            ActiveTxState::InMemory {
                tables, has_writes, ..
            } => {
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
            ActiveTxState::ReadOnly => unreachable!("ensure_tx_overlay initialized state"),
        };

        if res.is_err() {
            let should_downgrade = match self.active_tx.as_ref().map(|t| &t.state) {
                Some(ActiveTxState::Persistent { overlay, .. }) => overlay.is_clean(),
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

fn validate_create_table_schema(stmt: &CreateTableStmt<'_>) -> Result<TableSchema, SqlError> {
    let mut seen_cols: Vec<String> = Vec::with_capacity(stmt.columns.len());
    let mut columns: Vec<ColumnDef> = Vec::with_capacity(stmt.columns.len());
    let mut pk_index: Option<usize> = None;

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
        seen_cols.push(name.to_owned());
        columns.push(ColumnDef {
            name: name.to_owned(),
            col_type: col.col_type,
            not_null: col.not_null,
            primary_key: col.primary_key,
        });
    }

    Ok(TableSchema {
        name: stmt.table.name.as_ref().to_owned(),
        columns,
        pk_index,
    })
}

fn exec_select_in_memory(
    tables: &BTreeMap<String, Table>,
    ctx: EvalCtx<'_>,
    stmt: &SelectStmt<'_>,
    from_ident: &Ident<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let table = tables
        .get(from_ident.name.as_ref())
        .ok_or_else(|| SqlError::unknown_table(from_ident.name.as_ref(), Some(from_ident.span)))?;
    let schema = &table.schema;

    // Validate projection and build column metadata upfront (preserved even on empty results).
    let mut columns = Vec::with_capacity(stmt.projection.len());
    for item in &stmt.projection {
        columns.push(resolve_select_meta(item, Some(schema), ctx, params)?);
    }

    // Validate ORDER BY column upfront (even if WHERE matches 0 rows).
    let order_col_idx = match &stmt.order_by {
        Some(ob) => {
            let (idx, _) = schema.find_column(ob.column.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_column(
                    ob.column.name.as_ref(),
                    "order clause",
                    Some(ob.column.span),
                )
            })?;
            Some((idx, ob.direction))
        }
        None => None,
    };

    // Bind WHERE clause upfront (validating column names and expression types).
    let bound_where = match &stmt.where_clause {
        Some(w) => Some(bind_where(w, schema, ctx, params)?),
        None => None,
    };

    // Collect matching row references.
    let mut matched: Vec<&[Value]> = Vec::new();
    collect_matching_rows(table, bound_where.as_ref(), ctx, params, &mut matched)?;

    // Sort if ORDER BY is requested and more than 1 row matched.
    if let Some((sort_idx, direction)) = order_col_idx
        && matched.len() > 1
    {
        let already_pk_asc = direction == SortDirection::Asc
            && matches!(
                &table.storage,
                TableStorage::IntPk { pk_col, .. } | TableStorage::VarcharPk { pk_col, .. }
                    if *pk_col == sort_idx
            );
        if !already_pk_asc {
            matched.sort_by(|a, b| match direction {
                SortDirection::Asc => a[sort_idx].cmp(&b[sort_idx]),
                SortDirection::Desc => b[sort_idx].cmp(&a[sort_idx]),
            });
        }
    }

    if let Some(lim) = stmt.limit {
        matched.truncate(lim);
    }

    // Evaluate projection for every matched row.
    let mut rows = Vec::with_capacity(matched.len());
    for row_slice in matched {
        let mut out_row = Vec::with_capacity(stmt.projection.len());
        for item in &stmt.projection {
            out_row.push(eval_projected_value(
                &item.expr,
                Some((schema, row_slice)),
                ctx,
                params,
                "field list",
            )?);
        }
        rows.push(out_row);
    }

    Ok(QueryOutput::Rows { columns, rows })
}

fn exec_insert_in_memory(
    tables: &mut BTreeMap<String, Table>,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let table = tables
        .get(stmt.table.name.as_ref())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;
    let schema = &table.schema;

    // Resolve target columns and reject unknown or duplicate target columns.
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

    // Verify all required (NOT NULL / PRIMARY KEY) columns are supplied.
    for (idx, col) in schema.columns.iter().enumerate() {
        if col.not_null && !col_present[idx] {
            return Err(SqlError::missing_required_field(&col.name));
        }
    }

    // Validate and stage ALL rows before mutating the table (atomic multi-row INSERT).
    let mut staged_rows: Vec<Vec<Value>> = Vec::with_capacity(stmt.rows.len());
    let check_batch_dups = stmt.rows.len() > 1;
    let mut batch_int_pks: Option<HashSet<i32>> = None;
    let mut batch_str_pks: Option<HashSet<String>> = None;

    for (row_offset, exprs) in stmt.rows.iter().enumerate() {
        let row_num = row_offset + 1;
        if exprs.len() != target_indices.len() {
            return Err(SqlError::column_count_mismatch(row_num));
        }

        let mut row = vec![Value::Null; schema.columns.len()];
        for (&col_idx, expr) in target_indices.iter().zip(exprs.iter()) {
            let eval_val = eval_expr(expr, None, ctx, params, "field list")?;
            row[col_idx] =
                coerce_for_column(eval_val, &schema.columns[col_idx], row_num, strict_mode)?;
        }

        // Check primary key against existing table rows and earlier rows in this batch.
        match &table.storage {
            TableStorage::IntPk { pk_col, rows } => {
                let Value::Int(pk) = row[*pk_col] else {
                    unreachable!("validated INT primary key");
                };
                if rows.contains_key(&pk) {
                    return Err(SqlError::duplicate_primary_key(
                        &schema.name,
                        &pk.to_string(),
                    ));
                }
                if check_batch_dups {
                    let set = batch_int_pks
                        .get_or_insert_with(|| HashSet::with_capacity(stmt.rows.len()));
                    if !set.insert(pk) {
                        return Err(SqlError::duplicate_primary_key(
                            &schema.name,
                            &pk.to_string(),
                        ));
                    }
                }
            }
            TableStorage::VarcharPk { pk_col, rows } => {
                let Value::Text(ref pk) = row[*pk_col] else {
                    unreachable!("validated VARCHAR primary key");
                };
                if rows.contains_key(pk.as_str()) {
                    return Err(SqlError::duplicate_primary_key(&schema.name, pk));
                }
                if check_batch_dups {
                    let set = batch_str_pks
                        .get_or_insert_with(|| HashSet::with_capacity(stmt.rows.len()));
                    if !set.insert(pk.clone()) {
                        return Err(SqlError::duplicate_primary_key(&schema.name, pk));
                    }
                }
            }
            TableStorage::Heap { .. } => {}
        }

        staged_rows.push(row);
    }

    // All rows validated; commit atomically.
    let inserted = staged_rows.len() as u64;
    let table_mut = tables
        .get_mut(stmt.table.name.as_ref())
        .expect("validated table exists");
    match &mut table_mut.storage {
        TableStorage::IntPk { pk_col, rows } => {
            let pk_col = *pk_col;
            for row in staged_rows {
                let Value::Int(pk) = row[pk_col] else {
                    unreachable!();
                };
                rows.insert(pk, row);
            }
        }
        TableStorage::VarcharPk { pk_col, rows } => {
            let pk_col = *pk_col;
            for row in staged_rows {
                let Value::Text(pk) = row[pk_col].clone() else {
                    unreachable!();
                };
                rows.insert(pk, row);
            }
        }
        TableStorage::Heap { rows } => {
            rows.extend(staged_rows);
        }
    }

    Ok(QueryOutput::Exec {
        matched_rows: inserted,
        changed_rows: inserted,
        affected_rows: inserted,
    })
}

fn exec_update_in_memory(
    tables: &mut BTreeMap<String, Table>,
    ctx: EvalCtx<'_>,
    stmt: &UpdateStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let table = tables
        .get(stmt.table.name.as_ref())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;
    let schema = &table.schema;

    // Resolve assignment targets and validate every RHS expression column reference upfront.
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
        validate_expr_columns(&assign.value, Some(schema), params, "field list")?;
        target_cols.push(idx);
    }

    let bound_where = match &stmt.where_clause {
        Some(w) => Some(bind_where(w, schema, ctx, params)?),
        None => None,
    };

    let strict_mode = ctx.config.strict_mode;

    // Validate and stage all updated rows before mutating any row.
    match &table.storage {
        TableStorage::IntPk { pk_col, rows } => {
            let pk_col = *pk_col;
            let mut matched_keys: Vec<i32> = Vec::new();
            collect_matching_int_pks(
                schema,
                pk_col,
                rows,
                bound_where.as_ref(),
                ctx,
                params,
                &mut matched_keys,
            )?;

            let mut updates: Vec<(i32, i32, Vec<Value>, bool)> =
                Vec::with_capacity(matched_keys.len());
            let mut pk_changed_any = false;
            for (i, &old_pk) in matched_keys.iter().enumerate() {
                let old_row = &rows[&old_pk];
                let mut new_row = old_row.clone();
                for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
                    let eval_val = eval_expr(
                        &assign.value,
                        Some((schema, old_row.as_slice())),
                        ctx,
                        params,
                        "field list",
                    )?;
                    new_row[col_idx] =
                        coerce_for_column(eval_val, &schema.columns[col_idx], i + 1, strict_mode)?;
                }
                let Value::Int(new_pk) = new_row[pk_col] else {
                    unreachable!();
                };
                if new_pk != old_pk {
                    pk_changed_any = true;
                }
                let changed = new_row != *old_row;
                updates.push((old_pk, new_pk, new_row, changed));
            }

            if pk_changed_any {
                let removed: HashSet<i32> = updates.iter().map(|(old, _, _, _)| *old).collect();
                let mut new_set: HashSet<i32> = HashSet::with_capacity(updates.len());
                for &(_, new_pk, _, _) in &updates {
                    if !new_set.insert(new_pk)
                        || (!removed.contains(&new_pk) && rows.contains_key(&new_pk))
                    {
                        return Err(SqlError::duplicate_primary_key(
                            &schema.name,
                            &new_pk.to_string(),
                        ));
                    }
                }
            }

            let matched_rows = updates.len() as u64;
            let changed_rows = updates.iter().filter(|(_, _, _, ch)| *ch).count() as u64;
            let affected_rows = if ctx.config.found_rows {
                matched_rows
            } else {
                changed_rows
            };

            let table_mut = tables
                .get_mut(stmt.table.name.as_ref())
                .expect("validated table exists");
            let TableStorage::IntPk { rows, .. } = &mut table_mut.storage else {
                unreachable!();
            };
            if pk_changed_any {
                for &(old_pk, _, _, _) in &updates {
                    rows.remove(&old_pk);
                }
                for (_, new_pk, new_row, _) in updates {
                    rows.insert(new_pk, new_row);
                }
            } else {
                for (old_pk, _, new_row, changed) in updates {
                    if changed {
                        rows.insert(old_pk, new_row);
                    }
                }
            }

            Ok(QueryOutput::Exec {
                matched_rows,
                changed_rows,
                affected_rows,
            })
        }
        TableStorage::VarcharPk { pk_col, rows } => {
            let pk_col = *pk_col;
            let mut matched_keys: Vec<String> = Vec::new();
            collect_matching_str_pks(
                schema,
                pk_col,
                rows,
                bound_where.as_ref(),
                ctx,
                params,
                &mut matched_keys,
            )?;

            let mut updates: Vec<(String, String, Vec<Value>, bool)> =
                Vec::with_capacity(matched_keys.len());
            let mut pk_changed_any = false;
            for (i, old_pk) in matched_keys.iter().enumerate() {
                let old_row = &rows[old_pk.as_str()];
                let mut new_row = old_row.clone();
                for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
                    let eval_val = eval_expr(
                        &assign.value,
                        Some((schema, old_row.as_slice())),
                        ctx,
                        params,
                        "field list",
                    )?;
                    new_row[col_idx] =
                        coerce_for_column(eval_val, &schema.columns[col_idx], i + 1, strict_mode)?;
                }
                let Value::Text(ref new_pk) = new_row[pk_col] else {
                    unreachable!();
                };
                if new_pk != old_pk {
                    pk_changed_any = true;
                }
                let changed = new_row != *old_row;
                updates.push((old_pk.clone(), new_pk.clone(), new_row, changed));
            }

            if pk_changed_any {
                let removed: HashSet<&str> =
                    updates.iter().map(|(old, _, _, _)| old.as_str()).collect();
                let mut new_set: HashSet<&str> = HashSet::with_capacity(updates.len());
                for (_, new_pk, _, _) in &updates {
                    if !new_set.insert(new_pk.as_str())
                        || (!removed.contains(new_pk.as_str())
                            && rows.contains_key(new_pk.as_str()))
                    {
                        return Err(SqlError::duplicate_primary_key(&schema.name, new_pk));
                    }
                }
            }

            let matched_rows = updates.len() as u64;
            let changed_rows = updates.iter().filter(|(_, _, _, ch)| *ch).count() as u64;
            let affected_rows = if ctx.config.found_rows {
                matched_rows
            } else {
                changed_rows
            };

            let table_mut = tables
                .get_mut(stmt.table.name.as_ref())
                .expect("validated table exists");
            let TableStorage::VarcharPk { rows, .. } = &mut table_mut.storage else {
                unreachable!();
            };
            if pk_changed_any {
                for (old_pk, _, _, _) in &updates {
                    rows.remove(old_pk.as_str());
                }
                for (_, new_pk, new_row, _) in updates {
                    rows.insert(new_pk, new_row);
                }
            } else {
                for (old_pk, _, new_row, changed) in updates {
                    if changed {
                        rows.insert(old_pk, new_row);
                    }
                }
            }

            Ok(QueryOutput::Exec {
                matched_rows,
                changed_rows,
                affected_rows,
            })
        }
        TableStorage::Heap { rows } => {
            let mut updates: Vec<(usize, Vec<Value>, bool)> = Vec::new();
            for (row_idx, old_row) in rows.iter().enumerate() {
                if row_matches(schema, old_row, bound_where.as_ref(), ctx, params)? {
                    let mut new_row = old_row.clone();
                    let row_num = updates.len() + 1;
                    for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
                        let eval_val = eval_expr(
                            &assign.value,
                            Some((schema, old_row.as_slice())),
                            ctx,
                            params,
                            "field list",
                        )?;
                        new_row[col_idx] = coerce_for_column(
                            eval_val,
                            &schema.columns[col_idx],
                            row_num,
                            strict_mode,
                        )?;
                    }
                    let changed = new_row != *old_row;
                    updates.push((row_idx, new_row, changed));
                }
            }

            let matched_rows = updates.len() as u64;
            let changed_rows = updates.iter().filter(|(_, _, ch)| *ch).count() as u64;
            let affected_rows = if ctx.config.found_rows {
                matched_rows
            } else {
                changed_rows
            };

            let table_mut = tables
                .get_mut(stmt.table.name.as_ref())
                .expect("validated table exists");
            let TableStorage::Heap { rows } = &mut table_mut.storage else {
                unreachable!();
            };
            for (idx, new_row, changed) in updates {
                if changed {
                    rows[idx] = new_row;
                }
            }

            Ok(QueryOutput::Exec {
                matched_rows,
                changed_rows,
                affected_rows,
            })
        }
    }
}

fn exec_delete_in_memory(
    tables: &mut BTreeMap<String, Table>,
    ctx: EvalCtx<'_>,
    stmt: &DeleteStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let table = tables
        .get(stmt.table.name.as_ref())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;
    let schema = &table.schema;

    let bound_where = match &stmt.where_clause {
        Some(w) => Some(bind_where(w, schema, ctx, params)?),
        None => None,
    };

    let deleted: u64 = match &table.storage {
        TableStorage::IntPk { pk_col, rows } => {
            let pk_col = *pk_col;
            let mut keys = Vec::new();
            collect_matching_int_pks(
                schema,
                pk_col,
                rows,
                bound_where.as_ref(),
                ctx,
                params,
                &mut keys,
            )?;
            let count = keys.len() as u64;
            if count > 0 {
                let table_mut = tables
                    .get_mut(stmt.table.name.as_ref())
                    .expect("validated table exists");
                let TableStorage::IntPk { rows, .. } = &mut table_mut.storage else {
                    unreachable!();
                };
                for k in keys {
                    rows.remove(&k);
                }
            }
            count
        }
        TableStorage::VarcharPk { pk_col, rows } => {
            let pk_col = *pk_col;
            let mut keys = Vec::new();
            collect_matching_str_pks(
                schema,
                pk_col,
                rows,
                bound_where.as_ref(),
                ctx,
                params,
                &mut keys,
            )?;
            let count = keys.len() as u64;
            if count > 0 {
                let table_mut = tables
                    .get_mut(stmt.table.name.as_ref())
                    .expect("validated table exists");
                let TableStorage::VarcharPk { rows, .. } = &mut table_mut.storage else {
                    unreachable!();
                };
                for k in keys {
                    rows.remove(&k);
                }
            }
            count
        }
        TableStorage::Heap { rows } => {
            let mut keep = Vec::with_capacity(rows.len());
            let mut count = 0u64;
            for row in rows {
                if row_matches(schema, row, bound_where.as_ref(), ctx, params)? {
                    count += 1;
                } else {
                    keep.push(row.clone());
                }
            }
            if count > 0 {
                let table_mut = tables
                    .get_mut(stmt.table.name.as_ref())
                    .expect("validated table exists");
                let TableStorage::Heap { rows } = &mut table_mut.storage else {
                    unreachable!();
                };
                *rows = keep;
            }
            count
        }
    };

    Ok(QueryOutput::Exec {
        matched_rows: deleted,
        changed_rows: deleted,
        affected_rows: deleted,
    })
}

fn encode_pk_value(schema: &TableSchema, row: &[Value]) -> Result<Option<Vec<u8>>, SqlError> {
    let Some(pk_col) = schema.pk_index else {
        return Ok(None);
    };
    let key = match (schema.columns[pk_col].col_type, &row[pk_col]) {
        (ColumnType::Int, Value::Int(k)) => encode_i32_key(*k).to_vec(),
        (ColumnType::BigInt, Value::BigInt(k)) => encode_i64_key(*k).to_vec(),
        (ColumnType::Varchar(_), Value::Text(s)) => {
            if s.len() > MAX_KEY_BYTES {
                return Err(StorageError::KeyTooLarge {
                    len: s.len(),
                    max: MAX_KEY_BYTES,
                }
                .into());
            }
            s.as_bytes().to_vec()
        }
        _ => unreachable!("validated primary key value"),
    };
    Ok(Some(key))
}

/// If `bound_where` is a constant equality predicate on the table's primary key:
/// - returns `Some(Some(encoded_key))` when a single B+ tree point lookup suffices,
/// - returns `Some(None)` when the predicate can match zero rows (e.g. out-of-range integer or NULL),
/// - returns `None` when a full B+ tree leaf-chain scan is required.
fn try_extract_point_pk(
    schema: &TableSchema,
    bound_where: Option<&BoundWhere<'_>>,
) -> Option<Option<Vec<u8>>> {
    let pk_col = schema.pk_index?;
    let BoundWhere::Const { col_idx, rhs } = bound_where? else {
        return None;
    };
    if *col_idx != pk_col {
        return None;
    }
    match (schema.columns[pk_col].col_type, rhs) {
        (ColumnType::Int, EvalValue::Int(n)) => {
            Some(i32::try_from(*n).ok().map(|k| encode_i32_key(k).to_vec()))
        }
        (ColumnType::BigInt, EvalValue::Int(n)) => {
            Some(i64::try_from(*n).ok().map(|k| encode_i64_key(k).to_vec()))
        }
        (ColumnType::Varchar(_), EvalValue::Text(s)) => {
            if s.len() <= MAX_KEY_BYTES {
                Some(Some(s.as_bytes().to_vec()))
            } else {
                Some(None)
            }
        }
        (_, EvalValue::Null) => Some(None),
        _ => Some(None),
    }
}

struct StagedPersistentUpdate {
    old_key: Vec<u8>,
    new_key: Vec<u8>,
    new_row: Vec<Value>,
    changed: bool,
}

fn collect_persistent_matches(
    store: &mut PersistentStore,
    overlay: Option<&TxOverlay>,
    schema: &TableSchema,
    bound_where: Option<&BoundWhere<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Vec<KeyedRow>, SqlError> {
    if let Some(opt_key) = try_extract_point_pk(schema, bound_where) {
        let mut out = Vec::new();
        if let Some(key) = opt_key
            && let Some(row) = store
                .get_row_in_tx(overlay, &schema.name, &key)
                .map_err(SqlError::from)?
        {
            out.push((key, row));
        }
        return Ok(out);
    }

    let all = store
        .scan_rows_in_tx(overlay, &schema.name)
        .map_err(SqlError::from)?;
    let mut matched = Vec::new();
    for (key, row) in all {
        if row_matches(schema, &row, bound_where, ctx, params)? {
            matched.push((key, row));
        }
    }
    Ok(matched)
}

fn exec_select_persistent(
    store: &mut PersistentStore,
    overlay: Option<&TxOverlay>,
    ctx: EvalCtx<'_>,
    stmt: &SelectStmt<'_>,
    from_ident: &Ident<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let schema = match overlay {
        Some(ov) => ov.staged_entries.get(from_ident.name.as_ref()),
        None => store.get_entry(from_ident.name.as_ref()),
    }
    .map(|e| e.schema.clone())
    .ok_or_else(|| SqlError::unknown_table(from_ident.name.as_ref(), Some(from_ident.span)))?;

    let mut columns = Vec::with_capacity(stmt.projection.len());
    for item in &stmt.projection {
        columns.push(resolve_select_meta(item, Some(&schema), ctx, params)?);
    }

    let order_col_idx = match &stmt.order_by {
        Some(ob) => {
            let (idx, _) = schema.find_column(ob.column.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_column(
                    ob.column.name.as_ref(),
                    "order clause",
                    Some(ob.column.span),
                )
            })?;
            Some((idx, ob.direction))
        }
        None => None,
    };

    let bound_where = match &stmt.where_clause {
        Some(w) => Some(bind_where(w, &schema, ctx, params)?),
        None => None,
    };

    let mut matched: Vec<Vec<Value>> =
        collect_persistent_matches(store, overlay, &schema, bound_where.as_ref(), ctx, params)?
            .into_iter()
            .map(|(_, row)| row)
            .collect();

    if let Some((sort_idx, direction)) = order_col_idx
        && matched.len() > 1
    {
        let already_pk_asc = direction == SortDirection::Asc && schema.pk_index == Some(sort_idx);
        if !already_pk_asc {
            matched.sort_by(|a, b| match direction {
                SortDirection::Asc => a[sort_idx].cmp(&b[sort_idx]),
                SortDirection::Desc => b[sort_idx].cmp(&a[sort_idx]),
            });
        }
    }

    if let Some(lim) = stmt.limit {
        matched.truncate(lim);
    }

    let mut rows = Vec::with_capacity(matched.len());
    for row_vec in &matched {
        let mut out_row = Vec::with_capacity(stmt.projection.len());
        for item in &stmt.projection {
            out_row.push(eval_projected_value(
                &item.expr,
                Some((&schema, row_vec.as_slice())),
                ctx,
                params,
                "field list",
            )?);
        }
        rows.push(out_row);
    }

    Ok(QueryOutput::Rows { columns, rows })
}

fn exec_insert_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let schema = overlay
        .staged_entries
        .get(stmt.table.name.as_ref())
        .map(|e| e.schema.clone())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;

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

    let mut staged_rows: Vec<(Option<Vec<u8>>, Vec<Value>)> = Vec::with_capacity(stmt.rows.len());
    let check_batch_dups = stmt.rows.len() > 1;
    let mut batch_pks: Option<HashSet<Vec<u8>>> = None;

    for (row_offset, exprs) in stmt.rows.iter().enumerate() {
        let row_num = row_offset + 1;
        if exprs.len() != target_indices.len() {
            return Err(SqlError::column_count_mismatch(row_num));
        }

        let mut row = vec![Value::Null; schema.columns.len()];
        for (&col_idx, expr) in target_indices.iter().zip(exprs.iter()) {
            let eval_val = eval_expr(expr, None, ctx, params, "field list")?;
            row[col_idx] =
                coerce_for_column(eval_val, &schema.columns[col_idx], row_num, strict_mode)?;
        }

        let maybe_key = encode_pk_value(&schema, &row)?;
        if let (Some(pk_col), Some(key)) = (schema.pk_index, maybe_key.as_ref()) {
            if store
                .contains_key_in_tx(Some(&*overlay), &schema.name, key)
                .map_err(SqlError::from)?
            {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &row[pk_col].to_string(),
                ));
            }
            if check_batch_dups {
                let set = batch_pks.get_or_insert_with(|| HashSet::with_capacity(stmt.rows.len()));
                if !set.insert(key.clone()) {
                    return Err(SqlError::duplicate_primary_key(
                        &schema.name,
                        &row[pk_col].to_string(),
                    ));
                }
            }
        }

        staged_rows.push((maybe_key, row));
    }

    let inserted = staged_rows.len() as u64;
    store
        .insert_rows_in_tx(overlay, &schema.name, staged_rows)
        .map_err(SqlError::from)?;

    Ok(QueryOutput::Exec {
        matched_rows: inserted,
        changed_rows: inserted,
        affected_rows: inserted,
    })
}

fn exec_update_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    ctx: EvalCtx<'_>,
    stmt: &UpdateStmt<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let schema = overlay
        .staged_entries
        .get(stmt.table.name.as_ref())
        .map(|e| e.schema.clone())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.name.as_ref(), Some(stmt.table.span)))?;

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
        validate_expr_columns(&assign.value, Some(&schema), params, "field list")?;
        target_cols.push(idx);
    }

    let bound_where = match &stmt.where_clause {
        Some(w) => Some(bind_where(w, &schema, ctx, params)?),
        None => None,
    };

    let strict_mode = ctx.config.strict_mode;
    let matched = collect_persistent_matches(
        store,
        Some(&*overlay),
        &schema,
        bound_where.as_ref(),
        ctx,
        params,
    )?;

    let mut updates: Vec<StagedPersistentUpdate> = Vec::with_capacity(matched.len());
    let mut pk_changed_any = false;

    for (i, (old_key, old_row)) in matched.into_iter().enumerate() {
        let mut new_row = old_row.clone();
        for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
            let eval_val = eval_expr(
                &assign.value,
                Some((&schema, old_row.as_slice())),
                ctx,
                params,
                "field list",
            )?;
            new_row[col_idx] =
                coerce_for_column(eval_val, &schema.columns[col_idx], i + 1, strict_mode)?;
        }
        let new_key = match encode_pk_value(&schema, &new_row)? {
            Some(k) => k,
            None => old_key.clone(),
        };
        if new_key != old_key {
            pk_changed_any = true;
        }
        let changed = new_row != old_row;
        updates.push(StagedPersistentUpdate {
            old_key,
            new_key,
            new_row,
            changed,
        });
    }

    if pk_changed_any {
        let pk_col = schema.pk_index.expect("pk_changed_any implies pk_index");
        let removed: HashSet<&[u8]> = updates.iter().map(|u| u.old_key.as_slice()).collect();
        let mut new_set: HashSet<&[u8]> = HashSet::with_capacity(updates.len());
        for u in &updates {
            if !new_set.insert(u.new_key.as_slice())
                || (!removed.contains(u.new_key.as_slice())
                    && store
                        .contains_key_in_tx(Some(&*overlay), &schema.name, &u.new_key)
                        .map_err(SqlError::from)?)
            {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &u.new_row[pk_col].to_string(),
                ));
            }
        }
    }

    let matched_rows = updates.len() as u64;
    let changed_rows = updates.iter().filter(|u| u.changed).count() as u64;
    let affected_rows = if ctx.config.found_rows {
        matched_rows
    } else {
        changed_rows
    };

    if pk_changed_any {
        let delete_keys: Vec<Vec<u8>> = updates.iter().map(|u| u.old_key.clone()).collect();
        let upserts: Vec<KeyedRow> = updates
            .into_iter()
            .map(|u| (u.new_key, u.new_row))
            .collect();
        store
            .apply_updates_in_tx(overlay, &schema.name, &delete_keys, &upserts)
            .map_err(SqlError::from)?;
    } else if changed_rows > 0 {
        let upserts: Vec<KeyedRow> = updates
            .into_iter()
            .filter(|u| u.changed)
            .map(|u| (u.old_key, u.new_row))
            .collect();
        store
            .apply_updates_in_tx(overlay, &schema.name, &[], &upserts)
            .map_err(SqlError::from)?;
    }

    Ok(QueryOutput::Exec {
        matched_rows,
        changed_rows,
        affected_rows,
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

    let bound_where = match &stmt.where_clause {
        Some(w) => Some(bind_where(w, &schema, ctx, params)?),
        None => None,
    };

    let matched = collect_persistent_matches(
        store,
        Some(&*overlay),
        &schema,
        bound_where.as_ref(),
        ctx,
        params,
    )?;
    let keys: Vec<Vec<u8>> = matched.into_iter().map(|(k, _)| k).collect();
    let count = keys.len() as u64;
    if count > 0 {
        store
            .delete_keys_in_tx(overlay, &schema.name, &keys)
            .map_err(SqlError::from)?;
    }

    Ok(QueryOutput::Exec {
        matched_rows: count,
        changed_rows: count,
        affected_rows: count,
    })
}

#[derive(Debug, Clone)]
enum EvalValue<'a> {
    Int(i128),
    Text(Cow<'a, str>),
    Null,
}

enum BoundWhere<'a> {
    Const {
        col_idx: usize,
        rhs: EvalValue<'a>,
    },
    PerRow {
        col_idx: usize,
        col_type: ColumnType,
        expr: &'a Expr<'a>,
    },
}

fn bind_where<'a>(
    w: &'a WhereEq<'a>,
    schema: &TableSchema,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
) -> Result<BoundWhere<'a>, SqlError> {
    let (col_idx, col_def) = schema.find_column(w.column.name.as_ref()).ok_or_else(|| {
        SqlError::unknown_column(w.column.name.as_ref(), "where clause", Some(w.column.span))
    })?;

    if expr_has_column(&w.value) {
        validate_expr_columns(&w.value, Some(schema), params, "where clause")?;
        Ok(BoundWhere::PerRow {
            col_idx,
            col_type: col_def.col_type,
            expr: &w.value,
        })
    } else {
        let rhs = eval_expr(&w.value, None, ctx, params, "where clause")?;
        check_where_type_compat(col_def.col_type, &rhs, &w.value)?;
        Ok(BoundWhere::Const { col_idx, rhs })
    }
}

fn check_where_type_compat(
    col_type: ColumnType,
    rhs: &EvalValue<'_>,
    expr: &Expr<'_>,
) -> Result<(), SqlError> {
    match (col_type, rhs) {
        (_, EvalValue::Null) => Ok(()),
        (ColumnType::Int | ColumnType::BigInt, EvalValue::Int(_)) => Ok(()),
        (ColumnType::Varchar(_), EvalValue::Text(_)) => Ok(()),
        (ColumnType::Int | ColumnType::BigInt, EvalValue::Text(_)) => Err(SqlError::type_error(
            "Cannot compare integer column against string literal",
            Some(expr.span),
        )),
        (ColumnType::Varchar(_), EvalValue::Int(_)) => Err(SqlError::type_error(
            "Cannot compare VARCHAR column against integer literal",
            Some(expr.span),
        )),
    }
}

fn value_equals_eval(cell: &Value, rhs: &EvalValue<'_>) -> bool {
    match (cell, rhs) {
        (Value::Int(a), EvalValue::Int(b)) => i128::from(*a) == *b,
        (Value::BigInt(a), EvalValue::Int(b)) => i128::from(*a) == *b,
        (Value::Text(a), EvalValue::Text(b)) => a.as_str() == b.as_ref(),
        _ => false,
    }
}

fn row_matches(
    schema: &TableSchema,
    row: &[Value],
    bound_where: Option<&BoundWhere<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<bool, SqlError> {
    let Some(bw) = bound_where else {
        return Ok(true);
    };
    match bw {
        BoundWhere::Const { col_idx, rhs, .. } => Ok(value_equals_eval(&row[*col_idx], rhs)),
        BoundWhere::PerRow {
            col_idx,
            col_type,
            expr,
        } => {
            let rhs = eval_expr(expr, Some((schema, row)), ctx, params, "where clause")?;
            check_where_type_compat(*col_type, &rhs, expr)?;
            Ok(value_equals_eval(&row[*col_idx], &rhs))
        }
    }
}

fn collect_matching_rows<'t>(
    table: &'t Table,
    bound_where: Option<&BoundWhere<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    out: &mut Vec<&'t [Value]>,
) -> Result<(), SqlError> {
    match &table.storage {
        TableStorage::IntPk { pk_col, rows } => {
            if let Some(BoundWhere::Const { col_idx, rhs, .. }) = bound_where
                && *col_idx == *pk_col
            {
                if let EvalValue::Int(n) = rhs
                    && let Ok(key) = i32::try_from(*n)
                    && let Some(row) = rows.get(&key)
                {
                    out.push(row.as_slice());
                }
                return Ok(());
            }
            for row in rows.values() {
                if row_matches(&table.schema, row, bound_where, ctx, params)? {
                    out.push(row.as_slice());
                }
            }
        }
        TableStorage::VarcharPk { pk_col, rows } => {
            if let Some(BoundWhere::Const { col_idx, rhs, .. }) = bound_where
                && *col_idx == *pk_col
            {
                if let EvalValue::Text(s) = rhs
                    && let Some(row) = rows.get(s.as_ref())
                {
                    out.push(row.as_slice());
                }
                return Ok(());
            }
            for row in rows.values() {
                if row_matches(&table.schema, row, bound_where, ctx, params)? {
                    out.push(row.as_slice());
                }
            }
        }
        TableStorage::Heap { rows } => {
            for row in rows {
                if row_matches(&table.schema, row, bound_where, ctx, params)? {
                    out.push(row.as_slice());
                }
            }
        }
    }
    Ok(())
}

fn collect_matching_int_pks(
    schema: &TableSchema,
    pk_col: usize,
    rows: &std::collections::BTreeMap<i32, Vec<Value>>,
    bound_where: Option<&BoundWhere<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    out: &mut Vec<i32>,
) -> Result<(), SqlError> {
    if let Some(BoundWhere::Const { col_idx, rhs, .. }) = bound_where
        && *col_idx == pk_col
    {
        if let EvalValue::Int(n) = rhs
            && let Ok(key) = i32::try_from(*n)
            && rows.contains_key(&key)
        {
            out.push(key);
        }
        return Ok(());
    }
    for (&k, row) in rows {
        if row_matches(schema, row, bound_where, ctx, params)? {
            out.push(k);
        }
    }
    Ok(())
}

fn collect_matching_str_pks(
    schema: &TableSchema,
    pk_col: usize,
    rows: &std::collections::BTreeMap<String, Vec<Value>>,
    bound_where: Option<&BoundWhere<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    out: &mut Vec<String>,
) -> Result<(), SqlError> {
    if let Some(BoundWhere::Const { col_idx, rhs, .. }) = bound_where
        && *col_idx == pk_col
    {
        if let EvalValue::Text(s) = rhs
            && rows.contains_key(s.as_ref())
        {
            out.push(s.as_ref().to_owned());
        }
        return Ok(());
    }
    for (k, row) in rows {
        if row_matches(schema, row, bound_where, ctx, params)? {
            out.push(k.clone());
        }
    }
    Ok(())
}

fn expr_has_column(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Column(_) => true,
        ExprKind::IntLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::SysVar { .. } => false,
        ExprKind::UnaryPos(inner) | ExprKind::UnaryNeg(inner) => expr_has_column(inner),
        ExprKind::Binary { left, right, .. } => expr_has_column(left) || expr_has_column(right),
    }
}

fn validate_expr_columns(
    expr: &Expr<'_>,
    schema: Option<&TableSchema>,
    params: &[Value],
    context: &str,
) -> Result<(), SqlError> {
    match &expr.kind {
        ExprKind::IntLit(_) | ExprKind::StrLit(_) | ExprKind::SysVar { .. } => Ok(()),
        ExprKind::Placeholder(idx) => {
            if *idx >= params.len() {
                Err(SqlError::unbound_placeholder(Some(expr.span)))
            } else {
                Ok(())
            }
        }
        ExprKind::Column(ident) => match schema {
            Some(s) if s.find_column(ident.name.as_ref()).is_some() => Ok(()),
            _ => Err(SqlError::unknown_column(
                ident.name.as_ref(),
                context,
                Some(ident.span),
            )),
        },
        ExprKind::UnaryPos(inner) | ExprKind::UnaryNeg(inner) => {
            validate_expr_columns(inner, schema, params, context)
        }
        ExprKind::Binary { left, right, .. } => {
            validate_expr_columns(left, schema, params, context)?;
            validate_expr_columns(right, schema, params, context)
        }
    }
}

fn resolve_sysvar(
    name: &str,
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<(ColumnType, EvalValue<'static>), SqlError> {
    if name.eq_ignore_ascii_case("version_comment") {
        Ok((
            ColumnType::Varchar(SERVER_VERSION_COMMENT.chars().count() as u32),
            EvalValue::Text(Cow::Borrowed(SERVER_VERSION_COMMENT)),
        ))
    } else if name.eq_ignore_ascii_case("version") {
        Ok((
            ColumnType::Varchar(SERVER_VERSION.chars().count() as u32),
            EvalValue::Text(Cow::Borrowed(SERVER_VERSION)),
        ))
    } else if name.eq_ignore_ascii_case("port") {
        Ok((
            ColumnType::BigInt,
            EvalValue::Int(i128::from(ctx.config.port)),
        ))
    } else if name.eq_ignore_ascii_case("sql_mode") {
        let mode = ctx.config.effective_sql_mode();
        Ok((
            ColumnType::Varchar(mode.chars().count().max(64) as u32),
            EvalValue::Text(Cow::Owned(mode)),
        ))
    } else if name.eq_ignore_ascii_case("time_zone") {
        Ok((
            ColumnType::Varchar(16),
            EvalValue::Text(Cow::Borrowed("+00:00")),
        ))
    } else if name.eq_ignore_ascii_case("character_set_connection")
        || name.eq_ignore_ascii_case("character_set_client")
        || name.eq_ignore_ascii_case("character_set_results")
    {
        Ok((
            ColumnType::Varchar(16),
            EvalValue::Text(Cow::Borrowed("utf8mb4")),
        ))
    } else if name.eq_ignore_ascii_case("collation_connection") {
        let coll = ctx.config.collation_connection.clone();
        Ok((ColumnType::Varchar(32), EvalValue::Text(Cow::Owned(coll))))
    } else if name.eq_ignore_ascii_case("transaction_isolation") {
        Ok((
            ColumnType::Varchar(32),
            EvalValue::Text(Cow::Borrowed("REPEATABLE-READ")),
        ))
    } else if name.eq_ignore_ascii_case("autocommit") {
        Ok((
            ColumnType::BigInt,
            EvalValue::Int(i128::from(u8::from(ctx.autocommit))),
        ))
    } else if name.eq_ignore_ascii_case("default_storage_engine") {
        Ok((
            ColumnType::Varchar(32),
            EvalValue::Text(Cow::Borrowed("RustSQL")),
        ))
    } else {
        Err(SqlError::unknown_system_variable(name, Some(span)))
    }
}

fn resolve_select_meta(
    item: &SelectItem<'_>,
    schema: Option<&TableSchema>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<ColumnMeta, SqlError> {
    validate_expr_columns(&item.expr, schema, params, "field list")?;

    match &item.expr.kind {
        ExprKind::Column(ident) => {
            let s = schema.ok_or_else(|| {
                SqlError::unknown_column(ident.name.as_ref(), "field list", Some(ident.span))
            })?;
            let (idx, _) = s.find_column(ident.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_column(ident.name.as_ref(), "field list", Some(ident.span))
            })?;
            Ok(s.column_meta(idx))
        }
        ExprKind::SysVar { name, .. } => {
            let (col_type, _) = resolve_sysvar(name, ctx, item.expr.span)?;
            Ok(ColumnMeta::new(item.raw_text, "", col_type, true, false))
        }
        ExprKind::StrLit(s) => Ok(ColumnMeta::new(
            s.as_ref(),
            "",
            ColumnType::Varchar(s.chars().count() as u32),
            true,
            false,
        )),
        ExprKind::Placeholder(idx) => {
            let val = params
                .get(*idx)
                .ok_or_else(|| SqlError::unbound_placeholder(Some(item.expr.span)))?;
            let col_type = match val {
                Value::Int(_) | Value::BigInt(_) | Value::Null => ColumnType::BigInt,
                Value::Text(s) => ColumnType::Varchar(s.chars().count() as u32),
            };
            Ok(ColumnMeta::new(
                item.raw_text,
                "",
                col_type,
                !matches!(val, Value::Null),
                false,
            ))
        }
        ExprKind::IntLit(_)
        | ExprKind::UnaryPos(_)
        | ExprKind::UnaryNeg(_)
        | ExprKind::Binary { .. } => Ok(ColumnMeta::new(
            item.raw_text,
            "",
            ColumnType::BigInt,
            true,
            false,
        )),
    }
}

fn eval_projected_value(
    expr: &Expr<'_>,
    row_ctx: Option<(&TableSchema, &[Value])>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
) -> Result<Value, SqlError> {
    if let ExprKind::Column(ident) = &expr.kind {
        let Some((schema, row)) = row_ctx else {
            return Err(SqlError::unknown_column(
                ident.name.as_ref(),
                context,
                Some(ident.span),
            ));
        };
        let (idx, _) = schema.find_column(ident.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_column(ident.name.as_ref(), context, Some(ident.span))
        })?;
        return Ok(row[idx].clone());
    }

    match eval_expr(expr, row_ctx, ctx, params, context)? {
        EvalValue::Int(n) => {
            let v = i64::try_from(n).map_err(|_| {
                SqlError::scalar_out_of_range(
                    format!("BIGINT value is out of range: {n}"),
                    Some(expr.span),
                )
            })?;
            Ok(Value::BigInt(v))
        }
        EvalValue::Text(s) => Ok(Value::Text(s.into_owned())),
        EvalValue::Null => Ok(Value::Null),
    }
}

fn eval_expr<'a>(
    expr: &'a Expr<'a>,
    row_ctx: Option<(&TableSchema, &'a [Value])>,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
    context: &str,
) -> Result<EvalValue<'a>, SqlError> {
    match &expr.kind {
        ExprKind::IntLit(n) => Ok(EvalValue::Int(*n)),
        ExprKind::StrLit(s) => Ok(EvalValue::Text(Cow::Borrowed(s.as_ref()))),
        ExprKind::SysVar { name, .. } => {
            let (_, val) = resolve_sysvar(name, ctx, expr.span)?;
            Ok(val)
        }
        ExprKind::Placeholder(idx) => {
            let val = params
                .get(*idx)
                .ok_or_else(|| SqlError::unbound_placeholder(Some(expr.span)))?;
            Ok(match val {
                Value::Int(v) => EvalValue::Int(i128::from(*v)),
                Value::BigInt(v) => EvalValue::Int(i128::from(*v)),
                Value::Text(s) => EvalValue::Text(Cow::Borrowed(s.as_str())),
                Value::Null => EvalValue::Null,
            })
        }
        ExprKind::Column(ident) => {
            let Some((schema, row)) = row_ctx else {
                return Err(SqlError::unknown_column(
                    ident.name.as_ref(),
                    context,
                    Some(ident.span),
                ));
            };
            let (idx, _) = schema.find_column(ident.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_column(ident.name.as_ref(), context, Some(ident.span))
            })?;
            Ok(match &row[idx] {
                Value::Int(v) => EvalValue::Int(i128::from(*v)),
                Value::BigInt(v) => EvalValue::Int(i128::from(*v)),
                Value::Text(s) => EvalValue::Text(Cow::Borrowed(s.as_str())),
                Value::Null => EvalValue::Null,
            })
        }
        ExprKind::UnaryPos(inner) => match eval_expr(inner, row_ctx, ctx, params, context)? {
            EvalValue::Int(n) => Ok(EvalValue::Int(n)),
            EvalValue::Null => Ok(EvalValue::Null),
            EvalValue::Text(_) => Err(SqlError::type_error(
                "Unary '+' requires an integer operand",
                Some(expr.span),
            )),
        },
        ExprKind::UnaryNeg(inner) => match eval_expr(inner, row_ctx, ctx, params, context)? {
            EvalValue::Int(n) => n.checked_neg().map(EvalValue::Int).ok_or_else(|| {
                SqlError::scalar_out_of_range("Integer negation overflow", Some(expr.span))
            }),
            EvalValue::Null => Ok(EvalValue::Null),
            EvalValue::Text(_) => Err(SqlError::type_error(
                "Unary '-' requires an integer operand",
                Some(expr.span),
            )),
        },
        ExprKind::Binary { op, left, right } => {
            let l = eval_expr(left, row_ctx, ctx, params, context)?;
            let r = eval_expr(right, row_ctx, ctx, params, context)?;
            match (l, r) {
                (EvalValue::Int(a), EvalValue::Int(b)) => {
                    let res = match op {
                        BinaryOp::Add => a.checked_add(b),
                        BinaryOp::Sub => a.checked_sub(b),
                    };
                    res.map(EvalValue::Int).ok_or_else(|| {
                        SqlError::scalar_out_of_range(
                            "Integer arithmetic overflow",
                            Some(expr.span),
                        )
                    })
                }
                (EvalValue::Null, _) | (_, EvalValue::Null) => Ok(EvalValue::Null),
                _ => Err(SqlError::type_error(
                    "Arithmetic operators require integer operands",
                    Some(expr.span),
                )),
            }
        }
    }
}

fn coerce_for_column(
    val: EvalValue<'_>,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    match col.col_type {
        ColumnType::Int => match val {
            EvalValue::Int(n) => match i32::try_from(n) {
                Ok(v) => Ok(Value::Int(v)),
                Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
                Err(_) => {
                    let clamped = if n < i128::from(i32::MIN) {
                        i32::MIN
                    } else {
                        i32::MAX
                    };
                    Ok(Value::Int(clamped))
                }
            },
            EvalValue::Null => {
                if col.not_null {
                    Err(SqlError::new(
                        ErrorCategory::Constraint,
                        1048,
                        "23000",
                        format!("Column '{}' cannot be null", col.name),
                        None,
                    ))
                } else {
                    Ok(Value::Null)
                }
            }
            EvalValue::Text(_) => Err(SqlError::type_error(
                format!(
                    "Incorrect integer value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::BigInt => match val {
            EvalValue::Int(n) => match i64::try_from(n) {
                Ok(v) => Ok(Value::BigInt(v)),
                Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
                Err(_) => {
                    let clamped = if n < i128::from(i64::MIN) {
                        i64::MIN
                    } else {
                        i64::MAX
                    };
                    Ok(Value::BigInt(clamped))
                }
            },
            EvalValue::Null => {
                if col.not_null {
                    Err(SqlError::new(
                        ErrorCategory::Constraint,
                        1048,
                        "23000",
                        format!("Column '{}' cannot be null", col.name),
                        None,
                    ))
                } else {
                    Ok(Value::Null)
                }
            }
            EvalValue::Text(_) => Err(SqlError::type_error(
                format!(
                    "Incorrect integer value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::Varchar(max_chars) => match val {
            EvalValue::Text(s) => {
                let max = max_chars as usize;
                let char_len = s.chars().count();
                if char_len <= max {
                    Ok(Value::Text(s.into_owned()))
                } else if strict_mode {
                    Err(SqlError::data_too_long(&col.name, row_num))
                } else {
                    let truncated: String = s.chars().take(max).collect();
                    Ok(Value::Text(truncated))
                }
            }
            EvalValue::Null => {
                if col.not_null {
                    Err(SqlError::new(
                        ErrorCategory::Constraint,
                        1048,
                        "23000",
                        format!("Column '{}' cannot be null", col.name),
                        None,
                    ))
                } else {
                    Ok(Value::Null)
                }
            }
            EvalValue::Int(_) => Err(SqlError::type_error(
                format!(
                    "Incorrect string value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
