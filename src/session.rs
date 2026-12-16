use std::collections::{BTreeMap, HashSet};
use std::ops::Deref;
use std::path::Path;
use std::sync::MutexGuard;

use crate::ast::{
    AutocommitValue, CreateIndexStmt, CreateTableStmt, DeleteStmt, DropIndexStmt, Expr, Ident,
    InsertStmt, SelectStmt, SetStmt, Statement, UpdateStmt,
};
use crate::catalog::{Catalog, ColumnDef, IndexDef, SharedCatalog, Table, TableSchema};
use crate::error::{Span, SqlError};
use crate::exec::{
    EvalCtx, QueryStore, coerce_for_column, eval_single_table_expr, eval_single_table_where,
    execute_explain, execute_select, try_extract_dml_point_pk, validate_single_table_expr,
};
use crate::parser::parse_statement;
use crate::storage::format::{decode_u64_key, encode_index_prefix};
use crate::storage::tx::{TxOverlay, WriteLockGuard};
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
            force_full_scan: false,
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
    ReadOnly,
    Persistent {
        write_guard: Option<WriteLockGuard>,
        overlay: Box<TxOverlay>,
    },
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
        }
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

    fn acquire_write_guard(&self) -> Option<WriteLockGuard> {
        match &self.catalog {
            CatalogBackend::Owned(_) => None,
            CatalogBackend::Shared(sc) => Some(sc.write_gate().acquire()),
        }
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

    fn exec_query_stmt(
        &mut self,
        stmt: &SelectStmt<'_>,
        params: &[Value],
        is_explain: bool,
    ) -> Result<QueryOutput, SqlError> {
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
        };
        let run = |qs: &mut QueryStore<'_>| -> Result<QueryOutput, SqlError> {
            if is_explain {
                execute_explain(qs, stmt, ctx, params)
            } else {
                execute_select(qs, stmt, ctx, params)
            }
        };

        match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => {
                let mut qs = QueryStore::InMemory { tables };
                run(&mut qs)
            }
            Some(ActiveTxState::Persistent { overlay, .. }) => match &mut self.catalog {
                CatalogBackend::Owned(cat) => {
                    let store = cat.persistent_store_mut().expect("persistent catalog");
                    let mut qs = QueryStore::Persistent {
                        store,
                        overlay: Some(overlay),
                    };
                    run(&mut qs)
                }
                CatalogBackend::Shared(sc) => {
                    let mut cat = sc.lock();
                    let store = cat.persistent_store_mut().expect("persistent catalog");
                    let mut qs = QueryStore::Persistent {
                        store,
                        overlay: Some(overlay),
                    };
                    run(&mut qs)
                }
            },
            _ => match &mut self.catalog {
                CatalogBackend::Owned(cat) => {
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut qs = QueryStore::Persistent {
                            store,
                            overlay: None,
                        };
                        run(&mut qs)
                    } else {
                        let tables = cat.in_memory_tables().expect("in-memory catalog");
                        let mut qs = QueryStore::InMemory { tables };
                        run(&mut qs)
                    }
                }
                CatalogBackend::Shared(sc) => {
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut qs = QueryStore::Persistent {
                            store,
                            overlay: None,
                        };
                        run(&mut qs)
                    } else {
                        let tables = cat.in_memory_tables().expect("in-memory catalog");
                        let mut qs = QueryStore::InMemory { tables };
                        run(&mut qs)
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

    fn exec_create_index_stmt(
        &mut self,
        stmt: &CreateIndexStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        // Implicitly commit active tx first (MySQL DDL boundary).
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        let write_guard = self.acquire_write_guard();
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
                let maybe_ticket = {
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

    fn exec_drop_index_stmt(&mut self, stmt: &DropIndexStmt<'_>) -> Result<QueryOutput, SqlError> {
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        let write_guard = self.acquire_write_guard();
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
                let maybe_ticket = {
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
