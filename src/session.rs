use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Deref;
use std::path::Path;
// Stage 7:
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, Instant};

use crate::ast::{
    AlterTableAction, AlterTableStmt, AutocommitValue, ColumnDefAst, CreateIndexStmt,
    CreateTableStmt, CreateViewStmt, CteDef, DeleteStmt, DropIndexStmt, Expr, ExprKind,
    ForeignKeyAst, GrantTarget, Ident, InsertMode, InsertSource, InsertStmt, JoinType, OrderByItem,
    PrivilegeKind, QualifiedTable, QueryBody, SelectProjectionItem, SelectStmt, SetOpQuery,
    SetStmt, SortDirection, Statement, TableRef, TableSource, UpdateStmt, UserSpec,
};
// Stage 7:
use crate::auth::{AccountStore, CancelRegistry, DEFAULT_ACCOUNT_HOST, Privilege};
use crate::catalog::{
    Catalog, CheckConstraintDef, ColumnDef, DEFAULT_DATABASE, ForeignKeyDef, IndexDef,
    OnDeleteAction, SharedCatalog, Table, TableSchema, ViewDef, encode_storage_table_key,
    is_reserved_database_name, resolve_database_in_set, resolve_table_key_ci_in_map,
    split_storage_table_key, validate_database_name, validate_drop_database_fk_safety,
    validate_table_name,
};
use crate::error::{ErrorCategory, Span, SqlError};
use crate::exec::{
    DmlSubqueryCache, EvalCtx, EvalValue, QueryStore, SnapshotReadCtx,
    check_constraint_references_column, coerce_for_column, eval_check_constraints,
    eval_single_table_expr, eval_single_table_where, eval_single_table_where_with_cache,
    eval_upsert_expr, execute_explain, execute_query_body, execute_select, execute_union,
    expr_has_subquery, freeze_view_definition_wildcards, infer_view_columns,
    rewrite_check_constraint_column, rewrite_check_constraint_table, sql_like_match,
    try_execute_select_wire_text, try_extract_dml_point_pk, validate_check_constraint_expr,
    validate_query_body_and_columns, validate_select_and_columns, validate_single_table_expr,
    validate_single_table_where_with_store, validate_stored_check_constraint_expr,
    validate_upsert_expr,
};
use crate::parser::{parse_statement, parse_statement_with_param_count};
use crate::storage::format::{StorageError, decode_u64_key, encode_index_prefix, next_prefix_key};
use crate::storage::lock_mgr::{
    DEFAULT_LOCK_WAIT_TIMEOUT_MS, LockKey, SchemaReadGuard, TxLockToken,
};
use crate::storage::mvcc::{
    BeforeImage, IsolationLevel, ReadViewGuard, RowMutation, TxWriteBuffer, WriteBufferSavepoint,
    is_synthetic_heap_key,
};
use crate::storage::tx::{OverlaySavepoint, TxOverlay, WalCoordinator};
use crate::storage::{
    KeyedRow, PersistentStore, RowUpdateOp, TableLayoutMode, WireTextRowBatch,
    build_secondary_index_key, encode_raw_pk, encode_raw_pk_val,
};
use crate::types::{
    ColumnMeta, ColumnType, DecimalVal, QueryOutput, Value, current_utc_datetime_us, sql_cmp_values,
};

/// Server version string advertised in `HandshakeV10` and `SELECT @@version`.
pub const SERVER_VERSION: &str = "8.4.9-rustsql";

/// Version comment returned by `SELECT @@version_comment`.
pub const SERVER_VERSION_COMMENT: &str = "RustSQL Stage 2 (loopback prototype)";

/// Output of `Session::execute_one_wire`, enabling clean committed persistent `SELECT`s to stream
/// pre-encoded MySQL text-protocol row payloads directly without materializing `Vec<Vec<Value>>`.
#[derive(Debug)]
pub enum WireQueryOutput {
    Rows {
        columns: Vec<ColumnMeta>,
        rows: Vec<Vec<Value>>,
    },
    WireTextRows {
        columns: Vec<ColumnMeta>,
        batch: WireTextRowBatch,
    },
    Exec {
        matched_rows: u64,
        changed_rows: u64,
        affected_rows: u64,
    },
}

fn is_info_schema_name(schema: Option<&str>) -> bool {
    schema.is_some_and(|s| s.eq_ignore_ascii_case("INFORMATION_SCHEMA"))
}

fn collect_query_table_refs<'a>(
    body: &'a QueryBody<'_>,
    out: &mut Vec<(Option<&'a str>, &'a str)>,
) {
    let empty = HashSet::new();
    collect_query_table_refs_scoped(body, &empty, out);
}

fn collect_union_table_refs<'a>(u: &'a SetOpQuery<'_>, out: &mut Vec<(Option<&'a str>, &'a str)>) {
    let empty = HashSet::new();
    collect_union_table_refs_scoped(u, &empty, out);
}

fn collect_select_table_refs<'a>(
    stmt: &'a SelectStmt<'_>,
    out: &mut Vec<(Option<&'a str>, &'a str)>,
) {
    let empty = HashSet::new();
    collect_select_table_refs_scoped(stmt, &empty, out);
}

fn collect_expr_table_refs<'a>(expr: &'a Expr<'_>, out: &mut Vec<(Option<&'a str>, &'a str)>) {
    let empty = HashSet::new();
    collect_expr_table_refs_scoped(expr, &empty, out);
}

fn collect_ctes_table_refs_scoped<'a>(
    ctes: &'a [CteDef<'_>],
    active_ctes: &HashSet<String>,
    out: &mut Vec<(Option<&'a str>, &'a str)>,
) -> HashSet<String> {
    let mut scoped = active_ctes.clone();
    for cte in ctes {
        collect_query_table_refs_scoped(&cte.query, &scoped, out);
        scoped.insert(cte.name.name.to_ascii_lowercase());
    }
    scoped
}

fn collect_query_table_refs_scoped<'a>(
    body: &'a QueryBody<'_>,
    active_ctes: &HashSet<String>,
    out: &mut Vec<(Option<&'a str>, &'a str)>,
) {
    match body {
        QueryBody::Select(s) => collect_select_table_refs_scoped(s, active_ctes, out),
        QueryBody::Union(u) => collect_union_table_refs_scoped(u, active_ctes, out),
    }
}

fn collect_union_table_refs_scoped<'a>(
    u: &'a SetOpQuery<'_>,
    active_ctes: &HashSet<String>,
    out: &mut Vec<(Option<&'a str>, &'a str)>,
) {
    let owned_scope;
    let ctes = if u.ctes.is_empty() {
        active_ctes
    } else {
        owned_scope = collect_ctes_table_refs_scoped(&u.ctes, active_ctes, out);
        &owned_scope
    };
    collect_select_table_refs_scoped(&u.first, ctes, out);
    for branch in &u.branches {
        collect_select_table_refs_scoped(&branch.select, ctes, out);
    }
    for ob in &u.order_by {
        collect_expr_table_refs_scoped(&ob.expr, ctes, out);
    }
}

fn collect_select_table_refs_scoped<'a>(
    stmt: &'a SelectStmt<'_>,
    active_ctes: &HashSet<String>,
    out: &mut Vec<(Option<&'a str>, &'a str)>,
) {
    let owned_scope;
    let ctes = if stmt.ctes.is_empty() {
        active_ctes
    } else {
        owned_scope = collect_ctes_table_refs_scoped(&stmt.ctes, active_ctes, out);
        &owned_scope
    };
    for item in &stmt.projection {
        if let SelectProjectionItem::Expr { expr, .. } = item {
            collect_expr_table_refs_scoped(expr, ctes, out);
        }
    }
    if let Some(ref from) = stmt.from {
        collect_table_ref_tables_scoped(from, ctes, out);
    }
    for j in &stmt.joins {
        collect_table_ref_tables_scoped(&j.table, ctes, out);
        if let Some(ref on) = j.on {
            collect_expr_table_refs_scoped(on, ctes, out);
        }
    }
    if let Some(ref w) = stmt.where_clause {
        collect_expr_table_refs_scoped(w, ctes, out);
    }
    for g in &stmt.group_by {
        collect_expr_table_refs_scoped(g, ctes, out);
    }
    if let Some(ref h) = stmt.having {
        collect_expr_table_refs_scoped(h, ctes, out);
    }
    for ob in &stmt.order_by {
        collect_expr_table_refs_scoped(&ob.expr, ctes, out);
    }
}

fn collect_table_ref_tables_scoped<'a>(
    tr: &'a TableRef<'_>,
    active_ctes: &HashSet<String>,
    out: &mut Vec<(Option<&'a str>, &'a str)>,
) {
    match &tr.source {
        TableSource::Named { schema, name } => {
            if schema.is_none() && active_ctes.contains(&name.name.to_ascii_lowercase()) {
                return;
            }
            out.push((schema.as_ref().map(|s| s.name.as_ref()), name.name.as_ref()));
        }
        TableSource::Derived(body) => collect_query_table_refs_scoped(body, active_ctes, out),
    }
}

fn collect_expr_table_refs_scoped<'a>(
    expr: &'a Expr<'_>,
    active_ctes: &HashSet<String>,
    out: &mut Vec<(Option<&'a str>, &'a str)>,
) {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => {}
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. } => collect_expr_table_refs_scoped(e, active_ctes, out),
        ExprKind::Binary { left, right, .. } => {
            collect_expr_table_refs_scoped(left, active_ctes, out);
            collect_expr_table_refs_scoped(right, active_ctes, out);
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            collect_expr_table_refs_scoped(expr, active_ctes, out);
            collect_expr_table_refs_scoped(low, active_ctes, out);
            collect_expr_table_refs_scoped(high, active_ctes, out);
        }
        ExprKind::InList { expr, list, .. } => {
            collect_expr_table_refs_scoped(expr, active_ctes, out);
            for item in list {
                collect_expr_table_refs_scoped(item, active_ctes, out);
            }
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            collect_expr_table_refs_scoped(expr, active_ctes, out);
            collect_expr_table_refs_scoped(pattern, active_ctes, out);
            if let Some(esc) = escape {
                collect_expr_table_refs_scoped(esc, active_ctes, out);
            }
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_expr_table_refs_scoped(op, active_ctes, out);
            }
            for (w, t) in when_clauses {
                collect_expr_table_refs_scoped(w, active_ctes, out);
                collect_expr_table_refs_scoped(t, active_ctes, out);
            }
            if let Some(el) = else_expr {
                collect_expr_table_refs_scoped(el, active_ctes, out);
            }
        }
        ExprKind::FuncCall { args, .. } => {
            for a in args {
                collect_expr_table_refs_scoped(a, active_ctes, out);
            }
        }
        ExprKind::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_expr_table_refs_scoped(a, active_ctes, out);
            }
        }
        ExprKind::Window { args, over, .. } => {
            for a in args {
                collect_expr_table_refs_scoped(a, active_ctes, out);
            }
            for p in &over.partition_by {
                collect_expr_table_refs_scoped(p, active_ctes, out);
            }
            for ob in &over.order_by {
                collect_expr_table_refs_scoped(&ob.expr, active_ctes, out);
            }
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            for e in exprs {
                collect_expr_table_refs_scoped(e, active_ctes, out);
            }
            for ob in order_by {
                collect_expr_table_refs_scoped(&ob.expr, active_ctes, out);
            }
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            collect_expr_table_refs_scoped(base, active_ctes, out);
            collect_expr_table_refs_scoped(amount, active_ctes, out);
        }
        ExprKind::ScalarSubquery(q) | ExprKind::Exists { query: q, .. } => {
            collect_query_table_refs_scoped(q, active_ctes, out);
        }
        ExprKind::InSubquery { expr, query, .. } => {
            collect_expr_table_refs_scoped(expr, active_ctes, out);
            collect_query_table_refs_scoped(query, active_ctes, out);
        }
    }
}

fn query_body_references_info_schema(body: &QueryBody<'_>, default_db: Option<&str>) -> bool {
    let mut refs = Vec::new();
    collect_query_table_refs(body, &mut refs);
    refs.iter()
        .any(|(s, _)| is_info_schema_name(s.or(default_db)))
}

fn expr_references_info_schema(expr: &Expr<'_>, default_db: Option<&str>) -> bool {
    let mut refs = Vec::new();
    collect_expr_table_refs(expr, &mut refs);
    refs.iter()
        .any(|(s, _)| is_info_schema_name(s.or(default_db)))
}

#[derive(Clone, Copy)]
enum QueryRef<'a, 'b> {
    Select(&'b SelectStmt<'a>),
    Union(&'b SetOpQuery<'a>),
    Body(&'b QueryBody<'a>),
    Explain(&'b QueryBody<'a>),
}

impl<'a, 'b> QueryRef<'a, 'b> {
    const fn is_explain(self) -> bool {
        matches!(self, Self::Explain(_))
    }

    fn collect_table_refs(self, out: &mut Vec<(Option<&'b str>, &'b str)>) {
        match self {
            Self::Select(s) => collect_select_table_refs(s, out),
            Self::Union(u) => collect_union_table_refs(u, out),
            Self::Body(body) | Self::Explain(body) => collect_query_table_refs(body, out),
        }
    }

    fn references_info_schema(self, default_db: Option<&str>) -> bool {
        match self {
            Self::Select(s) => {
                let mut refs = Vec::new();
                collect_select_table_refs(s, &mut refs);
                refs.iter()
                    .any(|(sch, _)| is_info_schema_name(sch.or(default_db)))
            }
            Self::Union(u) => {
                let mut refs = Vec::new();
                collect_union_table_refs(u, &mut refs);
                refs.iter()
                    .any(|(sch, _)| is_info_schema_name(sch.or(default_db)))
            }
            Self::Body(body) | Self::Explain(body) => {
                query_body_references_info_schema(body, default_db)
            }
        }
    }
}

fn expr_has_window_or_distinct_agg(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. } => false,
        ExprKind::Window { .. } => true,
        ExprKind::Aggregate { distinct: true, .. } => true,
        ExprKind::Aggregate {
            distinct: false,
            arg,
            ..
        } => arg.as_deref().is_some_and(expr_has_window_or_distinct_agg),
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::InSubquery { expr: e, .. } => expr_has_window_or_distinct_agg(e),
        ExprKind::Binary { left, right, .. } => {
            expr_has_window_or_distinct_agg(left) || expr_has_window_or_distinct_agg(right)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            expr_has_window_or_distinct_agg(expr)
                || expr_has_window_or_distinct_agg(low)
                || expr_has_window_or_distinct_agg(high)
        }
        ExprKind::InList { expr, list, .. } => {
            expr_has_window_or_distinct_agg(expr)
                || list.iter().any(expr_has_window_or_distinct_agg)
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_has_window_or_distinct_agg(expr)
                || expr_has_window_or_distinct_agg(pattern)
                || escape
                    .as_deref()
                    .is_some_and(expr_has_window_or_distinct_agg)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_some_and(expr_has_window_or_distinct_agg)
                || when_clauses.iter().any(|(w, t)| {
                    expr_has_window_or_distinct_agg(w) || expr_has_window_or_distinct_agg(t)
                })
                || else_expr
                    .as_deref()
                    .is_some_and(expr_has_window_or_distinct_agg)
        }
        ExprKind::FuncCall { args, .. } => args.iter().any(expr_has_window_or_distinct_agg),
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            exprs.iter().any(expr_has_window_or_distinct_agg)
                || order_by
                    .iter()
                    .any(|ob| expr_has_window_or_distinct_agg(&ob.expr))
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_has_window_or_distinct_agg(base) || expr_has_window_or_distinct_agg(amount)
        }
    }
}

fn is_wire_text_select_candidate(stmt: &SelectStmt<'_>, default_db: Option<&str>) -> bool {
    let has_disallowed_join = stmt
        .joins
        .iter()
        .any(|j| matches!(j.join_type, JoinType::Right | JoinType::Cross) || j.on.is_none());
    let has_window_or_distinct_agg = stmt.projection.iter().any(|p| match p {
        SelectProjectionItem::Wildcard { .. } => false,
        SelectProjectionItem::Expr { expr, .. } => expr_has_window_or_distinct_agg(expr),
    }) || stmt
        .order_by
        .iter()
        .any(|ob| expr_has_window_or_distinct_agg(&ob.expr))
        || stmt
            .having
            .as_ref()
            .is_some_and(expr_has_window_or_distinct_agg)
        || stmt
            .where_clause
            .as_ref()
            .is_some_and(expr_has_window_or_distinct_agg);

    stmt.ctes.is_empty()
        && matches!(
            stmt.from.as_ref(),
            Some(TableRef {
                source: TableSource::Named { schema, .. },
                ..
            }) if !is_info_schema_name(schema.as_ref().map(|s| s.name.as_ref()).or(default_db))
        )
        && stmt.joins.is_empty()
        && !has_disallowed_join
        && !has_window_or_distinct_agg
        && !stmt.distinct
        && stmt.group_by.is_empty()
        && stmt.having.is_none()
        && !stmt.where_clause.as_ref().is_some_and(expr_has_subquery)
        && stmt.order_by.len() <= 4
        && stmt
            .order_by
            .iter()
            .all(|ob| matches!(ob.expr.kind, ExprKind::Column { .. }))
        && stmt.projection.iter().all(|p| match p {
            SelectProjectionItem::Wildcard { .. } => true,
            SelectProjectionItem::Expr { expr, .. } => matches!(expr.kind, ExprKind::Column { .. }),
        })
}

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
    /// When `false` (MySQL default), inserting literal `0` into an `AUTO_INCREMENT` column
    /// generates the next sequence value. When `true` (`NO_AUTO_VALUE_ON_ZERO`), literal `0` is
    /// stored as `0` verbatim (used by logical SQL dump/restore).
    pub no_auto_value_on_zero: bool,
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
        let mut out = String::from("STRICT_ALL_TABLES,NO_ENGINE_SUBSTITUTION");
        if self.no_backslash_escapes {
            out.push_str(",NO_BACKSLASH_ESCAPES");
        }
        if self.no_auto_value_on_zero {
            out.push_str(",NO_AUTO_VALUE_ON_ZERO");
        }
        out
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
            no_auto_value_on_zero: false,
            max_sql_bytes: 4096,
            max_nesting: 24,
            database: Some(DEFAULT_DATABASE.to_owned()),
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

#[derive(Debug, Clone)]
struct ResolvedTableRef {
    db: String,
    storage_key: String,
}

fn resolve_qualified_table_in_set(
    target: &QualifiedTable<'_>,
    session_db: Option<&str>,
    databases: &BTreeSet<String>,
    eff_default: &str,
    user: &str,
    host: &str,
    for_create: bool,
) -> Result<ResolvedTableRef, SqlError> {
    let req_db = match target.schema_name() {
        Some(s) => s,
        None => session_db.ok_or_else(|| SqlError::no_database_selected(Some(target.span())))?,
    };
    if is_reserved_database_name(req_db) {
        return Err(SqlError::db_access_denied(
            user,
            host,
            req_db,
            Some(target.span()),
        ));
    }
    let Some(canonical_db) = resolve_database_in_set(databases, req_db) else {
        if for_create {
            return Err(SqlError::unknown_database(req_db, Some(target.span())));
        }
        return Err(SqlError::unknown_table(
            &format!("{req_db}.{}", target.table_name()),
            Some(target.span()),
        ));
    };
    let storage_key = encode_storage_table_key(canonical_db, target.table_name(), eff_default);
    Ok(ResolvedTableRef {
        db: canonical_db.to_owned(),
        storage_key,
    })
}

fn fk_targets_table(
    child_db: &str,
    fk: &ForeignKeyDef,
    target_db: &str,
    target_display: &str,
) -> bool {
    let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
    parent_db.eq_ignore_ascii_case(target_db) && fk.ref_table == target_display
}

#[derive(Debug, Clone)]
struct CachedTableMeta {
    db_name: String,
    storage_key: String,
    table_id: u32,
    schema: Arc<TableSchema>,
    layout_mode: TableLayoutMode,
    has_referencing_fks: bool,
    next_auto_inc_floor: u64,
}

#[derive(Debug, Default)]
struct SessionSchemaCache {
    version: u64,
    tables: HashMap<(String, String), CachedTableMeta>,
}

impl SessionSchemaCache {
    fn get_or_load(
        &mut self,
        sc: &SharedCatalog,
        target: &QualifiedTable<'_>,
        config: &SessionConfig,
    ) -> Result<CachedTableMeta, SqlError> {
        let req_db = target
            .schema_name()
            .or(config.database.as_deref())
            .ok_or_else(|| SqlError::no_database_selected(Some(target.span())))?;
        if is_reserved_database_name(req_db) {
            return Err(SqlError::db_access_denied(
                config.current_user.as_deref().unwrap_or("root"),
                &config.current_host,
                req_db,
                Some(target.span()),
            ));
        }
        let ver = sc.schema_version();
        if self.version != ver {
            self.tables.clear();
            self.version = ver;
        }
        let cache_key = (req_db.to_ascii_lowercase(), target.table_name().to_owned());
        if let Some(cached) = self.tables.get(&cache_key) {
            return Ok(cached.clone());
        }
        let meta = {
            let cat = sc.lock();
            let Some(canonical_db) = cat.resolve_database(req_db) else {
                return Err(SqlError::unknown_table(
                    &format!("{req_db}.{}", target.table_name()),
                    Some(target.span()),
                ));
            };
            let eff_default = cat.effective_default_db().to_owned();
            let storage_key =
                encode_storage_table_key(&canonical_db, target.table_name(), &eff_default);
            if let Some(store) = cat.persistent_store() {
                let e = store.get_latest_entry(&storage_key).ok_or_else(|| {
                    if store
                        .get_view_in_db_in_tx(None, &canonical_db, target.table_name())
                        .is_some()
                    {
                        SqlError::non_updatable_view(
                            target.table_name(),
                            "DML",
                            Some(target.span()),
                        )
                    } else {
                        SqlError::unknown_table(target.table_name(), Some(target.span()))
                    }
                })?;
                let has_referencing_fks =
                    catalog_has_referencing_fks(&cat, &canonical_db, &e.schema.name);
                CachedTableMeta {
                    db_name: canonical_db,
                    storage_key,
                    table_id: e.table_id,
                    schema: Arc::new(e.schema.clone()),
                    layout_mode: e.layout_mode,
                    has_referencing_fks,
                    next_auto_inc_floor: e.next_auto_inc,
                }
            } else {
                let tbl = cat
                    .in_memory_tables()
                    .expect("in-memory catalog")
                    .get(&storage_key)
                    .ok_or_else(|| {
                        if cat.has_view_in_db(&canonical_db, target.table_name()) {
                            SqlError::non_updatable_view(
                                target.table_name(),
                                "DML",
                                Some(target.span()),
                            )
                        } else {
                            SqlError::unknown_table(target.table_name(), Some(target.span()))
                        }
                    })?;
                let has_referencing_fks =
                    catalog_has_referencing_fks(&cat, &canonical_db, &tbl.schema.name);
                CachedTableMeta {
                    db_name: canonical_db,
                    storage_key,
                    table_id: tbl.table_id,
                    schema: Arc::new(tbl.schema.clone()),
                    layout_mode: tbl.layout_mode,
                    has_referencing_fks,
                    next_auto_inc_floor: tbl.next_auto_inc,
                }
            }
        };
        self.tables.insert(cache_key, meta.clone());
        Ok(meta)
    }

    fn invalidate(&mut self) {
        self.tables.clear();
        self.version = 0;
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
    is_autocommit: bool,
    wal: Option<Arc<WalCoordinator>>,
}

impl ConcurrentTx {
    fn new(sc: &SharedCatalog) -> Self {
        Self::with_autocommit(sc, false)
    }

    fn new_autocommit(sc: &SharedCatalog) -> Self {
        Self::with_autocommit(sc, true)
    }

    fn with_autocommit(sc: &SharedCatalog, is_autocommit: bool) -> Self {
        let tx_id = sc.lock_mgr().alloc_tx_id();
        Self {
            tx_id,
            lock_token: TxLockToken::new(tx_id, Arc::clone(sc.lock_mgr())),
            schema_read_guard: None,
            read_view: None,
            write_buf: TxWriteBuffer::default(),
            base_staged_epoch: None,
            counted_as_writer: false,
            is_autocommit,
            wal: sc.wal_coordinator().cloned(),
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

#[derive(Debug, Clone)]
enum SavepointSnapshot {
    ReadOnly,
    InMemory {
        tables: BTreeMap<String, Table>,
        has_writes: bool,
    },
    Persistent(OverlaySavepoint),
    Concurrent(WriteBufferSavepoint),
}

fn capture_savepoint_snapshot(state: &ActiveTxState) -> SavepointSnapshot {
    match state {
        ActiveTxState::ReadOnly => SavepointSnapshot::ReadOnly,
        ActiveTxState::InMemory { tables, has_writes } => SavepointSnapshot::InMemory {
            tables: tables.clone(),
            has_writes: *has_writes,
        },
        ActiveTxState::Persistent { overlay } => {
            SavepointSnapshot::Persistent(overlay.capture_savepoint())
        }
        ActiveTxState::Concurrent(ctx) => {
            SavepointSnapshot::Concurrent(ctx.write_buf.capture_savepoint())
        }
    }
}

#[derive(Debug)]
struct ActiveTx {
    state: ActiveTxState,
    savepoints: Vec<(String, SavepointSnapshot)>,
}

impl ActiveTx {
    fn read_only() -> Self {
        Self {
            state: ActiveTxState::ReadOnly,
            savepoints: Vec::new(),
        }
    }

    fn concurrent(sc: &SharedCatalog) -> Self {
        Self {
            state: ActiveTxState::Concurrent(Box::new(ConcurrentTx::new(sc))),
            savepoints: Vec::new(),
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
    last_insert_id: u64,
    last_ok_insert_id: u64,
    // Stage 7: optional account store, cancellation flag, and cancel registry.
    account_store: Option<AccountStore>,
    cancel_flag: Option<Arc<AtomicBool>>,
    cancel_registry: Option<CancelRegistry>,
    schema_cache: SessionSchemaCache,
    active_string_wire_params: Vec<bool>,
    /// Temporarily holds the live session database when executing a prepared statement whose
    /// prepare-time database differs from the current session database.
    live_database_override: Option<Option<String>>,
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
        let mut catalog = Catalog::new();
        if let Some(ref db) = config.database {
            let _ = catalog.ensure_startup_database(db, false);
        }
        Self {
            config,
            catalog: CatalogBackend::Owned(catalog),
            autocommit: true,
            active_tx: None,
            last_warnings: Vec::new(),
            last_info: None,
            last_insert_id: 0,
            last_ok_insert_id: 0,
            account_store: None,
            cancel_flag: None,
            cancel_registry: None,
            schema_cache: SessionSchemaCache::default(),
            active_string_wire_params: Vec::new(),
            live_database_override: None,
        }
    }

    pub fn with_owned_catalog(mut config: SessionConfig, mut catalog: Catalog) -> Self {
        if let Some(ref db) = config.database {
            if !catalog.databases_explicit() {
                let _ = catalog.ensure_startup_database(db, false);
            } else if db.eq_ignore_ascii_case(DEFAULT_DATABASE) && !catalog.has_database(db) {
                let eff_def = catalog.effective_default_db().to_owned();
                config.database = if catalog.has_database(&eff_def) {
                    Some(eff_def)
                } else {
                    catalog.databases().first().cloned()
                };
            }
        }
        Self {
            config,
            catalog: CatalogBackend::Owned(catalog),
            autocommit: true,
            active_tx: None,
            last_warnings: Vec::new(),
            last_info: None,
            last_insert_id: 0,
            last_ok_insert_id: 0,
            account_store: None,
            cancel_flag: None,
            cancel_registry: None,
            schema_cache: SessionSchemaCache::default(),
            active_string_wire_params: Vec::new(),
            live_database_override: None,
        }
    }

    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, SqlError> {
        let catalog = Catalog::open(data_dir)?;
        let eff_def = catalog.effective_default_db().to_owned();
        let default_db = if catalog.has_database(&eff_def) {
            Some(eff_def)
        } else {
            catalog.databases().first().cloned()
        };
        let config = SessionConfig {
            database: default_db,
            ..SessionConfig::default()
        };
        Ok(Self::with_owned_catalog(config, catalog))
    }

    pub fn open_with_config(
        config: SessionConfig,
        data_dir: impl AsRef<Path>,
    ) -> Result<Self, SqlError> {
        let catalog = Catalog::open(data_dir)?;
        Ok(Self::with_owned_catalog(config, catalog))
    }

    pub fn with_shared_catalog(mut config: SessionConfig, catalog: SharedCatalog) -> Self {
        if let Some(ref db) = config.database {
            let _ = catalog.ensure_startup_database(db, false);
            if db.eq_ignore_ascii_case(DEFAULT_DATABASE) {
                let cat = catalog.lock();
                if cat.databases_explicit() && !cat.has_database(db) {
                    let eff_def = cat.effective_default_db().to_owned();
                    config.database = if cat.has_database(&eff_def) {
                        Some(eff_def)
                    } else {
                        cat.databases().first().cloned()
                    };
                }
            }
        }
        Self {
            config,
            catalog: CatalogBackend::Shared(catalog),
            autocommit: true,
            active_tx: None,
            last_warnings: Vec::new(),
            last_info: None,
            last_insert_id: 0,
            last_ok_insert_id: 0,
            account_store: None,
            cancel_flag: None,
            cancel_registry: None,
            schema_cache: SessionSchemaCache::default(),
            active_string_wire_params: Vec::new(),
            live_database_override: None,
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
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
        }
    }

    // Stage 7: `COM_RESET_CONNECTION` — rolls back open tx and resets session state while keeping
    // the catalog, database, user identity, and socket intact.
    pub fn reset_connection(&mut self) {
        self.active_tx = None;
        self.autocommit = true;
        self.config.isolation_level = IsolationLevel::RepeatableRead;
        self.config.no_backslash_escapes = false;
        self.config.no_auto_value_on_zero = false;
        self.config.collation_connection = "utf8mb4_bin".to_owned();
        self.config.lock_wait_timeout_ms = DEFAULT_LOCK_WAIT_TIMEOUT_MS;
        self.last_warnings.clear();
        self.last_info = None;
        self.last_insert_id = 0;
        self.last_ok_insert_id = 0;
        self.schema_cache.invalidate();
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

    pub fn last_insert_id(&self) -> u64 {
        self.last_insert_id
    }

    /// Statement-scoped `last_insert_id` field reported in the MySQL wire OK packet.
    ///
    /// Matches MySQL 8.4: returns the first auto-generated ID if the statement auto-generated one,
    /// else the last explicit positive value inserted into an `AUTO_INCREMENT` column, else `0`.
    pub fn last_ok_insert_id(&self) -> u64 {
        self.last_ok_insert_id
    }

    pub fn reset(&mut self) {
        self.active_tx = None;
        self.autocommit = true;
        match &mut self.catalog {
            CatalogBackend::Owned(c) => {
                c.clear();
                if let Some(ref db) = self.config.database {
                    let _ = c.ensure_startup_database(db, false);
                }
            }
            CatalogBackend::Shared(sc) => {
                sc.clear();
                if let Some(ref db) = self.config.database {
                    let _ = sc.ensure_startup_database(db, false);
                }
            }
        }
        self.last_warnings.clear();
        self.last_info = None;
        self.last_insert_id = 0;
        self.last_ok_insert_id = 0;
        self.schema_cache.invalidate();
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
        self.last_ok_insert_id = 0;
        if let Err(err) = validate_database_name(db, span) {
            self.record_error_warning(&err);
            return Err(err);
        }
        if is_reserved_database_name(db) {
            self.config.database = Some("information_schema".to_owned());
            self.last_warnings.clear();
            return Ok(QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0,
            });
        }
        if let (Some(store), Some(user)) =
            (&self.account_store, self.config.current_user.as_deref())
        {
            let host = self.config.current_host.as_str();
            if !store.has_any_database_privilege(user, host, db) {
                let err = SqlError::db_access_denied(user, host, db, span);
                self.record_error_warning(&err);
                return Err(err);
            }
        }
        let resolved = match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::Persistent { overlay }) => {
                resolve_database_in_set(&overlay.staged_databases, db).map(str::to_owned)
            }
            _ => self.with_catalog(|cat| cat.resolve_database(db)),
        };
        if let Some(canonical_db) = resolved {
            self.config.database = Some(canonical_db);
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

    /// Executes one `COM_QUERY` statement, taking the zero-allocation direct-to-wire streaming path
    /// for eligible autocommit single-table indexed `SELECT`s on clean committed persistent storage.
    pub fn execute_one_wire(&mut self, sql: &str) -> Result<WireQueryOutput, SqlError> {
        let stmt = match parse_statement(sql, &self.config) {
            Ok(s) => s,
            Err(err) => {
                self.last_info = None;
                self.record_error_warning(&err);
                return Err(err);
            }
        };

        if let Statement::Select(s) = &stmt
            && self.autocommit
            && self.active_tx.is_none()
            && !self.config.force_full_scan
            && is_wire_text_select_candidate(s, self.config.database.as_deref())
            && let CatalogBackend::Shared(sc_ref) = &self.catalog
        {
            self.last_info = None;
            self.last_ok_insert_id = 0;
            let ctx = self.make_eval_ctx();
            if let Err(err) = ctx
                .check_cancelled()
                .and_then(|()| self.check_stmt_privileges(&stmt))
            {
                self.record_error_warning(&err);
                return Err(err);
            }
            let sc = sc_ref.clone();
            let fast_res = {
                let _schema_guard = sc.schema_lock().read();
                let mut cat = sc.lock();
                if sc.mvcc().has_no_retained_versions()
                    && let Some(store) = cat.persistent_store_mut()
                {
                    try_execute_select_wire_text(store, s, ctx, &[])
                } else {
                    Ok(None)
                }
            };
            match fast_res {
                Ok(Some((columns, batch))) => {
                    self.last_warnings.clear();
                    return Ok(WireQueryOutput::WireTextRows { columns, batch });
                }
                Ok(None) => {
                    let res = self.exec_query_stmt(QueryRef::Select(s), &[]);
                    match &res {
                        Ok(_) => self.last_warnings.clear(),
                        Err(err) => {
                            self.last_info = None;
                            self.record_error_warning(err);
                        }
                    }
                    return res.map(|out| match out {
                        QueryOutput::Rows { columns, rows } => {
                            WireQueryOutput::Rows { columns, rows }
                        }
                        QueryOutput::Exec {
                            matched_rows,
                            changed_rows,
                            affected_rows,
                        } => WireQueryOutput::Exec {
                            matched_rows,
                            changed_rows,
                            affected_rows,
                        },
                    });
                }
                Err(err) => {
                    self.last_info = None;
                    self.record_error_warning(&err);
                    return Err(err);
                }
            }
        }

        self.execute_statement(&stmt, &[]).map(|out| match out {
            QueryOutput::Rows { columns, rows } => WireQueryOutput::Rows { columns, rows },
            QueryOutput::Exec {
                matched_rows,
                changed_rows,
                affected_rows,
            } => WireQueryOutput::Exec {
                matched_rows,
                changed_rows,
                affected_rows,
            },
        })
    }

    pub fn execute_with_params(
        &mut self,
        sql: &str,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        self.execute_with_params_and_meta(sql, params, &[])
    }

    pub fn execute_with_params_and_meta(
        &mut self,
        sql: &str,
        params: &[Value],
        string_wire_params: &[bool],
    ) -> Result<QueryOutput, SqlError> {
        let cur_db = self.config.database.clone();
        self.execute_with_params_in_db_and_meta(sql, params, cur_db.as_deref(), string_wire_params)
    }

    /// Executes a prepared statement resolving unqualified table names and privileges against
    /// `prepare_db` (captured at `COM_STMT_PREPARE`), while keeping `DATABASE()` / `SCHEMA()` and
    /// the post-execution session database bound to the live selected database.
    pub fn execute_with_params_in_db(
        &mut self,
        sql: &str,
        params: &[Value],
        prepare_db: Option<&str>,
    ) -> Result<QueryOutput, SqlError> {
        self.execute_with_params_in_db_and_meta(sql, params, prepare_db, &[])
    }

    /// Combines `execute_with_params_in_db` and per-parameter string-wire metadata.
    pub fn execute_with_params_in_db_and_meta(
        &mut self,
        sql: &str,
        params: &[Value],
        prepare_db: Option<&str>,
        string_wire_params: &[bool],
    ) -> Result<QueryOutput, SqlError> {
        let stmt = match parse_statement(sql, &self.config) {
            Ok(s) => s,
            Err(err) => {
                self.last_info = None;
                self.record_error_warning(&err);
                return Err(err);
            }
        };
        self.active_string_wire_params.clear();
        self.active_string_wire_params
            .extend_from_slice(string_wire_params);
        if matches!(stmt, Statement::Use(_)) || self.config.database.as_deref() == prepare_db {
            let res = self.execute_statement(&stmt, params);
            self.active_string_wire_params.clear();
            return res;
        }
        let saved_db = std::mem::replace(&mut self.config.database, prepare_db.map(str::to_owned));
        let saved_existed = saved_db
            .as_deref()
            .is_some_and(|d| is_reserved_database_name(d) || self.catalog().has_database(d));
        self.live_database_override = Some(saved_db.clone());
        let res = self.execute_statement(&stmt, params);
        self.active_string_wire_params.clear();
        self.live_database_override = None;
        if saved_existed
            && let Some(ref d) = saved_db
            && !is_reserved_database_name(d)
            && !self.catalog().has_database(d)
        {
            self.config.database = None;
        } else {
            self.config.database = saved_db;
        }
        res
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

        let check_select_refs = |refs: &[(Option<&str>, &str)]| -> Result<(), SqlError> {
            for &(schema, tbl) in refs {
                let eff_db = schema.or(db);
                if is_info_schema_name(eff_db) {
                    continue;
                }
                if eff_db.is_none() {
                    return Err(SqlError::no_database_selected(None));
                }
                store.check_privilege(
                    user,
                    host,
                    eff_db,
                    Some(tbl),
                    Privilege::SELECT,
                    "SELECT",
                )?;
            }
            Ok(())
        };

        fn check_target_db<'a>(
            target: &'a QualifiedTable<'_>,
            db: Option<&'a str>,
            user: &str,
            host: &str,
            allow_info_schema: bool,
        ) -> Result<&'a str, SqlError> {
            let eff_db = target
                .schema_name()
                .or(db)
                .ok_or_else(|| SqlError::no_database_selected(Some(target.span())))?;
            if !allow_info_schema && is_reserved_database_name(eff_db) {
                return Err(SqlError::db_access_denied(
                    user,
                    host,
                    eff_db,
                    Some(target.span()),
                ));
            }
            Ok(eff_db)
        }

        match stmt {
            Statement::Select(s) => {
                let mut refs = Vec::new();
                collect_select_table_refs(s, &mut refs);
                check_select_refs(&refs)
            }
            Statement::Union(u) => {
                let mut refs = Vec::new();
                collect_union_table_refs(u, &mut refs);
                check_select_refs(&refs)
            }
            Statement::Explain(body) => {
                let mut refs = Vec::new();
                collect_query_table_refs(body, &mut refs);
                check_select_refs(&refs)
            }
            Statement::CreateDatabase { name, .. } => {
                if is_reserved_database_name(name.name.as_ref()) {
                    return Err(SqlError::db_access_denied(
                        user,
                        host,
                        name.name.as_ref(),
                        Some(name.span),
                    ));
                }
                store.check_database_privilege(
                    user,
                    host,
                    name.name.as_ref(),
                    Privilege::CREATE,
                    Some(name.span),
                )
            }
            Statement::DropDatabase { name, .. } => {
                if is_reserved_database_name(name.name.as_ref()) {
                    return Err(SqlError::db_access_denied(
                        user,
                        host,
                        name.name.as_ref(),
                        Some(name.span),
                    ));
                }
                store.check_database_privilege(
                    user,
                    host,
                    name.name.as_ref(),
                    Privilege::DROP,
                    Some(name.span),
                )
            }
            Statement::Insert(i) => {
                let tdb = check_target_db(&i.table, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(i.table.table_name()),
                    Privilege::INSERT,
                    "INSERT",
                )?;
                if i.mode == InsertMode::Replace {
                    store.check_privilege(
                        user,
                        host,
                        Some(tdb),
                        Some(i.table.table_name()),
                        Privilege::DELETE,
                        "DELETE",
                    )?;
                }
                if !i.on_duplicate.is_empty() {
                    store.check_privilege(
                        user,
                        host,
                        Some(tdb),
                        Some(i.table.table_name()),
                        Privilege::UPDATE,
                        "UPDATE",
                    )?;
                }
                let mut refs = Vec::new();
                match &i.source {
                    InsertSource::Values(rows) => {
                        for row in rows {
                            for expr in row {
                                collect_expr_table_refs(expr, &mut refs);
                            }
                        }
                    }
                    InsertSource::Query(query) => {
                        collect_query_table_refs(query, &mut refs);
                    }
                }
                for assign in &i.on_duplicate {
                    collect_expr_table_refs(&assign.value, &mut refs);
                }
                check_select_refs(&refs)
            }
            Statement::Update(u) => {
                let tdb = check_target_db(&u.table, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(u.table.table_name()),
                    Privilege::UPDATE,
                    "UPDATE",
                )?;
                let mut refs = Vec::new();
                for assign in &u.assignments {
                    collect_expr_table_refs(&assign.value, &mut refs);
                }
                if let Some(ref w) = u.where_clause {
                    collect_expr_table_refs(w, &mut refs);
                }
                for ob in &u.order_by {
                    collect_expr_table_refs(&ob.expr, &mut refs);
                }
                check_select_refs(&refs)
            }
            Statement::Delete(d) => {
                let tdb = check_target_db(&d.table, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(d.table.table_name()),
                    Privilege::DELETE,
                    "DELETE",
                )?;
                let mut refs = Vec::new();
                if let Some(ref w) = d.where_clause {
                    collect_expr_table_refs(w, &mut refs);
                }
                for ob in &d.order_by {
                    collect_expr_table_refs(&ob.expr, &mut refs);
                }
                check_select_refs(&refs)
            }
            Statement::CreateTable(c) => {
                let tdb = check_target_db(&c.table, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(c.table.table_name()),
                    Privilege::CREATE,
                    "CREATE",
                )?;
                let check_fk_parent = |ref_table: &QualifiedTable<'_>| -> Result<(), SqlError> {
                    let parent_db = ref_table.schema_name().unwrap_or(tdb);
                    if is_reserved_database_name(parent_db) {
                        return Err(SqlError::db_access_denied(
                            user,
                            host,
                            parent_db,
                            Some(ref_table.span()),
                        ));
                    }
                    if parent_db.eq_ignore_ascii_case(tdb)
                        && ref_table.table_name() == c.table.table_name()
                    {
                        return Ok(());
                    }
                    store.check_privilege(
                        user,
                        host,
                        Some(parent_db),
                        Some(ref_table.table_name()),
                        Privilege::SELECT,
                        "REFERENCES",
                    )
                };
                for fk in &c.foreign_keys {
                    check_fk_parent(&fk.ref_table)?;
                }
                for col in &c.columns {
                    if let Some(ref inline_ref) = col.references {
                        check_fk_parent(&inline_ref.ref_table)?;
                    }
                }
                Ok(())
            }
            Statement::DropTable { tables, .. } => {
                for t in tables {
                    let tdb = check_target_db(t, db, user, host, false)?;
                    store.check_privilege(
                        user,
                        host,
                        Some(tdb),
                        Some(t.table_name()),
                        Privilege::DROP,
                        "DROP",
                    )?;
                }
                Ok(())
            }
            Statement::TruncateTable { table } => {
                let tdb = check_target_db(table, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(table.table_name()),
                    Privilege::DROP,
                    "DROP",
                )
            }
            Statement::AlterTable(a) => {
                let tdb = check_target_db(&a.table, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(a.table.table_name()),
                    Privilege::ALTER,
                    "ALTER",
                )?;
                let check_fk_parent = |ref_table: &QualifiedTable<'_>| -> Result<(), SqlError> {
                    let parent_db = ref_table.schema_name().unwrap_or(tdb);
                    if is_reserved_database_name(parent_db) {
                        return Err(SqlError::db_access_denied(
                            user,
                            host,
                            parent_db,
                            Some(ref_table.span()),
                        ));
                    }
                    if parent_db.eq_ignore_ascii_case(tdb)
                        && ref_table.table_name() == a.table.table_name()
                    {
                        return Ok(());
                    }
                    store.check_privilege(
                        user,
                        host,
                        Some(parent_db),
                        Some(ref_table.table_name()),
                        Privilege::SELECT,
                        "REFERENCES",
                    )
                };
                match &a.action {
                    AlterTableAction::RenameTable(new_target) => {
                        store.check_privilege(
                            user,
                            host,
                            Some(tdb),
                            Some(a.table.table_name()),
                            Privilege::DROP,
                            "DROP",
                        )?;
                        let ndb = new_target.schema_name().unwrap_or(tdb);
                        if is_reserved_database_name(ndb) {
                            return Err(SqlError::db_access_denied(
                                user,
                                host,
                                ndb,
                                Some(new_target.span()),
                            ));
                        }
                        store.check_privilege(
                            user,
                            host,
                            Some(ndb),
                            Some(new_target.table_name()),
                            Privilege::CREATE,
                            "CREATE",
                        )?;
                        store.check_privilege(
                            user,
                            host,
                            Some(ndb),
                            Some(new_target.table_name()),
                            Privilege::INSERT,
                            "INSERT",
                        )?;
                    }
                    AlterTableAction::AddForeignKey(fk) => {
                        check_fk_parent(&fk.ref_table)?;
                    }
                    AlterTableAction::AddColumn(col)
                    | AlterTableAction::ModifyColumn(col)
                    | AlterTableAction::ChangeColumn { new_col: col, .. } => {
                        if let Some(ref inline_ref) = col.references {
                            check_fk_parent(&inline_ref.ref_table)?;
                        }
                    }
                    _ => {}
                }
                Ok(())
            }
            Statement::RenameTables(pairs) => {
                for (old_t, new_t) in pairs {
                    let old_db = check_target_db(old_t, db, user, host, false)?;
                    let new_db = check_target_db(new_t, db, user, host, false)?;
                    store.check_privilege(
                        user,
                        host,
                        Some(old_db),
                        Some(old_t.table_name()),
                        Privilege::ALTER,
                        "ALTER",
                    )?;
                    store.check_privilege(
                        user,
                        host,
                        Some(old_db),
                        Some(old_t.table_name()),
                        Privilege::DROP,
                        "DROP",
                    )?;
                    store.check_privilege(
                        user,
                        host,
                        Some(new_db),
                        Some(new_t.table_name()),
                        Privilege::CREATE,
                        "CREATE",
                    )?;
                    store.check_privilege(
                        user,
                        host,
                        Some(new_db),
                        Some(new_t.table_name()),
                        Privilege::INSERT,
                        "INSERT",
                    )?;
                }
                Ok(())
            }
            Statement::CreateView(cv) => {
                let vdb = check_target_db(&cv.name, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(vdb),
                    Some(cv.name.table_name()),
                    Privilege::CREATE,
                    "CREATE VIEW",
                )?;
                if cv.or_replace {
                    store.check_privilege(
                        user,
                        host,
                        Some(vdb),
                        Some(cv.name.table_name()),
                        Privilege::DROP,
                        "DROP",
                    )?;
                }
                let mut refs = Vec::new();
                collect_query_table_refs(&cv.query, &mut refs);
                check_select_refs(&refs)
            }
            Statement::DropView { views, .. } => {
                for v in views {
                    let vdb = check_target_db(v, db, user, host, false)?;
                    store.check_privilege(
                        user,
                        host,
                        Some(vdb),
                        Some(v.table_name()),
                        Privilege::DROP,
                        "DROP",
                    )?;
                }
                Ok(())
            }
            Statement::ShowCreateView(v) => {
                let vdb = check_target_db(v, db, user, host, true)?;
                if is_reserved_database_name(vdb) {
                    return Ok(());
                }
                store.check_privilege(
                    user,
                    host,
                    Some(vdb),
                    Some(v.table_name()),
                    Privilege::SELECT,
                    "SHOW CREATE VIEW",
                )
            }
            Statement::CreateIndex(ci) => {
                let tdb = check_target_db(&ci.table, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(ci.table.table_name()),
                    Privilege::INDEX,
                    "INDEX",
                )
            }
            Statement::DropIndex(di) => {
                let tdb = check_target_db(&di.table, db, user, host, false)?;
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(di.table.table_name()),
                    Privilege::INDEX,
                    "DROP",
                )
            }
            Statement::ShowCreateTable(t) => {
                let tdb = check_target_db(t, db, user, host, true)?;
                if is_reserved_database_name(tdb) {
                    return Ok(());
                }
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(t.table_name()),
                    Privilege::SELECT,
                    "SHOW CREATE TABLE",
                )
            }
            Statement::DescribeTable { table, .. } => {
                let tdb = check_target_db(table, db, user, host, true)?;
                if is_reserved_database_name(tdb) {
                    return Ok(());
                }
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(table.table_name()),
                    Privilege::SELECT,
                    "DESCRIBE",
                )
            }
            Statement::ShowIndexes { table } => {
                let tdb = check_target_db(table, db, user, host, true)?;
                if is_reserved_database_name(tdb) {
                    return Ok(());
                }
                store.check_privilege(
                    user,
                    host,
                    Some(tdb),
                    Some(table.table_name()),
                    Privilege::SELECT,
                    "SHOW INDEXES",
                )
            }
            Statement::ShowTables { database, .. } => {
                if let Some(ident) = database {
                    let req_db = ident.name.as_ref();
                    if !is_reserved_database_name(req_db)
                        && !store.has_any_database_privilege(user, host, req_db)
                    {
                        return Err(SqlError::db_access_denied(
                            user,
                            host,
                            req_db,
                            Some(ident.span),
                        ));
                    }
                } else if db.is_none() {
                    return Err(SqlError::no_database_selected(None));
                }
                Ok(())
            }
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
                if target.database.is_none() && target.table.is_some() && db.is_none() {
                    return Err(SqlError::no_database_selected(Some(target.span)));
                }
                let (tdb, ttbl) = Self::resolve_grant_scope(target, db);
                store.check_privilege(user, host, tdb, ttbl, Privilege::GRANT_OPTION, "GRANT")
            }
            Statement::Revoke { target, .. } => {
                if target.database.is_none() && target.table.is_some() && db.is_none() {
                    return Err(SqlError::no_database_selected(Some(target.span)));
                }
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
            | Statement::ShowDatabases { .. }
            | Statement::Use(_)
            | Statement::Begin
            | Statement::Commit
            | Statement::Rollback
            | Statement::Savepoint(_)
            | Statement::RollbackToSavepoint(_)
            | Statement::ReleaseSavepoint(_)
            | Statement::KillQuery { .. } => Ok(()),
        }
    }

    fn lookup_table_schema(
        &self,
        target: &QualifiedTable<'_>,
        allow_info_schema: bool,
    ) -> Result<(String, String, TableSchema), SqlError> {
        let req_db = target
            .schema_name()
            .or(self.config.database.as_deref())
            .ok_or_else(|| SqlError::no_database_selected(Some(target.span())))?;
        if is_reserved_database_name(req_db) {
            if !allow_info_schema {
                return Err(SqlError::db_access_denied(
                    self.config.current_user.as_deref().unwrap_or("root"),
                    &self.config.current_host,
                    req_db,
                    Some(target.span()),
                ));
            }
            let vtables = build_information_schema_tables(&[], &[], &[]);
            if let Some(tbl) = vtables
                .values()
                .find(|t| t.schema.name.eq_ignore_ascii_case(target.table_name()))
            {
                return Ok((
                    "information_schema".to_owned(),
                    tbl.schema.name.clone(),
                    tbl.schema.clone(),
                ));
            }
            return Err(SqlError::unknown_table(
                &format!("information_schema.{}", target.table_name()),
                Some(target.span()),
            ));
        }

        let found: Option<(String, String, TableSchema)> =
            match self.active_tx.as_ref().map(|t| &t.state) {
                Some(ActiveTxState::InMemory { tables, .. }) => {
                    let (canonical_db, eff_default) = self.with_catalog(|cat| {
                        (
                            cat.resolve_database(req_db),
                            cat.effective_default_db().to_owned(),
                        )
                    });
                    if let Some(cdb) = canonical_db {
                        let key = encode_storage_table_key(&cdb, target.table_name(), &eff_default);
                        tables.get(&key).map(|t| (cdb, key, t.schema.clone()))
                    } else {
                        None
                    }
                }
                Some(ActiveTxState::Persistent { overlay }) => {
                    if let Some(cdb) = resolve_database_in_set(&overlay.staged_databases, req_db) {
                        let eff_default = overlay
                            .staged_default_db
                            .as_deref()
                            .unwrap_or(DEFAULT_DATABASE);
                        let key = encode_storage_table_key(cdb, target.table_name(), eff_default);
                        overlay
                            .staged_entries
                            .get(&key)
                            .map(|e| (cdb.to_owned(), key, e.schema.clone()))
                    } else {
                        None
                    }
                }
                _ => self.with_catalog(|cat| {
                    let cdb = cat.resolve_database(req_db)?;
                    let eff_default = cat.effective_default_db();
                    let key = encode_storage_table_key(&cdb, target.table_name(), eff_default);
                    cat.get_schema(&key).ok().cloned().map(|s| (cdb, key, s))
                }),
            };
        found.ok_or_else(|| {
            if target.schema.is_some() {
                SqlError::unknown_table(
                    &format!("{req_db}.{}", target.table_name()),
                    Some(target.span()),
                )
            } else {
                SqlError::unknown_table(target.table_name(), Some(target.span()))
            }
        })
    }

    fn lookup_view_def_in_db(&self, req_db: &str, name: &str) -> Option<(String, ViewDef)> {
        if is_reserved_database_name(req_db) {
            return None;
        }
        match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::Persistent { overlay }) => {
                let cdb = resolve_database_in_set(&overlay.staged_databases, req_db)?;
                let eff_default = overlay
                    .staged_default_db
                    .as_deref()
                    .unwrap_or(DEFAULT_DATABASE);
                let key =
                    resolve_table_key_ci_in_map(&overlay.staged_views, cdb, name, eff_default)?;
                overlay
                    .staged_views
                    .get(key)
                    .cloned()
                    .map(|v| (cdb.to_owned(), v))
            }
            _ => self.with_catalog(|cat| {
                let cdb = cat.resolve_database(req_db)?;
                cat.get_view_in_db(&cdb, name).cloned().map(|v| (cdb, v))
            }),
        }
    }

    fn lookup_view_def_qualified(
        &self,
        target: &QualifiedTable<'_>,
    ) -> Result<Option<(String, ViewDef)>, SqlError> {
        let req_db = target
            .schema_name()
            .or(self.config.database.as_deref())
            .ok_or_else(|| SqlError::no_database_selected(Some(target.span())))?;
        Ok(self.lookup_view_def_in_db(req_db, target.table_name()))
    }

    fn query_needs_info_schema(&self, query: QueryRef<'_, '_>) -> bool {
        if query.references_info_schema(self.config.database.as_deref()) {
            return true;
        }
        let mut refs = Vec::new();
        query.collect_table_refs(&mut refs);
        for (schema, name) in refs {
            let req_db = schema.or(self.config.database.as_deref());
            if let Some(db) = req_db
                && let Some((_, v)) = self.lookup_view_def_in_db(db, name)
                && v.definition_sql
                    .to_ascii_uppercase()
                    .contains("INFORMATION_SCHEMA")
            {
                return true;
            }
        }
        false
    }

    fn validate_prepared_stmt(
        &mut self,
        stmt: &Statement<'_>,
        num_params: usize,
    ) -> Result<Vec<ColumnMeta>, SqlError> {
        let dummy_params = vec![Value::Null; num_params];
        match stmt {
            Statement::Select(s) => self.validate_query_prepare(QueryRef::Select(s), num_params),
            Statement::Union(u) => self.validate_query_prepare(QueryRef::Union(u), num_params),
            Statement::Explain(body) => {
                let _ = self.validate_query_prepare(QueryRef::Explain(body), num_params)?;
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
                if ins.mode == InsertMode::Replace && !ins.on_duplicate.is_empty() {
                    return Err(SqlError::syntax(
                        "REPLACE does not support ON DUPLICATE KEY UPDATE",
                        Some(ins.table.span()),
                    ));
                }
                let (target_db, _, schema) = self.lookup_table_schema(&ins.table, false)?;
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
                match &ins.source {
                    InsertSource::Values(rows) => {
                        let mut ctx = self.make_eval_ctx();
                        ctx.dml_target_db = Some(target_db.as_str());
                        for (r_idx, row_exprs) in rows.iter().enumerate() {
                            if row_exprs.len() != expected_cols {
                                return Err(SqlError::column_count_mismatch(r_idx + 1));
                            }
                            for expr in row_exprs {
                                validate_single_table_expr(
                                    expr,
                                    None,
                                    ctx,
                                    &dummy_params,
                                    "field list",
                                )?;
                            }
                        }
                    }
                    InsertSource::Query(query) => {
                        let query_cols =
                            self.validate_query_prepare(QueryRef::Body(query), num_params)?;
                        if query_cols.len() != expected_cols {
                            return Err(SqlError::column_count_mismatch(1));
                        }
                    }
                }
                if !ins.on_duplicate.is_empty() {
                    let mut ctx = self.make_eval_ctx();
                    ctx.dml_target_db = Some(target_db.as_str());
                    let row_alias = ins.row_alias.as_ref().map(|a| a.name.as_ref());
                    for assign in &ins.on_duplicate {
                        if schema.find_column(assign.column.name.as_ref()).is_none() {
                            return Err(SqlError::unknown_column(
                                assign.column.name.as_ref(),
                                "field list",
                                Some(assign.column.span),
                            ));
                        }
                        validate_upsert_expr(
                            &assign.value,
                            &schema,
                            row_alias,
                            ctx,
                            &dummy_params,
                        )?;
                    }
                }
                Ok(Vec::new())
            }
            Statement::Update(upd) => {
                let (target_db, _, schema) = self.lookup_table_schema(&upd.table, false)?;
                {
                    let mut ctx = self.make_eval_ctx();
                    ctx.dml_target_db = Some(target_db.as_str());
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
                }
                if let Some(ref w) = upd.where_clause {
                    if expr_has_subquery(w) {
                        self.validate_dml_where_with_subquery(
                            w,
                            &target_db,
                            &schema,
                            &dummy_params,
                        )?;
                    } else {
                        let mut ctx = self.make_eval_ctx();
                        ctx.dml_target_db = Some(target_db.as_str());
                        validate_single_table_expr(
                            w,
                            Some(&schema),
                            ctx,
                            &dummy_params,
                            "where clause",
                        )?;
                    }
                }
                if !upd.order_by.is_empty() {
                    let mut ctx = self.make_eval_ctx();
                    ctx.dml_target_db = Some(target_db.as_str());
                    for ob in &upd.order_by {
                        validate_single_table_expr(
                            &ob.expr,
                            Some(&schema),
                            ctx,
                            &dummy_params,
                            "order clause",
                        )?;
                    }
                }
                Ok(Vec::new())
            }
            Statement::Delete(del) => {
                let (target_db, _, schema) = self.lookup_table_schema(&del.table, false)?;
                if let Some(ref w) = del.where_clause {
                    if expr_has_subquery(w) {
                        self.validate_dml_where_with_subquery(
                            w,
                            &target_db,
                            &schema,
                            &dummy_params,
                        )?;
                    } else {
                        let mut ctx = self.make_eval_ctx();
                        ctx.dml_target_db = Some(target_db.as_str());
                        validate_single_table_expr(
                            w,
                            Some(&schema),
                            ctx,
                            &dummy_params,
                            "where clause",
                        )?;
                    }
                }
                if !del.order_by.is_empty() {
                    let mut ctx = self.make_eval_ctx();
                    ctx.dml_target_db = Some(target_db.as_str());
                    for ob in &del.order_by {
                        validate_single_table_expr(
                            &ob.expr,
                            Some(&schema),
                            ctx,
                            &dummy_params,
                            "order clause",
                        )?;
                    }
                }
                Ok(Vec::new())
            }
            Statement::ShowWarnings => Ok(vec![
                ColumnMeta::new("Level", "", ColumnType::Varchar(7), true, false),
                ColumnMeta::new("Code", "", ColumnType::Int, true, false),
                ColumnMeta::new("Message", "", ColumnType::Varchar(512), true, false),
            ]),
            Statement::ShowCreateTable(target) => {
                if self.lookup_table_schema(target, false).is_ok() {
                    Ok(vec![
                        ColumnMeta::new("Table", "", ColumnType::Varchar(64), true, false),
                        ColumnMeta::new("Create Table", "", ColumnType::Varchar(1024), true, false),
                    ])
                } else if self.lookup_view_def_qualified(target)?.is_some() {
                    Ok(vec![
                        ColumnMeta::new("View", "", ColumnType::Varchar(64), true, false),
                        ColumnMeta::new("Create View", "", ColumnType::Text, true, false),
                        ColumnMeta::new(
                            "character_set_client",
                            "",
                            ColumnType::Varchar(32),
                            true,
                            false,
                        ),
                        ColumnMeta::new(
                            "collation_connection",
                            "",
                            ColumnType::Varchar(32),
                            true,
                            false,
                        ),
                    ])
                } else {
                    Err(self.lookup_table_schema(target, false).unwrap_err())
                }
            }
            Statement::ShowCreateView(target) => {
                if self.lookup_view_def_qualified(target)?.is_some() {
                    Ok(vec![
                        ColumnMeta::new("View", "", ColumnType::Varchar(64), true, false),
                        ColumnMeta::new("Create View", "", ColumnType::Text, true, false),
                        ColumnMeta::new(
                            "character_set_client",
                            "",
                            ColumnType::Varchar(32),
                            true,
                            false,
                        ),
                        ColumnMeta::new(
                            "collation_connection",
                            "",
                            ColumnType::Varchar(32),
                            true,
                            false,
                        ),
                    ])
                } else if self.lookup_table_schema(target, false).is_ok() {
                    Err(SqlError::wrong_object_type(
                        target.table_name(),
                        "VIEW",
                        Some(target.span()),
                    ))
                } else {
                    Err(self.lookup_table_schema(target, false).unwrap_err())
                }
            }
            Statement::DescribeTable { table, full, .. } => {
                if self.lookup_table_schema(table, true).is_err()
                    && self.lookup_view_def_qualified(table)?.is_none()
                {
                    let _ = self.lookup_table_schema(table, true)?;
                }
                Ok(describe_table_columns(*full))
            }
            Statement::ShowIndexes { table } => {
                let _ = self.lookup_table_schema(table, false)?;
                Ok(show_indexes_columns())
            }
            Statement::ShowDatabases { like } => {
                let header = match like {
                    Some(pat) => format!("Database ({pat})"),
                    None => "Database".to_owned(),
                };
                Ok(vec![ColumnMeta::new(
                    header,
                    "",
                    ColumnType::Varchar(64),
                    true,
                    false,
                )])
            }
            Statement::ShowTables {
                full,
                database,
                like,
            } => {
                let (req_db, db_span) = match database {
                    Some(ident) => (ident.name.as_ref(), Some(ident.span)),
                    None => match self.config.database.as_deref() {
                        Some(d) => (d, None),
                        None => return Err(SqlError::no_database_selected(None)),
                    },
                };
                let canonical_db = if is_reserved_database_name(req_db) {
                    "information_schema".to_owned()
                } else {
                    match self.active_tx.as_ref().map(|t| &t.state) {
                        Some(ActiveTxState::Persistent { overlay }) => {
                            resolve_database_in_set(&overlay.staged_databases, req_db)
                                .map(str::to_owned)
                        }
                        _ => self.with_catalog(|cat| cat.resolve_database(req_db)),
                    }
                    .ok_or_else(|| SqlError::unknown_database(req_db, db_span))?
                };
                let header = match like {
                    Some(pat) => format!("Tables_in_{canonical_db} ({pat})"),
                    None => format!("Tables_in_{canonical_db}"),
                };
                let mut cols = vec![ColumnMeta::new(
                    header,
                    "",
                    ColumnType::Varchar(64),
                    true,
                    false,
                )];
                if *full {
                    cols.push(ColumnMeta::new(
                        "Table_type",
                        "",
                        ColumnType::Varchar(16),
                        true,
                        false,
                    ));
                }
                Ok(cols)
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

    fn validate_query_prepare(
        &mut self,
        query: QueryRef<'_, '_>,
        num_params: usize,
    ) -> Result<Vec<ColumnMeta>, SqlError> {
        let mut table_refs = Vec::new();
        query.collect_table_refs(&mut table_refs);
        let has_tables = !table_refs.is_empty();
        let needs_info_schema = self.query_needs_info_schema(query);
        let union_body = match query {
            QueryRef::Union(u) => Some(QueryBody::Union(Box::new(u.clone()))),
            _ => None,
        };

        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
        };
        let user_filter = UserTableFilter {
            account_store: self.account_store.as_ref(),
            user: self.config.current_user.as_deref(),
            host: self.config.current_host.as_str(),
        };
        let run_validate = |qs: &QueryStore<'_>| -> Result<Vec<ColumnMeta>, SqlError> {
            match query {
                QueryRef::Select(s) => validate_select_and_columns(qs, s, ctx, num_params),
                QueryRef::Union(_) => validate_query_body_and_columns(
                    qs,
                    union_body.as_ref().expect("union body"),
                    ctx,
                    num_params,
                ),
                QueryRef::Body(body) | QueryRef::Explain(body) => {
                    validate_query_body_and_columns(qs, body, ctx, num_params)
                }
            }
        };

        if !has_tables {
            let empty = BTreeMap::new();
            let empty_dbs = BTreeSet::new();
            let qs = QueryStore::InMemory {
                tables: &empty,
                views: None,
                databases: &empty_dbs,
                default_db: None,
                snapshot: None,
                virtual_tables: None,
            };
            return run_validate(&qs);
        }
        match &mut self.catalog {
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let _schema_guard = if let Some(ActiveTx {
                    state: ActiveTxState::Concurrent(tx),
                    ..
                }) = self.active_tx.as_mut()
                {
                    tx.ensure_schema_read(&sc);
                    None
                } else {
                    Some(sc.schema_lock().read())
                };
                let mut cat = sc.lock();
                with_catalog_query_store(
                    &mut cat,
                    None,
                    needs_info_schema,
                    Some(user_filter),
                    Some(ctx),
                    |qs| run_validate(qs),
                )
            }
            CatalogBackend::Owned(cat) => match self.active_tx.as_ref().map(|t| &t.state) {
                Some(ActiveTxState::InMemory { tables, .. }) => {
                    let (_, views, dbs_set, default_db) =
                        cat.in_memory_all_parts().expect("in-memory catalog");
                    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                    let vtables = if needs_info_schema {
                        let mut dbs: Vec<String> = dbs_set.iter().cloned().collect();
                        user_filter.filter_databases(&mut dbs);
                        let mut infos = collect_in_memory_table_infos(tables, eff_default);
                        user_filter.filter_infos(&mut infos);
                        let v_infos = collect_in_memory_view_infos(
                            tables,
                            Some(views),
                            dbs_set,
                            default_db,
                            ctx,
                            Some(user_filter),
                        );
                        Some(build_information_schema_tables(&dbs, &infos, &v_infos))
                    } else {
                        None
                    };
                    let qs = QueryStore::InMemory {
                        tables,
                        views: Some(views),
                        databases: dbs_set,
                        default_db,
                        snapshot: None,
                        virtual_tables: vtables.as_ref(),
                    };
                    run_validate(&qs)
                }
                Some(ActiveTxState::Persistent { overlay }) => {
                    let store = cat.persistent_store_mut().expect("persistent catalog");
                    let vtables = if needs_info_schema {
                        let mut dbs: Vec<String> =
                            overlay.staged_databases.iter().cloned().collect();
                        user_filter.filter_databases(&mut dbs);
                        let mut infos = collect_persistent_table_infos(store, Some(overlay))?;
                        user_filter.filter_infos(&mut infos);
                        let v_infos = collect_persistent_view_infos(
                            store,
                            Some(overlay),
                            ctx,
                            Some(user_filter),
                        );
                        Some(build_information_schema_tables(&dbs, &infos, &v_infos))
                    } else {
                        None
                    };
                    let qs = QueryStore::Persistent {
                        store,
                        overlay: Some(overlay),
                        snapshot: None,
                        virtual_tables: vtables.as_ref(),
                    };
                    run_validate(&qs)
                }
                _ => with_catalog_query_store(
                    cat,
                    None,
                    needs_info_schema,
                    Some(user_filter),
                    Some(ctx),
                    |qs| run_validate(qs),
                ),
            },
        }
    }

    fn validate_dml_where_with_subquery(
        &mut self,
        w: &Expr<'_>,
        target_db: &str,
        schema: &TableSchema,
        params: &[Value],
    ) -> Result<(), SqlError> {
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: Some(target_db),
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
        };
        let needs_is = expr_references_info_schema(w, self.config.database.as_deref());
        let user_filter = UserTableFilter {
            account_store: self.account_store.as_ref(),
            user: self.config.current_user.as_deref(),
            host: self.config.current_host.as_str(),
        };
        match &mut self.catalog {
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let _schema_guard = if let Some(ActiveTx {
                    state: ActiveTxState::Concurrent(tx),
                    ..
                }) = self.active_tx.as_mut()
                {
                    tx.ensure_schema_read(&sc);
                    None
                } else {
                    Some(sc.schema_lock().read())
                };
                let mut cat = sc.lock();
                with_catalog_query_store(
                    &mut cat,
                    None,
                    needs_is,
                    Some(user_filter),
                    Some(ctx),
                    |qs| validate_single_table_where_with_store(w, schema, qs, ctx, params),
                )
            }
            CatalogBackend::Owned(cat) => match self.active_tx.as_ref().map(|t| &t.state) {
                Some(ActiveTxState::InMemory { tables, .. }) => {
                    let (_, views, dbs_set, default_db) =
                        cat.in_memory_all_parts().expect("in-memory catalog");
                    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                    let vtables = if needs_is {
                        let mut dbs: Vec<String> = dbs_set.iter().cloned().collect();
                        user_filter.filter_databases(&mut dbs);
                        let mut infos = collect_in_memory_table_infos(tables, eff_default);
                        user_filter.filter_infos(&mut infos);
                        let v_infos = collect_in_memory_view_infos(
                            tables,
                            Some(views),
                            dbs_set,
                            default_db,
                            ctx,
                            Some(user_filter),
                        );
                        Some(build_information_schema_tables(&dbs, &infos, &v_infos))
                    } else {
                        None
                    };
                    let qs = QueryStore::InMemory {
                        tables,
                        views: Some(views),
                        databases: dbs_set,
                        default_db,
                        snapshot: None,
                        virtual_tables: vtables.as_ref(),
                    };
                    validate_single_table_where_with_store(w, schema, &qs, ctx, params)
                }
                Some(ActiveTxState::Persistent { overlay }) => {
                    let store = cat.persistent_store_mut().expect("persistent catalog");
                    let vtables = if needs_is {
                        let mut dbs: Vec<String> =
                            overlay.staged_databases.iter().cloned().collect();
                        user_filter.filter_databases(&mut dbs);
                        let mut infos = collect_persistent_table_infos(store, Some(overlay))?;
                        user_filter.filter_infos(&mut infos);
                        let v_infos = collect_persistent_view_infos(
                            store,
                            Some(overlay),
                            ctx,
                            Some(user_filter),
                        );
                        Some(build_information_schema_tables(&dbs, &infos, &v_infos))
                    } else {
                        None
                    };
                    let qs = QueryStore::Persistent {
                        store,
                        overlay: Some(overlay),
                        snapshot: None,
                        virtual_tables: vtables.as_ref(),
                    };
                    validate_single_table_where_with_store(w, schema, &qs, ctx, params)
                }
                _ => with_catalog_query_store(
                    cat,
                    None,
                    needs_is,
                    Some(user_filter),
                    Some(ctx),
                    |qs| validate_single_table_where_with_store(w, schema, qs, ctx, params),
                ),
            },
        }
    }

    pub fn execute_statement(
        &mut self,
        stmt: &Statement<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        self.last_info = None;
        self.last_ok_insert_id = 0;
        if matches!(stmt, Statement::ShowWarnings) {
            return Ok(self.exec_show_warnings());
        }
        self.last_warnings.clear();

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
            Statement::Select(s) => self.exec_query_stmt(QueryRef::Select(s), params),
            Statement::Union(u) => self.exec_query_stmt(QueryRef::Union(u), params),
            Statement::Explain(body) => self.exec_query_stmt(QueryRef::Explain(body), params),
            Statement::CreateDatabase {
                if_not_exists,
                name,
            } => self.exec_create_database_stmt(*if_not_exists, name),
            Statement::DropDatabase { if_exists, name } => {
                self.exec_drop_database_stmt(*if_exists, name)
            }
            Statement::CreateTable(c) => self.exec_create_table_stmt(c),
            Statement::DropTable { if_exists, tables } => {
                self.exec_drop_table_stmt(*if_exists, tables)
            }
            Statement::TruncateTable { table } => self.exec_truncate_table_stmt(table),
            Statement::AlterTable(a) => self.exec_alter_table_stmt(a),
            Statement::RenameTables(pairs) => self.exec_rename_tables_stmt(pairs),
            Statement::CreateView(cv) => self.exec_create_view_stmt(cv),
            Statement::DropView { if_exists, views } => self.exec_drop_view_stmt(*if_exists, views),
            Statement::ShowCreateView(ident) => self.exec_show_create_view(ident),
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
            Statement::ShowCreateTable(target) => self.exec_show_create_table(target),
            Statement::DescribeTable { table, full, like } => {
                self.exec_describe_table(table, *full, like.as_deref())
            }
            Statement::ShowIndexes { table } => self.exec_show_indexes(table),
            Statement::ShowDatabases { like } => Ok(self.exec_show_databases(like.as_deref())),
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
            Statement::Savepoint(name) => Ok(self.exec_savepoint(name)),
            Statement::RollbackToSavepoint(name) => self.exec_rollback_to_savepoint(name),
            Statement::ReleaseSavepoint(name) => self.exec_release_savepoint(name),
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
            Statement::ShowTables {
                full,
                database,
                like,
            } => self.exec_show_tables(*full, database.as_ref(), like.as_deref()),
            Statement::KillQuery { connection_id, .. } => self.exec_kill_query(*connection_id),
        };

        if let Err(err) = &result {
            self.last_info = None;
            self.record_error_warning(err);
        }
        result
    }

    fn exec_savepoint(&mut self, name: &Ident<'_>) -> QueryOutput {
        if self.active_tx.is_none() {
            if self.autocommit {
                return QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                };
            }
            self.active_tx = Some(match &self.catalog {
                CatalogBackend::Owned(_) => ActiveTx::read_only(),
                CatalogBackend::Shared(sc) => ActiveTx::concurrent(sc),
            });
        }
        let tx = self.active_tx.as_mut().expect("active tx initialized");
        let snap = capture_savepoint_snapshot(&tx.state);
        let sp_name = name.name.as_ref();
        tx.savepoints
            .retain(|(existing, _)| !existing.eq_ignore_ascii_case(sp_name));
        tx.savepoints.push((sp_name.to_owned(), snap));
        QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        }
    }

    fn exec_rollback_to_savepoint(&mut self, name: &Ident<'_>) -> Result<QueryOutput, SqlError> {
        let sp_name = name.name.as_ref();
        let idx = self
            .active_tx
            .as_ref()
            .and_then(|tx| {
                tx.savepoints
                    .iter()
                    .position(|(n, _)| n.eq_ignore_ascii_case(sp_name))
            })
            .ok_or_else(|| SqlError::savepoint_does_not_exist(sp_name, Some(name.span)))?;

        let needs_overlay_for_restore = matches!(
            self.active_tx
                .as_ref()
                .map(|tx| (&tx.state, &tx.savepoints[idx].1)),
            Some((ActiveTxState::ReadOnly, SavepointSnapshot::Persistent(_)))
        );
        if needs_overlay_for_restore {
            self.ensure_tx_overlay()?;
        }

        let tx = self.active_tx.as_mut().expect("active tx exists");
        match &tx.savepoints[idx].1 {
            SavepointSnapshot::ReadOnly => {
                tx.state = ActiveTxState::ReadOnly;
            }
            SavepointSnapshot::InMemory { tables, has_writes } => {
                tx.state = ActiveTxState::InMemory {
                    tables: tables.clone(),
                    has_writes: *has_writes,
                };
            }
            SavepointSnapshot::Persistent(ov_sp) => {
                let ActiveTxState::Persistent { overlay } = &mut tx.state else {
                    unreachable!("Persistent savepoint implies Persistent tx state");
                };
                overlay.restore_savepoint(ov_sp);
            }
            SavepointSnapshot::Concurrent(wb_sp) => {
                let ActiveTxState::Concurrent(ctx) = &mut tx.state else {
                    unreachable!("Concurrent savepoint implies Concurrent tx state");
                };
                ctx.write_buf.restore_savepoint(wb_sp);
            }
        }
        tx.savepoints.truncate(idx + 1);
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_release_savepoint(&mut self, name: &Ident<'_>) -> Result<QueryOutput, SqlError> {
        let sp_name = name.name.as_ref();
        let Some(tx) = self.active_tx.as_mut() else {
            return Err(SqlError::savepoint_does_not_exist(sp_name, Some(name.span)));
        };
        let Some(idx) = tx
            .savepoints
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(sp_name))
        else {
            return Err(SqlError::savepoint_does_not_exist(sp_name, Some(name.span)));
        };
        tx.savepoints.truncate(idx);
        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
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
                let mut has_no_auto_value_on_zero = false;
                for part in raw.split(',') {
                    let mode = part.trim();
                    if mode.eq_ignore_ascii_case("STRICT_ALL_TABLES") {
                        has_strict = true;
                    } else if mode.eq_ignore_ascii_case("NO_ENGINE_SUBSTITUTION") {
                        // Accepted default mode.
                    } else if mode.eq_ignore_ascii_case("NO_BACKSLASH_ESCAPES") {
                        has_no_backslash_escapes = true;
                    } else if mode.eq_ignore_ascii_case("NO_AUTO_VALUE_ON_ZERO") {
                        has_no_auto_value_on_zero = true;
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
                self.config.no_auto_value_on_zero = has_no_auto_value_on_zero;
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
        if target.database.is_none() && target.table.is_some() && self.config.database.is_none() {
            return Err(SqlError::no_database_selected(Some(target.span)));
        }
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
        if target.database.is_none() && target.table.is_some() && self.config.database.is_none() {
            return Err(SqlError::no_database_selected(Some(target.span)));
        }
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

    fn exec_show_tables(
        &self,
        full: bool,
        database: Option<&Ident<'_>>,
        like: Option<&str>,
    ) -> Result<QueryOutput, SqlError> {
        let (req_db, db_span) = match database {
            Some(ident) => (ident.name.as_ref(), Some(ident.span)),
            None => match self.config.database.as_deref() {
                Some(d) => (d, None),
                None => return Err(SqlError::no_database_selected(None)),
            },
        };
        if is_reserved_database_name(req_db) {
            let mut names = vec![
                "COLUMNS".to_owned(),
                "KEY_COLUMN_USAGE".to_owned(),
                "REFERENTIAL_CONSTRAINTS".to_owned(),
                "SCHEMATA".to_owned(),
                "STATISTICS".to_owned(),
                "TABLES".to_owned(),
                "TABLE_CONSTRAINTS".to_owned(),
                "VIEWS".to_owned(),
            ];
            if let Some(pat) = like {
                names.retain(|n| sql_like_match(n, pat, '\\'));
            }
            let header = match like {
                Some(pat) => format!("Tables_in_information_schema ({pat})"),
                None => "Tables_in_information_schema".to_owned(),
            };
            let mut columns = vec![ColumnMeta::new(
                header,
                "",
                ColumnType::Varchar(64),
                true,
                false,
            )];
            if full {
                columns.push(ColumnMeta::new(
                    "Table_type",
                    "",
                    ColumnType::Varchar(16),
                    true,
                    false,
                ));
            }
            let rows = names
                .into_iter()
                .map(|n| {
                    if full {
                        vec![Value::Text(n), Value::Text("SYSTEM VIEW".to_owned())]
                    } else {
                        vec![Value::Text(n)]
                    }
                })
                .collect();
            return Ok(QueryOutput::Rows { columns, rows });
        }

        let canonical_db = match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::Persistent { overlay }) => {
                resolve_database_in_set(&overlay.staged_databases, req_db).map(str::to_owned)
            }
            _ => self.with_catalog(|cat| cat.resolve_database(req_db)),
        }
        .ok_or_else(|| SqlError::unknown_database(req_db, db_span))?;

        let mut entries: Vec<(String, &'static str)> =
            match self.active_tx.as_ref().map(|t| &t.state) {
                Some(ActiveTxState::InMemory { tables, .. }) => {
                    let (eff_default, view_entries) = self.with_catalog(|cat| {
                        (
                            cat.effective_default_db().to_owned(),
                            cat.views_entries_cloned(),
                        )
                    });
                    let mut v: Vec<(String, &'static str)> = tables
                        .iter()
                        .filter(|(k, _)| {
                            split_storage_table_key(k, &eff_default)
                                .0
                                .eq_ignore_ascii_case(&canonical_db)
                        })
                        .map(|(_, t)| (t.schema.name.clone(), "BASE TABLE"))
                        .collect();
                    for (vk, vd) in view_entries {
                        if split_storage_table_key(&vk, &eff_default)
                            .0
                            .eq_ignore_ascii_case(&canonical_db)
                        {
                            v.push((vd.name, "VIEW"));
                        }
                    }
                    v
                }
                Some(ActiveTxState::Persistent { overlay }) => {
                    let eff_default = overlay
                        .staged_default_db
                        .as_deref()
                        .unwrap_or(DEFAULT_DATABASE);
                    let mut v: Vec<(String, &'static str)> = overlay
                        .staged_entries
                        .iter()
                        .filter(|(k, _)| {
                            split_storage_table_key(k, eff_default)
                                .0
                                .eq_ignore_ascii_case(&canonical_db)
                        })
                        .map(|(_, e)| (e.schema.name.clone(), "BASE TABLE"))
                        .collect();
                    for (vk, vd) in overlay.staged_views.iter() {
                        if split_storage_table_key(vk, eff_default)
                            .0
                            .eq_ignore_ascii_case(&canonical_db)
                        {
                            v.push((vd.name.clone(), "VIEW"));
                        }
                    }
                    v
                }
                _ => self.with_catalog(|cat| {
                    let eff_default = cat.effective_default_db().to_owned();
                    let mut v: Vec<(String, &'static str)> = cat
                        .table_names()
                        .filter_map(|k| {
                            let (db, tbl) = split_storage_table_key(k, &eff_default);
                            db.eq_ignore_ascii_case(&canonical_db)
                                .then(|| (tbl.to_owned(), "BASE TABLE"))
                        })
                        .collect();
                    for (vk, vd) in cat.views_entries_cloned() {
                        if split_storage_table_key(&vk, &eff_default)
                            .0
                            .eq_ignore_ascii_case(&canonical_db)
                        {
                            v.push((vd.name, "VIEW"));
                        }
                    }
                    v
                }),
            };
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        if let (Some(store), Some(user)) =
            (&self.account_store, self.config.current_user.as_deref())
        {
            let host = self.config.current_host.as_str();
            entries
                .retain(|(tbl, _)| store.has_any_table_privilege(user, host, &canonical_db, tbl));
        }
        if let Some(pat) = like {
            entries.retain(|(tbl, _)| sql_like_match(tbl, pat, '\\'));
        }
        let header = match like {
            Some(pat) => format!("Tables_in_{canonical_db} ({pat})"),
            None => format!("Tables_in_{canonical_db}"),
        };
        let mut columns = vec![ColumnMeta::new(
            header,
            "",
            ColumnType::Varchar(64),
            true,
            false,
        )];
        if full {
            columns.push(ColumnMeta::new(
                "Table_type",
                "",
                ColumnType::Varchar(16),
                true,
                false,
            ));
        }
        let rows = entries
            .into_iter()
            .map(|(n, kind)| {
                if full {
                    vec![Value::Text(n), Value::Text(kind.to_owned())]
                } else {
                    vec![Value::Text(n)]
                }
            })
            .collect();
        Ok(QueryOutput::Rows { columns, rows })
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

    fn exec_show_create_view(&self, target: &QualifiedTable<'_>) -> Result<QueryOutput, SqlError> {
        if let Some((_, view)) = self.lookup_view_def_qualified(target)? {
            let ddl = view.render_create_view_ddl();
            return Ok(QueryOutput::Rows {
                columns: vec![
                    ColumnMeta::new("View", "", ColumnType::Varchar(64), true, false),
                    ColumnMeta::new("Create View", "", ColumnType::Text, true, false),
                    ColumnMeta::new(
                        "character_set_client",
                        "",
                        ColumnType::Varchar(32),
                        true,
                        false,
                    ),
                    ColumnMeta::new(
                        "collation_connection",
                        "",
                        ColumnType::Varchar(32),
                        true,
                        false,
                    ),
                ],
                rows: vec![vec![
                    Value::Text(view.name),
                    Value::Text(ddl),
                    Value::Text("utf8mb4".to_owned()),
                    Value::Text(self.config.collation_connection.clone()),
                ]],
            });
        }
        if self.lookup_table_schema(target, false).is_ok() {
            return Err(SqlError::wrong_object_type(
                target.table_name(),
                "VIEW",
                Some(target.span()),
            ));
        }
        Err(self.lookup_table_schema(target, false).unwrap_err())
    }

    fn exec_show_create_table(&self, target: &QualifiedTable<'_>) -> Result<QueryOutput, SqlError> {
        let (_, storage_key, schema) = match self.lookup_table_schema(target, false) {
            Ok(found) => found,
            Err(err) => {
                if self.lookup_view_def_qualified(target)?.is_some() {
                    return self.exec_show_create_view(target);
                }
                return Err(err);
            }
        };
        let next_auto_inc: u64 = match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => {
                tables.get(&storage_key).map_or(1, |t| t.next_auto_inc)
            }
            Some(ActiveTxState::Persistent { overlay, .. }) => overlay
                .staged_entries
                .get(&storage_key)
                .map_or(1, |e| e.next_auto_inc),
            _ => match &self.catalog {
                CatalogBackend::Owned(cat) => {
                    cat.get_table_next_auto_inc(&storage_key).unwrap_or(1)
                }
                CatalogBackend::Shared(sc) => {
                    let cat = sc.lock();
                    let next_ai = cat.get_table_next_auto_inc(&storage_key).unwrap_or(1);
                    let shared_ai = cat
                        .get_table_id(&storage_key)
                        .map_or(1, |tid| sc.current_auto_inc(tid));
                    next_ai.max(shared_ai)
                }
            },
        };
        let ddl = schema.render_create_table_ddl_with_auto_inc(true, Some(next_auto_inc));
        Ok(QueryOutput::Rows {
            columns: vec![
                ColumnMeta::new("Table", "", ColumnType::Varchar(64), true, false),
                ColumnMeta::new("Create Table", "", ColumnType::Varchar(1024), true, false),
            ],
            rows: vec![vec![Value::Text(schema.name), Value::Text(ddl)]],
        })
    }

    fn lookup_table_schema_and_count(
        &mut self,
        target: &QualifiedTable<'_>,
    ) -> Result<(TableSchema, u64), SqlError> {
        let (_, storage_key, schema) = self.lookup_table_schema(target, false)?;
        let count = match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => {
                tables.get(&storage_key).map_or(0, |t| t.row_count() as u64)
            }
            Some(ActiveTxState::Persistent { overlay }) => {
                let CatalogBackend::Owned(cat) = &mut self.catalog else {
                    unreachable!("ActiveTxState::Persistent requires Owned catalog");
                };
                let store = cat.persistent_store_mut().expect("persistent catalog");
                store
                    .table_entry_count_in_tx(Some(overlay), &storage_key)
                    .map_err(SqlError::from)?
            }
            _ => match &mut self.catalog {
                CatalogBackend::Owned(cat) => {
                    if let Some(store) = cat.persistent_store_mut() {
                        store
                            .table_entry_count_in_tx(None, &storage_key)
                            .map_err(SqlError::from)?
                    } else {
                        cat.in_memory_tables()
                            .expect("in-memory catalog")
                            .get(&storage_key)
                            .map_or(0, |t| t.row_count() as u64)
                    }
                }
                CatalogBackend::Shared(sc) => {
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        store
                            .table_entry_count_in_tx(None, &storage_key)
                            .map_err(SqlError::from)?
                    } else {
                        cat.in_memory_tables()
                            .expect("in-memory catalog")
                            .get(&storage_key)
                            .map_or(0, |t| t.row_count() as u64)
                    }
                }
            },
        };
        Ok((schema, count))
    }

    fn exec_describe_table(
        &mut self,
        table: &QualifiedTable<'_>,
        full: bool,
        like: Option<&str>,
    ) -> Result<QueryOutput, SqlError> {
        let schema = match self.lookup_table_schema(table, true) {
            Ok((_, _, s)) => s,
            Err(err) => {
                let Some((view_db, view)) = self.lookup_view_def_qualified(table)? else {
                    return Err(err);
                };
                let metas = self.infer_view_columns_in_session(&view_db, &view)?;
                let col_defs: Vec<ColumnDef> = metas
                    .into_iter()
                    .map(|m| ColumnDef {
                        name: m.name,
                        col_type: m.col_type,
                        not_null: m.not_null,
                        primary_key: false,
                        auto_increment: false,
                        default_current_timestamp: false,
                    })
                    .collect();
                let defaults = vec![None; col_defs.len()];
                TableSchema {
                    name: view.name,
                    columns: col_defs,
                    pk_index: None,
                    pk_columns: Vec::new(),
                    indexes: Vec::new(),
                    column_defaults: defaults,
                    foreign_keys: Vec::new(),
                    check_constraints: Vec::new(),
                }
            }
        };
        let mut rows = Vec::with_capacity(schema.columns.len());
        for (col_idx, col) in schema.columns.iter().enumerate() {
            if let Some(pat) = like
                && !sql_like_match(&col.name, pat, '\\')
            {
                continue;
            }
            let field = Value::Text(col.name.clone());
            let col_type = Value::Text(format_mysql_column_type(col.col_type));
            let null_flag = Value::Text(if col.not_null { "NO" } else { "YES" }.to_owned());
            let key_flag = Value::Text(compute_column_key_flag(&schema, col_idx).to_owned());
            let default_val = format_column_default(&schema, col_idx);
            let extra = Value::Text(format_column_extra(col).to_owned());
            if full {
                let collation = if matches!(col.col_type, ColumnType::Varchar(_) | ColumnType::Text)
                {
                    Value::Text("utf8mb4_bin".to_owned())
                } else {
                    Value::Null
                };
                rows.push(vec![
                    field,
                    col_type,
                    collation,
                    null_flag,
                    key_flag,
                    default_val,
                    extra,
                    Value::Text("select,insert,update,references".to_owned()),
                    Value::Text(String::new()),
                ]);
            } else {
                rows.push(vec![
                    field,
                    col_type,
                    null_flag,
                    key_flag,
                    default_val,
                    extra,
                ]);
            }
        }
        Ok(QueryOutput::Rows {
            columns: describe_table_columns(full),
            rows,
        })
    }

    fn exec_show_indexes(&mut self, table: &QualifiedTable<'_>) -> Result<QueryOutput, SqlError> {
        let (schema, row_count) = self.lookup_table_schema_and_count(table)?;
        let mut rows = Vec::new();
        let cardinality = Value::BigInt(row_count as i64);

        let pk_cols = schema.pk_cols();
        for (seq, &col_idx) in pk_cols.iter().enumerate() {
            let col = &schema.columns[col_idx];
            rows.push(vec![
                Value::Text(schema.name.clone()),
                Value::BigInt(0),
                Value::Text("PRIMARY".to_owned()),
                Value::BigInt((seq + 1) as i64),
                Value::Text(col.name.clone()),
                Value::Text("A".to_owned()),
                cardinality.clone(),
                Value::Null,
                Value::Null,
                Value::Text(if col.not_null { "" } else { "YES" }.to_owned()),
                Value::Text("BTREE".to_owned()),
                Value::Text(String::new()),
                Value::Text(String::new()),
                Value::Text("YES".to_owned()),
                Value::Null,
            ]);
        }

        for idx in &schema.indexes {
            let non_unique = Value::BigInt(i64::from(!idx.unique));
            for (seq, &col_idx) in idx.columns.iter().enumerate() {
                let col = &schema.columns[col_idx];
                rows.push(vec![
                    Value::Text(schema.name.clone()),
                    non_unique.clone(),
                    Value::Text(idx.name.clone()),
                    Value::BigInt((seq + 1) as i64),
                    Value::Text(col.name.clone()),
                    Value::Text("A".to_owned()),
                    cardinality.clone(),
                    Value::Null,
                    Value::Null,
                    Value::Text(if col.not_null { "" } else { "YES" }.to_owned()),
                    Value::Text("BTREE".to_owned()),
                    Value::Text(String::new()),
                    Value::Text(String::new()),
                    Value::Text("YES".to_owned()),
                    Value::Null,
                ]);
            }
        }

        Ok(QueryOutput::Rows {
            columns: show_indexes_columns(),
            rows,
        })
    }

    fn exec_show_databases(&self, like: Option<&str>) -> QueryOutput {
        let mut rows: Vec<Vec<Value>> = Vec::new();
        if like.is_none_or(|pat| sql_like_match("information_schema", pat, '\\')) {
            rows.push(vec![Value::Text("information_schema".to_owned())]);
        }
        let mut dbs: Vec<String> = match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::Persistent { overlay }) => {
                overlay.staged_databases.iter().cloned().collect()
            }
            _ => self.with_catalog(Catalog::databases),
        };
        if let (Some(store), Some(user)) =
            (&self.account_store, self.config.current_user.as_deref())
        {
            let host = self.config.current_host.as_str();
            dbs.retain(|db| store.has_any_database_privilege(user, host, db));
        }
        for db in dbs {
            if is_reserved_database_name(&db) {
                continue;
            }
            if like.is_none_or(|pat| sql_like_match(&db, pat, '\\')) {
                rows.push(vec![Value::Text(db)]);
            }
        }
        let header = match like {
            Some(pat) => format!("Database ({pat})"),
            None => "Database".to_owned(),
        };
        QueryOutput::Rows {
            columns: vec![ColumnMeta::new(
                header,
                "",
                ColumnType::Varchar(64),
                true,
                false,
            )],
            rows,
        }
    }

    fn infer_view_columns_in_session(
        &mut self,
        view_db: &str,
        view: &ViewDef,
    ) -> Result<Vec<ColumnMeta>, SqlError> {
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
        };
        let needs_is = view
            .definition_sql
            .to_ascii_uppercase()
            .contains("INFORMATION_SCHEMA");
        let user_filter = UserTableFilter {
            account_store: self.account_store.as_ref(),
            user: self.config.current_user.as_deref(),
            host: self.config.current_host.as_str(),
        };
        match &mut self.catalog {
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let _schema_guard = sc.schema_lock().read();
                let mut cat = sc.lock();
                with_catalog_query_store(
                    &mut cat,
                    None,
                    needs_is,
                    Some(user_filter),
                    Some(ctx),
                    |qs| infer_view_columns(qs, view_db, view, ctx),
                )
            }
            CatalogBackend::Owned(cat) => match self.active_tx.as_ref().map(|t| &t.state) {
                Some(ActiveTxState::InMemory { tables, .. }) => {
                    let (_, views, dbs_set, default_db) =
                        cat.in_memory_all_parts().expect("in-memory catalog");
                    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                    let vtables = if needs_is {
                        let mut dbs: Vec<String> = dbs_set.iter().cloned().collect();
                        user_filter.filter_databases(&mut dbs);
                        let mut infos = collect_in_memory_table_infos(tables, eff_default);
                        user_filter.filter_infos(&mut infos);
                        Some(build_information_schema_tables(&dbs, &infos, &[]))
                    } else {
                        None
                    };
                    let qs = QueryStore::InMemory {
                        tables,
                        views: Some(views),
                        databases: dbs_set,
                        default_db,
                        snapshot: None,
                        virtual_tables: vtables.as_ref(),
                    };
                    infer_view_columns(&qs, view_db, view, ctx)
                }
                Some(ActiveTxState::Persistent { overlay }) => {
                    let store = cat.persistent_store_mut().expect("persistent catalog");
                    let vtables = if needs_is {
                        let mut dbs: Vec<String> =
                            overlay.staged_databases.iter().cloned().collect();
                        user_filter.filter_databases(&mut dbs);
                        let mut infos = collect_persistent_table_infos(store, Some(overlay))?;
                        user_filter.filter_infos(&mut infos);
                        Some(build_information_schema_tables(&dbs, &infos, &[]))
                    } else {
                        None
                    };
                    let qs = QueryStore::Persistent {
                        store,
                        overlay: Some(overlay),
                        snapshot: None,
                        virtual_tables: vtables.as_ref(),
                    };
                    infer_view_columns(&qs, view_db, view, ctx)
                }
                _ => with_catalog_query_store(
                    cat,
                    None,
                    needs_is,
                    Some(user_filter),
                    Some(ctx),
                    |qs| infer_view_columns(qs, view_db, view, ctx),
                ),
            },
        }
    }

    fn exec_create_database_stmt(
        &mut self,
        if_not_exists: bool,
        name: &Ident<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let db = name.name.as_ref();
        validate_database_name(db, Some(name.span))?;
        if is_reserved_database_name(db) {
            return Err(SqlError::db_access_denied(
                self.config.current_user.as_deref().unwrap_or("root"),
                &self.config.current_host,
                db,
                Some(name.span),
            ));
        }
        // MySQL 8.4 parity: DDL implicitly commits any active transaction first.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        let created = match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                cat.create_database(db, if_not_exists, Some(name.span))?
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let (created, maybe_ticket) = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        if resolve_database_in_set(&overlay.staged_databases, db).is_some() {
                            if if_not_exists {
                                (false, None)
                            } else {
                                return Err(SqlError::database_exists(db, Some(name.span)));
                            }
                        } else {
                            store
                                .create_database_in_tx(&mut overlay, db)
                                .map_err(SqlError::from)?;
                            (true, store.stage_commit(overlay).map_err(SqlError::from)?)
                        }
                    } else {
                        let created = cat.create_database(db, if_not_exists, Some(name.span))?;
                        (created, None)
                    }
                };
                let needs_cp = if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket_no_checkpoint(ticket)
                        .map_err(SqlError::from)?
                } else {
                    false
                };
                if created {
                    sc.bump_schema_version();
                }
                drop(schema_write);
                if needs_cp {
                    sc.try_checkpoint().map_err(SqlError::from)?;
                }
                created
            }
        };

        if created {
            self.schema_cache.invalidate();
        } else {
            self.last_warnings.push(WarningEntry {
                level: "Note",
                code: 1007,
                message: format!("Can't create database '{db}'; database exists"),
            });
        }
        Ok(QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 1,
            affected_rows: 1,
        })
    }

    fn exec_drop_database_stmt(
        &mut self,
        if_exists: bool,
        name: &Ident<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let db = name.name.as_ref();
        validate_database_name(db, Some(name.span))?;
        if is_reserved_database_name(db) {
            return Err(SqlError::db_access_denied(
                self.config.current_user.as_deref().unwrap_or("root"),
                &self.config.current_host,
                db,
                Some(name.span),
            ));
        }
        // MySQL 8.4 parity: DDL implicitly commits any active transaction first.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        let (dropped_db, dropped_count) = match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    let Some(canonical_db) =
                        resolve_database_in_set(&overlay.staged_databases, db).map(str::to_owned)
                    else {
                        if if_exists {
                            self.last_warnings.push(WarningEntry {
                                level: "Note",
                                code: 1008,
                                message: format!(
                                    "Can't drop database '{db}'; database doesn't exist"
                                ),
                            });
                            return Ok(QueryOutput::Exec {
                                matched_rows: 0,
                                changed_rows: 0,
                                affected_rows: 0,
                            });
                        }
                        return Err(SqlError::cant_drop_database(db, Some(name.span)));
                    };
                    let eff_default = overlay
                        .staged_default_db
                        .as_deref()
                        .unwrap_or(DEFAULT_DATABASE)
                        .to_owned();
                    validate_drop_database_fk_safety(
                        &canonical_db,
                        &eff_default,
                        overlay
                            .staged_entries
                            .iter()
                            .map(|(k, e)| (k.as_str(), &e.schema)),
                    )?;
                    let dropped_tids = store
                        .drop_database_in_tx(&mut overlay, &canonical_db)
                        .map_err(SqlError::from)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                    if let Err(err) = store.reclaim_all_pending_drops() {
                        let sql_err = SqlError::from(err);
                        self.last_warnings.push(WarningEntry {
                            level: "Warning",
                            code: sql_err.errno,
                            message: format!(
                                "Deferred page reclamation paused after committed DROP DATABASE: {}",
                                sql_err.message
                            ),
                        });
                    }
                    (Some(canonical_db), dropped_tids.len() as u64)
                } else {
                    let (dropped_db, tids) =
                        cat.drop_database_in_memory(db, if_exists, Some(name.span))?;
                    (dropped_db, tids.len() as u64)
                }
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let (dropped_db, dropped_tids, maybe_ticket) = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        if let Some(canonical_db) =
                            resolve_database_in_set(&overlay.staged_databases, db)
                                .map(str::to_owned)
                        {
                            let eff_default = overlay
                                .staged_default_db
                                .as_deref()
                                .unwrap_or(DEFAULT_DATABASE)
                                .to_owned();
                            validate_drop_database_fk_safety(
                                &canonical_db,
                                &eff_default,
                                overlay
                                    .staged_entries
                                    .iter()
                                    .map(|(k, e)| (k.as_str(), &e.schema)),
                            )?;
                            let tids = store
                                .drop_database_in_tx(&mut overlay, &canonical_db)
                                .map_err(SqlError::from)?;
                            let ticket = store.stage_commit(overlay).map_err(SqlError::from)?;
                            (Some(canonical_db), tids, ticket)
                        } else if if_exists {
                            (None, Vec::new(), None)
                        } else {
                            return Err(SqlError::cant_drop_database(db, Some(name.span)));
                        }
                    } else {
                        let (dropped_db, tids) =
                            cat.drop_database_in_memory(db, if_exists, Some(name.span))?;
                        (dropped_db, tids, None)
                    }
                };
                let needs_cp = if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket_no_checkpoint(ticket)
                        .map_err(SqlError::from)?
                } else {
                    false
                };
                let dropped_count = dropped_tids.len() as u64;
                if dropped_db.is_some() {
                    for tid in dropped_tids {
                        sc.remove_auto_inc(tid);
                        sc.mvcc().remove_table_metadata(tid);
                    }
                    sc.bump_schema_version();
                }
                drop(schema_write);
                if needs_cp {
                    sc.try_checkpoint().map_err(SqlError::from)?;
                }
                if dropped_db.is_some()
                    && let Err(err) = drain_shared_pending_drops(&sc)
                {
                    self.last_warnings.push(WarningEntry {
                        level: "Warning",
                        code: err.errno,
                        message: format!(
                            "Deferred page reclamation paused after committed DROP DATABASE: {}",
                            err.message
                        ),
                    });
                }
                (dropped_db, dropped_count)
            }
        };

        if let Some(ref dropped_name) = dropped_db {
            self.schema_cache.invalidate();
            if self
                .config
                .database
                .as_deref()
                .is_some_and(|cur| cur.eq_ignore_ascii_case(dropped_name))
            {
                self.config.database = None;
            }
        } else {
            self.last_warnings.push(WarningEntry {
                level: "Note",
                code: 1008,
                message: format!("Can't drop database '{db}'; database doesn't exist"),
            });
        }
        Ok(QueryOutput::Exec {
            matched_rows: dropped_count,
            changed_rows: dropped_count,
            affected_rows: dropped_count,
        })
    }

    fn exec_query_stmt(
        &mut self,
        query: QueryRef<'_, '_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let mut table_refs = Vec::new();
        query.collect_table_refs(&mut table_refs);
        let has_tables = !table_refs.is_empty();
        let needs_info_schema = self.query_needs_info_schema(query);
        let is_explain = query.is_explain();

        // Stage 7: carry cancel_flag & deadline into EvalCtx.
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
        };
        let user_filter = UserTableFilter {
            account_store: self.account_store.as_ref(),
            user: self.config.current_user.as_deref(),
            host: self.config.current_host.as_str(),
        };
        let run = |qs: &mut QueryStore<'_>| -> Result<QueryOutput, SqlError> {
            match query {
                QueryRef::Select(s) => execute_select(qs, s, ctx, params),
                QueryRef::Union(u) => execute_union(qs, u, ctx, params),
                QueryRef::Body(body) => execute_query_body(qs, body, ctx, params),
                QueryRef::Explain(body) => execute_explain(qs, body, ctx, params),
            }
        };

        if !has_tables {
            // Table-less expression/sysvar query (`SELECT 1`, `SELECT @@version`, `SELECT DATABASE()`): zero locks!
            let empty = BTreeMap::new();
            let empty_dbs = BTreeSet::new();
            let mut qs = QueryStore::InMemory {
                tables: &empty,
                views: None,
                databases: &empty_dbs,
                default_db: None,
                snapshot: None,
                virtual_tables: None,
            };
            return run(&mut qs);
        }

        // SharedCatalog path: non-locking consistent MVCC ReadView snapshot + TxWriteBuffer overlay!
        if let CatalogBackend::Shared(sc) = &self.catalog {
            let sc = sc.clone();

            // If autocommit=0 and no active tx yet, start an implicit transaction on first read
            // (MySQL 8.4 parity for consistent reads under autocommit=0).
            if self.active_tx.is_none() && !self.autocommit && !is_explain {
                self.active_tx = Some(ActiveTx::concurrent(&sc));
            }

            if let Some(ActiveTx {
                state: ActiveTxState::Concurrent(tx),
                ..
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
                return with_catalog_query_store(
                    &mut cat,
                    Some(snap_ctx),
                    needs_info_schema,
                    Some(user_filter),
                    Some(ctx),
                    run,
                );
            }

            // Autocommit SELECT / UNION / EXPLAIN on SharedCatalog: statement-scoped SchemaLock::read + ReadView!
            let _schema_guard = sc.schema_lock().read();
            let stmt_rv = sc.mvcc().register_snapshot();
            let snap_ctx = SnapshotReadCtx {
                mvcc: sc.mvcc(),
                snap_seq: stmt_rv.snap_seq(),
                write_buf: None,
            };
            let mut cat = sc.lock();
            return with_catalog_query_store(
                &mut cat,
                Some(snap_ctx),
                needs_info_schema,
                Some(user_filter),
                Some(ctx),
                run,
            );
        }

        // Owned single-session catalog path (Stage 1-5 single-owner CLI / FaultDisk tests).
        match self.active_tx.as_ref().map(|t| &t.state) {
            Some(ActiveTxState::InMemory { tables, .. }) => {
                let CatalogBackend::Owned(cat) = &self.catalog else {
                    unreachable!();
                };
                let (_, views, dbs_set, default_db) =
                    cat.in_memory_all_parts().expect("in-memory catalog");
                let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                let vtables = if needs_info_schema {
                    let mut dbs: Vec<String> = dbs_set.iter().cloned().collect();
                    user_filter.filter_databases(&mut dbs);
                    let mut infos = collect_in_memory_table_infos(tables, eff_default);
                    user_filter.filter_infos(&mut infos);
                    let v_infos = collect_in_memory_view_infos(
                        tables,
                        Some(views),
                        dbs_set,
                        default_db,
                        ctx,
                        Some(user_filter),
                    );
                    Some(build_information_schema_tables(&dbs, &infos, &v_infos))
                } else {
                    None
                };
                let mut qs = QueryStore::InMemory {
                    tables,
                    views: Some(views),
                    databases: dbs_set,
                    default_db,
                    snapshot: None,
                    virtual_tables: vtables.as_ref(),
                };
                run(&mut qs)
            }
            Some(ActiveTxState::Persistent { overlay }) => {
                let CatalogBackend::Owned(cat) = &mut self.catalog else {
                    unreachable!();
                };
                let store = cat.persistent_store_mut().expect("persistent catalog");
                let vtables = if needs_info_schema {
                    let mut dbs: Vec<String> = overlay.staged_databases.iter().cloned().collect();
                    user_filter.filter_databases(&mut dbs);
                    let mut infos = collect_persistent_table_infos(store, Some(overlay))?;
                    user_filter.filter_infos(&mut infos);
                    let v_infos =
                        collect_persistent_view_infos(store, Some(overlay), ctx, Some(user_filter));
                    Some(build_information_schema_tables(&dbs, &infos, &v_infos))
                } else {
                    None
                };
                let mut qs = QueryStore::Persistent {
                    store,
                    overlay: Some(overlay),
                    snapshot: None,
                    virtual_tables: vtables.as_ref(),
                };
                run(&mut qs)
            }
            _ => {
                let CatalogBackend::Owned(cat) = &mut self.catalog else {
                    unreachable!();
                };
                with_catalog_query_store(
                    cat,
                    None,
                    needs_info_schema,
                    Some(user_filter),
                    Some(ctx),
                    run,
                )
            }
        }
    }

    fn exec_create_table_stmt(
        &mut self,
        stmt: &CreateTableStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let (base_schema, all_fks) = {
            let deadline = self.compute_deadline();
            let ctx = EvalCtx {
                config: &self.config,
                autocommit: self.autocommit,
                cancel_flag: self.cancel_flag.as_deref(),
                deadline,
                last_insert_id: self.last_insert_id,
                now_utc_us: current_utc_datetime_us(),
                active_views: &[],
                string_wire_params: &[],
                dml_target_db: None,
                live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
            };
            validate_create_table_local(stmt, ctx)?
        };

        let initial_auto_inc = stmt.auto_increment_start.unwrap_or(1).max(1);
        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();

        // MySQL 8.4 parity: DDL implicitly commits any active transaction first.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                let target = resolve_qualified_table_in_set(
                    &stmt.table,
                    session_db.as_deref(),
                    cat.databases_set(),
                    cat.effective_default_db(),
                    &user,
                    &host,
                    true,
                )?;
                if cat.has_table(&target.storage_key)
                    || cat.has_view_in_db(&target.db, &base_schema.name)
                {
                    if stmt.if_not_exists {
                        return Ok(QueryOutput::Exec {
                            matched_rows: 0,
                            changed_rows: 0,
                            affected_rows: 0,
                        });
                    }
                    return Err(SqlError::duplicate_table(
                        &base_schema.name,
                        Some(stmt.table.span()),
                    ));
                }
                let schema = finalize_create_table_fks(
                    &target.db,
                    base_schema,
                    &all_fks,
                    |req_db| cat.resolve_database(req_db),
                    |parent_db, name| find_schema_case_insensitive_catalog(cat, parent_db, name),
                )?;
                cat.create_table_in_db_with_auto_inc(&target.db, schema, initial_auto_inc)?;
                Ok(QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                })
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let (created_table_id, maybe_ticket) = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let eff_default = overlay
                            .staged_default_db
                            .as_deref()
                            .unwrap_or(DEFAULT_DATABASE)
                            .to_owned();
                        let target = resolve_qualified_table_in_set(
                            &stmt.table,
                            session_db.as_deref(),
                            &overlay.staged_databases,
                            &eff_default,
                            &user,
                            &host,
                            true,
                        )?;
                        if overlay.staged_entries.contains_key(&target.storage_key)
                            || resolve_table_key_ci_in_map(
                                &overlay.staged_views,
                                &target.db,
                                &base_schema.name,
                                &eff_default,
                            )
                            .is_some()
                        {
                            if stmt.if_not_exists {
                                return Ok(QueryOutput::Exec {
                                    matched_rows: 0,
                                    changed_rows: 0,
                                    affected_rows: 0,
                                });
                            }
                            return Err(SqlError::duplicate_table(
                                &base_schema.name,
                                Some(stmt.table.span()),
                            ));
                        }
                        let dbs_snap = overlay.staged_databases.clone();
                        let schema = finalize_create_table_fks(
                            &target.db,
                            base_schema,
                            &all_fks,
                            |req_db| resolve_database_in_set(&dbs_snap, req_db).map(str::to_owned),
                            |parent_db, name| {
                                resolve_table_key_ci_in_map(
                                    &overlay.staged_entries,
                                    parent_db,
                                    name,
                                    &eff_default,
                                )
                                .and_then(|k| overlay.staged_entries.get(k))
                                .map(|e| e.schema.clone())
                            },
                        )?;
                        let tid = store
                            .create_table_keyed_with_auto_inc_in_tx(
                                &mut overlay,
                                target.storage_key,
                                schema,
                                initial_auto_inc,
                            )
                            .map_err(SqlError::from)?;
                        (tid, store.stage_commit(overlay).map_err(SqlError::from)?)
                    } else {
                        let target = resolve_qualified_table_in_set(
                            &stmt.table,
                            session_db.as_deref(),
                            cat.databases_set(),
                            cat.effective_default_db(),
                            &user,
                            &host,
                            true,
                        )?;
                        if cat.has_table(&target.storage_key)
                            || cat.has_view_in_db(&target.db, &base_schema.name)
                        {
                            if stmt.if_not_exists {
                                return Ok(QueryOutput::Exec {
                                    matched_rows: 0,
                                    changed_rows: 0,
                                    affected_rows: 0,
                                });
                            }
                            return Err(SqlError::duplicate_table(
                                &base_schema.name,
                                Some(stmt.table.span()),
                            ));
                        }
                        let schema = finalize_create_table_fks(
                            &target.db,
                            base_schema,
                            &all_fks,
                            |req_db| cat.resolve_database(req_db),
                            |parent_db, name| {
                                find_schema_case_insensitive_catalog(&cat, parent_db, name)
                            },
                        )?;
                        let tid = cat.create_table_in_db_with_auto_inc(
                            &target.db,
                            schema,
                            initial_auto_inc,
                        )?;
                        (tid, None)
                    }
                };
                if initial_auto_inc > 1 {
                    sc.observe_auto_inc(created_table_id, initial_auto_inc - 1);
                }
                sc.bump_schema_version();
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

    fn exec_drop_table_stmt(
        &mut self,
        if_exists: bool,
        tables: &[QualifiedTable<'_>],
    ) -> Result<QueryOutput, SqlError> {
        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();

        // MySQL 8.4 parity: DDL implicitly commits any active transaction first.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                for target in tables {
                    check_target_not_view(cat, target, session_db.as_deref())?;
                }
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    let eff_default = overlay
                        .staged_default_db
                        .as_deref()
                        .unwrap_or(DEFAULT_DATABASE)
                        .to_owned();
                    let all_schemas: Vec<(String, TableSchema)> = overlay
                        .staged_entries
                        .iter()
                        .map(|(k, e)| (k.clone(), e.schema.clone()))
                        .collect();
                    let to_drop = validate_drop_tables_safety(
                        if_exists,
                        tables,
                        session_db.as_deref(),
                        &overlay.staged_databases,
                        &eff_default,
                        &all_schemas,
                        &user,
                        &host,
                    )?;
                    if !to_drop.is_empty() {
                        for key in &to_drop {
                            let _ = store
                                .drop_table_in_tx(&mut overlay, key)
                                .map_err(SqlError::from)?;
                        }
                        store
                            .commit_overlay_owned(overlay)
                            .map_err(SqlError::from)?;
                        // DDL has already committed durably; never turn a retryable post-commit
                        // cleanup error into a failed DROP TABLE response.
                        if let Err(err) = store.reclaim_all_pending_drops() {
                            let sql_err = SqlError::from(err);
                            self.last_warnings.push(WarningEntry {
                                level: "Warning",
                                code: sql_err.errno,
                                message: format!(
                                    "Deferred page reclamation paused after committed DROP TABLE: {}",
                                    sql_err.message
                                ),
                            });
                        }
                    }
                } else {
                    let (mem_tables, dbs, default_db) =
                        cat.in_memory_parts_mut().expect("in-memory catalog");
                    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                    let all_schemas: Vec<(String, TableSchema)> = mem_tables
                        .iter()
                        .map(|(k, t)| (k.clone(), t.schema.clone()))
                        .collect();
                    let to_drop = validate_drop_tables_safety(
                        if_exists,
                        tables,
                        session_db.as_deref(),
                        dbs,
                        eff_default,
                        &all_schemas,
                        &user,
                        &host,
                    )?;
                    for key in &to_drop {
                        mem_tables.remove(key);
                    }
                }
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let (dropped_tids, maybe_ticket) = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    for target in tables {
                        check_target_not_view(&cat, target, session_db.as_deref())?;
                    }
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let eff_default = overlay
                            .staged_default_db
                            .as_deref()
                            .unwrap_or(DEFAULT_DATABASE)
                            .to_owned();
                        let all_schemas: Vec<(String, TableSchema)> = overlay
                            .staged_entries
                            .iter()
                            .map(|(k, e)| (k.clone(), e.schema.clone()))
                            .collect();
                        let to_drop = validate_drop_tables_safety(
                            if_exists,
                            tables,
                            session_db.as_deref(),
                            &overlay.staged_databases,
                            &eff_default,
                            &all_schemas,
                            &user,
                            &host,
                        )?;
                        if to_drop.is_empty() {
                            (Vec::new(), None)
                        } else {
                            let mut tids = Vec::with_capacity(to_drop.len());
                            for key in &to_drop {
                                let tid = store
                                    .drop_table_in_tx(&mut overlay, key)
                                    .map_err(SqlError::from)?;
                                tids.push(tid);
                            }
                            let ticket = store.stage_commit(overlay).map_err(SqlError::from)?;
                            (tids, ticket)
                        }
                    } else {
                        let (mem_tables, dbs, default_db) =
                            cat.in_memory_parts_mut().expect("in-memory catalog");
                        let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                        let all_schemas: Vec<(String, TableSchema)> = mem_tables
                            .iter()
                            .map(|(k, t)| (k.clone(), t.schema.clone()))
                            .collect();
                        let to_drop = validate_drop_tables_safety(
                            if_exists,
                            tables,
                            session_db.as_deref(),
                            dbs,
                            eff_default,
                            &all_schemas,
                            &user,
                            &host,
                        )?;
                        let mut tids = Vec::with_capacity(to_drop.len());
                        for key in &to_drop {
                            if let Some(tbl) = mem_tables.remove(key) {
                                tids.push(tbl.table_id);
                            }
                        }
                        (tids, None)
                    }
                };
                let needs_cp = if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket_no_checkpoint(ticket)
                        .map_err(SqlError::from)?
                } else {
                    false
                };
                if !dropped_tids.is_empty() {
                    for tid in dropped_tids {
                        sc.remove_auto_inc(tid);
                        sc.mvcc().remove_table_metadata(tid);
                    }
                    sc.bump_schema_version();
                }
                drop(schema_write);
                if needs_cp {
                    sc.try_checkpoint().map_err(SqlError::from)?;
                }
                if let Err(err) = drain_shared_pending_drops(&sc) {
                    self.last_warnings.push(WarningEntry {
                        level: "Warning",
                        code: err.errno,
                        message: format!(
                            "Deferred page reclamation paused after committed DROP TABLE: {}",
                            err.message
                        ),
                    });
                }
            }
        }

        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_truncate_table_stmt(
        &mut self,
        table: &QualifiedTable<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();

        // MySQL 8.4 parity: DDL implicitly commits any active transaction first.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                check_target_not_view(cat, table, session_db.as_deref())?;
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    let eff_default = overlay
                        .staged_default_db
                        .as_deref()
                        .unwrap_or(DEFAULT_DATABASE)
                        .to_owned();
                    let all_schemas: Vec<(String, TableSchema)> = overlay
                        .staged_entries
                        .iter()
                        .map(|(k, e)| (k.clone(), e.schema.clone()))
                        .collect();
                    let target_key = validate_truncate_table_safety(
                        table,
                        session_db.as_deref(),
                        &overlay.staged_databases,
                        &eff_default,
                        &all_schemas,
                        &user,
                        &host,
                    )?;
                    let _ = store
                        .truncate_table_in_tx(&mut overlay, &target_key)
                        .map_err(SqlError::from)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                    // DDL has already committed durably; keep retryable cleanup failures distinct
                    // from the committed TRUNCATE TABLE result.
                    if let Err(err) = store.reclaim_all_pending_drops() {
                        let sql_err = SqlError::from(err);
                        self.last_warnings.push(WarningEntry {
                            level: "Warning",
                            code: sql_err.errno,
                            message: format!(
                                "Deferred page reclamation paused after committed TRUNCATE TABLE: {}",
                                sql_err.message
                            ),
                        });
                    }
                } else {
                    let (mem_tables, dbs, default_db) =
                        cat.in_memory_parts_mut().expect("in-memory catalog");
                    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                    let all_schemas: Vec<(String, TableSchema)> = mem_tables
                        .iter()
                        .map(|(k, t)| (k.clone(), t.schema.clone()))
                        .collect();
                    let target_key = validate_truncate_table_safety(
                        table,
                        session_db.as_deref(),
                        dbs,
                        eff_default,
                        &all_schemas,
                        &user,
                        &host,
                    )?;
                    mem_tables
                        .get_mut(&target_key)
                        .expect("validated table")
                        .truncate();
                }
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let (table_id, maybe_ticket) = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    check_target_not_view(&cat, table, session_db.as_deref())?;
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let eff_default = overlay
                            .staged_default_db
                            .as_deref()
                            .unwrap_or(DEFAULT_DATABASE)
                            .to_owned();
                        let all_schemas: Vec<(String, TableSchema)> = overlay
                            .staged_entries
                            .iter()
                            .map(|(k, e)| (k.clone(), e.schema.clone()))
                            .collect();
                        let target_key = validate_truncate_table_safety(
                            table,
                            session_db.as_deref(),
                            &overlay.staged_databases,
                            &eff_default,
                            &all_schemas,
                            &user,
                            &host,
                        )?;
                        let tid = store
                            .truncate_table_in_tx(&mut overlay, &target_key)
                            .map_err(SqlError::from)?;
                        let ticket = store.stage_commit(overlay).map_err(SqlError::from)?;
                        (tid, ticket)
                    } else {
                        let (mem_tables, dbs, default_db) =
                            cat.in_memory_parts_mut().expect("in-memory catalog");
                        let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                        let all_schemas: Vec<(String, TableSchema)> = mem_tables
                            .iter()
                            .map(|(k, t)| (k.clone(), t.schema.clone()))
                            .collect();
                        let target_key = validate_truncate_table_safety(
                            table,
                            session_db.as_deref(),
                            dbs,
                            eff_default,
                            &all_schemas,
                            &user,
                            &host,
                        )?;
                        let tbl = mem_tables.get_mut(&target_key).expect("validated table");
                        let tid = tbl.table_id;
                        tbl.truncate();
                        (tid, None)
                    }
                };
                let needs_cp = if let Some(ticket) = maybe_ticket {
                    sc.commit_staged_ticket_no_checkpoint(ticket)
                        .map_err(SqlError::from)?
                } else {
                    false
                };
                sc.reset_auto_inc(table_id);
                sc.bump_schema_version();
                drop(schema_write);
                if needs_cp {
                    sc.try_checkpoint().map_err(SqlError::from)?;
                }
                if let Err(err) = drain_shared_pending_drops(&sc) {
                    self.last_warnings.push(WarningEntry {
                        level: "Warning",
                        code: err.errno,
                        message: format!(
                            "Deferred page reclamation paused after committed TRUNCATE TABLE: {}",
                            err.message
                        ),
                    });
                }
            }
        }

        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_create_view_stmt(
        &mut self,
        stmt: &CreateViewStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let view_name = stmt.name.table_name().to_owned();
        let col_names: Vec<String> = stmt
            .columns
            .iter()
            .map(|c| c.name.as_ref().to_owned())
            .collect();
        // Check duplicate explicit column names up front.
        for (i, c) in col_names.iter().enumerate() {
            if col_names[..i].iter().any(|p| p.eq_ignore_ascii_case(c)) {
                return Err(SqlError::duplicate_column(c, Some(stmt.columns[i].span)));
            }
        }

        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();

        // MySQL 8.4 parity: DDL implicitly commits any active transaction first.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        let deadline = self.compute_deadline();
        let needs_is = query_body_references_info_schema(&stmt.query, session_db.as_deref())
            || stmt
                .definition_sql
                .to_ascii_uppercase()
                .contains("INFORMATION_SCHEMA");
        let user_filter = UserTableFilter {
            account_store: self.account_store.as_ref(),
            user: self.config.current_user.as_deref(),
            host: self.config.current_host.as_str(),
        };

        let validate_and_build_view = |cat: &mut Catalog| -> Result<(String, ViewDef), SqlError> {
            let target = resolve_qualified_table_in_set(
                &stmt.name,
                session_db.as_deref(),
                cat.databases_set(),
                cat.effective_default_db(),
                &user,
                &host,
                true,
            )?;
            // Namespace check: cannot collide with an existing base table in target DB.
            if cat.has_table(&target.storage_key) {
                return Err(if stmt.or_replace {
                    SqlError::wrong_object_type(&view_name, "VIEW", Some(stmt.name.span()))
                } else {
                    SqlError::duplicate_table(&view_name, Some(stmt.name.span()))
                });
            }
            if !stmt.or_replace && cat.has_view_in_db(&target.db, &view_name) {
                return Err(SqlError::duplicate_table(
                    &view_name,
                    Some(stmt.name.span()),
                ));
            }
            let active_views = vec![format!(
                "{}\0{}",
                target.db.to_ascii_lowercase(),
                view_name.to_ascii_lowercase()
            )];
            let ctx = EvalCtx {
                config: &self.config,
                autocommit: self.autocommit,
                cancel_flag: self.cancel_flag.as_deref(),
                deadline,
                last_insert_id: self.last_insert_id,
                now_utc_us: current_utc_datetime_us(),
                active_views: &active_views,
                string_wire_params: &[],
                dml_target_db: None,
                live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
            };
            let (cols, frozen_sql) =
                with_catalog_query_store(cat, None, needs_is, Some(user_filter), Some(ctx), |qs| {
                    let cols = validate_query_body_and_columns(qs, &stmt.query, ctx, 0)?;
                    let frozen =
                        freeze_view_definition_wildcards(qs, stmt.definition_sql, &target.db, ctx)?;
                    Ok((cols, frozen))
                })
                .map_err(|err| {
                    if err.errno == 1210 {
                        SqlError::view_select_variable(Some(stmt.name.span()))
                    } else {
                        err
                    }
                })?;
            if !col_names.is_empty() {
                if col_names.len() != cols.len() {
                    return Err(SqlError::cte_column_count_mismatch(Some(stmt.name.span())));
                }
            } else {
                for (i, c) in cols.iter().enumerate() {
                    if cols[..i]
                        .iter()
                        .any(|p| p.name.eq_ignore_ascii_case(&c.name))
                    {
                        return Err(SqlError::duplicate_column(&c.name, Some(stmt.name.span())));
                    }
                }
            }
            Ok((
                target.db,
                ViewDef {
                    name: view_name.clone(),
                    columns: col_names.clone(),
                    definition_sql: frozen_sql,
                },
            ))
        };

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                let (target_db, view_def) = validate_and_build_view(cat)?;
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    store
                        .create_or_replace_view_in_db_in_tx(&mut overlay, &target_db, view_def)
                        .map_err(SqlError::from)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                } else {
                    cat.create_or_replace_view_in_db(&target_db, view_def)?;
                }
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let maybe_ticket = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    let (target_db, view_def) = validate_and_build_view(&mut cat)?;
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        store
                            .create_or_replace_view_in_db_in_tx(&mut overlay, &target_db, view_def)
                            .map_err(SqlError::from)?;
                        store.stage_commit(overlay).map_err(SqlError::from)?
                    } else {
                        cat.create_or_replace_view_in_db(&target_db, view_def)?;
                        None
                    }
                };
                sc.bump_schema_version();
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
            }
        }

        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_drop_view_stmt(
        &mut self,
        if_exists: bool,
        views: &[QualifiedTable<'_>],
    ) -> Result<QueryOutput, SqlError> {
        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();

        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        let validate_views = |cat: &Catalog| -> Result<Vec<(String, String)>, SqlError> {
            let mut to_drop: Vec<(String, String)> = Vec::with_capacity(views.len());
            let mut seen: HashSet<(String, String)> = HashSet::with_capacity(views.len());
            for v in views {
                let req_db = v
                    .schema_name()
                    .or(session_db.as_deref())
                    .ok_or_else(|| SqlError::no_database_selected(Some(v.span())))?;
                if is_reserved_database_name(req_db) {
                    return Err(SqlError::db_access_denied(
                        &user,
                        &host,
                        req_db,
                        Some(v.span()),
                    ));
                }
                let Some(canonical_db) = resolve_database_in_set(cat.databases_set(), req_db)
                else {
                    if if_exists {
                        continue;
                    }
                    return Err(SqlError::unknown_table_drop(
                        &format!("{req_db}.{}", v.table_name()),
                        Some(v.span()),
                    ));
                };
                let name = v.table_name();
                let storage_key =
                    encode_storage_table_key(canonical_db, name, cat.effective_default_db());
                if cat.has_table(&storage_key) {
                    return Err(SqlError::wrong_object_type(name, "VIEW", Some(v.span())));
                }
                if let Some(existing) = cat.get_view_in_db(canonical_db, name) {
                    if seen.insert((
                        canonical_db.to_ascii_lowercase(),
                        existing.name.to_ascii_lowercase(),
                    )) {
                        to_drop.push((canonical_db.to_owned(), existing.name.clone()));
                    }
                } else if !if_exists {
                    return Err(SqlError::unknown_table_drop(name, Some(v.span())));
                }
            }
            Ok(to_drop)
        };

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                let to_drop = validate_views(cat)?;
                if !to_drop.is_empty() {
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        for (db, name) in &to_drop {
                            store
                                .drop_view_in_db_in_tx(&mut overlay, db, name)
                                .map_err(SqlError::from)?;
                        }
                        store
                            .commit_overlay_owned(overlay)
                            .map_err(SqlError::from)?;
                    } else {
                        for (db, name) in &to_drop {
                            cat.drop_view_in_db(db, name)?;
                        }
                    }
                }
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let (changed, maybe_ticket) = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    let to_drop = validate_views(&cat)?;
                    if to_drop.is_empty() {
                        (false, None)
                    } else if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        for (db, name) in &to_drop {
                            store
                                .drop_view_in_db_in_tx(&mut overlay, db, name)
                                .map_err(SqlError::from)?;
                        }
                        (true, store.stage_commit(overlay).map_err(SqlError::from)?)
                    } else {
                        for (db, name) in &to_drop {
                            cat.drop_view_in_db(db, name)?;
                        }
                        (true, None)
                    }
                };
                if changed {
                    sc.bump_schema_version();
                }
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
            }
        }

        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_rename_tables_stmt(
        &mut self,
        pairs: &[(QualifiedTable<'_>, QualifiedTable<'_>)],
    ) -> Result<QueryOutput, SqlError> {
        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();

        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        let validate_pairs = |cat: &Catalog| -> Result<Vec<(String, String)>, SqlError> {
            let eff_default = cat.effective_default_db().to_owned();
            let dbs = cat.databases_set();
            let mut working_tables: Vec<String> = cat.table_names().map(str::to_owned).collect();
            let working_views: Vec<String> = cat.view_names();
            let mut resolved: Vec<(String, String)> = Vec::with_capacity(pairs.len());
            for (old_qt, new_qt) in pairs {
                let old_t = resolve_qualified_table_in_set(
                    old_qt,
                    session_db.as_deref(),
                    dbs,
                    &eff_default,
                    &user,
                    &host,
                    false,
                )?;
                let new_t = resolve_qualified_table_in_set(
                    new_qt,
                    session_db.as_deref(),
                    dbs,
                    &eff_default,
                    &user,
                    &host,
                    true,
                )?;
                let old_key = old_t.storage_key;
                let new_key = new_t.storage_key;
                let Some(pos) = working_tables.iter().position(|t| t == &old_key) else {
                    if working_views.iter().any(|v| {
                        let (vdb, vname) = split_storage_table_key(v, &eff_default);
                        vdb.eq_ignore_ascii_case(&old_t.db)
                            && vname.eq_ignore_ascii_case(old_qt.table_name())
                    }) {
                        return Err(SqlError::wrong_object_type(
                            old_qt.table_name(),
                            "BASE TABLE",
                            Some(old_qt.span()),
                        ));
                    }
                    return Err(SqlError::unknown_table(
                        old_qt.table_name(),
                        Some(old_qt.span()),
                    ));
                };
                if new_key != old_key
                    && (working_tables.iter().any(|t| {
                        if t == &old_key {
                            return false;
                        }
                        let (tdb, tname) = split_storage_table_key(t, &eff_default);
                        tdb.eq_ignore_ascii_case(&new_t.db)
                            && tname.eq_ignore_ascii_case(new_qt.table_name())
                    }) || working_views.iter().any(|v| {
                        let (vdb, vname) = split_storage_table_key(v, &eff_default);
                        vdb.eq_ignore_ascii_case(&new_t.db)
                            && vname.eq_ignore_ascii_case(new_qt.table_name())
                    }))
                {
                    return Err(SqlError::duplicate_table(
                        new_qt.table_name(),
                        Some(new_qt.span()),
                    ));
                }
                working_tables.remove(pos);
                working_tables.push(new_key.clone());
                resolved.push((old_key, new_key));
            }
            Ok(resolved)
        };

        let apply_in_memory_renames =
            |tables: &mut BTreeMap<String, Table>,
             eff_default: &str,
             resolved: &[(String, String)]| {
                for (old_key, new_key) in resolved {
                    if old_key == new_key {
                        continue;
                    }
                    let (old_db_ref, old_disp_ref) = split_storage_table_key(old_key, eff_default);
                    let old_db = old_db_ref.to_owned();
                    let old_display = old_disp_ref.to_owned();
                    let (new_db_ref, new_disp_ref) = split_storage_table_key(new_key, eff_default);
                    let new_db = new_db_ref.to_owned();
                    let new_display = new_disp_ref.to_owned();
                    let mut tbl = tables.remove(old_key).expect("validated table exists");
                    tbl.schema.name = new_display.clone();
                    for chk in &mut tbl.schema.check_constraints {
                        chk.expr_sql = rewrite_check_constraint_table(
                            &chk.expr_sql,
                            &old_display,
                            &new_display,
                        );
                    }
                    if !old_db.eq_ignore_ascii_case(&new_db) {
                        for fk in &mut tbl.schema.foreign_keys {
                            let parent_db = fk.ref_db.as_deref().unwrap_or(&old_db);
                            if parent_db.eq_ignore_ascii_case(&old_db)
                                && fk.ref_table == old_display
                            {
                                fk.ref_db = None;
                                fk.ref_table = new_display.clone();
                            } else if parent_db.eq_ignore_ascii_case(&new_db) {
                                fk.ref_db = None;
                            } else {
                                fk.ref_db = Some(parent_db.to_owned());
                            }
                        }
                    }
                    tables.insert(new_key.clone(), tbl);
                    for (child_key, t) in tables.iter_mut() {
                        if child_key == new_key && !old_db.eq_ignore_ascii_case(&new_db) {
                            continue;
                        }
                        let (child_db, _) = split_storage_table_key(child_key, eff_default);
                        for fk in &mut t.schema.foreign_keys {
                            let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
                            if parent_db.eq_ignore_ascii_case(&old_db)
                                && fk.ref_table == old_display
                            {
                                fk.ref_table = new_display.clone();
                                fk.ref_db = if new_db.eq_ignore_ascii_case(child_db) {
                                    None
                                } else {
                                    Some(new_db.clone())
                                };
                            }
                        }
                    }
                }
            };

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                let eff_default = cat.effective_default_db().to_owned();
                let resolved = validate_pairs(cat)?;
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    store
                        .rename_tables_in_tx(&mut overlay, &resolved)
                        .map_err(SqlError::from)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                } else {
                    let tables = cat.in_memory_tables_mut().expect("in-memory catalog");
                    apply_in_memory_renames(tables, &eff_default, &resolved);
                }
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let maybe_ticket = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    let eff_default = cat.effective_default_db().to_owned();
                    let resolved = validate_pairs(&cat)?;
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        store
                            .rename_tables_in_tx(&mut overlay, &resolved)
                            .map_err(SqlError::from)?;
                        store.stage_commit(overlay).map_err(SqlError::from)?
                    } else {
                        let tables = cat.in_memory_tables_mut().expect("in-memory catalog");
                        apply_in_memory_renames(tables, &eff_default, &resolved);
                        None
                    }
                };
                sc.bump_schema_version();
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
            }
        }

        Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        })
    }

    fn exec_alter_table_stmt(
        &mut self,
        stmt: &AlterTableStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        // MySQL 8.4 parity: DDL implicitly commits any active transaction first.
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
        };

        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();
        let affected = match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                check_target_not_view(cat, &stmt.table, session_db.as_deref())?;
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    let affected = exec_alter_table_persistent(store, &mut overlay, stmt, ctx)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                    affected
                } else {
                    let (tables, views, databases, default_db) =
                        cat.in_memory_all_parts_mut().expect("in-memory catalog");
                    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                    exec_alter_table_in_memory(
                        tables,
                        Some(&*views),
                        databases,
                        eff_default,
                        stmt,
                        ctx,
                    )?
                }
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let schema_write = sc.schema_lock().write();
                let (affected, auto_inc_sync, maybe_ticket) = {
                    let _cp_read = sc.checkpoint_gate().read();
                    let mut cat = sc.lock();
                    check_target_not_view(&cat, &stmt.table, session_db.as_deref())?;
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let affected = exec_alter_table_persistent(store, &mut overlay, stmt, ctx)?;
                        let eff_default = overlay
                            .staged_default_db
                            .as_deref()
                            .unwrap_or(DEFAULT_DATABASE)
                            .to_owned();
                        let target_qt = match &stmt.action {
                            AlterTableAction::RenameTable(new_qt) => new_qt,
                            _ => &stmt.table,
                        };
                        let ai_sync = resolve_qualified_table_in_set(
                            target_qt,
                            session_db.as_deref(),
                            &overlay.staged_databases,
                            &eff_default,
                            &user,
                            &host,
                            false,
                        )
                        .ok()
                        .and_then(|t| overlay.staged_entries.get(&t.storage_key))
                        .map(|e| (e.table_id, e.next_auto_inc));
                        let ticket = store.stage_commit(overlay).map_err(SqlError::from)?;
                        (affected, ai_sync, ticket)
                    } else {
                        let (tables, views, databases, default_db) =
                            cat.in_memory_all_parts_mut().expect("in-memory catalog");
                        let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                        let affected = exec_alter_table_in_memory(
                            tables,
                            Some(&*views),
                            databases,
                            eff_default,
                            stmt,
                            ctx,
                        )?;
                        let target_qt = match &stmt.action {
                            AlterTableAction::RenameTable(new_qt) => new_qt,
                            _ => &stmt.table,
                        };
                        let ai_sync = resolve_qualified_table_in_set(
                            target_qt,
                            session_db.as_deref(),
                            databases,
                            eff_default,
                            &user,
                            &host,
                            false,
                        )
                        .ok()
                        .and_then(|t| tables.get(&t.storage_key))
                        .map(|t| (t.table_id, t.next_auto_inc));
                        (affected, ai_sync, None)
                    }
                };
                if let Some((tid, next_ai)) = auto_inc_sync
                    && next_ai > 1
                {
                    sc.observe_auto_inc(tid, next_ai - 1);
                }
                sc.bump_schema_version();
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
                affected
            }
        };

        Ok(QueryOutput::Exec {
            matched_rows: affected,
            changed_rows: affected,
            affected_rows: affected,
        })
    }

    fn exec_create_index_stmt(
        &mut self,
        stmt: &CreateIndexStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();

        // Implicitly commit active tx first (MySQL DDL boundary).
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                check_target_not_view(cat, &stmt.table, session_db.as_deref())?;
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    let eff_default = overlay
                        .staged_default_db
                        .as_deref()
                        .unwrap_or(DEFAULT_DATABASE)
                        .to_owned();
                    let target = resolve_qualified_table_in_set(
                        &stmt.table,
                        session_db.as_deref(),
                        &overlay.staged_databases,
                        &eff_default,
                        &user,
                        &host,
                        false,
                    )?;
                    let index = validate_and_check_create_index_persistent(
                        store,
                        &overlay,
                        &target.storage_key,
                        stmt,
                    )?;
                    store
                        .create_index_in_tx(&mut overlay, &target.storage_key, index)
                        .map_err(SqlError::from)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                } else {
                    let (tables, dbs, default_db) =
                        cat.in_memory_parts_mut().expect("in-memory catalog");
                    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                    let target = resolve_qualified_table_in_set(
                        &stmt.table,
                        session_db.as_deref(),
                        dbs,
                        eff_default,
                        &user,
                        &host,
                        false,
                    )?;
                    exec_create_index_in_memory(tables, &target.storage_key, stmt)?;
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
                    check_target_not_view(&cat, &stmt.table, session_db.as_deref())?;
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let eff_default = overlay
                            .staged_default_db
                            .as_deref()
                            .unwrap_or(DEFAULT_DATABASE)
                            .to_owned();
                        let target = resolve_qualified_table_in_set(
                            &stmt.table,
                            session_db.as_deref(),
                            &overlay.staged_databases,
                            &eff_default,
                            &user,
                            &host,
                            false,
                        )?;
                        let index = validate_and_check_create_index_persistent(
                            store,
                            &overlay,
                            &target.storage_key,
                            stmt,
                        )?;
                        store
                            .create_index_in_tx(&mut overlay, &target.storage_key, index)
                            .map_err(SqlError::from)?;
                        store.stage_commit(overlay).map_err(SqlError::from)?
                    } else {
                        let (tables, dbs, default_db) =
                            cat.in_memory_parts_mut().expect("in-memory catalog");
                        let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                        let target = resolve_qualified_table_in_set(
                            &stmt.table,
                            session_db.as_deref(),
                            dbs,
                            eff_default,
                            &user,
                            &host,
                            false,
                        )?;
                        exec_create_index_in_memory(tables, &target.storage_key, stmt)?;
                        None
                    }
                };
                sc.bump_schema_version();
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
        let session_db = self.config.database.clone();
        let user = self
            .config
            .current_user
            .as_deref()
            .unwrap_or("root")
            .to_owned();
        let host = self.config.current_host.clone();

        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }

        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                check_target_not_view(cat, &stmt.table, session_db.as_deref())?;
                if let Some(store) = cat.persistent_store_mut() {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    let eff_default = overlay
                        .staged_default_db
                        .as_deref()
                        .unwrap_or(DEFAULT_DATABASE)
                        .to_owned();
                    let target = resolve_qualified_table_in_set(
                        &stmt.table,
                        session_db.as_deref(),
                        &overlay.staged_databases,
                        &eff_default,
                        &user,
                        &host,
                        false,
                    )?;
                    let idx_pos = validate_drop_index_pos(
                        overlay
                            .staged_entries
                            .get(&target.storage_key)
                            .map(|e| &e.schema),
                        stmt,
                    )?;
                    store
                        .drop_index_in_tx(&mut overlay, &target.storage_key, idx_pos)
                        .map_err(SqlError::from)?;
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                } else {
                    let (tables, dbs, default_db) =
                        cat.in_memory_parts_mut().expect("in-memory catalog");
                    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                    let target = resolve_qualified_table_in_set(
                        &stmt.table,
                        session_db.as_deref(),
                        dbs,
                        eff_default,
                        &user,
                        &host,
                        false,
                    )?;
                    let idx_pos = validate_drop_index_pos(
                        tables.get(&target.storage_key).map(|t| &t.schema),
                        stmt,
                    )?;
                    tables
                        .get_mut(&target.storage_key)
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
                    check_target_not_view(&cat, &stmt.table, session_db.as_deref())?;
                    if let Some(store) = cat.persistent_store_mut() {
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let eff_default = overlay
                            .staged_default_db
                            .as_deref()
                            .unwrap_or(DEFAULT_DATABASE)
                            .to_owned();
                        let target = resolve_qualified_table_in_set(
                            &stmt.table,
                            session_db.as_deref(),
                            &overlay.staged_databases,
                            &eff_default,
                            &user,
                            &host,
                            false,
                        )?;
                        let idx_pos = validate_drop_index_pos(
                            overlay
                                .staged_entries
                                .get(&target.storage_key)
                                .map(|e| &e.schema),
                            stmt,
                        )?;
                        store
                            .drop_index_in_tx(&mut overlay, &target.storage_key, idx_pos)
                            .map_err(SqlError::from)?;
                        store.stage_commit(overlay).map_err(SqlError::from)?
                    } else {
                        let (tables, dbs, default_db) =
                            cat.in_memory_parts_mut().expect("in-memory catalog");
                        let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                        let target = resolve_qualified_table_in_set(
                            &stmt.table,
                            session_db.as_deref(),
                            dbs,
                            eff_default,
                            &user,
                            &host,
                            false,
                        )?;
                        let idx_pos = validate_drop_index_pos(
                            tables.get(&target.storage_key).map(|t| &t.schema),
                            stmt,
                        )?;
                        tables
                            .get_mut(&target.storage_key)
                            .expect("validated table")
                            .drop_index(idx_pos);
                        None
                    }
                };
                sc.bump_schema_version();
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
        let acct = self.account_store.clone();
        let cur_user = self.config.current_user.clone();
        let cur_host = self.config.current_host.clone();
        let uf = UserTableFilter {
            account_store: acct.as_ref(),
            user: cur_user.as_deref(),
            host: cur_host.as_str(),
        };

        let outcome = if matches!(self.catalog, CatalogBackend::Shared(_)) {
            self.exec_shared_dml(|tx, sc, schema_cache, ctx| {
                exec_insert_concurrent(
                    tx,
                    sc,
                    schema_cache,
                    ctx,
                    strict_mode,
                    stmt,
                    params,
                    Some(uf),
                )
            })?
        } else if self.active_tx.is_none() && self.autocommit {
            self.exec_autocommit_dml_owned(
                |tables, views, databases, default_db, ctx| {
                    exec_insert_in_memory(
                        tables,
                        views,
                        databases,
                        default_db,
                        ctx,
                        strict_mode,
                        stmt,
                        params,
                        Some(uf),
                    )
                },
                |store, overlay, ctx| {
                    exec_insert_persistent(store, overlay, ctx, strict_mode, stmt, params, Some(uf))
                },
            )?
        } else {
            self.exec_tx_dml_owned(
                |tables, views, databases, default_db, ctx| {
                    exec_insert_in_memory(
                        tables,
                        views,
                        databases,
                        default_db,
                        ctx,
                        strict_mode,
                        stmt,
                        params,
                        Some(uf),
                    )
                },
                |store, overlay, ctx| {
                    exec_insert_persistent(store, overlay, ctx, strict_mode, stmt, params, Some(uf))
                },
            )?
        };

        if let Some(first_id) = outcome.ids.first_auto_id {
            self.last_insert_id = first_id;
        }
        self.last_ok_insert_id = outcome.ids.ok_insert_id;
        self.last_warnings.extend(outcome.warnings);
        Ok(outcome.output)
    }

    fn exec_update_stmt(
        &mut self,
        stmt: &UpdateStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let acct = self.account_store.clone();
        let cur_user = self.config.current_user.clone();
        let cur_host = self.config.current_host.clone();
        let make_filter = || UserTableFilter {
            account_store: acct.as_ref(),
            user: cur_user.as_deref(),
            host: cur_host.as_str(),
        };
        if matches!(self.catalog, CatalogBackend::Shared(_)) {
            if self.active_tx.is_none()
                && self.autocommit
                && let Some(out) = self.try_exec_autocommit_point_update_fused(stmt, params)?
            {
                return Ok(out);
            }
            let uf = make_filter();
            return self.exec_shared_dml(|tx, sc, schema_cache, ctx| {
                exec_update_concurrent(tx, sc, schema_cache, ctx, stmt, params, Some(uf))
            });
        }

        let uf = make_filter();
        if self.active_tx.is_none() && self.autocommit {
            return self.exec_autocommit_dml_owned(
                |tables, views, databases, default_db, ctx| {
                    exec_update_in_memory(
                        tables,
                        views,
                        databases,
                        default_db,
                        ctx,
                        stmt,
                        params,
                        Some(uf),
                    )
                },
                |store, overlay, ctx| {
                    exec_update_persistent(store, overlay, ctx, stmt, params, Some(uf))
                },
            );
        }

        self.exec_tx_dml_owned(
            |tables, views, databases, default_db, ctx| {
                exec_update_in_memory(
                    tables,
                    views,
                    databases,
                    default_db,
                    ctx,
                    stmt,
                    params,
                    Some(uf),
                )
            },
            |store, overlay, ctx| {
                exec_update_persistent(store, overlay, ctx, stmt, params, Some(uf))
            },
        )
    }

    fn exec_delete_stmt(
        &mut self,
        stmt: &DeleteStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let acct = self.account_store.clone();
        let cur_user = self.config.current_user.clone();
        let cur_host = self.config.current_host.clone();
        let uf = UserTableFilter {
            account_store: acct.as_ref(),
            user: cur_user.as_deref(),
            host: cur_host.as_str(),
        };
        if matches!(self.catalog, CatalogBackend::Shared(_)) {
            return self.exec_shared_dml(|tx, sc, schema_cache, ctx| {
                exec_delete_concurrent(tx, sc, schema_cache, ctx, stmt, params, Some(uf))
            });
        }

        if self.active_tx.is_none() && self.autocommit {
            return self.exec_autocommit_dml_owned(
                |tables, views, databases, default_db, ctx| {
                    exec_delete_in_memory(
                        tables,
                        views,
                        databases,
                        default_db,
                        ctx,
                        stmt,
                        params,
                        Some(uf),
                    )
                },
                |store, overlay, ctx| {
                    exec_delete_persistent(store, overlay, ctx, stmt, params, Some(uf))
                },
            );
        }

        self.exec_tx_dml_owned(
            |tables, views, databases, default_db, ctx| {
                exec_delete_in_memory(
                    tables,
                    views,
                    databases,
                    default_db,
                    ctx,
                    stmt,
                    params,
                    Some(uf),
                )
            },
            |store, overlay, ctx| {
                exec_delete_persistent(store, overlay, ctx, stmt, params, Some(uf))
            },
        )
    }

    /// Fused single-L2-lock fast path for autocommit point-PK `UPDATE` on persistent `SharedCatalog`
    /// when no PK, UNIQUE, FK, or AUTO_INCREMENT columns are modified.
    ///
    /// Eliminates one L2 mutex acquisition, one redundant B+ tree PK lookup, and `TxWriteBuffer`
    /// allocation per autocommit update while strictly preserving `L0 -> L1 -> L1.5 -> L2 -> L2.5/L3`
    /// lock order and Early Lock Release (ELR) before WAL `sync_data()`.
    fn try_exec_autocommit_point_update_fused(
        &mut self,
        stmt: &UpdateStmt<'_>,
        params: &[Value],
    ) -> Result<Option<QueryOutput>, SqlError> {
        struct WriterSlotGuard(Arc<WalCoordinator>);
        impl Drop for WriterSlotGuard {
            fn drop(&mut self) {
                self.0.dec_active_tx_writers();
            }
        }

        if !stmt.order_by.is_empty() || stmt.limit.is_some() {
            return Ok(None);
        }
        let CatalogBackend::Shared(sc_ref) = &self.catalog else {
            return Ok(None);
        };
        let Some(wal) = sc_ref.wal_coordinator().cloned() else {
            return Ok(None);
        };
        let sc = sc_ref.clone();
        let schema_guard = sc.schema_lock().read();

        let meta = self
            .schema_cache
            .get_or_load(&sc, &stmt.table, &self.config)?;
        let Some(pk_col) = meta.schema.pk_index else {
            return Ok(None);
        };
        if !meta.schema.foreign_keys.is_empty()
            || meta.has_referencing_fks
            || !meta.schema.check_constraints.is_empty()
        {
            return Ok(None);
        }

        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: Some(meta.db_name.as_str()),
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
        };

        let mut target_cols = Vec::with_capacity(stmt.assignments.len());
        for assign in &stmt.assignments {
            let (idx, _) = meta
                .schema
                .find_column(assign.column.name.as_ref())
                .ok_or_else(|| {
                    SqlError::unknown_column(
                        assign.column.name.as_ref(),
                        "field list",
                        Some(assign.column.span),
                    )
                })?;
            if idx == pk_col || meta.schema.columns[idx].auto_increment {
                return Ok(None);
            }
            if meta
                .schema
                .indexes
                .iter()
                .any(|ix| ix.unique && ix.columns.contains(&idx))
            {
                return Ok(None);
            }
            validate_single_table_expr(
                &assign.value,
                Some(&meta.schema),
                ctx,
                params,
                "field list",
            )?;
            target_cols.push(idx);
        }
        let Some(ref w) = stmt.where_clause else {
            return Ok(None);
        };
        if expr_has_subquery(w) {
            return Ok(None);
        }
        validate_single_table_expr(w, Some(&meta.schema), ctx, params, "where clause")?;
        let Some(opt_pk) = try_extract_dml_point_pk(w, &meta.schema, ctx, params)? else {
            return Ok(None);
        };
        let Some(raw_pk) = opt_pk else {
            return Ok(Some(QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0,
            }));
        };

        let tx_id = sc.lock_mgr().alloc_tx_id();
        let mut lock_token = TxLockToken::new(tx_id, Arc::clone(sc.lock_mgr()));
        let lock_timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
        sc.lock_mgr().acquire(
            tx_id,
            LockKey::PrimaryRow {
                table_id: meta.table_id,
                key: raw_pk.clone(),
            },
            lock_timeout,
        )?;
        wal.inc_active_tx_writers();
        let writer_guard = WriterSlotGuard(wal);

        let (output, maybe_ticket) = {
            let _cp_read = sc.checkpoint_gate().read();
            let mut cat = sc.lock();
            let store = cat
                .persistent_store_mut()
                .expect("wal implies persistent catalog");
            match store
                .get_latest_keyed_row_by_pk(&meta.storage_key, &raw_pk)
                .map_err(SqlError::from)?
            {
                None => (
                    QueryOutput::Exec {
                        matched_rows: 0,
                        changed_rows: 0,
                        affected_rows: 0,
                    },
                    None,
                ),
                Some((primary_key, old_row)) => {
                    let mut new_row = old_row.clone();
                    for (&col_idx, assign) in target_cols.iter().zip(stmt.assignments.iter()) {
                        let eval_val = eval_single_table_expr(
                            &assign.value,
                            Some(&meta.schema),
                            Some(old_row.as_slice()),
                            ctx,
                            params,
                            "field list",
                        )?;
                        new_row[col_idx] = coerce_for_column(
                            eval_val,
                            &meta.schema.columns[col_idx],
                            1,
                            ctx.config.strict_mode,
                        )?;
                    }
                    let changed = new_row != old_row;
                    let affected_rows = if ctx.config.found_rows {
                        1
                    } else {
                        u64::from(changed)
                    };
                    let out = QueryOutput::Exec {
                        matched_rows: 1,
                        changed_rows: u64::from(changed),
                        affected_rows,
                    };
                    if !changed {
                        (out, None)
                    } else {
                        let dummy_rid =
                            (meta.layout_mode == TableLayoutMode::RowId).then_some(1u64);
                        for idx in &meta.schema.indexes {
                            build_secondary_index_key(
                                meta.layout_mode,
                                &meta.schema,
                                &idx.columns,
                                &new_row,
                                dummy_rid,
                            )
                            .map_err(SqlError::from)?;
                        }
                        let approx_bytes = raw_pk.len() + old_row.len() * 32 + 64;
                        sc.mvcc()
                            .check_undo_budget(approx_bytes)
                            .map_err(SqlError::from)?;
                        let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                        let before_image = BeforeImage {
                            table_id: meta.table_id,
                            key: raw_pk,
                            prev_row: Some(old_row.clone()),
                        };
                        store
                            .apply_row_updates_in_tx(
                                &mut overlay,
                                &meta.storage_key,
                                vec![RowUpdateOp {
                                    old_primary_key: primary_key,
                                    old_row,
                                    new_row,
                                    changed: true,
                                }],
                            )
                            .map_err(SqlError::from)?;
                        let ticket = store.stage_commit(overlay).map_err(SqlError::from)?;
                        if let Some(ref t) = ticket {
                            sc.mvcc().stage_commit(t.commit_lsn, vec![before_image]);
                        }
                        (out, ticket)
                    }
                }
            }
        }; // L2 and L1.5 released!

        // Early Lock Release (ELR): release row lock & writer slot BEFORE WAL `sync_data()`.
        lock_token.release_now();
        drop(writer_guard);

        let needs_cp = if let Some(ticket) = maybe_ticket {
            sc.commit_staged_ticket_no_checkpoint(ticket)
                .map_err(SqlError::from)?
        } else {
            false
        };
        drop(schema_guard);
        if needs_cp {
            sc.try_checkpoint().map_err(SqlError::from)?;
        }
        Ok(Some(output))
    }

    fn exec_shared_dml<R, F>(&mut self, f: F) -> Result<R, SqlError>
    where
        F: FnOnce(
            &mut ConcurrentTx,
            &SharedCatalog,
            &mut SessionSchemaCache,
            EvalCtx<'_>,
        ) -> Result<R, SqlError>,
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
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
        };

        // Single-statement autocommit transaction on SharedCatalog: lock rows -> buffer -> commit + ELR!
        if self.active_tx.is_none() && self.autocommit {
            let mut tx = ConcurrentTx::new_autocommit(&sc);
            tx.ensure_schema_read(&sc);
            tx.mark_writer();
            tx.write_buf.begin_statement();
            let output = match f(&mut tx, &sc, &mut self.schema_cache, ctx) {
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
                ..
            }) = self.active_tx.as_mut()
            else {
                unreachable!("SharedCatalog active_tx is always Concurrent");
            };
            tx.ensure_schema_read(&sc);
            tx.mark_writer();
            tx.write_buf.begin_statement();
            match f(tx, &sc, &mut self.schema_cache, ctx) {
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

    fn exec_autocommit_dml_owned<R, FMem, FPers>(
        &mut self,
        f_mem: FMem,
        f_pers: FPers,
    ) -> Result<R, SqlError>
    where
        FMem: FnOnce(
            &mut BTreeMap<String, Table>,
            Option<&BTreeMap<String, ViewDef>>,
            &BTreeSet<String>,
            Option<&str>,
            EvalCtx<'_>,
        ) -> Result<R, SqlError>,
        FPers: FnOnce(&mut PersistentStore, &mut TxOverlay, EvalCtx<'_>) -> Result<R, SqlError>,
    {
        // Stage 7:
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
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
            let (tables, views, databases, default_db) =
                cat.in_memory_all_parts_mut().expect("in-memory catalog");
            f_mem(tables, Some(&*views), databases, default_db, ctx)
        }
    }

    fn exec_tx_dml_owned<R, FMem, FPers>(
        &mut self,
        f_mem: FMem,
        f_pers: FPers,
    ) -> Result<R, SqlError>
    where
        FMem: FnOnce(
            &mut BTreeMap<String, Table>,
            Option<&BTreeMap<String, ViewDef>>,
            &BTreeSet<String>,
            Option<&str>,
            EvalCtx<'_>,
        ) -> Result<R, SqlError>,
        FPers: FnOnce(&mut PersistentStore, &mut TxOverlay, EvalCtx<'_>) -> Result<R, SqlError>,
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
            last_insert_id: self.last_insert_id,
            now_utc_us: current_utc_datetime_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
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
                let CatalogBackend::Owned(cat) = &self.catalog else {
                    unreachable!();
                };
                let (_, views, databases, default_db) =
                    cat.in_memory_all_parts().expect("in-memory catalog");
                let backup = tables.clone();
                match f_mem(tables, Some(views), databases, default_db, ctx) {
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

        if res.is_err()
            && let Some(tx) = self.active_tx.as_mut()
            && tx.savepoints.is_empty()
        {
            let should_downgrade = match &tx.state {
                ActiveTxState::Persistent { overlay } => overlay.is_clean(),
                ActiveTxState::InMemory { has_writes, .. } => !*has_writes,
                _ => false,
            };
            if should_downgrade {
                tx.state = ActiveTxState::ReadOnly;
            }
        }
        res
    }
}

// ============================================================================
// Virtual INFORMATION_SCHEMA Synthesizer & ORM Introspection Metadata Helpers
// ============================================================================

#[derive(Clone, Copy)]
struct UserTableFilter<'a> {
    account_store: Option<&'a AccountStore>,
    user: Option<&'a str>,
    host: &'a str,
}

impl UserTableFilter<'_> {
    fn filter_databases(self, dbs: &mut Vec<String>) {
        if let (Some(store), Some(user)) = (self.account_store, self.user) {
            dbs.retain(|db| store.has_any_database_privilege(user, self.host, db));
        }
    }

    fn filter_infos(self, infos: &mut Vec<(String, TableSchema, u64, u64)>) {
        if let (Some(store), Some(user)) = (self.account_store, self.user) {
            infos.retain(|(db_name, schema, _, _)| {
                store.has_any_table_privilege(user, self.host, db_name, &schema.name)
            });
        }
    }
    fn filter_views(self, views: &mut Vec<(String, ViewDef)>) {
        if let (Some(store), Some(user)) = (self.account_store, self.user) {
            views.retain(|(vdb, v)| store.has_any_table_privilege(user, self.host, vdb, &v.name));
        }
    }
}

fn check_target_not_view(
    cat: &Catalog,
    target: &QualifiedTable<'_>,
    session_db: Option<&str>,
) -> Result<(), SqlError> {
    let Some(req_db) = target.schema_name().or(session_db) else {
        return Ok(());
    };
    if is_reserved_database_name(req_db) {
        return Ok(());
    }
    let Some(canonical_db) = cat.resolve_database(req_db) else {
        return Ok(());
    };
    let key = encode_storage_table_key(
        &canonical_db,
        target.table_name(),
        cat.effective_default_db(),
    );
    if !cat.has_table(&key) && cat.has_view_in_db(&canonical_db, target.table_name()) {
        return Err(SqlError::wrong_object_type(
            target.table_name(),
            "BASE TABLE",
            Some(target.span()),
        ));
    }
    Ok(())
}

fn collect_in_memory_table_infos(
    tables: &BTreeMap<String, Table>,
    eff_default: &str,
) -> Vec<(String, TableSchema, u64, u64)> {
    tables
        .iter()
        .map(|(k, t)| {
            let (db, _) = split_storage_table_key(k, eff_default);
            (
                db.to_owned(),
                t.schema.clone(),
                t.row_count() as u64,
                t.next_auto_inc,
            )
        })
        .collect()
}

fn collect_in_memory_view_infos(
    tables: &BTreeMap<String, Table>,
    views: Option<&BTreeMap<String, ViewDef>>,
    databases: &BTreeSet<String>,
    default_db: Option<&str>,
    ctx: EvalCtx<'_>,
    user_filter: Option<UserTableFilter<'_>>,
) -> Vec<(String, ViewDef, Option<Vec<ColumnMeta>>)> {
    let Some(vs) = views else {
        return Vec::new();
    };
    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
    let mut list: Vec<(String, ViewDef)> = vs
        .iter()
        .map(|(k, v)| {
            (
                split_storage_table_key(k, eff_default).0.to_owned(),
                v.clone(),
            )
        })
        .collect();
    if let Some(filter) = user_filter {
        filter.filter_views(&mut list);
    }
    let qs = QueryStore::InMemory {
        tables,
        views: Some(vs),
        databases,
        default_db,
        snapshot: None,
        virtual_tables: None,
    };
    list.into_iter()
        .map(|(vdb, v)| {
            let cols = infer_view_columns(&qs, &vdb, &v, ctx).ok();
            (vdb, v, cols)
        })
        .collect()
}

fn collect_persistent_view_infos(
    store: &mut PersistentStore,
    overlay: Option<&TxOverlay>,
    ctx: EvalCtx<'_>,
    user_filter: Option<UserTableFilter<'_>>,
) -> Vec<(String, ViewDef, Option<Vec<ColumnMeta>>)> {
    let eff_default = store.effective_default_db_in_tx(overlay).to_owned();
    let mut list: Vec<(String, ViewDef)> = match overlay {
        Some(ov) => ov
            .staged_views
            .iter()
            .map(|(k, v)| {
                (
                    split_storage_table_key(k, &eff_default).0.to_owned(),
                    v.clone(),
                )
            })
            .collect(),
        None => store
            .views()
            .iter()
            .map(|(k, v)| {
                (
                    split_storage_table_key(k, &eff_default).0.to_owned(),
                    v.clone(),
                )
            })
            .collect(),
    };
    if let Some(filter) = user_filter {
        filter.filter_views(&mut list);
    }
    let qs = QueryStore::Persistent {
        store,
        overlay,
        snapshot: None,
        virtual_tables: None,
    };
    list.into_iter()
        .map(|(vdb, v)| {
            let cols = infer_view_columns(&qs, &vdb, &v, ctx).ok();
            (vdb, v, cols)
        })
        .collect()
}

fn collect_persistent_table_infos(
    store: &mut PersistentStore,
    overlay: Option<&TxOverlay>,
) -> Result<Vec<(String, TableSchema, u64, u64)>, SqlError> {
    let eff_default = store.effective_default_db_in_tx(overlay).to_owned();
    let entries: Vec<(String, String, TableSchema, u64)> = match overlay {
        Some(ov) => ov
            .staged_entries
            .iter()
            .map(|(k, e)| {
                let (db, _) = split_storage_table_key(k, &eff_default);
                (k.clone(), db.to_owned(), e.schema.clone(), e.next_auto_inc)
            })
            .collect(),
        None => store
            .table_names()
            .filter_map(|k| store.get_entry(k).map(|e| (k.to_owned(), e)))
            .map(|(k, e)| {
                let (db, _) = split_storage_table_key(&k, &eff_default);
                let db_owned = db.to_owned();
                (k, db_owned, e.schema.clone(), e.next_auto_inc)
            })
            .collect(),
    };
    let mut infos = Vec::with_capacity(entries.len());
    for (storage_key, db_name, schema, next_auto_inc) in entries {
        let row_count = store
            .table_entry_count_in_tx(overlay, &storage_key)
            .map_err(SqlError::from)?;
        infos.push((db_name, schema, row_count, next_auto_inc));
    }
    Ok(infos)
}

fn with_catalog_query_store<R>(
    cat: &mut Catalog,
    snapshot: Option<SnapshotReadCtx<'_>>,
    needs_info_schema: bool,
    user_filter: Option<UserTableFilter<'_>>,
    eval_ctx: Option<EvalCtx<'_>>,
    f: impl FnOnce(&mut QueryStore<'_>) -> Result<R, SqlError>,
) -> Result<R, SqlError> {
    if let Some(store) = cat.persistent_store_mut() {
        let vtables = if needs_info_schema {
            let mut dbs: Vec<String> = store.databases_set().iter().cloned().collect();
            let mut infos = collect_persistent_table_infos(store, None)?;
            if let Some(filter) = user_filter {
                filter.filter_databases(&mut dbs);
                filter.filter_infos(&mut infos);
            }
            let v_infos = match eval_ctx {
                Some(ctx) => collect_persistent_view_infos(store, None, ctx, user_filter),
                None => {
                    let eff_default = store.effective_default_db().to_owned();
                    let mut vs: Vec<(String, ViewDef)> = store
                        .views()
                        .iter()
                        .map(|(k, v)| {
                            (
                                split_storage_table_key(k, &eff_default).0.to_owned(),
                                v.clone(),
                            )
                        })
                        .collect();
                    if let Some(filter) = user_filter {
                        filter.filter_views(&mut vs);
                    }
                    vs.into_iter().map(|(vdb, v)| (vdb, v, None)).collect()
                }
            };
            Some(build_information_schema_tables(&dbs, &infos, &v_infos))
        } else {
            None
        };
        let mut qs = QueryStore::Persistent {
            store,
            overlay: None,
            snapshot,
            virtual_tables: vtables.as_ref(),
        };
        f(&mut qs)
    } else {
        let (tables, views, dbs_set, default_db) =
            cat.in_memory_all_parts().expect("in-memory catalog");
        let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
        let vtables = if needs_info_schema {
            let mut dbs: Vec<String> = dbs_set.iter().cloned().collect();
            let mut infos = collect_in_memory_table_infos(tables, eff_default);
            if let Some(filter) = user_filter {
                filter.filter_databases(&mut dbs);
                filter.filter_infos(&mut infos);
            }
            let v_infos = match eval_ctx {
                Some(ctx) => collect_in_memory_view_infos(
                    tables,
                    Some(views),
                    dbs_set,
                    default_db,
                    ctx,
                    user_filter,
                ),
                None => {
                    let mut vs: Vec<(String, ViewDef)> = views
                        .iter()
                        .map(|(k, v)| {
                            (
                                split_storage_table_key(k, eff_default).0.to_owned(),
                                v.clone(),
                            )
                        })
                        .collect();
                    if let Some(filter) = user_filter {
                        filter.filter_views(&mut vs);
                    }
                    vs.into_iter().map(|(vdb, v)| (vdb, v, None)).collect()
                }
            };
            Some(build_information_schema_tables(&dbs, &infos, &v_infos))
        } else {
            None
        };
        let mut qs = QueryStore::InMemory {
            tables,
            views: Some(views),
            databases: dbs_set,
            default_db,
            snapshot,
            virtual_tables: vtables.as_ref(),
        };
        f(&mut qs)
    }
}

fn format_mysql_column_type(col_type: ColumnType) -> String {
    match col_type {
        ColumnType::TinyInt => "tinyint".to_owned(),
        ColumnType::Int => "int".to_owned(),
        ColumnType::BigInt => "bigint".to_owned(),
        ColumnType::Double => "double".to_owned(),
        ColumnType::Decimal { precision, scale } => format!("decimal({precision},{scale})"),
        ColumnType::Date => "date".to_owned(),
        ColumnType::DateTime => "datetime".to_owned(),
        ColumnType::Timestamp => "timestamp".to_owned(),
        ColumnType::Varchar(n) => format!("varchar({n})"),
        ColumnType::Text => "text".to_owned(),
        ColumnType::Json => "json".to_owned(),
        ColumnType::Blob => "blob".to_owned(),
        ColumnType::VarBinary(n) => format!("varbinary({n})"),
        ColumnType::Binary(n) => format!("binary({n})"),
    }
}

const fn format_mysql_data_type(col_type: ColumnType) -> &'static str {
    match col_type {
        ColumnType::TinyInt => "tinyint",
        ColumnType::Int => "int",
        ColumnType::BigInt => "bigint",
        ColumnType::Double => "double",
        ColumnType::Decimal { .. } => "decimal",
        ColumnType::Date => "date",
        ColumnType::DateTime => "datetime",
        ColumnType::Timestamp => "timestamp",
        ColumnType::Varchar(_) => "varchar",
        ColumnType::Text => "text",
        ColumnType::Json => "json",
        ColumnType::Blob => "blob",
        ColumnType::VarBinary(_) => "varbinary",
        ColumnType::Binary(_) => "binary",
    }
}

fn compute_column_key_flag(schema: &TableSchema, col_idx: usize) -> &'static str {
    if schema.columns[col_idx].primary_key || schema.pk_cols().contains(&col_idx) {
        "PRI"
    } else if schema
        .indexes
        .iter()
        .any(|idx| idx.unique && idx.columns.as_slice() == [col_idx])
    {
        "UNI"
    } else if schema
        .indexes
        .iter()
        .any(|idx| idx.columns.first() == Some(&col_idx))
    {
        "MUL"
    } else {
        ""
    }
}

fn format_column_default(schema: &TableSchema, col_idx: usize) -> Value {
    if schema.columns[col_idx].default_current_timestamp {
        Value::Text("CURRENT_TIMESTAMP".to_owned())
    } else {
        match schema.column_default(col_idx) {
            None | Some(Value::Null) => Value::Null,
            Some(val) => Value::Text(val.to_string()),
        }
    }
}

const fn format_column_extra(col: &ColumnDef) -> &'static str {
    if col.auto_increment {
        "auto_increment"
    } else if col.default_current_timestamp {
        "DEFAULT_GENERATED"
    } else {
        ""
    }
}

fn describe_table_columns(full: bool) -> Vec<ColumnMeta> {
    if full {
        vec![
            ColumnMeta::new("Field", "", ColumnType::Varchar(64), true, false),
            ColumnMeta::new("Type", "", ColumnType::Text, true, false),
            ColumnMeta::new("Collation", "", ColumnType::Varchar(64), false, false),
            ColumnMeta::new("Null", "", ColumnType::Varchar(3), true, false),
            ColumnMeta::new("Key", "", ColumnType::Varchar(3), true, false),
            ColumnMeta::new("Default", "", ColumnType::Text, false, false),
            ColumnMeta::new("Extra", "", ColumnType::Varchar(64), true, false),
            ColumnMeta::new("Privileges", "", ColumnType::Varchar(154), true, false),
            ColumnMeta::new("Comment", "", ColumnType::Varchar(1024), true, false),
        ]
    } else {
        vec![
            ColumnMeta::new("Field", "", ColumnType::Varchar(64), true, false),
            ColumnMeta::new("Type", "", ColumnType::Text, true, false),
            ColumnMeta::new("Null", "", ColumnType::Varchar(3), true, false),
            ColumnMeta::new("Key", "", ColumnType::Varchar(3), true, false),
            ColumnMeta::new("Default", "", ColumnType::Text, false, false),
            ColumnMeta::new("Extra", "", ColumnType::Varchar(64), true, false),
        ]
    }
}

fn show_indexes_columns() -> Vec<ColumnMeta> {
    vec![
        ColumnMeta::new("Table", "", ColumnType::Varchar(64), true, false),
        ColumnMeta::new("Non_unique", "", ColumnType::BigInt, true, false),
        ColumnMeta::new("Key_name", "", ColumnType::Varchar(64), true, false),
        ColumnMeta::new("Seq_in_index", "", ColumnType::BigInt, true, false),
        ColumnMeta::new("Column_name", "", ColumnType::Varchar(64), false, false),
        ColumnMeta::new("Collation", "", ColumnType::Varchar(1), false, false),
        ColumnMeta::new("Cardinality", "", ColumnType::BigInt, false, false),
        ColumnMeta::new("Sub_part", "", ColumnType::BigInt, false, false),
        ColumnMeta::new("Packed", "", ColumnType::Varchar(10), false, false),
        ColumnMeta::new("Null", "", ColumnType::Varchar(3), true, false),
        ColumnMeta::new("Index_type", "", ColumnType::Varchar(16), true, false),
        ColumnMeta::new("Comment", "", ColumnType::Varchar(16), true, false),
        ColumnMeta::new("Index_comment", "", ColumnType::Varchar(1024), true, false),
        ColumnMeta::new("Visible", "", ColumnType::Varchar(3), true, false),
        ColumnMeta::new("Expression", "", ColumnType::Text, false, false),
    ]
}

fn make_virtual_table(
    name: &str,
    cols: &[(&str, ColumnType, bool)],
    rows: Vec<Vec<Value>>,
) -> Table {
    let columns: Vec<ColumnDef> = cols
        .iter()
        .map(|&(cname, col_type, not_null)| ColumnDef {
            name: cname.to_owned(),
            col_type,
            not_null,
            primary_key: false,
            auto_increment: false,
            default_current_timestamp: false,
        })
        .collect();
    let column_defaults = vec![None; columns.len()];
    let schema = TableSchema {
        name: name.to_owned(),
        columns,
        pk_index: None,
        pk_columns: Vec::new(),
        indexes: Vec::new(),
        column_defaults,
        foreign_keys: Vec::new(),
        check_constraints: Vec::new(),
    };
    let mut tbl = Table::new(schema);
    for row in rows {
        debug_assert_eq!(row.len(), tbl.schema.columns.len());
        tbl.insert_row(row).expect("virtual table row insert");
    }
    tbl
}

fn build_information_schema_tables(
    databases: &[String],
    table_infos: &[(String, TableSchema, u64, u64)],
    view_infos: &[(String, ViewDef, Option<Vec<ColumnMeta>>)],
) -> BTreeMap<String, Table> {
    let mut out = BTreeMap::new();

    // 1. SCHEMATA
    let mut schemata_rows = vec![vec![
        Value::Text("def".to_owned()),
        Value::Text("information_schema".to_owned()),
        Value::Text("utf8mb4".to_owned()),
        Value::Text("utf8mb4_bin".to_owned()),
        Value::Null,
        Value::Text("NO".to_owned()),
    ]];
    for db in databases {
        if !is_reserved_database_name(db) {
            schemata_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db.clone()),
                Value::Text("utf8mb4".to_owned()),
                Value::Text("utf8mb4_bin".to_owned()),
                Value::Null,
                Value::Text("NO".to_owned()),
            ]);
        }
    }
    out.insert(
        "SCHEMATA".to_owned(),
        make_virtual_table(
            "SCHEMATA",
            &[
                ("CATALOG_NAME", ColumnType::Varchar(64), true),
                ("SCHEMA_NAME", ColumnType::Varchar(64), true),
                ("DEFAULT_CHARACTER_SET_NAME", ColumnType::Varchar(64), true),
                ("DEFAULT_COLLATION_NAME", ColumnType::Varchar(64), true),
                ("SQL_PATH", ColumnType::Varchar(64), false),
                ("DEFAULT_ENCRYPTION", ColumnType::Varchar(3), true),
            ],
            schemata_rows,
        ),
    );

    // 2. TABLES
    let mut tables_rows = Vec::with_capacity(table_infos.len());
    for (db_name, schema, row_count, next_auto_inc) in table_infos {
        let auto_inc_val = if schema.auto_increment_index().is_some() {
            Value::BigInt((*next_auto_inc).max(1) as i64)
        } else {
            Value::Null
        };
        tables_rows.push(vec![
            Value::Text("def".to_owned()),
            Value::Text(db_name.clone()),
            Value::Text(schema.name.clone()),
            Value::Text("BASE TABLE".to_owned()),
            Value::Text("InnoDB".to_owned()),
            Value::BigInt(10),
            Value::Text("Dynamic".to_owned()),
            Value::BigInt(*row_count as i64),
            auto_inc_val,
            Value::Text("utf8mb4_bin".to_owned()),
            Value::Text(String::new()),
        ]);
    }
    for (view_db, view, _) in view_infos {
        tables_rows.push(vec![
            Value::Text("def".to_owned()),
            Value::Text(view_db.clone()),
            Value::Text(view.name.clone()),
            Value::Text("VIEW".to_owned()),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Text("VIEW".to_owned()),
        ]);
    }
    out.insert(
        "TABLES".to_owned(),
        make_virtual_table(
            "TABLES",
            &[
                ("TABLE_CATALOG", ColumnType::Varchar(64), true),
                ("TABLE_SCHEMA", ColumnType::Varchar(64), true),
                ("TABLE_NAME", ColumnType::Varchar(64), true),
                ("TABLE_TYPE", ColumnType::Varchar(64), true),
                ("ENGINE", ColumnType::Varchar(64), false),
                ("VERSION", ColumnType::BigInt, false),
                ("ROW_FORMAT", ColumnType::Varchar(16), false),
                ("TABLE_ROWS", ColumnType::BigInt, false),
                ("AUTO_INCREMENT", ColumnType::BigInt, false),
                ("TABLE_COLLATION", ColumnType::Varchar(64), false),
                ("TABLE_COMMENT", ColumnType::Varchar(256), true),
            ],
            tables_rows,
        ),
    );

    // 3. COLUMNS
    let mut columns_rows = Vec::new();
    for (db_name, schema, _, _) in table_infos {
        for (col_idx, col) in schema.columns.iter().enumerate() {
            let (char_max, char_octet) = match col.col_type {
                ColumnType::Varchar(n) => {
                    (Value::BigInt(i64::from(n)), Value::BigInt(i64::from(n) * 4))
                }
                ColumnType::Text => (Value::BigInt(65_535), Value::BigInt(65_535)),
                ColumnType::Blob => (Value::BigInt(65_535), Value::BigInt(65_535)),
                ColumnType::VarBinary(n) | ColumnType::Binary(n) => {
                    (Value::BigInt(i64::from(n)), Value::BigInt(i64::from(n)))
                }
                _ => (Value::Null, Value::Null),
            };
            let (num_prec, num_scale) = match col.col_type {
                ColumnType::TinyInt => (Value::BigInt(3), Value::BigInt(0)),
                ColumnType::Int => (Value::BigInt(10), Value::BigInt(0)),
                ColumnType::BigInt => (Value::BigInt(19), Value::BigInt(0)),
                ColumnType::Double => (Value::BigInt(22), Value::Null),
                ColumnType::Decimal { precision, scale } => (
                    Value::BigInt(i64::from(precision)),
                    Value::BigInt(i64::from(scale)),
                ),
                _ => (Value::Null, Value::Null),
            };
            let dt_prec = match col.col_type {
                ColumnType::DateTime | ColumnType::Timestamp => Value::BigInt(0),
                _ => Value::Null,
            };
            let (charset, collation) = match col.col_type {
                ColumnType::Varchar(_) | ColumnType::Text => (
                    Value::Text("utf8mb4".to_owned()),
                    Value::Text("utf8mb4_bin".to_owned()),
                ),
                _ => (Value::Null, Value::Null),
            };
            columns_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text(schema.name.clone()),
                Value::Text(col.name.clone()),
                Value::BigInt((col_idx + 1) as i64),
                format_column_default(schema, col_idx),
                Value::Text(if col.not_null { "NO" } else { "YES" }.to_owned()),
                Value::Text(format_mysql_data_type(col.col_type).to_owned()),
                char_max,
                char_octet,
                num_prec,
                num_scale,
                dt_prec,
                charset,
                collation,
                Value::Text(format_mysql_column_type(col.col_type)),
                Value::Text(compute_column_key_flag(schema, col_idx).to_owned()),
                Value::Text(format_column_extra(col).to_owned()),
                Value::Text("select,insert,update,references".to_owned()),
                Value::Text(String::new()),
            ]);
        }
    }
    for (view_db, view, cols_opt) in view_infos {
        if let Some(cols) = cols_opt {
            for (col_idx, col) in cols.iter().enumerate() {
                let (char_max, char_octet) = match col.col_type {
                    ColumnType::Varchar(n) => {
                        (Value::BigInt(i64::from(n)), Value::BigInt(i64::from(n) * 4))
                    }
                    ColumnType::Text | ColumnType::Blob => {
                        (Value::BigInt(65_535), Value::BigInt(65_535))
                    }
                    ColumnType::VarBinary(n) | ColumnType::Binary(n) => {
                        (Value::BigInt(i64::from(n)), Value::BigInt(i64::from(n)))
                    }
                    _ => (Value::Null, Value::Null),
                };
                let (num_prec, num_scale) = match col.col_type {
                    ColumnType::TinyInt => (Value::BigInt(3), Value::BigInt(0)),
                    ColumnType::Int => (Value::BigInt(10), Value::BigInt(0)),
                    ColumnType::BigInt => (Value::BigInt(19), Value::BigInt(0)),
                    ColumnType::Double => (Value::BigInt(22), Value::Null),
                    ColumnType::Decimal { precision, scale } => (
                        Value::BigInt(i64::from(precision)),
                        Value::BigInt(i64::from(scale)),
                    ),
                    _ => (Value::Null, Value::Null),
                };
                let dt_prec = match col.col_type {
                    ColumnType::DateTime | ColumnType::Timestamp => Value::BigInt(0),
                    _ => Value::Null,
                };
                let (charset, collation) = match col.col_type {
                    ColumnType::Varchar(_) | ColumnType::Text => (
                        Value::Text("utf8mb4".to_owned()),
                        Value::Text("utf8mb4_bin".to_owned()),
                    ),
                    _ => (Value::Null, Value::Null),
                };
                columns_rows.push(vec![
                    Value::Text("def".to_owned()),
                    Value::Text(view_db.clone()),
                    Value::Text(view.name.clone()),
                    Value::Text(col.name.clone()),
                    Value::BigInt((col_idx + 1) as i64),
                    Value::Null,
                    Value::Text(if col.not_null { "NO" } else { "YES" }.to_owned()),
                    Value::Text(format_mysql_data_type(col.col_type).to_owned()),
                    char_max,
                    char_octet,
                    num_prec,
                    num_scale,
                    dt_prec,
                    charset,
                    collation,
                    Value::Text(format_mysql_column_type(col.col_type)),
                    Value::Text(String::new()),
                    Value::Text(String::new()),
                    Value::Text("select,insert,update,references".to_owned()),
                    Value::Text(String::new()),
                ]);
            }
        }
    }
    out.insert(
        "COLUMNS".to_owned(),
        make_virtual_table(
            "COLUMNS",
            &[
                ("TABLE_CATALOG", ColumnType::Varchar(64), true),
                ("TABLE_SCHEMA", ColumnType::Varchar(64), true),
                ("TABLE_NAME", ColumnType::Varchar(64), true),
                ("COLUMN_NAME", ColumnType::Varchar(64), true),
                ("ORDINAL_POSITION", ColumnType::BigInt, true),
                ("COLUMN_DEFAULT", ColumnType::Text, false),
                ("IS_NULLABLE", ColumnType::Varchar(3), true),
                ("DATA_TYPE", ColumnType::Varchar(64), true),
                ("CHARACTER_MAXIMUM_LENGTH", ColumnType::BigInt, false),
                ("CHARACTER_OCTET_LENGTH", ColumnType::BigInt, false),
                ("NUMERIC_PRECISION", ColumnType::BigInt, false),
                ("NUMERIC_SCALE", ColumnType::BigInt, false),
                ("DATETIME_PRECISION", ColumnType::BigInt, false),
                ("CHARACTER_SET_NAME", ColumnType::Varchar(64), false),
                ("COLLATION_NAME", ColumnType::Varchar(64), false),
                ("COLUMN_TYPE", ColumnType::Text, true),
                ("COLUMN_KEY", ColumnType::Varchar(3), true),
                ("EXTRA", ColumnType::Varchar(64), true),
                ("PRIVILEGES", ColumnType::Varchar(154), true),
                ("COLUMN_COMMENT", ColumnType::Varchar(1024), true),
            ],
            columns_rows,
        ),
    );

    // 4. STATISTICS
    let mut stats_rows = Vec::new();
    for (db_name, schema, row_count, _) in table_infos {
        let card = Value::BigInt(*row_count as i64);
        for (seq, &col_idx) in schema.pk_cols().iter().enumerate() {
            let col = &schema.columns[col_idx];
            stats_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text(schema.name.clone()),
                Value::BigInt(0),
                Value::Text(db_name.clone()),
                Value::Text("PRIMARY".to_owned()),
                Value::BigInt((seq + 1) as i64),
                Value::Text(col.name.clone()),
                Value::Text("A".to_owned()),
                card.clone(),
                Value::Null,
                Value::Null,
                Value::Text(if col.not_null { "" } else { "YES" }.to_owned()),
                Value::Text("BTREE".to_owned()),
                Value::Text(String::new()),
                Value::Text(String::new()),
                Value::Text("YES".to_owned()),
                Value::Null,
            ]);
        }
        for idx in &schema.indexes {
            let non_unique = Value::BigInt(i64::from(!idx.unique));
            for (seq, &col_idx) in idx.columns.iter().enumerate() {
                let col = &schema.columns[col_idx];
                stats_rows.push(vec![
                    Value::Text("def".to_owned()),
                    Value::Text(db_name.clone()),
                    Value::Text(schema.name.clone()),
                    non_unique.clone(),
                    Value::Text(db_name.clone()),
                    Value::Text(idx.name.clone()),
                    Value::BigInt((seq + 1) as i64),
                    Value::Text(col.name.clone()),
                    Value::Text("A".to_owned()),
                    card.clone(),
                    Value::Null,
                    Value::Null,
                    Value::Text(if col.not_null { "" } else { "YES" }.to_owned()),
                    Value::Text("BTREE".to_owned()),
                    Value::Text(String::new()),
                    Value::Text(String::new()),
                    Value::Text("YES".to_owned()),
                    Value::Null,
                ]);
            }
        }
    }
    out.insert(
        "STATISTICS".to_owned(),
        make_virtual_table(
            "STATISTICS",
            &[
                ("TABLE_CATALOG", ColumnType::Varchar(64), true),
                ("TABLE_SCHEMA", ColumnType::Varchar(64), true),
                ("TABLE_NAME", ColumnType::Varchar(64), true),
                ("NON_UNIQUE", ColumnType::BigInt, true),
                ("INDEX_SCHEMA", ColumnType::Varchar(64), true),
                ("INDEX_NAME", ColumnType::Varchar(64), true),
                ("SEQ_IN_INDEX", ColumnType::BigInt, true),
                ("COLUMN_NAME", ColumnType::Varchar(64), false),
                ("COLLATION", ColumnType::Varchar(1), false),
                ("CARDINALITY", ColumnType::BigInt, false),
                ("SUB_PART", ColumnType::BigInt, false),
                ("PACKED", ColumnType::Varchar(10), false),
                ("NULLABLE", ColumnType::Varchar(3), true),
                ("INDEX_TYPE", ColumnType::Varchar(16), true),
                ("COMMENT", ColumnType::Varchar(16), true),
                ("INDEX_COMMENT", ColumnType::Varchar(1024), true),
                ("IS_VISIBLE", ColumnType::Varchar(3), true),
                ("EXPRESSION", ColumnType::Text, false),
            ],
            stats_rows,
        ),
    );

    let visible_tables: HashSet<(String, String)> = table_infos
        .iter()
        .map(|(db, s, _, _)| (db.to_ascii_lowercase(), s.name.to_ascii_lowercase()))
        .collect();
    let is_parent_visible = |parent_db: &str, ref_table: &str| {
        visible_tables.contains(&(
            parent_db.to_ascii_lowercase(),
            ref_table.to_ascii_lowercase(),
        ))
    };

    // 5. TABLE_CONSTRAINTS
    let mut tc_rows = Vec::new();
    for (db_name, schema, _, _) in table_infos {
        if schema.has_pk() {
            tc_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text("PRIMARY".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text(schema.name.clone()),
                Value::Text("PRIMARY KEY".to_owned()),
                Value::Text("YES".to_owned()),
            ]);
        }
        for idx in &schema.indexes {
            if idx.unique {
                tc_rows.push(vec![
                    Value::Text("def".to_owned()),
                    Value::Text(db_name.clone()),
                    Value::Text(idx.name.clone()),
                    Value::Text(db_name.clone()),
                    Value::Text(schema.name.clone()),
                    Value::Text("UNIQUE".to_owned()),
                    Value::Text("YES".to_owned()),
                ]);
            }
        }
        for fk in &schema.foreign_keys {
            let parent_db = fk.ref_db.as_deref().unwrap_or(db_name.as_str());
            if !is_parent_visible(parent_db, &fk.ref_table) {
                continue;
            }
            tc_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text(fk.name.clone()),
                Value::Text(db_name.clone()),
                Value::Text(schema.name.clone()),
                Value::Text("FOREIGN KEY".to_owned()),
                Value::Text("YES".to_owned()),
            ]);
        }
        for chk in &schema.check_constraints {
            tc_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db_name.to_owned()),
                Value::Text(chk.name.clone()),
                Value::Text(db_name.to_owned()),
                Value::Text(schema.name.clone()),
                Value::Text("CHECK".to_owned()),
                Value::Text("YES".to_owned()),
            ]);
        }
    }
    out.insert(
        "TABLE_CONSTRAINTS".to_owned(),
        make_virtual_table(
            "TABLE_CONSTRAINTS",
            &[
                ("CONSTRAINT_CATALOG", ColumnType::Varchar(64), true),
                ("CONSTRAINT_SCHEMA", ColumnType::Varchar(64), true),
                ("CONSTRAINT_NAME", ColumnType::Varchar(64), true),
                ("TABLE_SCHEMA", ColumnType::Varchar(64), true),
                ("TABLE_NAME", ColumnType::Varchar(64), true),
                ("CONSTRAINT_TYPE", ColumnType::Varchar(16), true),
                ("ENFORCED", ColumnType::Varchar(3), true),
            ],
            tc_rows,
        ),
    );

    // 6. KEY_COLUMN_USAGE
    let mut kcu_rows = Vec::new();
    for (db_name, schema, _, _) in table_infos {
        for (pos, &col_idx) in schema.pk_cols().iter().enumerate() {
            kcu_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text("PRIMARY".to_owned()),
                Value::Text("def".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text(schema.name.clone()),
                Value::Text(schema.columns[col_idx].name.clone()),
                Value::BigInt((pos + 1) as i64),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
            ]);
        }
        for idx in &schema.indexes {
            if !idx.unique {
                continue;
            }
            for (pos, &col_idx) in idx.columns.iter().enumerate() {
                kcu_rows.push(vec![
                    Value::Text("def".to_owned()),
                    Value::Text(db_name.clone()),
                    Value::Text(idx.name.clone()),
                    Value::Text("def".to_owned()),
                    Value::Text(db_name.clone()),
                    Value::Text(schema.name.clone()),
                    Value::Text(schema.columns[col_idx].name.clone()),
                    Value::BigInt((pos + 1) as i64),
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                ]);
            }
        }
        for fk in &schema.foreign_keys {
            let parent_db = fk.ref_db.as_deref().unwrap_or(db_name.as_str());
            if !is_parent_visible(parent_db, &fk.ref_table) {
                continue;
            }
            for (pos, (&col_idx, ref_col)) in
                fk.columns.iter().zip(fk.ref_columns.iter()).enumerate()
            {
                kcu_rows.push(vec![
                    Value::Text("def".to_owned()),
                    Value::Text(db_name.clone()),
                    Value::Text(fk.name.clone()),
                    Value::Text("def".to_owned()),
                    Value::Text(db_name.clone()),
                    Value::Text(schema.name.clone()),
                    Value::Text(schema.columns[col_idx].name.clone()),
                    Value::BigInt((pos + 1) as i64),
                    Value::BigInt((pos + 1) as i64),
                    Value::Text(parent_db.to_owned()),
                    Value::Text(fk.ref_table.clone()),
                    Value::Text(ref_col.clone()),
                ]);
            }
        }
    }
    out.insert(
        "KEY_COLUMN_USAGE".to_owned(),
        make_virtual_table(
            "KEY_COLUMN_USAGE",
            &[
                ("CONSTRAINT_CATALOG", ColumnType::Varchar(64), true),
                ("CONSTRAINT_SCHEMA", ColumnType::Varchar(64), true),
                ("CONSTRAINT_NAME", ColumnType::Varchar(64), true),
                ("TABLE_CATALOG", ColumnType::Varchar(64), true),
                ("TABLE_SCHEMA", ColumnType::Varchar(64), true),
                ("TABLE_NAME", ColumnType::Varchar(64), true),
                ("COLUMN_NAME", ColumnType::Varchar(64), true),
                ("ORDINAL_POSITION", ColumnType::BigInt, true),
                ("POSITION_IN_UNIQUE_CONSTRAINT", ColumnType::BigInt, false),
                ("REFERENCED_TABLE_SCHEMA", ColumnType::Varchar(64), false),
                ("REFERENCED_TABLE_NAME", ColumnType::Varchar(64), false),
                ("REFERENCED_COLUMN_NAME", ColumnType::Varchar(64), false),
            ],
            kcu_rows,
        ),
    );

    // 7. REFERENTIAL_CONSTRAINTS
    let mut rc_rows = Vec::new();
    for (db_name, schema, _, _) in table_infos {
        for fk in &schema.foreign_keys {
            let parent_db = fk.ref_db.as_deref().unwrap_or(db_name.as_str());
            if !is_parent_visible(parent_db, &fk.ref_table) {
                continue;
            }
            let unique_constraint_name = table_infos
                .iter()
                .find(|(pdb, s, _, _)| {
                    pdb.eq_ignore_ascii_case(parent_db) && s.name == fk.ref_table
                })
                .or_else(|| {
                    table_infos.iter().find(|(pdb, s, _, _)| {
                        pdb.eq_ignore_ascii_case(parent_db)
                            && s.name.eq_ignore_ascii_case(&fk.ref_table)
                    })
                })
                .and_then(|(_, parent, _, _)| {
                    let pcol_idxs: Option<Vec<usize>> = fk
                        .ref_columns
                        .iter()
                        .map(|rc| parent.find_column(rc).map(|(i, _)| i))
                        .collect();
                    let pcol_idxs = pcol_idxs?;
                    if parent.pk_cols() == pcol_idxs.as_slice() {
                        Some("PRIMARY".to_owned())
                    } else {
                        parent
                            .indexes
                            .iter()
                            .find(|ix| ix.unique && ix.columns == pcol_idxs)
                            .or_else(|| {
                                parent
                                    .indexes
                                    .iter()
                                    .find(|ix| ix.unique && ix.columns.starts_with(&pcol_idxs))
                            })
                            .map(|ix| ix.name.clone())
                    }
                })
                .unwrap_or_else(|| "PRIMARY".to_owned());
            rc_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text(fk.name.clone()),
                Value::Text("def".to_owned()),
                Value::Text(parent_db.to_owned()),
                Value::Text(unique_constraint_name),
                Value::Text("NONE".to_owned()),
                Value::Text(fk.on_update.as_sql().to_owned()),
                Value::Text(fk.on_delete.as_sql().to_owned()),
                Value::Text(schema.name.clone()),
                Value::Text(fk.ref_table.clone()),
            ]);
        }
    }
    out.insert(
        "REFERENTIAL_CONSTRAINTS".to_owned(),
        make_virtual_table(
            "REFERENTIAL_CONSTRAINTS",
            &[
                ("CONSTRAINT_CATALOG", ColumnType::Varchar(64), true),
                ("CONSTRAINT_SCHEMA", ColumnType::Varchar(64), true),
                ("CONSTRAINT_NAME", ColumnType::Varchar(64), true),
                ("UNIQUE_CONSTRAINT_CATALOG", ColumnType::Varchar(64), true),
                ("UNIQUE_CONSTRAINT_SCHEMA", ColumnType::Varchar(64), true),
                ("UNIQUE_CONSTRAINT_NAME", ColumnType::Varchar(64), false),
                ("MATCH_OPTION", ColumnType::Varchar(64), true),
                ("UPDATE_RULE", ColumnType::Varchar(64), true),
                ("DELETE_RULE", ColumnType::Varchar(64), true),
                ("TABLE_NAME", ColumnType::Varchar(64), true),
                ("REFERENCED_TABLE_NAME", ColumnType::Varchar(64), true),
            ],
            rc_rows,
        ),
    );

    // 8. VIEWS
    let mut views_rows = Vec::with_capacity(view_infos.len());
    for (view_db, view, _) in view_infos {
        views_rows.push(vec![
            Value::Text("def".to_owned()),
            Value::Text(view_db.clone()),
            Value::Text(view.name.clone()),
            Value::Text(view.definition_sql.clone()),
            Value::Text("NONE".to_owned()),
            Value::Text("NO".to_owned()),
            Value::Text("root@localhost".to_owned()),
            Value::Text("DEFINER".to_owned()),
            Value::Text("utf8mb4".to_owned()),
            Value::Text("utf8mb4_bin".to_owned()),
        ]);
    }
    out.insert(
        "VIEWS".to_owned(),
        make_virtual_table(
            "VIEWS",
            &[
                ("TABLE_CATALOG", ColumnType::Varchar(64), true),
                ("TABLE_SCHEMA", ColumnType::Varchar(64), true),
                ("TABLE_NAME", ColumnType::Varchar(64), true),
                ("VIEW_DEFINITION", ColumnType::Text, true),
                ("CHECK_OPTION", ColumnType::Varchar(8), true),
                ("IS_UPDATABLE", ColumnType::Varchar(3), true),
                ("DEFINER", ColumnType::Varchar(128), true),
                ("SECURITY_TYPE", ColumnType::Varchar(16), true),
                ("CHARACTER_SET_CLIENT", ColumnType::Varchar(32), true),
                ("COLLATION_CONNECTION", ColumnType::Varchar(32), true),
            ],
            views_rows,
        ),
    );

    // 9. CHECK_CONSTRAINTS
    let mut chk_rows = Vec::new();
    for (db_name, schema, _, _) in table_infos {
        for chk in &schema.check_constraints {
            chk_rows.push(vec![
                Value::Text("def".to_owned()),
                Value::Text(db_name.clone()),
                Value::Text(chk.name.clone()),
                Value::Text(format!("({})", chk.expr_sql)),
            ]);
        }
    }
    out.insert(
        "CHECK_CONSTRAINTS".to_owned(),
        make_virtual_table(
            "CHECK_CONSTRAINTS",
            &[
                ("CONSTRAINT_CATALOG", ColumnType::Varchar(64), true),
                ("CONSTRAINT_SCHEMA", ColumnType::Varchar(64), true),
                ("CONSTRAINT_NAME", ColumnType::Varchar(64), true),
                ("CHECK_CLAUSE", ColumnType::Text, true),
            ],
            chk_rows,
        ),
    );

    out
}

fn drain_shared_pending_drops(sc: &SharedCatalog) -> Result<(), SqlError> {
    loop {
        let schema_write = sc.schema_lock().write();
        let maybe_ticket = {
            let _cp_read = sc.checkpoint_gate().read();
            let mut cat = sc.lock();
            if let Some(store) = cat.persistent_store_mut() {
                if !store.has_pending_drops() {
                    None
                } else {
                    let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                    if store
                        .reclaim_pending_drop_batch_in_tx(&mut overlay)
                        .map_err(SqlError::from)?
                    {
                        store.stage_commit(overlay).map_err(SqlError::from)?
                    } else {
                        None
                    }
                }
            } else {
                None
            }
        };
        let Some(ticket) = maybe_ticket else {
            drop(schema_write);
            break;
        };
        let needs_cp = sc
            .commit_staged_ticket_no_checkpoint(ticket)
            .map_err(SqlError::from)?;
        drop(schema_write);
        if needs_cp {
            sc.try_checkpoint().map_err(SqlError::from)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_drop_tables_safety(
    if_exists: bool,
    req_tables: &[QualifiedTable<'_>],
    session_db: Option<&str>,
    databases: &BTreeSet<String>,
    eff_default: &str,
    all_tables: &[(String, TableSchema)],
    user: &str,
    host: &str,
) -> Result<Vec<String>, SqlError> {
    let mut to_drop: Vec<String> = Vec::with_capacity(req_tables.len());
    let mut drop_set_exact: HashSet<String> = HashSet::with_capacity(req_tables.len());
    let mut drop_set_ci: HashSet<(String, String)> = HashSet::with_capacity(req_tables.len());

    for qt in req_tables {
        let req_db = qt
            .schema_name()
            .or(session_db)
            .ok_or_else(|| SqlError::no_database_selected(Some(qt.span())))?;
        if is_reserved_database_name(req_db) {
            return Err(SqlError::db_access_denied(
                user,
                host,
                req_db,
                Some(qt.span()),
            ));
        }
        let Some(canonical_db) = resolve_database_in_set(databases, req_db) else {
            if if_exists {
                continue;
            }
            return Err(SqlError::unknown_table_drop(
                &format!("{req_db}.{}", qt.table_name()),
                Some(qt.span()),
            ));
        };
        let storage_key = encode_storage_table_key(canonical_db, qt.table_name(), eff_default);
        let exists = all_tables.iter().any(|(k, _)| k == &storage_key);
        if !exists || drop_set_exact.contains(storage_key.as_str()) {
            if if_exists {
                continue;
            }
            let disp = if qt.schema.is_some() {
                format!("{canonical_db}.{}", qt.table_name())
            } else {
                qt.table_name().to_owned()
            };
            return Err(SqlError::unknown_table_drop(&disp, Some(qt.span())));
        }
        drop_set_exact.insert(storage_key.clone());
        drop_set_ci.insert((
            canonical_db.to_ascii_lowercase(),
            qt.table_name().to_ascii_lowercase(),
        ));
        to_drop.push(storage_key);
    }

    if to_drop.is_empty() {
        return Ok(to_drop);
    }

    for (other_key, other) in all_tables {
        // Only skip tables that are actually being dropped (exact storage key match!).
        if drop_set_exact.contains(other_key.as_str()) {
            continue;
        }
        let (other_db, _) = split_storage_table_key(other_key, eff_default);
        for fk in &other.foreign_keys {
            let parent_db = fk.ref_db.as_deref().unwrap_or(other_db);
            let exact_ref_dropped = all_tables.iter().any(|(k, s)| {
                drop_set_exact.contains(k.as_str())
                    && split_storage_table_key(k, eff_default)
                        .0
                        .eq_ignore_ascii_case(parent_db)
                    && s.name == fk.ref_table
            });
            let exact_ref_survives = all_tables.iter().any(|(k, s)| {
                !drop_set_exact.contains(k.as_str())
                    && split_storage_table_key(k, eff_default)
                        .0
                        .eq_ignore_ascii_case(parent_db)
                    && s.name == fk.ref_table
            });
            let ci_ref_dropped = !exact_ref_survives
                && drop_set_ci.contains(&(
                    parent_db.to_ascii_lowercase(),
                    fk.ref_table.to_ascii_lowercase(),
                ));
            if exact_ref_dropped || ci_ref_dropped {
                return Err(SqlError::cannot_drop_fk_parent(
                    &fk.ref_table,
                    &fk.name,
                    &other.name,
                ));
            }
        }
    }

    Ok(to_drop)
}

fn validate_truncate_table_safety(
    table: &QualifiedTable<'_>,
    session_db: Option<&str>,
    databases: &BTreeSet<String>,
    eff_default: &str,
    all_tables: &[(String, TableSchema)],
    user: &str,
    host: &str,
) -> Result<String, SqlError> {
    let target = resolve_qualified_table_in_set(
        table,
        session_db,
        databases,
        eff_default,
        user,
        host,
        false,
    )?;
    let (_, target_schema) = all_tables
        .iter()
        .find(|(k, _)| k == &target.storage_key)
        .ok_or_else(|| SqlError::unknown_table(table.table_name(), Some(table.span())))?;

    for (other_key, other) in all_tables {
        if other_key == &target.storage_key {
            continue;
        }
        let (other_db, _) = split_storage_table_key(other_key, eff_default);
        for fk in &other.foreign_keys {
            let parent_db = fk.ref_db.as_deref().unwrap_or(other_db);
            if !parent_db.eq_ignore_ascii_case(&target.db) {
                continue;
            }
            let exact_ref_target = fk.ref_table == target_schema.name;
            let exact_ref_other = all_tables.iter().any(|(k, s)| {
                k != &target.storage_key
                    && split_storage_table_key(k, eff_default)
                        .0
                        .eq_ignore_ascii_case(&target.db)
                    && s.name == fk.ref_table
            });
            let ci_ref_target =
                !exact_ref_other && fk.ref_table.eq_ignore_ascii_case(&target_schema.name);
            if exact_ref_target || ci_ref_target {
                return Err(SqlError::cannot_truncate_fk_parent(&target_schema.name));
            }
        }
    }

    Ok(target.storage_key)
}

// ============================================================================
// DDL Validation Helpers (CREATE TABLE, CREATE INDEX, DROP INDEX)
// ============================================================================

pub(crate) fn allocate_auto_index_name(base: &str, existing: &[IndexDef]) -> String {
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

pub(crate) fn allocate_auto_fk_name(table: &str, existing: &[ForeignKeyDef]) -> String {
    let mut n = 1usize;
    loop {
        let cand = format!("{table}_ibfk_{n}");
        if !existing
            .iter()
            .any(|fk| fk.name.eq_ignore_ascii_case(&cand))
        {
            return cand;
        }
        n += 1;
    }
}

pub(crate) fn allocate_auto_check_name(table: &str, existing: &[CheckConstraintDef]) -> String {
    let mut n = 1usize;
    loop {
        let cand = format!("{table}_chk_{n}");
        if !existing
            .iter()
            .any(|chk| chk.name.eq_ignore_ascii_case(&cand))
        {
            return cand;
        }
        n += 1;
    }
}

fn validate_key_column_type(col: &ColumnDef, span: Option<Span>) -> Result<(), SqlError> {
    match col.col_type {
        ColumnType::Json => Err(SqlError::json_column_in_key(&col.name, span)),
        ColumnType::Blob => Err(SqlError::blob_column_in_key(&col.name, span)),
        _ => Ok(()),
    }
}

pub(crate) fn fk_column_types_compatible(child: ColumnType, parent: ColumnType) -> bool {
    matches!(
        (child, parent),
        (ColumnType::TinyInt, ColumnType::TinyInt)
            | (ColumnType::Int, ColumnType::Int)
            | (ColumnType::BigInt, ColumnType::BigInt)
            | (ColumnType::Double, ColumnType::Double)
            | (ColumnType::Date, ColumnType::Date)
            | (ColumnType::DateTime, ColumnType::DateTime)
            | (ColumnType::Timestamp, ColumnType::Timestamp)
            | (ColumnType::Varchar(_), ColumnType::Varchar(_))
            | (ColumnType::Text, ColumnType::Text)
            | (ColumnType::VarBinary(_), ColumnType::VarBinary(_))
            | (ColumnType::VarBinary(_), ColumnType::Binary(_))
            | (ColumnType::Binary(_), ColumnType::VarBinary(_))
    ) || matches!(
        (child, parent),
        (ColumnType::Binary(n1), ColumnType::Binary(n2)) if n1 == n2
    ) || matches!(
        (child, parent),
        (
            ColumnType::Decimal {
                precision: p1,
                scale: s1,
            },
            ColumnType::Decimal {
                precision: p2,
                scale: s2,
            }
        ) if p1 == p2 && s1 == s2
    )
}

pub(crate) fn evaluate_column_default(
    expr: &Expr<'_>,
    col: &ColumnDef,
    ctx: EvalCtx<'_>,
) -> Result<Value, SqlError> {
    let eval_val = eval_single_table_expr(expr, None, None, ctx, &[], "default value")?;
    match coerce_for_column(eval_val, col, 1, true) {
        Ok(val) => Ok(val),
        Err(err) if err.errno == 1048 => Err(SqlError::invalid_default(&col.name, Some(expr.span))),
        Err(err) => Err(err),
    }
}

fn find_schema_case_insensitive_catalog(
    cat: &Catalog,
    parent_db: &str,
    name: &str,
) -> Option<TableSchema> {
    let eff_default = cat.effective_default_db();
    let exact_key = encode_storage_table_key(parent_db, name, eff_default);
    if let Ok(s) = cat.get_schema(&exact_key) {
        return Some(s.clone());
    }
    for k in cat.table_names() {
        let (k_db, k_tbl) = split_storage_table_key(k, eff_default);
        if k_db.eq_ignore_ascii_case(parent_db) && k_tbl.eq_ignore_ascii_case(name) {
            return cat.get_schema(k).ok().cloned();
        }
    }
    None
}

fn validate_fk_against_schemas(
    child_db: &str,
    table_name: &str,
    columns: &[ColumnDef],
    existing_fks: &[ForeignKeyDef],
    fk_ast: &ForeignKeyAst<'_>,
    resolve_db: &mut impl FnMut(&str) -> Option<String>,
    lookup_schema: &mut impl FnMut(&str, &str) -> Option<TableSchema>,
) -> Result<ForeignKeyDef, SqlError> {
    if fk_ast.columns.is_empty() || fk_ast.columns.len() != fk_ast.ref_columns.len() {
        return Err(SqlError::new(
            ErrorCategory::Constraint,
            1239,
            "42000",
            "Incorrect foreign key definition: column count mismatch",
            Some(fk_ast.span),
        ));
    }
    let fk_name = match &fk_ast.name {
        Some(ident) => {
            if existing_fks
                .iter()
                .any(|f| f.name.eq_ignore_ascii_case(ident.name.as_ref()))
            {
                return Err(SqlError::duplicate_key_name(
                    ident.name.as_ref(),
                    Some(ident.span),
                ));
            }
            ident.name.as_ref().to_owned()
        }
        None => allocate_auto_fk_name(table_name, existing_fks),
    };

    let mut col_indices = Vec::with_capacity(fk_ast.columns.len());
    for c_ident in &fk_ast.columns {
        let col_idx = columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(c_ident.name.as_ref()))
            .ok_or_else(|| {
                SqlError::unknown_column(c_ident.name.as_ref(), "foreign key", Some(c_ident.span))
            })?;
        if col_indices.contains(&col_idx) {
            return Err(SqlError::duplicate_column(
                c_ident.name.as_ref(),
                Some(c_ident.span),
            ));
        }
        if (fk_ast.on_delete == OnDeleteAction::SetNull
            || fk_ast.on_update == OnDeleteAction::SetNull)
            && columns[col_idx].not_null
        {
            return Err(SqlError::fk_set_null_not_null(
                &columns[col_idx].name,
                &fk_name,
                Some(c_ident.span),
            ));
        }
        col_indices.push(col_idx);
    }

    let raw_parent_db = fk_ast.ref_table.schema_name().unwrap_or(child_db);
    let canonical_parent_db = resolve_db(raw_parent_db).ok_or_else(|| {
        SqlError::foreign_key_parent_missing(
            &format!("{raw_parent_db}.{}", fk_ast.ref_table.table_name()),
            Some(fk_ast.ref_table.span()),
        )
    })?;
    let ref_name = fk_ast.ref_table.table_name();
    let same_db = canonical_parent_db.eq_ignore_ascii_case(child_db);
    let exact_self_ref = same_db && ref_name == table_name;
    let (is_self_ref, looked_up_parent) = if exact_self_ref {
        (true, None)
    } else {
        let found = lookup_schema(&canonical_parent_db, ref_name);
        let has_exact_competing = found.as_ref().is_some_and(|s| s.name == ref_name);
        if same_db && ref_name.eq_ignore_ascii_case(table_name) && !has_exact_competing {
            (true, None)
        } else {
            (false, found)
        }
    };

    let parent_schema_opt = if is_self_ref {
        None
    } else {
        Some(looked_up_parent.ok_or_else(|| {
            SqlError::foreign_key_parent_missing(ref_name, Some(fk_ast.ref_table.span()))
        })?)
    };
    let parent_table_name = match &parent_schema_opt {
        Some(ps) => ps.name.clone(),
        None => table_name.to_owned(),
    };

    let mut ref_col_names = Vec::with_capacity(fk_ast.ref_columns.len());
    for (&col_idx, rc_ident) in col_indices.iter().zip(fk_ast.ref_columns.iter()) {
        let (pcol_name, pcol_type) = match &parent_schema_opt {
            None => {
                let pcol = columns
                    .iter()
                    .find(|c| c.name.eq_ignore_ascii_case(rc_ident.name.as_ref()))
                    .ok_or_else(|| {
                        SqlError::foreign_key_ref_column_missing(
                            table_name,
                            rc_ident.name.as_ref(),
                            Some(rc_ident.span),
                        )
                    })?;
                (pcol.name.clone(), pcol.col_type)
            }
            Some(ps) => {
                let (_, pcol) = ps.find_column(rc_ident.name.as_ref()).ok_or_else(|| {
                    SqlError::foreign_key_ref_column_missing(
                        &ps.name,
                        rc_ident.name.as_ref(),
                        Some(rc_ident.span),
                    )
                })?;
                (pcol.name.clone(), pcol.col_type)
            }
        };
        if !fk_column_types_compatible(columns[col_idx].col_type, pcol_type) {
            return Err(SqlError::foreign_key_incompatible_types(
                &columns[col_idx].name,
                &parent_table_name,
                &pcol_name,
                Some(fk_ast.span),
            ));
        }
        ref_col_names.push(pcol_name);
    }

    let ref_db = if canonical_parent_db.eq_ignore_ascii_case(child_db) {
        None
    } else {
        Some(canonical_parent_db)
    };

    Ok(ForeignKeyDef {
        name: fk_name,
        columns: col_indices,
        ref_db,
        ref_table: parent_table_name,
        ref_columns: ref_col_names,
        on_delete: fk_ast.on_delete,
        on_update: fk_ast.on_update,
    })
}

fn validate_create_table_local<'a>(
    stmt: &CreateTableStmt<'a>,
    ctx: EvalCtx<'_>,
) -> Result<(TableSchema, Vec<ForeignKeyAst<'a>>), SqlError> {
    validate_table_name(stmt.table.table_name(), Some(stmt.table.span()))?;
    let mut seen_cols: Vec<String> = Vec::with_capacity(stmt.columns.len());
    let mut columns: Vec<ColumnDef> = Vec::with_capacity(stmt.columns.len());
    let mut column_defaults: Vec<Option<Value>> = Vec::with_capacity(stmt.columns.len());
    let mut pk_index: Option<usize> = None;
    let mut auto_inc_index: Option<usize> = None;
    let mut inline_uniques: Vec<usize> = Vec::new();
    let mut all_fks: Vec<ForeignKeyAst<'a>> = Vec::new();

    for (idx, col) in stmt.columns.iter().enumerate() {
        let name = col.name.name.as_ref();
        if seen_cols.iter().any(|s| s.eq_ignore_ascii_case(name)) {
            return Err(SqlError::duplicate_column(name, Some(col.name.span)));
        }
        if col.default_current_timestamp
            && (!matches!(col.col_type, ColumnType::DateTime | ColumnType::Timestamp)
                || col.default_value.is_some())
        {
            return Err(SqlError::invalid_default(name, Some(col.name.span)));
        }
        if col.auto_increment {
            if auto_inc_index.is_some() {
                return Err(SqlError::new(
                    ErrorCategory::Constraint,
                    1075,
                    "42000",
                    "Incorrect table definition; there can be only one auto column and it must be defined as a key",
                    Some(col.name.span),
                ));
            }
            if !matches!(col.col_type, ColumnType::Int | ColumnType::BigInt) {
                return Err(SqlError::new(
                    ErrorCategory::Constraint,
                    1063,
                    "42000",
                    format!(
                        "Incorrect column specifier for column '{name}': AUTO_INCREMENT requires INT or BIGINT"
                    ),
                    Some(col.name.span),
                ));
            }
            if col.default_value.is_some() || col.default_current_timestamp {
                return Err(SqlError::invalid_default(name, Some(col.name.span)));
            }
            auto_inc_index = Some(idx);
        }
        if col.primary_key {
            if col.explicit_null {
                return Err(SqlError::pk_part_cannot_be_null(Some(col.name.span)));
            }
            if pk_index.is_some() {
                return Err(SqlError::multiple_primary_keys(Some(col.name.span)));
            }
            pk_index = Some(idx);
        }
        if col.unique && !col.primary_key {
            inline_uniques.push(idx);
        }
        seen_cols.push(name.to_owned());
        let col_def = ColumnDef {
            name: name.to_owned(),
            col_type: col.col_type,
            not_null: col.not_null || col.primary_key || col.auto_increment,
            primary_key: col.primary_key,
            auto_increment: col.auto_increment,
            default_current_timestamp: col.default_current_timestamp,
        };
        if col.primary_key || col.unique {
            validate_key_column_type(&col_def, Some(col.name.span))?;
        }
        let default_val = match &col.default_value {
            Some(expr) => Some(evaluate_column_default(expr, &col_def, ctx)?),
            None => None,
        };
        if let Some(ref inline_ref) = col.references {
            all_fks.push(ForeignKeyAst {
                name: None,
                columns: vec![col.name.clone()],
                ref_table: inline_ref.ref_table.clone(),
                ref_columns: vec![inline_ref.ref_column.clone()],
                on_delete: inline_ref.on_delete,
                on_update: inline_ref.on_update,
                span: inline_ref.span,
            });
        }
        columns.push(col_def);
        column_defaults.push(default_val);
    }

    let mut pk_columns: Vec<usize> = match pk_index {
        Some(idx) => vec![idx],
        None => Vec::new(),
    };
    if !stmt.table_pk.is_empty() {
        if !pk_columns.is_empty() {
            return Err(SqlError::multiple_primary_keys(Some(stmt.table_pk[0].span)));
        }
        for pk_ident in &stmt.table_pk {
            let found = columns
                .iter()
                .position(|c| c.name.eq_ignore_ascii_case(pk_ident.name.as_ref()))
                .ok_or_else(|| {
                    SqlError::unknown_column(
                        pk_ident.name.as_ref(),
                        "primary key",
                        Some(pk_ident.span),
                    )
                })?;
            if pk_columns.contains(&found) {
                return Err(SqlError::duplicate_column(
                    pk_ident.name.as_ref(),
                    Some(pk_ident.span),
                ));
            }
            if stmt.columns[found].explicit_null {
                return Err(SqlError::pk_part_cannot_be_null(Some(pk_ident.span)));
            }
            validate_key_column_type(&columns[found], Some(pk_ident.span))?;
            columns[found].primary_key = true;
            columns[found].not_null = true;
            if matches!(column_defaults[found], Some(Value::Null)) {
                return Err(SqlError::invalid_default(
                    &columns[found].name,
                    Some(pk_ident.span),
                ));
            }
            pk_columns.push(found);
        }
        pk_index = (pk_columns.len() == 1).then(|| pk_columns[0]);
    }

    if let Some(ai_idx) = auto_inc_index
        && pk_columns.first() != Some(&ai_idx)
    {
        return Err(SqlError::new(
            ErrorCategory::Constraint,
            1075,
            "42000",
            "Incorrect table definition; there can be only one auto column and it must be defined as a key",
            Some(stmt.columns[ai_idx].name.span),
        ));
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
            validate_key_column_type(&columns[pos], Some(c_ident.span))?;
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

    all_fks.extend(stmt.foreign_keys.iter().cloned());

    let mut schema = TableSchema {
        name: stmt.table.table_name().to_owned(),
        columns,
        pk_index,
        pk_columns,
        indexes,
        column_defaults,
        foreign_keys: Vec::new(),
        check_constraints: Vec::new(),
    };

    // Validate column-level and table-level CHECK constraints against the finalized schema.
    for col in &stmt.columns {
        for chk in &col.checks {
            let chk_name = match &chk.name {
                Some(ident) => {
                    if schema.find_check_constraint(ident.name.as_ref()).is_some() {
                        return Err(SqlError::duplicate_check_constraint(
                            ident.name.as_ref(),
                            Some(ident.span),
                        ));
                    }
                    ident.name.as_ref().to_owned()
                }
                None => allocate_auto_check_name(&schema.name, &schema.check_constraints),
            };
            let canonical_sql = validate_check_constraint_expr(
                &chk_name,
                chk.expr_sql,
                &schema,
                ctx,
                Some(col.name.name.as_ref()),
            )?;
            schema.check_constraints.push(CheckConstraintDef {
                name: chk_name,
                expr_sql: canonical_sql,
            });
        }
    }
    for chk in &stmt.check_constraints {
        let chk_name = match &chk.name {
            Some(ident) => {
                if schema.find_check_constraint(ident.name.as_ref()).is_some() {
                    return Err(SqlError::duplicate_check_constraint(
                        ident.name.as_ref(),
                        Some(ident.span),
                    ));
                }
                ident.name.as_ref().to_owned()
            }
            None => allocate_auto_check_name(&schema.name, &schema.check_constraints),
        };
        let canonical_sql =
            validate_check_constraint_expr(&chk_name, chk.expr_sql, &schema, ctx, None)?;
        schema.check_constraints.push(CheckConstraintDef {
            name: chk_name,
            expr_sql: canonical_sql,
        });
    }

    Ok((schema, all_fks))
}

fn finalize_create_table_fks(
    child_db: &str,
    mut schema: TableSchema,
    all_fks: &[ForeignKeyAst<'_>],
    mut resolve_db: impl FnMut(&str) -> Option<String>,
    mut lookup_schema: impl FnMut(&str, &str) -> Option<TableSchema>,
) -> Result<TableSchema, SqlError> {
    for fk_ast in all_fks {
        let fk = validate_fk_against_schemas(
            child_db,
            &schema.name,
            &schema.columns,
            &schema.foreign_keys,
            fk_ast,
            &mut resolve_db,
            &mut lookup_schema,
        )?;
        schema.foreign_keys.push(fk);
    }
    Ok(schema)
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
        let (pos, col_def) = schema.find_column(c_ident.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_column(c_ident.name.as_ref(), "key list", Some(c_ident.span))
        })?;
        if cols.contains(&pos) {
            return Err(SqlError::duplicate_column(
                c_ident.name.as_ref(),
                Some(c_ident.span),
            ));
        }
        validate_key_column_type(col_def, Some(c_ident.span))?;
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
    storage_key: &str,
    stmt: &CreateIndexStmt<'_>,
) -> Result<IndexDef, SqlError> {
    let schema = overlay
        .staged_entries
        .get(storage_key)
        .map(|e| e.schema.clone())
        .ok_or_else(|| SqlError::unknown_table(stmt.table.table_name(), Some(stmt.table.span())))?;
    let index = build_validated_index_def(&schema, stmt)?;
    if index.unique {
        let existing: Vec<Vec<Value>> = store
            .scan_rows_in_tx(Some(overlay), storage_key)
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
    storage_key: &str,
    stmt: &CreateIndexStmt<'_>,
) -> Result<(), SqlError> {
    let table = tables
        .get(storage_key)
        .ok_or_else(|| SqlError::unknown_table(stmt.table.table_name(), Some(stmt.table.span())))?;
    let index = build_validated_index_def(&table.schema, stmt)?;
    if index.unique {
        let rows: Vec<Vec<Value>> = table.rows.values().cloned().collect();
        validate_unique_backfill_rows(&table.schema, &index, &rows)?;
    }
    let table_mut = tables.get_mut(storage_key).expect("validated table exists");
    table_mut.add_index(index).map_err(SqlError::from)?;
    Ok(())
}

fn validate_drop_index_pos(
    schema: Option<&TableSchema>,
    stmt: &DropIndexStmt<'_>,
) -> Result<usize, SqlError> {
    let schema = schema
        .ok_or_else(|| SqlError::unknown_table(stmt.table.table_name(), Some(stmt.table.span())))?;
    let (pos, _) = schema
        .find_index(stmt.name.name.as_ref())
        .ok_or_else(|| SqlError::unknown_index(stmt.name.name.as_ref(), Some(stmt.name.span)))?;
    Ok(pos)
}

// ============================================================================
// Stage 8 ALTER TABLE & Foreign Key Enforcement Helpers
// ============================================================================

fn build_index_def_for_alter(
    schema: &TableSchema,
    name: Option<&Ident<'_>>,
    columns: &[Ident<'_>],
    unique: bool,
) -> Result<IndexDef, SqlError> {
    let mut cols = Vec::with_capacity(columns.len());
    for c_ident in columns {
        let (pos, col_def) = schema.find_column(c_ident.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_column(c_ident.name.as_ref(), "key list", Some(c_ident.span))
        })?;
        if cols.contains(&pos) {
            return Err(SqlError::duplicate_column(
                c_ident.name.as_ref(),
                Some(c_ident.span),
            ));
        }
        validate_key_column_type(col_def, Some(c_ident.span))?;
        cols.push(pos);
    }
    let idx_name = match name {
        Some(ident) => {
            if ident.name.eq_ignore_ascii_case("PRIMARY")
                || schema.find_index(ident.name.as_ref()).is_some()
            {
                return Err(SqlError::duplicate_key_name(
                    ident.name.as_ref(),
                    Some(ident.span),
                ));
            }
            ident.name.as_ref().to_owned()
        }
        None => allocate_auto_index_name(&schema.columns[cols[0]].name, &schema.indexes),
    };
    Ok(IndexDef {
        name: idx_name,
        columns: cols,
        unique,
        root_page_id: 0,
    })
}

fn validate_drop_column_safety(
    target_db: &str,
    schema: &TableSchema,
    col_ident: &Ident<'_>,
    all_tables: &[(String, TableSchema)],
    eff_default: &str,
    existing_rows: &[Vec<Value>],
) -> Result<usize, SqlError> {
    let (col_idx, col_def) = schema.find_column(col_ident.name.as_ref()).ok_or_else(|| {
        SqlError::unknown_column(col_ident.name.as_ref(), &schema.name, Some(col_ident.span))
    })?;
    if schema.columns.len() <= 1 {
        return Err(SqlError::cannot_drop_all_columns(Some(col_ident.span)));
    }
    if schema.pk_cols().contains(&col_idx) {
        return Err(SqlError::cannot_drop_pk_column(
            &col_def.name,
            Some(col_ident.span),
        ));
    }
    for fk in &schema.foreign_keys {
        if fk.columns.contains(&col_idx) {
            return Err(SqlError::cannot_drop_fk_column(
                &col_def.name,
                &fk.name,
                false,
                Some(col_ident.span),
            ));
        }
    }
    for (other_key, other) in all_tables {
        let (other_db, _) = split_storage_table_key(other_key, eff_default);
        for fk in &other.foreign_keys {
            if fk_targets_table(other_db, fk, target_db, &schema.name)
                && fk
                    .ref_columns
                    .iter()
                    .any(|rc| rc.eq_ignore_ascii_case(&col_def.name))
            {
                return Err(SqlError::cannot_drop_fk_column(
                    &col_def.name,
                    &fk.name,
                    true,
                    Some(col_ident.span),
                ));
            }
        }
    }
    for chk in &schema.check_constraints {
        if check_constraint_references_column(&chk.expr_sql, &col_def.name) {
            return Err(SqlError::check_constraint_uses_column(
                &col_def.name,
                &chk.name,
                Some(col_ident.span),
            ));
        }
    }
    // Check if dropping this column from a composite UNIQUE index would produce duplicate keys.
    for idx in &schema.indexes {
        if idx.unique && idx.columns.contains(&col_idx) && idx.columns.len() > 1 {
            let remaining: Vec<usize> = idx
                .columns
                .iter()
                .copied()
                .filter(|&c| c != col_idx)
                .collect();
            let temp_idx = IndexDef {
                name: idx.name.clone(),
                columns: remaining,
                unique: true,
                root_page_id: 0,
            };
            validate_unique_backfill_rows(schema, &temp_idx, existing_rows)?;
        }
    }
    Ok(col_idx)
}

fn extract_fk_tuple(row: &[Value], cols: &[usize]) -> Option<Vec<Value>> {
    let mut out = Vec::with_capacity(cols.len());
    for &c in cols {
        let v = row.get(c)?;
        if matches!(v, Value::Null) {
            return None;
        }
        out.push(v.clone());
    }
    Some(out)
}

fn row_matches_fk_tuple(row: &[Value], cols: &[usize], tuple: &[Value]) -> bool {
    cols.len() == tuple.len()
        && cols
            .iter()
            .zip(tuple.iter())
            .all(|(&c, tv)| row.get(c).is_some_and(|rv| *rv == *tv))
}

fn format_fk_col_names(schema: &TableSchema, cols: &[usize]) -> String {
    cols.iter()
        .map(|&c| schema.columns[c].name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn parent_has_tuple_in_memory(
    tables: &BTreeMap<String, Table>,
    parent_db: &str,
    parent_table: &str,
    parent_col_names: &[String],
    tuple: &[Value],
    eff_default: &str,
) -> Result<bool, SqlError> {
    let Some(parent_key) =
        resolve_table_key_ci_in_map(tables, parent_db, parent_table, eff_default)
    else {
        return Ok(false);
    };
    let Some(parent) = tables.get(parent_key) else {
        return Ok(false);
    };
    let mut pcol_indices = Vec::with_capacity(parent_col_names.len());
    for cname in parent_col_names {
        let Some((idx, _)) = parent.schema.find_column(cname) else {
            return Ok(false);
        };
        pcol_indices.push(idx);
    }
    if pcol_indices.len() == 1 && parent.schema.pk_index == Some(pcol_indices[0]) {
        let raw_pk = encode_raw_pk_val(parent.schema.columns[pcol_indices[0]].col_type, &tuple[0])
            .map_err(SqlError::from)?;
        return Ok(parent.contains_pk(&raw_pk));
    }
    if !pcol_indices.is_empty() && parent.schema.pk_cols() == pcol_indices.as_slice() {
        let mut probe_row = vec![Value::Null; parent.schema.columns.len()];
        for (&pidx, val) in pcol_indices.iter().zip(tuple.iter()) {
            probe_row[pidx] = val.clone();
        }
        if let Some(raw_pk) = encode_raw_pk(&parent.schema, &probe_row).map_err(SqlError::from)? {
            return Ok(parent.contains_pk(&raw_pk));
        }
    }
    Ok(parent
        .rows
        .values()
        .any(|r| row_matches_fk_tuple(r, &pcol_indices, tuple)))
}

fn parent_has_tuple_persistent(
    store: &mut PersistentStore,
    overlay: Option<&TxOverlay>,
    parent_db: &str,
    parent_table: &str,
    parent_col_names: &[String],
    tuple: &[Value],
) -> Result<bool, SqlError> {
    let eff_default = store.effective_default_db_in_tx(overlay).to_owned();
    let parent_found: Option<(String, TableSchema)> = match overlay {
        Some(ov) => {
            resolve_table_key_ci_in_map(&ov.staged_entries, parent_db, parent_table, &eff_default)
                .and_then(|k| {
                    ov.staged_entries
                        .get(k)
                        .map(|e| (k.to_owned(), e.schema.clone()))
                })
        }
        None => {
            let exact = encode_storage_table_key(parent_db, parent_table, &eff_default);
            if let Some(e) = store.get_entry(&exact) {
                Some((exact, e.schema.clone()))
            } else {
                store
                    .table_names()
                    .find(|k| {
                        let (k_db, k_tbl) = split_storage_table_key(k, &eff_default);
                        k_db.eq_ignore_ascii_case(parent_db)
                            && k_tbl.eq_ignore_ascii_case(parent_table)
                    })
                    .map(str::to_owned)
                    .and_then(|k| store.get_entry(&k).map(|e| (k, e.schema.clone())))
            }
        }
    };
    let Some((parent_key, pschema)) = parent_found else {
        return Ok(false);
    };
    let mut pcol_indices = Vec::with_capacity(parent_col_names.len());
    for cname in parent_col_names {
        let Some((idx, _)) = pschema.find_column(cname) else {
            return Ok(false);
        };
        pcol_indices.push(idx);
    }
    if pcol_indices.len() == 1 && pschema.pk_index == Some(pcol_indices[0]) {
        let raw_pk = encode_raw_pk_val(pschema.columns[pcol_indices[0]].col_type, &tuple[0])
            .map_err(SqlError::from)?;
        return store
            .contains_key_in_tx(overlay, &parent_key, &raw_pk)
            .map_err(SqlError::from);
    }
    if !pcol_indices.is_empty() && pschema.pk_cols() == pcol_indices.as_slice() {
        let mut probe_row = vec![Value::Null; pschema.columns.len()];
        for (&pidx, val) in pcol_indices.iter().zip(tuple.iter()) {
            probe_row[pidx] = val.clone();
        }
        if let Some(raw_pk) = encode_raw_pk(&pschema, &probe_row).map_err(SqlError::from)? {
            return store
                .contains_key_in_tx(overlay, &parent_key, &raw_pk)
                .map_err(SqlError::from);
        }
    }
    let rows = store
        .scan_rows_in_tx(overlay, &parent_key)
        .map_err(SqlError::from)?;
    Ok(rows
        .iter()
        .any(|(_, r)| row_matches_fk_tuple(r, &pcol_indices, tuple)))
}

fn coerce_for_alter_column(
    val: &Value,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    if matches!(val, Value::Null) {
        return if col.not_null {
            Err(SqlError::invalid_use_of_null(
                format!(
                    "Invalid use of NULL value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            ))
        } else {
            Ok(Value::Null)
        };
    }
    if let ColumnType::Varchar(max_chars) = col.col_type {
        let s = match val {
            Value::Text(s) => s.clone(),
            Value::Json(s) => s.as_ref().to_owned(),
            Value::Bytes(b) => String::from_utf8(b.to_vec()).map_err(|_| {
                SqlError::type_error(
                    format!(
                        "Incorrect string value for column '{}' at row {row_num}",
                        col.name
                    ),
                    None,
                )
            })?,
            other => other.to_string(),
        };
        return if s.chars().count() <= max_chars as usize {
            Ok(Value::Text(s))
        } else if strict_mode {
            Err(SqlError::data_too_long(&col.name, row_num))
        } else {
            Ok(Value::Text(s.chars().take(max_chars as usize).collect()))
        };
    }
    let ev = match val {
        Value::Null => EvalValue::Null,
        Value::TinyInt(v) => EvalValue::Int(i128::from(*v)),
        Value::Int(v) => EvalValue::Int(i128::from(*v)),
        Value::BigInt(v) => EvalValue::Int(i128::from(*v)),
        Value::Float(v) => EvalValue::Float(*v),
        Value::Decimal(d) => EvalValue::Decimal(*d),
        Value::Date(d) => EvalValue::Date(*d),
        Value::DateTime(us) => EvalValue::DateTime(*us),
        Value::Text(s) => EvalValue::Text(Cow::Borrowed(s.as_str())),
        Value::Json(s) => EvalValue::Json(Cow::Borrowed(s.as_ref())),
        Value::Bytes(b) => EvalValue::Bytes(Cow::Borrowed(b.as_ref())),
    };
    coerce_for_column(ev, col, row_num, strict_mode)
}

pub(crate) type ModifyPlanResult = (TableSchema, Vec<Vec<Value>>, u64, Option<(String, String)>);
type RowDelta = (Vec<Value>, Vec<Value>);
type TableRowUpdates = BTreeMap<Vec<u8>, RowDelta>;
type FkCascadeUpdateMap = BTreeMap<String, TableRowUpdates>;
type FkCascadeQueueItem = (String, Vec<RowDelta>, usize);
type FkMatchedChildUpdate = (Vec<u8>, Vec<Value>, Vec<Value>, Vec<Value>);
type ConcurrentSetNullMap = BTreeMap<String, (u32, TableRowUpdates)>;

fn find_table_in_all<'a>(
    all_tables: &'a [(String, TableSchema)],
    db: &str,
    name: &str,
    eff_default: &str,
) -> Option<(&'a str, &'a TableSchema)> {
    let exact_key = encode_storage_table_key(db, name, eff_default);
    if let Some((k, s)) = all_tables.iter().find(|(k, _)| k == &exact_key) {
        return Some((k.as_str(), s));
    }
    all_tables
        .iter()
        .find(|(k, s)| {
            let (k_db, _) = split_storage_table_key(k, eff_default);
            k_db.eq_ignore_ascii_case(db) && s.name.eq_ignore_ascii_case(name)
        })
        .map(|(k, s)| (k.as_str(), s))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_modify_or_change_column(
    schema: &TableSchema,
    old_name_ident: &Ident<'_>,
    new_col_ast: &ColumnDefAst<'_>,
    target_db: &str,
    eff_default: &str,
    all_tables: &[(String, TableSchema)],
    existing_rows: Vec<Vec<Value>>,
    existing_next_auto_inc: u64,
    ctx: EvalCtx<'_>,
) -> Result<ModifyPlanResult, SqlError> {
    let old_name = old_name_ident.name.as_ref();
    let (col_idx, old_col) = schema.find_column(old_name).ok_or_else(|| {
        SqlError::unknown_column(old_name, &schema.name, Some(old_name_ident.span))
    })?;
    let new_name = new_col_ast.name.name.as_ref();
    let renamed = !new_name.eq_ignore_ascii_case(&old_col.name);
    if renamed && schema.find_column(new_name).is_some() {
        return Err(SqlError::duplicate_column(
            new_name,
            Some(new_col_ast.name.span),
        ));
    }

    let mut new_schema = schema.clone();
    let is_in_pk = schema.pk_cols().contains(&col_idx);
    let mut col_is_pk = is_in_pk;

    if new_col_ast.primary_key {
        if schema.has_pk() {
            return Err(SqlError::multiple_primary_keys(Some(new_col_ast.name.span)));
        }
        if new_col_ast.explicit_null {
            return Err(SqlError::pk_part_cannot_be_null(Some(
                new_col_ast.name.span,
            )));
        }
        new_schema.pk_index = Some(col_idx);
        new_schema.pk_columns = vec![col_idx];
        col_is_pk = true;
    } else if is_in_pk && new_col_ast.explicit_null {
        return Err(SqlError::pk_part_cannot_be_null(Some(
            new_col_ast.name.span,
        )));
    }

    if new_col_ast.default_current_timestamp
        && (!matches!(
            new_col_ast.col_type,
            ColumnType::DateTime | ColumnType::Timestamp
        ) || new_col_ast.default_value.is_some())
    {
        return Err(SqlError::invalid_default(
            new_name,
            Some(new_col_ast.name.span),
        ));
    }

    if new_col_ast.auto_increment {
        if !matches!(new_col_ast.col_type, ColumnType::Int | ColumnType::BigInt) {
            return Err(SqlError::new(
                ErrorCategory::Constraint,
                1063,
                "42000",
                format!(
                    "Incorrect column specifier for column '{new_name}': AUTO_INCREMENT requires INT or BIGINT"
                ),
                Some(new_col_ast.name.span),
            ));
        }
        if schema
            .columns
            .iter()
            .enumerate()
            .any(|(i, c)| i != col_idx && c.auto_increment)
        {
            return Err(SqlError::new(
                ErrorCategory::Constraint,
                1075,
                "42000",
                "Incorrect table definition; there can be only one auto column and it must be defined as a key",
                Some(new_col_ast.name.span),
            ));
        }
        if new_col_ast.default_value.is_some() || new_col_ast.default_current_timestamp {
            return Err(SqlError::invalid_default(
                new_name,
                Some(new_col_ast.name.span),
            ));
        }
        let is_leading_key = new_schema.pk_cols().first() == Some(&col_idx)
            || new_schema
                .indexes
                .iter()
                .any(|ix| ix.columns.first() == Some(&col_idx))
            || new_col_ast.unique;
        if !is_leading_key {
            return Err(SqlError::new(
                ErrorCategory::Constraint,
                1075,
                "42000",
                "Incorrect table definition; there can be only one auto column and it must be defined as a key",
                Some(new_col_ast.name.span),
            ));
        }
    }

    let new_col_def = ColumnDef {
        name: new_name.to_owned(),
        col_type: new_col_ast.col_type,
        not_null: new_col_ast.not_null || col_is_pk || new_col_ast.auto_increment,
        primary_key: col_is_pk,
        auto_increment: new_col_ast.auto_increment,
        default_current_timestamp: new_col_ast.default_current_timestamp,
    };

    let used_in_key = col_is_pk
        || new_col_ast.unique
        || new_schema
            .indexes
            .iter()
            .any(|ix| ix.columns.contains(&col_idx));
    if used_in_key {
        validate_key_column_type(&new_col_def, Some(new_col_ast.name.span))?;
    }

    let default_val = match &new_col_ast.default_value {
        Some(expr) => Some(evaluate_column_default(expr, &new_col_def, ctx)?),
        None => None,
    };

    let target_storage_key = encode_storage_table_key(target_db, &schema.name, eff_default);

    // Validate outgoing FKs involving `col_idx`.
    for fk in &schema.foreign_keys {
        if let Some(pos) = fk.columns.iter().position(|&c| c == col_idx) {
            if (fk.on_delete == OnDeleteAction::SetNull || fk.on_update == OnDeleteAction::SetNull)
                && new_col_def.not_null
            {
                return Err(SqlError::fk_set_null_not_null(
                    &new_col_def.name,
                    &fk.name,
                    Some(new_col_ast.name.span),
                ));
            }
            let ref_col_name = &fk.ref_columns[pos];
            let parent_db = fk.ref_db.as_deref().unwrap_or(target_db);
            let parent_match = find_table_in_all(all_tables, parent_db, &fk.ref_table, eff_default);
            let is_self = parent_match
                .map(|(pk, _)| pk == target_storage_key)
                .unwrap_or_else(|| {
                    parent_db.eq_ignore_ascii_case(target_db)
                        && fk.ref_table.eq_ignore_ascii_case(&schema.name)
                });
            let parent_col_type = if is_self {
                schema.find_column(ref_col_name).map(|(pi, pc)| {
                    if pi == col_idx {
                        new_col_def.col_type
                    } else {
                        pc.col_type
                    }
                })
            } else {
                parent_match
                    .and_then(|(_, ps)| ps.find_column(ref_col_name).map(|(_, pc)| pc.col_type))
            };
            if let Some(pt) = parent_col_type
                && !fk_column_types_compatible(new_col_def.col_type, pt)
            {
                return Err(SqlError::foreign_key_incompatible_types(
                    &new_col_def.name,
                    &fk.ref_table,
                    ref_col_name,
                    Some(new_col_ast.name.span),
                ));
            }
        }
    }

    // Validate incoming FKs referencing `(target_db, schema.name, old_col.name)`.
    for (other_key, other) in all_tables {
        let (other_db, _) = split_storage_table_key(other_key, eff_default);
        for fk in &other.foreign_keys {
            if !fk_targets_table(other_db, fk, target_db, &schema.name) {
                continue;
            }
            for (&child_cidx, ref_cname) in fk.columns.iter().zip(fk.ref_columns.iter()) {
                if ref_cname.eq_ignore_ascii_case(&old_col.name) {
                    let child_ct = if other_key == &target_storage_key && child_cidx == col_idx {
                        new_col_def.col_type
                    } else {
                        other.columns[child_cidx].col_type
                    };
                    if !fk_column_types_compatible(child_ct, new_col_def.col_type) {
                        return Err(SqlError::foreign_key_incompatible_types(
                            &other.columns[child_cidx].name,
                            &schema.name,
                            &new_col_def.name,
                            Some(new_col_ast.name.span),
                        ));
                    }
                }
            }
        }
    }

    new_schema.columns[col_idx] = new_col_def.clone();
    if new_schema.column_defaults.len() <= col_idx {
        new_schema
            .column_defaults
            .resize(new_schema.columns.len(), None);
    }
    new_schema.column_defaults[col_idx] = default_val;

    if new_col_ast.unique
        && new_schema.pk_index != Some(col_idx)
        && !new_schema
            .indexes
            .iter()
            .any(|ix| ix.unique && ix.columns.as_slice() == [col_idx])
    {
        let idx_name = allocate_auto_index_name(&new_col_def.name, &new_schema.indexes);
        new_schema.indexes.push(IndexDef {
            name: idx_name,
            columns: vec![col_idx],
            unique: true,
            root_page_id: 0,
        });
    }

    if let Some(ref inline_ref) = new_col_ast.references {
        let fk_ast = ForeignKeyAst {
            name: None,
            columns: vec![new_col_ast.name.clone()],
            ref_table: inline_ref.ref_table.clone(),
            ref_columns: vec![inline_ref.ref_column.clone()],
            on_delete: inline_ref.on_delete,
            on_update: inline_ref.on_update,
            span: inline_ref.span,
        };
        let fk = validate_fk_against_schemas(
            target_db,
            &new_schema.name,
            &new_schema.columns,
            &new_schema.foreign_keys,
            &fk_ast,
            &mut |db| {
                if db.eq_ignore_ascii_case(target_db) {
                    return Some(target_db.to_owned());
                }
                all_tables.iter().find_map(|(k, _)| {
                    let (k_db, _) = split_storage_table_key(k, eff_default);
                    k_db.eq_ignore_ascii_case(db).then(|| k_db.to_owned())
                })
            },
            &mut |db, name| {
                if db.eq_ignore_ascii_case(target_db) && name == new_schema.name {
                    return Some(new_schema.clone());
                }
                if let Some((k, s)) = find_table_in_all(all_tables, db, name, eff_default) {
                    if k == target_storage_key {
                        Some(new_schema.clone())
                    } else {
                        Some(s.clone())
                    }
                } else {
                    None
                }
            },
        )?;
        new_schema.foreign_keys.push(fk);
    }

    if renamed {
        for chk in &mut new_schema.check_constraints {
            chk.expr_sql = rewrite_check_constraint_column(
                &chk.expr_sql,
                &schema.name,
                &old_col.name,
                &new_col_def.name,
            );
        }
        // Update self-referencing FK ref_columns on `new_schema`.
        for fk in &mut new_schema.foreign_keys {
            if fk_targets_table(target_db, fk, target_db, &schema.name) {
                for rc in &mut fk.ref_columns {
                    if rc.eq_ignore_ascii_case(&old_col.name) {
                        *rc = new_col_def.name.clone();
                    }
                }
            }
        }
    }

    // Add any inline CHECK constraints specified on the modified column.
    for chk in &new_col_ast.checks {
        let chk_name = match &chk.name {
            Some(ident) => {
                if new_schema
                    .find_check_constraint(ident.name.as_ref())
                    .is_some()
                {
                    return Err(SqlError::duplicate_check_constraint(
                        ident.name.as_ref(),
                        Some(ident.span),
                    ));
                }
                ident.name.as_ref().to_owned()
            }
            None => allocate_auto_check_name(&new_schema.name, &new_schema.check_constraints),
        };
        let canonical_sql = validate_check_constraint_expr(
            &chk_name,
            chk.expr_sql,
            &new_schema,
            ctx,
            Some(&new_col_def.name),
        )?;
        new_schema.check_constraints.push(CheckConstraintDef {
            name: chk_name,
            expr_sql: canonical_sql,
        });
    }

    // Re-validate all existing CHECK constraint expressions against `new_schema`.
    for chk in &new_schema.check_constraints {
        validate_stored_check_constraint_expr(&chk.name, &chk.expr_sql, &new_schema, ctx)?;
    }

    // Convert all existing rows atomically (any conversion/NULL/CHECK error aborts cleanly!).
    let mut new_rows = Vec::with_capacity(existing_rows.len());
    let mut max_ai_val: u64 = 0;
    for (idx, mut row) in existing_rows.into_iter().enumerate() {
        let row_num = idx + 1;
        row[col_idx] =
            coerce_for_alter_column(&row[col_idx], &new_col_def, row_num, ctx.config.strict_mode)?;
        eval_check_constraints(&new_schema, &row, ctx, None)?;
        if new_col_def.auto_increment
            && let Some(v) = row[col_idx].as_i64()
            && v > 0
        {
            max_ai_val = max_ai_val.max(v as u64);
        }
        new_rows.push(row);
    }

    // Verify PK uniqueness on converted rows.
    if new_schema.has_pk() {
        let mut seen_pks: HashSet<Vec<u8>> = HashSet::with_capacity(new_rows.len());
        for row in &new_rows {
            let pk = encode_raw_pk(&new_schema, row)
                .map_err(SqlError::from)?
                .expect("table with PK encodes PK");
            if !seen_pks.insert(pk) {
                return Err(SqlError::duplicate_primary_key(
                    &new_schema.name,
                    &format_index_tuple_display(row, new_schema.pk_cols()),
                ));
            }
        }
    }

    // Verify all UNIQUE indexes on converted rows.
    for idx in &new_schema.indexes {
        if idx.unique {
            validate_unique_backfill_rows(&new_schema, idx, &new_rows)?;
        }
    }

    let next_ai = if new_col_def.auto_increment {
        existing_next_auto_inc
            .max(max_ai_val.saturating_add(1))
            .max(1)
    } else if new_schema.auto_increment_index().is_some() {
        existing_next_auto_inc.max(1)
    } else {
        1
    };

    let rename_pair = if renamed {
        Some((old_col.name.clone(), new_col_def.name))
    } else {
        None
    };

    Ok((new_schema, new_rows, next_ai, rename_pair))
}

/// Validates that migrating `old_schema` -> `new_schema` with `new_rows` does not orphan any
/// Validates in `O((N + M) log M)` that migrating `old_schema` -> `new_schema` with `new_rows`
/// does not orphan any affected outgoing foreign keys on `new_schema` (newly added inline
/// `REFERENCES`, or outgoing FKs referencing the modified column when its type changed) or any
/// incoming child foreign keys referencing `old_schema` when the modified parent column's type
/// changed (`Findings #3, #5, #6`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_alter_modify_fk_integrity<F>(
    old_schema: &TableSchema,
    new_schema: &TableSchema,
    old_col_name: &str,
    new_col_name: &str,
    new_rows: &[Vec<Value>],
    target_db: &str,
    eff_default: &str,
    all_tables: &[(String, TableSchema)],
    scan_table_rows: &mut F,
) -> Result<(), SqlError>
where
    F: FnMut(&str) -> Result<Vec<Vec<Value>>, SqlError>,
{
    let Some((col_idx, old_col)) = old_schema.find_column(old_col_name) else {
        return Ok(());
    };
    let type_changed = old_col.col_type != new_schema.columns[col_idx].col_type;
    let old_fk_count = old_schema.foreign_keys.len();
    let target_storage_key = encode_storage_table_key(target_db, &old_schema.name, eff_default);

    let mut row_cache: HashMap<String, Vec<Vec<Value>>> = HashMap::new();

    // 1. Outgoing FKs on `new_schema`: only check newly added inline FKs or existing outgoing FKs
    //    that involve the modified column when its type changed.
    for (fk_idx, fk) in new_schema.foreign_keys.iter().enumerate() {
        let is_new_fk = fk_idx >= old_fk_count;
        if !is_new_fk && !(type_changed && fk.columns.contains(&col_idx)) {
            continue;
        }
        let parent_db = fk.ref_db.as_deref().unwrap_or(target_db);
        let parent_match = find_table_in_all(all_tables, parent_db, &fk.ref_table, eff_default);
        let is_self = parent_match
            .map(|(pk, _)| pk == target_storage_key)
            .unwrap_or_else(|| {
                parent_db.eq_ignore_ascii_case(target_db)
                    && fk.ref_table.eq_ignore_ascii_case(&new_schema.name)
            });
        let (parent_key, parent_schema): (&str, &TableSchema) = if is_self {
            (target_storage_key.as_str(), new_schema)
        } else if let Some((pk, s)) = parent_match {
            (pk, s)
        } else {
            return Err(SqlError::cannot_add_or_update_child_row(
                &new_schema.name,
                &fk.name,
                &format_fk_col_names(new_schema, &fk.columns),
                &fk.ref_table,
                &fk.ref_columns.join(", "),
            ));
        };
        let Some(pcol_indices) = resolve_fk_ref_indices(parent_schema, &fk.ref_columns) else {
            return Err(SqlError::cannot_add_or_update_child_row(
                &new_schema.name,
                &fk.name,
                &format_fk_col_names(new_schema, &fk.columns),
                &fk.ref_table,
                &fk.ref_columns.join(", "),
            ));
        };
        if !is_self && !row_cache.contains_key(parent_key) {
            let rows = scan_table_rows(parent_key)?;
            row_cache.insert(parent_key.to_owned(), rows);
        }
        let parent_rows: &[Vec<Value>] = if is_self {
            new_rows
        } else {
            row_cache[parent_key].as_slice()
        };
        // Build parent key tuple set ONCE (`O(M log M)`), then probe each child row (`O(N log M)`).
        let mut parent_tuples: BTreeSet<Vec<&Value>> = BTreeSet::new();
        for pr in parent_rows {
            if pcol_indices.iter().all(|&i| !matches!(pr[i], Value::Null)) {
                parent_tuples.insert(pcol_indices.iter().map(|&i| &pr[i]).collect());
            }
        }
        let mut probe_tuple: Vec<&Value> = Vec::with_capacity(fk.columns.len());
        for row in new_rows {
            probe_tuple.clear();
            let mut has_null = false;
            for &c in &fk.columns {
                if matches!(row[c], Value::Null) {
                    has_null = true;
                    break;
                }
                probe_tuple.push(&row[c]);
            }
            if has_null {
                continue;
            }
            if !parent_tuples.contains(&probe_tuple) {
                return Err(SqlError::cannot_add_or_update_child_row(
                    &new_schema.name,
                    &fk.name,
                    &format_fk_col_names(new_schema, &fk.columns),
                    &fk.ref_table,
                    &fk.ref_columns.join(", "),
                ));
            }
        }
    }

    // 2. Incoming FKs from other tables referencing `(target_db, old_schema.name, old_col_name)`:
    //    only needed when the modified column's type changed (otherwise stored values are unchanged).
    if !type_changed {
        return Ok(());
    }
    for (other_key, other) in all_tables {
        if other_key == &target_storage_key {
            continue;
        }
        let (other_db, _) = split_storage_table_key(other_key, eff_default);
        for fk in &other.foreign_keys {
            if !fk_targets_table(other_db, fk, target_db, &old_schema.name) {
                continue;
            }
            if !fk
                .ref_columns
                .iter()
                .any(|rc| rc.eq_ignore_ascii_case(old_col_name))
            {
                continue;
            }
            let effective_ref_cols: Vec<String> = fk
                .ref_columns
                .iter()
                .map(|rc| {
                    if rc.eq_ignore_ascii_case(old_col_name) {
                        new_col_name.to_owned()
                    } else {
                        rc.clone()
                    }
                })
                .collect();
            let Some(pcol_indices) = resolve_fk_ref_indices(new_schema, &effective_ref_cols) else {
                return Err(SqlError::cannot_delete_or_update_parent_row(
                    &other.name,
                    &fk.name,
                    &format_fk_col_names(other, &fk.columns),
                    &old_schema.name,
                    &fk.ref_columns.join(", "),
                ));
            };
            if !row_cache.contains_key(other_key.as_str()) {
                let rows = scan_table_rows(other_key)?;
                row_cache.insert(other_key.clone(), rows);
            }
            let child_rows = row_cache[other_key.as_str()].as_slice();
            let mut migrated_parent_tuples: BTreeSet<Vec<&Value>> = BTreeSet::new();
            for pr in new_rows {
                if pcol_indices.iter().all(|&i| !matches!(pr[i], Value::Null)) {
                    migrated_parent_tuples.insert(pcol_indices.iter().map(|&i| &pr[i]).collect());
                }
            }
            let mut probe_tuple: Vec<&Value> = Vec::with_capacity(fk.columns.len());
            for crow in child_rows {
                probe_tuple.clear();
                let mut has_null = false;
                for &c in &fk.columns {
                    if matches!(crow[c], Value::Null) {
                        has_null = true;
                        break;
                    }
                    probe_tuple.push(&crow[c]);
                }
                if has_null {
                    continue;
                }
                if !migrated_parent_tuples.contains(&probe_tuple) {
                    return Err(SqlError::cannot_delete_or_update_parent_row(
                        &other.name,
                        &fk.name,
                        &format_fk_col_names(other, &fk.columns),
                        &old_schema.name,
                        &fk.ref_columns.join(", "),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_drop_primary_key(
    target_db: &str,
    eff_default: &str,
    schema: &TableSchema,
    all_tables: &[(String, TableSchema)],
    span: Option<Span>,
) -> Result<TableSchema, SqlError> {
    if !schema.has_pk() {
        return Err(SqlError::unknown_index("PRIMARY", span));
    }
    if let Some(ai_idx) = schema.auto_increment_index() {
        let covered_by_other_idx = schema
            .indexes
            .iter()
            .any(|ix| ix.columns.first() == Some(&ai_idx));
        if !covered_by_other_idx {
            return Err(SqlError::new(
                ErrorCategory::Constraint,
                1075,
                "42000",
                "Incorrect table definition; there can be only one auto column and it must be defined as a key",
                span,
            ));
        }
    }
    // Reject if any FK references this table's PK columns without another covering index.
    let pk_cols = schema.pk_cols();
    for (other_key, other) in all_tables {
        let (other_db, _) = split_storage_table_key(other_key, eff_default);
        for fk in &other.foreign_keys {
            if !fk_targets_table(other_db, fk, target_db, &schema.name) {
                continue;
            }
            let ref_idxs: Vec<usize> = fk
                .ref_columns
                .iter()
                .filter_map(|rc| schema.find_column(rc).map(|(i, _)| i))
                .collect();
            if pk_cols.starts_with(&ref_idxs) {
                let covered_elsewhere = schema
                    .indexes
                    .iter()
                    .any(|ix| ix.columns.starts_with(&ref_idxs));
                if !covered_elsewhere {
                    return Err(SqlError::cannot_drop_index_needed_by_fk("PRIMARY", span));
                }
            }
        }
    }
    let mut new_schema = schema.clone();
    new_schema.pk_index = None;
    new_schema.pk_columns.clear();
    for col in &mut new_schema.columns {
        col.primary_key = false;
    }
    Ok(new_schema)
}

fn exec_alter_table_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    stmt: &AlterTableStmt<'_>,
    ctx: EvalCtx<'_>,
) -> Result<u64, SqlError> {
    let eff_default = overlay
        .staged_default_db
        .as_deref()
        .unwrap_or(DEFAULT_DATABASE)
        .to_owned();
    let user = ctx.config.current_user.as_deref().unwrap_or("root");
    let host = ctx.config.current_host.as_str();
    let target = resolve_qualified_table_in_set(
        &stmt.table,
        ctx.config.database.as_deref(),
        &overlay.staged_databases,
        &eff_default,
        user,
        host,
        false,
    )?;
    let target_db = target.db;
    let storage_key = target.storage_key;
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };
    let entry = overlay
        .staged_entries
        .get(&storage_key)
        .ok_or_else(|| SqlError::unknown_table(stmt.table.table_name(), Some(stmt.table.span())))?
        .clone();
    let schema = entry.schema;
    let existing_next_auto_inc = entry.next_auto_inc;

    match &stmt.action {
        AlterTableAction::AddColumn(col_ast) => {
            let col_name = col_ast.name.name.as_ref();
            if schema.find_column(col_name).is_some() {
                return Err(SqlError::duplicate_column(
                    col_name,
                    Some(col_ast.name.span),
                ));
            }
            if col_ast.primary_key {
                if schema.has_pk() {
                    return Err(SqlError::multiple_primary_keys(Some(col_ast.name.span)));
                }
                return Err(SqlError::unsupported(
                    "ALTER TABLE ADD COLUMN PRIMARY KEY is not supported",
                    Some(col_ast.name.span),
                ));
            }
            if col_ast.auto_increment {
                return Err(SqlError::new(
                    ErrorCategory::Constraint,
                    1075,
                    "42000",
                    "Incorrect table definition; there can be only one auto column and it must be defined as a key",
                    Some(col_ast.name.span),
                ));
            }
            if col_ast.default_current_timestamp
                && (!matches!(
                    col_ast.col_type,
                    ColumnType::DateTime | ColumnType::Timestamp
                ) || col_ast.default_value.is_some())
            {
                return Err(SqlError::invalid_default(col_name, Some(col_ast.name.span)));
            }
            let col_def = ColumnDef {
                name: col_name.to_owned(),
                col_type: col_ast.col_type,
                not_null: col_ast.not_null,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: col_ast.default_current_timestamp,
            };
            if col_ast.unique {
                validate_key_column_type(&col_def, Some(col_ast.name.span))?;
            }
            let default_val = match &col_ast.default_value {
                Some(expr) => Some(evaluate_column_default(expr, &col_def, ctx)?),
                None => None,
            };
            let row_count = store
                .table_entry_count_in_tx(Some(&*overlay), &storage_key)
                .map_err(SqlError::from)?;
            if row_count > 0
                && col_def.not_null
                && default_val.is_none()
                && !col_def.default_current_timestamp
            {
                return Err(SqlError::invalid_use_of_null(
                    format!(
                        "Invalid use of NULL value: cannot add NOT NULL column '{col_name}' without DEFAULT to non-empty table '{}'",
                        schema.name
                    ),
                    Some(col_ast.name.span),
                ));
            }
            let backfill = if col_def.default_current_timestamp {
                Value::DateTime(ctx.now_utc_us)
            } else {
                default_val.clone().unwrap_or(Value::Null)
            };
            let unique_index = if col_ast.unique {
                let idx_name = allocate_auto_index_name(&col_def.name, &schema.indexes);
                if row_count > 1 && !matches!(backfill, Value::Null) {
                    return Err(SqlError::duplicate_key(
                        &schema.name,
                        &idx_name,
                        &backfill.to_string(),
                    ));
                }
                Some(IndexDef {
                    name: idx_name,
                    columns: vec![schema.columns.len()],
                    unique: true,
                    root_page_id: 0,
                })
            } else {
                None
            };
            let foreign_key = if let Some(ref inline_ref) = col_ast.references {
                let mut cols_with_new = schema.columns.clone();
                cols_with_new.push(col_def.clone());
                let fk_ast = ForeignKeyAst {
                    name: None,
                    columns: vec![col_ast.name.clone()],
                    ref_table: inline_ref.ref_table.clone(),
                    ref_columns: vec![inline_ref.ref_column.clone()],
                    on_delete: inline_ref.on_delete,
                    on_update: inline_ref.on_update,
                    span: inline_ref.span,
                };
                let dbs_snap = overlay.staged_databases.clone();
                let fk = validate_fk_against_schemas(
                    &target_db,
                    &schema.name,
                    &cols_with_new,
                    &schema.foreign_keys,
                    &fk_ast,
                    &mut |req_db| resolve_database_in_set(&dbs_snap, req_db).map(str::to_owned),
                    &mut |parent_db, name| {
                        resolve_table_key_ci_in_map(
                            &overlay.staged_entries,
                            parent_db,
                            name,
                            &eff_default,
                        )
                        .and_then(|k| overlay.staged_entries.get(k))
                        .map(|e| e.schema.clone())
                    },
                )?;
                if row_count > 0 && !matches!(backfill, Value::Null) {
                    let parent_db = fk.ref_db.as_deref().unwrap_or(&target_db);
                    let exists = parent_has_tuple_persistent(
                        store,
                        Some(&*overlay),
                        parent_db,
                        &fk.ref_table,
                        &fk.ref_columns,
                        std::slice::from_ref(&backfill),
                    )?;
                    if !exists {
                        return Err(SqlError::cannot_add_or_update_child_row(
                            &schema.name,
                            &fk.name,
                            &col_def.name,
                            &fk.ref_table,
                            &fk.ref_columns.join(", "),
                        ));
                    }
                }
                Some(fk)
            } else {
                None
            };
            // Validate inline CHECK constraints on the newly added column.
            let mut new_checks: Vec<CheckConstraintDef> = Vec::new();
            if !col_ast.checks.is_empty() {
                let mut tmp_schema = schema.clone();
                tmp_schema.columns.push(col_def.clone());
                for chk in &col_ast.checks {
                    let chk_name = match &chk.name {
                        Some(ident) => {
                            if tmp_schema
                                .find_check_constraint(ident.name.as_ref())
                                .is_some()
                            {
                                return Err(SqlError::duplicate_check_constraint(
                                    ident.name.as_ref(),
                                    Some(ident.span),
                                ));
                            }
                            ident.name.as_ref().to_owned()
                        }
                        None => allocate_auto_check_name(
                            &tmp_schema.name,
                            &tmp_schema.check_constraints,
                        ),
                    };
                    let canonical_sql = validate_check_constraint_expr(
                        &chk_name,
                        chk.expr_sql,
                        &tmp_schema,
                        ctx,
                        Some(&col_def.name),
                    )?;
                    let def = CheckConstraintDef {
                        name: chk_name,
                        expr_sql: canonical_sql,
                    };
                    tmp_schema.check_constraints.push(def.clone());
                    new_checks.push(def);
                }
                if row_count > 0 {
                    let existing = store
                        .scan_rows_in_tx(Some(&*overlay), &storage_key)
                        .map_err(SqlError::from)?;
                    for (_, mut row) in existing {
                        row.push(backfill.clone());
                        eval_check_constraints(&tmp_schema, &row, ctx, None)?;
                    }
                }
            }

            let added_rows = store
                .alter_table_add_column_in_tx(
                    overlay,
                    &storage_key,
                    col_def,
                    default_val,
                    backfill,
                    unique_index,
                    foreign_key,
                )
                .map_err(SqlError::from)?;
            for chk in new_checks {
                store
                    .alter_table_add_check_in_tx(overlay, &storage_key, chk)
                    .map_err(SqlError::from)?;
            }
            Ok(added_rows)
        }
        AlterTableAction::DropColumn(col_ident) => {
            let all_schemas: Vec<(String, TableSchema)> = overlay
                .staged_entries
                .iter()
                .map(|(k, e)| (k.clone(), e.schema.clone()))
                .collect();
            let existing_rows: Vec<Vec<Value>> = store
                .scan_rows_in_tx(Some(&*overlay), &storage_key)
                .map_err(SqlError::from)?
                .into_iter()
                .map(|(_, r)| r)
                .collect();
            let col_idx = validate_drop_column_safety(
                &target_db,
                &schema,
                col_ident,
                &all_schemas,
                &eff_default,
                &existing_rows,
            )?;
            store
                .alter_table_drop_column_in_tx(overlay, &storage_key, col_idx)
                .map_err(SqlError::from)
        }
        AlterTableAction::RenameTable(new_target) => {
            let raw_new_db = new_target.schema_name().unwrap_or(&target_db);
            if is_reserved_database_name(raw_new_db) {
                return Err(SqlError::db_access_denied(
                    user,
                    host,
                    raw_new_db,
                    Some(new_target.span()),
                ));
            }
            let new_db = resolve_database_in_set(&overlay.staged_databases, raw_new_db)
                .map(str::to_owned)
                .ok_or_else(|| SqlError::unknown_database(raw_new_db, Some(new_target.span())))?;
            let new_name = new_target.table_name();
            validate_table_name(new_name, Some(new_target.span()))?;
            let new_key = encode_storage_table_key(&new_db, new_name, &eff_default);
            if new_key == storage_key {
                return Ok(0);
            }
            if overlay.staged_entries.keys().any(|k| {
                let (k_db, k_tbl) = split_storage_table_key(k, &eff_default);
                k != &storage_key
                    && k_db.eq_ignore_ascii_case(&new_db)
                    && k_tbl.eq_ignore_ascii_case(new_name)
            }) || overlay.staged_views.keys().any(|k| {
                let (k_db, k_view) = split_storage_table_key(k, &eff_default);
                k_db.eq_ignore_ascii_case(&new_db) && k_view.eq_ignore_ascii_case(new_name)
            }) {
                return Err(SqlError::duplicate_table(new_name, Some(new_target.span())));
            }
            store
                .alter_table_rename_keyed_in_tx(overlay, &storage_key, &new_key, new_name)
                .map_err(SqlError::from)?;
            Ok(0)
        }
        AlterTableAction::AddIndex {
            name,
            columns,
            unique,
            ..
        } => {
            let index = build_index_def_for_alter(&schema, name.as_ref(), columns, *unique)?;
            if index.unique {
                let existing: Vec<Vec<Value>> = store
                    .scan_rows_in_tx(Some(&*overlay), &storage_key)
                    .map_err(SqlError::from)?
                    .into_iter()
                    .map(|(_, r)| r)
                    .collect();
                validate_unique_backfill_rows(&schema, &index, &existing)?;
            }
            store
                .create_index_in_tx(overlay, &storage_key, index)
                .map_err(SqlError::from)?;
            Ok(0)
        }
        AlterTableAction::DropIndex(idx_ident) => {
            let (pos, _) = schema.find_index(idx_ident.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_index(idx_ident.name.as_ref(), Some(idx_ident.span))
            })?;
            store
                .drop_index_in_tx(overlay, &storage_key, pos)
                .map_err(SqlError::from)?;
            Ok(0)
        }
        AlterTableAction::AddForeignKey(fk_ast) => {
            let dbs_snap = overlay.staged_databases.clone();
            let fk = validate_fk_against_schemas(
                &target_db,
                &schema.name,
                &schema.columns,
                &schema.foreign_keys,
                fk_ast,
                &mut |req_db| resolve_database_in_set(&dbs_snap, req_db).map(str::to_owned),
                &mut |parent_db, name| {
                    resolve_table_key_ci_in_map(
                        &overlay.staged_entries,
                        parent_db,
                        name,
                        &eff_default,
                    )
                    .and_then(|k| overlay.staged_entries.get(k))
                    .map(|e| e.schema.clone())
                },
            )?;
            let existing = store
                .scan_rows_in_tx(Some(&*overlay), &storage_key)
                .map_err(SqlError::from)?;
            let parent_db = fk.ref_db.as_deref().unwrap_or(&target_db);
            for (_, row) in &existing {
                let Some(tuple) = extract_fk_tuple(row, &fk.columns) else {
                    continue;
                };
                let exists = parent_has_tuple_persistent(
                    store,
                    Some(&*overlay),
                    parent_db,
                    &fk.ref_table,
                    &fk.ref_columns,
                    &tuple,
                )?;
                if !exists {
                    return Err(SqlError::cannot_add_or_update_child_row(
                        &schema.name,
                        &fk.name,
                        &format_fk_col_names(&schema, &fk.columns),
                        &fk.ref_table,
                        &fk.ref_columns.join(", "),
                    ));
                }
            }
            store
                .alter_table_add_foreign_key_in_tx(overlay, &storage_key, fk)
                .map_err(SqlError::from)?;
            Ok(0)
        }
        AlterTableAction::DropForeignKey(fk_ident) => {
            let (pos, _) = schema
                .find_foreign_key(fk_ident.name.as_ref())
                .ok_or_else(|| {
                    SqlError::unknown_index(fk_ident.name.as_ref(), Some(fk_ident.span))
                })?;
            store
                .alter_table_drop_foreign_key_in_tx(overlay, &storage_key, pos)
                .map_err(SqlError::from)?;
            Ok(0)
        }
        AlterTableAction::ModifyColumn(col_ast) => {
            let all_tables: Vec<(String, TableSchema)> = overlay
                .staged_entries
                .iter()
                .map(|(k, e)| (k.clone(), e.schema.clone()))
                .collect();
            let existing_rows: Vec<Vec<Value>> = store
                .scan_rows_in_tx(Some(&*overlay), &storage_key)
                .map_err(SqlError::from)?
                .into_iter()
                .map(|(_, r)| r)
                .collect();
            let (new_schema, new_rows, new_ai, _) = plan_modify_or_change_column(
                &schema,
                &col_ast.name,
                col_ast,
                &target_db,
                &eff_default,
                &all_tables,
                existing_rows,
                existing_next_auto_inc,
                ctx,
            )?;
            validate_alter_modify_fk_integrity(
                &schema,
                &new_schema,
                col_ast.name.name.as_ref(),
                col_ast.name.name.as_ref(),
                &new_rows,
                &target_db,
                &eff_default,
                &all_tables,
                &mut |tbl| {
                    Ok(store
                        .scan_rows_in_tx(Some(&*overlay), tbl)
                        .map_err(SqlError::from)?
                        .into_iter()
                        .map(|(_, r)| r)
                        .collect())
                },
            )?;
            store
                .alter_table_rebuild_in_tx(
                    overlay,
                    &storage_key,
                    new_schema,
                    new_rows,
                    new_ai,
                    None,
                )
                .map_err(SqlError::from)
        }
        AlterTableAction::ChangeColumn { old_name, new_col } => {
            let all_tables: Vec<(String, TableSchema)> = overlay
                .staged_entries
                .iter()
                .map(|(k, e)| (k.clone(), e.schema.clone()))
                .collect();
            let existing_rows: Vec<Vec<Value>> = store
                .scan_rows_in_tx(Some(&*overlay), &storage_key)
                .map_err(SqlError::from)?
                .into_iter()
                .map(|(_, r)| r)
                .collect();
            let (new_schema, new_rows, new_ai, rename_pair) = plan_modify_or_change_column(
                &schema,
                old_name,
                new_col,
                &target_db,
                &eff_default,
                &all_tables,
                existing_rows,
                existing_next_auto_inc,
                ctx,
            )?;
            validate_alter_modify_fk_integrity(
                &schema,
                &new_schema,
                old_name.name.as_ref(),
                new_col.name.name.as_ref(),
                &new_rows,
                &target_db,
                &eff_default,
                &all_tables,
                &mut |tbl| {
                    Ok(store
                        .scan_rows_in_tx(Some(&*overlay), tbl)
                        .map_err(SqlError::from)?
                        .into_iter()
                        .map(|(_, r)| r)
                        .collect())
                },
            )?;
            store
                .alter_table_rebuild_in_tx(
                    overlay,
                    &storage_key,
                    new_schema,
                    new_rows,
                    new_ai,
                    rename_pair.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
                )
                .map_err(SqlError::from)
        }
        AlterTableAction::RenameColumn { old_name, new_name } => {
            let (col_idx, old_col) =
                schema.find_column(old_name.name.as_ref()).ok_or_else(|| {
                    SqlError::unknown_column(
                        old_name.name.as_ref(),
                        &schema.name,
                        Some(old_name.span),
                    )
                })?;
            let new_cname = new_name.name.as_ref();
            if old_col.name == new_cname {
                return Ok(0);
            }
            if !old_col.name.eq_ignore_ascii_case(new_cname)
                && schema.find_column(new_cname).is_some()
            {
                return Err(SqlError::duplicate_column(new_cname, Some(new_name.span)));
            }
            let updated_checks: Vec<CheckConstraintDef> = schema
                .check_constraints
                .iter()
                .map(|chk| CheckConstraintDef {
                    name: chk.name.clone(),
                    expr_sql: rewrite_check_constraint_column(
                        &chk.expr_sql,
                        &schema.name,
                        &old_col.name,
                        new_cname,
                    ),
                })
                .collect();
            store
                .alter_table_rename_column_in_tx(
                    overlay,
                    &storage_key,
                    col_idx,
                    &old_col.name,
                    new_cname,
                    updated_checks,
                )
                .map_err(SqlError::from)?;
            Ok(0)
        }
        AlterTableAction::DropPrimaryKey(_) => {
            let all_tables: Vec<(String, TableSchema)> = overlay
                .staged_entries
                .iter()
                .map(|(k, e)| (k.clone(), e.schema.clone()))
                .collect();
            let new_schema = validate_drop_primary_key(
                &target_db,
                &eff_default,
                &schema,
                &all_tables,
                Some(stmt.table.span()),
            )?;
            let existing_rows: Vec<Vec<Value>> = store
                .scan_rows_in_tx(Some(&*overlay), &storage_key)
                .map_err(SqlError::from)?
                .into_iter()
                .map(|(_, r)| r)
                .collect();
            store
                .alter_table_rebuild_in_tx(
                    overlay,
                    &storage_key,
                    new_schema,
                    existing_rows,
                    existing_next_auto_inc,
                    None,
                )
                .map_err(SqlError::from)
        }
        AlterTableAction::AddCheck(chk_ast) => {
            let chk_name = match &chk_ast.name {
                Some(ident) => {
                    if schema.find_check_constraint(ident.name.as_ref()).is_some() {
                        return Err(SqlError::duplicate_check_constraint(
                            ident.name.as_ref(),
                            Some(ident.span),
                        ));
                    }
                    ident.name.as_ref().to_owned()
                }
                None => allocate_auto_check_name(&schema.name, &schema.check_constraints),
            };
            let canonical_sql =
                validate_check_constraint_expr(&chk_name, chk_ast.expr_sql, &schema, ctx, None)?;
            let mut tmp_schema = schema.clone();
            let chk_def = CheckConstraintDef {
                name: chk_name,
                expr_sql: canonical_sql,
            };
            tmp_schema.check_constraints.push(chk_def.clone());
            let existing = store
                .scan_rows_in_tx(Some(&*overlay), &storage_key)
                .map_err(SqlError::from)?;
            for (_, row) in &existing {
                eval_check_constraints(&tmp_schema, row, ctx, Some(chk_ast.span))?;
            }
            store
                .alter_table_add_check_in_tx(overlay, &storage_key, chk_def)
                .map_err(SqlError::from)?;
            Ok(0)
        }
        AlterTableAction::DropCheck {
            name,
            is_generic_constraint: is_constraint,
        } => {
            if let Some((pos, _)) = schema.find_check_constraint(name.name.as_ref()) {
                store
                    .alter_table_drop_check_in_tx(overlay, &storage_key, pos)
                    .map_err(SqlError::from)?;
                Ok(0)
            } else if *is_constraint
                && let Some((fk_pos, _)) = schema.find_foreign_key(name.name.as_ref())
            {
                store
                    .alter_table_drop_foreign_key_in_tx(overlay, &storage_key, fk_pos)
                    .map_err(SqlError::from)?;
                Ok(0)
            } else {
                Err(SqlError::constraint_does_not_exist(
                    name.name.as_ref(),
                    Some(name.span),
                ))
            }
        }
    }
}

fn exec_alter_table_in_memory(
    tables: &mut BTreeMap<String, Table>,
    views: Option<&BTreeMap<String, ViewDef>>,
    databases: &BTreeSet<String>,
    eff_default: &str,
    stmt: &AlterTableStmt<'_>,
    ctx: EvalCtx<'_>,
) -> Result<u64, SqlError> {
    let user = ctx.config.current_user.as_deref().unwrap_or("root");
    let host = ctx.config.current_host.as_str();
    let target = resolve_qualified_table_in_set(
        &stmt.table,
        ctx.config.database.as_deref(),
        databases,
        eff_default,
        user,
        host,
        false,
    )?;
    let target_db = target.db;
    let storage_key = target.storage_key;
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };
    let (schema, existing_next_auto_inc) = tables
        .get(&storage_key)
        .map(|t| (t.schema.clone(), t.next_auto_inc))
        .ok_or_else(|| SqlError::unknown_table(stmt.table.table_name(), Some(stmt.table.span())))?;

    match &stmt.action {
        AlterTableAction::AddColumn(col_ast) => {
            let col_name = col_ast.name.name.as_ref();
            if schema.find_column(col_name).is_some() {
                return Err(SqlError::duplicate_column(
                    col_name,
                    Some(col_ast.name.span),
                ));
            }
            if col_ast.primary_key {
                if schema.has_pk() {
                    return Err(SqlError::multiple_primary_keys(Some(col_ast.name.span)));
                }
                return Err(SqlError::unsupported(
                    "ALTER TABLE ADD COLUMN PRIMARY KEY is not supported",
                    Some(col_ast.name.span),
                ));
            }
            if col_ast.auto_increment {
                return Err(SqlError::new(
                    ErrorCategory::Constraint,
                    1075,
                    "42000",
                    "Incorrect table definition; there can be only one auto column and it must be defined as a key",
                    Some(col_ast.name.span),
                ));
            }
            if col_ast.default_current_timestamp
                && (!matches!(
                    col_ast.col_type,
                    ColumnType::DateTime | ColumnType::Timestamp
                ) || col_ast.default_value.is_some())
            {
                return Err(SqlError::invalid_default(col_name, Some(col_ast.name.span)));
            }
            let col_def = ColumnDef {
                name: col_name.to_owned(),
                col_type: col_ast.col_type,
                not_null: col_ast.not_null,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: col_ast.default_current_timestamp,
            };
            if col_ast.unique {
                validate_key_column_type(&col_def, Some(col_ast.name.span))?;
            }
            let default_val = match &col_ast.default_value {
                Some(expr) => Some(evaluate_column_default(expr, &col_def, ctx)?),
                None => None,
            };
            let row_count = tables.get(&storage_key).expect("table exists").row_count() as u64;
            if row_count > 0
                && col_def.not_null
                && default_val.is_none()
                && !col_def.default_current_timestamp
            {
                return Err(SqlError::invalid_use_of_null(
                    format!(
                        "Invalid use of NULL value: cannot add NOT NULL column '{col_name}' without DEFAULT to non-empty table '{}'",
                        schema.name
                    ),
                    Some(col_ast.name.span),
                ));
            }
            let backfill = if col_def.default_current_timestamp {
                Value::DateTime(ctx.now_utc_us)
            } else {
                default_val.clone().unwrap_or(Value::Null)
            };
            let unique_index = if col_ast.unique {
                let idx_name = allocate_auto_index_name(&col_def.name, &schema.indexes);
                if row_count > 1 && !matches!(backfill, Value::Null) {
                    return Err(SqlError::duplicate_key(
                        &schema.name,
                        &idx_name,
                        &backfill.to_string(),
                    ));
                }
                Some(IndexDef {
                    name: idx_name,
                    columns: vec![schema.columns.len()],
                    unique: true,
                    root_page_id: 0,
                })
            } else {
                None
            };
            let foreign_key = if let Some(ref inline_ref) = col_ast.references {
                let mut cols_with_new = schema.columns.clone();
                cols_with_new.push(col_def.clone());
                let fk_ast = ForeignKeyAst {
                    name: None,
                    columns: vec![col_ast.name.clone()],
                    ref_table: inline_ref.ref_table.clone(),
                    ref_columns: vec![inline_ref.ref_column.clone()],
                    on_delete: inline_ref.on_delete,
                    on_update: inline_ref.on_update,
                    span: inline_ref.span,
                };
                let fk = validate_fk_against_schemas(
                    &target_db,
                    &schema.name,
                    &cols_with_new,
                    &schema.foreign_keys,
                    &fk_ast,
                    &mut |req_db| resolve_database_in_set(databases, req_db).map(str::to_owned),
                    &mut |parent_db, name| {
                        resolve_table_key_ci_in_map(tables, parent_db, name, eff_default)
                            .and_then(|k| tables.get(k))
                            .map(|t| t.schema.clone())
                    },
                )?;
                let parent_db = fk.ref_db.as_deref().unwrap_or(&target_db);
                if row_count > 0
                    && !matches!(backfill, Value::Null)
                    && !parent_has_tuple_in_memory(
                        tables,
                        parent_db,
                        &fk.ref_table,
                        &fk.ref_columns,
                        std::slice::from_ref(&backfill),
                        eff_default,
                    )?
                {
                    return Err(SqlError::cannot_add_or_update_child_row(
                        &schema.name,
                        &fk.name,
                        &col_def.name,
                        &fk.ref_table,
                        &fk.ref_columns.join(", "),
                    ));
                }
                Some(fk)
            } else {
                None
            };
            let mut new_checks: Vec<CheckConstraintDef> = Vec::new();
            if !col_ast.checks.is_empty() {
                let mut tmp_schema = schema.clone();
                tmp_schema.columns.push(col_def.clone());
                for chk in &col_ast.checks {
                    let chk_name = match &chk.name {
                        Some(ident) => {
                            if tmp_schema
                                .find_check_constraint(ident.name.as_ref())
                                .is_some()
                            {
                                return Err(SqlError::duplicate_check_constraint(
                                    ident.name.as_ref(),
                                    Some(ident.span),
                                ));
                            }
                            ident.name.as_ref().to_owned()
                        }
                        None => allocate_auto_check_name(
                            &tmp_schema.name,
                            &tmp_schema.check_constraints,
                        ),
                    };
                    let canonical_sql = validate_check_constraint_expr(
                        &chk_name,
                        chk.expr_sql,
                        &tmp_schema,
                        ctx,
                        Some(&col_def.name),
                    )?;
                    let def = CheckConstraintDef {
                        name: chk_name,
                        expr_sql: canonical_sql,
                    };
                    tmp_schema.check_constraints.push(def.clone());
                    new_checks.push(def);
                }
                if row_count > 0 {
                    let tbl = tables.get(&storage_key).expect("table exists");
                    for row in tbl.rows.values() {
                        let mut r = row.clone();
                        r.push(backfill.clone());
                        eval_check_constraints(&tmp_schema, &r, ctx, None)?;
                    }
                }
            }
            let tbl = tables.get_mut(&storage_key).expect("table exists");
            tbl.add_column(col_def, default_val, backfill, unique_index, foreign_key)
                .map_err(SqlError::from)?;
            tbl.schema.check_constraints.extend(new_checks);
            Ok(row_count)
        }
        AlterTableAction::DropColumn(col_ident) => {
            let all_schemas: Vec<(String, TableSchema)> = tables
                .iter()
                .map(|(k, t)| (k.clone(), t.schema.clone()))
                .collect();
            let existing_rows: Vec<Vec<Value>> = tables
                .get(&storage_key)
                .expect("table exists")
                .rows
                .values()
                .cloned()
                .collect();
            let row_count = existing_rows.len() as u64;
            let col_idx = validate_drop_column_safety(
                &target_db,
                &schema,
                col_ident,
                &all_schemas,
                eff_default,
                &existing_rows,
            )?;
            drop(existing_rows);
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .drop_column(col_idx)
                .map_err(SqlError::from)?;
            Ok(row_count)
        }
        AlterTableAction::RenameTable(new_target) => {
            let raw_new_db = new_target.schema_name().unwrap_or(&target_db);
            if is_reserved_database_name(raw_new_db) {
                return Err(SqlError::db_access_denied(
                    user,
                    host,
                    raw_new_db,
                    Some(new_target.span()),
                ));
            }
            let new_db = resolve_database_in_set(databases, raw_new_db)
                .map(str::to_owned)
                .ok_or_else(|| SqlError::unknown_database(raw_new_db, Some(new_target.span())))?;
            let new_name = new_target.table_name();
            validate_table_name(new_name, Some(new_target.span()))?;
            let new_key = encode_storage_table_key(&new_db, new_name, eff_default);
            if new_key == storage_key {
                return Ok(0);
            }
            if tables.keys().any(|k| {
                let (k_db, k_tbl) = split_storage_table_key(k, eff_default);
                k != &storage_key
                    && k_db.eq_ignore_ascii_case(&new_db)
                    && k_tbl.eq_ignore_ascii_case(new_name)
            }) || views.is_some_and(|vs| {
                vs.keys().any(|k| {
                    let (k_db, k_view) = split_storage_table_key(k, eff_default);
                    k_db.eq_ignore_ascii_case(&new_db) && k_view.eq_ignore_ascii_case(new_name)
                })
            }) {
                return Err(SqlError::duplicate_table(new_name, Some(new_target.span())));
            }
            let mut tbl = tables.remove(&storage_key).expect("table exists");
            tbl.schema.name = new_name.to_owned();
            for chk in &mut tbl.schema.check_constraints {
                chk.expr_sql =
                    rewrite_check_constraint_table(&chk.expr_sql, &schema.name, new_name);
            }
            let cross_db_move = !target_db.eq_ignore_ascii_case(&new_db);
            if cross_db_move {
                for fk in &mut tbl.schema.foreign_keys {
                    let parent_db = fk.ref_db.as_deref().unwrap_or(&target_db);
                    if parent_db.eq_ignore_ascii_case(&target_db) && fk.ref_table == schema.name {
                        fk.ref_db = None;
                        fk.ref_table = new_name.to_owned();
                    } else if parent_db.eq_ignore_ascii_case(&new_db) {
                        fk.ref_db = None;
                    } else {
                        fk.ref_db = Some(parent_db.to_owned());
                    }
                }
            }
            tables.insert(new_key.clone(), tbl);
            for (child_key, t) in tables.iter_mut() {
                if child_key == &new_key && cross_db_move {
                    continue;
                }
                let (child_db, _) = split_storage_table_key(child_key, eff_default);
                for fk in &mut t.schema.foreign_keys {
                    if fk_targets_table(child_db, fk, &target_db, &schema.name) {
                        fk.ref_table = new_name.to_owned();
                        fk.ref_db = if child_db.eq_ignore_ascii_case(&new_db) {
                            None
                        } else {
                            Some(new_db.clone())
                        };
                    }
                }
            }
            Ok(0)
        }
        AlterTableAction::AddIndex {
            name,
            columns,
            unique,
            ..
        } => {
            let index = build_index_def_for_alter(&schema, name.as_ref(), columns, *unique)?;
            if index.unique {
                let rows: Vec<Vec<Value>> = tables
                    .get(&storage_key)
                    .expect("table exists")
                    .rows
                    .values()
                    .cloned()
                    .collect();
                validate_unique_backfill_rows(&schema, &index, &rows)?;
            }
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .add_index(index)
                .map_err(SqlError::from)?;
            Ok(0)
        }
        AlterTableAction::DropIndex(idx_ident) => {
            let (pos, _) = schema.find_index(idx_ident.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_index(idx_ident.name.as_ref(), Some(idx_ident.span))
            })?;
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .drop_index(pos);
            Ok(0)
        }
        AlterTableAction::AddForeignKey(fk_ast) => {
            let fk = validate_fk_against_schemas(
                &target_db,
                &schema.name,
                &schema.columns,
                &schema.foreign_keys,
                fk_ast,
                &mut |req_db| resolve_database_in_set(databases, req_db).map(str::to_owned),
                &mut |parent_db, name| {
                    resolve_table_key_ci_in_map(tables, parent_db, name, eff_default)
                        .and_then(|k| tables.get(k))
                        .map(|t| t.schema.clone())
                },
            )?;
            let existing: Vec<Vec<Value>> = tables
                .get(&storage_key)
                .expect("table exists")
                .rows
                .values()
                .cloned()
                .collect();
            let parent_db = fk.ref_db.as_deref().unwrap_or(&target_db);
            for row in &existing {
                let Some(tuple) = extract_fk_tuple(row, &fk.columns) else {
                    continue;
                };
                if !parent_has_tuple_in_memory(
                    tables,
                    parent_db,
                    &fk.ref_table,
                    &fk.ref_columns,
                    &tuple,
                    eff_default,
                )? {
                    return Err(SqlError::cannot_add_or_update_child_row(
                        &schema.name,
                        &fk.name,
                        &format_fk_col_names(&schema, &fk.columns),
                        &fk.ref_table,
                        &fk.ref_columns.join(", "),
                    ));
                }
            }
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .schema
                .foreign_keys
                .push(fk);
            Ok(0)
        }
        AlterTableAction::DropForeignKey(fk_ident) => {
            let (pos, _) = schema
                .find_foreign_key(fk_ident.name.as_ref())
                .ok_or_else(|| {
                    SqlError::unknown_index(fk_ident.name.as_ref(), Some(fk_ident.span))
                })?;
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .schema
                .foreign_keys
                .remove(pos);
            Ok(0)
        }
        AlterTableAction::ModifyColumn(col_ast) => {
            let all_tables: Vec<(String, TableSchema)> = tables
                .iter()
                .map(|(k, t)| (k.clone(), t.schema.clone()))
                .collect();
            let existing_rows: Vec<Vec<Value>> = tables
                .get(&storage_key)
                .expect("table exists")
                .rows
                .values()
                .cloned()
                .collect();
            let row_count = existing_rows.len() as u64;
            let (new_schema, new_rows, new_ai, _) = plan_modify_or_change_column(
                &schema,
                &col_ast.name,
                col_ast,
                &target_db,
                eff_default,
                &all_tables,
                existing_rows,
                existing_next_auto_inc,
                ctx,
            )?;
            validate_alter_modify_fk_integrity(
                &schema,
                &new_schema,
                col_ast.name.name.as_ref(),
                col_ast.name.name.as_ref(),
                &new_rows,
                &target_db,
                eff_default,
                &all_tables,
                &mut |tbl| {
                    Ok(tables
                        .get(tbl)
                        .map(|t| t.rows.values().cloned().collect())
                        .unwrap_or_default())
                },
            )?;
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .rebuild_with_schema(new_schema, new_rows, new_ai)
                .map_err(SqlError::from)?;
            Ok(row_count)
        }
        AlterTableAction::ChangeColumn { old_name, new_col } => {
            let all_tables: Vec<(String, TableSchema)> = tables
                .iter()
                .map(|(k, t)| (k.clone(), t.schema.clone()))
                .collect();
            let existing_rows: Vec<Vec<Value>> = tables
                .get(&storage_key)
                .expect("table exists")
                .rows
                .values()
                .cloned()
                .collect();
            let row_count = existing_rows.len() as u64;
            let (new_schema, new_rows, new_ai, rename_pair) = plan_modify_or_change_column(
                &schema,
                old_name,
                new_col,
                &target_db,
                eff_default,
                &all_tables,
                existing_rows,
                existing_next_auto_inc,
                ctx,
            )?;
            validate_alter_modify_fk_integrity(
                &schema,
                &new_schema,
                old_name.name.as_ref(),
                new_col.name.name.as_ref(),
                &new_rows,
                &target_db,
                eff_default,
                &all_tables,
                &mut |tbl| {
                    Ok(tables
                        .get(tbl)
                        .map(|t| t.rows.values().cloned().collect())
                        .unwrap_or_default())
                },
            )?;
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .rebuild_with_schema(new_schema, new_rows, new_ai)
                .map_err(SqlError::from)?;
            if let Some((old_cname, new_cname)) = rename_pair {
                for (other_key, other_tbl) in tables.iter_mut() {
                    let (other_db, _) = split_storage_table_key(other_key, eff_default);
                    for fk in &mut other_tbl.schema.foreign_keys {
                        if fk_targets_table(other_db, fk, &target_db, &schema.name) {
                            for rc in &mut fk.ref_columns {
                                if rc.eq_ignore_ascii_case(&old_cname) {
                                    *rc = new_cname.clone();
                                }
                            }
                        }
                    }
                }
            }
            Ok(row_count)
        }
        AlterTableAction::RenameColumn { old_name, new_name } => {
            let (col_idx, old_col) =
                schema.find_column(old_name.name.as_ref()).ok_or_else(|| {
                    SqlError::unknown_column(
                        old_name.name.as_ref(),
                        &schema.name,
                        Some(old_name.span),
                    )
                })?;
            let new_cname = new_name.name.as_ref();
            if old_col.name == new_cname {
                return Ok(0);
            }
            if !old_col.name.eq_ignore_ascii_case(new_cname)
                && schema.find_column(new_cname).is_some()
            {
                return Err(SqlError::duplicate_column(new_cname, Some(new_name.span)));
            }
            let old_cname = old_col.name.clone();
            let tbl = tables.get_mut(&storage_key).expect("table exists");
            tbl.schema.columns[col_idx].name = new_cname.to_owned();
            for chk in &mut tbl.schema.check_constraints {
                chk.expr_sql = rewrite_check_constraint_column(
                    &chk.expr_sql,
                    &schema.name,
                    &old_cname,
                    new_cname,
                );
            }
            for (other_key, other_tbl) in tables.iter_mut() {
                let (other_db, _) = split_storage_table_key(other_key, eff_default);
                for fk in &mut other_tbl.schema.foreign_keys {
                    if fk_targets_table(other_db, fk, &target_db, &schema.name) {
                        for rc in &mut fk.ref_columns {
                            if rc.eq_ignore_ascii_case(&old_cname) {
                                *rc = new_cname.to_owned();
                            }
                        }
                    }
                }
            }
            Ok(0)
        }
        AlterTableAction::DropPrimaryKey(_) => {
            let all_tables: Vec<(String, TableSchema)> = tables
                .iter()
                .map(|(k, t)| (k.clone(), t.schema.clone()))
                .collect();
            let new_schema = validate_drop_primary_key(
                &target_db,
                eff_default,
                &schema,
                &all_tables,
                Some(stmt.table.span()),
            )?;
            let existing_rows: Vec<Vec<Value>> = tables
                .get(&storage_key)
                .expect("table exists")
                .rows
                .values()
                .cloned()
                .collect();
            let row_count = existing_rows.len() as u64;
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .rebuild_with_schema(new_schema, existing_rows, existing_next_auto_inc)
                .map_err(SqlError::from)?;
            Ok(row_count)
        }
        AlterTableAction::AddCheck(chk_ast) => {
            let chk_name = match &chk_ast.name {
                Some(ident) => {
                    if schema.find_check_constraint(ident.name.as_ref()).is_some() {
                        return Err(SqlError::duplicate_check_constraint(
                            ident.name.as_ref(),
                            Some(ident.span),
                        ));
                    }
                    ident.name.as_ref().to_owned()
                }
                None => allocate_auto_check_name(&schema.name, &schema.check_constraints),
            };
            let canonical_sql =
                validate_check_constraint_expr(&chk_name, chk_ast.expr_sql, &schema, ctx, None)?;
            let mut tmp_schema = schema.clone();
            let chk_def = CheckConstraintDef {
                name: chk_name,
                expr_sql: canonical_sql,
            };
            tmp_schema.check_constraints.push(chk_def.clone());
            let tbl = tables.get(&storage_key).expect("table exists");
            for row in tbl.rows.values() {
                eval_check_constraints(&tmp_schema, row, ctx, Some(chk_ast.span))?;
            }
            tables
                .get_mut(&storage_key)
                .expect("table exists")
                .schema
                .check_constraints
                .push(chk_def);
            Ok(0)
        }
        AlterTableAction::DropCheck {
            name,
            is_generic_constraint: is_constraint,
        } => {
            if let Some((pos, _)) = schema.find_check_constraint(name.name.as_ref()) {
                tables
                    .get_mut(&storage_key)
                    .expect("table exists")
                    .schema
                    .check_constraints
                    .remove(pos);
                Ok(0)
            } else if *is_constraint
                && let Some((fk_pos, _)) = schema.find_foreign_key(name.name.as_ref())
            {
                tables
                    .get_mut(&storage_key)
                    .expect("table exists")
                    .schema
                    .foreign_keys
                    .remove(fk_pos);
                Ok(0)
            } else {
                Err(SqlError::constraint_does_not_exist(
                    name.name.as_ref(),
                    Some(name.span),
                ))
            }
        }
    }
}

const MAX_FK_CASCADE_DEPTH: usize = 64;

#[derive(Default)]
struct DeleteFkPlan {
    deletes: BTreeMap<String, Vec<KeyedRow>>,
    set_null_updates: BTreeMap<String, Vec<PreparedUpdate>>,
}

#[derive(Default)]
struct UpdateFkPlan {
    cascaded_updates: BTreeMap<String, Vec<PreparedUpdate>>,
}

fn resolve_fk_ref_indices(schema: &TableSchema, ref_columns: &[String]) -> Option<Vec<usize>> {
    let mut out = Vec::with_capacity(ref_columns.len());
    for cname in ref_columns {
        let (idx, _) = schema.find_column(cname)?;
        out.push(idx);
    }
    Some(out)
}

fn coerce_fk_cascade_value(
    val: &Value,
    col: &ColumnDef,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    if matches!(val, Value::Null) {
        if col.not_null {
            return Err(SqlError::cannot_be_null(&col.name));
        }
        return Ok(Value::Null);
    }
    coerce_for_column(sql_value_to_eval_value(val.clone()), col, 1, strict_mode)
}

fn check_insert_fks_in_memory(
    tables: &BTreeMap<String, Table>,
    child_db: &str,
    schema: &TableSchema,
    staged: &[StagedInsertRow],
    eff_default: &str,
) -> Result<(), SqlError> {
    if schema.foreign_keys.is_empty() {
        return Ok(());
    }
    for fk in &schema.foreign_keys {
        let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
        let is_self_ref = parent_db.eq_ignore_ascii_case(child_db) && fk.ref_table == schema.name;
        let self_ref_cols = if is_self_ref {
            resolve_fk_ref_indices(schema, &fk.ref_columns)
        } else {
            None
        };
        for (_, row) in staged {
            let Some(tuple) = extract_fk_tuple(row, &fk.columns) else {
                continue;
            };
            if let Some(ref pcols) = self_ref_cols
                && staged
                    .iter()
                    .any(|(_, sr)| row_matches_fk_tuple(sr, pcols, &tuple))
            {
                continue;
            }
            if !parent_has_tuple_in_memory(
                tables,
                parent_db,
                &fk.ref_table,
                &fk.ref_columns,
                &tuple,
                eff_default,
            )? {
                return Err(SqlError::cannot_add_or_update_child_row(
                    &schema.name,
                    &fk.name,
                    &format_fk_col_names(schema, &fk.columns),
                    &fk.ref_table,
                    &fk.ref_columns.join(", "),
                ));
            }
        }
    }
    Ok(())
}

fn check_insert_fks_persistent(
    store: &mut PersistentStore,
    overlay: &TxOverlay,
    child_db: &str,
    schema: &TableSchema,
    staged: &[StagedInsertRow],
) -> Result<(), SqlError> {
    if schema.foreign_keys.is_empty() {
        return Ok(());
    }
    for fk in &schema.foreign_keys {
        let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
        let is_self_ref = parent_db.eq_ignore_ascii_case(child_db) && fk.ref_table == schema.name;
        let self_ref_cols = if is_self_ref {
            resolve_fk_ref_indices(schema, &fk.ref_columns)
        } else {
            None
        };
        for (_, row) in staged {
            let Some(tuple) = extract_fk_tuple(row, &fk.columns) else {
                continue;
            };
            if let Some(ref pcols) = self_ref_cols
                && staged
                    .iter()
                    .any(|(_, sr)| row_matches_fk_tuple(sr, pcols, &tuple))
            {
                continue;
            }
            if !parent_has_tuple_persistent(
                store,
                Some(overlay),
                parent_db,
                &fk.ref_table,
                &fk.ref_columns,
                &tuple,
            )? {
                return Err(SqlError::cannot_add_or_update_child_row(
                    &schema.name,
                    &fk.name,
                    &format_fk_col_names(schema, &fk.columns),
                    &fk.ref_table,
                    &fk.ref_columns.join(", "),
                ));
            }
        }
    }
    Ok(())
}

fn plan_update_with_fks_in_memory(
    tables: &BTreeMap<String, Table>,
    target_key: &str,
    schema: &TableSchema,
    prepared: &[PreparedUpdate],
    eff_default: &str,
    ctx: EvalCtx<'_>,
) -> Result<UpdateFkPlan, SqlError> {
    let initial_changed: Vec<&PreparedUpdate> = prepared.iter().filter(|u| u.changed).collect();
    if initial_changed.is_empty() {
        return Ok(UpdateFkPlan::default());
    }

    // Track final planned updates per table: storage_key -> (old_primary_key -> (orig_row, latest_row)).
    let mut all_updates: FkCascadeUpdateMap = BTreeMap::new();
    let mut target_map: TableRowUpdates = BTreeMap::new();
    let mut initial_deltas: Vec<RowDelta> = Vec::with_capacity(initial_changed.len());
    for u in &initial_changed {
        target_map.insert(
            u.old_primary_key.clone(),
            (u.old_row.clone(), u.new_row.clone()),
        );
        initial_deltas.push((u.old_row.clone(), u.new_row.clone()));
    }
    all_updates.insert(target_key.to_owned(), target_map);

    // 1. Propagate parent-side ON UPDATE CASCADE / SET NULL / RESTRICT / NO ACTION.
    let mut queue: Vec<FkCascadeQueueItem> = vec![(target_key.to_owned(), initial_deltas, 0)];

    while let Some((parent_key, deltas, depth)) = queue.pop() {
        let Some(parent_table) = tables.get(&parent_key) else {
            continue;
        };
        let parent_schema = &parent_table.schema;
        if depth > MAX_FK_CASCADE_DEPTH {
            return Err(SqlError::cannot_delete_or_update_parent_row(
                &parent_schema.name,
                "fk_cascade_depth",
                "cascade",
                &parent_schema.name,
                "cascade",
            ));
        }
        let (parent_db, _) = split_storage_table_key(&parent_key, eff_default);

        for (child_key, child_table) in tables {
            let (child_db, _) = split_storage_table_key(child_key, eff_default);
            let child_schema = &child_table.schema;
            for fk in &child_schema.foreign_keys {
                if !fk_targets_table(child_db, fk, parent_db, &parent_schema.name) {
                    continue;
                }
                let Some(pcol_indices) = resolve_fk_ref_indices(parent_schema, &fk.ref_columns)
                else {
                    continue;
                };
                // Collect transitions (old_tuple -> new_col_values) for rows where referenced columns changed.
                let mut transitions: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
                for (old_row, new_row) in &deltas {
                    let Some(old_tuple) = extract_fk_tuple(old_row, &pcol_indices) else {
                        continue;
                    };
                    let new_vals: Vec<Value> =
                        pcol_indices.iter().map(|&i| new_row[i].clone()).collect();
                    if old_tuple != new_vals {
                        transitions.push((old_tuple, new_vals));
                    }
                }
                if transitions.is_empty() {
                    continue;
                }

                match fk.on_update {
                    OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                        let parent_upd = all_updates.get(&parent_key);
                        let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                        for (old_tuple, _) in &transitions {
                            if removed_tuples.contains(old_tuple) {
                                continue;
                            }
                            let still_in_new = parent_upd.is_some_and(|m| {
                                m.values().any(|(_, nr)| {
                                    row_matches_fk_tuple(nr, &pcol_indices, old_tuple)
                                })
                            });
                            let still_in_unchanged = !still_in_new
                                && parent_schema.pk_cols() != pcol_indices.as_slice()
                                && parent_table.rows.iter().any(|(pk, r)| {
                                    !parent_upd.is_some_and(|m| m.contains_key(pk))
                                        && row_matches_fk_tuple(r, &pcol_indices, old_tuple)
                                });
                            if !still_in_new && !still_in_unchanged {
                                removed_tuples.push(old_tuple.clone());
                            }
                        }
                        if removed_tuples.is_empty() {
                            continue;
                        }
                        let child_upd = all_updates.get(child_key);
                        let in_new = child_upd.is_some_and(|m| {
                            m.values().any(|(_, nr)| {
                                extract_fk_tuple(nr, &fk.columns)
                                    .is_some_and(|t| removed_tuples.contains(&t))
                            })
                        });
                        let in_unchanged = !in_new
                            && child_table.rows.iter().any(|(ck, r)| {
                                !child_upd.is_some_and(|m| m.contains_key(ck))
                                    && extract_fk_tuple(r, &fk.columns)
                                        .is_some_and(|t| removed_tuples.contains(&t))
                            });
                        if in_new || in_unchanged {
                            return Err(SqlError::cannot_delete_or_update_parent_row(
                                &child_schema.name,
                                &fk.name,
                                &format_fk_col_names(child_schema, &fk.columns),
                                &parent_schema.name,
                                &fk.ref_columns.join(", "),
                            ));
                        }
                    }
                    OnDeleteAction::Cascade | OnDeleteAction::SetNull => {
                        let mut next_deltas: Vec<RowDelta> = Vec::new();
                        let mut matched_updates: Vec<FkMatchedChildUpdate> = Vec::new();
                        for (ck, orig_crow) in child_table.scan_all_keyed() {
                            let cur_row = all_updates
                                .get(child_key)
                                .and_then(|m| m.get(&ck))
                                .map(|(_, nr)| nr.clone())
                                .unwrap_or_else(|| orig_crow.clone());
                            let Some(cur_tuple) = extract_fk_tuple(&cur_row, &fk.columns) else {
                                continue;
                            };
                            let Some((_, new_parent_vals)) =
                                transitions.iter().find(|(ot, _)| *ot == cur_tuple)
                            else {
                                continue;
                            };
                            let mut next_row = cur_row.clone();
                            if fk.on_update == OnDeleteAction::SetNull {
                                for &cidx in &fk.columns {
                                    if child_schema.columns[cidx].not_null {
                                        return Err(SqlError::cannot_be_null(
                                            &child_schema.columns[cidx].name,
                                        ));
                                    }
                                    next_row[cidx] = Value::Null;
                                }
                            } else {
                                for (&cidx, pval) in fk.columns.iter().zip(new_parent_vals.iter()) {
                                    next_row[cidx] = coerce_fk_cascade_value(
                                        pval,
                                        &child_schema.columns[cidx],
                                        ctx.config.strict_mode,
                                    )?;
                                }
                            }
                            if next_row != cur_row {
                                eval_check_constraints(child_schema, &next_row, ctx, None)?;
                                let dummy_rid = (child_table.layout_mode == TableLayoutMode::RowId)
                                    .then_some(1u64);
                                for idx in &child_schema.indexes {
                                    let _ = build_secondary_index_key(
                                        child_table.layout_mode,
                                        child_schema,
                                        &idx.columns,
                                        &next_row,
                                        dummy_rid,
                                    )
                                    .map_err(SqlError::from)?;
                                }
                                matched_updates.push((ck, orig_crow, cur_row, next_row));
                            }
                        }
                        if !matched_updates.is_empty() {
                            let child_map = all_updates.entry(child_key.clone()).or_default();
                            for (ck, orig_row, prev_row, next_row) in matched_updates {
                                next_deltas.push((prev_row, next_row.clone()));
                                child_map
                                    .entry(ck)
                                    .and_modify(|(_, latest)| *latest = next_row.clone())
                                    .or_insert((orig_row, next_row));
                            }
                            queue.push((child_key.clone(), next_deltas, depth + 1));
                        }
                    }
                }
            }
        }
    }

    // 2. Build final PreparedUpdate vectors and validate PK + UNIQUE on all cascaded tables.
    let mut plan = UpdateFkPlan::default();
    for (tbl_key, row_map) in &all_updates {
        let tbl = tables.get(tbl_key).expect("validated table");
        let is_target = tbl_key == target_key;
        if is_target && row_map.len() == initial_changed.len() {
            // Check if self-ref cascade modified any target row values beyond initial_changed.
            let any_diff = initial_changed.iter().any(|u| {
                row_map
                    .get(&u.old_primary_key)
                    .is_some_and(|(_, nr)| *nr != u.new_row)
            });
            if !any_diff {
                continue;
            }
        }
        let mut preps: Vec<PreparedUpdate> = Vec::with_capacity(row_map.len());
        let mut pk_changed_any = false;
        for (old_pk, (old_row, new_row)) in row_map {
            let old_raw_pk = encode_raw_pk(&tbl.schema, old_row).map_err(SqlError::from)?;
            let new_raw_pk = encode_raw_pk(&tbl.schema, new_row).map_err(SqlError::from)?;
            if old_raw_pk != new_raw_pk {
                pk_changed_any = true;
            }
            preps.push(PreparedUpdate {
                old_primary_key: old_pk.clone(),
                old_raw_pk,
                new_raw_pk,
                old_row: old_row.clone(),
                new_row: new_row.clone(),
                changed: old_row != new_row,
            });
        }
        validate_in_memory_update_constraints(tbl, &tbl.schema, &preps, pk_changed_any, false)?;
        plan.cascaded_updates.insert(tbl_key.clone(), preps);
    }

    // 3. Validate child-side (outgoing) FKs on ALL modified rows across ALL updated tables
    //    against the post-update state of `tables` + `all_updates`!
    for (tbl_key, row_map) in &all_updates {
        let tbl = tables.get(tbl_key).expect("validated table");
        let (tbl_db, _) = split_storage_table_key(tbl_key, eff_default);
        let tbl_display = &tbl.schema.name;
        for fk in &tbl.schema.foreign_keys {
            let parent_db = fk.ref_db.as_deref().unwrap_or(tbl_db);
            let Some(ref_key) =
                resolve_table_key_ci_in_map(tables, parent_db, &fk.ref_table, eff_default)
            else {
                return Err(SqlError::cannot_add_or_update_child_row(
                    tbl_display,
                    &fk.name,
                    &format_fk_col_names(&tbl.schema, &fk.columns),
                    &fk.ref_table,
                    &fk.ref_columns.join(", "),
                ));
            };
            let ref_tbl = &tables[ref_key];
            let Some(pcol_indices) = resolve_fk_ref_indices(&ref_tbl.schema, &fk.ref_columns)
            else {
                return Err(SqlError::cannot_add_or_update_child_row(
                    tbl_display,
                    &fk.name,
                    &format_fk_col_names(&tbl.schema, &fk.columns),
                    &fk.ref_table,
                    &fk.ref_columns.join(", "),
                ));
            };
            let ref_upd = all_updates.get(ref_key);
            for (_, new_row) in row_map.values() {
                let Some(tuple) = extract_fk_tuple(new_row, &fk.columns) else {
                    continue;
                };
                let exists = if let Some(ru) = ref_upd {
                    let in_new = ru
                        .values()
                        .any(|(_, r)| row_matches_fk_tuple(r, &pcol_indices, &tuple));
                    let in_unchanged = !in_new
                        && ref_tbl.rows.iter().any(|(k, r)| {
                            !ru.contains_key(k) && row_matches_fk_tuple(r, &pcol_indices, &tuple)
                        });
                    in_new || in_unchanged
                } else {
                    parent_has_tuple_in_memory(
                        tables,
                        parent_db,
                        &fk.ref_table,
                        &fk.ref_columns,
                        &tuple,
                        eff_default,
                    )?
                };
                if !exists {
                    return Err(SqlError::cannot_add_or_update_child_row(
                        tbl_display,
                        &fk.name,
                        &format_fk_col_names(&tbl.schema, &fk.columns),
                        &fk.ref_table,
                        &fk.ref_columns.join(", "),
                    ));
                }
            }
        }
    }

    let _ = schema;
    Ok(plan)
}

fn plan_update_with_fks_persistent(
    store: &mut PersistentStore,
    overlay: &TxOverlay,
    target_key: &str,
    schema: &TableSchema,
    prepared: &[PreparedUpdate],
    ctx: EvalCtx<'_>,
) -> Result<UpdateFkPlan, SqlError> {
    let initial_changed: Vec<&PreparedUpdate> = prepared.iter().filter(|u| u.changed).collect();
    if initial_changed.is_empty() {
        return Ok(UpdateFkPlan::default());
    }

    let eff_default = overlay
        .staged_default_db
        .as_deref()
        .unwrap_or(DEFAULT_DATABASE);
    let all_entries: Vec<(String, TableSchema, TableLayoutMode)> = overlay
        .staged_entries
        .iter()
        .map(|(k, e)| (k.clone(), e.schema.clone(), e.layout_mode))
        .collect();

    let mut all_updates: FkCascadeUpdateMap = BTreeMap::new();
    let mut target_map: TableRowUpdates = BTreeMap::new();
    let mut initial_deltas: Vec<RowDelta> = Vec::with_capacity(initial_changed.len());
    for u in &initial_changed {
        target_map.insert(
            u.old_primary_key.clone(),
            (u.old_row.clone(), u.new_row.clone()),
        );
        initial_deltas.push((u.old_row.clone(), u.new_row.clone()));
    }
    all_updates.insert(target_key.to_owned(), target_map);

    let mut queue: Vec<FkCascadeQueueItem> = vec![(target_key.to_owned(), initial_deltas, 0)];

    while let Some((parent_key, deltas, depth)) = queue.pop() {
        let Some((_, parent_schema, _)) = all_entries.iter().find(|(k, _, _)| k == &parent_key)
        else {
            continue;
        };
        if depth > MAX_FK_CASCADE_DEPTH {
            return Err(SqlError::cannot_delete_or_update_parent_row(
                &parent_schema.name,
                "fk_cascade_depth",
                "cascade",
                &parent_schema.name,
                "cascade",
            ));
        }
        let (parent_db, _) = split_storage_table_key(&parent_key, eff_default);

        let mut cached_parent_rows: Option<Vec<KeyedRow>> = None;
        for (child_key, child_schema, child_layout) in &all_entries {
            let (child_db, _) = split_storage_table_key(child_key, eff_default);
            for fk in &child_schema.foreign_keys {
                if !fk_targets_table(child_db, fk, parent_db, &parent_schema.name) {
                    continue;
                }
                let Some(pcol_indices) = resolve_fk_ref_indices(parent_schema, &fk.ref_columns)
                else {
                    continue;
                };
                let mut transitions: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
                for (old_row, new_row) in &deltas {
                    let Some(old_tuple) = extract_fk_tuple(old_row, &pcol_indices) else {
                        continue;
                    };
                    let new_vals: Vec<Value> =
                        pcol_indices.iter().map(|&i| new_row[i].clone()).collect();
                    if old_tuple != new_vals {
                        transitions.push((old_tuple, new_vals));
                    }
                }
                if transitions.is_empty() {
                    continue;
                }

                match fk.on_update {
                    OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                        let parent_upd = all_updates.get(&parent_key);
                        let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                        for (old_tuple, _) in &transitions {
                            if removed_tuples.contains(old_tuple) {
                                continue;
                            }
                            let still_in_new = parent_upd.is_some_and(|m| {
                                m.values().any(|(_, nr)| {
                                    row_matches_fk_tuple(nr, &pcol_indices, old_tuple)
                                })
                            });
                            let still_in_unchanged = if still_in_new
                                || parent_schema.pk_cols() == pcol_indices.as_slice()
                            {
                                false
                            } else {
                                if cached_parent_rows.is_none() {
                                    cached_parent_rows = Some(
                                        store
                                            .scan_rows_in_tx(Some(overlay), &parent_key)
                                            .map_err(SqlError::from)?,
                                    );
                                }
                                cached_parent_rows.as_ref().expect("loaded").iter().any(
                                    |(pk, r)| {
                                        !parent_upd.is_some_and(|m| m.contains_key(pk))
                                            && row_matches_fk_tuple(r, &pcol_indices, old_tuple)
                                    },
                                )
                            };
                            if !still_in_new && !still_in_unchanged {
                                removed_tuples.push(old_tuple.clone());
                            }
                        }
                        if removed_tuples.is_empty() {
                            continue;
                        }
                        let child_upd = all_updates.get(child_key);
                        let in_new = child_upd.is_some_and(|m| {
                            m.values().any(|(_, nr)| {
                                extract_fk_tuple(nr, &fk.columns)
                                    .is_some_and(|t| removed_tuples.contains(&t))
                            })
                        });
                        let in_unchanged = if in_new {
                            false
                        } else {
                            let child_rows = store
                                .scan_rows_in_tx(Some(overlay), child_key)
                                .map_err(SqlError::from)?;
                            child_rows.iter().any(|(ck, r)| {
                                !child_upd.is_some_and(|m| m.contains_key(ck))
                                    && extract_fk_tuple(r, &fk.columns)
                                        .is_some_and(|t| removed_tuples.contains(&t))
                            })
                        };
                        if in_new || in_unchanged {
                            return Err(SqlError::cannot_delete_or_update_parent_row(
                                &child_schema.name,
                                &fk.name,
                                &format_fk_col_names(child_schema, &fk.columns),
                                &parent_schema.name,
                                &fk.ref_columns.join(", "),
                            ));
                        }
                    }
                    OnDeleteAction::Cascade | OnDeleteAction::SetNull => {
                        let child_rows = store
                            .scan_rows_in_tx(Some(overlay), child_key)
                            .map_err(SqlError::from)?;
                        let mut next_deltas: Vec<RowDelta> = Vec::new();
                        let mut matched_updates: Vec<FkMatchedChildUpdate> = Vec::new();
                        for (ck, orig_crow) in child_rows {
                            let cur_row = all_updates
                                .get(child_key)
                                .and_then(|m| m.get(&ck))
                                .map(|(_, nr)| nr.clone())
                                .unwrap_or_else(|| orig_crow.clone());
                            let Some(cur_tuple) = extract_fk_tuple(&cur_row, &fk.columns) else {
                                continue;
                            };
                            let Some((_, new_parent_vals)) =
                                transitions.iter().find(|(ot, _)| *ot == cur_tuple)
                            else {
                                continue;
                            };
                            let mut next_row = cur_row.clone();
                            if fk.on_update == OnDeleteAction::SetNull {
                                for &cidx in &fk.columns {
                                    if child_schema.columns[cidx].not_null {
                                        return Err(SqlError::cannot_be_null(
                                            &child_schema.columns[cidx].name,
                                        ));
                                    }
                                    next_row[cidx] = Value::Null;
                                }
                            } else {
                                for (&cidx, pval) in fk.columns.iter().zip(new_parent_vals.iter()) {
                                    next_row[cidx] = coerce_fk_cascade_value(
                                        pval,
                                        &child_schema.columns[cidx],
                                        ctx.config.strict_mode,
                                    )?;
                                }
                            }
                            if next_row != cur_row {
                                eval_check_constraints(child_schema, &next_row, ctx, None)?;
                                let dummy_rid =
                                    (*child_layout == TableLayoutMode::RowId).then_some(1u64);
                                for idx in &child_schema.indexes {
                                    let _ = build_secondary_index_key(
                                        *child_layout,
                                        child_schema,
                                        &idx.columns,
                                        &next_row,
                                        dummy_rid,
                                    )
                                    .map_err(SqlError::from)?;
                                }
                                matched_updates.push((ck, orig_crow, cur_row, next_row));
                            }
                        }
                        if !matched_updates.is_empty() {
                            let child_map = all_updates.entry(child_key.clone()).or_default();
                            for (ck, orig_row, prev_row, next_row) in matched_updates {
                                next_deltas.push((prev_row, next_row.clone()));
                                child_map
                                    .entry(ck)
                                    .and_modify(|(_, latest)| *latest = next_row.clone())
                                    .or_insert((orig_row, next_row));
                            }
                            queue.push((child_key.clone(), next_deltas, depth + 1));
                        }
                    }
                }
            }
        }
    }

    let mut plan = UpdateFkPlan::default();
    for (tbl_key, row_map) in &all_updates {
        let (_, tbl_schema, _) = all_entries
            .iter()
            .find(|(k, _, _)| k == tbl_key)
            .expect("validated table");
        let is_target = tbl_key == target_key;
        if is_target && row_map.len() == initial_changed.len() {
            let any_diff = initial_changed.iter().any(|u| {
                row_map
                    .get(&u.old_primary_key)
                    .is_some_and(|(_, nr)| *nr != u.new_row)
            });
            if !any_diff {
                continue;
            }
        }
        let mut preps: Vec<PreparedUpdate> = Vec::with_capacity(row_map.len());
        let mut pk_changed_any = false;
        for (old_pk, (old_row, new_row)) in row_map {
            let old_raw_pk = encode_raw_pk(tbl_schema, old_row).map_err(SqlError::from)?;
            let new_raw_pk = encode_raw_pk(tbl_schema, new_row).map_err(SqlError::from)?;
            if old_raw_pk != new_raw_pk {
                pk_changed_any = true;
            }
            preps.push(PreparedUpdate {
                old_primary_key: old_pk.clone(),
                old_raw_pk,
                new_raw_pk,
                old_row: old_row.clone(),
                new_row: new_row.clone(),
                changed: old_row != new_row,
            });
        }
        validate_persistent_update_constraints(
            store,
            overlay,
            tbl_key,
            tbl_schema,
            &preps,
            pk_changed_any,
            false,
        )?;
        plan.cascaded_updates.insert(tbl_key.clone(), preps);
    }

    for (tbl_key, row_map) in &all_updates {
        let (_, tbl_schema, _) = all_entries
            .iter()
            .find(|(k, _, _)| k == tbl_key)
            .expect("validated table");
        let (tbl_db, _) = split_storage_table_key(tbl_key, eff_default);
        let tbl_display = &tbl_schema.name;
        for fk in &tbl_schema.foreign_keys {
            let parent_db = fk.ref_db.as_deref().unwrap_or(tbl_db);
            let Some(ref_key) = resolve_table_key_ci_in_map(
                &overlay.staged_entries,
                parent_db,
                &fk.ref_table,
                eff_default,
            ) else {
                return Err(SqlError::cannot_add_or_update_child_row(
                    tbl_display,
                    &fk.name,
                    &format_fk_col_names(tbl_schema, &fk.columns),
                    &fk.ref_table,
                    &fk.ref_columns.join(", "),
                ));
            };
            let ref_schema = &overlay.staged_entries[ref_key].schema;
            let Some(pcol_indices) = resolve_fk_ref_indices(ref_schema, &fk.ref_columns) else {
                return Err(SqlError::cannot_add_or_update_child_row(
                    tbl_display,
                    &fk.name,
                    &format_fk_col_names(tbl_schema, &fk.columns),
                    &fk.ref_table,
                    &fk.ref_columns.join(", "),
                ));
            };
            let ref_upd = all_updates.get(ref_key);
            let mut cached_ref_rows: Option<Vec<KeyedRow>> = None;
            for (_, new_row) in row_map.values() {
                let Some(tuple) = extract_fk_tuple(new_row, &fk.columns) else {
                    continue;
                };
                let exists = if let Some(ru) = ref_upd {
                    let in_new = ru
                        .values()
                        .any(|(_, r)| row_matches_fk_tuple(r, &pcol_indices, &tuple));
                    let in_unchanged = if in_new {
                        false
                    } else {
                        if cached_ref_rows.is_none() {
                            cached_ref_rows = Some(
                                store
                                    .scan_rows_in_tx(Some(overlay), ref_key)
                                    .map_err(SqlError::from)?,
                            );
                        }
                        cached_ref_rows
                            .as_ref()
                            .expect("loaded")
                            .iter()
                            .any(|(k, r)| {
                                !ru.contains_key(k)
                                    && row_matches_fk_tuple(r, &pcol_indices, &tuple)
                            })
                    };
                    in_new || in_unchanged
                } else {
                    parent_has_tuple_persistent(
                        store,
                        Some(overlay),
                        parent_db,
                        &fk.ref_table,
                        &fk.ref_columns,
                        &tuple,
                    )?
                };
                if !exists {
                    return Err(SqlError::cannot_add_or_update_child_row(
                        tbl_display,
                        &fk.name,
                        &format_fk_col_names(tbl_schema, &fk.columns),
                        &fk.ref_table,
                        &fk.ref_columns.join(", "),
                    ));
                }
            }
        }
    }

    let _ = schema;
    Ok(plan)
}

fn plan_delete_with_fks_in_memory(
    tables: &BTreeMap<String, Table>,
    target_key: &str,
    matched: Vec<KeyedRow>,
    eff_default: &str,
    ctx: EvalCtx<'_>,
) -> Result<DeleteFkPlan, SqlError> {
    let mut plan = DeleteFkPlan::default();
    let mut scheduled: HashMap<String, HashSet<Vec<u8>>> = HashMap::new();
    let mut set_null_map: FkCascadeUpdateMap = BTreeMap::new();
    let mut queue: Vec<(String, Vec<KeyedRow>)> = Vec::new();

    if matched.is_empty() {
        return Ok(plan);
    }

    let entry_set = scheduled.entry(target_key.to_owned()).or_default();
    for (k, _) in &matched {
        entry_set.insert(k.clone());
    }
    plan.deletes.insert(target_key.to_owned(), matched.clone());
    queue.push((target_key.to_owned(), matched));

    while let Some((parent_key, newly_deleted)) = queue.pop() {
        let Some(parent_table) = tables.get(&parent_key) else {
            continue;
        };
        let (parent_db, _) = split_storage_table_key(&parent_key, eff_default);
        let parent_schema = &parent_table.schema;

        for (child_key, child_table) in tables {
            let (child_db, _) = split_storage_table_key(child_key, eff_default);
            for fk in &child_table.schema.foreign_keys {
                if !fk_targets_table(child_db, fk, parent_db, &parent_schema.name) {
                    continue;
                }
                let Some(pcol_indices) = resolve_fk_ref_indices(parent_schema, &fk.ref_columns)
                else {
                    continue;
                };
                let parent_sched = scheduled.get(&parent_key);
                let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                for (_, prow) in &newly_deleted {
                    let Some(tuple) = extract_fk_tuple(prow, &pcol_indices) else {
                        continue;
                    };
                    if removed_tuples.contains(&tuple) {
                        continue;
                    }
                    let still_in_parent = parent_schema.pk_cols() != pcol_indices.as_slice()
                        && parent_table.rows.iter().any(|(pk, r)| {
                            !parent_sched.is_some_and(|s| s.contains(pk))
                                && row_matches_fk_tuple(r, &pcol_indices, &tuple)
                        });
                    if !still_in_parent {
                        removed_tuples.push(tuple);
                    }
                }
                if removed_tuples.is_empty() {
                    continue;
                }

                let mut child_matches: Vec<KeyedRow> = Vec::new();
                for (ck, orig_crow) in child_table.scan_all_keyed() {
                    if scheduled.get(child_key).is_some_and(|s| s.contains(&ck)) {
                        continue;
                    }
                    let cur_row = set_null_map
                        .get(child_key)
                        .and_then(|m| m.get(&ck))
                        .map(|(_, nr)| nr)
                        .unwrap_or(&orig_crow);
                    if let Some(ct) = extract_fk_tuple(cur_row, &fk.columns)
                        && removed_tuples.contains(&ct)
                    {
                        child_matches.push((ck, orig_crow));
                    }
                }
                if child_matches.is_empty() {
                    continue;
                }

                match fk.on_delete {
                    OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                        return Err(SqlError::cannot_delete_or_update_parent_row(
                            &child_table.schema.name,
                            &fk.name,
                            &format_fk_col_names(&child_table.schema, &fk.columns),
                            &parent_schema.name,
                            &fk.ref_columns.join(", "),
                        ));
                    }
                    OnDeleteAction::Cascade => {
                        let cset = scheduled.entry(child_key.clone()).or_default();
                        let mut sn = set_null_map.get_mut(child_key);
                        for (ck, _) in &child_matches {
                            cset.insert(ck.clone());
                            if let Some(m) = sn.as_deref_mut() {
                                m.remove(ck);
                            }
                        }
                        plan.deletes
                            .entry(child_key.clone())
                            .or_default()
                            .extend(child_matches.clone());
                        queue.push((child_key.clone(), child_matches));
                    }
                    OnDeleteAction::SetNull => {
                        let child_map = set_null_map.entry(child_key.clone()).or_default();
                        for (ck, orig_row) in child_matches {
                            let entry = child_map
                                .entry(ck)
                                .or_insert_with(|| (orig_row.clone(), orig_row));
                            for &cidx in &fk.columns {
                                if child_table.schema.columns[cidx].not_null {
                                    return Err(SqlError::cannot_be_null(
                                        &child_table.schema.columns[cidx].name,
                                    ));
                                }
                                entry.1[cidx] = Value::Null;
                            }
                        }
                    }
                }
            }
        }
    }

    // Propagate downstream ON UPDATE FK rules triggered by ON DELETE SET NULL updates
    // (e.g. parent DELETE -> child ON DELETE SET NULL -> grandchild ON UPDATE RESTRICT/CASCADE/SET NULL).
    let mut upd_queue: Vec<FkCascadeQueueItem> = Vec::new();
    for (tbl_key, row_map) in &set_null_map {
        let sched = scheduled.get(tbl_key);
        let deltas: Vec<RowDelta> = row_map
            .iter()
            .filter(|(ck, (orow, nrow))| !sched.is_some_and(|s| s.contains(*ck)) && orow != nrow)
            .map(|(_, (orow, nrow))| (orow.clone(), nrow.clone()))
            .collect();
        if !deltas.is_empty() {
            upd_queue.push((tbl_key.clone(), deltas, 0));
        }
    }
    while let Some((upd_parent_key, deltas, depth)) = upd_queue.pop() {
        let Some(parent_table) = tables.get(&upd_parent_key) else {
            continue;
        };
        let parent_schema = &parent_table.schema;
        if depth > MAX_FK_CASCADE_DEPTH {
            return Err(SqlError::cannot_delete_or_update_parent_row(
                &parent_schema.name,
                "fk_cascade_depth",
                "cascade",
                &parent_schema.name,
                "cascade",
            ));
        }
        let (parent_db, _) = split_storage_table_key(&upd_parent_key, eff_default);

        for (gc_key, gc_table) in tables {
            let (gc_db, _) = split_storage_table_key(gc_key, eff_default);
            let gc_schema = &gc_table.schema;
            for fk in &gc_schema.foreign_keys {
                if !fk_targets_table(gc_db, fk, parent_db, &parent_schema.name) {
                    continue;
                }
                let Some(pcol_indices) = resolve_fk_ref_indices(parent_schema, &fk.ref_columns)
                else {
                    continue;
                };
                let mut transitions: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
                for (old_row, new_row) in &deltas {
                    let Some(old_tuple) = extract_fk_tuple(old_row, &pcol_indices) else {
                        continue;
                    };
                    let new_vals: Vec<Value> =
                        pcol_indices.iter().map(|&i| new_row[i].clone()).collect();
                    if old_tuple != new_vals {
                        transitions.push((old_tuple, new_vals));
                    }
                }
                if transitions.is_empty() {
                    continue;
                }

                match fk.on_update {
                    OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                        let psched = scheduled.get(&upd_parent_key);
                        let pupd = set_null_map.get(&upd_parent_key);
                        let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                        for (old_tuple, _) in &transitions {
                            if removed_tuples.contains(old_tuple) {
                                continue;
                            }
                            let still_in_parent = parent_table.rows.iter().any(|(pk, orig_r)| {
                                if psched.is_some_and(|s| s.contains(pk)) {
                                    return false;
                                }
                                let cur_r = pupd
                                    .and_then(|m| m.get(pk))
                                    .map(|(_, nr)| nr)
                                    .unwrap_or(orig_r);
                                row_matches_fk_tuple(cur_r, &pcol_indices, old_tuple)
                            });
                            if !still_in_parent {
                                removed_tuples.push(old_tuple.clone());
                            }
                        }
                        if removed_tuples.is_empty() {
                            continue;
                        }
                        let gc_sched = scheduled.get(gc_key);
                        let gc_upd = set_null_map.get(gc_key);
                        let has_ref = gc_table.rows.iter().any(|(ck, orig_r)| {
                            if gc_sched.is_some_and(|s| s.contains(ck)) {
                                return false;
                            }
                            let cur_r = gc_upd
                                .and_then(|m| m.get(ck))
                                .map(|(_, nr)| nr)
                                .unwrap_or(orig_r);
                            extract_fk_tuple(cur_r, &fk.columns)
                                .is_some_and(|t| removed_tuples.contains(&t))
                        });
                        if has_ref {
                            return Err(SqlError::cannot_delete_or_update_parent_row(
                                &gc_schema.name,
                                &fk.name,
                                &format_fk_col_names(gc_schema, &fk.columns),
                                &parent_schema.name,
                                &fk.ref_columns.join(", "),
                            ));
                        }
                    }
                    OnDeleteAction::Cascade | OnDeleteAction::SetNull => {
                        let gc_sched = scheduled.get(gc_key);
                        let mut matched_updates: Vec<FkMatchedChildUpdate> = Vec::new();
                        for (ck, orig_crow) in gc_table.scan_all_keyed() {
                            if gc_sched.is_some_and(|s| s.contains(&ck)) {
                                continue;
                            }
                            let cur_row = set_null_map
                                .get(gc_key)
                                .and_then(|m| m.get(&ck))
                                .map(|(_, nr)| nr.clone())
                                .unwrap_or_else(|| orig_crow.clone());
                            let Some(cur_tuple) = extract_fk_tuple(&cur_row, &fk.columns) else {
                                continue;
                            };
                            let Some((_, new_parent_vals)) =
                                transitions.iter().find(|(ot, _)| *ot == cur_tuple)
                            else {
                                continue;
                            };
                            let mut next_row = cur_row.clone();
                            if fk.on_update == OnDeleteAction::SetNull {
                                for &cidx in &fk.columns {
                                    if gc_schema.columns[cidx].not_null {
                                        return Err(SqlError::cannot_be_null(
                                            &gc_schema.columns[cidx].name,
                                        ));
                                    }
                                    next_row[cidx] = Value::Null;
                                }
                            } else {
                                for (&cidx, pval) in fk.columns.iter().zip(new_parent_vals.iter()) {
                                    next_row[cidx] = coerce_fk_cascade_value(
                                        pval,
                                        &gc_schema.columns[cidx],
                                        ctx.config.strict_mode,
                                    )?;
                                }
                            }
                            if next_row != cur_row {
                                matched_updates.push((ck, orig_crow, cur_row, next_row));
                            }
                        }
                        if !matched_updates.is_empty() {
                            let mut next_deltas: Vec<RowDelta> =
                                Vec::with_capacity(matched_updates.len());
                            let gc_map = set_null_map.entry(gc_key.clone()).or_default();
                            for (ck, orig_row, prev_row, next_row) in matched_updates {
                                next_deltas.push((prev_row, next_row.clone()));
                                gc_map
                                    .entry(ck)
                                    .and_modify(|(_, latest)| *latest = next_row.clone())
                                    .or_insert((orig_row, next_row));
                            }
                            upd_queue.push((gc_key.clone(), next_deltas, depth + 1));
                        }
                    }
                }
            }
        }
    }

    // Finalize SET NULL updates: validate CHECK constraints and build PreparedUpdate entries.
    for (tbl_key, row_map) in set_null_map {
        if row_map.is_empty() {
            continue;
        }
        let tbl = tables.get(&tbl_key).expect("validated table");
        let mut preps = Vec::with_capacity(row_map.len());
        for (old_pk, (old_row, new_row)) in row_map {
            if scheduled.get(&tbl_key).is_some_and(|s| s.contains(&old_pk)) {
                continue;
            }
            if new_row == old_row {
                continue;
            }
            eval_check_constraints(&tbl.schema, &new_row, ctx, None)?;
            let old_raw_pk = encode_raw_pk(&tbl.schema, &old_row).map_err(SqlError::from)?;
            let new_raw_pk = encode_raw_pk(&tbl.schema, &new_row).map_err(SqlError::from)?;
            preps.push(PreparedUpdate {
                old_primary_key: old_pk,
                old_raw_pk,
                new_raw_pk,
                old_row,
                new_row,
                changed: true,
            });
        }
        if !preps.is_empty() {
            plan.set_null_updates.insert(tbl_key, preps);
        }
    }

    Ok(plan)
}

fn plan_delete_with_fks_persistent(
    store: &mut PersistentStore,
    overlay: &TxOverlay,
    target_key: &str,
    matched: Vec<KeyedRow>,
    ctx: EvalCtx<'_>,
) -> Result<DeleteFkPlan, SqlError> {
    let mut plan = DeleteFkPlan::default();
    let mut scheduled: HashMap<String, HashSet<Vec<u8>>> = HashMap::new();
    let mut set_null_map: FkCascadeUpdateMap = BTreeMap::new();
    let mut queue: Vec<(String, Vec<KeyedRow>)> = Vec::new();

    if matched.is_empty() {
        return Ok(plan);
    }

    let eff_default = overlay
        .staged_default_db
        .as_deref()
        .unwrap_or(DEFAULT_DATABASE);
    let entry_set = scheduled.entry(target_key.to_owned()).or_default();
    for (k, _) in &matched {
        entry_set.insert(k.clone());
    }
    plan.deletes.insert(target_key.to_owned(), matched.clone());
    queue.push((target_key.to_owned(), matched));

    let all_schemas: Vec<(String, TableSchema)> = overlay
        .staged_entries
        .iter()
        .map(|(k, e)| (k.clone(), e.schema.clone()))
        .collect();

    while let Some((parent_key, newly_deleted)) = queue.pop() {
        let Some((_, parent_schema)) = all_schemas.iter().find(|(k, _)| k == &parent_key) else {
            continue;
        };
        let (parent_db, _) = split_storage_table_key(&parent_key, eff_default);

        let mut cached_parent_rows: Option<Vec<KeyedRow>> = None;
        for (child_key, child_schema) in &all_schemas {
            let (child_db, _) = split_storage_table_key(child_key, eff_default);
            for fk in &child_schema.foreign_keys {
                if !fk_targets_table(child_db, fk, parent_db, &parent_schema.name) {
                    continue;
                }
                let Some(pcol_indices) = resolve_fk_ref_indices(parent_schema, &fk.ref_columns)
                else {
                    continue;
                };
                let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                for (_, prow) in &newly_deleted {
                    let Some(tuple) = extract_fk_tuple(prow, &pcol_indices) else {
                        continue;
                    };
                    if removed_tuples.contains(&tuple) {
                        continue;
                    }
                    let still_in_parent = if parent_schema.pk_cols() == pcol_indices.as_slice() {
                        false
                    } else {
                        if cached_parent_rows.is_none() {
                            cached_parent_rows = Some(
                                store
                                    .scan_rows_in_tx(Some(overlay), &parent_key)
                                    .map_err(SqlError::from)?,
                            );
                        }
                        let parent_sched = scheduled.get(&parent_key);
                        cached_parent_rows
                            .as_ref()
                            .expect("loaded")
                            .iter()
                            .any(|(pk, r)| {
                                !parent_sched.is_some_and(|s| s.contains(pk))
                                    && row_matches_fk_tuple(r, &pcol_indices, &tuple)
                            })
                    };
                    if !still_in_parent {
                        removed_tuples.push(tuple);
                    }
                }
                if removed_tuples.is_empty() {
                    continue;
                }

                let child_rows = store
                    .scan_rows_in_tx(Some(overlay), child_key)
                    .map_err(SqlError::from)?;
                let mut child_matches: Vec<KeyedRow> = Vec::new();
                for (ck, orig_crow) in child_rows {
                    if scheduled.get(child_key).is_some_and(|s| s.contains(&ck)) {
                        continue;
                    }
                    let cur_row = set_null_map
                        .get(child_key)
                        .and_then(|m| m.get(&ck))
                        .map(|(_, nr)| nr)
                        .unwrap_or(&orig_crow);
                    if let Some(ct) = extract_fk_tuple(cur_row, &fk.columns)
                        && removed_tuples.contains(&ct)
                    {
                        child_matches.push((ck, orig_crow));
                    }
                }
                if child_matches.is_empty() {
                    continue;
                }

                match fk.on_delete {
                    OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                        return Err(SqlError::cannot_delete_or_update_parent_row(
                            &child_schema.name,
                            &fk.name,
                            &format_fk_col_names(child_schema, &fk.columns),
                            &parent_schema.name,
                            &fk.ref_columns.join(", "),
                        ));
                    }
                    OnDeleteAction::Cascade => {
                        let cset = scheduled.entry(child_key.clone()).or_default();
                        let mut sn = set_null_map.get_mut(child_key);
                        for (ck, _) in &child_matches {
                            cset.insert(ck.clone());
                            if let Some(m) = sn.as_deref_mut() {
                                m.remove(ck);
                            }
                        }
                        plan.deletes
                            .entry(child_key.clone())
                            .or_default()
                            .extend(child_matches.clone());
                        queue.push((child_key.clone(), child_matches));
                    }
                    OnDeleteAction::SetNull => {
                        let child_map = set_null_map.entry(child_key.clone()).or_default();
                        for (ck, orig_row) in child_matches {
                            let entry = child_map
                                .entry(ck)
                                .or_insert_with(|| (orig_row.clone(), orig_row));
                            for &cidx in &fk.columns {
                                if child_schema.columns[cidx].not_null {
                                    return Err(SqlError::cannot_be_null(
                                        &child_schema.columns[cidx].name,
                                    ));
                                }
                                entry.1[cidx] = Value::Null;
                            }
                        }
                    }
                }
            }
        }
    }

    // Propagate downstream ON UPDATE FK rules triggered by ON DELETE SET NULL updates.
    let mut upd_queue: Vec<FkCascadeQueueItem> = Vec::new();
    for (tbl_key, row_map) in &set_null_map {
        let sched = scheduled.get(tbl_key);
        let deltas: Vec<RowDelta> = row_map
            .iter()
            .filter(|(ck, (orow, nrow))| !sched.is_some_and(|s| s.contains(*ck)) && orow != nrow)
            .map(|(_, (orow, nrow))| (orow.clone(), nrow.clone()))
            .collect();
        if !deltas.is_empty() {
            upd_queue.push((tbl_key.clone(), deltas, 0));
        }
    }
    while let Some((upd_parent_key, deltas, depth)) = upd_queue.pop() {
        let Some((_, parent_schema)) = all_schemas.iter().find(|(k, _)| k == &upd_parent_key)
        else {
            continue;
        };
        if depth > MAX_FK_CASCADE_DEPTH {
            return Err(SqlError::cannot_delete_or_update_parent_row(
                &parent_schema.name,
                "fk_cascade_depth",
                "cascade",
                &parent_schema.name,
                "cascade",
            ));
        }
        let (parent_db, _) = split_storage_table_key(&upd_parent_key, eff_default);
        let mut cached_parent_rows: Option<Vec<KeyedRow>> = None;

        for (gc_key, gc_schema) in &all_schemas {
            let (gc_db, _) = split_storage_table_key(gc_key, eff_default);
            for fk in &gc_schema.foreign_keys {
                if !fk_targets_table(gc_db, fk, parent_db, &parent_schema.name) {
                    continue;
                }
                let Some(pcol_indices) = resolve_fk_ref_indices(parent_schema, &fk.ref_columns)
                else {
                    continue;
                };
                let mut transitions: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
                for (old_row, new_row) in &deltas {
                    let Some(old_tuple) = extract_fk_tuple(old_row, &pcol_indices) else {
                        continue;
                    };
                    let new_vals: Vec<Value> =
                        pcol_indices.iter().map(|&i| new_row[i].clone()).collect();
                    if old_tuple != new_vals {
                        transitions.push((old_tuple, new_vals));
                    }
                }
                if transitions.is_empty() {
                    continue;
                }

                match fk.on_update {
                    OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                        if cached_parent_rows.is_none() {
                            cached_parent_rows = Some(
                                store
                                    .scan_rows_in_tx(Some(overlay), &upd_parent_key)
                                    .map_err(SqlError::from)?,
                            );
                        }
                        let psched = scheduled.get(&upd_parent_key);
                        let pupd = set_null_map.get(&upd_parent_key);
                        let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                        for (old_tuple, _) in &transitions {
                            if removed_tuples.contains(old_tuple) {
                                continue;
                            }
                            let still_in_parent =
                                cached_parent_rows.as_ref().expect("loaded").iter().any(
                                    |(pk, orig_r)| {
                                        if psched.is_some_and(|s| s.contains(pk)) {
                                            return false;
                                        }
                                        let cur_r = pupd
                                            .and_then(|m| m.get(pk))
                                            .map(|(_, nr)| nr)
                                            .unwrap_or(orig_r);
                                        row_matches_fk_tuple(cur_r, &pcol_indices, old_tuple)
                                    },
                                );
                            if !still_in_parent {
                                removed_tuples.push(old_tuple.clone());
                            }
                        }
                        if removed_tuples.is_empty() {
                            continue;
                        }
                        let gc_rows = store
                            .scan_rows_in_tx(Some(overlay), gc_key)
                            .map_err(SqlError::from)?;
                        let gc_sched = scheduled.get(gc_key);
                        let gc_upd = set_null_map.get(gc_key);
                        let has_ref = gc_rows.iter().any(|(ck, orig_r)| {
                            if gc_sched.is_some_and(|s| s.contains(ck)) {
                                return false;
                            }
                            let cur_r = gc_upd
                                .and_then(|m| m.get(ck))
                                .map(|(_, nr)| nr)
                                .unwrap_or(orig_r);
                            extract_fk_tuple(cur_r, &fk.columns)
                                .is_some_and(|t| removed_tuples.contains(&t))
                        });
                        if has_ref {
                            return Err(SqlError::cannot_delete_or_update_parent_row(
                                &gc_schema.name,
                                &fk.name,
                                &format_fk_col_names(gc_schema, &fk.columns),
                                &parent_schema.name,
                                &fk.ref_columns.join(", "),
                            ));
                        }
                    }
                    OnDeleteAction::Cascade | OnDeleteAction::SetNull => {
                        let gc_rows = store
                            .scan_rows_in_tx(Some(overlay), gc_key)
                            .map_err(SqlError::from)?;
                        let gc_sched = scheduled.get(gc_key);
                        let mut matched_updates: Vec<FkMatchedChildUpdate> = Vec::new();
                        for (ck, orig_crow) in gc_rows {
                            if gc_sched.is_some_and(|s| s.contains(&ck)) {
                                continue;
                            }
                            let cur_row = set_null_map
                                .get(gc_key)
                                .and_then(|m| m.get(&ck))
                                .map(|(_, nr)| nr.clone())
                                .unwrap_or_else(|| orig_crow.clone());
                            let Some(cur_tuple) = extract_fk_tuple(&cur_row, &fk.columns) else {
                                continue;
                            };
                            let Some((_, new_parent_vals)) =
                                transitions.iter().find(|(ot, _)| *ot == cur_tuple)
                            else {
                                continue;
                            };
                            let mut next_row = cur_row.clone();
                            if fk.on_update == OnDeleteAction::SetNull {
                                for &cidx in &fk.columns {
                                    if gc_schema.columns[cidx].not_null {
                                        return Err(SqlError::cannot_be_null(
                                            &gc_schema.columns[cidx].name,
                                        ));
                                    }
                                    next_row[cidx] = Value::Null;
                                }
                            } else {
                                for (&cidx, pval) in fk.columns.iter().zip(new_parent_vals.iter()) {
                                    next_row[cidx] = coerce_fk_cascade_value(
                                        pval,
                                        &gc_schema.columns[cidx],
                                        ctx.config.strict_mode,
                                    )?;
                                }
                            }
                            if next_row != cur_row {
                                matched_updates.push((ck, orig_crow, cur_row, next_row));
                            }
                        }
                        if !matched_updates.is_empty() {
                            let mut next_deltas: Vec<RowDelta> =
                                Vec::with_capacity(matched_updates.len());
                            let gc_map = set_null_map.entry(gc_key.clone()).or_default();
                            for (ck, orig_row, prev_row, next_row) in matched_updates {
                                next_deltas.push((prev_row, next_row.clone()));
                                gc_map
                                    .entry(ck)
                                    .and_modify(|(_, latest)| *latest = next_row.clone())
                                    .or_insert((orig_row, next_row));
                            }
                            upd_queue.push((gc_key.clone(), next_deltas, depth + 1));
                        }
                    }
                }
            }
        }
    }

    for (tbl_key, row_map) in set_null_map {
        if row_map.is_empty() {
            continue;
        }
        let (_, tbl_schema) = all_schemas
            .iter()
            .find(|(k, _)| k == &tbl_key)
            .expect("validated table");
        let mut preps = Vec::with_capacity(row_map.len());
        for (old_pk, (old_row, new_row)) in row_map {
            if scheduled.get(&tbl_key).is_some_and(|s| s.contains(&old_pk)) {
                continue;
            }
            if new_row == old_row {
                continue;
            }
            eval_check_constraints(tbl_schema, &new_row, ctx, None)?;
            let old_raw_pk = encode_raw_pk(tbl_schema, &old_row).map_err(SqlError::from)?;
            let new_raw_pk = encode_raw_pk(tbl_schema, &new_row).map_err(SqlError::from)?;
            preps.push(PreparedUpdate {
                old_primary_key: old_pk,
                old_raw_pk,
                new_raw_pk,
                old_row,
                new_row,
                changed: true,
            });
        }
        if !preps.is_empty() {
            plan.set_null_updates.insert(tbl_key, preps);
        }
    }

    Ok(plan)
}

// ============================================================================
// DML Execution (INSERT / UPDATE / DELETE) with Atomic PK + UNIQUE Enforcement
// ============================================================================

fn resolve_insert_column_indices(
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
    Ok(target_indices)
}

fn check_missing_required_insert_fields(
    schema: &TableSchema,
    target_indices: &[usize],
) -> Result<(), SqlError> {
    if target_indices.len() == schema.columns.len() {
        return Ok(());
    }
    let mut col_present = vec![false; schema.columns.len()];
    for &idx in target_indices {
        col_present[idx] = true;
    }
    for (idx, col) in schema.columns.iter().enumerate() {
        if col.not_null
            && !col_present[idx]
            && schema.column_default(idx).is_none()
            && !col.auto_increment
            && !col.default_current_timestamp
        {
            return Err(SqlError::missing_required_field(&col.name));
        }
    }
    Ok(())
}

fn sql_value_to_eval_value(val: Value) -> EvalValue<'static> {
    match val {
        Value::Null => EvalValue::Null,
        Value::TinyInt(n) => EvalValue::Int(i128::from(n)),
        Value::Int(n) => EvalValue::Int(i128::from(n)),
        Value::BigInt(n) => EvalValue::Int(i128::from(n)),
        Value::Float(f) => EvalValue::Float(f),
        Value::Decimal(d) => EvalValue::Decimal(d),
        Value::Date(d) => EvalValue::Date(d),
        Value::DateTime(us) => EvalValue::DateTime(us),
        Value::Text(s) => EvalValue::Text(Cow::Owned(s)),
        Value::Json(s) => EvalValue::Json(Cow::Owned(s.into_string())),
        Value::Bytes(b) => EvalValue::Bytes(Cow::Owned(b.into_vec())),
    }
}

enum PreparedInsertInput<'a, 'b> {
    Values(&'b [Vec<Expr<'a>>]),
    Materialized {
        column_count: usize,
        rows: Vec<Vec<Value>>,
    },
}

impl PreparedInsertInput<'_, '_> {
    fn row_count(&self) -> usize {
        match self {
            Self::Values(rows) => rows.len(),
            Self::Materialized { rows, .. } => rows.len(),
        }
    }
}

type StagedInsertRow = (Option<Vec<u8>>, Vec<Value>);

struct StagedInsertEntry {
    raw_pk: Option<Vec<u8>>,
    row: Vec<Value>,
    auto_generated_id: Option<u64>,
    pending_auto_inc: bool,
}

const fn max_auto_inc_for_col(col: &ColumnDef) -> u64 {
    match col.col_type {
        ColumnType::Int => i32::MAX as u64,
        ColumnType::BigInt => i64::MAX as u64,
        _ => i64::MAX as u64,
    }
}

#[allow(clippy::too_many_arguments)]
fn materialize_pending_auto_inc_local(
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    ai_idx: usize,
    next_ai: u64,
    row_num: usize,
    proposed_row: &mut [Value],
    auto_generated_id: &mut Option<u64>,
    maybe_pk: &mut Option<Vec<u8>>,
) -> Result<(), SqlError> {
    let id = next_ai.max(1);
    proposed_row[ai_idx] = auto_inc_id_to_value(id, &schema.columns[ai_idx], row_num)?;
    *auto_generated_id = Some(id);
    *maybe_pk = encode_raw_pk(schema, proposed_row).map_err(SqlError::from)?;
    let ai_in_pk = schema.pk_cols().contains(&ai_idx);
    let dummy_rid = (layout_mode == TableLayoutMode::RowId).then_some(1u64);
    for idx in &schema.indexes {
        if ai_in_pk || idx.columns.contains(&ai_idx) {
            let _ = build_secondary_index_key(
                layout_mode,
                schema,
                &idx.columns,
                proposed_row,
                dummy_rid,
            )
            .map_err(SqlError::from)?;
        }
    }
    Ok(())
}

fn auto_inc_id_to_value(id: u64, col: &ColumnDef, row_num: usize) -> Result<Value, SqlError> {
    match col.col_type {
        ColumnType::Int => i32::try_from(id)
            .map(Value::Int)
            .map_err(|_| SqlError::out_of_range(&col.name, row_num)),
        ColumnType::BigInt => i64::try_from(id)
            .map(Value::BigInt)
            .map_err(|_| SqlError::out_of_range(&col.name, row_num)),
        _ => Err(SqlError::out_of_range(&col.name, row_num)),
    }
}

fn validate_upsert_assignments(
    schema: &TableSchema,
    stmt: &InsertStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Vec<usize>, SqlError> {
    let row_alias = stmt.row_alias.as_ref().map(|a| a.name.as_ref());
    let mut target_cols = Vec::with_capacity(stmt.on_duplicate.len());
    for assign in &stmt.on_duplicate {
        let (idx, _) = schema
            .find_column(assign.column.name.as_ref())
            .ok_or_else(|| {
                SqlError::unknown_column(
                    assign.column.name.as_ref(),
                    "field list",
                    Some(assign.column.span),
                )
            })?;
        validate_upsert_expr(&assign.value, schema, row_alias, ctx, params)?;
        target_cols.push(idx);
    }
    Ok(target_cols)
}

fn expr_references_proposed_col(
    expr: &Expr<'_>,
    schema: &TableSchema,
    row_alias: Option<&str>,
    col_idx: usize,
) -> bool {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::SysVar { .. }
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. }
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => false,
        ExprKind::Column {
            schema: col_schema,
            table,
            column,
        } => {
            col_schema.is_none()
                && row_alias.is_some_and(|alias| {
                    table
                        .as_ref()
                        .is_some_and(|t| t.name.eq_ignore_ascii_case(alias))
                        && schema
                            .find_column(column.name.as_ref())
                            .is_some_and(|(idx, _)| idx == col_idx)
                })
        }
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::InSubquery { expr: e, .. } => {
            expr_references_proposed_col(e, schema, row_alias, col_idx)
        }
        ExprKind::Binary { left, right, .. } => {
            expr_references_proposed_col(left, schema, row_alias, col_idx)
                || expr_references_proposed_col(right, schema, row_alias, col_idx)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            expr_references_proposed_col(expr, schema, row_alias, col_idx)
                || expr_references_proposed_col(low, schema, row_alias, col_idx)
                || expr_references_proposed_col(high, schema, row_alias, col_idx)
        }
        ExprKind::InList { expr, list, .. } => {
            expr_references_proposed_col(expr, schema, row_alias, col_idx)
                || list
                    .iter()
                    .any(|e| expr_references_proposed_col(e, schema, row_alias, col_idx))
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_references_proposed_col(expr, schema, row_alias, col_idx)
                || expr_references_proposed_col(pattern, schema, row_alias, col_idx)
                || escape
                    .as_deref()
                    .is_some_and(|e| expr_references_proposed_col(e, schema, row_alias, col_idx))
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_some_and(|e| expr_references_proposed_col(e, schema, row_alias, col_idx))
                || when_clauses.iter().any(|(w, t)| {
                    expr_references_proposed_col(w, schema, row_alias, col_idx)
                        || expr_references_proposed_col(t, schema, row_alias, col_idx)
                })
                || else_expr
                    .as_deref()
                    .is_some_and(|e| expr_references_proposed_col(e, schema, row_alias, col_idx))
        }
        ExprKind::FuncCall { name, args } => {
            if name.eq_ignore_ascii_case("VALUES") {
                args.len() == 1
                    && matches!(
                        &args[0].kind,
                        ExprKind::Column { column, .. }
                            if schema
                                .find_column(column.name.as_ref())
                                .is_some_and(|(idx, _)| idx == col_idx)
                    )
            } else {
                args.iter()
                    .any(|a| expr_references_proposed_col(a, schema, row_alias, col_idx))
            }
        }
        ExprKind::Aggregate { arg, .. } => arg
            .as_deref()
            .is_some_and(|e| expr_references_proposed_col(e, schema, row_alias, col_idx)),
        ExprKind::Window { args, over, .. } => {
            args.iter()
                .any(|a| expr_references_proposed_col(a, schema, row_alias, col_idx))
                || over
                    .partition_by
                    .iter()
                    .any(|e| expr_references_proposed_col(e, schema, row_alias, col_idx))
                || over
                    .order_by
                    .iter()
                    .any(|o| expr_references_proposed_col(&o.expr, schema, row_alias, col_idx))
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            exprs
                .iter()
                .any(|e| expr_references_proposed_col(e, schema, row_alias, col_idx))
                || order_by
                    .iter()
                    .any(|o| expr_references_proposed_col(&o.expr, schema, row_alias, col_idx))
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_references_proposed_col(base, schema, row_alias, col_idx)
                || expr_references_proposed_col(amount, schema, row_alias, col_idx)
        }
    }
}

fn upsert_assignments_reference_proposed_col(
    stmt: &InsertStmt<'_>,
    schema: &TableSchema,
    col_idx: usize,
) -> bool {
    let row_alias = stmt.row_alias.as_ref().map(|a| a.name.as_ref());
    stmt.on_duplicate
        .iter()
        .any(|assign| expr_references_proposed_col(&assign.value, schema, row_alias, col_idx))
}

#[allow(clippy::too_many_arguments)]
fn compute_upsert_updated_row(
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    stmt: &InsertStmt<'_>,
    target_cols: &[usize],
    existing_row: &[Value],
    proposed_row: &[Value],
    row_num: usize,
    strict_mode: bool,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Vec<Value>, SqlError> {
    let row_alias = stmt.row_alias.as_ref().map(|a| a.name.as_ref());
    let mut updated_row = existing_row.to_vec();
    for (&col_idx, assign) in target_cols.iter().zip(stmt.on_duplicate.iter()) {
        let coerced = {
            let eval_val = eval_upsert_expr(
                &assign.value,
                schema,
                &updated_row,
                proposed_row,
                row_alias,
                ctx,
                params,
            )?;
            coerce_for_column(eval_val, &schema.columns[col_idx], row_num, strict_mode)?
        };
        updated_row[col_idx] = coerced;
    }
    // Validate secondary index key sizes on updated_row upfront before mutating anything.
    let dummy_rid = (layout_mode == TableLayoutMode::RowId).then_some(1u64);
    for idx in &schema.indexes {
        let _ =
            build_secondary_index_key(layout_mode, schema, &idx.columns, &updated_row, dummy_rid)
                .map_err(SqlError::from)?;
    }
    Ok(updated_row)
}

#[allow(clippy::too_many_arguments)]
fn stage_one_insert_row<'a>(
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    target_indices: &[usize],
    ai_col: Option<usize>,
    ai_provided: bool,
    defer_auto_inc: bool,
    check_intra_batch_dups: bool,
    row_num: usize,
    eval_iter: impl Iterator<Item = Result<EvalValue<'a>, SqlError>>,
    alloc_auto_inc: &mut impl FnMut(usize) -> Result<u64, SqlError>,
    observe_explicit: &mut impl FnMut(u64),
    batch_pks: &mut HashSet<Vec<u8>>,
    batch_uniques: &mut [HashSet<Vec<u8>>],
) -> Result<StagedInsertEntry, SqlError> {
    let mut row: Vec<Value> = (0..schema.columns.len())
        .map(|idx| {
            if schema.columns[idx].default_current_timestamp {
                Value::DateTime(ctx.now_utc_us)
            } else {
                schema.column_default(idx).cloned().unwrap_or(Value::Null)
            }
        })
        .collect();
    let mut auto_generated_id: Option<u64> = None;
    let mut pending_auto_inc = false;

    for (&col_idx, eval_res) in target_indices.iter().zip(eval_iter) {
        let col = &schema.columns[col_idx];
        let eval_val = eval_res?;
        if col.auto_increment {
            if matches!(eval_val, EvalValue::Null) {
                if defer_auto_inc {
                    pending_auto_inc = true;
                    row[col_idx] = Value::Null;
                } else {
                    let id = alloc_auto_inc(row_num)?;
                    row[col_idx] = auto_inc_id_to_value(id, col, row_num)?;
                    auto_generated_id = Some(id);
                }
            } else {
                let val = coerce_for_column(eval_val, col, row_num, strict_mode)?;
                if !ctx.config.no_auto_value_on_zero
                    && matches!(val, Value::TinyInt(0) | Value::Int(0) | Value::BigInt(0))
                {
                    if defer_auto_inc {
                        pending_auto_inc = true;
                        row[col_idx] = Value::Null;
                    } else {
                        let id = alloc_auto_inc(row_num)?;
                        row[col_idx] = auto_inc_id_to_value(id, col, row_num)?;
                        auto_generated_id = Some(id);
                    }
                } else {
                    if !defer_auto_inc
                        && let Some(v) = val.as_i64()
                        && v > 0
                    {
                        observe_explicit(v as u64);
                    }
                    row[col_idx] = val;
                }
            }
        } else {
            row[col_idx] = coerce_for_column(eval_val, col, row_num, strict_mode)?;
        }
    }

    if let Some(ai_idx) = ai_col
        && !ai_provided
    {
        if defer_auto_inc {
            pending_auto_inc = true;
            row[ai_idx] = Value::Null;
        } else {
            let id = alloc_auto_inc(row_num)?;
            row[ai_idx] = auto_inc_id_to_value(id, &schema.columns[ai_idx], row_num)?;
            auto_generated_id = Some(id);
        }
    }

    let ai_in_pk = ai_col.is_some_and(|c| schema.pk_cols().contains(&c));
    let maybe_pk = if pending_auto_inc && ai_in_pk {
        None
    } else {
        encode_raw_pk(schema, &row).map_err(SqlError::from)?
    };
    if schema.has_pk()
        && let Some(pk_bytes) = maybe_pk.as_ref()
        && check_intra_batch_dups
        && !batch_pks.insert(pk_bytes.clone())
    {
        return Err(SqlError::duplicate_primary_key(
            &schema.name,
            &format_index_tuple_display(&row, schema.pk_cols()),
        ));
    }

    // Validate secondary key sizes and intra-batch unique constraints BEFORE mutating anything!
    let dummy_rid = (layout_mode == TableLayoutMode::RowId).then_some(1u64);
    for (i, idx) in schema.indexes.iter().enumerate() {
        if pending_auto_inc && (ai_in_pk || ai_col.is_some_and(|c| idx.columns.contains(&c))) {
            continue;
        }
        let (_, prefix, has_null) =
            build_secondary_index_key(layout_mode, schema, &idx.columns, &row, dummy_rid)
                .map_err(SqlError::from)?;
        if idx.unique && !has_null && check_intra_batch_dups && !batch_uniques[i].insert(prefix) {
            return Err(SqlError::duplicate_key(
                &schema.name,
                &idx.name,
                &format_index_tuple_display(&row, &idx.columns),
            ));
        }
    }

    Ok(StagedInsertEntry {
        raw_pk: maybe_pk,
        row,
        auto_generated_id,
        pending_auto_inc,
    })
}

#[allow(clippy::too_many_arguments)]
fn stage_and_validate_insert_rows(
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    target_indices: &[usize],
    input: PreparedInsertInput<'_, '_>,
    params: &[Value],
    mut alloc_auto_inc: impl FnMut(usize) -> Result<u64, SqlError>,
    mut observe_explicit: impl FnMut(u64),
) -> Result<Vec<StagedInsertEntry>, SqlError> {
    match &input {
        PreparedInsertInput::Values(rows) => {
            for (row_offset, exprs) in rows.iter().enumerate() {
                if exprs.len() != target_indices.len() {
                    return Err(SqlError::column_count_mismatch(row_offset + 1));
                }
            }
        }
        PreparedInsertInput::Materialized { column_count, .. } => {
            if *column_count != target_indices.len() {
                return Err(SqlError::column_count_mismatch(1));
            }
        }
    }

    let row_count = input.row_count();
    if row_count == 0 {
        return Ok(Vec::new());
    }

    check_missing_required_insert_fields(schema, target_indices)?;

    let ai_col = schema.auto_increment_index();
    let ai_provided = ai_col.is_some_and(|idx| target_indices.contains(&idx));
    let defer_auto_inc = stmt.mode == InsertMode::Ignore;
    let check_intra_batch_dups =
        stmt.mode == InsertMode::Normal && stmt.on_duplicate.is_empty() && row_count > 1;

    let mut staged_rows: Vec<StagedInsertEntry> = Vec::with_capacity(row_count);
    let mut batch_pks: HashSet<Vec<u8>> = HashSet::new();
    let mut batch_uniques: Vec<HashSet<Vec<u8>>> =
        schema.indexes.iter().map(|_| HashSet::new()).collect();

    match input {
        PreparedInsertInput::Values(rows) => {
            for (row_offset, exprs) in rows.iter().enumerate() {
                let row_num = row_offset + 1;
                let eval_iter = exprs.iter().map(|expr| {
                    eval_single_table_expr(expr, None, None, ctx, params, "field list")
                });
                staged_rows.push(stage_one_insert_row(
                    schema,
                    layout_mode,
                    ctx,
                    strict_mode,
                    target_indices,
                    ai_col,
                    ai_provided,
                    defer_auto_inc,
                    check_intra_batch_dups,
                    row_num,
                    eval_iter,
                    &mut alloc_auto_inc,
                    &mut observe_explicit,
                    &mut batch_pks,
                    &mut batch_uniques,
                )?);
            }
        }
        PreparedInsertInput::Materialized { rows, .. } => {
            for (row_offset, vals) in rows.into_iter().enumerate() {
                let row_num = row_offset + 1;
                if vals.len() != target_indices.len() {
                    return Err(SqlError::column_count_mismatch(row_num));
                }
                let eval_iter = vals.into_iter().map(|v| Ok(sql_value_to_eval_value(v)));
                staged_rows.push(stage_one_insert_row(
                    schema,
                    layout_mode,
                    ctx,
                    strict_mode,
                    target_indices,
                    ai_col,
                    ai_provided,
                    defer_auto_inc,
                    check_intra_batch_dups,
                    row_num,
                    eval_iter,
                    &mut alloc_auto_inc,
                    &mut observe_explicit,
                    &mut batch_pks,
                    &mut batch_uniques,
                )?);
            }
        }
    }

    Ok(staged_rows)
}

#[derive(Debug, Clone, Copy, Default)]
struct InsertIds {
    first_auto_id: Option<u64>,
    ok_insert_id: u64,
}

struct InsertOutcome {
    output: QueryOutput,
    ids: InsertIds,
    warnings: Vec<WarningEntry>,
}

const fn is_ignorable_dml_constraint(err: &SqlError) -> bool {
    matches!(err.errno, 1062 | 1451 | 1452 | 3819)
}

fn warning_from_error(err: SqlError) -> WarningEntry {
    WarningEntry {
        level: "Warning",
        code: err.errno,
        message: err.message,
    }
}

fn compute_insert_ids(schema: &TableSchema, staged: &[StagedInsertEntry]) -> InsertIds {
    let first_auto_id = staged.iter().find_map(|s| s.auto_generated_id);
    let ok_insert_id = if let Some(id) = first_auto_id {
        id
    } else if let Some(ai_col) = schema.auto_increment_index() {
        staged
            .iter()
            .rev()
            .find_map(|s| {
                s.row
                    .get(ai_col)
                    .and_then(Value::as_i64)
                    .filter(|&v| v > 0)
                    .map(|v| v as u64)
            })
            .unwrap_or(0)
    } else {
        0
    };
    InsertIds {
        first_auto_id,
        ok_insert_id,
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_in_memory(
    tables: &mut BTreeMap<String, Table>,
    views: Option<&BTreeMap<String, ViewDef>>,
    databases: &BTreeSet<String>,
    default_db: Option<&str>,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<InsertOutcome, SqlError> {
    if stmt.mode == InsertMode::Replace && !stmt.on_duplicate.is_empty() {
        return Err(SqlError::syntax(
            "REPLACE does not support ON DUPLICATE KEY UPDATE",
            Some(stmt.table.span()),
        ));
    }
    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
    let user = ctx.config.current_user.as_deref().unwrap_or("root");
    let host = ctx.config.current_host.as_str();
    let target = resolve_qualified_table_in_set(
        &stmt.table,
        ctx.config.database.as_deref(),
        databases,
        eff_default,
        user,
        host,
        false,
    )?;
    let target_db = target.db;
    let storage_key = target.storage_key;
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

    let (schema, layout_mode, next_ai) = {
        let Some(table) = tables.get(&storage_key) else {
            if views.is_some_and(|vs| {
                resolve_table_key_ci_in_map(vs, &target_db, stmt.table.table_name(), eff_default)
                    .is_some()
            }) {
                return Err(SqlError::non_updatable_view(
                    stmt.table.table_name(),
                    "DML",
                    Some(stmt.table.span()),
                ));
            }
            return Err(SqlError::unknown_table(
                stmt.table.table_name(),
                Some(stmt.table.span()),
            ));
        };
        (table.schema.clone(), table.layout_mode, table.next_auto_inc)
    };

    let target_indices = resolve_insert_column_indices(&schema, stmt)?;
    let target_cols = if stmt.on_duplicate.is_empty() {
        Vec::new()
    } else {
        validate_upsert_assignments(&schema, stmt, ctx, params)?
    };

    // Materialize INSERT ... SELECT rows BEFORE mutating target table so self-inserts read a clean snapshot.
    let input = match &stmt.source {
        InsertSource::Values(rows) => PreparedInsertInput::Values(rows),
        InsertSource::Query(query) => {
            let needs_is = query_body_references_info_schema(query, ctx.config.database.as_deref());
            let vtables = needs_is.then(|| {
                let mut dbs: Vec<String> = databases.iter().cloned().collect();
                let mut infos = collect_in_memory_table_infos(tables, eff_default);
                if let Some(uf) = user_filter {
                    uf.filter_databases(&mut dbs);
                    uf.filter_infos(&mut infos);
                }
                let v_infos = collect_in_memory_view_infos(
                    tables,
                    views,
                    databases,
                    default_db,
                    ctx,
                    user_filter,
                );
                build_information_schema_tables(&dbs, &infos, &v_infos)
            });
            let mut qs = QueryStore::InMemory {
                tables,
                views,
                databases,
                default_db,
                snapshot: None,
                virtual_tables: vtables.as_ref(),
            };
            let QueryOutput::Rows { columns, rows } =
                execute_query_body(&mut qs, query, ctx, params)?
            else {
                unreachable!("QueryBody always returns QueryOutput::Rows");
            };
            PreparedInsertInput::Materialized {
                column_count: columns.len(),
                rows,
            }
        }
    };

    let next_ai_cell = std::cell::Cell::new(next_ai);
    let staged = stage_and_validate_insert_rows(
        &schema,
        layout_mode,
        ctx,
        strict_mode,
        stmt,
        &target_indices,
        input,
        params,
        |_row_num| {
            let id = next_ai_cell.get().max(1);
            next_ai_cell.set(id.saturating_add(1));
            Ok(id)
        },
        |val| {
            next_ai_cell.set(next_ai_cell.get().max(val.saturating_add(1)));
        },
    )?;

    if staged.is_empty() {
        return Ok(InsertOutcome {
            output: QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0,
            },
            ids: InsertIds::default(),
            warnings: Vec::new(),
        });
    }

    if stmt.mode == InsertMode::Replace {
        let backup_tables = tables.clone();
        let res = exec_insert_replace_in_memory(
            tables,
            &storage_key,
            &target_db,
            &schema,
            eff_default,
            ctx,
            staged,
        );
        if res.is_err() {
            *tables = backup_tables;
        }
        return res;
    }

    if !stmt.on_duplicate.is_empty() {
        let backup_tables = tables.clone();
        let res = exec_insert_upsert_in_memory(
            tables,
            &storage_key,
            &target_db,
            &schema,
            layout_mode,
            next_ai,
            eff_default,
            ctx,
            strict_mode,
            stmt,
            params,
            &target_cols,
            staged,
        );
        if res.is_err() {
            *tables = backup_tables;
        }
        return res;
    }

    if stmt.mode == InsertMode::Ignore {
        let backup_table = tables.get(&storage_key).expect("validated table").clone();
        let res = exec_insert_ignore_in_memory(
            tables,
            &storage_key,
            &target_db,
            &schema,
            layout_mode,
            next_ai,
            eff_default,
            ctx,
            staged,
        );
        if res.is_err() {
            tables.insert(storage_key, backup_table);
        }
        return res;
    }

    let insert_ids = compute_insert_ids(&schema, &staged);
    let staged_pairs: Vec<StagedInsertRow> =
        staged.into_iter().map(|s| (s.raw_pk, s.row)).collect();

    if !schema.check_constraints.is_empty() {
        for (_, row) in &staged_pairs {
            eval_check_constraints(&schema, row, ctx, None)?;
        }
    }

    // Check existing PK and UNIQUE indexes before mutating!
    {
        let table = tables.get(&storage_key).expect("validated table");
        for (maybe_pk, row) in &staged_pairs {
            if schema.has_pk()
                && let Some(pk_bytes) = maybe_pk.as_ref()
                && table.contains_pk(pk_bytes)
            {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &format_index_tuple_display(row, schema.pk_cols()),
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

    check_insert_fks_in_memory(tables, &target_db, &schema, &staged_pairs, eff_default)?;

    let inserted = staged_pairs.len() as u64;
    let table_mut = tables.get_mut(&storage_key).expect("validated table");
    for (_, row) in staged_pairs {
        table_mut.insert_row(row).map_err(SqlError::from)?;
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: inserted,
            changed_rows: inserted,
            affected_rows: inserted,
        },
        ids: insert_ids,
        warnings: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_ignore_in_memory(
    tables: &mut BTreeMap<String, Table>,
    storage_key: &str,
    target_db: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    mut next_ai: u64,
    eff_default: &str,
    ctx: EvalCtx<'_>,
    staged: Vec<StagedInsertEntry>,
) -> Result<InsertOutcome, SqlError> {
    let mut inserted = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let mut warnings: Vec<WarningEntry> = Vec::new();
    let ai_col = schema.auto_increment_index();

    for (row_offset, entry) in staged.into_iter().enumerate() {
        let row_num = row_offset + 1;
        let StagedInsertEntry {
            raw_pk: mut maybe_pk,
            row: mut proposed_row,
            mut auto_generated_id,
            pending_auto_inc,
        } = entry;

        if pending_auto_inc {
            let ai_idx = ai_col.expect("pending_auto_inc implies ai_col");
            let mut pre_dup: Option<SqlError> = None;
            {
                let table = tables.get(storage_key).expect("validated table");
                if schema.has_pk()
                    && let Some(pk_bytes) = maybe_pk.as_ref()
                    && table.contains_pk(pk_bytes)
                {
                    pre_dup = Some(SqlError::duplicate_primary_key(
                        &schema.name,
                        &format_index_tuple_display(&proposed_row, schema.pk_cols()),
                    ));
                }
                if pre_dup.is_none() {
                    for (i, idx) in schema.indexes.iter().enumerate() {
                        if !idx.unique || idx.columns.contains(&ai_idx) {
                            continue;
                        }
                        let (prefix, has_null) =
                            encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                                .map_err(SqlError::from)?;
                        if !has_null && table.unique_prefix_locator(i, &prefix).is_some() {
                            pre_dup = Some(SqlError::duplicate_key(
                                &schema.name,
                                &idx.name,
                                &format_index_tuple_display(&proposed_row, &idx.columns),
                            ));
                            break;
                        }
                    }
                }
            }
            if let Some(err) = pre_dup {
                warnings.push(warning_from_error(err));
                continue;
            }
            materialize_pending_auto_inc_local(
                schema,
                layout_mode,
                ai_idx,
                next_ai,
                row_num,
                &mut proposed_row,
                &mut auto_generated_id,
                &mut maybe_pk,
            )?;
        }

        if !schema.check_constraints.is_empty()
            && let Err(err) = eval_check_constraints(schema, &proposed_row, ctx, None)
        {
            if is_ignorable_dml_constraint(&err) {
                warnings.push(warning_from_error(err));
                continue;
            }
            return Err(err);
        }

        let mut dup_err: Option<SqlError> = None;
        {
            let table = tables.get(storage_key).expect("validated table");
            if schema.has_pk()
                && let Some(pk_bytes) = maybe_pk.as_ref()
                && table.contains_pk(pk_bytes)
            {
                dup_err = Some(SqlError::duplicate_primary_key(
                    &schema.name,
                    &format_index_tuple_display(&proposed_row, schema.pk_cols()),
                ));
            }
            if dup_err.is_none() {
                for (i, idx) in schema.indexes.iter().enumerate() {
                    if !idx.unique {
                        continue;
                    }
                    let (prefix, has_null) =
                        encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                            .map_err(SqlError::from)?;
                    if !has_null && table.unique_prefix_locator(i, &prefix).is_some() {
                        dup_err = Some(SqlError::duplicate_key(
                            &schema.name,
                            &idx.name,
                            &format_index_tuple_display(&proposed_row, &idx.columns),
                        ));
                        break;
                    }
                }
            }
        }
        if let Some(err) = dup_err {
            warnings.push(warning_from_error(err));
            continue;
        }

        if !schema.foreign_keys.is_empty() {
            let single = [(maybe_pk, proposed_row.clone())];
            if let Err(err) =
                check_insert_fks_in_memory(tables, target_db, schema, &single, eff_default)
            {
                if is_ignorable_dml_constraint(&err) {
                    warnings.push(warning_from_error(err));
                    continue;
                }
                return Err(err);
            }
        }

        let explicit_ai = ai_col.and_then(|c| {
            proposed_row
                .get(c)
                .and_then(Value::as_i64)
                .filter(|&v| v > 0)
                .map(|v| v as u64)
        });
        tables
            .get_mut(storage_key)
            .expect("validated table")
            .insert_row(proposed_row)
            .map_err(SqlError::from)?;
        if let Some(id) = auto_generated_id {
            first_auto_id.get_or_insert(id);
            next_ai = next_ai.max(id.saturating_add(1));
        } else if let Some(v) = explicit_ai {
            last_explicit_ai = v;
            next_ai = next_ai.max(v.saturating_add(1));
        }
        inserted += 1;
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: inserted,
            changed_rows: inserted,
            affected_rows: inserted,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings,
    })
}

fn exec_insert_replace_in_memory(
    tables: &mut BTreeMap<String, Table>,
    storage_key: &str,
    target_db: &str,
    schema: &TableSchema,
    eff_default: &str,
    ctx: EvalCtx<'_>,
    staged: Vec<StagedInsertEntry>,
) -> Result<InsertOutcome, SqlError> {
    let mut affected_rows = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let ai_col = schema.auto_increment_index();

    for entry in staged {
        let StagedInsertEntry {
            raw_pk: maybe_pk,
            row: proposed_row,
            auto_generated_id,
            pending_auto_inc: _,
        } = entry;

        if !schema.check_constraints.is_empty() {
            eval_check_constraints(schema, &proposed_row, ctx, None)?;
        }

        let mut conflicts: Vec<KeyedRow> = Vec::new();
        let mut seen_keys: HashSet<Vec<u8>> = HashSet::new();
        {
            let table = tables.get(storage_key).expect("validated table");
            if let Some(ref pk_bytes) = maybe_pk
                && let Some((primary_key, existing_row)) = table.get_keyed_by_pk(pk_bytes)
                && seen_keys.insert(primary_key.clone())
            {
                conflicts.push((primary_key, existing_row));
            }
            for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                if !idx.unique {
                    continue;
                }
                let (prefix, has_null) =
                    encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if !has_null
                    && let Some(ck) = table
                        .unique_prefix_canonical_key(idx_pos, &prefix)
                        .map_err(SqlError::from)?
                {
                    let keyed = if schema.has_pk() {
                        table.get_keyed_by_pk(&ck)
                    } else {
                        table.rows.get(&ck).map(|r| (ck, r.clone()))
                    };
                    if let Some((primary_key, existing_row)) = keyed
                        && seen_keys.insert(primary_key.clone())
                    {
                        conflicts.push((primary_key, existing_row));
                    }
                }
            }
        }

        let deleted_count = conflicts.len() as u64;
        if !conflicts.is_empty() {
            let fk_plan =
                plan_delete_with_fks_in_memory(tables, storage_key, conflicts, eff_default, ctx)?;
            for (tbl_key, preps) in fk_plan.set_null_updates {
                let ops: Vec<crate::catalog::TableUpdateOp> = preps
                    .into_iter()
                    .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
                    .collect();
                tables
                    .get_mut(&tbl_key)
                    .expect("validated table")
                    .apply_updates(ops)
                    .map_err(SqlError::from)?;
            }
            for (tbl_key, rows) in fk_plan.deletes {
                tables
                    .get_mut(&tbl_key)
                    .expect("validated table")
                    .delete_rows(&rows)
                    .map_err(SqlError::from)?;
            }
        }

        if !schema.foreign_keys.is_empty() {
            let single = [(maybe_pk, proposed_row.clone())];
            check_insert_fks_in_memory(tables, target_db, schema, &single, eff_default)?;
        }

        let explicit_ai = ai_col.and_then(|c| {
            proposed_row
                .get(c)
                .and_then(Value::as_i64)
                .filter(|&v| v > 0)
                .map(|v| v as u64)
        });
        tables
            .get_mut(storage_key)
            .expect("validated table")
            .insert_row(proposed_row)
            .map_err(SqlError::from)?;

        if let Some(id) = auto_generated_id {
            first_auto_id.get_or_insert(id);
        } else if let Some(v) = explicit_ai {
            last_explicit_ai = v;
        }
        affected_rows += 1 + deleted_count;
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: affected_rows,
            changed_rows: affected_rows,
            affected_rows,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_upsert_in_memory(
    tables: &mut BTreeMap<String, Table>,
    storage_key: &str,
    target_db: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    mut next_ai: u64,
    eff_default: &str,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
    target_cols: &[usize],
    staged: Vec<StagedInsertEntry>,
) -> Result<InsertOutcome, SqlError> {
    let is_ignore = stmt.mode == InsertMode::Ignore;
    let mut inserted = 0u64;
    let mut matched = 0u64;
    let mut changed = 0u64;
    let mut affected_rows = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let mut warnings: Vec<WarningEntry> = Vec::new();
    let ai_col = schema.auto_increment_index();
    let ai_in_pk = ai_col.is_some_and(|c| schema.pk_cols().contains(&c));
    let needs_proposed_ai = ai_col
        .is_some_and(|ai_idx| upsert_assignments_reference_proposed_col(stmt, schema, ai_idx));

    let probe_conflict = |tables: &BTreeMap<String, Table>,
                          maybe_pk: Option<&[u8]>,
                          proposed_row: &[Value],
                          check_pk: bool,
                          unique_pred: &dyn Fn(&IndexDef) -> bool|
     -> Result<Option<KeyedRow>, SqlError> {
        let table = tables.get(storage_key).expect("validated table");
        let mut found = None;
        if check_pk && let Some(pk_bytes) = maybe_pk {
            found = table.get_keyed_by_pk(pk_bytes);
        }
        if found.is_none() {
            for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                if !idx.unique || !unique_pred(idx) {
                    continue;
                }
                let (prefix, has_null) =
                    encode_index_prefix(proposed_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if !has_null
                    && let Some(ck) = table
                        .unique_prefix_canonical_key(idx_pos, &prefix)
                        .map_err(SqlError::from)?
                {
                    found = if schema.has_pk() {
                        table.get_keyed_by_pk(&ck)
                    } else {
                        table.rows.get(&ck).map(|r| (ck, r.clone()))
                    };
                    if found.is_some() {
                        break;
                    }
                }
            }
        }
        Ok(found)
    };

    for (row_offset, entry) in staged.into_iter().enumerate() {
        let row_num = row_offset + 1;
        let StagedInsertEntry {
            raw_pk: mut maybe_pk,
            row: mut proposed_row,
            mut auto_generated_id,
            pending_auto_inc,
        } = entry;

        let conflict: Option<KeyedRow> = if pending_auto_inc {
            let ai_idx = ai_col.expect("pending_auto_inc implies ai_col");
            let mut found =
                probe_conflict(tables, maybe_pk.as_deref(), &proposed_row, true, &|idx| {
                    !idx.columns.contains(&ai_idx)
                })?;
            if found.is_some() {
                if needs_proposed_ai {
                    materialize_pending_auto_inc_local(
                        schema,
                        layout_mode,
                        ai_idx,
                        next_ai,
                        row_num,
                        &mut proposed_row,
                        &mut auto_generated_id,
                        &mut maybe_pk,
                    )?;
                }
            } else {
                materialize_pending_auto_inc_local(
                    schema,
                    layout_mode,
                    ai_idx,
                    next_ai,
                    row_num,
                    &mut proposed_row,
                    &mut auto_generated_id,
                    &mut maybe_pk,
                )?;
                found = probe_conflict(
                    tables,
                    maybe_pk.as_deref(),
                    &proposed_row,
                    ai_in_pk,
                    &|idx| idx.columns.contains(&ai_idx),
                )?;
            }
            found
        } else {
            probe_conflict(tables, maybe_pk.as_deref(), &proposed_row, true, &|_| true)?
        };

        match conflict {
            None => {
                if !schema.check_constraints.is_empty()
                    && let Err(err) = eval_check_constraints(schema, &proposed_row, ctx, None)
                {
                    if is_ignore && is_ignorable_dml_constraint(&err) {
                        warnings.push(warning_from_error(err));
                        continue;
                    }
                    return Err(err);
                }
                if !schema.foreign_keys.is_empty() {
                    let single = [(maybe_pk, proposed_row.clone())];
                    if let Err(err) =
                        check_insert_fks_in_memory(tables, target_db, schema, &single, eff_default)
                    {
                        if is_ignore && is_ignorable_dml_constraint(&err) {
                            warnings.push(warning_from_error(err));
                            continue;
                        }
                        return Err(err);
                    }
                }
                let explicit_ai = ai_col.and_then(|c| {
                    proposed_row
                        .get(c)
                        .and_then(Value::as_i64)
                        .filter(|&v| v > 0)
                        .map(|v| v as u64)
                });
                tables
                    .get_mut(storage_key)
                    .expect("validated table")
                    .insert_row(proposed_row)
                    .map_err(SqlError::from)?;
                if let Some(id) = auto_generated_id {
                    first_auto_id.get_or_insert(id);
                    next_ai = next_ai.max(id.saturating_add(1));
                } else if let Some(v) = explicit_ai {
                    last_explicit_ai = v;
                    next_ai = next_ai.max(v.saturating_add(1));
                }
                inserted += 1;
                affected_rows += 1;
            }
            Some((existing_primary_key, existing_row)) => {
                let updated_row = compute_upsert_updated_row(
                    schema,
                    layout_mode,
                    stmt,
                    target_cols,
                    &existing_row,
                    &proposed_row,
                    row_num,
                    strict_mode,
                    ctx,
                    params,
                )?;
                if updated_row == existing_row {
                    matched += 1;
                    if ctx.config.found_rows {
                        affected_rows += 1;
                    }
                    continue;
                }
                if !schema.check_constraints.is_empty()
                    && let Err(err) = eval_check_constraints(schema, &updated_row, ctx, None)
                {
                    if is_ignore && is_ignorable_dml_constraint(&err) {
                        warnings.push(warning_from_error(err));
                        continue;
                    }
                    return Err(err);
                }
                let old_raw_pk = encode_raw_pk(schema, &existing_row).map_err(SqlError::from)?;
                let new_raw_pk = encode_raw_pk(schema, &updated_row).map_err(SqlError::from)?;
                let pk_changed = old_raw_pk != new_raw_pk;
                let prepared_slice = [PreparedUpdate {
                    old_primary_key: existing_primary_key,
                    old_raw_pk,
                    new_raw_pk,
                    old_row: existing_row,
                    new_row: updated_row,
                    changed: true,
                }];
                let fk_plan_res = {
                    let table = tables.get(storage_key).expect("validated table");
                    validate_in_memory_update_constraints(
                        table,
                        schema,
                        &prepared_slice,
                        pk_changed,
                        false,
                    )
                }
                .and_then(|()| {
                    plan_update_with_fks_in_memory(
                        tables,
                        storage_key,
                        schema,
                        &prepared_slice,
                        eff_default,
                        ctx,
                    )
                });
                let mut fk_plan = match fk_plan_res {
                    Ok(p) => p,
                    Err(err) => {
                        if is_ignore && is_ignorable_dml_constraint(&err) {
                            warnings.push(warning_from_error(err));
                            continue;
                        }
                        return Err(err);
                    }
                };
                let [prep] = prepared_slice;
                if let Some(ai_idx) = ai_col
                    && let Some(v) = prep.new_row.get(ai_idx).and_then(Value::as_i64)
                    && v > 0
                {
                    next_ai = next_ai.max((v as u64).saturating_add(1));
                }
                if let Some(self_casc) = fk_plan.cascaded_updates.remove(storage_key) {
                    let ops: Vec<crate::catalog::TableUpdateOp> = self_casc
                        .into_iter()
                        .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
                        .collect();
                    tables
                        .get_mut(storage_key)
                        .expect("validated table")
                        .apply_updates(ops)
                        .map_err(SqlError::from)?;
                } else {
                    tables
                        .get_mut(storage_key)
                        .expect("validated table")
                        .apply_updates(vec![(
                            prep.old_primary_key,
                            prep.old_row,
                            prep.new_row,
                            true,
                        )])
                        .map_err(SqlError::from)?;
                }
                for (child_key, preps) in fk_plan.cascaded_updates {
                    let ops: Vec<crate::catalog::TableUpdateOp> = preps
                        .into_iter()
                        .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
                        .collect();
                    tables
                        .get_mut(&child_key)
                        .expect("validated table")
                        .apply_updates(ops)
                        .map_err(SqlError::from)?;
                }
                matched += 1;
                changed += 1;
                affected_rows += 2;
            }
        }
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: inserted + matched,
            changed_rows: inserted + changed,
            affected_rows,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings,
    })
}

fn exec_insert_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<InsertOutcome, SqlError> {
    if stmt.mode == InsertMode::Replace && !stmt.on_duplicate.is_empty() {
        return Err(SqlError::syntax(
            "REPLACE does not support ON DUPLICATE KEY UPDATE",
            Some(stmt.table.span()),
        ));
    }
    let eff_default = overlay
        .staged_default_db
        .as_deref()
        .unwrap_or(DEFAULT_DATABASE)
        .to_owned();
    let user = ctx.config.current_user.as_deref().unwrap_or("root");
    let host = ctx.config.current_host.as_str();
    let target = resolve_qualified_table_in_set(
        &stmt.table,
        ctx.config.database.as_deref(),
        &overlay.staged_databases,
        &eff_default,
        user,
        host,
        false,
    )?;
    let target_db = target.db;
    let storage_key = target.storage_key;
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

    let (schema, layout_mode, next_ai) = match overlay
        .staged_entries
        .get(&storage_key)
        .map(|e| (e.schema.clone(), e.layout_mode, e.next_auto_inc))
    {
        Some(v) => v,
        None => {
            if resolve_table_key_ci_in_map(
                &overlay.staged_views,
                &target_db,
                stmt.table.table_name(),
                &eff_default,
            )
            .is_some()
            {
                return Err(SqlError::non_updatable_view(
                    stmt.table.table_name(),
                    "DML",
                    Some(stmt.table.span()),
                ));
            }
            return Err(SqlError::unknown_table(
                stmt.table.table_name(),
                Some(stmt.table.span()),
            ));
        }
    };

    let target_indices = resolve_insert_column_indices(&schema, stmt)?;
    let target_cols = if stmt.on_duplicate.is_empty() {
        Vec::new()
    } else {
        validate_upsert_assignments(&schema, stmt, ctx, params)?
    };

    // Materialize INSERT ... SELECT rows BEFORE mutating target table so self-inserts read a clean snapshot.
    let input = match &stmt.source {
        InsertSource::Values(rows) => PreparedInsertInput::Values(rows),
        InsertSource::Query(query) => {
            let needs_is = query_body_references_info_schema(query, ctx.config.database.as_deref());
            let vtables = if needs_is {
                let mut dbs: Vec<String> = overlay.staged_databases.iter().cloned().collect();
                let mut infos = collect_persistent_table_infos(store, Some(&*overlay))?;
                if let Some(uf) = user_filter {
                    uf.filter_databases(&mut dbs);
                    uf.filter_infos(&mut infos);
                }
                let v_infos =
                    collect_persistent_view_infos(store, Some(&*overlay), ctx, user_filter);
                Some(build_information_schema_tables(&dbs, &infos, &v_infos))
            } else {
                None
            };
            let mut qs = QueryStore::Persistent {
                store,
                overlay: Some(&*overlay),
                snapshot: None,
                virtual_tables: vtables.as_ref(),
            };
            let QueryOutput::Rows { columns, rows } =
                execute_query_body(&mut qs, query, ctx, params)?
            else {
                unreachable!("QueryBody always returns QueryOutput::Rows");
            };
            PreparedInsertInput::Materialized {
                column_count: columns.len(),
                rows,
            }
        }
    };

    let next_ai_cell = std::cell::Cell::new(next_ai);
    let staged = stage_and_validate_insert_rows(
        &schema,
        layout_mode,
        ctx,
        strict_mode,
        stmt,
        &target_indices,
        input,
        params,
        |_row_num| {
            let id = next_ai_cell.get().max(1);
            next_ai_cell.set(id.saturating_add(1));
            Ok(id)
        },
        |val| {
            next_ai_cell.set(next_ai_cell.get().max(val.saturating_add(1)));
        },
    )?;

    if staged.is_empty() {
        return Ok(InsertOutcome {
            output: QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0,
            },
            ids: InsertIds::default(),
            warnings: Vec::new(),
        });
    }

    if stmt.mode == InsertMode::Replace {
        return exec_insert_replace_persistent(
            store,
            overlay,
            &storage_key,
            &target_db,
            &schema,
            layout_mode,
            ctx,
            staged,
        );
    }

    if !stmt.on_duplicate.is_empty() {
        return exec_insert_upsert_persistent(
            store,
            overlay,
            &storage_key,
            &target_db,
            &schema,
            layout_mode,
            next_ai,
            ctx,
            strict_mode,
            stmt,
            params,
            &target_cols,
            staged,
        );
    }

    if stmt.mode == InsertMode::Ignore {
        return exec_insert_ignore_persistent(
            store,
            overlay,
            &storage_key,
            &target_db,
            &schema,
            layout_mode,
            next_ai,
            ctx,
            staged,
        );
    }

    let insert_ids = compute_insert_ids(&schema, &staged);
    let staged_pairs: Vec<StagedInsertRow> =
        staged.into_iter().map(|s| (s.raw_pk, s.row)).collect();

    if !schema.check_constraints.is_empty() {
        for (_, row) in &staged_pairs {
            eval_check_constraints(&schema, row, ctx, None)?;
        }
    }

    // Check existing PK and UNIQUE secondary indexes BEFORE mutating any B+ tree!
    for (maybe_pk, row) in &staged_pairs {
        if schema.has_pk()
            && let Some(pk_bytes) = maybe_pk.as_ref()
            && store
                .contains_key_in_tx(Some(&*overlay), &storage_key, pk_bytes)
                .map_err(SqlError::from)?
        {
            return Err(SqlError::duplicate_primary_key(
                &schema.name,
                &format_index_tuple_display(row, schema.pk_cols()),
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
                    .unique_prefix_locator_in_tx(Some(&*overlay), &storage_key, i, &prefix)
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

    check_insert_fks_persistent(store, overlay, &target_db, &schema, &staged_pairs)?;

    let inserted = staged_pairs.len() as u64;
    store
        .insert_rows_in_tx(overlay, &storage_key, staged_pairs)
        .map_err(SqlError::from)?;

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: inserted,
            changed_rows: inserted,
            affected_rows: inserted,
        },
        ids: insert_ids,
        warnings: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_ignore_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    storage_key: &str,
    target_db: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    mut next_ai: u64,
    ctx: EvalCtx<'_>,
    staged: Vec<StagedInsertEntry>,
) -> Result<InsertOutcome, SqlError> {
    let mut inserted = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let mut warnings: Vec<WarningEntry> = Vec::new();
    let ai_col = schema.auto_increment_index();

    for (row_offset, entry) in staged.into_iter().enumerate() {
        let row_num = row_offset + 1;
        let StagedInsertEntry {
            raw_pk: mut maybe_pk,
            row: mut proposed_row,
            mut auto_generated_id,
            pending_auto_inc,
        } = entry;

        if pending_auto_inc {
            let ai_idx = ai_col.expect("pending_auto_inc implies ai_col");
            let mut pre_dup: Option<SqlError> = None;
            if schema.has_pk()
                && let Some(pk_bytes) = maybe_pk.as_ref()
                && store
                    .contains_key_in_tx(Some(&*overlay), storage_key, pk_bytes)
                    .map_err(SqlError::from)?
            {
                pre_dup = Some(SqlError::duplicate_primary_key(
                    &schema.name,
                    &format_index_tuple_display(&proposed_row, schema.pk_cols()),
                ));
            }
            if pre_dup.is_none() {
                for (i, idx) in schema.indexes.iter().enumerate() {
                    if !idx.unique || idx.columns.contains(&ai_idx) {
                        continue;
                    }
                    let (prefix, has_null) =
                        encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                            .map_err(SqlError::from)?;
                    if !has_null
                        && store
                            .unique_prefix_locator_in_tx(Some(&*overlay), storage_key, i, &prefix)
                            .map_err(SqlError::from)?
                            .is_some()
                    {
                        pre_dup = Some(SqlError::duplicate_key(
                            &schema.name,
                            &idx.name,
                            &format_index_tuple_display(&proposed_row, &idx.columns),
                        ));
                        break;
                    }
                }
            }
            if let Some(err) = pre_dup {
                warnings.push(warning_from_error(err));
                continue;
            }
            materialize_pending_auto_inc_local(
                schema,
                layout_mode,
                ai_idx,
                next_ai,
                row_num,
                &mut proposed_row,
                &mut auto_generated_id,
                &mut maybe_pk,
            )?;
        }

        if !schema.check_constraints.is_empty()
            && let Err(err) = eval_check_constraints(schema, &proposed_row, ctx, None)
        {
            if is_ignorable_dml_constraint(&err) {
                warnings.push(warning_from_error(err));
                continue;
            }
            return Err(err);
        }

        let mut dup_err: Option<SqlError> = None;
        if schema.has_pk()
            && let Some(pk_bytes) = maybe_pk.as_ref()
            && store
                .contains_key_in_tx(Some(&*overlay), storage_key, pk_bytes)
                .map_err(SqlError::from)?
        {
            dup_err = Some(SqlError::duplicate_primary_key(
                &schema.name,
                &format_index_tuple_display(&proposed_row, schema.pk_cols()),
            ));
        }
        if dup_err.is_none() {
            for (i, idx) in schema.indexes.iter().enumerate() {
                if !idx.unique {
                    continue;
                }
                let (prefix, has_null) =
                    encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if !has_null
                    && store
                        .unique_prefix_locator_in_tx(Some(&*overlay), storage_key, i, &prefix)
                        .map_err(SqlError::from)?
                        .is_some()
                {
                    dup_err = Some(SqlError::duplicate_key(
                        &schema.name,
                        &idx.name,
                        &format_index_tuple_display(&proposed_row, &idx.columns),
                    ));
                    break;
                }
            }
        }
        if let Some(err) = dup_err {
            warnings.push(warning_from_error(err));
            continue;
        }

        if !schema.foreign_keys.is_empty() {
            let single = [(maybe_pk.clone(), proposed_row.clone())];
            if let Err(err) =
                check_insert_fks_persistent(store, overlay, target_db, schema, &single)
            {
                if is_ignorable_dml_constraint(&err) {
                    warnings.push(warning_from_error(err));
                    continue;
                }
                return Err(err);
            }
        }

        let explicit_ai = ai_col.and_then(|c| {
            proposed_row
                .get(c)
                .and_then(Value::as_i64)
                .filter(|&v| v > 0)
                .map(|v| v as u64)
        });
        store
            .insert_rows_in_tx(overlay, storage_key, vec![(maybe_pk, proposed_row)])
            .map_err(SqlError::from)?;
        if let Some(id) = auto_generated_id {
            first_auto_id.get_or_insert(id);
            next_ai = next_ai.max(id.saturating_add(1));
        } else if let Some(v) = explicit_ai {
            last_explicit_ai = v;
            next_ai = next_ai.max(v.saturating_add(1));
        }
        inserted += 1;
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: inserted,
            changed_rows: inserted,
            affected_rows: inserted,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_replace_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    storage_key: &str,
    target_db: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    ctx: EvalCtx<'_>,
    staged: Vec<StagedInsertEntry>,
) -> Result<InsertOutcome, SqlError> {
    let mut affected_rows = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let ai_col = schema.auto_increment_index();

    for entry in staged {
        let StagedInsertEntry {
            raw_pk: maybe_pk,
            row: proposed_row,
            auto_generated_id,
            pending_auto_inc: _,
        } = entry;

        if !schema.check_constraints.is_empty() {
            eval_check_constraints(schema, &proposed_row, ctx, None)?;
        }

        let mut conflicts: Vec<KeyedRow> = Vec::new();
        let mut seen_keys: HashSet<Vec<u8>> = HashSet::new();
        if let Some(ref pk_bytes) = maybe_pk
            && let Some((primary_key, existing_row)) = store
                .get_keyed_row_by_pk_in_tx(Some(&*overlay), storage_key, pk_bytes)
                .map_err(SqlError::from)?
            && seen_keys.insert(primary_key.clone())
        {
            conflicts.push((primary_key, existing_row));
        }
        for (idx_pos, idx) in schema.indexes.iter().enumerate() {
            if !idx.unique {
                continue;
            }
            let (prefix, has_null) =
                encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                    .map_err(SqlError::from)?;
            if !has_null
                && let Some(loc_bytes) = store
                    .unique_prefix_locator_in_tx(Some(&*overlay), storage_key, idx_pos, &prefix)
                    .map_err(SqlError::from)?
            {
                let hi = next_prefix_key(&prefix);
                let mut rows = store
                    .scan_secondary_index_limit_in_tx(
                        Some(&*overlay),
                        storage_key,
                        idx_pos,
                        Some(&prefix),
                        true,
                        hi.as_deref(),
                        false,
                        false,
                        Some(1),
                    )
                    .map_err(SqlError::from)?;
                if let Some(existing_row) = rows.pop() {
                    let existing_primary_key = match layout_mode {
                        TableLayoutMode::Clustered => encode_raw_pk(schema, &existing_row)
                            .map_err(SqlError::from)?
                            .expect("clustered table has PK"),
                        TableLayoutMode::RowId => loc_bytes,
                    };
                    if seen_keys.insert(existing_primary_key.clone()) {
                        conflicts.push((existing_primary_key, existing_row));
                    }
                }
            }
        }

        let deleted_count = conflicts.len() as u64;
        if !conflicts.is_empty() {
            let fk_plan =
                plan_delete_with_fks_persistent(store, &*overlay, storage_key, conflicts, ctx)?;
            for (tbl_key, preps) in fk_plan.set_null_updates {
                let ops: Vec<RowUpdateOp> = preps
                    .into_iter()
                    .map(|u| RowUpdateOp {
                        old_primary_key: u.old_primary_key,
                        old_row: u.old_row,
                        new_row: u.new_row,
                        changed: u.changed,
                    })
                    .collect();
                store
                    .apply_row_updates_in_tx(overlay, &tbl_key, ops)
                    .map_err(SqlError::from)?;
            }
            for (tbl_key, rows) in fk_plan.deletes {
                store
                    .delete_rows_in_tx(overlay, &tbl_key, &rows)
                    .map_err(SqlError::from)?;
            }
        }

        if !schema.foreign_keys.is_empty() {
            let single = [(maybe_pk.clone(), proposed_row.clone())];
            check_insert_fks_persistent(store, overlay, target_db, schema, &single)?;
        }

        let explicit_ai = ai_col.and_then(|c| {
            proposed_row
                .get(c)
                .and_then(Value::as_i64)
                .filter(|&v| v > 0)
                .map(|v| v as u64)
        });
        store
            .insert_rows_in_tx(overlay, storage_key, vec![(maybe_pk, proposed_row)])
            .map_err(SqlError::from)?;

        if let Some(id) = auto_generated_id {
            first_auto_id.get_or_insert(id);
        } else if let Some(v) = explicit_ai {
            last_explicit_ai = v;
        }
        affected_rows += 1 + deleted_count;
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: affected_rows,
            changed_rows: affected_rows,
            affected_rows,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_upsert_persistent(
    store: &mut PersistentStore,
    overlay: &mut TxOverlay,
    storage_key: &str,
    target_db: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    mut next_ai: u64,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
    target_cols: &[usize],
    staged: Vec<StagedInsertEntry>,
) -> Result<InsertOutcome, SqlError> {
    let is_ignore = stmt.mode == InsertMode::Ignore;
    let mut inserted = 0u64;
    let mut matched = 0u64;
    let mut changed = 0u64;
    let mut affected_rows = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let mut warnings: Vec<WarningEntry> = Vec::new();
    let ai_col = schema.auto_increment_index();
    let ai_in_pk = ai_col.is_some_and(|c| schema.pk_cols().contains(&c));
    let needs_proposed_ai = ai_col
        .is_some_and(|ai_idx| upsert_assignments_reference_proposed_col(stmt, schema, ai_idx));

    let probe_conflict = |store: &mut PersistentStore,
                          overlay: &TxOverlay,
                          maybe_pk: Option<&[u8]>,
                          proposed_row: &[Value],
                          check_pk: bool,
                          unique_pred: &dyn Fn(&IndexDef) -> bool|
     -> Result<Option<KeyedRow>, SqlError> {
        let mut found = None;
        if check_pk && let Some(pk_bytes) = maybe_pk {
            found = store
                .get_keyed_row_by_pk_in_tx(Some(overlay), storage_key, pk_bytes)
                .map_err(SqlError::from)?;
        }
        if found.is_none() {
            for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                if !idx.unique || !unique_pred(idx) {
                    continue;
                }
                let (prefix, has_null) =
                    encode_index_prefix(proposed_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if !has_null
                    && let Some(loc_bytes) = store
                        .unique_prefix_locator_in_tx(Some(overlay), storage_key, idx_pos, &prefix)
                        .map_err(SqlError::from)?
                {
                    let hi = next_prefix_key(&prefix);
                    let mut rows = store
                        .scan_secondary_index_limit_in_tx(
                            Some(overlay),
                            storage_key,
                            idx_pos,
                            Some(&prefix),
                            true,
                            hi.as_deref(),
                            false,
                            false,
                            Some(1),
                        )
                        .map_err(SqlError::from)?;
                    if let Some(existing_row) = rows.pop() {
                        let existing_primary_key = match layout_mode {
                            TableLayoutMode::Clustered => encode_raw_pk(schema, &existing_row)
                                .map_err(SqlError::from)?
                                .expect("clustered table has PK"),
                            TableLayoutMode::RowId => loc_bytes,
                        };
                        found = Some((existing_primary_key, existing_row));
                        break;
                    }
                }
            }
        }
        Ok(found)
    };

    for (row_offset, entry) in staged.into_iter().enumerate() {
        let row_num = row_offset + 1;
        let StagedInsertEntry {
            raw_pk: mut maybe_pk,
            row: mut proposed_row,
            mut auto_generated_id,
            pending_auto_inc,
        } = entry;

        let conflict: Option<KeyedRow> = if pending_auto_inc {
            let ai_idx = ai_col.expect("pending_auto_inc implies ai_col");
            let mut found = probe_conflict(
                store,
                &*overlay,
                maybe_pk.as_deref(),
                &proposed_row,
                true,
                &|idx| !idx.columns.contains(&ai_idx),
            )?;
            if found.is_some() {
                if needs_proposed_ai {
                    materialize_pending_auto_inc_local(
                        schema,
                        layout_mode,
                        ai_idx,
                        next_ai,
                        row_num,
                        &mut proposed_row,
                        &mut auto_generated_id,
                        &mut maybe_pk,
                    )?;
                }
            } else {
                materialize_pending_auto_inc_local(
                    schema,
                    layout_mode,
                    ai_idx,
                    next_ai,
                    row_num,
                    &mut proposed_row,
                    &mut auto_generated_id,
                    &mut maybe_pk,
                )?;
                found = probe_conflict(
                    store,
                    &*overlay,
                    maybe_pk.as_deref(),
                    &proposed_row,
                    ai_in_pk,
                    &|idx| idx.columns.contains(&ai_idx),
                )?;
            }
            found
        } else {
            probe_conflict(
                store,
                &*overlay,
                maybe_pk.as_deref(),
                &proposed_row,
                true,
                &|_| true,
            )?
        };

        match conflict {
            None => {
                if !schema.check_constraints.is_empty()
                    && let Err(err) = eval_check_constraints(schema, &proposed_row, ctx, None)
                {
                    if is_ignore && is_ignorable_dml_constraint(&err) {
                        warnings.push(warning_from_error(err));
                        continue;
                    }
                    return Err(err);
                }
                if !schema.foreign_keys.is_empty() {
                    let single = [(maybe_pk.clone(), proposed_row.clone())];
                    if let Err(err) =
                        check_insert_fks_persistent(store, overlay, target_db, schema, &single)
                    {
                        if is_ignore && is_ignorable_dml_constraint(&err) {
                            warnings.push(warning_from_error(err));
                            continue;
                        }
                        return Err(err);
                    }
                }
                let explicit_ai = ai_col.and_then(|c| {
                    proposed_row
                        .get(c)
                        .and_then(Value::as_i64)
                        .filter(|&v| v > 0)
                        .map(|v| v as u64)
                });
                store
                    .insert_rows_in_tx(overlay, storage_key, vec![(maybe_pk, proposed_row)])
                    .map_err(SqlError::from)?;
                if let Some(id) = auto_generated_id {
                    first_auto_id.get_or_insert(id);
                    next_ai = next_ai.max(id.saturating_add(1));
                } else if let Some(v) = explicit_ai {
                    last_explicit_ai = v;
                    next_ai = next_ai.max(v.saturating_add(1));
                }
                inserted += 1;
                affected_rows += 1;
            }
            Some((existing_primary_key, existing_row)) => {
                let updated_row = compute_upsert_updated_row(
                    schema,
                    layout_mode,
                    stmt,
                    target_cols,
                    &existing_row,
                    &proposed_row,
                    row_num,
                    strict_mode,
                    ctx,
                    params,
                )?;
                if updated_row == existing_row {
                    matched += 1;
                    if ctx.config.found_rows {
                        affected_rows += 1;
                    }
                    continue;
                }
                if !schema.check_constraints.is_empty()
                    && let Err(err) = eval_check_constraints(schema, &updated_row, ctx, None)
                {
                    if is_ignore && is_ignorable_dml_constraint(&err) {
                        warnings.push(warning_from_error(err));
                        continue;
                    }
                    return Err(err);
                }
                let old_raw_pk = encode_raw_pk(schema, &existing_row).map_err(SqlError::from)?;
                let new_raw_pk = encode_raw_pk(schema, &updated_row).map_err(SqlError::from)?;
                let pk_changed = old_raw_pk != new_raw_pk;
                let prepared_slice = [PreparedUpdate {
                    old_primary_key: existing_primary_key,
                    old_raw_pk,
                    new_raw_pk,
                    old_row: existing_row,
                    new_row: updated_row,
                    changed: true,
                }];
                let fk_plan_res = validate_persistent_update_constraints(
                    store,
                    overlay,
                    storage_key,
                    schema,
                    &prepared_slice,
                    pk_changed,
                    false,
                )
                .and_then(|()| {
                    plan_update_with_fks_persistent(
                        store,
                        overlay,
                        storage_key,
                        schema,
                        &prepared_slice,
                        ctx,
                    )
                });
                let mut fk_plan = match fk_plan_res {
                    Ok(p) => p,
                    Err(err) => {
                        if is_ignore && is_ignorable_dml_constraint(&err) {
                            warnings.push(warning_from_error(err));
                            continue;
                        }
                        return Err(err);
                    }
                };
                let [prep] = prepared_slice;
                if let Some(ai_idx) = ai_col
                    && let Some(v) = prep.new_row.get(ai_idx).and_then(Value::as_i64)
                    && v > 0
                {
                    next_ai = next_ai.max((v as u64).saturating_add(1));
                }
                if let Some(self_casc) = fk_plan.cascaded_updates.remove(storage_key) {
                    let ops: Vec<RowUpdateOp> = self_casc
                        .into_iter()
                        .map(|u| RowUpdateOp {
                            old_primary_key: u.old_primary_key,
                            old_row: u.old_row,
                            new_row: u.new_row,
                            changed: u.changed,
                        })
                        .collect();
                    store
                        .apply_row_updates_in_tx(overlay, storage_key, ops)
                        .map_err(SqlError::from)?;
                } else {
                    store
                        .apply_row_updates_in_tx(
                            overlay,
                            storage_key,
                            vec![RowUpdateOp {
                                old_primary_key: prep.old_primary_key,
                                old_row: prep.old_row,
                                new_row: prep.new_row,
                                changed: true,
                            }],
                        )
                        .map_err(SqlError::from)?;
                }
                for (child_key, preps) in fk_plan.cascaded_updates {
                    let ops: Vec<RowUpdateOp> = preps
                        .into_iter()
                        .map(|u| RowUpdateOp {
                            old_primary_key: u.old_primary_key,
                            old_row: u.old_row,
                            new_row: u.new_row,
                            changed: u.changed,
                        })
                        .collect();
                    store
                        .apply_row_updates_in_tx(overlay, &child_key, ops)
                        .map_err(SqlError::from)?;
                }
                matched += 1;
                changed += 1;
                affected_rows += 2;
            }
        }
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: inserted + matched,
            changed_rows: inserted + changed,
            affected_rows,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings,
    })
}

fn eval_value_to_sort_value(v: EvalValue<'_>) -> Value {
    match v {
        EvalValue::Null => Value::Null,
        EvalValue::Bool(b) => Value::TinyInt(i8::from(b)),
        EvalValue::Int(n) => {
            if let Ok(i) = i64::try_from(n) {
                Value::BigInt(i)
            } else {
                Value::Decimal(DecimalVal::from_i128(n))
            }
        }
        EvalValue::Float(f) => Value::float(f),
        EvalValue::Decimal(d) => Value::Decimal(d),
        EvalValue::Date(d) => Value::Date(d),
        EvalValue::DateTime(us) => Value::DateTime(us),
        EvalValue::Text(s) => Value::Text(s.into_owned()),
        EvalValue::Json(s) => Value::Json(s.into_owned().into_boxed_str()),
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => {
            Value::Bytes(b.into_owned().into_boxed_slice())
        }
    }
}

fn sort_and_limit_dml_rows(
    matched: &mut Vec<KeyedRow>,
    schema: &TableSchema,
    order_by: &[OrderByItem<'_>],
    limit: Option<usize>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    if limit == Some(0) {
        matched.clear();
        return Ok(());
    }
    if !order_by.is_empty() && matched.len() > 1 {
        let mut keyed: Vec<(KeyedRow, Vec<Value>)> = Vec::with_capacity(matched.len());
        for kr in matched.drain(..) {
            let mut keys = Vec::with_capacity(order_by.len());
            for ob in order_by {
                let ev = eval_single_table_expr(
                    &ob.expr,
                    Some(schema),
                    Some(kr.1.as_slice()),
                    ctx,
                    params,
                    "order clause",
                )?;
                keys.push(eval_value_to_sort_value(ev));
            }
            keyed.push((kr, keys));
        }
        keyed.sort_by(|(_, ka), (_, kb)| {
            for ((va, vb), ob) in ka.iter().zip(kb.iter()).zip(order_by.iter()) {
                let ord = sql_cmp_values(va, vb);
                let directed = match ob.direction {
                    SortDirection::Asc => ord,
                    SortDirection::Desc => ord.reverse(),
                };
                if directed != Ordering::Equal {
                    return directed;
                }
            }
            Ordering::Equal
        });
        matched.extend(keyed.into_iter().map(|(kr, _)| kr));
    }
    if let Some(n) = limit {
        matched.truncate(n);
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct SeqUpdateCheckItem<'a> {
    old_pk: Option<&'a [u8]>,
    new_pk: Option<&'a [u8]>,
    old_row: &'a [Value],
    new_row: &'a [Value],
    changed: bool,
}

enum UpdateKeyProbe<'a> {
    Pk(&'a [u8]),
    Unique { idx_pos: usize, prefix: &'a [u8] },
}

fn validate_update_constraints_sequential<'a, F>(
    schema: &TableSchema,
    items: impl IntoIterator<Item = SeqUpdateCheckItem<'a>>,
    pk_changed_any: bool,
    check_uniques: bool,
    mut key_exists: F,
) -> Result<(), SqlError>
where
    F: FnMut(UpdateKeyProbe<'_>) -> Result<bool, SqlError>,
{
    let has_unique = check_uniques && schema.indexes.iter().any(|ix| ix.unique);
    if !pk_changed_any && !has_unique {
        return Ok(());
    }
    let pk_cols = schema.pk_cols();
    let mut vacated_pk: HashSet<&'a [u8]> = HashSet::new();
    let mut occupied_pk: HashSet<&'a [u8]> = HashSet::new();
    let mut vacated_uniques: Vec<HashSet<Vec<u8>>> = if has_unique {
        schema.indexes.iter().map(|_| HashSet::new()).collect()
    } else {
        Vec::new()
    };
    let mut occupied_uniques: Vec<HashSet<Vec<u8>>> = if has_unique {
        schema.indexes.iter().map(|_| HashSet::new()).collect()
    } else {
        Vec::new()
    };

    for item in items {
        if !item.changed {
            continue;
        }
        if pk_changed_any
            && let (Some(old_pk), Some(new_pk)) = (item.old_pk, item.new_pk)
            && old_pk != new_pk
        {
            let collides = occupied_pk.contains(new_pk)
                || (!vacated_pk.contains(new_pk) && key_exists(UpdateKeyProbe::Pk(new_pk))?);
            if collides {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &format_index_tuple_display(item.new_row, pk_cols),
                ));
            }
            if !occupied_pk.remove(old_pk) {
                vacated_pk.insert(old_pk);
            }
            if !vacated_pk.remove(new_pk) {
                occupied_pk.insert(new_pk);
            }
        }
        if has_unique {
            for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                if !idx.unique {
                    continue;
                }
                let (old_prefix, old_null) =
                    encode_index_prefix(item.old_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                let (new_prefix, new_null) =
                    encode_index_prefix(item.new_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if old_null == new_null && old_prefix == new_prefix {
                    continue;
                }
                if !new_null {
                    let collides = occupied_uniques[idx_pos].contains(&new_prefix)
                        || (!vacated_uniques[idx_pos].contains(&new_prefix)
                            && key_exists(UpdateKeyProbe::Unique {
                                idx_pos,
                                prefix: &new_prefix,
                            })?);
                    if collides {
                        return Err(SqlError::duplicate_key(
                            &schema.name,
                            &idx.name,
                            &format_index_tuple_display(item.new_row, &idx.columns),
                        ));
                    }
                }
                if !old_null && !occupied_uniques[idx_pos].remove(&old_prefix) {
                    vacated_uniques[idx_pos].insert(old_prefix);
                }
                if !new_null && !vacated_uniques[idx_pos].remove(&new_prefix) {
                    occupied_uniques[idx_pos].insert(new_prefix);
                }
            }
        }
    }
    Ok(())
}

fn validate_update_constraints_atomic<'a, F>(
    schema: &TableSchema,
    items: &[SeqUpdateCheckItem<'a>],
    pk_changed_any: bool,
    check_uniques: bool,
    mut key_exists: F,
) -> Result<(), SqlError>
where
    F: FnMut(UpdateKeyProbe<'_>) -> Result<bool, SqlError>,
{
    let has_unique = check_uniques && schema.indexes.iter().any(|ix| ix.unique);
    if !pk_changed_any && !has_unique {
        return Ok(());
    }

    if pk_changed_any {
        let pk_cols = schema.pk_cols();
        debug_assert!(!pk_cols.is_empty(), "pk_changed_any implies PK");
        let vacated_pks: HashSet<&'a [u8]> = items
            .iter()
            .filter(|it| it.changed)
            .filter_map(|it| match (it.old_pk, it.new_pk) {
                (Some(old_pk), Some(new_pk)) if old_pk != new_pk => Some(old_pk),
                _ => None,
            })
            .collect();
        let mut new_pk_set: HashSet<&'a [u8]> = HashSet::with_capacity(vacated_pks.len());
        for it in items {
            if !it.changed {
                continue;
            }
            let (Some(old_pk), Some(new_pk)) = (it.old_pk, it.new_pk) else {
                continue;
            };
            if old_pk == new_pk {
                continue;
            }
            if !new_pk_set.insert(new_pk)
                || (!vacated_pks.contains(new_pk) && key_exists(UpdateKeyProbe::Pk(new_pk))?)
            {
                return Err(SqlError::duplicate_primary_key(
                    &schema.name,
                    &format_index_tuple_display(it.new_row, pk_cols),
                ));
            }
        }
    }

    if has_unique {
        for (idx_pos, idx) in schema.indexes.iter().enumerate() {
            if !idx.unique {
                continue;
            }
            let mut vacated_prefixes: HashSet<Vec<u8>> = HashSet::new();
            let mut new_entries: Vec<(Vec<u8>, &'a [Value])> = Vec::new();
            for it in items {
                if !it.changed {
                    continue;
                }
                let (old_prefix, old_null) =
                    encode_index_prefix(it.old_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                let (new_prefix, new_null) =
                    encode_index_prefix(it.new_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if old_null == new_null && old_prefix == new_prefix {
                    continue;
                }
                if !old_null {
                    vacated_prefixes.insert(old_prefix);
                }
                if !new_null {
                    new_entries.push((new_prefix, it.new_row));
                }
            }
            let mut batch_seen: HashSet<Vec<u8>> = HashSet::with_capacity(new_entries.len());
            for (new_prefix, new_row) in new_entries {
                if !batch_seen.insert(new_prefix.clone())
                    || (!vacated_prefixes.contains(&new_prefix)
                        && key_exists(UpdateKeyProbe::Unique {
                            idx_pos,
                            prefix: &new_prefix,
                        })?)
                {
                    return Err(SqlError::duplicate_key(
                        &schema.name,
                        &idx.name,
                        &format_index_tuple_display(new_row, &idx.columns),
                    ));
                }
            }
        }
    }

    Ok(())
}

fn validate_update_constraints<'a, F>(
    schema: &TableSchema,
    items: &[SeqUpdateCheckItem<'a>],
    pk_changed_any: bool,
    check_uniques: bool,
    sequential: bool,
    key_exists: F,
) -> Result<(), SqlError>
where
    F: FnMut(UpdateKeyProbe<'_>) -> Result<bool, SqlError>,
{
    if sequential {
        validate_update_constraints_sequential(
            schema,
            items.iter().copied(),
            pk_changed_any,
            check_uniques,
            key_exists,
        )
    } else {
        validate_update_constraints_atomic(schema, items, pk_changed_any, check_uniques, key_exists)
    }
}

fn validate_in_memory_update_constraints(
    table: &Table,
    schema: &TableSchema,
    prepared: &[PreparedUpdate],
    pk_changed_any: bool,
    sequential: bool,
) -> Result<(), SqlError> {
    if !pk_changed_any && !schema.indexes.iter().any(|ix| ix.unique) {
        return Ok(());
    }
    let items: Vec<SeqUpdateCheckItem<'_>> = prepared
        .iter()
        .map(|u| SeqUpdateCheckItem {
            old_pk: u.old_raw_pk.as_deref(),
            new_pk: u.new_raw_pk.as_deref(),
            old_row: u.old_row.as_slice(),
            new_row: u.new_row.as_slice(),
            changed: u.changed,
        })
        .collect();
    validate_update_constraints(schema, &items, pk_changed_any, true, sequential, |probe| {
        Ok(match probe {
            UpdateKeyProbe::Pk(pk) => table.contains_pk(pk),
            UpdateKeyProbe::Unique { idx_pos, prefix } => {
                table.unique_prefix_locator(idx_pos, prefix).is_some()
            }
        })
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_persistent_update_constraints(
    store: &mut PersistentStore,
    overlay: &TxOverlay,
    storage_key: &str,
    schema: &TableSchema,
    prepared: &[PreparedUpdate],
    pk_changed_any: bool,
    sequential: bool,
) -> Result<(), SqlError> {
    if !pk_changed_any && !schema.indexes.iter().any(|ix| ix.unique) {
        return Ok(());
    }
    let items: Vec<SeqUpdateCheckItem<'_>> = prepared
        .iter()
        .map(|u| SeqUpdateCheckItem {
            old_pk: u.old_raw_pk.as_deref(),
            new_pk: u.new_raw_pk.as_deref(),
            old_row: u.old_row.as_slice(),
            new_row: u.new_row.as_slice(),
            changed: u.changed,
        })
        .collect();
    validate_update_constraints(schema, &items, pk_changed_any, true, sequential, |probe| {
        match probe {
            UpdateKeyProbe::Pk(pk) => store
                .contains_key_in_tx(Some(overlay), storage_key, pk)
                .map_err(SqlError::from),
            UpdateKeyProbe::Unique { idx_pos, prefix } => Ok(store
                .unique_prefix_locator_in_tx(Some(overlay), storage_key, idx_pos, prefix)
                .map_err(SqlError::from)?
                .is_some()),
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_dml_where_in_memory(
    tables: &BTreeMap<String, Table>,
    views: Option<&BTreeMap<String, ViewDef>>,
    databases: &BTreeSet<String>,
    default_db: Option<&str>,
    schema: &TableSchema,
    where_clause: Option<&Expr<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<(), SqlError> {
    let Some(w) = where_clause else {
        return Ok(());
    };
    if expr_has_subquery(w) {
        let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
        let vtables = expr_references_info_schema(w, ctx.config.database.as_deref()).then(|| {
            let mut dbs: Vec<String> = databases.iter().cloned().collect();
            let mut infos = collect_in_memory_table_infos(tables, eff_default);
            if let Some(uf) = user_filter {
                uf.filter_databases(&mut dbs);
                uf.filter_infos(&mut infos);
            }
            let v_infos = collect_in_memory_view_infos(
                tables,
                views,
                databases,
                default_db,
                ctx,
                user_filter,
            );
            build_information_schema_tables(&dbs, &infos, &v_infos)
        });
        let qs = QueryStore::InMemory {
            tables,
            views,
            databases,
            default_db,
            snapshot: None,
            virtual_tables: vtables.as_ref(),
        };
        validate_single_table_where_with_store(w, schema, &qs, ctx, params)
    } else {
        validate_single_table_expr(w, Some(schema), ctx, params, "where clause")
    }
}

fn validate_dml_where_persistent(
    store: &mut PersistentStore,
    overlay: Option<&TxOverlay>,
    schema: &TableSchema,
    where_clause: Option<&Expr<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<(), SqlError> {
    let Some(w) = where_clause else {
        return Ok(());
    };
    if expr_has_subquery(w) {
        let vtables = if expr_references_info_schema(w, ctx.config.database.as_deref()) {
            let mut dbs: Vec<String> = store.databases_in_tx(overlay).iter().cloned().collect();
            let mut infos = collect_persistent_table_infos(store, overlay)?;
            if let Some(uf) = user_filter {
                uf.filter_databases(&mut dbs);
                uf.filter_infos(&mut infos);
            }
            let v_infos = collect_persistent_view_infos(store, overlay, ctx, user_filter);
            Some(build_information_schema_tables(&dbs, &infos, &v_infos))
        } else {
            None
        };
        let qs = QueryStore::Persistent {
            store,
            overlay,
            snapshot: None,
            virtual_tables: vtables.as_ref(),
        };
        validate_single_table_where_with_store(w, schema, &qs, ctx, params)
    } else {
        validate_single_table_expr(w, Some(schema), ctx, params, "where clause")
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_dml_matches_in_memory(
    tables: &BTreeMap<String, Table>,
    views: Option<&BTreeMap<String, ViewDef>>,
    databases: &BTreeSet<String>,
    default_db: Option<&str>,
    storage_key: &str,
    display_name: &str,
    table_span: Span,
    where_clause: Option<&Expr<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<Vec<KeyedRow>, SqlError> {
    let table = tables
        .get(storage_key)
        .ok_or_else(|| SqlError::unknown_table(display_name, Some(table_span)))?;
    if let Some(w) = where_clause {
        if expr_has_subquery(w) {
            let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
            let vtables =
                expr_references_info_schema(w, ctx.config.database.as_deref()).then(|| {
                    let mut dbs: Vec<String> = databases.iter().cloned().collect();
                    let mut infos = collect_in_memory_table_infos(tables, eff_default);
                    if let Some(uf) = user_filter {
                        uf.filter_databases(&mut dbs);
                        uf.filter_infos(&mut infos);
                    }
                    let v_infos = collect_in_memory_view_infos(
                        tables,
                        views,
                        databases,
                        default_db,
                        ctx,
                        user_filter,
                    );
                    build_information_schema_tables(&dbs, &infos, &v_infos)
                });
            let mut qs = QueryStore::InMemory {
                tables,
                views,
                databases,
                default_db,
                snapshot: None,
                virtual_tables: vtables.as_ref(),
            };
            validate_single_table_where_with_store(w, &table.schema, &qs, ctx, params)?;
            let all = table.scan_all_keyed();
            let mut matched = Vec::new();
            let mut sq_cache = DmlSubqueryCache::new();
            for (k, row) in all {
                if eval_single_table_where_with_cache(
                    &mut qs,
                    w,
                    &table.schema,
                    &row,
                    ctx,
                    params,
                    &mut sq_cache,
                )? {
                    matched.push((k, row));
                }
            }
            return Ok(matched);
        }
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

#[allow(clippy::too_many_arguments)]
fn collect_dml_matches_persistent(
    store: &mut PersistentStore,
    overlay: Option<&TxOverlay>,
    storage_key: &str,
    schema: &TableSchema,
    where_clause: Option<&Expr<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<Vec<KeyedRow>, SqlError> {
    if let Some(w) = where_clause {
        if expr_has_subquery(w) {
            let vtables = if expr_references_info_schema(w, ctx.config.database.as_deref()) {
                let mut dbs: Vec<String> = store.databases_in_tx(overlay).iter().cloned().collect();
                let mut infos = collect_persistent_table_infos(store, overlay)?;
                if let Some(uf) = user_filter {
                    uf.filter_databases(&mut dbs);
                    uf.filter_infos(&mut infos);
                }
                let v_infos = collect_persistent_view_infos(store, overlay, ctx, user_filter);
                Some(build_information_schema_tables(&dbs, &infos, &v_infos))
            } else {
                None
            };
            {
                let qs = QueryStore::Persistent {
                    store,
                    overlay,
                    snapshot: None,
                    virtual_tables: vtables.as_ref(),
                };
                validate_single_table_where_with_store(w, schema, &qs, ctx, params)?;
            }
            let all = store
                .scan_rows_in_tx(overlay, storage_key)
                .map_err(SqlError::from)?;
            let mut qs = QueryStore::Persistent {
                store,
                overlay,
                snapshot: None,
                virtual_tables: vtables.as_ref(),
            };
            let mut matched = Vec::new();
            let mut sq_cache = DmlSubqueryCache::new();
            for (k, row) in all {
                if eval_single_table_where_with_cache(
                    &mut qs,
                    w,
                    schema,
                    &row,
                    ctx,
                    params,
                    &mut sq_cache,
                )? {
                    matched.push((k, row));
                }
            }
            return Ok(matched);
        }
        validate_single_table_expr(w, Some(schema), ctx, params, "where clause")?;
        if let Some(opt_pk) = try_extract_dml_point_pk(w, schema, ctx, params)? {
            let mut out = Vec::new();
            if let Some(raw_pk) = opt_pk
                && let Some(kr) = store
                    .get_keyed_row_by_pk_in_tx(overlay, storage_key, &raw_pk)
                    .map_err(SqlError::from)?
            {
                out.push(kr);
            }
            return Ok(out);
        }
    }
    let all = store
        .scan_rows_in_tx(overlay, storage_key)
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

        if !schema.check_constraints.is_empty() {
            eval_check_constraints(schema, &new_row, ctx, None)?;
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

        // Check secondary index key lengths up front before any mutation.
        for idx in &schema.indexes {
            let _ = build_secondary_index_key(layout_mode, schema, &idx.columns, &new_row, row_id)
                .map_err(SqlError::from)?;
        }

        let changed = new_row != old_row;
        prepared.push(PreparedUpdate {
            old_primary_key,
            old_raw_pk,
            new_raw_pk,
            old_row,
            new_row,
            changed,
        });
    }

    Ok((prepared, pk_changed_any))
}

#[allow(clippy::too_many_arguments)]
fn exec_update_in_memory(
    tables: &mut BTreeMap<String, Table>,
    views: Option<&BTreeMap<String, ViewDef>>,
    databases: &BTreeSet<String>,
    default_db: Option<&str>,
    ctx: EvalCtx<'_>,
    stmt: &UpdateStmt<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<QueryOutput, SqlError> {
    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
    let user = ctx.config.current_user.as_deref().unwrap_or("root");
    let host = ctx.config.current_host.as_str();
    let target = resolve_qualified_table_in_set(
        &stmt.table,
        ctx.config.database.as_deref(),
        databases,
        eff_default,
        user,
        host,
        false,
    )?;
    let target_db = target.db;
    let storage_key = target.storage_key;
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

    let (schema, layout_mode) = {
        let Some(table) = tables.get(&storage_key) else {
            if views.is_some_and(|vs| {
                resolve_table_key_ci_in_map(vs, &target_db, stmt.table.table_name(), eff_default)
                    .is_some()
            }) {
                return Err(SqlError::non_updatable_view(
                    stmt.table.table_name(),
                    "DML",
                    Some(stmt.table.span()),
                ));
            }
            return Err(SqlError::unknown_table(
                stmt.table.table_name(),
                Some(stmt.table.span()),
            ));
        };
        // Validate assignment targets and ORDER BY expressions even if 0 rows match or LIMIT 0.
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
        for ob in &stmt.order_by {
            validate_single_table_expr(&ob.expr, Some(&table.schema), ctx, params, "order clause")?;
        }
        (table.schema.clone(), table.layout_mode)
    };

    if stmt.limit == Some(0) {
        validate_dml_where_in_memory(
            tables,
            views,
            databases,
            default_db,
            &schema,
            stmt.where_clause.as_ref(),
            ctx,
            params,
            user_filter,
        )?;
        return Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        });
    }

    let mut matched = collect_dml_matches_in_memory(
        tables,
        views,
        databases,
        default_db,
        &storage_key,
        stmt.table.table_name(),
        stmt.table.span(),
        stmt.where_clause.as_ref(),
        ctx,
        params,
        user_filter,
    )?;
    sort_and_limit_dml_rows(
        &mut matched,
        &schema,
        &stmt.order_by,
        stmt.limit,
        ctx,
        params,
    )?;

    let (prepared, pk_changed_any) =
        prepare_updates(&schema, layout_mode, stmt, matched, ctx, params)?;

    {
        let table = tables.get(&storage_key).expect("validated table");
        validate_in_memory_update_constraints(
            table,
            &schema,
            &prepared,
            pk_changed_any,
            !stmt.order_by.is_empty(),
        )?;
    }
    let mut fk_plan =
        plan_update_with_fks_in_memory(tables, &storage_key, &schema, &prepared, eff_default, ctx)?;

    let matched_rows = prepared.len() as u64;
    let changed_rows = prepared.iter().filter(|u| u.changed).count() as u64;
    let affected_rows = if ctx.config.found_rows {
        matched_rows
    } else {
        changed_rows
    };

    if changed_rows > 0 {
        if let Some(self_casc) = fk_plan.cascaded_updates.remove(&storage_key) {
            let ops: Vec<crate::catalog::TableUpdateOp> = self_casc
                .into_iter()
                .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
                .collect();
            tables
                .get_mut(&storage_key)
                .expect("validated table")
                .apply_updates(ops)
                .map_err(SqlError::from)?;
        } else {
            let ops: Vec<crate::catalog::TableUpdateOp> = prepared
                .into_iter()
                .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
                .collect();
            tables
                .get_mut(&storage_key)
                .expect("validated table")
                .apply_updates(ops)
                .map_err(SqlError::from)?;
        }
        for (child_key, preps) in fk_plan.cascaded_updates {
            let ops: Vec<crate::catalog::TableUpdateOp> = preps
                .into_iter()
                .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
                .collect();
            tables
                .get_mut(&child_key)
                .expect("validated table")
                .apply_updates(ops)
                .map_err(SqlError::from)?;
        }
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
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<QueryOutput, SqlError> {
    let eff_default = overlay
        .staged_default_db
        .as_deref()
        .unwrap_or(DEFAULT_DATABASE)
        .to_owned();
    let user = ctx.config.current_user.as_deref().unwrap_or("root");
    let host = ctx.config.current_host.as_str();
    let target = resolve_qualified_table_in_set(
        &stmt.table,
        ctx.config.database.as_deref(),
        &overlay.staged_databases,
        &eff_default,
        user,
        host,
        false,
    )?;
    let target_db = target.db;
    let storage_key = target.storage_key;
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

    let (schema, layout_mode) = match overlay
        .staged_entries
        .get(&storage_key)
        .map(|e| (e.schema.clone(), e.layout_mode))
    {
        Some(v) => v,
        None => {
            if resolve_table_key_ci_in_map(
                &overlay.staged_views,
                &target_db,
                stmt.table.table_name(),
                &eff_default,
            )
            .is_some()
            {
                return Err(SqlError::non_updatable_view(
                    stmt.table.table_name(),
                    "DML",
                    Some(stmt.table.span()),
                ));
            }
            return Err(SqlError::unknown_table(
                stmt.table.table_name(),
                Some(stmt.table.span()),
            ));
        }
    };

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
    for ob in &stmt.order_by {
        validate_single_table_expr(&ob.expr, Some(&schema), ctx, params, "order clause")?;
    }

    if stmt.limit == Some(0) {
        validate_dml_where_persistent(
            store,
            Some(&*overlay),
            &schema,
            stmt.where_clause.as_ref(),
            ctx,
            params,
            user_filter,
        )?;
        return Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        });
    }

    let mut matched = collect_dml_matches_persistent(
        store,
        Some(&*overlay),
        &storage_key,
        &schema,
        stmt.where_clause.as_ref(),
        ctx,
        params,
        user_filter,
    )?;
    sort_and_limit_dml_rows(
        &mut matched,
        &schema,
        &stmt.order_by,
        stmt.limit,
        ctx,
        params,
    )?;

    let (prepared, pk_changed_any) =
        prepare_updates(&schema, layout_mode, stmt, matched, ctx, params)?;

    // Pre-validate PK & UNIQUE constraints (sequential when ORDER BY is present, atomic otherwise).
    validate_persistent_update_constraints(
        store,
        overlay,
        &storage_key,
        &schema,
        &prepared,
        pk_changed_any,
        !stmt.order_by.is_empty(),
    )?;

    let mut fk_plan =
        plan_update_with_fks_persistent(store, overlay, &storage_key, &schema, &prepared, ctx)?;

    let matched_rows = prepared.len() as u64;
    let changed_rows = prepared.iter().filter(|u| u.changed).count() as u64;
    let affected_rows = if ctx.config.found_rows {
        matched_rows
    } else {
        changed_rows
    };

    if changed_rows > 0 {
        if let Some(self_casc) = fk_plan.cascaded_updates.remove(&storage_key) {
            let ops: Vec<RowUpdateOp> = self_casc
                .into_iter()
                .map(|u| RowUpdateOp {
                    old_primary_key: u.old_primary_key,
                    old_row: u.old_row,
                    new_row: u.new_row,
                    changed: u.changed,
                })
                .collect();
            store
                .apply_row_updates_in_tx(overlay, &storage_key, ops)
                .map_err(SqlError::from)?;
        } else {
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
                .apply_row_updates_in_tx(overlay, &storage_key, ops)
                .map_err(SqlError::from)?;
        }
        for (child_key, preps) in fk_plan.cascaded_updates {
            let ops: Vec<RowUpdateOp> = preps
                .into_iter()
                .map(|u| RowUpdateOp {
                    old_primary_key: u.old_primary_key,
                    old_row: u.old_row,
                    new_row: u.new_row,
                    changed: u.changed,
                })
                .collect();
            store
                .apply_row_updates_in_tx(overlay, &child_key, ops)
                .map_err(SqlError::from)?;
        }
    }

    Ok(QueryOutput::Exec {
        matched_rows,
        changed_rows,
        affected_rows,
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_delete_in_memory(
    tables: &mut BTreeMap<String, Table>,
    views: Option<&BTreeMap<String, ViewDef>>,
    databases: &BTreeSet<String>,
    default_db: Option<&str>,
    ctx: EvalCtx<'_>,
    stmt: &DeleteStmt<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<QueryOutput, SqlError> {
    let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
    let user = ctx.config.current_user.as_deref().unwrap_or("root");
    let host = ctx.config.current_host.as_str();
    let target = resolve_qualified_table_in_set(
        &stmt.table,
        ctx.config.database.as_deref(),
        databases,
        eff_default,
        user,
        host,
        false,
    )?;
    let target_db = target.db;
    let storage_key = target.storage_key;
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

    let schema = match tables.get(&storage_key) {
        Some(t) => t.schema.clone(),
        None => {
            if views.is_some_and(|vs| {
                resolve_table_key_ci_in_map(vs, &target_db, stmt.table.table_name(), eff_default)
                    .is_some()
            }) {
                return Err(SqlError::non_updatable_view(
                    stmt.table.table_name(),
                    "DML",
                    Some(stmt.table.span()),
                ));
            }
            return Err(SqlError::unknown_table(
                stmt.table.table_name(),
                Some(stmt.table.span()),
            ));
        }
    };
    for ob in &stmt.order_by {
        validate_single_table_expr(&ob.expr, Some(&schema), ctx, params, "order clause")?;
    }
    if stmt.limit == Some(0) {
        validate_dml_where_in_memory(
            tables,
            views,
            databases,
            default_db,
            &schema,
            stmt.where_clause.as_ref(),
            ctx,
            params,
            user_filter,
        )?;
        return Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        });
    }

    let mut matched = collect_dml_matches_in_memory(
        tables,
        views,
        databases,
        default_db,
        &storage_key,
        stmt.table.table_name(),
        stmt.table.span(),
        stmt.where_clause.as_ref(),
        ctx,
        params,
        user_filter,
    )?;
    sort_and_limit_dml_rows(
        &mut matched,
        &schema,
        &stmt.order_by,
        stmt.limit,
        ctx,
        params,
    )?;
    let count = matched.len() as u64;
    if count > 0 {
        let fk_plan =
            plan_delete_with_fks_in_memory(tables, &storage_key, matched, eff_default, ctx)?;
        for (tbl_key, preps) in fk_plan.set_null_updates {
            let ops: Vec<crate::catalog::TableUpdateOp> = preps
                .into_iter()
                .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
                .collect();
            tables
                .get_mut(&tbl_key)
                .expect("validated table")
                .apply_updates(ops)
                .map_err(SqlError::from)?;
        }
        for (tbl_key, rows) in fk_plan.deletes {
            tables
                .get_mut(&tbl_key)
                .expect("validated table")
                .delete_rows(&rows)
                .map_err(SqlError::from)?;
        }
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
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<QueryOutput, SqlError> {
    let eff_default = overlay
        .staged_default_db
        .as_deref()
        .unwrap_or(DEFAULT_DATABASE)
        .to_owned();
    let user = ctx.config.current_user.as_deref().unwrap_or("root");
    let host = ctx.config.current_host.as_str();
    let target = resolve_qualified_table_in_set(
        &stmt.table,
        ctx.config.database.as_deref(),
        &overlay.staged_databases,
        &eff_default,
        user,
        host,
        false,
    )?;
    let target_db = target.db;
    let storage_key = target.storage_key;
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

    let schema = match overlay
        .staged_entries
        .get(&storage_key)
        .map(|e| e.schema.clone())
    {
        Some(s) => s,
        None => {
            if resolve_table_key_ci_in_map(
                &overlay.staged_views,
                &target_db,
                stmt.table.table_name(),
                &eff_default,
            )
            .is_some()
            {
                return Err(SqlError::non_updatable_view(
                    stmt.table.table_name(),
                    "DML",
                    Some(stmt.table.span()),
                ));
            }
            return Err(SqlError::unknown_table(
                stmt.table.table_name(),
                Some(stmt.table.span()),
            ));
        }
    };

    for ob in &stmt.order_by {
        validate_single_table_expr(&ob.expr, Some(&schema), ctx, params, "order clause")?;
    }
    if stmt.limit == Some(0) {
        validate_dml_where_persistent(
            store,
            Some(&*overlay),
            &schema,
            stmt.where_clause.as_ref(),
            ctx,
            params,
            user_filter,
        )?;
        return Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        });
    }

    let mut matched = collect_dml_matches_persistent(
        store,
        Some(&*overlay),
        &storage_key,
        &schema,
        stmt.where_clause.as_ref(),
        ctx,
        params,
        user_filter,
    )?;
    sort_and_limit_dml_rows(
        &mut matched,
        &schema,
        &stmt.order_by,
        stmt.limit,
        ctx,
        params,
    )?;
    let count = matched.len() as u64;
    if count > 0 {
        let fk_plan =
            plan_delete_with_fks_persistent(store, &*overlay, &storage_key, matched, ctx)?;
        for (tbl_key, preps) in fk_plan.set_null_updates {
            let ops: Vec<RowUpdateOp> = preps
                .into_iter()
                .map(|u| RowUpdateOp {
                    old_primary_key: u.old_primary_key,
                    old_row: u.old_row,
                    new_row: u.new_row,
                    changed: u.changed,
                })
                .collect();
            store
                .apply_row_updates_in_tx(overlay, &tbl_key, ops)
                .map_err(SqlError::from)?;
        }
        for (tbl_key, rows) in fk_plan.deletes {
            store
                .delete_rows_in_tx(overlay, &tbl_key, &rows)
                .map_err(SqlError::from)?;
        }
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
    storage_key: &str,
    schema: &TableSchema,
    ck: &[u8],
) -> Result<Option<Vec<Value>>, SqlError> {
    if is_synthetic_heap_key(ck) {
        return Ok(None);
    }
    if schema.has_pk() {
        if let Some(store) = cat.persistent_store_mut() {
            Ok(store
                .get_latest_keyed_row_by_pk(storage_key, ck)
                .map_err(SqlError::from)?
                .map(|(_, row)| row))
        } else {
            Ok(cat
                .in_memory_tables()
                .expect("in-memory catalog")
                .get(storage_key)
                .and_then(|t| t.get_by_pk(ck))
                .cloned())
        }
    } else if let Some(store) = cat.persistent_store_mut() {
        store
            .get_latest_row_by_primary_key(storage_key, ck)
            .map_err(SqlError::from)
    } else {
        Ok(cat
            .in_memory_tables()
            .expect("in-memory catalog")
            .get(storage_key)
            .and_then(|t| t.rows.get(ck))
            .cloned())
    }
}

fn get_latest_row_overlaid(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    table_id: u32,
    storage_key: &str,
    schema: &TableSchema,
    ck: &[u8],
) -> Result<Option<Vec<Value>>, SqlError> {
    if let Some(m) = tx.write_buf.get_mutation(table_id, ck) {
        return Ok(match m {
            RowMutation::Upsert { row, .. } => Some(row.clone()),
            RowMutation::Delete => None,
        });
    }
    get_latest_row_by_canonical_key(cat, storage_key, schema, ck)
}

fn scan_latest_canonical_rows(
    cat: &mut Catalog,
    storage_key: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    table_id: u32,
    write_buf: &TxWriteBuffer,
) -> Result<Vec<KeyedRow>, SqlError> {
    let raw = if let Some(store) = cat.persistent_store_mut() {
        store
            .scan_latest_rows(storage_key)
            .map_err(SqlError::from)?
    } else {
        cat.in_memory_tables()
            .expect("in-memory catalog")
            .get(storage_key)
            .ok_or_else(|| SqlError::unknown_table(&schema.name, None))?
            .scan_all_keyed()
    };
    let needs_pk_rekey = schema.has_pk() && layout_mode == TableLayoutMode::RowId;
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
    storage_key: &str,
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
            .latest_contains_key(storage_key, raw_pk)
            .map_err(SqlError::from)
    } else {
        Ok(cat
            .in_memory_tables()
            .expect("in-memory catalog")
            .get(storage_key)
            .is_some_and(|t| t.contains_pk(raw_pk)))
    }
}

#[allow(clippy::too_many_arguments)]
fn find_unique_owner_in_concurrent_tx(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    table_id: u32,
    storage_key: &str,
    schema: &TableSchema,
    idx_pos: usize,
    prefix: &[u8],
    excluded_cks: &HashSet<&[u8]>,
) -> Result<Option<Vec<u8>>, SqlError> {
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
                    return Ok(Some(buf_ck.clone()));
                }
            }
        }
    }

    let owner_ck = if let Some(store) = cat.persistent_store_mut() {
        store
            .latest_unique_prefix_canonical_key(storage_key, idx_pos, prefix)
            .map_err(SqlError::from)?
    } else {
        cat.in_memory_tables()
            .expect("in-memory catalog")
            .get(storage_key)
            .map(|t| t.unique_prefix_canonical_key(idx_pos, prefix))
            .transpose()
            .map_err(SqlError::from)?
            .flatten()
    };

    if let Some(ck) = owner_ck {
        if excluded_cks.contains(ck.as_slice()) {
            return Ok(None);
        }
        // If this tx deleted or updated `ck`, its current state was already checked in write_buf!
        if tx.write_buf.get_mutation(table_id, &ck).is_some() {
            return Ok(None);
        }
        return Ok(Some(ck));
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn unique_key_exists_in_concurrent_tx(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    table_id: u32,
    storage_key: &str,
    schema: &TableSchema,
    idx_pos: usize,
    prefix: &[u8],
    excluded_cks: &HashSet<&[u8]>,
) -> Result<bool, SqlError> {
    Ok(find_unique_owner_in_concurrent_tx(
        cat,
        tx,
        table_id,
        storage_key,
        schema,
        idx_pos,
        prefix,
        excluded_cks,
    )?
    .is_some())
}

#[allow(clippy::too_many_arguments)]
fn allocate_and_lock_auto_inc_concurrent_row(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    ai_idx: usize,
    initial_floor: u64,
    row_num: usize,
    proposed_row: &mut [Value],
    auto_generated_id: &mut Option<u64>,
    maybe_pk: &mut Option<Vec<u8>>,
    remaining: &[StagedInsertEntry],
    lock_timeout: Duration,
) -> Result<(), SqlError> {
    let col = &schema.columns[ai_idx];
    let max_ai = max_auto_inc_for_col(col);
    let ai_in_pk = schema.pk_cols().contains(&ai_idx);
    let mut floor = initial_floor;
    loop {
        let new_id = sc
            .try_reserve_auto_inc(table_id, floor, 1, max_ai)
            .ok_or_else(|| SqlError::out_of_range(&col.name, row_num))?;
        proposed_row[ai_idx] = auto_inc_id_to_value(new_id, col, row_num)?;
        *auto_generated_id = Some(new_id);
        *maybe_pk = encode_raw_pk(schema, proposed_row).map_err(SqlError::from)?;
        let intra_dup = ai_in_pk
            && maybe_pk.as_ref().is_some_and(|pk| {
                matches!(
                    tx.write_buf.get_mutation(table_id, pk),
                    Some(RowMutation::Upsert { .. })
                ) || remaining
                    .iter()
                    .any(|other| other.raw_pk.as_ref() == Some(pk))
            });
        if !intra_dup {
            break;
        }
        floor = new_id.saturating_add(1);
    }
    let ai_in_pk = schema.pk_cols().contains(&ai_idx);
    let dummy_rid = (layout_mode == TableLayoutMode::RowId).then_some(1u64);
    for idx in &schema.indexes {
        if ai_in_pk || idx.columns.contains(&ai_idx) {
            let _ = build_secondary_index_key(
                layout_mode,
                schema,
                &idx.columns,
                proposed_row,
                dummy_rid,
            )
            .map_err(SqlError::from)?;
        }
    }
    if let Some(ref pk) = *maybe_pk {
        acquire_tx_lock(
            tx,
            sc,
            LockKey::PrimaryRow {
                table_id,
                key: pk.clone(),
            },
            lock_timeout,
        )?;
    }
    for (idx_pos, idx) in schema.indexes.iter().enumerate() {
        if idx.unique && idx.columns.contains(&ai_idx) {
            let (prefix, has_null) =
                encode_index_prefix(proposed_row, &schema.columns, &idx.columns)
                    .map_err(SqlError::from)?;
            if !has_null {
                acquire_tx_lock(
                    tx,
                    sc,
                    LockKey::UniqueKey {
                        table_id,
                        index_id: idx_pos as u32,
                        key: prefix,
                    },
                    lock_timeout,
                )?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_ignore_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
    storage_key: &str,
    target_db: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    mut local_ai_floor: u64,
    ctx: EvalCtx<'_>,
    staged: Vec<StagedInsertEntry>,
    lock_timeout: Duration,
) -> Result<InsertOutcome, SqlError> {
    let mut inserted = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let mut max_explicit_ai: u64 = 0;
    let mut warnings: Vec<WarningEntry> = Vec::new();
    let ai_col = schema.auto_increment_index();
    let ai_in_pk = ai_col.is_some_and(|c| schema.pk_cols().contains(&c));

    let mut staged_iter = staged.into_iter();
    let mut row_offset = 0usize;
    while let Some(entry) = staged_iter.next() {
        let row_num = row_offset + 1;
        row_offset += 1;
        let StagedInsertEntry {
            raw_pk: mut maybe_pk,
            row: mut proposed_row,
            mut auto_generated_id,
            mut pending_auto_inc,
        } = entry;

        loop {
            enum IgnoreProbe {
                MaterializeAutoInc,
                InsertOk,
                RetryAutoInc(u64),
                SkipWithWarning(SqlError),
            }

            let probe = {
                let mut cat = sc.lock();
                tx.observe_staged_epoch(&cat);
                let empty_excl: HashSet<&[u8]> = HashSet::new();

                if pending_auto_inc {
                    let ai_idx = ai_col.expect("pending_auto_inc implies ai_col");
                    let mut pre_dup: Option<SqlError> = None;
                    if schema.has_pk()
                        && let Some(ref pk_bytes) = maybe_pk
                        && pk_exists_in_concurrent_tx(
                            &mut cat,
                            tx,
                            table_id,
                            storage_key,
                            pk_bytes,
                            &empty_excl,
                        )?
                    {
                        pre_dup = Some(SqlError::duplicate_primary_key(
                            &schema.name,
                            &format_index_tuple_display(&proposed_row, schema.pk_cols()),
                        ));
                    }
                    if pre_dup.is_none() {
                        for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                            if !idx.unique || idx.columns.contains(&ai_idx) {
                                continue;
                            }
                            let (prefix, has_null) =
                                encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                                    .map_err(SqlError::from)?;
                            if !has_null
                                && unique_key_exists_in_concurrent_tx(
                                    &mut cat,
                                    tx,
                                    table_id,
                                    storage_key,
                                    schema,
                                    idx_pos,
                                    &prefix,
                                    &empty_excl,
                                )?
                            {
                                pre_dup = Some(SqlError::duplicate_key(
                                    &schema.name,
                                    &idx.name,
                                    &format_index_tuple_display(&proposed_row, &idx.columns),
                                ));
                                break;
                            }
                        }
                    }
                    if pre_dup.is_none()
                        && !schema.check_constraints.is_empty()
                        && !schema.check_constraints.iter().any(|chk| {
                            check_constraint_references_column(
                                &chk.expr_sql,
                                &schema.columns[ai_idx].name,
                            )
                        })
                        && let Err(err) = eval_check_constraints(schema, &proposed_row, ctx, None)
                    {
                        if is_ignorable_dml_constraint(&err) {
                            pre_dup = Some(err);
                        } else {
                            return Err(err);
                        }
                    }
                    if let Some(err) = pre_dup {
                        IgnoreProbe::SkipWithWarning(err)
                    } else if !schema.foreign_keys.is_empty()
                        && !schema.foreign_keys.iter().any(|fk| {
                            fk.columns.contains(&ai_idx)
                                || fk_targets_table(target_db, fk, target_db, &schema.name)
                        })
                    {
                        let single = [(maybe_pk.clone(), proposed_row.clone())];
                        match check_insert_fks_concurrent(&mut cat, tx, target_db, schema, &single)
                        {
                            Ok(()) => IgnoreProbe::MaterializeAutoInc,
                            Err(err) if is_ignorable_dml_constraint(&err) => {
                                IgnoreProbe::SkipWithWarning(err)
                            }
                            Err(err) => return Err(err),
                        }
                    } else {
                        IgnoreProbe::MaterializeAutoInc
                    }
                } else {
                    let mut pk_dup = false;
                    let mut pk_written_by_self = false;
                    if schema.has_pk()
                        && let Some(ref pk_bytes) = maybe_pk
                        && pk_exists_in_concurrent_tx(
                            &mut cat,
                            tx,
                            table_id,
                            storage_key,
                            pk_bytes,
                            &empty_excl,
                        )?
                    {
                        pk_dup = true;
                        pk_written_by_self = matches!(
                            tx.write_buf.get_mutation(table_id, pk_bytes),
                            Some(RowMutation::Upsert { .. })
                        );
                    }
                    if pk_dup
                        && !pk_written_by_self
                        && ai_in_pk
                        && let Some(old_id) = auto_generated_id
                    {
                        IgnoreProbe::RetryAutoInc(old_id)
                    } else if pk_dup {
                        IgnoreProbe::SkipWithWarning(SqlError::duplicate_primary_key(
                            &schema.name,
                            &format_index_tuple_display(&proposed_row, schema.pk_cols()),
                        ))
                    } else {
                        let mut dup_err: Option<SqlError> = None;
                        for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                            if !idx.unique {
                                continue;
                            }
                            let (prefix, has_null) =
                                encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                                    .map_err(SqlError::from)?;
                            if !has_null
                                && unique_key_exists_in_concurrent_tx(
                                    &mut cat,
                                    tx,
                                    table_id,
                                    storage_key,
                                    schema,
                                    idx_pos,
                                    &prefix,
                                    &empty_excl,
                                )?
                            {
                                dup_err = Some(SqlError::duplicate_key(
                                    &schema.name,
                                    &idx.name,
                                    &format_index_tuple_display(&proposed_row, &idx.columns),
                                ));
                                break;
                            }
                        }
                        if dup_err.is_none()
                            && !schema.check_constraints.is_empty()
                            && let Err(err) =
                                eval_check_constraints(schema, &proposed_row, ctx, None)
                        {
                            if is_ignorable_dml_constraint(&err) {
                                dup_err = Some(err);
                            } else {
                                return Err(err);
                            }
                        }
                        if let Some(err) = dup_err {
                            IgnoreProbe::SkipWithWarning(err)
                        } else if !schema.foreign_keys.is_empty() {
                            let single = [(maybe_pk.clone(), proposed_row.clone())];
                            match check_insert_fks_concurrent(
                                &mut cat, tx, target_db, schema, &single,
                            ) {
                                Ok(()) => IgnoreProbe::InsertOk,
                                Err(err) if is_ignorable_dml_constraint(&err) => {
                                    IgnoreProbe::SkipWithWarning(err)
                                }
                                Err(err) => return Err(err),
                            }
                        } else {
                            IgnoreProbe::InsertOk
                        }
                    }
                }
            }; // Release L2!

            match probe {
                IgnoreProbe::MaterializeAutoInc => {
                    let ai_idx = ai_col.expect("pending_auto_inc implies ai_col");
                    allocate_and_lock_auto_inc_concurrent_row(
                        tx,
                        sc,
                        table_id,
                        schema,
                        layout_mode,
                        ai_idx,
                        local_ai_floor,
                        row_num,
                        &mut proposed_row,
                        &mut auto_generated_id,
                        &mut maybe_pk,
                        &[],
                        lock_timeout,
                    )?;
                    pending_auto_inc = false;
                }
                IgnoreProbe::RetryAutoInc(old_id) => {
                    let ai_idx = ai_col.expect("auto_generated_id implies ai_col");
                    allocate_and_lock_auto_inc_concurrent_row(
                        tx,
                        sc,
                        table_id,
                        schema,
                        layout_mode,
                        ai_idx,
                        old_id.saturating_add(1),
                        row_num,
                        &mut proposed_row,
                        &mut auto_generated_id,
                        &mut maybe_pk,
                        staged_iter.as_slice(),
                        lock_timeout,
                    )?;
                }
                IgnoreProbe::SkipWithWarning(err) => {
                    warnings.push(warning_from_error(err));
                    break;
                }
                IgnoreProbe::InsertOk => {
                    let explicit_ai = ai_col.and_then(|c| {
                        proposed_row
                            .get(c)
                            .and_then(Value::as_i64)
                            .filter(|&v| v > 0)
                            .map(|v| v as u64)
                    });
                    match maybe_pk {
                        Some(raw_pk) => {
                            tx.write_buf
                                .record_upsert(table_id, raw_pk, proposed_row, false)?;
                        }
                        None => {
                            tx.write_buf
                                .record_synthetic_heap_insert(table_id, proposed_row)?;
                        }
                    }
                    if let Some(id) = auto_generated_id {
                        first_auto_id.get_or_insert(id);
                        local_ai_floor = local_ai_floor.max(id.saturating_add(1));
                    } else if let Some(v) = explicit_ai {
                        last_explicit_ai = v;
                        max_explicit_ai = max_explicit_ai.max(v);
                        local_ai_floor = local_ai_floor.max(v.saturating_add(1));
                    }
                    inserted += 1;
                    break;
                }
            }
        }
    }

    if max_explicit_ai > 0 {
        sc.observe_auto_inc(table_id, max_explicit_ai);
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: inserted,
            changed_rows: inserted,
            affected_rows: inserted,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_replace_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
    storage_key: &str,
    target_db: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    has_referencing_fks: bool,
    ctx: EvalCtx<'_>,
    staged: Vec<StagedInsertEntry>,
    lock_timeout: Duration,
) -> Result<InsertOutcome, SqlError> {
    let mut affected_rows = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let mut max_explicit_ai: u64 = 0;
    let ai_col = schema.auto_increment_index();
    let ai_in_pk = ai_col.is_some_and(|c| schema.pk_cols().contains(&c));

    let mut staged_iter = staged.into_iter();
    let mut row_offset = 0usize;
    while let Some(entry) = staged_iter.next() {
        let row_num = row_offset + 1;
        row_offset += 1;
        let StagedInsertEntry {
            raw_pk: mut maybe_pk,
            row: mut proposed_row,
            mut auto_generated_id,
            pending_auto_inc: _,
        } = entry;

        if !schema.check_constraints.is_empty() {
            eval_check_constraints(schema, &proposed_row, ctx, None)?;
        }

        let mut locked_extra: HashSet<(u32, Vec<u8>)> = HashSet::new();
        loop {
            enum ReplaceProbe {
                RetryAutoInc(u64),
                NeedLockExtra(Vec<(u32, Vec<u8>)>),
                Ready { deleted_count: u64 },
            }

            let probe = {
                let mut cat = sc.lock();
                tx.observe_staged_epoch(&cat);
                let empty_excl: HashSet<&[u8]> = HashSet::new();

                let mut conflict_cks: Vec<Vec<u8>> = Vec::new();
                let mut seen_cks: HashSet<Vec<u8>> = HashSet::new();
                let mut retry_ai: Option<u64> = None;

                if schema.has_pk()
                    && let Some(ref pk_bytes) = maybe_pk
                    && pk_exists_in_concurrent_tx(
                        &mut cat,
                        tx,
                        table_id,
                        storage_key,
                        pk_bytes,
                        &empty_excl,
                    )?
                {
                    let pk_written_by_self = matches!(
                        tx.write_buf.get_mutation(table_id, pk_bytes),
                        Some(RowMutation::Upsert { .. })
                    );
                    if !pk_written_by_self
                        && ai_in_pk
                        && let Some(old_id) = auto_generated_id
                    {
                        retry_ai = Some(old_id);
                    } else if seen_cks.insert(pk_bytes.clone()) {
                        conflict_cks.push(pk_bytes.clone());
                    }
                }

                if let Some(old_id) = retry_ai {
                    ReplaceProbe::RetryAutoInc(old_id)
                } else {
                    for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                        if !idx.unique {
                            continue;
                        }
                        let (prefix, has_null) =
                            encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                                .map_err(SqlError::from)?;
                        if !has_null
                            && let Some(owner_ck) = find_unique_owner_in_concurrent_tx(
                                &mut cat,
                                tx,
                                table_id,
                                storage_key,
                                schema,
                                idx_pos,
                                &prefix,
                                &empty_excl,
                            )?
                            && seen_cks.insert(owner_ck.clone())
                        {
                            conflict_cks.push(owner_ck);
                        }
                    }

                    let mut need_locks: Vec<(u32, Vec<u8>)> = Vec::new();
                    for ck in &conflict_cks {
                        let already_locked = maybe_pk.as_deref() == Some(ck.as_slice())
                            || is_synthetic_heap_key(ck)
                            || tx.write_buf.get_mutation(table_id, ck).is_some()
                            || locked_extra.contains(&(table_id, ck.clone()));
                        if !already_locked {
                            need_locks.push((table_id, ck.clone()));
                        }
                    }

                    if !need_locks.is_empty() {
                        need_locks.sort();
                        need_locks.dedup();
                        ReplaceProbe::NeedLockExtra(need_locks)
                    } else {
                        let mut conflicts: Vec<(Vec<u8>, Vec<Value>)> =
                            Vec::with_capacity(conflict_cks.len());
                        for ck in conflict_cks {
                            let Some(existing_row) = get_latest_row_overlaid(
                                &mut cat,
                                tx,
                                table_id,
                                storage_key,
                                schema,
                                &ck,
                            )?
                            else {
                                return Err(SqlError::storage(
                                    "conflicting row disappeared while holding lock",
                                ));
                            };
                            conflicts.push((ck, existing_row));
                        }
                        let deleted_count = conflicts.len() as u64;

                        if !conflicts.is_empty() && has_referencing_fks {
                            let fk_plan = plan_delete_with_fks_concurrent(
                                &mut cat,
                                tx,
                                table_id,
                                storage_key,
                                conflicts,
                                ctx,
                            )?;
                            for &(del_tid, ref del_ck) in &fk_plan.deletes {
                                let already_locked = is_synthetic_heap_key(del_ck)
                                    || (del_tid == table_id
                                        && (maybe_pk.as_deref() == Some(del_ck.as_slice())
                                            || seen_cks.contains(del_ck)))
                                    || tx.write_buf.get_mutation(del_tid, del_ck).is_some()
                                    || locked_extra.contains(&(del_tid, del_ck.clone()));
                                if !already_locked {
                                    need_locks.push((del_tid, del_ck.clone()));
                                }
                            }
                            for &(upd_tid, ref upd_ck, _) in &fk_plan.set_null_updates {
                                let already_locked = is_synthetic_heap_key(upd_ck)
                                    || (upd_tid == table_id
                                        && (maybe_pk.as_deref() == Some(upd_ck.as_slice())
                                            || seen_cks.contains(upd_ck)))
                                    || tx.write_buf.get_mutation(upd_tid, upd_ck).is_some()
                                    || locked_extra.contains(&(upd_tid, upd_ck.clone()));
                                if !already_locked {
                                    need_locks.push((upd_tid, upd_ck.clone()));
                                }
                            }
                            if !need_locks.is_empty() {
                                need_locks.sort();
                                need_locks.dedup();
                                ReplaceProbe::NeedLockExtra(need_locks)
                            } else {
                                if !schema.check_constraints.is_empty() {
                                    eval_check_constraints(schema, &proposed_row, ctx, None)?;
                                }
                                for (upd_tid, upd_ck, new_row) in fk_plan.set_null_updates {
                                    let is_synth = is_synthetic_heap_key(&upd_ck);
                                    tx.write_buf
                                        .record_upsert(upd_tid, upd_ck, new_row, is_synth)?;
                                }
                                for (del_tid, del_ck) in fk_plan.deletes {
                                    tx.write_buf.record_delete(del_tid, del_ck)?;
                                }
                                if !schema.foreign_keys.is_empty() {
                                    let single = [(maybe_pk.clone(), proposed_row.clone())];
                                    check_insert_fks_concurrent(
                                        &mut cat, tx, target_db, schema, &single,
                                    )?;
                                }
                                ReplaceProbe::Ready { deleted_count }
                            }
                        } else {
                            if !schema.check_constraints.is_empty() {
                                eval_check_constraints(schema, &proposed_row, ctx, None)?;
                            }
                            for (ck, _) in conflicts {
                                tx.write_buf.record_delete(table_id, ck)?;
                            }
                            if !schema.foreign_keys.is_empty() {
                                let single = [(maybe_pk.clone(), proposed_row.clone())];
                                check_insert_fks_concurrent(
                                    &mut cat, tx, target_db, schema, &single,
                                )?;
                            }
                            ReplaceProbe::Ready { deleted_count }
                        }
                    }
                }
            }; // Release L2!

            match probe {
                ReplaceProbe::RetryAutoInc(old_id) => {
                    let ai_idx = ai_col.expect("auto_generated_id implies ai_col");
                    allocate_and_lock_auto_inc_concurrent_row(
                        tx,
                        sc,
                        table_id,
                        schema,
                        layout_mode,
                        ai_idx,
                        old_id.saturating_add(1),
                        row_num,
                        &mut proposed_row,
                        &mut auto_generated_id,
                        &mut maybe_pk,
                        staged_iter.as_slice(),
                        lock_timeout,
                    )?;
                }
                ReplaceProbe::NeedLockExtra(keys) => {
                    for (lk_tid, lk_ck) in keys {
                        if !is_synthetic_heap_key(&lk_ck) {
                            acquire_tx_lock(
                                tx,
                                sc,
                                LockKey::PrimaryRow {
                                    table_id: lk_tid,
                                    key: lk_ck.clone(),
                                },
                                lock_timeout,
                            )?;
                        }
                        locked_extra.insert((lk_tid, lk_ck));
                    }
                }
                ReplaceProbe::Ready { deleted_count } => {
                    let explicit_ai = ai_col.and_then(|c| {
                        proposed_row
                            .get(c)
                            .and_then(Value::as_i64)
                            .filter(|&v| v > 0)
                            .map(|v| v as u64)
                    });
                    match maybe_pk {
                        Some(raw_pk) => {
                            tx.write_buf
                                .record_upsert(table_id, raw_pk, proposed_row, false)?;
                        }
                        None => {
                            tx.write_buf
                                .record_synthetic_heap_insert(table_id, proposed_row)?;
                        }
                    }
                    if let Some(id) = auto_generated_id {
                        first_auto_id.get_or_insert(id);
                    } else if let Some(v) = explicit_ai {
                        last_explicit_ai = v;
                        max_explicit_ai = max_explicit_ai.max(v);
                    }
                    affected_rows += 1 + deleted_count;
                    break;
                }
            }
        }
    }

    if max_explicit_ai > 0 {
        sc.observe_auto_inc(table_id, max_explicit_ai);
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: affected_rows,
            changed_rows: affected_rows,
            affected_rows,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings: Vec::new(),
    })
}

#[allow(clippy::too_many_arguments)]
fn exec_insert_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    schema_cache: &mut SessionSchemaCache,
    ctx: EvalCtx<'_>,
    strict_mode: bool,
    stmt: &InsertStmt<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<InsertOutcome, SqlError> {
    if stmt.mode == InsertMode::Replace && !stmt.on_duplicate.is_empty() {
        return Err(SqlError::syntax(
            "REPLACE does not support ON DUPLICATE KEY UPDATE",
            Some(stmt.table.span()),
        ));
    }
    let meta = schema_cache.get_or_load(sc, &stmt.table, ctx.config)?;
    let (
        target_db,
        storage_key,
        table_id,
        schema,
        layout_mode,
        has_referencing_fks,
        auto_inc_floor,
    ) = (
        meta.db_name,
        meta.storage_key,
        meta.table_id,
        meta.schema,
        meta.layout_mode,
        meta.has_referencing_fks,
        meta.next_auto_inc_floor,
    );
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

    let target_indices = resolve_insert_column_indices(&schema, stmt)?;
    let target_cols = if stmt.on_duplicate.is_empty() {
        Vec::new()
    } else {
        validate_upsert_assignments(&schema, stmt, ctx, params)?
    };

    // Materialize INSERT ... SELECT via the session's MVCC read-view + tx.write_buf BEFORE
    // acquiring any L1 target row/unique locks (preserving strict L0 -> L1 -> L2 ordering).
    let input = match &stmt.source {
        InsertSource::Values(rows) => PreparedInsertInput::Values(rows),
        InsertSource::Query(query) => {
            let mut table_refs = Vec::new();
            collect_query_table_refs(query, &mut table_refs);
            let out = if table_refs.is_empty() {
                let empty = BTreeMap::new();
                let empty_dbs = BTreeSet::new();
                let mut qs = QueryStore::InMemory {
                    tables: &empty,
                    views: None,
                    databases: &empty_dbs,
                    default_db: None,
                    snapshot: None,
                    virtual_tables: None,
                };
                execute_query_body(&mut qs, query, ctx, params)?
            } else {
                let needs_is = table_refs
                    .iter()
                    .any(|(s, _)| is_info_schema_name(s.or(ctx.config.database.as_deref())));
                let stmt_rv: Option<ReadViewGuard> = if !tx.is_autocommit
                    && ctx.config.isolation_level == IsolationLevel::RepeatableRead
                {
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
                with_catalog_query_store(
                    &mut cat,
                    Some(snap_ctx),
                    needs_is,
                    user_filter,
                    Some(ctx),
                    |qs| execute_query_body(qs, query, ctx, params),
                )?
            };
            let QueryOutput::Rows { columns, rows } = out else {
                unreachable!("QueryBody always returns QueryOutput::Rows");
            };
            PreparedInsertInput::Materialized {
                column_count: columns.len(),
                rows,
            }
        }
    };

    let ai_col = schema.auto_increment_index();
    let ai_in_pk = ai_col.is_some_and(|c| schema.pk_cols().contains(&c));
    let local_auto_inc_floor = std::cell::Cell::new(auto_inc_floor);
    let max_explicit_auto_inc = std::cell::Cell::new(0u64);
    let mut staged = stage_and_validate_insert_rows(
        &schema,
        layout_mode,
        ctx,
        strict_mode,
        stmt,
        &target_indices,
        input,
        params,
        |row_num| {
            let ai_idx = ai_col.expect("alloc_auto_inc implies ai_col");
            let col = &schema.columns[ai_idx];
            sc.try_reserve_auto_inc(
                table_id,
                local_auto_inc_floor.get(),
                1,
                max_auto_inc_for_col(col),
            )
            .ok_or_else(|| SqlError::out_of_range(&col.name, row_num))
        },
        |val| {
            max_explicit_auto_inc.set(max_explicit_auto_inc.get().max(val));
            local_auto_inc_floor.set(local_auto_inc_floor.get().max(val.saturating_add(1)));
        },
    )?;

    if staged.is_empty() {
        return Ok(InsertOutcome {
            output: QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0,
            },
            ids: InsertIds::default(),
            warnings: Vec::new(),
        });
    }

    // Collect all primary-row & unique-key locks required by this INSERT batch (with L2 NOT held!).
    let lock_timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
    let mut lock_keys: Vec<LockKey> = Vec::with_capacity(staged.len());
    for entry in &staged {
        if let Some(ref raw_pk) = entry.raw_pk {
            lock_keys.push(LockKey::PrimaryRow {
                table_id,
                key: raw_pk.clone(),
            });
        }
        for (idx_pos, idx) in schema.indexes.iter().enumerate() {
            if !idx.unique {
                continue;
            }
            if entry.pending_auto_inc && ai_col.is_some_and(|c| idx.columns.contains(&c)) {
                continue;
            }
            let (prefix, has_null) = encode_index_prefix(&entry.row, &schema.columns, &idx.columns)
                .map_err(SqlError::from)?;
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

    if stmt.mode == InsertMode::Replace {
        return exec_insert_replace_concurrent(
            tx,
            sc,
            table_id,
            &storage_key,
            &target_db,
            &schema,
            layout_mode,
            has_referencing_fks,
            ctx,
            staged,
            lock_timeout,
        );
    }

    if stmt.mode == InsertMode::Ignore && stmt.on_duplicate.is_empty() {
        return exec_insert_ignore_concurrent(
            tx,
            sc,
            table_id,
            &storage_key,
            &target_db,
            &schema,
            layout_mode,
            auto_inc_floor,
            ctx,
            staged,
            lock_timeout,
        );
    }

    if stmt.on_duplicate.is_empty() {
        // Brief L2 locking check for PK & UNIQUE conflicts against latest committed/staged + write_buf.
        // If a freshly auto-generated PK collides with a concurrent explicit insert that committed
        // while we waited on locks, advance past the colliding ID and re-lock without failing 1062.
        loop {
            let mut retry_row_idx: Option<(usize, u64)> = None;
            {
                let mut cat = sc.lock();
                tx.observe_staged_epoch(&cat);
                let empty_excl: HashSet<&[u8]> = HashSet::new();
                for (row_idx, entry) in staged.iter().enumerate() {
                    if schema.has_pk()
                        && let Some(pk_bytes) = entry.raw_pk.as_ref()
                        && pk_exists_in_concurrent_tx(
                            &mut cat,
                            tx,
                            table_id,
                            &storage_key,
                            pk_bytes,
                            &empty_excl,
                        )?
                    {
                        let written_by_self = matches!(
                            tx.write_buf.get_mutation(table_id, pk_bytes),
                            Some(RowMutation::Upsert { .. })
                        );
                        if !written_by_self
                            && ai_in_pk
                            && let Some(old_id) = entry.auto_generated_id
                        {
                            retry_row_idx = Some((row_idx, old_id));
                            break;
                        }
                        return Err(SqlError::duplicate_primary_key(
                            &schema.name,
                            &format_index_tuple_display(&entry.row, schema.pk_cols()),
                        ));
                    }
                    for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                        if !idx.unique {
                            continue;
                        }
                        let (prefix, has_null) =
                            encode_index_prefix(&entry.row, &schema.columns, &idx.columns)
                                .map_err(SqlError::from)?;
                        if !has_null
                            && unique_key_exists_in_concurrent_tx(
                                &mut cat,
                                tx,
                                table_id,
                                &storage_key,
                                &schema,
                                idx_pos,
                                &prefix,
                                &empty_excl,
                            )?
                        {
                            return Err(SqlError::duplicate_key(
                                &schema.name,
                                &idx.name,
                                &format_index_tuple_display(&entry.row, &idx.columns),
                            ));
                        }
                    }
                }
                if retry_row_idx.is_none() && !schema.check_constraints.is_empty() {
                    for entry in &staged {
                        eval_check_constraints(&schema, &entry.row, ctx, None)?;
                    }
                }
                if retry_row_idx.is_none() && !schema.foreign_keys.is_empty() {
                    let staged_pairs: Vec<StagedInsertRow> = staged
                        .iter()
                        .map(|s| (s.raw_pk.clone(), s.row.clone()))
                        .collect();
                    check_insert_fks_concurrent(&mut cat, tx, &target_db, &schema, &staged_pairs)?;
                }
                if retry_row_idx.is_none() {
                    let max_explicit = max_explicit_auto_inc.get();
                    if max_explicit > 0 {
                        sc.observe_auto_inc(table_id, max_explicit);
                    }
                }
            } // Release L2!

            let Some((row_idx, old_id)) = retry_row_idx else {
                break;
            };
            let ai_idx = ai_col.expect("auto_generated_id implies ai_col");
            let col = &schema.columns[ai_idx];
            let max_ai = max_auto_inc_for_col(col);
            let mut floor = old_id.saturating_add(1);
            let new_pk_bytes = loop {
                let new_id = sc
                    .try_reserve_auto_inc(table_id, floor, 1, max_ai)
                    .ok_or_else(|| SqlError::out_of_range(&col.name, row_idx + 1))?;
                let new_val = auto_inc_id_to_value(new_id, col, row_idx + 1)?;
                staged[row_idx].row[ai_idx] = new_val;
                staged[row_idx].auto_generated_id = Some(new_id);
                let new_pk =
                    encode_raw_pk(&schema, &staged[row_idx].row).map_err(SqlError::from)?;
                let intra_dup = new_pk.as_ref().is_some_and(|pk| {
                    matches!(
                        tx.write_buf.get_mutation(table_id, pk),
                        Some(RowMutation::Upsert { .. })
                    ) || staged
                        .iter()
                        .enumerate()
                        .any(|(j, other)| j != row_idx && other.raw_pk.as_ref() == Some(pk))
                });
                if !intra_dup {
                    staged[row_idx].raw_pk = new_pk.clone();
                    break new_pk;
                }
                floor = new_id.saturating_add(1);
            };
            if let Some(pk) = new_pk_bytes {
                acquire_tx_lock(
                    tx,
                    sc,
                    LockKey::PrimaryRow { table_id, key: pk },
                    lock_timeout,
                )?;
            }
            for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                if idx.unique && idx.columns.contains(&ai_idx) {
                    let (prefix, has_null) =
                        encode_index_prefix(&staged[row_idx].row, &schema.columns, &idx.columns)
                            .map_err(SqlError::from)?;
                    if !has_null {
                        acquire_tx_lock(
                            tx,
                            sc,
                            LockKey::UniqueKey {
                                table_id,
                                index_id: idx_pos as u32,
                                key: prefix,
                            },
                            lock_timeout,
                        )?;
                    }
                }
            }
        }

        let insert_ids = compute_insert_ids(&schema, &staged);
        let inserted = staged.len() as u64;
        for entry in staged {
            match entry.raw_pk {
                Some(raw_pk) => {
                    tx.write_buf
                        .record_upsert(table_id, raw_pk, entry.row, false)?;
                }
                None => {
                    tx.write_buf
                        .record_synthetic_heap_insert(table_id, entry.row)?;
                }
            }
        }

        return Ok(InsertOutcome {
            output: QueryOutput::Exec {
                matched_rows: inserted,
                changed_rows: inserted,
                affected_rows: inserted,
            },
            ids: insert_ids,
            warnings: Vec::new(),
        });
    }

    // Sequential INSERT [IGNORE] ... ON DUPLICATE KEY UPDATE path obeying strict L0 -> L1 -> L2 ordering.
    let is_ignore = stmt.mode == InsertMode::Ignore;
    let needs_proposed_ai = ai_col
        .is_some_and(|ai_idx| upsert_assignments_reference_proposed_col(stmt, &schema, ai_idx));
    let mut inserted = 0u64;
    let mut matched = 0u64;
    let mut changed = 0u64;
    let mut affected_rows = 0u64;
    let mut first_auto_id: Option<u64> = None;
    let mut last_explicit_ai: u64 = 0;
    let mut upsert_max_explicit_ai: u64 = 0;
    let mut local_ai_floor = auto_inc_floor;
    let mut warnings: Vec<WarningEntry> = Vec::new();

    let mut staged_iter = staged.into_iter();
    let mut row_offset = 0usize;
    while let Some(entry) = staged_iter.next() {
        let row_num = row_offset + 1;
        row_offset += 1;
        let StagedInsertEntry {
            raw_pk: mut maybe_pk,
            row: mut proposed_row,
            mut auto_generated_id,
            mut pending_auto_inc,
        } = entry;

        let mut locked_conflict_ck: Option<Vec<u8>> = None;
        loop {
            enum ProbeResult {
                MaterializeAutoInc,
                NoConflict,
                RetryAutoInc(u64),
                SkipWithWarning(SqlError),
                NeedLockPrimary(Vec<u8>),
                Conflict {
                    existing_ck: Vec<u8>,
                    existing_row: Vec<Value>,
                },
            }

            let probe = {
                let mut cat = sc.lock();
                tx.observe_staged_epoch(&cat);
                let empty_excl: HashSet<&[u8]> = HashSet::new();

                if pending_auto_inc {
                    let ai_idx = ai_col.expect("pending_auto_inc implies ai_col");
                    let mut found_ck: Option<Vec<u8>> = None;
                    let mut via_pk = false;
                    if let Some(ref pk_bytes) = maybe_pk
                        && pk_exists_in_concurrent_tx(
                            &mut cat,
                            tx,
                            table_id,
                            &storage_key,
                            pk_bytes,
                            &empty_excl,
                        )?
                    {
                        found_ck = Some(pk_bytes.clone());
                        via_pk = true;
                    }
                    if found_ck.is_none() {
                        for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                            if !idx.unique || idx.columns.contains(&ai_idx) {
                                continue;
                            }
                            let (prefix, has_null) =
                                encode_index_prefix(&proposed_row, &schema.columns, &idx.columns)
                                    .map_err(SqlError::from)?;
                            if !has_null
                                && let Some(owner_ck) = find_unique_owner_in_concurrent_tx(
                                    &mut cat,
                                    tx,
                                    table_id,
                                    &storage_key,
                                    &schema,
                                    idx_pos,
                                    &prefix,
                                    &empty_excl,
                                )?
                            {
                                found_ck = Some(owner_ck);
                                break;
                            }
                        }
                    }

                    match found_ck {
                        Some(existing_ck) => {
                            let already_locked = via_pk
                                || is_synthetic_heap_key(&existing_ck)
                                || tx.write_buf.get_mutation(table_id, &existing_ck).is_some()
                                || locked_conflict_ck.as_deref() == Some(existing_ck.as_slice());
                            if !already_locked {
                                ProbeResult::NeedLockPrimary(existing_ck)
                            } else if needs_proposed_ai {
                                ProbeResult::MaterializeAutoInc
                            } else {
                                let Some(existing_row) = get_latest_row_overlaid(
                                    &mut cat,
                                    tx,
                                    table_id,
                                    &storage_key,
                                    &schema,
                                    &existing_ck,
                                )?
                                else {
                                    return Err(SqlError::storage(
                                        "conflicting row disappeared while holding lock",
                                    ));
                                };
                                ProbeResult::Conflict {
                                    existing_ck,
                                    existing_row,
                                }
                            }
                        }
                        None => {
                            let mut pre_check_err: Option<SqlError> = None;
                            if !schema.check_constraints.is_empty()
                                && !schema.check_constraints.iter().any(|chk| {
                                    check_constraint_references_column(
                                        &chk.expr_sql,
                                        &schema.columns[ai_idx].name,
                                    )
                                })
                                && let Err(err) =
                                    eval_check_constraints(&schema, &proposed_row, ctx, None)
                            {
                                if is_ignore && is_ignorable_dml_constraint(&err) {
                                    pre_check_err = Some(err);
                                } else {
                                    return Err(err);
                                }
                            }
                            if let Some(err) = pre_check_err {
                                ProbeResult::SkipWithWarning(err)
                            } else if !schema.foreign_keys.is_empty()
                                && !schema.foreign_keys.iter().any(|fk| {
                                    fk.columns.contains(&ai_idx)
                                        || fk_targets_table(
                                            &target_db,
                                            fk,
                                            &target_db,
                                            &schema.name,
                                        )
                                })
                            {
                                let single = [(maybe_pk.clone(), proposed_row.clone())];
                                match check_insert_fks_concurrent(
                                    &mut cat, tx, &target_db, &schema, &single,
                                ) {
                                    Ok(()) => ProbeResult::MaterializeAutoInc,
                                    Err(err) if is_ignore && is_ignorable_dml_constraint(&err) => {
                                        ProbeResult::SkipWithWarning(err)
                                    }
                                    Err(err) => return Err(err),
                                }
                            } else {
                                ProbeResult::MaterializeAutoInc
                            }
                        }
                    }
                } else {
                    let mut found_ck: Option<Vec<u8>> = None;
                    let mut via_pk = false;
                    let mut pk_written_by_self = false;
                    if let Some(ref pk_bytes) = maybe_pk
                        && pk_exists_in_concurrent_tx(
                            &mut cat,
                            tx,
                            table_id,
                            &storage_key,
                            pk_bytes,
                            &empty_excl,
                        )?
                    {
                        found_ck = Some(pk_bytes.clone());
                        via_pk = true;
                        pk_written_by_self = matches!(
                            tx.write_buf.get_mutation(table_id, pk_bytes),
                            Some(RowMutation::Upsert { .. })
                        );
                    }
                    if via_pk
                        && !pk_written_by_self
                        && ai_in_pk
                        && let Some(old_id) = auto_generated_id
                    {
                        ProbeResult::RetryAutoInc(old_id)
                    } else {
                        if found_ck.is_none() {
                            for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                                if !idx.unique {
                                    continue;
                                }
                                let (prefix, has_null) = encode_index_prefix(
                                    &proposed_row,
                                    &schema.columns,
                                    &idx.columns,
                                )
                                .map_err(SqlError::from)?;
                                if !has_null
                                    && let Some(owner_ck) = find_unique_owner_in_concurrent_tx(
                                        &mut cat,
                                        tx,
                                        table_id,
                                        &storage_key,
                                        &schema,
                                        idx_pos,
                                        &prefix,
                                        &empty_excl,
                                    )?
                                {
                                    found_ck = Some(owner_ck);
                                    break;
                                }
                            }
                        }

                        match found_ck {
                            None => {
                                if !schema.check_constraints.is_empty()
                                    && let Err(err) =
                                        eval_check_constraints(&schema, &proposed_row, ctx, None)
                                {
                                    if is_ignore && is_ignorable_dml_constraint(&err) {
                                        ProbeResult::SkipWithWarning(err)
                                    } else {
                                        return Err(err);
                                    }
                                } else if !schema.foreign_keys.is_empty() {
                                    let single = [(maybe_pk.clone(), proposed_row.clone())];
                                    match check_insert_fks_concurrent(
                                        &mut cat, tx, &target_db, &schema, &single,
                                    ) {
                                        Ok(()) => ProbeResult::NoConflict,
                                        Err(err)
                                            if is_ignore && is_ignorable_dml_constraint(&err) =>
                                        {
                                            ProbeResult::SkipWithWarning(err)
                                        }
                                        Err(err) => return Err(err),
                                    }
                                } else {
                                    ProbeResult::NoConflict
                                }
                            }
                            Some(existing_ck) => {
                                let already_locked = via_pk
                                    || is_synthetic_heap_key(&existing_ck)
                                    || tx.write_buf.get_mutation(table_id, &existing_ck).is_some()
                                    || locked_conflict_ck.as_deref()
                                        == Some(existing_ck.as_slice());
                                if !already_locked {
                                    ProbeResult::NeedLockPrimary(existing_ck)
                                } else {
                                    let Some(existing_row) = get_latest_row_overlaid(
                                        &mut cat,
                                        tx,
                                        table_id,
                                        &storage_key,
                                        &schema,
                                        &existing_ck,
                                    )?
                                    else {
                                        return Err(SqlError::storage(
                                            "conflicting row disappeared while holding lock",
                                        ));
                                    };
                                    ProbeResult::Conflict {
                                        existing_ck,
                                        existing_row,
                                    }
                                }
                            }
                        }
                    }
                }
            }; // Release L2!

            match probe {
                ProbeResult::MaterializeAutoInc => {
                    let ai_idx = ai_col.expect("pending_auto_inc implies ai_col");
                    allocate_and_lock_auto_inc_concurrent_row(
                        tx,
                        sc,
                        table_id,
                        &schema,
                        layout_mode,
                        ai_idx,
                        local_ai_floor,
                        row_num,
                        &mut proposed_row,
                        &mut auto_generated_id,
                        &mut maybe_pk,
                        &[],
                        lock_timeout,
                    )?;
                    pending_auto_inc = false;
                    continue;
                }
                ProbeResult::RetryAutoInc(old_id) => {
                    let ai_idx = ai_col.expect("auto_generated_id implies ai_col");
                    allocate_and_lock_auto_inc_concurrent_row(
                        tx,
                        sc,
                        table_id,
                        &schema,
                        layout_mode,
                        ai_idx,
                        old_id.saturating_add(1),
                        row_num,
                        &mut proposed_row,
                        &mut auto_generated_id,
                        &mut maybe_pk,
                        staged_iter.as_slice(),
                        lock_timeout,
                    )?;
                    continue;
                }
                ProbeResult::SkipWithWarning(err) => {
                    warnings.push(warning_from_error(err));
                    break;
                }
                ProbeResult::NoConflict => {
                    let explicit_ai = ai_col.and_then(|c| {
                        proposed_row
                            .get(c)
                            .and_then(Value::as_i64)
                            .filter(|&v| v > 0)
                            .map(|v| v as u64)
                    });
                    match maybe_pk {
                        Some(raw_pk) => {
                            tx.write_buf
                                .record_upsert(table_id, raw_pk, proposed_row, false)?;
                        }
                        None => {
                            tx.write_buf
                                .record_synthetic_heap_insert(table_id, proposed_row)?;
                        }
                    }
                    if let Some(id) = auto_generated_id {
                        first_auto_id.get_or_insert(id);
                        local_ai_floor = local_ai_floor.max(id.saturating_add(1));
                    } else if let Some(v) = explicit_ai {
                        last_explicit_ai = v;
                        upsert_max_explicit_ai = upsert_max_explicit_ai.max(v);
                        local_ai_floor = local_ai_floor.max(v.saturating_add(1));
                    }
                    inserted += 1;
                    affected_rows += 1;
                    break;
                }
                ProbeResult::NeedLockPrimary(ck) => {
                    if !is_synthetic_heap_key(&ck) {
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
                    locked_conflict_ck = Some(ck);
                }
                ProbeResult::Conflict {
                    existing_ck,
                    existing_row,
                } => {
                    let updated_row = compute_upsert_updated_row(
                        &schema,
                        layout_mode,
                        stmt,
                        &target_cols,
                        &existing_row,
                        &proposed_row,
                        row_num,
                        strict_mode,
                        ctx,
                        params,
                    )?;
                    if updated_row == existing_row {
                        matched += 1;
                        if ctx.config.found_rows {
                            affected_rows += 1;
                        }
                        break;
                    }
                    if !schema.check_constraints.is_empty()
                        && let Err(err) = eval_check_constraints(&schema, &updated_row, ctx, None)
                    {
                        if is_ignore && is_ignorable_dml_constraint(&err) {
                            warnings.push(warning_from_error(err));
                            break;
                        }
                        return Err(err);
                    }

                    let new_ck = if schema.has_pk() {
                        encode_raw_pk(&schema, &updated_row)
                            .map_err(SqlError::from)?
                            .expect("table with PK encodes PK")
                    } else {
                        existing_ck.clone()
                    };
                    let pk_changed = new_ck != existing_ck;

                    let mut extra_locks: Vec<LockKey> = Vec::new();
                    let mut unique_changed = false;
                    if pk_changed {
                        extra_locks.push(LockKey::PrimaryRow {
                            table_id,
                            key: new_ck.clone(),
                        });
                    }
                    for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                        if !idx.unique {
                            continue;
                        }
                        let (old_prefix, old_null) =
                            encode_index_prefix(&existing_row, &schema.columns, &idx.columns)
                                .map_err(SqlError::from)?;
                        let (new_prefix, new_null) =
                            encode_index_prefix(&updated_row, &schema.columns, &idx.columns)
                                .map_err(SqlError::from)?;
                        if new_null != old_null || new_prefix != old_prefix {
                            unique_changed = true;
                            if !new_null {
                                extra_locks.push(LockKey::UniqueKey {
                                    table_id,
                                    index_id: idx_pos as u32,
                                    key: new_prefix,
                                });
                            }
                        }
                    }

                    for lk in extra_locks {
                        acquire_tx_lock(tx, sc, lk, lock_timeout)?;
                    }

                    if pk_changed || unique_changed {
                        let check_res: Result<(), SqlError> = (|| {
                            let mut cat = sc.lock();
                            tx.observe_staged_epoch(&cat);
                            let mut excluded: HashSet<&[u8]> = HashSet::with_capacity(1);
                            excluded.insert(existing_ck.as_slice());

                            if pk_changed
                                && pk_exists_in_concurrent_tx(
                                    &mut cat,
                                    tx,
                                    table_id,
                                    &storage_key,
                                    &new_ck,
                                    &excluded,
                                )?
                            {
                                return Err(SqlError::duplicate_primary_key(
                                    &schema.name,
                                    &format_index_tuple_display(&updated_row, schema.pk_cols()),
                                ));
                            }
                            if unique_changed {
                                for (idx_pos, idx) in schema.indexes.iter().enumerate() {
                                    if !idx.unique {
                                        continue;
                                    }
                                    let (new_prefix, has_null) = encode_index_prefix(
                                        &updated_row,
                                        &schema.columns,
                                        &idx.columns,
                                    )
                                    .map_err(SqlError::from)?;
                                    if !has_null
                                        && unique_key_exists_in_concurrent_tx(
                                            &mut cat,
                                            tx,
                                            table_id,
                                            &storage_key,
                                            &schema,
                                            idx_pos,
                                            &new_prefix,
                                            &excluded,
                                        )?
                                    {
                                        return Err(SqlError::duplicate_key(
                                            &schema.name,
                                            &idx.name,
                                            &format_index_tuple_display(&updated_row, &idx.columns),
                                        ));
                                    }
                                }
                            }
                            Ok(())
                        })(); // Release L2!
                        if let Err(err) = check_res {
                            if is_ignore && is_ignorable_dml_constraint(&err) {
                                warnings.push(warning_from_error(err));
                                break;
                            }
                            return Err(err);
                        }
                    }

                    let mut fk_plan = ConcurrentUpdateFkPlan::default();
                    if !schema.foreign_keys.is_empty() || has_referencing_fks {
                        let single_prep = [PreparedConcurrentUpdate {
                            old_ck: existing_ck.clone(),
                            new_ck: new_ck.clone(),
                            old_row: existing_row,
                            new_row: updated_row.clone(),
                            changed: true,
                            pk_changed,
                        }];
                        match plan_and_lock_update_fks_concurrent(
                            tx,
                            sc,
                            &storage_key,
                            table_id,
                            &schema,
                            layout_mode,
                            &single_prep,
                            ctx,
                            lock_timeout,
                        ) {
                            Ok(plan) => fk_plan = plan,
                            Err(err) => {
                                if is_ignore && is_ignorable_dml_constraint(&err) {
                                    warnings.push(warning_from_error(err));
                                    break;
                                }
                                return Err(err);
                            }
                        }
                    }

                    if let Some(ai_col) = schema.auto_increment_index()
                        && let Some(val) = updated_row.get(ai_col).and_then(Value::as_i64)
                        && val > 0
                    {
                        let v = val as u64;
                        upsert_max_explicit_ai = upsert_max_explicit_ai.max(v);
                        local_ai_floor = local_ai_floor.max(v.saturating_add(1));
                    }

                    if let Some(self_casc) = fk_plan.cascaded_tables.remove(&table_id) {
                        record_concurrent_updates_to_write_buf(tx, table_id, self_casc)?;
                    } else if pk_changed {
                        tx.write_buf.record_delete(table_id, existing_ck)?;
                        tx.write_buf
                            .record_upsert(table_id, new_ck, updated_row, false)?;
                    } else {
                        let is_synth = is_synthetic_heap_key(&new_ck);
                        tx.write_buf
                            .record_upsert(table_id, new_ck, updated_row, is_synth)?;
                    }
                    for (child_tid, child_preps) in fk_plan.cascaded_tables {
                        record_concurrent_updates_to_write_buf(tx, child_tid, child_preps)?;
                    }

                    matched += 1;
                    changed += 1;
                    affected_rows += 2;
                    break;
                }
            }
        }
    }

    if upsert_max_explicit_ai > 0 {
        sc.observe_auto_inc(table_id, upsert_max_explicit_ai);
    }

    Ok(InsertOutcome {
        output: QueryOutput::Exec {
            matched_rows: inserted + matched,
            changed_rows: inserted + changed,
            affected_rows,
        },
        ids: InsertIds {
            first_auto_id,
            ok_insert_id: first_auto_id.unwrap_or(last_explicit_ai),
        },
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
fn select_and_lock_limited_dml_rows_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
    storage_key: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    where_clause: Option<&Expr<'_>>,
    order_by: &[OrderByItem<'_>],
    limit: usize,
    has_subquery: bool,
    ctx: EvalCtx<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
    lock_timeout: Duration,
) -> Result<Vec<KeyedRow>, SqlError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut locked_pks: HashSet<Vec<u8>> = HashSet::new();
    let mut locked_candidates: Vec<Vec<u8>> = Vec::new();
    let mut where_validated = false;

    loop {
        enum LimitedProbe {
            Ready(Vec<KeyedRow>),
            NeedLock(Vec<Vec<u8>>),
        }

        let probe = {
            let mut cat = sc.lock();
            tx.observe_staged_epoch(&cat);

            if has_subquery && !where_validated {
                let w = where_clause.expect("has_subquery implies where");
                let needs_is = expr_references_info_schema(w, ctx.config.database.as_deref());
                let snap_ctx = SnapshotReadCtx {
                    mvcc: sc.mvcc(),
                    snap_seq: sc.mvcc().visible_seq(),
                    write_buf: Some(&tx.write_buf),
                };
                with_catalog_query_store(
                    &mut cat,
                    Some(snap_ctx),
                    needs_is,
                    user_filter,
                    Some(ctx),
                    |qs| validate_single_table_where_with_store(w, schema, qs, ctx, params),
                )?;
                where_validated = true;
            }

            let selected: Vec<KeyedRow> = if order_by.is_empty() {
                let mut out: Vec<KeyedRow> = Vec::with_capacity(limit.min(64));

                if !locked_candidates.is_empty() {
                    let mut still_live = Vec::with_capacity(locked_candidates.len());
                    let mut loaded = Vec::with_capacity(locked_candidates.len());
                    for ck in &locked_candidates {
                        if let Some(latest_row) = get_latest_row_overlaid(
                            &mut cat,
                            tx,
                            table_id,
                            storage_key,
                            schema,
                            ck,
                        )? {
                            still_live.push(ck.clone());
                            loaded.push((ck.clone(), latest_row));
                        }
                    }
                    locked_candidates = still_live;
                    if has_subquery {
                        let w = where_clause.expect("has_subquery implies where");
                        let needs_is =
                            expr_references_info_schema(w, ctx.config.database.as_deref());
                        let snap_ctx = SnapshotReadCtx {
                            mvcc: sc.mvcc(),
                            snap_seq: sc.mvcc().visible_seq(),
                            write_buf: Some(&tx.write_buf),
                        };
                        with_catalog_query_store(
                            &mut cat,
                            Some(snap_ctx),
                            needs_is,
                            user_filter,
                            Some(ctx),
                            |qs| {
                                let mut sq_cache = DmlSubqueryCache::new();
                                for (ck, row) in loaded {
                                    if eval_single_table_where_with_cache(
                                        qs,
                                        w,
                                        schema,
                                        &row,
                                        ctx,
                                        params,
                                        &mut sq_cache,
                                    )? {
                                        out.push((ck, row));
                                        if out.len() >= limit {
                                            break;
                                        }
                                    }
                                }
                                Ok(())
                            },
                        )?;
                    } else {
                        for (ck, row) in loaded {
                            let keep = match where_clause {
                                Some(w) => eval_single_table_where(w, schema, &row, ctx, params)?,
                                None => true,
                            };
                            if keep {
                                out.push((ck, row));
                                if out.len() >= limit {
                                    break;
                                }
                            }
                        }
                    }
                }

                if out.len() < limit {
                    let all = scan_latest_canonical_rows(
                        &mut cat,
                        storage_key,
                        schema,
                        layout_mode,
                        table_id,
                        &tx.write_buf,
                    )?;
                    if has_subquery {
                        let w = where_clause.expect("has_subquery implies where");
                        let needs_is =
                            expr_references_info_schema(w, ctx.config.database.as_deref());
                        let snap_ctx = SnapshotReadCtx {
                            mvcc: sc.mvcc(),
                            snap_seq: sc.mvcc().visible_seq(),
                            write_buf: Some(&tx.write_buf),
                        };
                        with_catalog_query_store(
                            &mut cat,
                            Some(snap_ctx),
                            needs_is,
                            user_filter,
                            Some(ctx),
                            |qs| {
                                let mut sq_cache = DmlSubqueryCache::new();
                                for (ck, row) in all {
                                    if locked_pks.contains(&ck) {
                                        continue;
                                    }
                                    if eval_single_table_where_with_cache(
                                        qs,
                                        w,
                                        schema,
                                        &row,
                                        ctx,
                                        params,
                                        &mut sq_cache,
                                    )? {
                                        out.push((ck, row));
                                        if out.len() >= limit {
                                            break;
                                        }
                                    }
                                }
                                Ok(())
                            },
                        )?;
                    } else {
                        for (ck, row) in all {
                            if locked_pks.contains(&ck) {
                                continue;
                            }
                            let keep = match where_clause {
                                Some(w) => eval_single_table_where(w, schema, &row, ctx, params)?,
                                None => true,
                            };
                            if keep {
                                out.push((ck, row));
                                if out.len() >= limit {
                                    break;
                                }
                            }
                        }
                    }
                }
                out
            } else {
                let all = scan_latest_canonical_rows(
                    &mut cat,
                    storage_key,
                    schema,
                    layout_mode,
                    table_id,
                    &tx.write_buf,
                )?;
                let mut matched = if has_subquery {
                    let w = where_clause.expect("has_subquery implies where");
                    let needs_is = expr_references_info_schema(w, ctx.config.database.as_deref());
                    let snap_ctx = SnapshotReadCtx {
                        mvcc: sc.mvcc(),
                        snap_seq: sc.mvcc().visible_seq(),
                        write_buf: Some(&tx.write_buf),
                    };
                    with_catalog_query_store(
                        &mut cat,
                        Some(snap_ctx),
                        needs_is,
                        user_filter,
                        Some(ctx),
                        |qs| {
                            let mut out = Vec::new();
                            let mut sq_cache = DmlSubqueryCache::new();
                            for (ck, row) in all {
                                if eval_single_table_where_with_cache(
                                    qs,
                                    w,
                                    schema,
                                    &row,
                                    ctx,
                                    params,
                                    &mut sq_cache,
                                )? {
                                    out.push((ck, row));
                                }
                            }
                            Ok(out)
                        },
                    )?
                } else {
                    let mut out = Vec::new();
                    for (ck, row) in all {
                        let keep = match where_clause {
                            Some(w) => eval_single_table_where(w, schema, &row, ctx, params)?,
                            None => true,
                        };
                        if keep {
                            out.push((ck, row));
                        }
                    }
                    out
                };
                sort_and_limit_dml_rows(&mut matched, schema, order_by, Some(limit), ctx, params)?;
                matched
            };

            let mut to_lock: Vec<Vec<u8>> = selected
                .iter()
                .map(|(ck, _)| ck)
                .filter(|ck| {
                    !is_synthetic_heap_key(ck)
                        && !locked_pks.contains(*ck)
                        && tx.write_buf.get_mutation(table_id, ck).is_none()
                })
                .cloned()
                .collect();
            if to_lock.is_empty() {
                LimitedProbe::Ready(selected)
            } else {
                to_lock.sort();
                LimitedProbe::NeedLock(to_lock)
            }
        }; // Release L2!

        match probe {
            LimitedProbe::Ready(rows) => return Ok(rows),
            LimitedProbe::NeedLock(to_lock) => {
                for ck in to_lock {
                    acquire_tx_lock(
                        tx,
                        sc,
                        LockKey::PrimaryRow {
                            table_id,
                            key: ck.clone(),
                        },
                        lock_timeout,
                    )?;
                    if locked_pks.insert(ck.clone()) {
                        locked_candidates.push(ck);
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn select_and_lock_dml_rows_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
    storage_key: &str,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    where_clause: Option<&Expr<'_>>,
    order_by: &[OrderByItem<'_>],
    limit: Option<usize>,
    has_subquery: bool,
    ctx: EvalCtx<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
    lock_timeout: Duration,
) -> Result<Vec<KeyedRow>, SqlError> {
    if !has_subquery
        && let Some(w) = where_clause
        && let Some(opt_pk) = try_extract_dml_point_pk(w, schema, ctx, params)?
    {
        let Some(raw_pk) = opt_pk else {
            return Ok(Vec::new());
        };
        if !is_synthetic_heap_key(&raw_pk) {
            acquire_tx_lock(
                tx,
                sc,
                LockKey::PrimaryRow {
                    table_id,
                    key: raw_pk.clone(),
                },
                lock_timeout,
            )?;
        }
        let mut cat = sc.lock();
        tx.observe_staged_epoch(&cat);
        return Ok(
            if let Some(latest_row) =
                get_latest_row_overlaid(&mut cat, tx, table_id, storage_key, schema, &raw_pk)?
            {
                vec![(raw_pk, latest_row)]
            } else {
                Vec::new()
            },
        );
    }

    if let Some(lim) = limit {
        return select_and_lock_limited_dml_rows_concurrent(
            tx,
            sc,
            table_id,
            storage_key,
            schema,
            layout_mode,
            where_clause,
            order_by,
            lim,
            has_subquery,
            ctx,
            params,
            user_filter,
            lock_timeout,
        );
    }

    let candidates: Vec<Vec<u8>> = if has_subquery {
        let w = where_clause.expect("has_subquery implies where");
        let needs_is = expr_references_info_schema(w, ctx.config.database.as_deref());
        let mut cat = sc.lock();
        let snap_ctx = SnapshotReadCtx {
            mvcc: sc.mvcc(),
            snap_seq: sc.mvcc().visible_seq(),
            write_buf: Some(&tx.write_buf),
        };
        with_catalog_query_store(
            &mut cat,
            Some(snap_ctx),
            needs_is,
            user_filter,
            Some(ctx),
            |qs| validate_single_table_where_with_store(w, schema, qs, ctx, params),
        )?;
        let all = scan_latest_canonical_rows(
            &mut cat,
            storage_key,
            schema,
            layout_mode,
            table_id,
            &tx.write_buf,
        )?;
        with_catalog_query_store(
            &mut cat,
            Some(snap_ctx),
            needs_is,
            user_filter,
            Some(ctx),
            |qs| {
                let mut out = Vec::new();
                let mut sq_cache = DmlSubqueryCache::new();
                for (ck, row) in all {
                    if eval_single_table_where_with_cache(
                        qs,
                        w,
                        schema,
                        &row,
                        ctx,
                        params,
                        &mut sq_cache,
                    )? {
                        out.push(ck);
                    }
                }
                Ok(out)
            },
        )?
    } else {
        let all = {
            let mut cat = sc.lock();
            scan_latest_canonical_rows(
                &mut cat,
                storage_key,
                schema,
                layout_mode,
                table_id,
                &tx.write_buf,
            )?
        };
        let mut cands = Vec::new();
        for (ck, row) in all {
            let keep = match where_clause {
                Some(w) => eval_single_table_where(w, schema, &row, ctx, params)?,
                None => true,
            };
            if keep {
                cands.push(ck);
            }
        }
        cands
    };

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

    let mut rows: Vec<KeyedRow> = {
        let mut cat = sc.lock();
        tx.observe_staged_epoch(&cat);
        if has_subquery {
            let w = where_clause.expect("has_subquery implies where");
            let needs_is = expr_references_info_schema(w, ctx.config.database.as_deref());
            let mut loaded = Vec::with_capacity(candidates.len());
            for ck in candidates {
                if let Some(latest_row) =
                    get_latest_row_overlaid(&mut cat, tx, table_id, storage_key, schema, &ck)?
                {
                    loaded.push((ck, latest_row));
                }
            }
            let snap_ctx = SnapshotReadCtx {
                mvcc: sc.mvcc(),
                snap_seq: sc.mvcc().visible_seq(),
                write_buf: Some(&tx.write_buf),
            };
            with_catalog_query_store(
                &mut cat,
                Some(snap_ctx),
                needs_is,
                user_filter,
                Some(ctx),
                |qs| {
                    let mut out = Vec::with_capacity(loaded.len());
                    let mut sq_cache = DmlSubqueryCache::new();
                    for (ck, latest_row) in loaded {
                        if eval_single_table_where_with_cache(
                            qs,
                            w,
                            schema,
                            &latest_row,
                            ctx,
                            params,
                            &mut sq_cache,
                        )? {
                            out.push((ck, latest_row));
                        }
                    }
                    Ok(out)
                },
            )?
        } else {
            let mut out = Vec::with_capacity(candidates.len());
            for ck in candidates {
                if let Some(latest_row) =
                    get_latest_row_overlaid(&mut cat, tx, table_id, storage_key, schema, &ck)?
                {
                    let still_matches = match where_clause {
                        Some(w) => eval_single_table_where(w, schema, &latest_row, ctx, params)?,
                        None => true,
                    };
                    if still_matches {
                        out.push((ck, latest_row));
                    }
                }
            }
            out
        }
    }; // Release L2!

    sort_and_limit_dml_rows(&mut rows, schema, order_by, None, ctx, params)?;
    Ok(rows)
}

struct PreparedConcurrentUpdate {
    old_ck: Vec<u8>,
    new_ck: Vec<u8>,
    old_row: Vec<Value>,
    new_row: Vec<Value>,
    changed: bool,
    pk_changed: bool,
}

fn exec_update_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    schema_cache: &mut SessionSchemaCache,
    ctx: EvalCtx<'_>,
    stmt: &UpdateStmt<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<QueryOutput, SqlError> {
    let meta = schema_cache.get_or_load(sc, &stmt.table, ctx.config)?;
    let (target_db, storage_key, table_id, schema, layout_mode, has_referencing_fks) = (
        meta.db_name,
        meta.storage_key,
        meta.table_id,
        meta.schema,
        meta.layout_mode,
        meta.has_referencing_fks,
    );
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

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
    for ob in &stmt.order_by {
        validate_single_table_expr(&ob.expr, Some(&schema), ctx, params, "order clause")?;
    }
    let has_subquery = stmt.where_clause.as_ref().is_some_and(expr_has_subquery);
    if let Some(ref w) = stmt.where_clause
        && !has_subquery
    {
        validate_single_table_expr(w, Some(&schema), ctx, params, "where clause")?;
    }
    if stmt.limit == Some(0) {
        if has_subquery {
            let w = stmt
                .where_clause
                .as_ref()
                .expect("has_subquery implies where");
            let needs_is = expr_references_info_schema(w, ctx.config.database.as_deref());
            let mut cat = sc.lock();
            let snap_ctx = SnapshotReadCtx {
                mvcc: sc.mvcc(),
                snap_seq: sc.mvcc().visible_seq(),
                write_buf: Some(&tx.write_buf),
            };
            with_catalog_query_store(
                &mut cat,
                Some(snap_ctx),
                needs_is,
                user_filter,
                Some(ctx),
                |qs| validate_single_table_where_with_store(w, &schema, qs, ctx, params),
            )?;
        }
        return Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        });
    }

    // 1-3. Identify, lock in L1 (with L2 not held), and re-read target rows under L2.
    let lock_timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
    let matched = select_and_lock_dml_rows_concurrent(
        tx,
        sc,
        table_id,
        &storage_key,
        &schema,
        layout_mode,
        stmt.where_clause.as_ref(),
        &stmt.order_by,
        stmt.limit,
        has_subquery,
        ctx,
        params,
        user_filter,
        lock_timeout,
    )?;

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

        if !schema.check_constraints.is_empty() {
            eval_check_constraints(&schema, &new_row, ctx, None)?;
        }

        let new_ck = if schema.has_pk() {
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
            old_row,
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
        let empty_excl: HashSet<&[u8]> = HashSet::new();
        let items: Vec<SeqUpdateCheckItem<'_>> = prepared
            .iter()
            .map(|u| SeqUpdateCheckItem {
                old_pk: schema.has_pk().then_some(u.old_ck.as_slice()),
                new_pk: schema.has_pk().then_some(u.new_ck.as_slice()),
                old_row: u.old_row.as_slice(),
                new_row: u.new_row.as_slice(),
                changed: u.changed,
            })
            .collect();
        validate_update_constraints(
            &schema,
            &items,
            pk_changed_any,
            unique_changed_any,
            !stmt.order_by.is_empty(),
            |probe| match probe {
                UpdateKeyProbe::Pk(pk) => pk_exists_in_concurrent_tx(
                    &mut cat,
                    tx,
                    table_id,
                    &storage_key,
                    pk,
                    &empty_excl,
                ),
                UpdateKeyProbe::Unique { idx_pos, prefix } => unique_key_exists_in_concurrent_tx(
                    &mut cat,
                    tx,
                    table_id,
                    &storage_key,
                    &schema,
                    idx_pos,
                    prefix,
                    &empty_excl,
                ),
            },
        )?;
    }

    // 5b. Foreign key enforcement (including ON UPDATE CASCADE / SET NULL) on concurrent UPDATE,
    // using a strict lock-then-revalidate loop so L1 is NEVER acquired while holding L2.
    let mut fk_plan = ConcurrentUpdateFkPlan::default();
    if changed_rows > 0 && (!schema.foreign_keys.is_empty() || has_referencing_fks) {
        fk_plan = plan_and_lock_update_fks_concurrent(
            tx,
            sc,
            &storage_key,
            table_id,
            &schema,
            layout_mode,
            &prepared,
            ctx,
            lock_timeout,
        )?;
    }

    // 6. Buffer validated row changes into private `TxWriteBuffer`!
    if changed_rows > 0 {
        if let Some(ai_col) = schema.auto_increment_index() {
            for u in &prepared {
                if u.changed
                    && let Some(val) = u.new_row.get(ai_col).and_then(Value::as_i64)
                    && val > 0
                {
                    sc.observe_auto_inc(table_id, val as u64);
                }
            }
        }
        if let Some(self_casc) = fk_plan.cascaded_tables.remove(&table_id) {
            record_concurrent_updates_to_write_buf(tx, table_id, self_casc)?;
        } else {
            record_concurrent_updates_to_write_buf(tx, table_id, prepared)?;
        }
        for (child_tid, child_preps) in fk_plan.cascaded_tables {
            record_concurrent_updates_to_write_buf(tx, child_tid, child_preps)?;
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
    schema_cache: &mut SessionSchemaCache,
    ctx: EvalCtx<'_>,
    stmt: &DeleteStmt<'_>,
    params: &[Value],
    user_filter: Option<UserTableFilter<'_>>,
) -> Result<QueryOutput, SqlError> {
    let meta = schema_cache.get_or_load(sc, &stmt.table, ctx.config)?;
    let (target_db, storage_key, table_id, schema, layout_mode, has_referencing_fks) = (
        meta.db_name,
        meta.storage_key,
        meta.table_id,
        meta.schema,
        meta.layout_mode,
        meta.has_referencing_fks,
    );
    let ctx = EvalCtx {
        dml_target_db: Some(target_db.as_str()),
        ..ctx
    };

    for ob in &stmt.order_by {
        validate_single_table_expr(&ob.expr, Some(&schema), ctx, params, "order clause")?;
    }
    let has_subquery = stmt.where_clause.as_ref().is_some_and(expr_has_subquery);
    if let Some(ref w) = stmt.where_clause
        && !has_subquery
    {
        validate_single_table_expr(w, Some(&schema), ctx, params, "where clause")?;
    }
    if stmt.limit == Some(0) {
        if has_subquery {
            let w = stmt
                .where_clause
                .as_ref()
                .expect("has_subquery implies where");
            let needs_is = expr_references_info_schema(w, ctx.config.database.as_deref());
            let mut cat = sc.lock();
            let snap_ctx = SnapshotReadCtx {
                mvcc: sc.mvcc(),
                snap_seq: sc.mvcc().visible_seq(),
                write_buf: Some(&tx.write_buf),
            };
            with_catalog_query_store(
                &mut cat,
                Some(snap_ctx),
                needs_is,
                user_filter,
                Some(ctx),
                |qs| validate_single_table_where_with_store(w, &schema, qs, ctx, params),
            )?;
        }
        return Ok(QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        });
    }

    let lock_timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
    let to_delete = select_and_lock_dml_rows_concurrent(
        tx,
        sc,
        table_id,
        &storage_key,
        &schema,
        layout_mode,
        stmt.where_clause.as_ref(),
        &stmt.order_by,
        stmt.limit,
        has_subquery,
        ctx,
        params,
        user_filter,
        lock_timeout,
    )?;

    let count = to_delete.len() as u64;
    if count > 0 {
        if !has_referencing_fks {
            for (ck, _) in to_delete {
                tx.write_buf.record_delete(table_id, ck)?;
            }
        } else {
            let target_cks: HashSet<Vec<u8>> = to_delete.iter().map(|(ck, _)| ck.clone()).collect();
            let mut locked_extra: HashSet<(u32, Vec<u8>)> = HashSet::new();
            let final_plan = loop {
                enum DeleteCascadeProbe {
                    NeedLocks(Vec<(u32, Vec<u8>)>),
                    Ready(ConcurrentDeleteFkPlan),
                }
                let probe = {
                    let mut cat = sc.lock();
                    tx.observe_staged_epoch(&cat);
                    let plan = plan_delete_with_fks_concurrent(
                        &mut cat,
                        tx,
                        table_id,
                        &storage_key,
                        to_delete.clone(),
                        ctx,
                    )?;
                    let mut need_locks: Vec<(u32, Vec<u8>)> = Vec::new();
                    for &(tid, ref ck) in &plan.deletes {
                        let already_locked = is_synthetic_heap_key(ck)
                            || (tid == table_id && target_cks.contains(ck))
                            || tx.write_buf.get_mutation(tid, ck).is_some()
                            || locked_extra.contains(&(tid, ck.clone()));
                        if !already_locked {
                            need_locks.push((tid, ck.clone()));
                        }
                    }
                    for &(tid, ref ck, _) in &plan.set_null_updates {
                        let already_locked = is_synthetic_heap_key(ck)
                            || (tid == table_id && target_cks.contains(ck))
                            || tx.write_buf.get_mutation(tid, ck).is_some()
                            || locked_extra.contains(&(tid, ck.clone()));
                        if !already_locked {
                            need_locks.push((tid, ck.clone()));
                        }
                    }
                    if need_locks.is_empty() {
                        DeleteCascadeProbe::Ready(plan)
                    } else {
                        need_locks.sort();
                        need_locks.dedup();
                        DeleteCascadeProbe::NeedLocks(need_locks)
                    }
                }; // Release L2 BEFORE acquiring L1!
                match probe {
                    DeleteCascadeProbe::Ready(plan) => break plan,
                    DeleteCascadeProbe::NeedLocks(keys) => {
                        for (child_tid, ck) in keys {
                            if !is_synthetic_heap_key(&ck) {
                                acquire_tx_lock(
                                    tx,
                                    sc,
                                    LockKey::PrimaryRow {
                                        table_id: child_tid,
                                        key: ck.clone(),
                                    },
                                    lock_timeout,
                                )?;
                            }
                            locked_extra.insert((child_tid, ck));
                        }
                    }
                }
            };
            for (tid, ck, new_row) in final_plan.set_null_updates {
                let is_synth = is_synthetic_heap_key(&ck);
                tx.write_buf.record_upsert(tid, ck, new_row, is_synth)?;
            }
            for (tid, ck) in final_plan.deletes {
                tx.write_buf.record_delete(tid, ck)?;
            }
        }
    }

    Ok(QueryOutput::Exec {
        matched_rows: count,
        changed_rows: count,
        affected_rows: count,
    })
}

fn lock_key_rank(k: &LockKey) -> (u8, u32, u32, &[u8]) {
    match k {
        LockKey::PrimaryRow { table_id, key } => (0, *table_id, 0, key.as_slice()),
        LockKey::UniqueKey {
            table_id,
            index_id,
            key,
        } => (1, *table_id, *index_id, key.as_slice()),
    }
}

fn lock_key_cmp(a: &LockKey, b: &LockKey) -> Ordering {
    lock_key_rank(a).cmp(&lock_key_rank(b))
}

fn record_concurrent_updates_to_write_buf(
    tx: &mut ConcurrentTx,
    table_id: u32,
    prepared: Vec<PreparedConcurrentUpdate>,
) -> Result<(), SqlError> {
    let pk_changed_any = prepared.iter().any(|u| u.changed && u.pk_changed);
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
    Ok(())
}

#[derive(Default)]
struct ConcurrentUpdateFkPlan {
    cascaded_tables: BTreeMap<u32, Vec<PreparedConcurrentUpdate>>,
}

#[derive(Default)]
struct ConcurrentDeleteFkPlan {
    deletes: Vec<(u32, Vec<u8>)>,
    set_null_updates: Vec<(u32, Vec<u8>, Vec<Value>)>,
}

fn catalog_all_table_metas(
    cat: &Catalog,
) -> Vec<(String, String, u32, TableSchema, TableLayoutMode)> {
    let eff_default = cat.effective_default_db().to_owned();
    if let Some(store) = cat.persistent_store() {
        store
            .table_names()
            .filter_map(|k| store.get_latest_entry(k).map(|e| (k, e)))
            .map(|(k, e)| {
                let (db, _) = split_storage_table_key(k, &eff_default);
                (
                    k.to_owned(),
                    db.to_owned(),
                    e.table_id,
                    e.schema.clone(),
                    e.layout_mode,
                )
            })
            .collect()
    } else {
        cat.in_memory_tables()
            .expect("in-memory catalog")
            .iter()
            .map(|(k, t)| {
                let (db, _) = split_storage_table_key(k, &eff_default);
                (
                    k.clone(),
                    db.to_owned(),
                    t.table_id,
                    t.schema.clone(),
                    t.layout_mode,
                )
            })
            .collect()
    }
}

fn catalog_has_referencing_fks(cat: &Catalog, parent_db: &str, parent_table: &str) -> bool {
    catalog_all_table_metas(cat)
        .iter()
        .any(|(_, child_db, _, s, _)| {
            s.foreign_keys
                .iter()
                .any(|fk| fk_targets_table(child_db, fk, parent_db, parent_table))
        })
}

fn parent_has_tuple_concurrent(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    parent_db: &str,
    parent_table: &str,
    parent_col_names: &[String],
    tuple: &[Value],
) -> Result<bool, SqlError> {
    let all = catalog_all_table_metas(cat);
    let meta = all
        .iter()
        .find(|(_, db, _, s, _)| db.eq_ignore_ascii_case(parent_db) && s.name == parent_table)
        .or_else(|| {
            all.iter().find(|(_, db, _, s, _)| {
                db.eq_ignore_ascii_case(parent_db) && s.name.eq_ignore_ascii_case(parent_table)
            })
        })
        .cloned();
    let Some((pkey, _, ptid, pschema, playout)) = meta else {
        return Ok(false);
    };
    let Some(pcol_indices) = resolve_fk_ref_indices(&pschema, parent_col_names) else {
        return Ok(false);
    };
    if pcol_indices.len() == 1 && pschema.pk_index == Some(pcol_indices[0]) {
        let raw_pk = encode_raw_pk_val(pschema.columns[pcol_indices[0]].col_type, &tuple[0])
            .map_err(SqlError::from)?;
        let empty_excl = HashSet::new();
        return pk_exists_in_concurrent_tx(cat, tx, ptid, &pkey, &raw_pk, &empty_excl);
    }
    if !pcol_indices.is_empty() && pschema.pk_cols() == pcol_indices.as_slice() {
        let mut probe_row = vec![Value::Null; pschema.columns.len()];
        for (&pidx, val) in pcol_indices.iter().zip(tuple.iter()) {
            probe_row[pidx] = val.clone();
        }
        if let Some(raw_pk) = encode_raw_pk(&pschema, &probe_row).map_err(SqlError::from)? {
            let empty_excl = HashSet::new();
            return pk_exists_in_concurrent_tx(cat, tx, ptid, &pkey, &raw_pk, &empty_excl);
        }
    }
    let rows = scan_latest_canonical_rows(cat, &pkey, &pschema, playout, ptid, &tx.write_buf)?;
    Ok(rows
        .iter()
        .any(|(_, r)| row_matches_fk_tuple(r, &pcol_indices, tuple)))
}

fn check_insert_fks_concurrent(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    child_db: &str,
    schema: &TableSchema,
    staged: &[StagedInsertRow],
) -> Result<(), SqlError> {
    for fk in &schema.foreign_keys {
        let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
        let is_self_ref = parent_db.eq_ignore_ascii_case(child_db) && fk.ref_table == schema.name;
        let self_ref_cols = if is_self_ref {
            resolve_fk_ref_indices(schema, &fk.ref_columns)
        } else {
            None
        };
        for (_, row) in staged {
            let Some(tuple) = extract_fk_tuple(row, &fk.columns) else {
                continue;
            };
            if let Some(ref pcols) = self_ref_cols
                && staged
                    .iter()
                    .any(|(_, sr)| row_matches_fk_tuple(sr, pcols, &tuple))
            {
                continue;
            }
            if !parent_has_tuple_concurrent(
                cat,
                tx,
                parent_db,
                &fk.ref_table,
                &fk.ref_columns,
                &tuple,
            )? {
                return Err(SqlError::cannot_add_or_update_child_row(
                    &schema.name,
                    &fk.name,
                    &format_fk_col_names(schema, &fk.columns),
                    &fk.ref_table,
                    &fk.ref_columns.join(", "),
                ));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn plan_and_lock_update_fks_concurrent(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    target_key: &str,
    table_id: u32,
    schema: &TableSchema,
    layout_mode: TableLayoutMode,
    prepared: &[PreparedConcurrentUpdate],
    ctx: EvalCtx<'_>,
    lock_timeout: Duration,
) -> Result<ConcurrentUpdateFkPlan, SqlError> {
    let initial_changed: Vec<&PreparedConcurrentUpdate> =
        prepared.iter().filter(|u| u.changed).collect();
    if initial_changed.is_empty() {
        return Ok(ConcurrentUpdateFkPlan::default());
    }

    let mut target_locked: HashSet<LockKey> = HashSet::new();
    for u in &initial_changed {
        if !is_synthetic_heap_key(&u.old_ck) {
            target_locked.insert(LockKey::PrimaryRow {
                table_id,
                key: u.old_ck.clone(),
            });
        }
        if u.pk_changed && !is_synthetic_heap_key(&u.new_ck) {
            target_locked.insert(LockKey::PrimaryRow {
                table_id,
                key: u.new_ck.clone(),
            });
        }
        for (idx_pos, idx) in schema.indexes.iter().enumerate() {
            if idx.unique {
                let (new_prefix, new_null) =
                    encode_index_prefix(&u.new_row, &schema.columns, &idx.columns)
                        .map_err(SqlError::from)?;
                if !new_null {
                    target_locked.insert(LockKey::UniqueKey {
                        table_id,
                        index_id: idx_pos as u32,
                        key: new_prefix,
                    });
                }
            }
        }
    }

    let mut locked_extra: HashSet<LockKey> = HashSet::new();
    loop {
        enum UpdateCascadeProbe {
            NeedLocks(Vec<LockKey>),
            Ready(ConcurrentUpdateFkPlan),
        }

        let probe = {
            let mut cat = sc.lock();
            tx.observe_staged_epoch(&cat);
            let all_metas = catalog_all_table_metas(&cat);
            let meta_by_key: HashMap<String, (String, u32, TableSchema, TableLayoutMode)> =
                all_metas
                    .iter()
                    .map(|(k, db, tid, s, lm)| (k.clone(), (db.clone(), *tid, s.clone(), *lm)))
                    .collect();

            // 1. Propagate parent-side ON UPDATE CASCADE / SET NULL / RESTRICT / NO ACTION.
            let mut all_updates: FkCascadeUpdateMap = BTreeMap::new();
            let mut target_map: TableRowUpdates = BTreeMap::new();
            let mut initial_deltas: Vec<RowDelta> = Vec::with_capacity(initial_changed.len());
            for u in &initial_changed {
                target_map.insert(u.old_ck.clone(), (u.old_row.clone(), u.new_row.clone()));
                initial_deltas.push((u.old_row.clone(), u.new_row.clone()));
            }
            all_updates.insert(target_key.to_owned(), target_map);

            let mut queue: Vec<FkCascadeQueueItem> =
                vec![(target_key.to_owned(), initial_deltas, 0)];

            while let Some((parent_key, deltas, depth)) = queue.pop() {
                let Some((parent_db, ptid, parent_schema, playout)) =
                    meta_by_key.get(&parent_key).cloned()
                else {
                    continue;
                };
                if depth > MAX_FK_CASCADE_DEPTH {
                    return Err(SqlError::cannot_delete_or_update_parent_row(
                        &parent_schema.name,
                        "fk_cascade_depth",
                        "cascade",
                        &parent_schema.name,
                        "cascade",
                    ));
                }
                let mut cached_parent_rows: Option<Vec<KeyedRow>> = None;

                for (child_key, child_db, child_tid, child_schema, child_layout) in &all_metas {
                    for fk in &child_schema.foreign_keys {
                        if !fk_targets_table(child_db, fk, &parent_db, &parent_schema.name) {
                            continue;
                        }
                        let Some(pcol_indices) =
                            resolve_fk_ref_indices(&parent_schema, &fk.ref_columns)
                        else {
                            continue;
                        };
                        let mut transitions: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
                        for (old_row, new_row) in &deltas {
                            let Some(old_tuple) = extract_fk_tuple(old_row, &pcol_indices) else {
                                continue;
                            };
                            let new_vals: Vec<Value> =
                                pcol_indices.iter().map(|&i| new_row[i].clone()).collect();
                            if old_tuple != new_vals {
                                transitions.push((old_tuple, new_vals));
                            }
                        }
                        if transitions.is_empty() {
                            continue;
                        }

                        match fk.on_update {
                            OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                                let parent_upd = all_updates.get(&parent_key);
                                let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                                for (old_tuple, _) in &transitions {
                                    if removed_tuples.contains(old_tuple) {
                                        continue;
                                    }
                                    let still_in_new = parent_upd.is_some_and(|m| {
                                        m.values().any(|(_, nr)| {
                                            row_matches_fk_tuple(nr, &pcol_indices, old_tuple)
                                        })
                                    });
                                    let still_in_unchanged = if still_in_new
                                        || parent_schema.pk_cols() == pcol_indices.as_slice()
                                    {
                                        false
                                    } else {
                                        if cached_parent_rows.is_none() {
                                            cached_parent_rows = Some(scan_latest_canonical_rows(
                                                &mut cat,
                                                &parent_key,
                                                &parent_schema,
                                                playout,
                                                ptid,
                                                &tx.write_buf,
                                            )?);
                                        }
                                        cached_parent_rows.as_ref().expect("loaded").iter().any(
                                            |(pk, r)| {
                                                !parent_upd.is_some_and(|m| m.contains_key(pk))
                                                    && row_matches_fk_tuple(
                                                        r,
                                                        &pcol_indices,
                                                        old_tuple,
                                                    )
                                            },
                                        )
                                    };
                                    if !still_in_new && !still_in_unchanged {
                                        removed_tuples.push(old_tuple.clone());
                                    }
                                }
                                if removed_tuples.is_empty() {
                                    continue;
                                }
                                let child_upd = all_updates.get(child_key);
                                let in_new = child_upd.is_some_and(|m| {
                                    m.values().any(|(_, nr)| {
                                        extract_fk_tuple(nr, &fk.columns)
                                            .is_some_and(|t| removed_tuples.contains(&t))
                                    })
                                });
                                let in_unchanged = if in_new {
                                    false
                                } else {
                                    let child_rows = scan_latest_canonical_rows(
                                        &mut cat,
                                        child_key,
                                        child_schema,
                                        *child_layout,
                                        *child_tid,
                                        &tx.write_buf,
                                    )?;
                                    child_rows.iter().any(|(ck, r)| {
                                        !child_upd.is_some_and(|m| m.contains_key(ck))
                                            && extract_fk_tuple(r, &fk.columns)
                                                .is_some_and(|t| removed_tuples.contains(&t))
                                    })
                                };
                                if in_new || in_unchanged {
                                    return Err(SqlError::cannot_delete_or_update_parent_row(
                                        &child_schema.name,
                                        &fk.name,
                                        &format_fk_col_names(child_schema, &fk.columns),
                                        &parent_schema.name,
                                        &fk.ref_columns.join(", "),
                                    ));
                                }
                            }
                            OnDeleteAction::Cascade | OnDeleteAction::SetNull => {
                                let child_rows = scan_latest_canonical_rows(
                                    &mut cat,
                                    child_key,
                                    child_schema,
                                    *child_layout,
                                    *child_tid,
                                    &tx.write_buf,
                                )?;
                                let mut next_deltas: Vec<RowDelta> = Vec::new();
                                let mut matched_updates: Vec<FkMatchedChildUpdate> = Vec::new();
                                for (ck, orig_crow) in child_rows {
                                    let cur_row = all_updates
                                        .get(child_key)
                                        .and_then(|m| m.get(&ck))
                                        .map(|(_, nr)| nr.clone())
                                        .unwrap_or_else(|| orig_crow.clone());
                                    let Some(cur_tuple) = extract_fk_tuple(&cur_row, &fk.columns)
                                    else {
                                        continue;
                                    };
                                    let Some((_, new_parent_vals)) =
                                        transitions.iter().find(|(ot, _)| *ot == cur_tuple)
                                    else {
                                        continue;
                                    };
                                    let mut next_row = cur_row.clone();
                                    if fk.on_update == OnDeleteAction::SetNull {
                                        for &cidx in &fk.columns {
                                            if child_schema.columns[cidx].not_null {
                                                return Err(SqlError::cannot_be_null(
                                                    &child_schema.columns[cidx].name,
                                                ));
                                            }
                                            next_row[cidx] = Value::Null;
                                        }
                                    } else {
                                        for (&cidx, pval) in
                                            fk.columns.iter().zip(new_parent_vals.iter())
                                        {
                                            next_row[cidx] = coerce_fk_cascade_value(
                                                pval,
                                                &child_schema.columns[cidx],
                                                ctx.config.strict_mode,
                                            )?;
                                        }
                                    }
                                    if next_row != cur_row {
                                        eval_check_constraints(child_schema, &next_row, ctx, None)?;
                                        let dummy_rid = (*child_layout == TableLayoutMode::RowId)
                                            .then_some(1u64);
                                        for idx in &child_schema.indexes {
                                            let _ = build_secondary_index_key(
                                                *child_layout,
                                                child_schema,
                                                &idx.columns,
                                                &next_row,
                                                dummy_rid,
                                            )
                                            .map_err(SqlError::from)?;
                                        }
                                        matched_updates.push((ck, orig_crow, cur_row, next_row));
                                    }
                                }
                                if !matched_updates.is_empty() {
                                    let child_map =
                                        all_updates.entry(child_key.clone()).or_default();
                                    for (ck, orig_row, prev_row, next_row) in matched_updates {
                                        next_deltas.push((prev_row, next_row.clone()));
                                        child_map
                                            .entry(ck)
                                            .and_modify(|(_, latest)| *latest = next_row.clone())
                                            .or_insert((orig_row, next_row));
                                    }
                                    queue.push((child_key.clone(), next_deltas, depth + 1));
                                }
                            }
                        }
                    }
                }
            }

            // 2. Collect missing L1 locks across all cascaded child tables (and any self-cascaded rows).
            let mut need_locks: Vec<LockKey> = Vec::new();
            let mut cascaded_preps: BTreeMap<
                u32,
                (String, TableSchema, Vec<PreparedConcurrentUpdate>),
            > = BTreeMap::new();

            for (tbl_key, row_map) in &all_updates {
                let (_, tid, tbl_schema, _) = meta_by_key.get(tbl_key).expect("validated table");
                let is_target = *tid == table_id;
                if is_target && row_map.len() == initial_changed.len() {
                    let any_diff = initial_changed.iter().any(|u| {
                        row_map
                            .get(&u.old_ck)
                            .is_some_and(|(_, nr)| *nr != u.new_row)
                    });
                    if !any_diff {
                        continue;
                    }
                }
                let mut preps = Vec::with_capacity(row_map.len());
                for (old_ck, (old_row, new_row)) in row_map {
                    let new_ck = if tbl_schema.has_pk() {
                        encode_raw_pk(tbl_schema, new_row)
                            .map_err(SqlError::from)?
                            .expect("table with PK encodes PK")
                    } else {
                        old_ck.clone()
                    };
                    let pk_changed = new_ck != *old_ck;
                    let changed = old_row != new_row;
                    if changed {
                        if !is_synthetic_heap_key(old_ck) {
                            let lk = LockKey::PrimaryRow {
                                table_id: *tid,
                                key: old_ck.clone(),
                            };
                            if !target_locked.contains(&lk)
                                && !locked_extra.contains(&lk)
                                && tx.write_buf.get_mutation(*tid, old_ck).is_none()
                            {
                                need_locks.push(lk);
                            }
                        }
                        if pk_changed && !is_synthetic_heap_key(&new_ck) {
                            let lk = LockKey::PrimaryRow {
                                table_id: *tid,
                                key: new_ck.clone(),
                            };
                            if !target_locked.contains(&lk)
                                && !locked_extra.contains(&lk)
                                && tx.write_buf.get_mutation(*tid, &new_ck).is_none()
                            {
                                need_locks.push(lk);
                            }
                        }
                        for (idx_pos, idx) in tbl_schema.indexes.iter().enumerate() {
                            if !idx.unique {
                                continue;
                            }
                            let (new_prefix, new_null) =
                                encode_index_prefix(new_row, &tbl_schema.columns, &idx.columns)
                                    .map_err(SqlError::from)?;
                            if !new_null {
                                let lk = LockKey::UniqueKey {
                                    table_id: *tid,
                                    index_id: idx_pos as u32,
                                    key: new_prefix,
                                };
                                if !target_locked.contains(&lk) && !locked_extra.contains(&lk) {
                                    need_locks.push(lk);
                                }
                            }
                        }
                    }
                    preps.push(PreparedConcurrentUpdate {
                        old_ck: old_ck.clone(),
                        new_ck,
                        old_row: old_row.clone(),
                        new_row: new_row.clone(),
                        changed,
                        pk_changed,
                    });
                }
                cascaded_preps.insert(*tid, (tbl_key.clone(), tbl_schema.clone(), preps));
            }

            if !need_locks.is_empty() {
                need_locks.sort_by(lock_key_cmp);
                need_locks.dedup();
                UpdateCascadeProbe::NeedLocks(need_locks)
            } else {
                // 3. All required L1 locks are held! Validate PK + UNIQUE on cascaded tables.
                let empty_excl: HashSet<&[u8]> = HashSet::new();
                for (&tid, (tbl_key, tbl_schema, preps)) in &cascaded_preps {
                    let pk_changed_any = preps.iter().any(|u| u.changed && u.pk_changed);
                    let has_unique = tbl_schema.indexes.iter().any(|ix| ix.unique);
                    if pk_changed_any || has_unique {
                        let items: Vec<SeqUpdateCheckItem<'_>> = preps
                            .iter()
                            .map(|u| SeqUpdateCheckItem {
                                old_pk: tbl_schema.has_pk().then_some(u.old_ck.as_slice()),
                                new_pk: tbl_schema.has_pk().then_some(u.new_ck.as_slice()),
                                old_row: u.old_row.as_slice(),
                                new_row: u.new_row.as_slice(),
                                changed: u.changed,
                            })
                            .collect();
                        validate_update_constraints(
                            tbl_schema,
                            &items,
                            pk_changed_any,
                            has_unique,
                            false,
                            |probe| match probe {
                                UpdateKeyProbe::Pk(pk) => pk_exists_in_concurrent_tx(
                                    &mut cat,
                                    tx,
                                    tid,
                                    tbl_key,
                                    pk,
                                    &empty_excl,
                                ),
                                UpdateKeyProbe::Unique { idx_pos, prefix } => {
                                    unique_key_exists_in_concurrent_tx(
                                        &mut cat,
                                        tx,
                                        tid,
                                        tbl_key,
                                        tbl_schema,
                                        idx_pos,
                                        prefix,
                                        &empty_excl,
                                    )
                                }
                            },
                        )?;
                    }
                }

                // 4. Validate child-side (outgoing) FKs on ALL modified rows across ALL updated tables.
                for (tbl_key, row_map) in &all_updates {
                    let (tbl_db, _, tbl_schema, _) =
                        meta_by_key.get(tbl_key).expect("validated table");
                    let tbl_display = &tbl_schema.name;
                    for fk in &tbl_schema.foreign_keys {
                        let parent_db = fk.ref_db.as_deref().unwrap_or(tbl_db.as_str());
                        let Some((ref_key, _, ref_tid, ref_schema, ref_layout)) = all_metas
                            .iter()
                            .find(|(_, db, _, s, _)| {
                                db.eq_ignore_ascii_case(parent_db) && s.name == fk.ref_table
                            })
                            .or_else(|| {
                                all_metas.iter().find(|(_, db, _, s, _)| {
                                    db.eq_ignore_ascii_case(parent_db)
                                        && s.name.eq_ignore_ascii_case(&fk.ref_table)
                                })
                            })
                            .cloned()
                        else {
                            return Err(SqlError::cannot_add_or_update_child_row(
                                tbl_display,
                                &fk.name,
                                &format_fk_col_names(tbl_schema, &fk.columns),
                                &fk.ref_table,
                                &fk.ref_columns.join(", "),
                            ));
                        };
                        let Some(pcol_indices) =
                            resolve_fk_ref_indices(&ref_schema, &fk.ref_columns)
                        else {
                            return Err(SqlError::cannot_add_or_update_child_row(
                                tbl_display,
                                &fk.name,
                                &format_fk_col_names(tbl_schema, &fk.columns),
                                &fk.ref_table,
                                &fk.ref_columns.join(", "),
                            ));
                        };
                        let ref_upd = all_updates.get(&ref_key);
                        let mut cached_ref_rows: Option<Vec<KeyedRow>> = None;
                        for (_, new_row) in row_map.values() {
                            let Some(tuple) = extract_fk_tuple(new_row, &fk.columns) else {
                                continue;
                            };
                            let exists = if let Some(ru) = ref_upd {
                                let in_new = ru
                                    .values()
                                    .any(|(_, r)| row_matches_fk_tuple(r, &pcol_indices, &tuple));
                                let in_unchanged = if in_new {
                                    false
                                } else {
                                    if cached_ref_rows.is_none() {
                                        cached_ref_rows = Some(scan_latest_canonical_rows(
                                            &mut cat,
                                            &ref_key,
                                            &ref_schema,
                                            ref_layout,
                                            ref_tid,
                                            &tx.write_buf,
                                        )?);
                                    }
                                    cached_ref_rows.as_ref().expect("loaded").iter().any(
                                        |(k, r)| {
                                            !ru.contains_key(k)
                                                && row_matches_fk_tuple(r, &pcol_indices, &tuple)
                                        },
                                    )
                                };
                                in_new || in_unchanged
                            } else {
                                parent_has_tuple_concurrent(
                                    &mut cat,
                                    tx,
                                    parent_db,
                                    &fk.ref_table,
                                    &fk.ref_columns,
                                    &tuple,
                                )?
                            };
                            if !exists {
                                return Err(SqlError::cannot_add_or_update_child_row(
                                    tbl_display,
                                    &fk.name,
                                    &format_fk_col_names(tbl_schema, &fk.columns),
                                    &fk.ref_table,
                                    &fk.ref_columns.join(", "),
                                ));
                            }
                        }
                    }
                }

                let mut plan = ConcurrentUpdateFkPlan::default();
                for (tid, (_, _, preps)) in cascaded_preps {
                    plan.cascaded_tables.insert(tid, preps);
                }
                let _ = layout_mode;
                UpdateCascadeProbe::Ready(plan)
            }
        }; // Release L2 BEFORE acquiring L1!

        match probe {
            UpdateCascadeProbe::Ready(plan) => return Ok(plan),
            UpdateCascadeProbe::NeedLocks(keys) => {
                for lk in keys {
                    acquire_tx_lock(tx, sc, lk.clone(), lock_timeout)?;
                    locked_extra.insert(lk);
                }
            }
        }
    }
}

fn plan_delete_with_fks_concurrent(
    cat: &mut Catalog,
    tx: &ConcurrentTx,
    target_tid: u32,
    target_key: &str,
    matched: Vec<(Vec<u8>, Vec<Value>)>,
    ctx: EvalCtx<'_>,
) -> Result<ConcurrentDeleteFkPlan, SqlError> {
    let all_metas = catalog_all_table_metas(cat);
    let mut plan = ConcurrentDeleteFkPlan::default();
    let mut scheduled: HashMap<String, HashSet<Vec<u8>>> = HashMap::new();
    let mut set_null_map: ConcurrentSetNullMap = BTreeMap::new();
    let mut queue: Vec<(String, Vec<KeyedRow>)> = Vec::new();

    let tset = scheduled.entry(target_key.to_owned()).or_default();
    for (ck, _) in &matched {
        tset.insert(ck.clone());
        plan.deletes.push((target_tid, ck.clone()));
    }
    queue.push((target_key.to_owned(), matched));

    while let Some((parent_key, newly_deleted)) = queue.pop() {
        let Some((_, parent_db, ptid, parent_schema, playout)) = all_metas
            .iter()
            .find(|(k, _, _, _, _)| k == &parent_key)
            .cloned()
        else {
            continue;
        };

        let mut cached_parent: Option<Vec<KeyedRow>> = None;
        for (child_key, child_db, child_tid, child_schema, child_layout) in &all_metas {
            for fk in &child_schema.foreign_keys {
                if !fk_targets_table(child_db, fk, &parent_db, &parent_schema.name) {
                    continue;
                }
                let Some(pcol_indices) = resolve_fk_ref_indices(&parent_schema, &fk.ref_columns)
                else {
                    continue;
                };
                let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                for (_, prow) in &newly_deleted {
                    let Some(tuple) = extract_fk_tuple(prow, &pcol_indices) else {
                        continue;
                    };
                    if removed_tuples.contains(&tuple) {
                        continue;
                    }
                    let still_in_parent = if parent_schema.pk_cols() == pcol_indices.as_slice() {
                        false
                    } else {
                        if cached_parent.is_none() {
                            cached_parent = Some(scan_latest_canonical_rows(
                                cat,
                                &parent_key,
                                &parent_schema,
                                playout,
                                ptid,
                                &tx.write_buf,
                            )?);
                        }
                        let psched = scheduled.get(&parent_key);
                        cached_parent
                            .as_ref()
                            .expect("loaded")
                            .iter()
                            .any(|(k, r)| {
                                !psched.is_some_and(|s| s.contains(k))
                                    && row_matches_fk_tuple(r, &pcol_indices, &tuple)
                            })
                    };
                    if !still_in_parent {
                        removed_tuples.push(tuple);
                    }
                }
                if removed_tuples.is_empty() {
                    continue;
                }

                let child_rows = scan_latest_canonical_rows(
                    cat,
                    child_key,
                    child_schema,
                    *child_layout,
                    *child_tid,
                    &tx.write_buf,
                )?;
                let mut child_matches: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
                for (ck, orig_crow) in child_rows {
                    if scheduled.get(child_key).is_some_and(|s| s.contains(&ck)) {
                        continue;
                    }
                    let cur_row = set_null_map
                        .get(child_key)
                        .and_then(|(_, m)| m.get(&ck))
                        .map(|(_, nr)| nr)
                        .unwrap_or(&orig_crow);
                    if let Some(ct) = extract_fk_tuple(cur_row, &fk.columns)
                        && removed_tuples.contains(&ct)
                    {
                        child_matches.push((ck, orig_crow));
                    }
                }
                if child_matches.is_empty() {
                    continue;
                }

                match fk.on_delete {
                    OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                        return Err(SqlError::cannot_delete_or_update_parent_row(
                            &child_schema.name,
                            &fk.name,
                            &format_fk_col_names(child_schema, &fk.columns),
                            &parent_schema.name,
                            &fk.ref_columns.join(", "),
                        ));
                    }
                    OnDeleteAction::Cascade => {
                        let cset = scheduled.entry(child_key.clone()).or_default();
                        let mut sn = set_null_map.get_mut(child_key);
                        for (ck, _) in &child_matches {
                            cset.insert(ck.clone());
                            plan.deletes.push((*child_tid, ck.clone()));
                            if let Some((_, m)) = sn.as_deref_mut() {
                                m.remove(ck);
                            }
                        }
                        queue.push((child_key.clone(), child_matches));
                    }
                    OnDeleteAction::SetNull => {
                        let (_, child_map) = set_null_map
                            .entry(child_key.clone())
                            .or_insert_with(|| (*child_tid, BTreeMap::new()));
                        for (ck, orig_row) in child_matches {
                            let entry = child_map
                                .entry(ck)
                                .or_insert_with(|| (orig_row.clone(), orig_row));
                            for &cidx in &fk.columns {
                                if child_schema.columns[cidx].not_null {
                                    return Err(SqlError::cannot_be_null(
                                        &child_schema.columns[cidx].name,
                                    ));
                                }
                                entry.1[cidx] = Value::Null;
                            }
                        }
                    }
                }
            }
        }
    }

    // Propagate downstream ON UPDATE FK rules triggered by ON DELETE SET NULL updates.
    // All resulting grandchild updates are added to `set_null_map` -> `plan.set_null_updates`,
    // which causes the caller's lock-then-revalidate loop to acquire every required L1 lock
    // outside L2 before re-running this planner.
    let mut upd_queue: Vec<FkCascadeQueueItem> = Vec::new();
    for (tbl_key, (_, row_map)) in &set_null_map {
        let sched = scheduled.get(tbl_key);
        let deltas: Vec<RowDelta> = row_map
            .iter()
            .filter(|(ck, (orow, nrow))| !sched.is_some_and(|s| s.contains(*ck)) && orow != nrow)
            .map(|(_, (orow, nrow))| (orow.clone(), nrow.clone()))
            .collect();
        if !deltas.is_empty() {
            upd_queue.push((tbl_key.clone(), deltas, 0));
        }
    }
    while let Some((upd_parent_key, deltas, depth)) = upd_queue.pop() {
        let Some((_, parent_db, ptid, parent_schema, playout)) = all_metas
            .iter()
            .find(|(k, _, _, _, _)| k == &upd_parent_key)
            .cloned()
        else {
            continue;
        };
        if depth > MAX_FK_CASCADE_DEPTH {
            return Err(SqlError::cannot_delete_or_update_parent_row(
                &parent_schema.name,
                "fk_cascade_depth",
                "cascade",
                &parent_schema.name,
                "cascade",
            ));
        }
        let mut cached_parent: Option<Vec<KeyedRow>> = None;

        for (gc_key, gc_db, gc_tid, gc_schema, gc_layout) in &all_metas {
            for fk in &gc_schema.foreign_keys {
                if !fk_targets_table(gc_db, fk, &parent_db, &parent_schema.name) {
                    continue;
                }
                let Some(pcol_indices) = resolve_fk_ref_indices(&parent_schema, &fk.ref_columns)
                else {
                    continue;
                };
                let mut transitions: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
                for (old_row, new_row) in &deltas {
                    let Some(old_tuple) = extract_fk_tuple(old_row, &pcol_indices) else {
                        continue;
                    };
                    let new_vals: Vec<Value> =
                        pcol_indices.iter().map(|&i| new_row[i].clone()).collect();
                    if old_tuple != new_vals {
                        transitions.push((old_tuple, new_vals));
                    }
                }
                if transitions.is_empty() {
                    continue;
                }

                match fk.on_update {
                    OnDeleteAction::Restrict | OnDeleteAction::NoAction => {
                        if cached_parent.is_none() {
                            cached_parent = Some(scan_latest_canonical_rows(
                                cat,
                                &upd_parent_key,
                                &parent_schema,
                                playout,
                                ptid,
                                &tx.write_buf,
                            )?);
                        }
                        let psched = scheduled.get(&upd_parent_key);
                        let pupd = set_null_map.get(&upd_parent_key).map(|(_, m)| m);
                        let mut removed_tuples: Vec<Vec<Value>> = Vec::new();
                        for (old_tuple, _) in &transitions {
                            if removed_tuples.contains(old_tuple) {
                                continue;
                            }
                            let still_in_parent =
                                cached_parent.as_ref().expect("loaded").iter().any(
                                    |(pk, orig_r)| {
                                        if psched.is_some_and(|s| s.contains(pk)) {
                                            return false;
                                        }
                                        let cur_r = pupd
                                            .and_then(|m| m.get(pk))
                                            .map(|(_, nr)| nr)
                                            .unwrap_or(orig_r);
                                        row_matches_fk_tuple(cur_r, &pcol_indices, old_tuple)
                                    },
                                );
                            if !still_in_parent {
                                removed_tuples.push(old_tuple.clone());
                            }
                        }
                        if removed_tuples.is_empty() {
                            continue;
                        }
                        let gc_rows = scan_latest_canonical_rows(
                            cat,
                            gc_key,
                            gc_schema,
                            *gc_layout,
                            *gc_tid,
                            &tx.write_buf,
                        )?;
                        let gc_sched = scheduled.get(gc_key);
                        let gc_upd = set_null_map.get(gc_key).map(|(_, m)| m);
                        let has_ref = gc_rows.iter().any(|(ck, orig_r)| {
                            if gc_sched.is_some_and(|s| s.contains(ck)) {
                                return false;
                            }
                            let cur_r = gc_upd
                                .and_then(|m| m.get(ck))
                                .map(|(_, nr)| nr)
                                .unwrap_or(orig_r);
                            extract_fk_tuple(cur_r, &fk.columns)
                                .is_some_and(|t| removed_tuples.contains(&t))
                        });
                        if has_ref {
                            return Err(SqlError::cannot_delete_or_update_parent_row(
                                &gc_schema.name,
                                &fk.name,
                                &format_fk_col_names(gc_schema, &fk.columns),
                                &parent_schema.name,
                                &fk.ref_columns.join(", "),
                            ));
                        }
                    }
                    OnDeleteAction::Cascade | OnDeleteAction::SetNull => {
                        let gc_rows = scan_latest_canonical_rows(
                            cat,
                            gc_key,
                            gc_schema,
                            *gc_layout,
                            *gc_tid,
                            &tx.write_buf,
                        )?;
                        let gc_sched = scheduled.get(gc_key);
                        let mut matched_updates: Vec<FkMatchedChildUpdate> = Vec::new();
                        for (ck, orig_crow) in gc_rows {
                            if gc_sched.is_some_and(|s| s.contains(&ck)) {
                                continue;
                            }
                            let cur_row = set_null_map
                                .get(gc_key)
                                .and_then(|(_, m)| m.get(&ck))
                                .map(|(_, nr)| nr.clone())
                                .unwrap_or_else(|| orig_crow.clone());
                            let Some(cur_tuple) = extract_fk_tuple(&cur_row, &fk.columns) else {
                                continue;
                            };
                            let Some((_, new_parent_vals)) =
                                transitions.iter().find(|(ot, _)| *ot == cur_tuple)
                            else {
                                continue;
                            };
                            let mut next_row = cur_row.clone();
                            if fk.on_update == OnDeleteAction::SetNull {
                                for &cidx in &fk.columns {
                                    if gc_schema.columns[cidx].not_null {
                                        return Err(SqlError::cannot_be_null(
                                            &gc_schema.columns[cidx].name,
                                        ));
                                    }
                                    next_row[cidx] = Value::Null;
                                }
                            } else {
                                for (&cidx, pval) in fk.columns.iter().zip(new_parent_vals.iter()) {
                                    next_row[cidx] = coerce_fk_cascade_value(
                                        pval,
                                        &gc_schema.columns[cidx],
                                        ctx.config.strict_mode,
                                    )?;
                                }
                            }
                            if next_row != cur_row {
                                matched_updates.push((ck, orig_crow, cur_row, next_row));
                            }
                        }
                        if !matched_updates.is_empty() {
                            let mut next_deltas: Vec<RowDelta> =
                                Vec::with_capacity(matched_updates.len());
                            let (_, gc_map) = set_null_map
                                .entry(gc_key.clone())
                                .or_insert_with(|| (*gc_tid, BTreeMap::new()));
                            for (ck, orig_row, prev_row, next_row) in matched_updates {
                                next_deltas.push((prev_row, next_row.clone()));
                                gc_map
                                    .entry(ck)
                                    .and_modify(|(_, latest)| *latest = next_row.clone())
                                    .or_insert((orig_row, next_row));
                            }
                            upd_queue.push((gc_key.clone(), next_deltas, depth + 1));
                        }
                    }
                }
            }
        }
    }

    for (tbl_key, (tid, row_map)) in set_null_map {
        let Some((_, _, _, tbl_schema, _)) = all_metas.iter().find(|(k, _, _, _, _)| k == &tbl_key)
        else {
            continue;
        };
        for (ck, (old_row, new_row)) in row_map {
            if scheduled.get(&tbl_key).is_some_and(|s| s.contains(&ck)) {
                continue;
            }
            if new_row == old_row {
                continue;
            }
            eval_check_constraints(tbl_schema, &new_row, ctx, None)?;
            plan.set_null_updates.push((tid, ck, new_row));
        }
    }

    Ok(plan)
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

    fn run_on_all_backends(tag: &str, mut f: impl FnMut(&mut Session, &str)) {
        // 1. InMemory Owned
        let mut s_mem = Session::new();
        f(&mut s_mem, "in_memory");

        // 2. Persistent Owned
        let pid = std::process::id();
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir_pers = std::env::temp_dir().join(format!("rustsql_b3_pers_{tag}_{pid}_{ts}"));
        let _ = std::fs::remove_dir_all(&dir_pers);
        {
            let mut s_pers = Session::open(&dir_pers).unwrap();
            f(&mut s_pers, "persistent");
        }
        let _ = std::fs::remove_dir_all(&dir_pers);

        // 3. Concurrent MVCC SharedCatalog (Persistent)
        let dir_conc = std::env::temp_dir().join(format!("rustsql_b3_conc_{tag}_{pid}_{ts}"));
        let _ = std::fs::remove_dir_all(&dir_conc);
        {
            let sc = SharedCatalog::open(&dir_conc).unwrap();
            let mut s_conc = Session::with_shared_catalog(SessionConfig::default(), sc);
            f(&mut s_conc, "concurrent_persistent");
        }
        let _ = std::fs::remove_dir_all(&dir_conc);

        // 4. Concurrent MVCC SharedCatalog (InMemory)
        {
            let sc = SharedCatalog::new();
            let mut s_conc_mem = Session::with_shared_catalog(SessionConfig::default(), sc);
            f(&mut s_conc_mem, "concurrent_in_memory");
        }
    }

    fn select_rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
        let QueryOutput::Rows { rows, .. } = s.execute_one(sql).unwrap() else {
            panic!("expected rows for `{sql}`");
        };
        rows
    }

    #[test]
    fn insert_ignore_pk_unique_fk_warnings_and_auto_inc_all_backends() {
        run_on_all_backends("ignore", |s, backend| {
            s.execute_one("CREATE TABLE parents (id INT PRIMARY KEY);")
                .unwrap();
            s.execute_one("INSERT INTO parents VALUES (1), (2);")
                .unwrap();
            s.execute_one(
                "CREATE TABLE items (
                    id INT PRIMARY KEY AUTO_INCREMENT,
                    email VARCHAR(32) UNIQUE,
                    pid INT,
                    FOREIGN KEY (pid) REFERENCES parents(id)
                );",
            )
            .unwrap();
            s.execute_one("INSERT INTO items (id, email, pid) VALUES (1, 'a@x', 1);")
                .unwrap();

            // PK dup (1), UNIQUE dup ('a@x'), missing FK parent (999), valid row, intra-batch dup ('b@x')
            let out = s
                .execute_one(
                    "INSERT IGNORE INTO items (id, email, pid) VALUES
                     (1, 'z@x', 1),
                     (2, 'a@x', 1),
                     (3, 'fk@x', 999),
                     (4, 'b@x', 2),
                     (5, 'b@x', 2);",
                )
                .unwrap();
            assert_eq!(
                out,
                QueryOutput::Exec {
                    matched_rows: 1,
                    changed_rows: 1,
                    affected_rows: 1,
                },
                "backend={backend}"
            );
            let warn_codes: Vec<u16> = s.last_warnings().iter().map(|w| w.code).collect();
            assert_eq!(
                warn_codes,
                vec![1062, 1062, 1452, 1062],
                "backend={backend}"
            );
            let show_w = select_rows(s, "SHOW WARNINGS;");
            assert_eq!(show_w.len(), 4, "backend={backend}");

            // AUTO_INCREMENT: skipped row must NOT set LAST_INSERT_ID(), first actually inserted row DOES!
            s.execute_one("INSERT INTO items (email, pid) VALUES ('seed@x', 1);")
                .unwrap();
            let prev_liid = s.last_insert_id();
            assert!(prev_liid >= 5, "backend={backend}");

            // All skipped -> last_insert_id unchanged, ok_insert_id == 0
            let out2 = s
                .execute_one("INSERT IGNORE INTO items (email, pid) VALUES ('a@x', 1);")
                .unwrap();
            assert_eq!(
                out2,
                QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                },
                "backend={backend}"
            );
            assert_eq!(s.last_insert_id(), prev_liid, "backend={backend}");
            assert_eq!(s.last_ok_insert_id(), 0, "backend={backend}");

            // First row skipped, second row inserted -> last_insert_id advances to second row's ID!
            let out3 = s
                .execute_one(
                    "INSERT IGNORE INTO items (email, pid) VALUES ('a@x', 1), ('fresh@x', 2);",
                )
                .unwrap();
            assert_eq!(
                out3,
                QueryOutput::Exec {
                    matched_rows: 1,
                    changed_rows: 1,
                    affected_rows: 1,
                },
                "backend={backend}"
            );
            let fresh_id = s.last_insert_id();
            assert!(fresh_id > prev_liid, "backend={backend}");
            assert_eq!(s.last_ok_insert_id(), fresh_id, "backend={backend}");
            assert_eq!(
                select_rows(s, "SELECT id FROM items WHERE email = 'fresh@x';"),
                vec![vec![Value::Int(fresh_id as i32)]],
                "backend={backend}"
            );

            // INSERT IGNORE ... ON DUPLICATE KEY UPDATE colliding on another row's UNIQUE key -> skip + warning
            let out4 = s
                .execute_one(
                    "INSERT IGNORE INTO items (id, email, pid) VALUES
                     (1, 'ignored@x', 1),
                     (50, 'new50@x', 2)
                     ON DUPLICATE KEY UPDATE email = 'b@x';",
                )
                .unwrap();
            assert_eq!(
                out4,
                QueryOutput::Exec {
                    matched_rows: 1,
                    changed_rows: 1,
                    affected_rows: 1,
                },
                "backend={backend}"
            );
            let warn_codes4: Vec<u16> = s.last_warnings().iter().map(|w| w.code).collect();
            assert_eq!(warn_codes4, vec![1062], "backend={backend}");
            // INSERT IGNORE ... SELECT
            s.execute_one("CREATE TABLE src_ig (id INT PRIMARY KEY, email VARCHAR(32), pid INT);")
                .unwrap();
            s.execute_one(
                "INSERT INTO src_ig VALUES (1, 'dup_pk@x', 1), (60, 'ok60@x', 1), (61, 'bad_fk@x', 999);",
            )
            .unwrap();
            let out5 = s
                .execute_one("INSERT IGNORE INTO items (id, email, pid) SELECT id, email, pid FROM src_ig ORDER BY id;")
                .unwrap();
            assert_eq!(
                out5,
                QueryOutput::Exec {
                    matched_rows: 1,
                    changed_rows: 1,
                    affected_rows: 1,
                },
                "backend={backend}"
            );
            assert_eq!(
                s.last_warnings().iter().map(|w| w.code).collect::<Vec<_>>(),
                vec![1062, 1452],
                "backend={backend}"
            );

            // Explicit transaction: INSERT IGNORE inside BEGIN + ROLLBACK leaves table clean
            s.execute_one("BEGIN;").unwrap();
            s.execute_one("INSERT IGNORE INTO items (id, email, pid) VALUES (1, 'dup@x', 1), (70, 'tx70@x', 2);")
                .unwrap();
            assert_eq!(
                select_rows(s, "SELECT id FROM items WHERE id = 70;"),
                vec![vec![Value::Int(70)]],
                "backend={backend}"
            );
            s.execute_one("ROLLBACK;").unwrap();
            assert!(
                select_rows(s, "SELECT id FROM items WHERE id = 70;").is_empty(),
                "backend={backend}"
            );
        });
    }

    #[test]
    fn replace_into_pk_unique_multi_conflict_fk_and_select_all_backends() {
        run_on_all_backends("replace", |s, backend| {
            s.execute_one(
                "CREATE TABLE t (id INT PRIMARY KEY, email VARCHAR(32) UNIQUE, val VARCHAR(16));",
            )
            .unwrap();

            // Pure insert -> affected = 1
            let out1 = s
                .execute_one("REPLACE INTO t VALUES (1, 'a@x', 'v1'), (2, 'b@x', 'v2');")
                .unwrap();
            assert_eq!(
                out1,
                QueryOutput::Exec {
                    matched_rows: 2,
                    changed_rows: 2,
                    affected_rows: 2,
                },
                "backend={backend}"
            );

            // Single PK conflict -> affected = 2
            let out2 = s
                .execute_one("REPLACE INTO t VALUES (1, 'a@x', 'v1_new');")
                .unwrap();
            assert_eq!(
                out2,
                QueryOutput::Exec {
                    matched_rows: 2,
                    changed_rows: 2,
                    affected_rows: 2,
                },
                "backend={backend}"
            );

            // Dual conflict: PK=1 (row 1) AND UNIQUE='b@x' (row 2) -> deletes BOTH, inserts 1 -> affected = 3!
            let out3 = s
                .execute_one("REPLACE INTO t VALUES (1, 'b@x', 'merged');")
                .unwrap();
            assert_eq!(
                out3,
                QueryOutput::Exec {
                    matched_rows: 3,
                    changed_rows: 3,
                    affected_rows: 3,
                },
                "backend={backend}"
            );
            assert_eq!(
                select_rows(s, "SELECT id, email, val FROM t ORDER BY id;"),
                vec![vec![
                    Value::Int(1),
                    Value::Text("b@x".into()),
                    Value::Text("merged".into()),
                ]],
                "backend={backend}"
            );

            // REPLACE ... SELECT
            s.execute_one(
                "CREATE TABLE src (id INT PRIMARY KEY, email VARCHAR(32), val VARCHAR(16));",
            )
            .unwrap();
            s.execute_one("INSERT INTO src VALUES (1, 'c@x', 'from_sel'), (3, 'd@x', 'new3');")
                .unwrap();
            let out4 = s
                .execute_one("REPLACE INTO t SELECT id, email, val FROM src ORDER BY id;")
                .unwrap();
            // row 1 replaced (2) + row 3 inserted (1) = 3
            assert_eq!(
                out4,
                QueryOutput::Exec {
                    matched_rows: 3,
                    changed_rows: 3,
                    affected_rows: 3,
                },
                "backend={backend}"
            );

            // Heap table with UNIQUE index
            s.execute_one("CREATE TABLE heap_u (email VARCHAR(32) UNIQUE, v INT);")
                .unwrap();
            s.execute_one("INSERT INTO heap_u VALUES ('x@x', 1);")
                .unwrap();
            let out_h = s
                .execute_one("REPLACE INTO heap_u VALUES ('x@x', 2);")
                .unwrap();
            assert_eq!(
                out_h,
                QueryOutput::Exec {
                    matched_rows: 2,
                    changed_rows: 2,
                    affected_rows: 2,
                },
                "backend={backend}"
            );
            assert_eq!(
                select_rows(s, "SELECT email, v FROM heap_u;"),
                vec![vec![Value::Text("x@x".into()), Value::Int(2)]],
                "backend={backend}"
            );

            // Incoming FK ON DELETE RESTRICT -> 1451 atomically (even when row 1 succeeded before row 2 failed!)
            s.execute_one("CREATE TABLE p_res (id INT PRIMARY KEY, name VARCHAR(16));")
                .unwrap();
            s.execute_one(
                "CREATE TABLE c_res (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES p_res(id) ON DELETE RESTRICT);",
            )
            .unwrap();
            s.execute_one("INSERT INTO p_res VALUES (1, 'p1'), (2, 'p2');")
                .unwrap();
            s.execute_one("INSERT INTO c_res VALUES (10, 2);").unwrap();
            let err_res = s
                .execute_one("REPLACE INTO p_res VALUES (1, 'p1_new'), (2, 'p2_new');")
                .unwrap_err();
            assert_eq!(err_res.errno, 1451, "backend={backend}");
            // Verify atomic rollback of row 1 too!
            assert_eq!(
                select_rows(s, "SELECT id, name FROM p_res ORDER BY id;"),
                vec![
                    vec![Value::Int(1), Value::Text("p1".into())],
                    vec![Value::Int(2), Value::Text("p2".into())],
                ],
                "backend={backend}"
            );

            // Incoming FK ON DELETE CASCADE -> cascades child deletes cleanly!
            s.execute_one("CREATE TABLE p_cas (id INT PRIMARY KEY, name VARCHAR(16));")
                .unwrap();
            s.execute_one(
                "CREATE TABLE c_cas (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES p_cas(id) ON DELETE CASCADE);",
            )
            .unwrap();
            s.execute_one("INSERT INTO p_cas VALUES (1, 'old');")
                .unwrap();
            s.execute_one("INSERT INTO c_cas VALUES (100, 1);").unwrap();
            let out_cas = s
                .execute_one("REPLACE INTO p_cas VALUES (1, 'new');")
                .unwrap();
            assert_eq!(
                out_cas,
                QueryOutput::Exec {
                    matched_rows: 2,
                    changed_rows: 2,
                    affected_rows: 2,
                },
                "backend={backend}"
            );
            assert!(
                select_rows(s, "SELECT id FROM c_cas;").is_empty(),
                "backend={backend}"
            );
            assert_eq!(
                select_rows(s, "SELECT id, name FROM p_cas;"),
                vec![vec![Value::Int(1), Value::Text("new".into())]],
                "backend={backend}"
            );

            // Outgoing FK missing parent -> 1452 atomically, conflicting row NOT lost!
            s.execute_one("INSERT INTO c_cas VALUES (200, 1);").unwrap();
            let err_fk = s
                .execute_one("REPLACE INTO c_cas VALUES (200, 999);")
                .unwrap_err();
            assert_eq!(err_fk.errno, 1452, "backend={backend}");
            assert_eq!(
                select_rows(s, "SELECT id, pid FROM c_cas;"),
                vec![vec![Value::Int(200), Value::Int(1)]],
                "backend={backend}"
            );

            // Explicit transaction: REPLACE + statement-level rollback inside BEGIN keeps prior tx writes intact!
            s.execute_one("BEGIN;").unwrap();
            s.execute_one("REPLACE INTO p_res VALUES (1, 'tx_p1');")
                .unwrap();
            let tx_err = s
                .execute_one("REPLACE INTO p_res VALUES (1, 'tx_p1_again'), (2, 'blocked');")
                .unwrap_err();
            assert_eq!(tx_err.errno, 1451, "backend={backend}");
            assert_eq!(
                select_rows(s, "SELECT name FROM p_res WHERE id = 1;"),
                vec![vec![Value::Text("tx_p1".into())]],
                "backend={backend}"
            );
            s.execute_one("COMMIT;").unwrap();
            assert_eq!(
                select_rows(s, "SELECT name FROM p_res WHERE id = 1;"),
                vec![vec![Value::Text("tx_p1".into())]],
                "backend={backend}"
            );
        });
    }

    #[test]
    fn update_delete_order_by_limit_and_pk_shift_all_backends() {
        run_on_all_backends("dml_order_limit", |s, backend| {
            s.execute_one("CREATE TABLE seq (id INT PRIMARY KEY, u INT UNIQUE, score INT);")
                .unwrap();
            s.execute_one("INSERT INTO seq VALUES (1, 10, NULL), (2, 20, 200), (3, 30, 100);")
                .unwrap();

            // UPDATE PK shift ORDER BY id DESC -> succeeds!
            let out_desc = s
                .execute_one("UPDATE seq SET id = id + 1 ORDER BY id DESC;")
                .unwrap();
            assert_eq!(
                out_desc,
                QueryOutput::Exec {
                    matched_rows: 3,
                    changed_rows: 3,
                    affected_rows: 3,
                },
                "backend={backend}"
            );
            assert_eq!(
                select_rows(s, "SELECT id, u FROM seq ORDER BY id;"),
                vec![
                    vec![Value::Int(2), Value::Int(10)],
                    vec![Value::Int(3), Value::Int(20)],
                    vec![Value::Int(4), Value::Int(30)],
                ],
                "backend={backend}"
            );

            // UPDATE PK shift ORDER BY id ASC -> fails 1062 and rolls back atomically!
            let err_asc = s
                .execute_one("UPDATE seq SET id = id + 1 ORDER BY id ASC;")
                .unwrap_err();
            assert_eq!(err_asc.errno, 1062, "backend={backend}");
            assert_eq!(
                select_rows(s, "SELECT id FROM seq ORDER BY id;"),
                vec![
                    vec![Value::Int(2)],
                    vec![Value::Int(3)],
                    vec![Value::Int(4)],
                ],
                "backend={backend}"
            );

            // UNIQUE index shift ORDER BY u DESC succeeds, ASC fails 1062 atomically!
            s.execute_one("UPDATE seq SET u = u + 10 ORDER BY u DESC;")
                .unwrap();
            assert_eq!(
                select_rows(s, "SELECT u FROM seq ORDER BY u;"),
                vec![
                    vec![Value::Int(20)],
                    vec![Value::Int(30)],
                    vec![Value::Int(40)],
                ],
                "backend={backend}"
            );
            assert_eq!(
                s.execute_one("UPDATE seq SET u = u + 10 ORDER BY u ASC;")
                    .unwrap_err()
                    .errno,
                1062,
                "backend={backend}"
            );

            // UPDATE ORDER BY ... LIMIT 2 shifts only top 2 rows
            s.execute_one("UPDATE seq SET id = id + 10 ORDER BY id DESC LIMIT 2;")
                .unwrap();
            assert_eq!(
                select_rows(s, "SELECT id FROM seq ORDER BY id;"),
                vec![
                    vec![Value::Int(2)],
                    vec![Value::Int(13)],
                    vec![Value::Int(14)],
                ],
                "backend={backend}"
            );

            // LIMIT 0 (including point-PK WHERE) validates expressions and mutates 0 rows
            let out_z = s
                .execute_one("UPDATE seq SET score = 999 WHERE id = 2 LIMIT 0;")
                .unwrap();
            assert_eq!(
                out_z,
                QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                },
                "backend={backend}"
            );
            assert_eq!(
                select_rows(s, "SELECT score FROM seq WHERE id = 2;"),
                vec![vec![Value::Null]],
                "backend={backend}"
            );
            assert_eq!(
                s.execute_one("UPDATE seq SET score = 1 ORDER BY no_such_col LIMIT 0;")
                    .unwrap_err()
                    .errno,
                1054,
                "backend={backend}"
            );
            assert_eq!(
                s.execute_one("DELETE FROM seq ORDER BY no_such_col LIMIT 0;")
                    .unwrap_err()
                    .errno,
                1054,
                "backend={backend}"
            );
            // Window function rejected in UPDATE / DELETE ORDER BY (3593)
            assert_eq!(
                s.execute_one("UPDATE seq SET score = 1 ORDER BY ROW_NUMBER() OVER () LIMIT 1;")
                    .unwrap_err()
                    .errno,
                3593,
                "backend={backend}"
            );
            assert_eq!(
                s.execute_one("DELETE FROM seq ORDER BY ROW_NUMBER() OVER () LIMIT 1;")
                    .unwrap_err()
                    .errno,
                3593,
                "backend={backend}"
            );

            // Prepared statement validation catches unknown ORDER BY column in UPDATE & DELETE
            assert_eq!(
                s.prepare_statement("UPDATE seq SET score = ? ORDER BY bad_col LIMIT 1;")
                    .unwrap_err()
                    .errno,
                1054,
                "backend={backend}"
            );
            assert_eq!(
                s.prepare_statement("DELETE FROM seq ORDER BY bad_col LIMIT 1;")
                    .unwrap_err()
                    .errno,
                1054,
                "backend={backend}"
            );

            // DELETE ORDER BY score ASC LIMIT 1 -> deletes NULL row (id=2) first!
            let del1 = s
                .execute_one("DELETE FROM seq ORDER BY score ASC LIMIT 1;")
                .unwrap();
            assert_eq!(
                del1,
                QueryOutput::Exec {
                    matched_rows: 1,
                    changed_rows: 1,
                    affected_rows: 1,
                },
                "backend={backend}"
            );
            assert_eq!(
                select_rows(s, "SELECT id, score FROM seq ORDER BY id;"),
                vec![
                    vec![Value::Int(13), Value::Int(200)],
                    vec![Value::Int(14), Value::Int(100)],
                ],
                "backend={backend}"
            );

            // DELETE ORDER BY score DESC LIMIT 1 -> deletes id=13 (score=200)!
            s.execute_one("DELETE FROM seq ORDER BY score DESC LIMIT 1;")
                .unwrap();
            assert_eq!(
                select_rows(s, "SELECT id, score FROM seq;"),
                vec![vec![Value::Int(14), Value::Int(100)]],
                "backend={backend}"
            );

            // DELETE LIMIT 0 leaves remaining row intact
            let del0 = s.execute_one("DELETE FROM seq LIMIT 0;").unwrap();
            assert_eq!(
                del0,
                QueryOutput::Exec {
                    matched_rows: 0,
                    changed_rows: 0,
                    affected_rows: 0,
                },
                "backend={backend}"
            );
            assert_eq!(
                select_rows(s, "SELECT id FROM seq;").len(),
                1,
                "backend={backend}"
            );
        });
    }

    #[test]
    fn replace_requires_insert_and_delete_privileges() {
        let sc = SharedCatalog::new();
        let accounts = AccountStore::new_in_memory("root", "pw").unwrap();

        let root_cfg = SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("root".to_owned()),
            ..SessionConfig::default()
        };
        let mut root =
            Session::with_shared_catalog(root_cfg, sc.clone()).with_account_store(accounts.clone());
        root.execute_one("CREATE TABLE t (id INT PRIMARY KEY, v INT);")
            .unwrap();
        root.execute_one("CREATE USER 'writer'@'%' IDENTIFIED BY 'pw';")
            .unwrap();
        root.execute_one("GRANT INSERT, SELECT ON app.t TO 'writer'@'%';")
            .unwrap();

        let user_cfg = SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("writer".to_owned()),
            ..SessionConfig::default()
        };
        let mut writer = Session::with_shared_catalog(user_cfg, sc).with_account_store(accounts);

        // INSERT IGNORE works with only INSERT privilege
        writer
            .execute_one("INSERT IGNORE INTO t VALUES (1, 10), (1, 20);")
            .unwrap();
        // REPLACE fails without DELETE privilege (1142)
        let err = writer
            .execute_one("REPLACE INTO t VALUES (1, 30);")
            .unwrap_err();
        assert_eq!(err.errno, 1142);

        // Grant DELETE -> REPLACE now succeeds!
        root.execute_one("GRANT DELETE ON app.t TO 'writer'@'%';")
            .unwrap();
        let out = writer
            .execute_one("REPLACE INTO t VALUES (1, 30);")
            .unwrap();
        assert_eq!(
            out,
            QueryOutput::Exec {
                matched_rows: 2,
                changed_rows: 2,
                affected_rows: 2,
            }
        );
    }
}
