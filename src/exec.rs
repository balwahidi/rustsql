use std::borrow::Cow;
use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
// Stage 7:
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::Instant;

use crate::ast::{
    AggFunc, BinaryOp, CastType, CteDef, Expr, ExprKind, Ident, IntervalUnit, JoinClause, JoinType,
    OrderByItem, QueryBody, SelectProjectionItem, SelectStmt, SetOpQuery, SortDirection, TableRef,
    TableSource, WindowFrame, WindowFrameBound, WindowFrameUnit, WindowFunc,
};
use crate::catalog::{
    ColumnDef, DEFAULT_DATABASE, IndexDef, Table, TableSchema, ViewDef, encode_storage_table_key,
    resolve_database_in_set, resolve_table_key_ci_in_map,
};
use crate::error::{ErrorCategory, Span, SqlError};
use crate::json::{
    JsonKey, JsonModifyMode, JsonValue, json_compare, json_compare_str, json_contains,
    json_extract, json_modify, json_node_keys, json_node_length, json_remove, parse_json,
    parse_json_path, require_single_target_path,
};
use crate::lexer::{Lexer, TokenKind};
use crate::parser::{MAX_STORED_SQL_BYTES, parse_expr_standalone, parse_query_body_standalone};
use crate::regex::{RegexFlags, regex_is_match};
use crate::session::{SERVER_VERSION, SERVER_VERSION_COMMENT, SessionConfig};
use crate::storage::format::{
    INDEX_NON_NULL_PREFIX, INDEX_NULL_PREFIX, MAX_KEY_BYTES, RowColFilter, decode_u64_key,
    encode_f64_key, encode_i32_key, encode_i64_key, encode_index_col, next_prefix_key,
};
use crate::storage::mvcc::{MvccVersionStore, RowMutation, TxWriteBuffer, VersionLookup};
use crate::storage::tx::TxOverlay;
use crate::storage::{
    PersistentStore, PkRowChunk, ResolvedPkLookup, ResolvedSecLookup, TableLayoutMode,
    WireTextRowBatch, build_secondary_index_key, encode_raw_pk, encode_raw_pk_val,
};
use crate::types::{
    ColumnMeta, ColumnType, DecimalVal, MAX_DECIMAL_PRECISION, MAX_DECIMAL_SCALE, MICROS_PER_DAY,
    MICROS_PER_SEC, QueryOutput, TriBool, Value, datetime_to_ymdhms_us, days_in_month, days_to_ymd,
    format_date, format_datetime, normalize_f64, parse_date_str, parse_datetime_str, pow10_i128,
    sql_cmp_values, ymd_to_days, ymdhms_us_to_datetime,
};

/// Read-only execution context carrying session flags and session-scoped user variables.
#[derive(Debug, Clone, Copy)]
pub struct EvalCtx<'a> {
    pub config: &'a SessionConfig,
    pub autocommit: bool,
    // Stage 7: cooperative query cancellation and execution deadline.
    pub cancel_flag: Option<&'a AtomicBool>,
    pub deadline: Option<Instant>,
    pub last_insert_id: u64,
    pub now_utc_us: i64,
    pub active_views: &'a [String],
    pub string_wire_params: &'a [bool],
    // Block B6: session-scoped `@var` map (keys normalized to lowercase).
    pub user_vars: Option<&'a RefCell<HashMap<String, Value>>>,
    /// Optional target database of the active single-table DML statement (for `db.table.col`).
    pub dml_target_db: Option<&'a str>,
    /// Live session database override for `DATABASE()` / `SCHEMA()` during prepared statement
    /// execution (when `config.database` is temporarily switched to the prepare-time database).
    pub live_database: Option<Option<&'a str>>,
}

impl EvalCtx<'_> {
    // Stage 7:
    #[inline]
    pub fn check_cancelled(&self) -> Result<(), SqlError> {
        if let Some(flag) = self.cancel_flag
            && flag.load(AtomicOrdering::Relaxed)
        {
            return Err(SqlError::query_interrupted());
        }
        if let Some(deadline) = self.deadline
            && Instant::now() >= deadline
        {
            return Err(SqlError::query_interrupted());
        }
        Ok(())
    }

    pub fn get_user_var(&self, name: &str) -> Value {
        let Some(vars) = self.user_vars else {
            return Value::Null;
        };
        let key = name.to_ascii_lowercase();
        vars.borrow().get(&key).cloned().unwrap_or(Value::Null)
    }

    pub fn set_user_var(&self, name: &str, val: Value) {
        if let Some(vars) = self.user_vars {
            vars.borrow_mut().insert(name.to_ascii_lowercase(), val);
        }
    }
}

/// Optional Stage 6 MVCC snapshot & transaction write-buffer overlay for `QueryStore` reads.
#[derive(Clone, Copy)]
pub struct SnapshotReadCtx<'a> {
    pub mvcc: &'a MvccVersionStore,
    pub snap_seq: u64,
    pub write_buf: Option<&'a TxWriteBuffer>,
}

/// Unified table access facade across persistent (committed or in-memory) catalogs.
pub enum QueryStore<'a> {
    Persistent {
        store: &'a mut PersistentStore,
        overlay: Option<&'a TxOverlay>,
        snapshot: Option<SnapshotReadCtx<'a>>,
        virtual_tables: Option<&'a BTreeMap<String, Table>>,
    },
    InMemory {
        tables: &'a BTreeMap<String, Table>,
        views: Option<&'a BTreeMap<String, ViewDef>>,
        databases: &'a BTreeSet<String>,
        default_db: Option<&'a str>,
        snapshot: Option<SnapshotReadCtx<'a>>,
        virtual_tables: Option<&'a BTreeMap<String, Table>>,
    },
}

/// Table metadata snapshot retrieved during query binding/planning.
#[derive(Debug, Clone)]
pub struct TablePlanInfo {
    pub schema: TableSchema,
    pub layout_mode: TableLayoutMode,
    pub has_pk_map: bool,
}

#[inline]
fn row_matches_col_filter(row: &[Value], filter: Option<RowColFilter>) -> bool {
    match filter {
        None => true,
        Some(RowColFilter::IsNull(c)) => matches!(row.get(c), Some(Value::Null)),
        Some(RowColFilter::IsNotNull(c)) => !matches!(row.get(c), None | Some(Value::Null)),
    }
}

enum RawPkBytes<'a> {
    Stack([u8; 8], usize),
    Slice(&'a [u8]),
}

impl RawPkBytes<'_> {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Stack(buf, len) => &buf[..*len],
            Self::Slice(s) => s,
        }
    }
}

#[inline]
fn encode_raw_pk_zero_alloc<'a>(col_type: ColumnType, val: &'a Value) -> Option<RawPkBytes<'a>> {
    match (col_type, val) {
        (ColumnType::Int, Value::Int(k)) => {
            let b = encode_i32_key(*k);
            Some(RawPkBytes::Stack([b[0], b[1], b[2], b[3], 0, 0, 0, 0], 4))
        }
        (ColumnType::Int, Value::BigInt(k)) => {
            let k32 = i32::try_from(*k).ok()?;
            let b = encode_i32_key(k32);
            Some(RawPkBytes::Stack([b[0], b[1], b[2], b[3], 0, 0, 0, 0], 4))
        }
        (ColumnType::BigInt, Value::BigInt(k)) => Some(RawPkBytes::Stack(encode_i64_key(*k), 8)),
        (ColumnType::BigInt, Value::Int(k)) => {
            Some(RawPkBytes::Stack(encode_i64_key(i64::from(*k)), 8))
        }
        (ColumnType::Double, Value::Float(k)) => Some(RawPkBytes::Stack(encode_f64_key(*k), 8)),
        (ColumnType::Varchar(_), Value::Text(s)) if s.len() <= MAX_KEY_BYTES => {
            Some(RawPkBytes::Slice(s.as_bytes()))
        }
        (ColumnType::VarBinary(_) | ColumnType::Binary(_), Value::Bytes(b))
            if b.len() <= MAX_KEY_BYTES =>
        {
            Some(RawPkBytes::Slice(b.as_ref()))
        }
        _ => None,
    }
}

#[inline]
fn same_pk_type_family(a: ColumnType, b: ColumnType) -> bool {
    matches!(
        (a, b),
        (
            ColumnType::Int | ColumnType::BigInt,
            ColumnType::Int | ColumnType::BigInt
        ) | (ColumnType::Double, ColumnType::Double)
            | (ColumnType::Varchar(_), ColumnType::Varchar(_))
            | (
                ColumnType::VarBinary(_) | ColumnType::Binary(_),
                ColumnType::VarBinary(_) | ColumnType::Binary(_),
            )
    )
}

#[inline]
fn encode_sec_prefix_val(out: &mut Vec<u8>, col_type: ColumnType, val: &Value) -> bool {
    out.clear();
    match (col_type, val) {
        (_, Value::Null) => false,
        (ColumnType::TinyInt, Value::TinyInt(v)) => {
            encode_index_col(out, ColumnType::TinyInt, &Value::TinyInt(*v)).is_ok()
        }
        (ColumnType::TinyInt, Value::Int(v)) => i8::try_from(*v).ok().is_some_and(|v8| {
            encode_index_col(out, ColumnType::TinyInt, &Value::TinyInt(v8)).is_ok()
        }),
        (ColumnType::TinyInt, Value::BigInt(v)) => i8::try_from(*v).ok().is_some_and(|v8| {
            encode_index_col(out, ColumnType::TinyInt, &Value::TinyInt(v8)).is_ok()
        }),
        (ColumnType::Int, Value::TinyInt(v)) => {
            encode_index_col(out, ColumnType::Int, &Value::Int(i32::from(*v))).is_ok()
        }
        (ColumnType::Int, Value::Int(v)) => {
            encode_index_col(out, ColumnType::Int, &Value::Int(*v)).is_ok()
        }
        (ColumnType::Int, Value::BigInt(v)) => i32::try_from(*v)
            .ok()
            .is_some_and(|v32| encode_index_col(out, ColumnType::Int, &Value::Int(v32)).is_ok()),
        (ColumnType::BigInt, Value::TinyInt(v)) => {
            encode_index_col(out, ColumnType::BigInt, &Value::BigInt(i64::from(*v))).is_ok()
        }
        (ColumnType::BigInt, Value::BigInt(v)) => {
            encode_index_col(out, ColumnType::BigInt, &Value::BigInt(*v)).is_ok()
        }
        (ColumnType::BigInt, Value::Int(v)) => {
            encode_index_col(out, ColumnType::BigInt, &Value::BigInt(i64::from(*v))).is_ok()
        }
        (ColumnType::Double, Value::Float(v)) => {
            encode_index_col(out, ColumnType::Double, &Value::Float(*v)).is_ok()
        }
        (ColumnType::Decimal { precision, scale }, Value::Decimal(d)) => d
            .rescale(precision, scale)
            .ok()
            .filter(|r| r.cmp_numeric(*d) == Ordering::Equal)
            .is_some_and(|r| encode_index_col(out, col_type, &Value::Decimal(r)).is_ok()),
        (ColumnType::Date, Value::Date(_))
        | (ColumnType::DateTime | ColumnType::Timestamp, Value::DateTime(_))
        | (ColumnType::Varchar(_) | ColumnType::Text, Value::Text(_))
        | (ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob, Value::Bytes(_)) => {
            encode_index_col(out, col_type, val).is_ok()
        }
        _ => false,
    }
}

fn needed_cols_to_mask(cols: &HashSet<usize>, total_cols: usize) -> Option<u64> {
    if total_cols > 64 {
        return None;
    }
    let mut mask = 0u64;
    for &c in cols {
        if c < 64 {
            mask |= 1u64 << c;
        }
    }
    Some(mask)
}

fn extract_raw_col_filter(terms: &mut Vec<&Expr<'_>>, scope: &QueryScope) -> Option<RowColFilter> {
    for idx in 0..terms.len() {
        if let ExprKind::IsNull { expr, negated } = &terms[idx].kind
            && let ExprKind::Column {
                schema,
                table,
                column,
            } = &expr.kind
            && let Ok((0, local_idx, _)) =
                scope.resolve_column(schema.as_deref(), table.as_ref(), column, "where clause")
        {
            terms.remove(idx);
            return Some(if *negated {
                RowColFilter::IsNotNull(local_idx)
            } else {
                RowColFilter::IsNull(local_idx)
            });
        }
    }
    None
}

fn key_in_bounds(
    key: &[u8],
    start: Option<&[u8]>,
    start_inc: bool,
    end: Option<&[u8]>,
    end_inc: bool,
) -> bool {
    if let Some(s) = start {
        match key.cmp(s) {
            Ordering::Less => return false,
            Ordering::Equal if !start_inc => return false,
            _ => {}
        }
    }
    if let Some(e) = end {
        match key.cmp(e) {
            Ordering::Greater => return false,
            Ordering::Equal if !end_inc => return false,
            _ => {}
        }
    }
    true
}

impl<'a> QueryStore<'a> {
    /// Resolves `req_db` (case-insensitively) to its canonical database name in this store.
    fn resolve_database_name(&self, req_db: &str) -> Option<String> {
        match self {
            Self::Persistent { store, overlay, .. } => {
                resolve_database_in_set(store.databases_in_tx(*overlay), req_db).map(str::to_owned)
            }
            Self::InMemory { databases, .. } => {
                resolve_database_in_set(databases, req_db).map(str::to_owned)
            }
        }
    }

    /// Resolves `(canonical_db, table)` into its internal storage key if the table exists.
    fn resolve_table_key(&self, canonical_db: &str, table: &str) -> Option<String> {
        match self {
            Self::Persistent { store, overlay, .. } => {
                let eff_def = store.effective_default_db_in_tx(*overlay);
                let key = encode_storage_table_key(canonical_db, table, eff_def);
                store.get_entry_in_tx(*overlay, &key).map(|_| key)
            }
            Self::InMemory {
                tables, default_db, ..
            } => {
                let eff_def = default_db.unwrap_or(DEFAULT_DATABASE);
                let key = encode_storage_table_key(canonical_db, table, eff_def);
                tables.contains_key(&key).then_some(key)
            }
        }
    }

    /// Looks up a synthesized `INFORMATION_SCHEMA` virtual table case-insensitively.
    fn get_virtual_table(&self, name: &str) -> Option<&'a Table> {
        let vt = match self {
            Self::Persistent { virtual_tables, .. } | Self::InMemory { virtual_tables, .. } => {
                (*virtual_tables)?
            }
        };
        if let Some(tbl) = vt.get(name) {
            return Some(tbl);
        }
        let upper = name.to_ascii_uppercase();
        if let Some(tbl) = vt.get(&upper) {
            return Some(tbl);
        }
        vt.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    /// Zero-clone check returning `(table_id, has_local_writes, has_hist_changes, snap)` when a
    /// snapshot context is active. Avoids cloning `TableSchema` on the steady-state clean read path.
    fn snapshot_change_flags(
        &self,
        name: &str,
    ) -> Result<Option<(u32, bool, bool, SnapshotReadCtx<'a>)>, SqlError> {
        let (table_id, snap) = match self {
            Self::Persistent {
                store,
                overlay,
                snapshot: Some(snap),
                ..
            } => {
                let e = store
                    .get_entry_in_tx(*overlay, name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                (e.table_id, *snap)
            }
            Self::InMemory {
                tables,
                snapshot: Some(snap),
                ..
            } => {
                let t = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                (t.table_id, *snap)
            }
            _ => return Ok(None),
        };
        let has_local = snap
            .write_buf
            .is_some_and(|wb| wb.has_table_writes(table_id));
        let has_hist = snap.mvcc.table_has_changes_after(table_id, snap.snap_seq);
        Ok(Some((table_id, has_local, has_hist, snap)))
    }

    fn snapshot_table_meta(
        &self,
        name: &str,
    ) -> Result<Option<(u32, TableSchema, TableLayoutMode, SnapshotReadCtx<'a>)>, SqlError> {
        match self {
            Self::Persistent {
                store,
                overlay,
                snapshot: Some(snap),
                ..
            } => {
                let e = store
                    .get_entry_in_tx(*overlay, name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                Ok(Some((e.table_id, e.schema.clone(), e.layout_mode, *snap)))
            }
            Self::InMemory {
                tables,
                snapshot: Some(snap),
                ..
            } => {
                let t = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                Ok(Some((t.table_id, t.schema.clone(), t.layout_mode, *snap)))
            }
            _ => Ok(None),
        }
    }

    /// Resolves a fast zero-clone persistent PK lookup handle when the table has no active MVCC
    /// delta or local uncommitted writes. Returns `None` when the general `pk_get` path is needed.
    fn resolve_fast_pk_lookup(&self, name: &str) -> Result<Option<ResolvedPkLookup>, SqlError> {
        let Self::Persistent {
            store,
            overlay,
            snapshot,
            ..
        } = self
        else {
            return Ok(None);
        };
        let roots = store
            .resolve_pk_lookup(*overlay, name)
            .map_err(SqlError::from)?;
        if let Some(snap) = snapshot {
            let has_local = snap
                .write_buf
                .is_some_and(|wb| wb.has_table_writes(roots.table_id));
            if has_local
                || snap
                    .mvcc
                    .table_has_changes_after(roots.table_id, snap.snap_seq)
            {
                return Ok(None);
            }
        }
        Ok(Some(roots))
    }

    fn pk_get_by_roots_projected(
        &mut self,
        roots: ResolvedPkLookup,
        columns: &[ColumnDef],
        raw_pk: &[u8],
        needed_mask: Option<u64>,
    ) -> Result<Option<Vec<Value>>, SqlError> {
        let Self::Persistent { store, overlay, .. } = self else {
            unreachable!("ResolvedPkLookup is only created for Persistent QueryStore");
        };
        store
            .get_row_projected_by_roots(*overlay, roots, columns, raw_pk, needed_mask)
            .map_err(SqlError::from)
    }

    /// Resolves a fast zero-clone persistent secondary-index lookup handle when the table has no
    /// active MVCC delta or local uncommitted writes.
    fn resolve_fast_sec_lookup(
        &self,
        name: &str,
        idx_pos: usize,
    ) -> Result<Option<ResolvedSecLookup>, SqlError> {
        let Self::Persistent {
            store,
            overlay,
            snapshot,
            ..
        } = self
        else {
            return Ok(None);
        };
        let roots = store
            .resolve_sec_lookup(*overlay, name, idx_pos)
            .map_err(SqlError::from)?;
        if let Some(snap) = snapshot {
            let has_local = snap
                .write_buf
                .is_some_and(|wb| wb.has_table_writes(roots.table_id));
            if has_local
                || snap
                    .mvcc
                    .table_has_changes_after(roots.table_id, snap.snap_seq)
            {
                return Ok(None);
            }
        }
        Ok(Some(roots))
    }

    fn pk_exists_by_roots(
        &mut self,
        roots: ResolvedPkLookup,
        raw_pk: &[u8],
    ) -> Result<bool, SqlError> {
        let Self::Persistent { store, overlay, .. } = self else {
            unreachable!("ResolvedPkLookup is only created for Persistent QueryStore");
        };
        store
            .pk_exists_by_roots(*overlay, roots, raw_pk)
            .map_err(SqlError::from)
    }

    fn sec_prefix_exists_by_root(
        &mut self,
        roots: ResolvedSecLookup,
        prefix: &[u8],
    ) -> Result<bool, SqlError> {
        let Self::Persistent { store, overlay, .. } = self else {
            unreachable!("ResolvedSecLookup is only created for Persistent QueryStore");
        };
        store
            .secondary_prefix_exists_by_root(*overlay, roots, prefix)
            .map_err(SqlError::from)
    }

    fn can_fast_chunk_pk(&self, name: &str) -> Result<bool, SqlError> {
        if !matches!(self, Self::Persistent { .. }) {
            return Ok(false);
        }
        if let Some((_, has_local, has_hist, _)) = self.snapshot_change_flags(name)?
            && (has_local || has_hist)
        {
            return Ok(false);
        }
        Ok(true)
    }

    fn pk_chunk_projected(
        &mut self,
        name: &str,
        after_raw_pk: Option<&[u8]>,
        needed_mask: Option<u64>,
        filter: Option<RowColFilter>,
        chunk_limit: usize,
    ) -> Result<PkRowChunk, SqlError> {
        let Self::Persistent { store, overlay, .. } = self else {
            unreachable!("pk_chunk_projected is only called when can_fast_chunk_pk is true");
        };
        store
            .scan_pk_chunk_projected_in_tx(
                *overlay,
                name,
                after_raw_pk,
                needed_mask,
                filter,
                chunk_limit,
            )
            .map_err(SqlError::from)
    }

    pub fn get_view(&self, name: &str) -> Option<ViewDef> {
        let def_db = match self {
            Self::Persistent { store, overlay, .. } => {
                store.effective_default_db_in_tx(*overlay).to_owned()
            }
            Self::InMemory { default_db, .. } => default_db.unwrap_or(DEFAULT_DATABASE).to_owned(),
        };
        self.get_view_in_db(&def_db, name)
    }

    pub fn get_view_in_db(&self, db: &str, name: &str) -> Option<ViewDef> {
        match self {
            Self::Persistent { store, overlay, .. } => {
                store.get_view_in_db_in_tx(*overlay, db, name).cloned()
            }
            Self::InMemory {
                views, default_db, ..
            } => {
                let vs = (*views)?;
                let eff = default_db.unwrap_or(DEFAULT_DATABASE);
                let key = resolve_table_key_ci_in_map(vs, db, name, eff)?;
                vs.get(key).cloned()
            }
        }
    }

    pub fn get_table_info(&self, name: &str) -> Option<TablePlanInfo> {
        match self {
            Self::Persistent { store, overlay, .. } => {
                let entry = store.get_entry_in_tx(*overlay, name)?;
                Some(TablePlanInfo {
                    schema: entry.schema.clone(),
                    layout_mode: entry.layout_mode,
                    has_pk_map: entry.pk_index_root_page != crate::storage::format::INVALID_PAGE_ID,
                })
            }
            Self::InMemory { tables, .. } => {
                let tbl = tables.get(name)?;
                Some(TablePlanInfo {
                    schema: tbl.schema.clone(),
                    layout_mode: tbl.layout_mode,
                    has_pk_map: tbl.pk_map.is_some(),
                })
            }
        }
    }

    pub fn table_row_count(&mut self, name: &str) -> Result<u64, SqlError> {
        match self {
            Self::Persistent { store, overlay, .. } => store
                .table_entry_count_in_tx(*overlay, name)
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                Ok(tables.get(name).map_or(0, |t| t.row_count() as u64))
            }
        }
    }

    pub fn pk_get(&mut self, name: &str, raw_pk: &[u8]) -> Result<Option<Vec<Value>>, SqlError> {
        self.pk_get_projected(name, raw_pk, None)
    }

    pub fn pk_get_projected(
        &mut self,
        name: &str,
        raw_pk: &[u8],
        needed_mask: Option<u64>,
    ) -> Result<Option<Vec<Value>>, SqlError> {
        if let Some((table_id, has_local, has_hist, snap)) = self.snapshot_change_flags(name)? {
            if has_local
                && let Some(wb) = snap.write_buf
                && let Some(m) = wb.get_mutation(table_id, raw_pk)
            {
                return Ok(match m {
                    RowMutation::Upsert { row, .. } => Some(row.clone()),
                    RowMutation::Delete => None,
                });
            }
            if has_hist
                && let VersionLookup::Historical(opt) =
                    snap.mvcc.resolve_version(table_id, raw_pk, snap.snap_seq)
            {
                return Ok(opt);
            }
        }
        match self {
            Self::Persistent { store, overlay, .. } => store
                .get_row_projected_in_tx(*overlay, name, raw_pk, needed_mask)
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                Ok(tables.get(name).and_then(|t| t.get_by_pk(raw_pk)).cloned())
            }
        }
    }

    pub fn pk_range(
        &mut self,
        name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        self.pk_range_limit(name, start, start_inc, end, end_inc, covering_only, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn pk_range_merged(
        &mut self,
        name: &str,
        table_id: u32,
        snap: SnapshotReadCtx<'_>,
        has_local: bool,
        has_hist: bool,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Result<BTreeMap<Vec<u8>, Vec<Value>>, SqlError> {
        let base_rows = match self {
            Self::Persistent { store, .. } => store
                .scan_committed_pk_range_keyed(name, start, start_inc, end, end_inc)
                .map_err(SqlError::from)?,
            Self::InMemory { tables, .. } => {
                let tbl = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                tbl.scan_pk_range_keyed(start, start_inc, end, end_inc)
            }
        };
        let mut map: BTreeMap<Vec<u8>, Vec<Value>> = base_rows.into_iter().collect();
        if has_hist {
            for (k, opt_row) in snap.mvcc.historical_table_delta(table_id, snap.snap_seq) {
                if key_in_bounds(&k, start, start_inc, end, end_inc) {
                    match opt_row {
                        Some(r) => {
                            map.insert(k, r);
                        }
                        None => {
                            map.remove(&k);
                        }
                    }
                }
            }
        }
        if has_local
            && let Some(wb) = snap.write_buf
            && let Some(muts) = wb.table_mutations(table_id)
        {
            for (k, m) in muts {
                if key_in_bounds(k, start, start_inc, end, end_inc) {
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
        }
        Ok(map)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pk_range_limit(
        &mut self,
        name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
        limit: Option<usize>,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        self.pk_range_projected(
            name,
            start,
            start_inc,
            end,
            end_inc,
            covering_only,
            None,
            None,
            limit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn pk_range_projected(
        &mut self,
        name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
        needed_mask: Option<u64>,
        filter: Option<RowColFilter>,
        limit: Option<usize>,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        if let Some((table_id, has_local, has_hist, snap)) = self.snapshot_change_flags(name)?
            && (has_local || has_hist)
        {
            let map = self.pk_range_merged(
                name, table_id, snap, has_local, has_hist, start, start_inc, end, end_inc,
            )?;
            let mut rows: Vec<Vec<Value>> = map
                .into_values()
                .filter(|row| row_matches_col_filter(row, filter))
                .collect();
            if let Some(lim) = limit {
                rows.truncate(lim);
            }
            return Ok(rows);
        }
        match self {
            Self::Persistent { store, overlay, .. } => store
                .scan_pk_range_projected_in_tx(
                    *overlay,
                    name,
                    start,
                    start_inc,
                    end,
                    end_inc,
                    covering_only,
                    needed_mask,
                    filter,
                    limit,
                )
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                let tbl = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                let mut rows: Vec<Vec<Value>> = tbl
                    .scan_pk_range(
                        start,
                        start_inc,
                        end,
                        end_inc,
                        covering_only && filter.is_none(),
                    )
                    .map_err(SqlError::from)?
                    .into_iter()
                    .filter(|row| row_matches_col_filter(row, filter))
                    .collect();
                if let Some(lim) = limit {
                    rows.truncate(lim);
                }
                Ok(rows)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sec_range(
        &mut self,
        name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        self.sec_range_limit(
            name,
            idx_pos,
            start,
            start_inc,
            end,
            end_inc,
            covering_only,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sec_range_merged(
        &mut self,
        name: &str,
        table_id: u32,
        schema: &TableSchema,
        layout_mode: TableLayoutMode,
        snap: SnapshotReadCtx<'_>,
        has_local: bool,
        has_hist: bool,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        let base_rows = match self {
            Self::Persistent { store, .. } => store
                .scan_committed_secondary_keyed(name, idx_pos, start, start_inc, end, end_inc)
                .map_err(SqlError::from)?,
            Self::InMemory { tables, .. } => {
                let tbl = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                tbl.scan_secondary_keyed(idx_pos, start, start_inc, end, end_inc)
                    .map_err(SqlError::from)?
            }
        };

        let mut candidates: BTreeMap<Vec<u8>, Vec<Value>> = BTreeMap::new();
        // Source A: committed secondary index scan resolved through write_buf & MVCC snapshot.
        for (ck, committed_row) in base_rows {
            if has_local
                && let Some(wb) = snap.write_buf
                && let Some(m) = wb.get_mutation(table_id, &ck)
            {
                if let RowMutation::Upsert { row, .. } = m {
                    candidates.insert(ck, row.clone());
                }
                continue;
            }
            if has_hist {
                match snap.mvcc.resolve_version(table_id, &ck, snap.snap_seq) {
                    VersionLookup::Historical(Some(r)) => {
                        candidates.insert(ck, r);
                    }
                    VersionLookup::Historical(None) => {}
                    VersionLookup::UseCurrent => {
                        candidates.insert(ck, committed_row);
                    }
                }
            } else {
                candidates.insert(ck, committed_row);
            }
        }

        // Source B: historical rows whose indexed column was modified/deleted after `snap_seq`.
        if has_hist {
            for (ck, opt_row) in snap.mvcc.historical_table_delta(table_id, snap.snap_seq) {
                if has_local
                    && snap
                        .write_buf
                        .is_some_and(|wb| wb.get_mutation(table_id, &ck).is_some())
                {
                    continue;
                }
                if let Some(old_row) = opt_row {
                    candidates.insert(ck, old_row);
                }
            }
        }

        // Source C: transaction's own uncommitted local mutations.
        if has_local
            && let Some(wb) = snap.write_buf
            && let Some(muts) = wb.table_mutations(table_id)
        {
            for (ck, m) in muts {
                match m {
                    RowMutation::Upsert { row, .. } => {
                        candidates.insert(ck.clone(), row.clone());
                    }
                    RowMutation::Delete => {
                        candidates.remove(ck);
                    }
                }
            }
        }

        // Filter candidates by exact secondary index key bounds and restore secondary-index order!
        let idx_cols = &schema.indexes[idx_pos].columns;
        let mut matched: Vec<(Vec<u8>, Vec<u8>, Vec<Value>)> = Vec::with_capacity(candidates.len());
        for (ck, row) in candidates {
            let row_id = if layout_mode == TableLayoutMode::RowId {
                if ck.len() == 8 {
                    Some(decode_u64_key(&ck).unwrap_or(0))
                } else {
                    Some(0)
                }
            } else {
                None
            };
            let (sec_key, _, _) =
                build_secondary_index_key(layout_mode, schema, idx_cols, &row, row_id)
                    .map_err(SqlError::from)?;
            if key_in_bounds(&sec_key, start, start_inc, end, end_inc) {
                matched.push((sec_key, ck, row));
            }
        }
        matched.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(matched.into_iter().map(|(_, _, row)| row).collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sec_range_limit(
        &mut self,
        name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
        limit: Option<usize>,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        self.sec_range_projected(
            name,
            idx_pos,
            start,
            start_inc,
            end,
            end_inc,
            covering_only,
            None,
            None,
            limit,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sec_range_projected(
        &mut self,
        name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
        needed_mask: Option<u64>,
        filter: Option<RowColFilter>,
        limit: Option<usize>,
        prefix_group_limit: bool,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        if let Some((_, has_local, has_hist, _)) = self.snapshot_change_flags(name)?
            && (has_local || has_hist)
            && let Some((table_id, schema, layout_mode, snap)) = self.snapshot_table_meta(name)?
        {
            let mut rows: Vec<Vec<Value>> = self
                .sec_range_merged(
                    name,
                    table_id,
                    &schema,
                    layout_mode,
                    snap,
                    has_local,
                    has_hist,
                    idx_pos,
                    start,
                    start_inc,
                    end,
                    end_inc,
                )?
                .into_iter()
                .filter(|row| row_matches_col_filter(row, filter))
                .collect();
            if !prefix_group_limit && let Some(lim) = limit {
                rows.truncate(lim);
            }
            return Ok(rows);
        }
        match self {
            Self::Persistent { store, overlay, .. } => store
                .scan_secondary_projected_in_tx(
                    *overlay,
                    name,
                    idx_pos,
                    start,
                    start_inc,
                    end,
                    end_inc,
                    covering_only,
                    needed_mask,
                    filter,
                    limit,
                    prefix_group_limit,
                )
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                let tbl = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                let mut rows: Vec<Vec<Value>> = tbl
                    .scan_secondary_index(
                        idx_pos,
                        start,
                        start_inc,
                        end,
                        end_inc,
                        covering_only && filter.is_none(),
                    )
                    .map_err(SqlError::from)?
                    .into_iter()
                    .filter(|row| row_matches_col_filter(row, filter))
                    .collect();
                if !prefix_group_limit && let Some(lim) = limit {
                    rows.truncate(lim);
                }
                Ok(rows)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sec_count(
        &mut self,
        name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Result<u64, SqlError> {
        if let Some((_, has_local, has_hist, _)) = self.snapshot_change_flags(name)?
            && (has_local || has_hist)
            && let Some((table_id, schema, layout_mode, snap)) = self.snapshot_table_meta(name)?
        {
            let rows = self.sec_range_merged(
                name,
                table_id,
                &schema,
                layout_mode,
                snap,
                has_local,
                has_hist,
                idx_pos,
                start,
                start_inc,
                end,
                end_inc,
            )?;
            return Ok(rows.len() as u64);
        }
        match self {
            Self::Persistent { store, overlay, .. } => store
                .count_secondary_index_in_tx(
                    *overlay, name, idx_pos, start, start_inc, end, end_inc,
                )
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                let tbl = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                let rows = tbl
                    .scan_secondary_index(idx_pos, start, start_inc, end, end_inc, true)
                    .map_err(SqlError::from)?;
                Ok(rows.len() as u64)
            }
        }
    }

    pub fn pk_count(
        &mut self,
        name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Result<u64, SqlError> {
        if let Some((table_id, has_local, has_hist, snap)) = self.snapshot_change_flags(name)?
            && (has_local || has_hist)
        {
            let map = self.pk_range_merged(
                name, table_id, snap, has_local, has_hist, start, start_inc, end, end_inc,
            )?;
            return Ok(map.len() as u64);
        }
        match self {
            Self::Persistent { store, overlay, .. } => store
                .count_pk_range_in_tx(*overlay, name, start, start_inc, end, end_inc)
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                let tbl = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                let rows = tbl
                    .scan_pk_range(start, start_inc, end, end_inc, true)
                    .map_err(SqlError::from)?;
                Ok(rows.len() as u64)
            }
        }
    }

    pub fn full_scan(&mut self, name: &str) -> Result<Vec<Vec<Value>>, SqlError> {
        self.full_scan_projected(name, None, None, None)
    }

    fn full_scan_projected(
        &mut self,
        name: &str,
        needed_mask: Option<u64>,
        filter: Option<RowColFilter>,
        limit: Option<usize>,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        if let Some((_, has_local, has_hist, _)) = self.snapshot_change_flags(name)?
            && (has_local || has_hist)
            && let Some((table_id, schema, layout_mode, snap)) = self.snapshot_table_meta(name)?
        {
            let raw_keyed = match self {
                Self::Persistent { store, .. } => {
                    store.scan_rows_in_tx(None, name).map_err(SqlError::from)?
                }
                Self::InMemory { tables, .. } => {
                    let tbl = tables
                        .get(name)
                        .ok_or_else(|| SqlError::unknown_table(name, None))?;
                    tbl.scan_all_keyed()
                }
            };
            let needs_pk_rekey = schema.has_pk() && layout_mode == TableLayoutMode::RowId;
            let mut map: BTreeMap<Vec<u8>, Vec<Value>> = BTreeMap::new();
            for (k, row) in raw_keyed {
                let ck = if needs_pk_rekey {
                    encode_raw_pk(&schema, &row)
                        .map_err(SqlError::from)?
                        .unwrap_or(k)
                } else {
                    k
                };
                map.insert(ck, row);
            }
            if has_hist {
                for (k, opt_row) in snap.mvcc.historical_table_delta(table_id, snap.snap_seq) {
                    match opt_row {
                        Some(r) => {
                            map.insert(k, r);
                        }
                        None => {
                            map.remove(&k);
                        }
                    }
                }
            }
            if has_local
                && let Some(wb) = snap.write_buf
                && let Some(muts) = wb.table_mutations(table_id)
            {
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
            let mut rows: Vec<Vec<Value>> = map
                .into_values()
                .filter(|row| row_matches_col_filter(row, filter))
                .collect();
            if let Some(lim) = limit {
                rows.truncate(lim);
            }
            return Ok(rows);
        }
        match self {
            Self::Persistent { store, overlay, .. } => store
                .scan_pk_range_projected_in_tx(
                    *overlay,
                    name,
                    None,
                    true,
                    None,
                    true,
                    false,
                    needed_mask,
                    filter,
                    limit,
                )
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                let tbl = tables
                    .get(name)
                    .ok_or_else(|| SqlError::unknown_table(name, None))?;
                let mut rows: Vec<Vec<Value>> = tbl
                    .scan_all_keyed()
                    .into_iter()
                    .map(|(_, row)| row)
                    .filter(|row| row_matches_col_filter(row, filter))
                    .collect();
                if let Some(lim) = limit {
                    rows.truncate(lim);
                }
                Ok(rows)
            }
        }
    }
}

/// Intermediate typed value produced during expression evaluation.
#[derive(Debug, Clone)]
pub enum EvalValue<'a> {
    Null,
    Bool(bool),
    Int(i128),
    Float(f64),
    Decimal(DecimalVal),
    Date(i32),
    DateTime(i64),
    Text(Cow<'a, str>),
    Json(Cow<'a, str>),
    Bytes(Cow<'a, [u8]>),
    /// Non-UTF-8 raw bytes received from a MySQL string wire parameter (`MYSQL_TYPE_VAR_STRING` /
    /// `STRING` / `VARCHAR`): accepted by binary columns (`BLOB`/`VARBINARY`/`BINARY`), but NOT
    /// coerced as big-endian integers into numeric columns (`Finding #7`).
    RawStringBytes(Cow<'a, [u8]>),
}

impl EvalValue<'_> {
    pub fn into_owned(self) -> EvalValue<'static> {
        match self {
            Self::Null => EvalValue::Null,
            Self::Bool(b) => EvalValue::Bool(b),
            Self::Int(n) => EvalValue::Int(n),
            Self::Float(f) => EvalValue::Float(f),
            Self::Decimal(d) => EvalValue::Decimal(d),
            Self::Date(d) => EvalValue::Date(d),
            Self::DateTime(us) => EvalValue::DateTime(us),
            Self::Text(s) => EvalValue::Text(Cow::Owned(s.into_owned())),
            Self::Json(s) => EvalValue::Json(Cow::Owned(s.into_owned())),
            Self::Bytes(b) => EvalValue::Bytes(Cow::Owned(b.into_owned())),
            Self::RawStringBytes(b) => EvalValue::RawStringBytes(Cow::Owned(b.into_owned())),
        }
    }

    pub fn to_sql_value(&self, span: Span) -> Result<Value, SqlError> {
        match self {
            Self::Null => Ok(Value::Null),
            Self::Bool(b) => Ok(Value::BigInt(i64::from(*b))),
            Self::Int(n) => {
                let v = i64::try_from(*n).map_err(|_| {
                    SqlError::scalar_out_of_range(
                        format!("BIGINT value is out of range: {n}"),
                        Some(span),
                    )
                })?;
                Ok(Value::BigInt(v))
            }
            Self::Float(f) => Ok(Value::float(*f)),
            Self::Decimal(d) => Ok(Value::Decimal(*d)),
            Self::Date(d) => Ok(Value::Date(*d)),
            Self::DateTime(us) => Ok(Value::DateTime(*us)),
            Self::Text(s) => Ok(Value::Text(s.as_ref().to_owned())),
            Self::Json(s) => Ok(Value::Json(s.as_ref().to_owned().into_boxed_str())),
            Self::Bytes(b) | Self::RawStringBytes(b) => {
                Ok(Value::Bytes(b.as_ref().to_vec().into_boxed_slice()))
            }
        }
    }
}

#[inline]
fn bytes_to_u64_be(bytes: &[u8]) -> Option<u64> {
    if bytes.len() > 8 {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        acc = (acc << 8) | u64::from(b);
    }
    Some(acc)
}

fn eval_value_to_string(val: &EvalValue<'_>) -> String {
    match val {
        EvalValue::Null => "NULL".to_owned(),
        EvalValue::Bool(b) => {
            if *b {
                "1".to_owned()
            } else {
                "0".to_owned()
            }
        }
        EvalValue::Int(n) => n.to_string(),
        EvalValue::Float(f) => format!("{}", normalize_f64(*f)),
        EvalValue::Decimal(d) => d.to_string(),
        EvalValue::Date(days) => format_date(*days),
        EvalValue::DateTime(us) => format_datetime(*us),
        EvalValue::Text(s) => s.as_ref().to_owned(),
        EvalValue::Json(s) => s.as_ref().to_owned(),
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => {
            String::from_utf8_lossy(b).into_owned()
        }
    }
}

/// Storage backing of a bound table inside a `SELECT` / `UPDATE` / `DELETE` scope.
#[derive(Debug, Clone)]
pub enum BoundTableSource {
    UserTable,
    VirtualTable,
    Derived { rows: Vec<Vec<Value>> },
    Cte { rows: Arc<Vec<Vec<Value>>> },
}

/// One active non-recursive CTE entry (either schema-only during validation/inference or
/// single-materialized rows shared across references during execution).
#[derive(Debug, Clone)]
struct CteEntry {
    name: String,
    schema: TableSchema,
    rows: Arc<Vec<Vec<Value>>>,
}

/// Lexical stack of active `WITH` CTEs; reverse lookup enables inner shadowing and chained CTEs.
#[derive(Debug, Clone, Default)]
pub struct CteScope {
    entries: Vec<CteEntry>,
}

impl CteScope {
    fn find(&self, name: &str) -> Option<&CteEntry> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.name.eq_ignore_ascii_case(name))
    }

    fn push(&mut self, entry: CteEntry) {
        self.entries.push(entry);
    }
}

/// Bound table instance inside a `SELECT` / `UPDATE` / `DELETE` scope.
#[derive(Debug, Clone)]
pub struct BoundTable {
    pub table_name: String,
    pub db_name: Option<String>,
    pub alias: String,
    pub has_explicit_alias: bool,
    pub schema: TableSchema,
    pub layout_mode: TableLayoutMode,
    pub has_pk_map: bool,
    pub col_offset: usize,
    pub nullable_from_join: bool,
    pub source: BoundTableSource,
}

impl BoundTable {
    #[inline]
    fn is_user_table(&self) -> bool {
        matches!(self.source, BoundTableSource::UserTable)
    }
}

/// Combined column scope across `FROM` and all `JOIN` tables.
#[derive(Debug, Clone)]
pub struct QueryScope {
    pub tables: Vec<BoundTable>,
    pub total_cols: usize,
    /// Optional inclusive range limiting which entries in `tables` are visible to column and
    /// table-alias resolution (used for join `ON` clauses so resolved table indices stay global).
    visible_tables: Option<std::ops::RangeInclusive<usize>>,
}

/// Borrowed or scoped-owned handle to a `QueryScope` without cloning derived-table rows.
enum ScopeRef<'a> {
    Borrowed(&'a QueryScope),
    Owned(QueryScope),
}

impl ScopeRef<'_> {
    #[inline]
    fn as_ref(&self) -> &QueryScope {
        match self {
            Self::Borrowed(scope) => scope,
            Self::Owned(scope) => scope,
        }
    }
}

impl QueryScope {
    pub fn single_table(
        schema: TableSchema,
        layout_mode: TableLayoutMode,
        has_pk_map: bool,
    ) -> Self {
        Self::single_table_in_db_with_alias(None, schema, None, layout_mode, has_pk_map)
    }

    pub fn single_table_with_alias(
        schema: TableSchema,
        alias: Option<&str>,
        layout_mode: TableLayoutMode,
        has_pk_map: bool,
    ) -> Self {
        Self::single_table_in_db_with_alias(None, schema, alias, layout_mode, has_pk_map)
    }

    pub fn single_table_in_db(
        db_name: Option<String>,
        schema: TableSchema,
        layout_mode: TableLayoutMode,
        has_pk_map: bool,
    ) -> Self {
        Self::single_table_in_db_with_alias(db_name, schema, None, layout_mode, has_pk_map)
    }

    pub fn single_table_in_db_with_alias(
        db_name: Option<String>,
        schema: TableSchema,
        alias: Option<&str>,
        layout_mode: TableLayoutMode,
        has_pk_map: bool,
    ) -> Self {
        let total_cols = schema.columns.len();
        let table_name = schema.name.clone();
        let has_explicit_alias = alias.is_some();
        let resolved_alias = alias.map_or_else(|| table_name.clone(), str::to_owned);
        Self {
            tables: vec![BoundTable {
                alias: resolved_alias,
                db_name,
                has_explicit_alias,
                table_name,
                schema,
                layout_mode,
                has_pk_map,
                col_offset: 0,
                nullable_from_join: false,
                source: BoundTableSource::UserTable,
            }],
            total_cols,
            visible_tables: None,
        }
    }

    #[inline]
    fn visible_bounds(&self) -> (usize, usize) {
        match &self.visible_tables {
            Some(range) => {
                let start = (*range.start()).min(self.tables.len());
                let end = range
                    .end()
                    .saturating_add(1)
                    .min(self.tables.len())
                    .max(start);
                (start, end)
            }
            None => (0, self.tables.len()),
        }
    }

    pub fn find_table_by_alias(&self, alias: &str) -> Option<(usize, &BoundTable)> {
        let (start, end) = self.visible_bounds();
        self.tables[start..end]
            .iter()
            .enumerate()
            .find(|(_, t)| t.alias.eq_ignore_ascii_case(alias))
            .map(|(rel, t)| (start + rel, t))
    }

    pub fn find_table_by_schema_and_name(
        &self,
        schema: &str,
        table: &str,
    ) -> Option<(usize, &BoundTable)> {
        let (start, end) = self.visible_bounds();
        self.tables[start..end]
            .iter()
            .enumerate()
            .find(|(_, t)| {
                !t.has_explicit_alias
                    && t.db_name
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(schema))
                    && t.schema.name.eq_ignore_ascii_case(table)
            })
            .map(|(rel, t)| (start + rel, t))
    }

    /// Resolves `(schema?, table?, column)` into `(table_idx, local_col_idx, global_col_idx)`.
    pub fn resolve_column(
        &self,
        schema: Option<&Ident<'_>>,
        table: Option<&Ident<'_>>,
        column: &Ident<'_>,
        context: &str,
    ) -> Result<(usize, usize, usize), SqlError> {
        if let (Some(s_ident), Some(t_ident)) = (schema, table) {
            let Some((t_idx, bt)) =
                self.find_table_by_schema_and_name(s_ident.name.as_ref(), t_ident.name.as_ref())
            else {
                return Err(SqlError::unknown_column(
                    &format!("{}.{}.{}", s_ident.name, t_ident.name, column.name),
                    context,
                    Some(column.span),
                ));
            };
            let Some((local_idx, _)) = bt.schema.find_column(column.name.as_ref()) else {
                return Err(SqlError::unknown_column(
                    &format!("{}.{}.{}", s_ident.name, t_ident.name, column.name),
                    context,
                    Some(column.span),
                ));
            };
            return Ok((t_idx, local_idx, bt.col_offset + local_idx));
        }
        if let Some(t_ident) = table {
            let (start, end) = self.visible_bounds();
            let mut matched_tables = 0usize;
            let mut found: Option<(usize, usize, usize)> = None;
            for (rel, bt) in self.tables[start..end].iter().enumerate() {
                if bt.alias.eq_ignore_ascii_case(t_ident.name.as_ref()) {
                    matched_tables += 1;
                    if let Some((local_idx, _)) = bt.schema.find_column(column.name.as_ref()) {
                        if found.is_some() {
                            return Err(SqlError::ambiguous_column(
                                &format!("{}.{}", t_ident.name, column.name),
                                context,
                                Some(column.span),
                            ));
                        }
                        found = Some((start + rel, local_idx, bt.col_offset + local_idx));
                    }
                }
            }
            if matched_tables == 0 {
                return Err(SqlError::unknown_column(
                    &format!("{}.{}", t_ident.name, column.name),
                    context,
                    Some(column.span),
                ));
            }
            found.ok_or_else(|| {
                SqlError::unknown_column(
                    &format!("{}.{}", t_ident.name, column.name),
                    context,
                    Some(column.span),
                )
            })
        } else {
            let (start, end) = self.visible_bounds();
            let mut found: Option<(usize, usize, usize)> = None;
            for (rel, bt) in self.tables[start..end].iter().enumerate() {
                if let Some((local_idx, _)) = bt.schema.find_column(column.name.as_ref()) {
                    if found.is_some() {
                        return Err(SqlError::ambiguous_column(
                            column.name.as_ref(),
                            context,
                            Some(column.span),
                        ));
                    }
                    found = Some((start + rel, local_idx, bt.col_offset + local_idx));
                }
            }
            found.ok_or_else(|| {
                SqlError::unknown_column(column.name.as_ref(), context, Some(column.span))
            })
        }
    }
}

fn format_qualified_col(
    schema: Option<&Ident<'_>>,
    table: Option<&Ident<'_>>,
    column: &Ident<'_>,
) -> String {
    match (schema, table) {
        (Some(s), Some(t)) => format!("{}.{}.{}", s.name, t.name, column.name),
        (_, Some(t)) => format!("{}.{}", t.name, column.name),
        _ => column.name.as_ref().to_owned(),
    }
}

/// Builds a heap `TableSchema` from output `ColumnMeta`s (used for derived tables and `UNION` `ORDER BY`).
fn schema_from_column_metas(
    name: &str,
    columns: &[ColumnMeta],
    span: Option<Span>,
    check_duplicates: bool,
) -> Result<TableSchema, SqlError> {
    let mut col_defs = Vec::with_capacity(columns.len());
    for col in columns {
        if check_duplicates
            && col_defs
                .iter()
                .any(|c: &ColumnDef| c.name.eq_ignore_ascii_case(&col.name))
        {
            return Err(SqlError::duplicate_column(&col.name, span));
        }
        col_defs.push(ColumnDef {
            name: col.name.clone(),
            col_type: col.col_type,
            not_null: col.not_null,
            primary_key: false,
            auto_increment: false,
            default_current_timestamp: false,
        });
    }
    let defaults = vec![None; col_defs.len()];
    Ok(TableSchema {
        name: name.to_owned(),
        columns: col_defs,
        pk_index: None,
        pk_columns: Vec::new(),
        indexes: Vec::new(),
        column_defaults: defaults,
        foreign_keys: Vec::new(),
        check_constraints: Vec::new(),
    })
}

/// Outer query execution chain for correlated subquery evaluation.
#[derive(Clone, Copy)]
struct OuterCtx<'a> {
    scope: &'a QueryScope,
    src: EvalSource<'a>,
    parent: Option<&'a OuterCtx<'a>>,
}

enum OuterValLookup<'a> {
    Found(&'a Value),
    FoundNull,
    NotFound,
}

impl<'a> OuterCtx<'a> {
    fn resolve_value(
        &self,
        schema: Option<&Ident<'_>>,
        table: Option<&Ident<'_>>,
        column: &Ident<'_>,
        context: &str,
    ) -> Result<OuterValLookup<'a>, SqlError> {
        match self.scope.resolve_column(schema, table, column, context) {
            Ok((_, _, g_idx)) => match self.src.base() {
                BaseEvalSource::Row(r) => Ok(OuterValLookup::Found(&r[g_idx])),
                BaseEvalSource::Group(rows) => match rows.first() {
                    Some(r) => Ok(OuterValLookup::Found(&r[g_idx])),
                    None => Ok(OuterValLookup::FoundNull),
                },
                BaseEvalSource::None => Ok(OuterValLookup::FoundNull),
            },
            Err(e) if e.errno == 1052 => Err(e),
            Err(_) => match self.parent {
                Some(p) => p.resolve_value(schema, table, column, context),
                None => Ok(OuterValLookup::NotFound),
            },
        }
    }
}

/// Outer query scope chain for validation and type inference (without row values).
#[derive(Clone, Copy)]
enum OuterScope<'a> {
    Scope {
        scope: &'a QueryScope,
        parent: Option<&'a OuterScope<'a>>,
    },
    Ctx(&'a OuterCtx<'a>),
}

impl OuterScope<'_> {
    fn resolve_column_type(
        &self,
        schema: Option<&Ident<'_>>,
        table: Option<&Ident<'_>>,
        column: &Ident<'_>,
        context: &str,
    ) -> Result<Option<(ColumnType, bool)>, SqlError> {
        let (sc, next): (&QueryScope, Option<OuterScope<'_>>) = match *self {
            Self::Scope { scope, parent } => (scope, parent.copied()),
            Self::Ctx(c) => (c.scope, c.parent.map(Self::Ctx)),
        };
        match sc.resolve_column(schema, table, column, context) {
            Ok((t_idx, local_idx, _)) => {
                let bt = &sc.tables[t_idx];
                let col = &bt.schema.columns[local_idx];
                Ok(Some((col.col_type, col.not_null && !bt.nullable_from_join)))
            }
            Err(e) if e.errno == 1052 => Err(e),
            Err(_) => match next {
                Some(p) => p.resolve_column_type(schema, table, column, context),
                None => Ok(None),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CachedInFamily {
    Numeric,
    Text,
    Temporal,
    Json,
    Bytes,
    Mixed,
}

#[derive(Debug, Clone)]
struct CachedInSet {
    is_empty: bool,
    has_null: bool,
    family: Option<CachedInFamily>,
    set: BTreeSet<GroupKey>,
    values: Vec<Value>,
}

#[derive(Debug, Clone)]
enum CachedSubquery {
    Scalar(Value),
    Exists(bool),
    InSet(CachedInSet),
}

/// Mutable execution context threaded into expression evaluation for subquery execution and
/// single-evaluation caching of uncorrelated subqueries.
struct SubqueryExecCtx<'s, 'q> {
    store: &'s mut QueryStore<'q>,
    outer: Option<&'s OuterCtx<'s>>,
    ctes: Option<&'s CteScope>,
    depth: usize,
    cache: &'s mut HashMap<(usize, usize), CachedSubquery>,
    uncorrelated: &'s HashSet<(usize, usize)>,
}

/// Wrapper for `Value` that implements SQL grouping/DISTINCT equality (`Int(5) == BigInt(5)`,
/// `Null == Null`) and total ordering for deterministic `BTreeMap` keys.
#[derive(Debug, Clone)]
struct GroupKey(Value);

impl PartialEq for GroupKey {
    fn eq(&self, other: &Self) -> bool {
        sql_cmp_values(&self.0, &other.0) == Ordering::Equal
    }
}

impl Eq for GroupKey {}

impl PartialOrd for GroupKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for GroupKey {
    fn cmp(&self, other: &Self) -> Ordering {
        sql_cmp_values(&self.0, &other.0)
    }
}

#[inline]
fn expr_ptr_key(expr: &Expr<'_>) -> usize {
    (expr as *const Expr<'_>) as usize
}

/// Pre-evaluated window function results for a single `SELECT` block, keyed by AST node pointer
/// (`expr_ptr_key(window_expr)`) and indexed by post-`HAVING` row/group index `0..N`.
struct WindowResults {
    values: HashMap<usize, Vec<Value>>,
}

#[derive(Clone, Copy)]
struct WindowLookup<'a> {
    results: &'a WindowResults,
    row_idx: usize,
}

/// Underlying non-window evaluation source: no table, single row, or group of rows.
#[derive(Clone, Copy)]
enum BaseEvalSource<'a> {
    None,
    Row(&'a [Value]),
    Group(&'a [Vec<Value>]),
}

impl<'a> BaseEvalSource<'a> {
    #[inline]
    fn into_eval_source(self) -> EvalSource<'a> {
        match self {
            Self::None => EvalSource::None,
            Self::Row(r) => EvalSource::Row(r),
            Self::Group(g) => EvalSource::Group(g),
        }
    }
}

/// Evaluation target: either a single row, a group of rows, or a windowed row/group carrying
/// pre-evaluated window function values.
#[derive(Clone, Copy)]
enum EvalSource<'a> {
    None,
    Row(&'a [Value]),
    Group(&'a [Vec<Value>]),
    Windowed {
        base: BaseEvalSource<'a>,
        window: WindowLookup<'a>,
    },
}

impl<'a> EvalSource<'a> {
    #[inline]
    fn base(self) -> BaseEvalSource<'a> {
        match self {
            Self::None => BaseEvalSource::None,
            Self::Row(r) => BaseEvalSource::Row(r),
            Self::Group(g) => BaseEvalSource::Group(g),
            Self::Windowed { base, .. } => base,
        }
    }

    #[inline]
    fn group_rows(self) -> Option<&'a [Vec<Value>]> {
        match self.base() {
            BaseEvalSource::Group(g) => Some(g),
            _ => None,
        }
    }

    #[inline]
    fn window_value(self, expr: &Expr<'_>) -> Option<&'a Value> {
        match self {
            Self::Windowed { window, .. } => window
                .results
                .values
                .get(&expr_ptr_key(expr))
                .and_then(|vals| vals.get(window.row_idx)),
            _ => None,
        }
    }
}

/// Optional map from `SELECT` output aliases to their expressions (used in `HAVING` and `ORDER BY`).
struct AliasMap<'a> {
    items: &'a [ExpandedSelectItem<'a>],
}

impl<'a> AliasMap<'a> {
    fn find(&self, name: &str) -> Option<&'a ExpandedSelectItem<'a>> {
        self.items
            .iter()
            .find(|it| it.alias_name.eq_ignore_ascii_case(name))
    }
}

struct ExpandedSelectItem<'a> {
    meta: ColumnMeta,
    alias_name: String,
    kind: ExpandedSelectKind<'a>,
    is_untyped_null: bool,
}

#[derive(Debug, Clone)]
struct TypedCol {
    meta: ColumnMeta,
    is_untyped_null: bool,
}

struct QueryRows {
    columns: Vec<ColumnMeta>,
    untyped_nulls: Vec<bool>,
    rows: Vec<Vec<Value>>,
}

enum ExpandedSelectKind<'a> {
    ColumnGlobal(usize),
    Expr(&'a Expr<'a>),
}

// ============================================================================
// Public Helpers Used by Session (System Vars, Coercion, Validation, DML)
// ============================================================================

pub fn resolve_sysvar(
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
            EvalValue::Text(Cow::Borrowed(ctx.config.isolation_level.sysvar_str())),
        ))
    } else if name.eq_ignore_ascii_case("innodb_lock_wait_timeout") {
        let secs = ctx.config.lock_wait_timeout_ms.div_ceil(1000).max(1);
        Ok((ColumnType::BigInt, EvalValue::Int(i128::from(secs))))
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
    } else if name.eq_ignore_ascii_case("max_execution_time") {
        // Stage 7:
        let ms = ctx.config.max_execution_time_ms.unwrap_or(0);
        Ok((ColumnType::BigInt, EvalValue::Int(i128::from(ms))))
    } else if name.eq_ignore_ascii_case("cte_max_recursion_depth") {
        Ok((
            ColumnType::BigInt,
            EvalValue::Int(ctx.config.cte_max_recursion_depth as i128),
        ))
    } else {
        Err(SqlError::unknown_system_variable(name, Some(span)))
    }
}

const MAX_TEXT_CHARS: usize = 65_535;

fn coerce_i128_to_tinyint(
    n: i128,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    match i8::try_from(n) {
        Ok(v) => Ok(Value::TinyInt(v)),
        Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
        Err(_) => Ok(Value::TinyInt(if n < i128::from(i8::MIN) {
            i8::MIN
        } else {
            i8::MAX
        })),
    }
}

fn coerce_i128_to_int(
    n: i128,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    match i32::try_from(n) {
        Ok(v) => Ok(Value::Int(v)),
        Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
        Err(_) => Ok(Value::Int(if n < i128::from(i32::MIN) {
            i32::MIN
        } else {
            i32::MAX
        })),
    }
}

fn coerce_i128_to_bigint(
    n: i128,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    match i64::try_from(n) {
        Ok(v) => Ok(Value::BigInt(v)),
        Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
        Err(_) => Ok(Value::BigInt(if n < i128::from(i64::MIN) {
            i64::MIN
        } else {
            i64::MAX
        })),
    }
}

fn finalize_decimal_for_col(
    d: DecimalVal,
    precision: u8,
    scale: u8,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    match d.rescale(precision, scale) {
        Ok(rescaled) => Ok(Value::Decimal(rescaled)),
        Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
        Err(_) => {
            let p = precision.clamp(1, MAX_DECIMAL_PRECISION);
            let max_unscaled = pow10_i128(p) - 1;
            let clamped = if d.unscaled() < 0 {
                -max_unscaled
            } else {
                max_unscaled
            };
            Ok(Value::Decimal(DecimalVal::new(clamped, scale)))
        }
    }
}

fn coerce_string_len(
    s: Cow<'_, str>,
    max_chars: usize,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    if s.chars().count() <= max_chars {
        Ok(Value::Text(s.into_owned()))
    } else if strict_mode {
        Err(SqlError::data_too_long(&col.name, row_num))
    } else {
        let truncated: String = s.chars().take(max_chars).collect();
        Ok(Value::Text(truncated))
    }
}

pub fn coerce_for_column(
    val: EvalValue<'_>,
    col: &ColumnDef,
    row_num: usize,
    strict_mode: bool,
) -> Result<Value, SqlError> {
    if matches!(val, EvalValue::Null) {
        return if col.not_null {
            Err(SqlError::cannot_be_null(&col.name))
        } else {
            Ok(Value::Null)
        };
    }

    match col.col_type {
        ColumnType::TinyInt => match val {
            EvalValue::Int(n) => coerce_i128_to_tinyint(n, col, row_num, strict_mode),
            EvalValue::Bool(b) => Ok(Value::TinyInt(i8::from(b))),
            EvalValue::Decimal(d) => {
                coerce_i128_to_tinyint(d.to_i128_rounded(), col, row_num, strict_mode)
            }
            EvalValue::Float(f) if f.is_finite() && f.fract() == 0.0 => {
                if (f64::from(i8::MIN)..=f64::from(i8::MAX)).contains(&f) {
                    Ok(Value::TinyInt(f as i8))
                } else if strict_mode {
                    Err(SqlError::out_of_range(&col.name, row_num))
                } else if f < f64::from(i8::MIN) {
                    Ok(Value::TinyInt(i8::MIN))
                } else {
                    Ok(Value::TinyInt(i8::MAX))
                }
            }
            EvalValue::Text(ref s) => {
                if let Ok(n) = s.trim().parse::<i128>() {
                    coerce_i128_to_tinyint(n, col, row_num, strict_mode)
                } else {
                    Err(SqlError::type_error(
                        format!(
                            "Incorrect integer value for column '{}' at row {row_num}",
                            col.name
                        ),
                        None,
                    ))
                }
            }
            EvalValue::Bytes(ref b) => match bytes_to_u64_be(b) {
                Some(u) => coerce_i128_to_tinyint(i128::from(u), col, row_num, strict_mode),
                None => Err(SqlError::out_of_range(&col.name, row_num)),
            },
            EvalValue::Float(_)
            | EvalValue::Date(_)
            | EvalValue::DateTime(_)
            | EvalValue::Json(_)
            | EvalValue::RawStringBytes(_)
            | EvalValue::Null => Err(SqlError::type_error(
                format!(
                    "Incorrect integer value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::Int => match val {
            EvalValue::Int(n) => coerce_i128_to_int(n, col, row_num, strict_mode),
            EvalValue::Bool(b) => Ok(Value::Int(i32::from(b))),
            EvalValue::Decimal(d) => {
                coerce_i128_to_int(d.to_i128_rounded(), col, row_num, strict_mode)
            }
            EvalValue::Float(f) if f.is_finite() && f.fract() == 0.0 => {
                // Stage 7: Node `mysql2` encodes JS numbers as MYSQL_TYPE_DOUBLE.
                if f >= f64::from(i32::MIN) && f <= f64::from(i32::MAX) {
                    Ok(Value::Int(f as i32))
                } else if strict_mode {
                    Err(SqlError::out_of_range(&col.name, row_num))
                } else if f < f64::from(i32::MIN) {
                    Ok(Value::Int(i32::MIN))
                } else {
                    Ok(Value::Int(i32::MAX))
                }
            }
            EvalValue::Text(ref s) => {
                // Stage 7: PHP PDO default `PARAM_STR` sends integer strings via binary protocol.
                if let Ok(n) = s.trim().parse::<i128>() {
                    coerce_i128_to_int(n, col, row_num, strict_mode)
                } else {
                    Err(SqlError::type_error(
                        format!(
                            "Incorrect integer value for column '{}' at row {row_num}",
                            col.name
                        ),
                        None,
                    ))
                }
            }
            EvalValue::Bytes(ref b) => match bytes_to_u64_be(b) {
                Some(u) => coerce_i128_to_int(i128::from(u), col, row_num, strict_mode),
                None => Err(SqlError::out_of_range(&col.name, row_num)),
            },
            EvalValue::Float(_)
            | EvalValue::Date(_)
            | EvalValue::DateTime(_)
            | EvalValue::Json(_)
            | EvalValue::RawStringBytes(_)
            | EvalValue::Null => Err(SqlError::type_error(
                format!(
                    "Incorrect integer value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::BigInt => match val {
            EvalValue::Int(n) => coerce_i128_to_bigint(n, col, row_num, strict_mode),
            EvalValue::Bool(b) => Ok(Value::BigInt(i64::from(b))),
            EvalValue::Decimal(d) => {
                coerce_i128_to_bigint(d.to_i128_rounded(), col, row_num, strict_mode)
            }
            EvalValue::Float(f) if f.is_finite() && f.fract() == 0.0 => {
                // Stage 7: Node `mysql2` encodes JS numbers as MYSQL_TYPE_DOUBLE.
                const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
                if (-TWO_POW_63..TWO_POW_63).contains(&f) {
                    Ok(Value::BigInt(f as i64))
                } else if strict_mode {
                    Err(SqlError::out_of_range(&col.name, row_num))
                } else if f < -TWO_POW_63 {
                    Ok(Value::BigInt(i64::MIN))
                } else {
                    Ok(Value::BigInt(i64::MAX))
                }
            }
            EvalValue::Text(ref s) => {
                // Stage 7: PHP PDO default `PARAM_STR` sends integer strings via binary protocol.
                if let Ok(n) = s.trim().parse::<i128>() {
                    coerce_i128_to_bigint(n, col, row_num, strict_mode)
                } else {
                    Err(SqlError::type_error(
                        format!(
                            "Incorrect integer value for column '{}' at row {row_num}",
                            col.name
                        ),
                        None,
                    ))
                }
            }
            EvalValue::Bytes(ref b) => match bytes_to_u64_be(b) {
                Some(u) => coerce_i128_to_bigint(i128::from(u), col, row_num, strict_mode),
                None => Err(SqlError::out_of_range(&col.name, row_num)),
            },
            EvalValue::Float(_)
            | EvalValue::Date(_)
            | EvalValue::DateTime(_)
            | EvalValue::Json(_)
            | EvalValue::RawStringBytes(_)
            | EvalValue::Null => Err(SqlError::type_error(
                format!(
                    "Incorrect integer value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::Double => match val {
            EvalValue::Float(f) => Ok(Value::float(f)),
            EvalValue::Int(n) => Ok(Value::float(n as f64)),
            EvalValue::Bool(b) => Ok(Value::float(f64::from(u8::from(b)))),
            EvalValue::Decimal(d) => Ok(Value::float(d.to_f64())),
            EvalValue::Bytes(ref b) => match bytes_to_u64_be(b) {
                Some(u) => Ok(Value::float(u as f64)),
                None => Err(SqlError::out_of_range(&col.name, row_num)),
            },
            EvalValue::Text(ref s) => {
                // Stage 7: allow exact numeric strings for binary-bound DOUBLE params.
                if let Ok(f) = s.trim().parse::<f64>()
                    && f.is_finite()
                {
                    Ok(Value::float(f))
                } else {
                    Err(SqlError::type_error(
                        format!(
                            "Incorrect double value for column '{}' at row {row_num}",
                            col.name
                        ),
                        None,
                    ))
                }
            }
            EvalValue::Date(_)
            | EvalValue::DateTime(_)
            | EvalValue::Json(_)
            | EvalValue::RawStringBytes(_)
            | EvalValue::Null => Err(SqlError::type_error(
                format!(
                    "Incorrect double value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::Decimal { precision, scale } => match val {
            EvalValue::Decimal(d) => {
                finalize_decimal_for_col(d, precision, scale, col, row_num, strict_mode)
            }
            EvalValue::Int(n) => finalize_decimal_for_col(
                DecimalVal::from_i128(n),
                precision,
                scale,
                col,
                row_num,
                strict_mode,
            ),
            EvalValue::Bool(b) => finalize_decimal_for_col(
                DecimalVal::from_i128(i128::from(b)),
                precision,
                scale,
                col,
                row_num,
                strict_mode,
            ),
            EvalValue::Bytes(ref b) => match bytes_to_u64_be(b) {
                Some(u) => finalize_decimal_for_col(
                    DecimalVal::from_i128(i128::from(u)),
                    precision,
                    scale,
                    col,
                    row_num,
                    strict_mode,
                ),
                None => Err(SqlError::out_of_range(&col.name, row_num)),
            },
            EvalValue::Float(f) => {
                if !f.is_finite() {
                    return Err(SqlError::out_of_range(&col.name, row_num));
                }
                let norm = normalize_f64(f);
                match DecimalVal::parse_str(&format!("{norm}")) {
                    Ok(d) => {
                        finalize_decimal_for_col(d, precision, scale, col, row_num, strict_mode)
                    }
                    Err(_) if strict_mode => Err(SqlError::out_of_range(&col.name, row_num)),
                    Err(_) => {
                        let p = precision.clamp(1, MAX_DECIMAL_PRECISION);
                        let max_unscaled = pow10_i128(p) - 1;
                        let clamped = if norm < 0.0 {
                            -max_unscaled
                        } else {
                            max_unscaled
                        };
                        Ok(Value::Decimal(DecimalVal::new(clamped, scale)))
                    }
                }
            }
            EvalValue::Text(ref s) => match DecimalVal::parse_str(s) {
                Ok(d) => finalize_decimal_for_col(d, precision, scale, col, row_num, strict_mode),
                Err(_) => Err(SqlError::type_error(
                    format!(
                        "Incorrect decimal value: '{s}' for column '{}' at row {row_num}",
                        col.name
                    ),
                    None,
                )),
            },
            EvalValue::Date(_)
            | EvalValue::DateTime(_)
            | EvalValue::Json(_)
            | EvalValue::RawStringBytes(_)
            | EvalValue::Null => Err(SqlError::type_error(
                format!(
                    "Incorrect decimal value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::Date => match val {
            EvalValue::Date(d) => Ok(Value::Date(d)),
            EvalValue::DateTime(us) => Ok(Value::Date(us.div_euclid(MICROS_PER_DAY) as i32)),
            EvalValue::Text(ref s) => {
                let parsed = parse_date_str(s).or_else(|_| {
                    parse_datetime_str(s).map(|us| us.div_euclid(MICROS_PER_DAY) as i32)
                });
                match parsed {
                    Ok(d) => Ok(Value::Date(d)),
                    Err(_) => Err(SqlError::new(
                        ErrorCategory::TypeError,
                        1292,
                        "22007",
                        format!(
                            "Incorrect date value: '{s}' for column '{}' at row {row_num}",
                            col.name
                        ),
                        None,
                    )),
                }
            }
            _ => Err(SqlError::new(
                ErrorCategory::TypeError,
                1292,
                "22007",
                format!(
                    "Incorrect date value for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::DateTime | ColumnType::Timestamp => {
            let us = match val {
                EvalValue::DateTime(us) => us,
                EvalValue::Date(d) => i64::from(d) * MICROS_PER_DAY,
                EvalValue::Text(ref s) => match parse_datetime_str(s) {
                    Ok(us) => us,
                    Err(_) => {
                        return Err(SqlError::new(
                            ErrorCategory::TypeError,
                            1292,
                            "22007",
                            format!(
                                "Incorrect datetime value: '{s}' for column '{}' at row {row_num}",
                                col.name
                            ),
                            None,
                        ));
                    }
                },
                _ => {
                    return Err(SqlError::new(
                        ErrorCategory::TypeError,
                        1292,
                        "22007",
                        format!(
                            "Incorrect datetime value for column '{}' at row {row_num}",
                            col.name
                        ),
                        None,
                    ));
                }
            };
            if col.col_type == ColumnType::Timestamp && strict_mode && us < 1_000_000 {
                return Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1292,
                    "22007",
                    format!(
                        "Incorrect datetime value: '{}' for column '{}' at row {row_num}",
                        format_datetime(us),
                        col.name
                    ),
                    None,
                ));
            }
            Ok(Value::DateTime(us))
        }
        ColumnType::Varchar(max_chars) => match val {
            EvalValue::Text(s) | EvalValue::Json(s) => {
                coerce_string_len(s, max_chars as usize, col, row_num, strict_mode)
            }
            EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => {
                match String::from_utf8(b.into_owned()) {
                    Ok(s) => coerce_string_len(
                        Cow::Owned(s),
                        max_chars as usize,
                        col,
                        row_num,
                        strict_mode,
                    ),
                    Err(_) if !strict_mode => coerce_string_len(
                        Cow::Owned(String::new()),
                        max_chars as usize,
                        col,
                        row_num,
                        strict_mode,
                    ),
                    Err(_) => Err(SqlError::type_error(
                        format!(
                            "Incorrect string value for column '{}' at row {row_num}",
                            col.name
                        ),
                        None,
                    )),
                }
            }
            EvalValue::Decimal(d) => coerce_string_len(
                Cow::Owned(d.to_string()),
                max_chars as usize,
                col,
                row_num,
                strict_mode,
            ),
            EvalValue::Date(d) => coerce_string_len(
                Cow::Owned(format_date(d)),
                max_chars as usize,
                col,
                row_num,
                strict_mode,
            ),
            EvalValue::DateTime(us) => coerce_string_len(
                Cow::Owned(format_datetime(us)),
                max_chars as usize,
                col,
                row_num,
                strict_mode,
            ),
            EvalValue::Int(_) | EvalValue::Float(_) | EvalValue::Bool(_) | EvalValue::Null => {
                Err(SqlError::type_error(
                    format!(
                        "Incorrect string value for column '{}' at row {row_num}",
                        col.name
                    ),
                    None,
                ))
            }
        },
        ColumnType::Text => match val {
            EvalValue::Text(s) | EvalValue::Json(s) => {
                coerce_string_len(s, MAX_TEXT_CHARS, col, row_num, strict_mode)
            }
            EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => {
                match String::from_utf8(b.into_owned()) {
                    Ok(s) => {
                        coerce_string_len(Cow::Owned(s), MAX_TEXT_CHARS, col, row_num, strict_mode)
                    }
                    Err(err) if !strict_mode => {
                        let s = String::from_utf8_lossy(err.as_bytes()).into_owned();
                        coerce_string_len(Cow::Owned(s), MAX_TEXT_CHARS, col, row_num, strict_mode)
                    }
                    Err(_) => Err(SqlError::type_error(
                        format!(
                            "Incorrect string value for column '{}' at row {row_num}",
                            col.name
                        ),
                        None,
                    )),
                }
            }
            other => coerce_string_len(
                Cow::Owned(eval_value_to_string(&other)),
                MAX_TEXT_CHARS,
                col,
                row_num,
                strict_mode,
            ),
        },
        ColumnType::Json => match val {
            EvalValue::Json(s) => {
                let parsed = parse_json(&s, None).map_err(|err| {
                    SqlError::invalid_json_text(
                        format!(
                            "Invalid JSON text for column '{}' at row {row_num}: {}",
                            col.name, err.message
                        ),
                        None,
                    )
                })?;
                Ok(Value::Json(parsed.to_canonical_string().into_boxed_str()))
            }
            EvalValue::Text(s) => {
                let parsed = parse_json(&s, None).map_err(|err| {
                    SqlError::invalid_json_text(
                        format!(
                            "Invalid JSON text for column '{}' at row {row_num}: {}",
                            col.name, err.message
                        ),
                        None,
                    )
                })?;
                Ok(Value::Json(parsed.to_canonical_string().into_boxed_str()))
            }
            _ => Err(SqlError::invalid_json_text(
                format!(
                    "Invalid JSON text for column '{}' at row {row_num}",
                    col.name
                ),
                None,
            )),
        },
        ColumnType::Blob => {
            let bytes = match val {
                EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => b.into_owned(),
                EvalValue::Text(s) | EvalValue::Json(s) => s.into_owned().into_bytes(),
                other => eval_value_to_string(&other).into_bytes(),
            };
            Ok(Value::Bytes(bytes.into_boxed_slice()))
        }
        ColumnType::VarBinary(max_bytes) => {
            let mut bytes = match val {
                EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => b.into_owned(),
                EvalValue::Text(s) | EvalValue::Json(s) => s.into_owned().into_bytes(),
                other => eval_value_to_string(&other).into_bytes(),
            };
            let limit = max_bytes as usize;
            if bytes.len() <= limit {
                Ok(Value::Bytes(bytes.into_boxed_slice()))
            } else if strict_mode {
                Err(SqlError::data_too_long(&col.name, row_num))
            } else {
                bytes.truncate(limit);
                Ok(Value::Bytes(bytes.into_boxed_slice()))
            }
        }
        ColumnType::Binary(fixed_bytes) => {
            let mut bytes = match val {
                EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => b.into_owned(),
                EvalValue::Text(s) | EvalValue::Json(s) => s.into_owned().into_bytes(),
                other => eval_value_to_string(&other).into_bytes(),
            };
            let limit = fixed_bytes as usize;
            if bytes.len() <= limit {
                // MySQL BINARY(N) right-pads shorter values with 0x00 bytes to exact width N.
                bytes.resize(limit, 0u8);
                Ok(Value::Bytes(bytes.into_boxed_slice()))
            } else if strict_mode {
                Err(SqlError::data_too_long(&col.name, row_num))
            } else {
                bytes.truncate(limit);
                Ok(Value::Bytes(bytes.into_boxed_slice()))
            }
        }
    }
}

#[derive(Clone, Copy)]
struct UpsertEvalCtx<'a, 'b> {
    schema: &'b TableSchema,
    inserted_row: &'a [Value],
    row_alias: Option<&'b str>,
}

pub fn validate_single_table_expr(
    expr: &Expr<'_>,
    schema: Option<&TableSchema>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
) -> Result<(), SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope = schema.map(|s| {
        QueryScope::single_table_in_db(db_name, s.clone(), TableLayoutMode::Clustered, false)
    });
    validate_expr(expr, scope.as_ref(), None, ctx, params, context, false)
}

pub fn eval_single_table_expr<'a>(
    expr: &'a Expr<'a>,
    schema: Option<&TableSchema>,
    row: Option<&'a [Value]>,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
    context: &str,
) -> Result<EvalValue<'a>, SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope = schema.map(|s| {
        QueryScope::single_table_in_db(db_name, s.clone(), TableLayoutMode::Clustered, false)
    });
    let src = match row {
        Some(r) => EvalSource::Row(r),
        None => EvalSource::None,
    };
    eval_expr_inner(expr, scope.as_ref(), src, None, ctx, params, context)
}

pub fn validate_upsert_expr(
    expr: &Expr<'_>,
    schema: &TableSchema,
    row_alias: Option<&str>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope =
        QueryScope::single_table_in_db(db_name, schema.clone(), TableLayoutMode::Clustered, false);
    validate_expr_with_upsert(
        expr,
        Some(&scope),
        None,
        ctx,
        params,
        "field list",
        false,
        Some((schema, row_alias)),
    )
}

pub fn eval_upsert_expr<'a>(
    expr: &'a Expr<'a>,
    schema: &TableSchema,
    existing_row: &'a [Value],
    inserted_row: &'a [Value],
    row_alias: Option<&str>,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
) -> Result<EvalValue<'a>, SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope =
        QueryScope::single_table_in_db(db_name, schema.clone(), TableLayoutMode::Clustered, false);
    let upsert = UpsertEvalCtx {
        schema,
        inserted_row,
        row_alias,
    };
    eval_expr_with_upsert(
        expr,
        Some(&scope),
        EvalSource::Row(existing_row),
        None,
        ctx,
        params,
        "field list",
        Some(upsert),
        None,
    )
}

pub fn eval_single_table_where(
    expr: &Expr<'_>,
    schema: &TableSchema,
    row: &[Value],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<bool, SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope =
        QueryScope::single_table_in_db(db_name, schema.clone(), TableLayoutMode::Clustered, false);
    Ok(eval_bool_inner(
        expr,
        Some(&scope),
        EvalSource::Row(row),
        None,
        ctx,
        params,
        "where clause",
    )?
    .is_true())
}

/// Statement-scoped cache for uncorrelated subqueries (`ScalarSubquery`, `Exists`, and
/// `InSubquery` lookup sets) across candidate rows of a single-table `UPDATE` or `DELETE`
/// `WHERE` clause.
#[derive(Debug, Default)]
pub struct DmlSubqueryCache {
    initialized: bool,
    uncorrelated: HashSet<(usize, usize)>,
    entries: HashMap<(usize, usize), CachedSubquery>,
    scope: Option<QueryScope>,
}

impl DmlSubqueryCache {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Evaluates a single-table `UPDATE`/`DELETE` `WHERE` clause that may contain correlated or
/// uncorrelated subqueries, reusing `cache` across candidate rows so uncorrelated scalar,
/// `EXISTS`, and `IN (SELECT ...)` subqueries execute at most once per statement.
pub fn eval_single_table_where_with_cache(
    store: &mut QueryStore<'_>,
    expr: &Expr<'_>,
    schema: &TableSchema,
    row: &[Value],
    ctx: EvalCtx<'_>,
    params: &[Value],
    cache: &mut DmlSubqueryCache,
) -> Result<bool, SqlError> {
    ctx.check_cancelled()?;
    if !cache.initialized {
        collect_uncorrelated_in_expr(expr, store, None, ctx, params, 0, &mut cache.uncorrelated);
        let db_name = ctx
            .dml_target_db
            .or(ctx.config.database.as_deref())
            .map(str::to_owned);
        cache.scope = Some(QueryScope::single_table_in_db(
            db_name,
            schema.clone(),
            TableLayoutMode::Clustered,
            false,
        ));
        cache.initialized = true;
    }
    let scope = cache.scope.as_ref().expect("initialized above");
    let mut subq = SubqueryExecCtx {
        store,
        outer: None,
        ctes: None,
        depth: 0,
        cache: &mut cache.entries,
        uncorrelated: &cache.uncorrelated,
    };
    Ok(eval_bool_with_upsert(
        expr,
        Some(scope),
        EvalSource::Row(row),
        None,
        ctx,
        params,
        "where clause",
        None,
        Some(&mut subq),
    )?
    .is_true())
}

/// Evaluates a single-table `UPDATE`/`DELETE` `WHERE` clause that may contain correlated or
/// uncorrelated subqueries.
pub fn eval_single_table_where_with_store(
    store: &mut QueryStore<'_>,
    expr: &Expr<'_>,
    schema: &TableSchema,
    row: &[Value],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<bool, SqlError> {
    let mut cache = DmlSubqueryCache::new();
    eval_single_table_where_with_cache(store, expr, schema, row, ctx, params, &mut cache)
}

/// Validates a single-table `UPDATE`/`DELETE` `WHERE` clause that may contain subqueries at
/// `COM_STMT_PREPARE` time without reading any table rows.
pub fn validate_single_table_where_with_store(
    expr: &Expr<'_>,
    schema: &TableSchema,
    store: &QueryStore<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    validate_single_table_where_with_store_and_alias(expr, schema, None, store, ctx, params)
}

pub fn validate_single_table_where_with_store_and_alias(
    expr: &Expr<'_>,
    schema: &TableSchema,
    alias: Option<&str>,
    store: &QueryStore<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope = QueryScope::single_table_in_db_with_alias(
        db_name,
        schema.clone(),
        alias,
        TableLayoutMode::Clustered,
        false,
    );
    validate_expr_full(
        expr,
        Some(&scope),
        None,
        Some(store),
        None,
        None,
        ctx,
        params,
        "where clause",
        false,
        false,
        None,
        0,
    )
}

pub fn validate_single_table_expr_with_alias(
    expr: &Expr<'_>,
    schema: Option<&TableSchema>,
    alias: Option<&str>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
) -> Result<(), SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope = schema.map(|s| {
        QueryScope::single_table_in_db_with_alias(
            db_name,
            s.clone(),
            alias,
            TableLayoutMode::Clustered,
            false,
        )
    });
    validate_expr(expr, scope.as_ref(), None, ctx, params, context, false)
}

pub fn eval_single_table_expr_with_alias<'a>(
    expr: &'a Expr<'a>,
    schema: Option<&TableSchema>,
    alias: Option<&str>,
    row: Option<&'a [Value]>,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
    context: &str,
) -> Result<EvalValue<'a>, SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope = schema.map(|s| {
        QueryScope::single_table_in_db_with_alias(
            db_name,
            s.clone(),
            alias,
            TableLayoutMode::Clustered,
            false,
        )
    });
    let src = match row {
        Some(r) => EvalSource::Row(r),
        None => EvalSource::None,
    };
    eval_expr_inner(expr, scope.as_ref(), src, None, ctx, params, context)
}

pub fn eval_single_table_where_with_alias(
    expr: &Expr<'_>,
    schema: &TableSchema,
    alias: Option<&str>,
    row: &[Value],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<bool, SqlError> {
    let db_name = ctx
        .dml_target_db
        .or(ctx.config.database.as_deref())
        .map(str::to_owned);
    let scope = QueryScope::single_table_in_db_with_alias(
        db_name,
        schema.clone(),
        alias,
        TableLayoutMode::Clustered,
        false,
    );
    Ok(eval_bool_inner(
        expr,
        Some(&scope),
        EvalSource::Row(row),
        None,
        ctx,
        params,
        "where clause",
    )?
    .is_true())
}

#[allow(clippy::too_many_arguments)]
pub fn eval_single_table_where_with_cache_and_alias(
    store: &mut QueryStore<'_>,
    expr: &Expr<'_>,
    schema: &TableSchema,
    alias: Option<&str>,
    row: &[Value],
    ctx: EvalCtx<'_>,
    params: &[Value],
    cache: &mut DmlSubqueryCache,
) -> Result<bool, SqlError> {
    ctx.check_cancelled()?;
    if !cache.initialized {
        collect_uncorrelated_in_expr(expr, store, None, ctx, params, 0, &mut cache.uncorrelated);
        let db_name = ctx
            .dml_target_db
            .or(ctx.config.database.as_deref())
            .map(str::to_owned);
        cache.scope = Some(QueryScope::single_table_in_db_with_alias(
            db_name,
            schema.clone(),
            alias,
            TableLayoutMode::Clustered,
            false,
        ));
        cache.initialized = true;
    }
    let scope = cache.scope.as_ref().expect("initialized above");
    let mut subq = SubqueryExecCtx {
        store,
        outer: None,
        ctes: None,
        depth: 0,
        cache: &mut cache.entries,
        uncorrelated: &cache.uncorrelated,
    };
    Ok(eval_bool_with_upsert(
        expr,
        Some(scope),
        EvalSource::Row(row),
        None,
        ctx,
        params,
        "where clause",
        None,
        Some(&mut subq),
    )?
    .is_true())
}

/// Evaluates a table-less expression (e.g. `SET @v = expr`, `KILL expr`) with optional store
/// support for scalar subqueries.
pub fn eval_scalar_expr_with_store(
    expr: &Expr<'_>,
    store: Option<&mut QueryStore<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
) -> Result<Value, SqlError> {
    match store {
        Some(qs) => {
            validate_expr_full(
                expr,
                None,
                None,
                Some(&*qs),
                None,
                None,
                ctx,
                params,
                context,
                false,
                false,
                None,
                0,
            )?;
            let mut uncorrelated = HashSet::new();
            if expr_has_subquery(expr) {
                collect_uncorrelated_in_expr(expr, qs, None, ctx, params, 0, &mut uncorrelated);
            }
            let mut cache: HashMap<(usize, usize), CachedSubquery> = HashMap::new();
            let mut sq = SubqueryExecCtx {
                store: qs,
                outer: None,
                ctes: None,
                depth: 0,
                cache: &mut cache,
                uncorrelated: &uncorrelated,
            };
            let ev = eval_expr_with_upsert(
                expr,
                None,
                EvalSource::None,
                None,
                ctx,
                params,
                context,
                None,
                Some(&mut sq),
            )?;
            ev.to_sql_value(expr.span)
        }
        None => {
            validate_expr(expr, None, None, ctx, params, context, false)?;
            let ev = eval_expr_inner(expr, None, EvalSource::None, None, ctx, params, context)?;
            ev.to_sql_value(expr.span)
        }
    }
}

/// One matched row produced by a multi-table join, preserving each table slot's optional canonical
/// storage key (`None` for derived tables or NULL-extended outer-join slots).
#[derive(Debug, Clone)]
pub struct KeyedJoinRow {
    pub keys: Vec<Option<Vec<u8>>>,
    pub row: Vec<Value>,
}

/// Builds a read-only `QueryScope` for `from` + `joins` and validates `ON` and optional `WHERE`
/// clauses (used by multi-table `UPDATE`/`DELETE` validation and `COM_STMT_PREPARE`).
pub fn validate_multi_table_join_scope(
    store: &QueryStore<'_>,
    from: &TableRef<'_>,
    joins: &[JoinClause<'_>],
    where_clause: Option<&Expr<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<QueryScope, SqlError> {
    let mut tables = Vec::with_capacity(1 + joins.len());
    let mut offset = 0usize;

    let base_bt = bind_table_ref_readonly(
        store,
        None,
        from,
        offset,
        table_nullable_from_joins(joins, 0),
        ctx,
        params,
        0,
    )?;
    offset += base_bt.schema.columns.len();
    tables.push(base_bt);

    for (j_idx, join) in joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        let bt = bind_table_ref_readonly(
            store,
            None,
            &join.table,
            offset,
            table_nullable_from_joins(joins, t_idx),
            ctx,
            params,
            0,
        )?;
        if has_duplicate_table_alias(&tables, &bt) {
            let span = join
                .table
                .alias
                .as_ref()
                .map_or(join.table.span, |a| a.span);
            return Err(SqlError::non_unique_table_alias(&bt.alias, Some(span)));
        }
        offset += bt.schema.columns.len();
        tables.push(bt);
    }

    let scope = QueryScope {
        tables,
        total_cols: offset,
        visible_tables: None,
    };

    let mut chain_t0 = 0usize;
    for (j_idx, join) in joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        if join.is_comma {
            chain_t0 = t_idx;
            continue;
        }
        if let Some(ref on_expr) = join.on {
            let on_scope = on_clause_scope(&scope, chain_t0..=t_idx);
            validate_expr_full(
                on_expr,
                Some(on_scope.as_ref()),
                None,
                Some(store),
                None,
                None,
                ctx,
                params,
                "on clause",
                false,
                false,
                None,
                0,
            )?;
        }
    }
    if let Some(w) = where_clause {
        validate_expr_full(
            w,
            Some(&scope),
            None,
            Some(store),
            None,
            None,
            ctx,
            params,
            "where clause",
            false,
            false,
            None,
            0,
        )?;
    }
    Ok(scope)
}

pub fn validate_multi_table_expr_with_store(
    expr: &Expr<'_>,
    scope: &QueryScope,
    store: &QueryStore<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
) -> Result<(), SqlError> {
    validate_expr_full(
        expr,
        Some(scope),
        None,
        Some(store),
        None,
        None,
        ctx,
        params,
        context,
        false,
        false,
        None,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn eval_multi_table_expr_with_cache(
    store: &mut QueryStore<'_>,
    expr: &Expr<'_>,
    scope: &QueryScope,
    row: &[Value],
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
    cache: &mut DmlSubqueryCache,
) -> Result<EvalValue<'static>, SqlError> {
    ctx.check_cancelled()?;
    if expr_has_subquery(expr) {
        if !cache.initialized {
            collect_uncorrelated_in_expr(
                expr,
                store,
                None,
                ctx,
                params,
                0,
                &mut cache.uncorrelated,
            );
            cache.initialized = true;
        }
        let mut subq = SubqueryExecCtx {
            store,
            outer: None,
            ctes: None,
            depth: 0,
            cache: &mut cache.entries,
            uncorrelated: &cache.uncorrelated,
        };
        let ev = eval_expr_with_upsert(
            expr,
            Some(scope),
            EvalSource::Row(row),
            None,
            ctx,
            params,
            context,
            None,
            Some(&mut subq),
        )?;
        Ok(ev.into_owned())
    } else {
        let ev = eval_expr_inner(
            expr,
            Some(scope),
            EvalSource::Row(row),
            None,
            ctx,
            params,
            context,
        )?;
        Ok(ev.into_owned())
    }
}

/// Materializes `ctes` once for a locking `SELECT` so CTEs containing side effects (such as
/// `@var := expr` user-variable assignments) execute exactly once per statement across
/// lock-and-reverify passes.
pub fn materialize_ctes_for_select(
    store: &mut QueryStore<'_>,
    ctes: &[CteDef<'_>],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Option<CteScope>, SqlError> {
    if ctes.is_empty() {
        return Ok(None);
    }
    materialize_ctes_exec(store, ctes, ctx, params, None, None, 0).map(Some)
}

/// Evaluates `from` + `joins` + optional `where_clause` carrying each base table's canonical row
/// key alongside the combined column values.
///
/// `table_rows_by_slot[i]` MUST be `Some(keyed_rows)` for user base tables and `None` for derived
/// or virtual tables (which are materialized automatically from `store`).
#[allow(clippy::too_many_arguments)]
pub fn eval_keyed_join_with_store(
    store: &mut QueryStore<'_>,
    active_ctes: Option<&CteScope>,
    from: &TableRef<'_>,
    joins: &[JoinClause<'_>],
    where_clause: Option<&Expr<'_>>,
    table_rows_by_slot: &[Option<Vec<crate::storage::KeyedRow>>],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(QueryScope, Vec<KeyedJoinRow>), SqlError> {
    let mut tables = Vec::with_capacity(1 + joins.len());
    let mut offset = 0usize;

    let base_bt = bind_table_ref_exec(
        store,
        active_ctes,
        from,
        offset,
        table_nullable_from_joins(joins, 0),
        ctx,
        params,
        0,
    )?;
    offset += base_bt.schema.columns.len();
    tables.push(base_bt);

    for (j_idx, join) in joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        let bt = bind_table_ref_exec(
            store,
            active_ctes,
            &join.table,
            offset,
            table_nullable_from_joins(joins, t_idx),
            ctx,
            params,
            0,
        )?;
        if has_duplicate_table_alias(&tables, &bt) {
            let span = join
                .table
                .alias
                .as_ref()
                .map_or(join.table.span, |a| a.span);
            return Err(SqlError::non_unique_table_alias(&bt.alias, Some(span)));
        }
        offset += bt.schema.columns.len();
        tables.push(bt);
    }

    let scope = QueryScope {
        tables,
        total_cols: offset,
        visible_tables: None,
    };

    // Validate all ON and WHERE expressions upfront (even if 0 rows match).
    let mut uncorrelated: HashSet<(usize, usize)> = HashSet::new();
    let mut val_chain_t0 = 0usize;
    for (j_idx, join) in joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        if join.is_comma {
            val_chain_t0 = t_idx;
            continue;
        }
        if let Some(ref on_expr) = join.on {
            let on_scope = on_clause_scope(&scope, val_chain_t0..=t_idx);
            validate_expr_full(
                on_expr,
                Some(on_scope.as_ref()),
                None,
                Some(&*store),
                None,
                active_ctes,
                ctx,
                params,
                "on clause",
                false,
                false,
                None,
                0,
            )?;
            if expr_has_subquery(on_expr) {
                collect_uncorrelated_in_expr(
                    on_expr,
                    store,
                    active_ctes,
                    ctx,
                    params,
                    0,
                    &mut uncorrelated,
                );
            }
        }
    }
    if let Some(w) = where_clause {
        validate_expr_full(
            w,
            Some(&scope),
            None,
            Some(&*store),
            None,
            active_ctes,
            ctx,
            params,
            "where clause",
            false,
            false,
            None,
            0,
        )?;
        if expr_has_subquery(w) {
            collect_uncorrelated_in_expr(w, store, active_ctes, ctx, params, 0, &mut uncorrelated);
        }
    }

    let load_slot_rows = |slot: usize,
                          bt: &BoundTable,
                          store_ref: &QueryStore<'_>|
     -> Vec<(Option<Vec<u8>>, Vec<Value>)> {
        if let Some(Some(keyed)) = table_rows_by_slot.get(slot) {
            keyed
                .iter()
                .map(|(k, r)| (Some(k.clone()), r.clone()))
                .collect()
        } else {
            match &bt.source {
                BoundTableSource::Derived { rows } => {
                    rows.iter().map(|r| (None, r.clone())).collect()
                }
                BoundTableSource::Cte { rows } => rows.iter().map(|r| (None, r.clone())).collect(),
                BoundTableSource::VirtualTable => {
                    let vt_opt = match store_ref {
                        QueryStore::InMemory { virtual_tables, .. }
                        | QueryStore::Persistent { virtual_tables, .. } => *virtual_tables,
                    };
                    vt_opt
                        .and_then(|vt| vt.get(&bt.table_name.to_ascii_lowercase()))
                        .map(|t| t.rows.values().map(|r| (None, r.clone())).collect())
                        .unwrap_or_default()
                }
                BoundTableSource::UserTable => Vec::new(),
            }
        }
    };

    let mut subq_cache: HashMap<(usize, usize), CachedSubquery> = HashMap::new();
    let base_rows = load_slot_rows(0, &scope.tables[0], store);
    let mut acc: Vec<KeyedJoinRow> = base_rows
        .into_iter()
        .map(|(k, r)| KeyedJoinRow {
            keys: vec![k],
            row: r,
        })
        .collect();

    let mut left_col_count = scope.tables[0].schema.columns.len();

    let mut exec_chain_t0 = 0usize;
    for (j_idx, join) in joins.iter().enumerate() {
        ctx.check_cancelled()?;
        let t_idx = j_idx + 1;
        if join.is_comma {
            exec_chain_t0 = t_idx;
        }
        let inner_bt = &scope.tables[t_idx];
        let inner_col_count = inner_bt.schema.columns.len();
        let inner_rows = load_slot_rows(t_idx, inner_bt, store);
        let on_scope = on_clause_scope(&scope, exec_chain_t0..=t_idx);
        let on_has_subq = join.on.as_ref().is_some_and(expr_has_subquery);

        let mut next_acc: Vec<KeyedJoinRow> = Vec::new();
        match join.join_type {
            JoinType::Inner | JoinType::Cross | JoinType::Left => {
                for left_item in &acc {
                    ctx.check_cancelled()?;
                    let mut matched_any = false;
                    for (r_idx, (rk, r_row)) in inner_rows.iter().enumerate() {
                        if (r_idx & 0xFF) == 0 {
                            ctx.check_cancelled()?;
                        }
                        let mut combined = Vec::with_capacity(left_col_count + inner_col_count);
                        combined.extend_from_slice(&left_item.row);
                        combined.extend_from_slice(r_row);

                        let keep = match join.on {
                            None => true,
                            Some(ref on_expr) => {
                                if on_has_subq {
                                    let mut sq = SubqueryExecCtx {
                                        store,
                                        outer: None,
                                        ctes: active_ctes,
                                        depth: 0,
                                        cache: &mut subq_cache,
                                        uncorrelated: &uncorrelated,
                                    };
                                    eval_bool_with_upsert(
                                        on_expr,
                                        Some(on_scope.as_ref()),
                                        EvalSource::Row(&combined),
                                        None,
                                        ctx,
                                        params,
                                        "on clause",
                                        None,
                                        Some(&mut sq),
                                    )?
                                    .is_true()
                                } else {
                                    eval_bool_inner(
                                        on_expr,
                                        Some(on_scope.as_ref()),
                                        EvalSource::Row(&combined),
                                        None,
                                        ctx,
                                        params,
                                        "on clause",
                                    )?
                                    .is_true()
                                }
                            }
                        };
                        if keep {
                            matched_any = true;
                            let mut keys = Vec::with_capacity(left_item.keys.len() + 1);
                            keys.extend(left_item.keys.iter().cloned());
                            keys.push(rk.clone());
                            next_acc.push(KeyedJoinRow {
                                keys,
                                row: combined,
                            });
                        }
                    }
                    if !matched_any && join.join_type == JoinType::Left {
                        let mut combined = Vec::with_capacity(left_col_count + inner_col_count);
                        combined.extend_from_slice(&left_item.row);
                        combined.resize(left_col_count + inner_col_count, Value::Null);
                        let mut keys = Vec::with_capacity(left_item.keys.len() + 1);
                        keys.extend(left_item.keys.iter().cloned());
                        keys.push(None);
                        next_acc.push(KeyedJoinRow {
                            keys,
                            row: combined,
                        });
                    }
                }
            }
            JoinType::Right => {
                let mut right_matched = vec![false; inner_rows.len()];
                for left_item in &acc {
                    ctx.check_cancelled()?;
                    for (r_idx, (rk, r_row)) in inner_rows.iter().enumerate() {
                        if (r_idx & 0xFF) == 0 {
                            ctx.check_cancelled()?;
                        }
                        let mut combined = Vec::with_capacity(left_col_count + inner_col_count);
                        combined.extend_from_slice(&left_item.row);
                        combined.extend_from_slice(r_row);

                        let keep = match join.on {
                            None => true,
                            Some(ref on_expr) => {
                                if on_has_subq {
                                    let mut sq = SubqueryExecCtx {
                                        store,
                                        outer: None,
                                        ctes: active_ctes,
                                        depth: 0,
                                        cache: &mut subq_cache,
                                        uncorrelated: &uncorrelated,
                                    };
                                    eval_bool_with_upsert(
                                        on_expr,
                                        Some(on_scope.as_ref()),
                                        EvalSource::Row(&combined),
                                        None,
                                        ctx,
                                        params,
                                        "on clause",
                                        None,
                                        Some(&mut sq),
                                    )?
                                    .is_true()
                                } else {
                                    eval_bool_inner(
                                        on_expr,
                                        Some(on_scope.as_ref()),
                                        EvalSource::Row(&combined),
                                        None,
                                        ctx,
                                        params,
                                        "on clause",
                                    )?
                                    .is_true()
                                }
                            }
                        };
                        if keep {
                            right_matched[r_idx] = true;
                            let mut keys = Vec::with_capacity(left_item.keys.len() + 1);
                            keys.extend(left_item.keys.iter().cloned());
                            keys.push(rk.clone());
                            next_acc.push(KeyedJoinRow {
                                keys,
                                row: combined,
                            });
                        }
                    }
                }
                for (r_idx, (rk, r_row)) in inner_rows.iter().enumerate() {
                    if !right_matched[r_idx] {
                        let mut combined = Vec::with_capacity(left_col_count + inner_col_count);
                        combined.resize(left_col_count, Value::Null);
                        combined.extend_from_slice(r_row);
                        let mut keys = vec![None; t_idx];
                        keys.push(rk.clone());
                        next_acc.push(KeyedJoinRow {
                            keys,
                            row: combined,
                        });
                    }
                }
            }
        }
        acc = next_acc;
        left_col_count += inner_col_count;
    }

    if let Some(w) = where_clause {
        let w_has_subq = expr_has_subquery(w);
        let mut filtered = Vec::with_capacity(acc.len());
        for (idx, item) in acc.into_iter().enumerate() {
            if (idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let keep = if w_has_subq {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: None,
                    ctes: active_ctes,
                    depth: 0,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_bool_with_upsert(
                    w,
                    Some(&scope),
                    EvalSource::Row(&item.row),
                    None,
                    ctx,
                    params,
                    "where clause",
                    None,
                    Some(&mut sq),
                )?
                .is_true()
            } else {
                eval_bool_inner(
                    w,
                    Some(&scope),
                    EvalSource::Row(&item.row),
                    None,
                    ctx,
                    params,
                    "where clause",
                )?
                .is_true()
            };
            if keep {
                filtered.push(item);
            }
        }
        acc = filtered;
    }

    Ok((scope, acc))
}

/// Evaluates `SELECT` projection (wildcards, expressions, aliases, subqueries, user variables)
/// against an already locked & ordered batch of rows for a single-table locking read.
#[allow(clippy::too_many_arguments)]
pub fn project_locked_rows(
    store: &mut QueryStore<'_>,
    active_ctes: Option<&CteScope>,
    stmt: &SelectStmt<'_>,
    scope: &QueryScope,
    rows: Vec<Vec<Value>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let expanded = expand_select_projection(
        stmt,
        Some(scope),
        Some(&*store),
        None,
        active_ctes,
        ctx,
        params,
        0,
    )?;
    let columns: Vec<ColumnMeta> = expanded.iter().map(|e| e.meta.clone()).collect();
    let mut uncorrelated = HashSet::new();
    for item in &expanded {
        if let ExpandedSelectKind::Expr(e) = item.kind
            && expr_has_subquery(e)
        {
            collect_uncorrelated_in_expr(e, store, active_ctes, ctx, params, 0, &mut uncorrelated);
        }
    }
    let mut subq_cache: HashMap<(usize, usize), CachedSubquery> = HashMap::new();
    let mut out_rows = Vec::with_capacity(rows.len());
    for (row_idx, row) in rows.iter().enumerate() {
        if (row_idx & 0xFF) == 0 {
            ctx.check_cancelled()?;
        }
        let mut sq = SubqueryExecCtx {
            store,
            outer: None,
            ctes: active_ctes,
            depth: 0,
            cache: &mut subq_cache,
            uncorrelated: &uncorrelated,
        };
        let proj = eval_expanded_row(
            &expanded,
            scope,
            EvalSource::Row(row),
            ctx,
            params,
            Some(&mut sq),
        )?;
        out_rows.push(proj);
    }
    Ok(QueryOutput::Rows {
        columns,
        rows: out_rows,
    })
}

/// Sorts `jrows` according to `stmt.order_by`, resolving table columns, expressions, projection
/// aliases, positional integers (`ORDER BY 1`), CTEs, and subqueries — used by locking reads so
/// `ORDER BY <alias>` + `LIMIT` / `NOWAIT` / `SKIP LOCKED` never fall back to an unlocked read.
#[allow(clippy::too_many_arguments)]
pub fn sort_keyed_join_rows_for_select(
    store: &mut QueryStore<'_>,
    active_ctes: Option<&CteScope>,
    stmt: &SelectStmt<'_>,
    scope: &QueryScope,
    jrows: &mut Vec<KeyedJoinRow>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    if stmt.order_by.is_empty() || jrows.len() <= 1 {
        return Ok(());
    }
    let expanded = expand_select_projection(
        stmt,
        Some(scope),
        Some(&*store),
        None,
        active_ctes,
        ctx,
        params,
        0,
    )?;
    let aliases = AliasMap { items: &expanded };
    let mut uncorrelated = HashSet::new();
    for item in &expanded {
        if let ExpandedSelectKind::Expr(e) = item.kind
            && expr_has_subquery(e)
        {
            collect_uncorrelated_in_expr(e, store, active_ctes, ctx, params, 0, &mut uncorrelated);
        }
    }
    for ob in &stmt.order_by {
        if expr_has_subquery(&ob.expr) {
            collect_uncorrelated_in_expr(
                &ob.expr,
                store,
                active_ctes,
                ctx,
                params,
                0,
                &mut uncorrelated,
            );
        }
    }
    let mut subq_cache: HashMap<(usize, usize), CachedSubquery> = HashMap::new();
    let mut keyed: Vec<(KeyedJoinRow, Vec<Value>)> = Vec::with_capacity(jrows.len());
    for (row_idx, jr) in jrows.drain(..).enumerate() {
        if (row_idx & 0xFF) == 0 {
            ctx.check_cancelled()?;
        }
        let mut sq = SubqueryExecCtx {
            store,
            outer: None,
            ctes: active_ctes,
            depth: 0,
            cache: &mut subq_cache,
            uncorrelated: &uncorrelated,
        };
        let keys = eval_order_keys(
            stmt,
            scope,
            EvalSource::Row(&jr.row),
            &aliases,
            ctx,
            params,
            Some(&mut sq),
        )?;
        keyed.push((jr, keys));
    }
    let dirs: Vec<SortDirection> = stmt.order_by.iter().map(|o| o.direction).collect();
    keyed.sort_by(|(_, ka), (_, kb)| {
        for ((va, vb), &dir) in ka.iter().zip(kb.iter()).zip(dirs.iter()) {
            let ord = sql_cmp_values(va, vb);
            let directed = match dir {
                SortDirection::Asc => ord,
                SortDirection::Desc => ord.reverse(),
            };
            if directed != Ordering::Equal {
                return directed;
            }
        }
        Ordering::Equal
    });
    jrows.extend(keyed.into_iter().map(|(jr, _)| jr));
    Ok(())
}

/// Evaluates the full post-join SELECT pipeline (`GROUP BY`, `HAVING`, aggregates, window
/// functions, projection, `ORDER BY`, `DISTINCT`, `LIMIT`/`OFFSET`) exclusively over an
/// already-locked set of join rows, guaranteeing contended or newly-inserted unlocked rows are
/// never visible to locking reads.
#[allow(clippy::too_many_arguments)]
pub fn execute_select_from_locked_rows(
    store: &mut QueryStore<'_>,
    active_ctes: Option<&CteScope>,
    stmt: &SelectStmt<'_>,
    scope: &QueryScope,
    combined_rows: Vec<Vec<Value>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let expanded = expand_select_projection(
        stmt,
        Some(scope),
        Some(&*store),
        None,
        active_ctes,
        ctx,
        params,
        0,
    )?;
    let columns: Vec<ColumnMeta> = expanded.iter().map(|it| it.meta.clone()).collect();
    let aliases = AliasMap { items: &expanded };

    let has_agg_in_select = expanded.iter().any(|it| match it.kind {
        ExpandedSelectKind::Expr(e) => expr_has_aggregate(e),
        ExpandedSelectKind::ColumnGlobal(_) => false,
    });
    let has_agg_in_having = stmt.having.as_ref().is_some_and(expr_has_aggregate);
    let has_agg_in_order = stmt.order_by.iter().any(|ob| expr_has_aggregate(&ob.expr));
    let has_group_or_agg =
        !stmt.group_by.is_empty() || has_agg_in_select || has_agg_in_having || has_agg_in_order;

    let has_window_in_select = expanded.iter().any(|it| match it.kind {
        ExpandedSelectKind::Expr(e) => expr_has_window(e),
        ExpandedSelectKind::ColumnGlobal(_) => false,
    });
    let has_window_in_order = stmt.order_by.iter().any(|ob| expr_has_window(&ob.expr));
    let has_window = has_window_in_select || has_window_in_order;

    let mut uncorrelated = HashSet::new();
    for item in &expanded {
        if let ExpandedSelectKind::Expr(e) = item.kind
            && expr_has_subquery(e)
        {
            collect_uncorrelated_in_expr(e, store, active_ctes, ctx, params, 0, &mut uncorrelated);
        }
    }
    for g in &stmt.group_by {
        if expr_has_subquery(g) {
            collect_uncorrelated_in_expr(g, store, active_ctes, ctx, params, 0, &mut uncorrelated);
        }
    }
    if let Some(ref h) = stmt.having
        && expr_has_subquery(h)
    {
        collect_uncorrelated_in_expr(h, store, active_ctes, ctx, params, 0, &mut uncorrelated);
    }
    for ob in &stmt.order_by {
        if expr_has_subquery(&ob.expr) {
            collect_uncorrelated_in_expr(
                &ob.expr,
                store,
                active_ctes,
                ctx,
                params,
                0,
                &mut uncorrelated,
            );
        }
    }

    let mut subq_cache: HashMap<(usize, usize), CachedSubquery> = HashMap::new();
    let mut rows_with_keys: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();

    if has_group_or_agg {
        let groups: Vec<Vec<Vec<Value>>> = if stmt.group_by.is_empty() {
            vec![combined_rows]
        } else {
            let mut map: BTreeMap<Vec<GroupKey>, Vec<Vec<Value>>> = BTreeMap::new();
            for (row_idx, row) in combined_rows.into_iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let mut gkey = Vec::with_capacity(stmt.group_by.len());
                for gexpr in &stmt.group_by {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: None,
                        ctes: active_ctes,
                        depth: 0,
                        cache: &mut subq_cache,
                        uncorrelated: &uncorrelated,
                    };
                    let gv = eval_projected_with_subq(
                        gexpr,
                        Some(scope),
                        EvalSource::Row(&row),
                        Some(&aliases),
                        ctx,
                        params,
                        "group statement",
                        Some(&mut sq),
                    )?;
                    gkey.push(GroupKey(gv));
                }
                map.entry(gkey).or_default().push(row);
            }
            map.into_values().collect()
        };

        let surviving_groups: Vec<Vec<Vec<Value>>> = if let Some(ref h) = stmt.having {
            let mut kept = Vec::with_capacity(groups.len());
            for (grp_idx, group_rows) in groups.into_iter().enumerate() {
                if (grp_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let src = EvalSource::Group(&group_rows);
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: None,
                    ctes: active_ctes,
                    depth: 0,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                if eval_bool_with_upsert(
                    h,
                    Some(scope),
                    src,
                    Some(&aliases),
                    ctx,
                    params,
                    "having clause",
                    None,
                    Some(&mut sq),
                )?
                .is_true()
                {
                    kept.push(group_rows);
                }
            }
            kept
        } else {
            groups
        };

        let win_results = if has_window {
            let sources: Vec<BaseEvalSource<'_>> = surviving_groups
                .iter()
                .map(|g| BaseEvalSource::Group(g.as_slice()))
                .collect();
            Some(evaluate_windows(
                &expanded,
                &stmt.order_by,
                &sources,
                Some(scope),
                Some(&aliases),
                store,
                None,
                active_ctes,
                0,
                &mut subq_cache,
                &uncorrelated,
                ctx,
                params,
            )?)
        } else {
            None
        };

        rows_with_keys.reserve(surviving_groups.len());
        for (grp_idx, group_rows) in surviving_groups.iter().enumerate() {
            if (grp_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let src = if let Some(ref wr) = win_results {
                EvalSource::Windowed {
                    base: BaseEvalSource::Group(group_rows.as_slice()),
                    window: WindowLookup {
                        results: wr,
                        row_idx: grp_idx,
                    },
                }
            } else {
                EvalSource::Group(group_rows.as_slice())
            };
            let proj = {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: None,
                    ctes: active_ctes,
                    depth: 0,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_expanded_row(&expanded, scope, src, ctx, params, Some(&mut sq))?
            };
            let sort_keys = if !stmt.order_by.is_empty() {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: None,
                    ctes: active_ctes,
                    depth: 0,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_order_keys(stmt, scope, src, &aliases, ctx, params, Some(&mut sq))?
            } else {
                Vec::new()
            };
            rows_with_keys.push((proj, sort_keys));
        }
    } else {
        let surviving_rows: Vec<Vec<Value>> = if let Some(ref h) = stmt.having {
            let mut kept = Vec::with_capacity(combined_rows.len());
            for (row_idx, row) in combined_rows.into_iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let src = EvalSource::Row(&row);
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: None,
                    ctes: active_ctes,
                    depth: 0,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                if eval_bool_with_upsert(
                    h,
                    Some(scope),
                    src,
                    Some(&aliases),
                    ctx,
                    params,
                    "having clause",
                    None,
                    Some(&mut sq),
                )?
                .is_true()
                {
                    kept.push(row);
                }
            }
            kept
        } else {
            combined_rows
        };

        let win_results = if has_window {
            let sources: Vec<BaseEvalSource<'_>> = surviving_rows
                .iter()
                .map(|r| BaseEvalSource::Row(r.as_slice()))
                .collect();
            Some(evaluate_windows(
                &expanded,
                &stmt.order_by,
                &sources,
                Some(scope),
                Some(&aliases),
                store,
                None,
                active_ctes,
                0,
                &mut subq_cache,
                &uncorrelated,
                ctx,
                params,
            )?)
        } else {
            None
        };

        rows_with_keys.reserve(surviving_rows.len());
        for (row_idx, row) in surviving_rows.iter().enumerate() {
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let src = if let Some(ref wr) = win_results {
                EvalSource::Windowed {
                    base: BaseEvalSource::Row(row.as_slice()),
                    window: WindowLookup {
                        results: wr,
                        row_idx,
                    },
                }
            } else {
                EvalSource::Row(row.as_slice())
            };
            let proj = {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: None,
                    ctes: active_ctes,
                    depth: 0,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_expanded_row(&expanded, scope, src, ctx, params, Some(&mut sq))?
            };
            let sort_keys = if !stmt.order_by.is_empty() {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: None,
                    ctes: active_ctes,
                    depth: 0,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_order_keys(stmt, scope, src, &aliases, ctx, params, Some(&mut sq))?
            } else {
                Vec::new()
            };
            rows_with_keys.push((proj, sort_keys));
        }
    }

    if !stmt.order_by.is_empty() && rows_with_keys.len() > 1 {
        let dirs: Vec<SortDirection> = stmt.order_by.iter().map(|o| o.direction).collect();
        rows_with_keys.sort_by(|a, b| {
            for ((va, vb), &dir) in a.1.iter().zip(b.1.iter()).zip(dirs.iter()) {
                let ord = sql_cmp_values(va, vb);
                let directed = match dir {
                    SortDirection::Asc => ord,
                    SortDirection::Desc => ord.reverse(),
                };
                if directed != Ordering::Equal {
                    return directed;
                }
            }
            Ordering::Equal
        });
    }

    let mut rows: Vec<Vec<Value>> = rows_with_keys.into_iter().map(|(r, _)| r).collect();
    if stmt.distinct {
        let mut seen: BTreeMap<Vec<GroupKey>, ()> = BTreeMap::new();
        let mut unique_rows = Vec::with_capacity(rows.len());
        for (row_idx, row) in rows.into_iter().enumerate() {
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let key: Vec<GroupKey> = row.iter().cloned().map(GroupKey).collect();
            if let std::collections::btree_map::Entry::Vacant(e) = seen.entry(key) {
                e.insert(());
                unique_rows.push(row);
            }
        }
        rows = unique_rows;
    }
    if let Some(lim) = stmt.limit {
        rows = rows.into_iter().skip(lim.offset).take(lim.count).collect();
    }
    Ok(QueryOutput::Rows { columns, rows })
}

/// Attempts to recognize a simple constant equality predicate `pk = <const>` for fast O(log N)
/// point lookup in `UPDATE` / `DELETE`:
/// - `Some(Some(raw_pk))` -> single PK point lookup suffices
/// - `Some(None)` -> constant impossible predicate (e.g. `pk = NULL` or out-of-range int)
/// - `None` -> general scan needed
pub fn try_extract_dml_point_pk(
    expr: &Expr<'_>,
    schema: &TableSchema,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Option<Option<Vec<u8>>>, SqlError> {
    let Some(pk_col) = schema.pk_index else {
        return Ok(None);
    };
    let ExprKind::Binary {
        op: BinaryOp::Eq,
        left,
        right,
    } = &expr.kind
    else {
        return Ok(None);
    };

    let (col_expr, val_expr) =
        if is_pk_col_expr(left, schema, pk_col) && !expr_has_any_column(right) {
            (left.as_ref(), right.as_ref())
        } else if is_pk_col_expr(right, schema, pk_col) && !expr_has_any_column(left) {
            (right.as_ref(), left.as_ref())
        } else {
            return Ok(None);
        };
    let _ = col_expr;

    let rhs = eval_expr_inner(
        val_expr,
        None,
        EvalSource::None,
        None,
        ctx,
        params,
        "where clause",
    )?;
    let pk_type = schema.columns[pk_col].col_type;
    match classify_bound_const(pk_type, &rhs, val_expr.span)? {
        BoundConst::Null | BoundConst::BelowMin | BoundConst::AboveMax => Ok(Some(None)),
        BoundConst::Exact(val) => match encode_raw_pk_val(pk_type, &val) {
            Ok(raw_pk) => Ok(Some(Some(raw_pk))),
            Err(_) => Ok(None),
        },
        BoundConst::NonIndexable => Ok(None),
    }
}

fn is_pk_col_expr(expr: &Expr<'_>, schema: &TableSchema, pk_col: usize) -> bool {
    let ExprKind::Column {
        schema: col_schema,
        table,
        column,
    } = &expr.kind
    else {
        return false;
    };
    if col_schema.is_some() {
        return false;
    }
    if let Some(t) = table
        && !t.name.eq_ignore_ascii_case(&schema.name)
    {
        return false;
    }
    schema.columns[pk_col]
        .name
        .eq_ignore_ascii_case(column.name.as_ref())
}

// ============================================================================
// Core Expression Inspection, Validation & 3-Valued Evaluation
// ============================================================================

/// Returns `true` if `expr` recursively contains a `ScalarSubquery`, `Exists`, or `InSubquery`.
pub fn expr_has_subquery(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::ScalarSubquery(_) | ExprKind::Exists { .. } | ExprKind::InSubquery { .. } => true,
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => false,
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => expr_has_subquery(e),
        ExprKind::Binary { left, right, .. } => expr_has_subquery(left) || expr_has_subquery(right),
        ExprKind::Between {
            expr, low, high, ..
        } => expr_has_subquery(expr) || expr_has_subquery(low) || expr_has_subquery(high),
        ExprKind::InList { expr, list, .. } => {
            expr_has_subquery(expr) || list.iter().any(expr_has_subquery)
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_has_subquery(expr)
                || expr_has_subquery(pattern)
                || escape.as_deref().is_some_and(expr_has_subquery)
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            expr_has_subquery(expr) || expr_has_subquery(pattern)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_subquery)
                || when_clauses
                    .iter()
                    .any(|(c, r)| expr_has_subquery(c) || expr_has_subquery(r))
                || else_expr.as_deref().is_some_and(expr_has_subquery)
        }
        ExprKind::FuncCall { args, .. } => args.iter().any(expr_has_subquery),
        ExprKind::Aggregate { arg, .. } => arg.as_deref().is_some_and(expr_has_subquery),
        ExprKind::Window { args, over, .. } => {
            args.iter().any(expr_has_subquery)
                || over.partition_by.iter().any(expr_has_subquery)
                || over.order_by.iter().any(|ob| expr_has_subquery(&ob.expr))
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            exprs.iter().any(expr_has_subquery)
                || order_by.iter().any(|ob| expr_has_subquery(&ob.expr))
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_has_subquery(base) || expr_has_subquery(amount)
        }
    }
}

fn expr_has_any_column(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Column { .. }
        | ExprKind::Window { .. }
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::UserVar(_)
        | ExprKind::AssignUserVar { .. } => true,
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::SysVar { .. }
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => false,
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. } => expr_has_any_column(e),
        ExprKind::Binary { left, right, .. } => {
            expr_has_any_column(left) || expr_has_any_column(right)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => expr_has_any_column(expr) || expr_has_any_column(low) || expr_has_any_column(high),
        ExprKind::InList { expr, list, .. } => {
            expr_has_any_column(expr) || list.iter().any(expr_has_any_column)
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_has_any_column(expr)
                || expr_has_any_column(pattern)
                || escape.as_deref().is_some_and(expr_has_any_column)
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            expr_has_any_column(expr) || expr_has_any_column(pattern)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_any_column)
                || when_clauses
                    .iter()
                    .any(|(c, r)| expr_has_any_column(c) || expr_has_any_column(r))
                || else_expr.as_deref().is_some_and(expr_has_any_column)
        }
        ExprKind::FuncCall { args, .. } => args.iter().any(expr_has_any_column),
        ExprKind::Aggregate { arg, .. } => arg.as_deref().is_some_and(expr_has_any_column),
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            exprs.iter().any(expr_has_any_column)
                || order_by.iter().any(|ob| expr_has_any_column(&ob.expr))
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_has_any_column(base) || expr_has_any_column(amount)
        }
    }
}

fn expr_has_aggregate(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } => true,
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. } => false,
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::InSubquery { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => expr_has_aggregate(e),
        ExprKind::Binary { left, right, .. } => {
            expr_has_aggregate(left) || expr_has_aggregate(right)
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_has_aggregate(base) || expr_has_aggregate(amount)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => expr_has_aggregate(expr) || expr_has_aggregate(low) || expr_has_aggregate(high),
        ExprKind::InList { expr, list, .. } => {
            expr_has_aggregate(expr) || list.iter().any(expr_has_aggregate)
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_has_aggregate(expr)
                || expr_has_aggregate(pattern)
                || escape.as_deref().is_some_and(expr_has_aggregate)
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            expr_has_aggregate(expr) || expr_has_aggregate(pattern)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_aggregate)
                || when_clauses
                    .iter()
                    .any(|(c, r)| expr_has_aggregate(c) || expr_has_aggregate(r))
                || else_expr.as_deref().is_some_and(expr_has_aggregate)
        }
        ExprKind::FuncCall { args, .. } => args.iter().any(expr_has_aggregate),
        ExprKind::Window { args, over, .. } => {
            args.iter().any(expr_has_aggregate)
                || over.partition_by.iter().any(expr_has_aggregate)
                || over.order_by.iter().any(|ob| expr_has_aggregate(&ob.expr))
        }
    }
}

fn expr_has_window(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Window { .. } => true,
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. } => false,
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::InSubquery { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => expr_has_window(e),
        ExprKind::Binary { left, right, .. } => expr_has_window(left) || expr_has_window(right),
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_has_window(base) || expr_has_window(amount)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => expr_has_window(expr) || expr_has_window(low) || expr_has_window(high),
        ExprKind::InList { expr, list, .. } => {
            expr_has_window(expr) || list.iter().any(expr_has_window)
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_has_window(expr)
                || expr_has_window(pattern)
                || escape.as_deref().is_some_and(expr_has_window)
        }
        ExprKind::Regexp { expr, pattern, .. } => expr_has_window(expr) || expr_has_window(pattern),
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_window)
                || when_clauses
                    .iter()
                    .any(|(c, r)| expr_has_window(c) || expr_has_window(r))
                || else_expr.as_deref().is_some_and(expr_has_window)
        }
        ExprKind::FuncCall { args, .. } => args.iter().any(expr_has_window),
        ExprKind::Aggregate { arg, .. } => arg.as_deref().is_some_and(expr_has_window),
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            exprs.iter().any(expr_has_window) || order_by.iter().any(|ob| expr_has_window(&ob.expr))
        }
    }
}

fn expr_has_distinct_aggregate(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Aggregate { distinct, arg, .. } => {
            *distinct || arg.as_deref().is_some_and(expr_has_distinct_aggregate)
        }
        ExprKind::GroupConcat {
            distinct,
            exprs,
            order_by,
            ..
        } => {
            *distinct
                || exprs.iter().any(expr_has_distinct_aggregate)
                || order_by
                    .iter()
                    .any(|ob| expr_has_distinct_aggregate(&ob.expr))
        }
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. } => false,
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::InSubquery { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => expr_has_distinct_aggregate(e),
        ExprKind::Binary { left, right, .. } => {
            expr_has_distinct_aggregate(left) || expr_has_distinct_aggregate(right)
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_has_distinct_aggregate(base) || expr_has_distinct_aggregate(amount)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            expr_has_distinct_aggregate(expr)
                || expr_has_distinct_aggregate(low)
                || expr_has_distinct_aggregate(high)
        }
        ExprKind::InList { expr, list, .. } => {
            expr_has_distinct_aggregate(expr) || list.iter().any(expr_has_distinct_aggregate)
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_has_distinct_aggregate(expr)
                || expr_has_distinct_aggregate(pattern)
                || escape.as_deref().is_some_and(expr_has_distinct_aggregate)
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            expr_has_distinct_aggregate(expr) || expr_has_distinct_aggregate(pattern)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand.as_deref().is_some_and(expr_has_distinct_aggregate)
                || when_clauses
                    .iter()
                    .any(|(c, r)| expr_has_distinct_aggregate(c) || expr_has_distinct_aggregate(r))
                || else_expr
                    .as_deref()
                    .is_some_and(expr_has_distinct_aggregate)
        }
        ExprKind::FuncCall { args, .. } => args.iter().any(expr_has_distinct_aggregate),
        ExprKind::Window { args, over, .. } => {
            args.iter().any(expr_has_distinct_aggregate)
                || over.partition_by.iter().any(expr_has_distinct_aggregate)
                || over
                    .order_by
                    .iter()
                    .any(|ob| expr_has_distinct_aggregate(&ob.expr))
        }
    }
}

fn table_ref_local_alias<'a>(tref: &'a TableRef<'a>) -> Option<&'a str> {
    if let Some(ref a) = tref.alias {
        Some(a.name.as_ref())
    } else {
        match &tref.source {
            TableSource::Named { name, .. } => Some(name.name.as_ref()),
            TableSource::Derived(_) => None,
        }
    }
}

fn collect_select_outer_table_refs(
    stmt: &SelectStmt<'_>,
    scope: &QueryScope,
    out_tables: &mut HashSet<usize>,
    out_cols: &mut Vec<(usize, usize)>,
) {
    for cte in &stmt.ctes {
        collect_query_body_outer_table_refs(&cte.query, scope, out_tables, out_cols);
    }
    let mut local_aliases: Vec<&str> = Vec::with_capacity(1 + stmt.joins.len());
    if let Some(ref tref) = stmt.from {
        if let Some(alias) = table_ref_local_alias(tref) {
            local_aliases.push(alias);
        }
        if let TableSource::Derived(ref qb) = tref.source {
            collect_query_body_outer_table_refs(qb, scope, out_tables, out_cols);
        }
    }
    for j in &stmt.joins {
        if let Some(alias) = table_ref_local_alias(&j.table) {
            local_aliases.push(alias);
        }
        if let TableSource::Derived(ref qb) = j.table.source {
            collect_query_body_outer_table_refs(qb, scope, out_tables, out_cols);
        }
    }
    for proj in &stmt.projection {
        if let SelectProjectionItem::Expr { expr, .. } = proj {
            collect_expr_outer_table_refs_best_effort(
                expr,
                scope,
                &local_aliases,
                out_tables,
                out_cols,
            );
        }
    }
    for j in &stmt.joins {
        if let Some(ref on) = j.on {
            collect_expr_outer_table_refs_best_effort(
                on,
                scope,
                &local_aliases,
                out_tables,
                out_cols,
            );
        }
    }
    if let Some(ref w) = stmt.where_clause {
        collect_expr_outer_table_refs_best_effort(w, scope, &local_aliases, out_tables, out_cols);
    }
    for g in &stmt.group_by {
        collect_expr_outer_table_refs_best_effort(g, scope, &local_aliases, out_tables, out_cols);
    }
    if let Some(ref h) = stmt.having {
        collect_expr_outer_table_refs_best_effort(h, scope, &local_aliases, out_tables, out_cols);
    }
    for ob in &stmt.order_by {
        collect_expr_outer_table_refs_best_effort(
            &ob.expr,
            scope,
            &local_aliases,
            out_tables,
            out_cols,
        );
    }
}

fn collect_query_body_outer_table_refs(
    body: &QueryBody<'_>,
    scope: &QueryScope,
    out_tables: &mut HashSet<usize>,
    out_cols: &mut Vec<(usize, usize)>,
) {
    match body {
        QueryBody::Select(s) => collect_select_outer_table_refs(s, scope, out_tables, out_cols),
        QueryBody::Union(u) => {
            for cte in &u.ctes {
                collect_query_body_outer_table_refs(&cte.query, scope, out_tables, out_cols);
            }
            collect_select_outer_table_refs(&u.first, scope, out_tables, out_cols);
            for b in &u.branches {
                collect_select_outer_table_refs(&b.select, scope, out_tables, out_cols);
            }
            for ob in &u.order_by {
                collect_expr_outer_table_refs_best_effort(
                    &ob.expr,
                    scope,
                    &[],
                    out_tables,
                    out_cols,
                );
            }
        }
    }
}

fn collect_expr_outer_table_refs_best_effort(
    expr: &Expr<'_>,
    scope: &QueryScope,
    local_aliases: &[&str],
    out_tables: &mut HashSet<usize>,
    out_cols: &mut Vec<(usize, usize)>,
) {
    match &expr.kind {
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            if schema.is_none()
                && let Some(t) = table
                && local_aliases
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(t.name.as_ref()))
            {
                return;
            }
            if let Ok((t_idx, local_idx, _)) =
                scope.resolve_column(schema.as_deref(), table.as_ref(), column, "where clause")
            {
                out_tables.insert(t_idx);
                out_cols.push((t_idx, local_idx));
            }
        }
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => {}
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => {
            collect_expr_outer_table_refs_best_effort(
                e,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
        }
        ExprKind::Binary { left, right, .. } => {
            collect_expr_outer_table_refs_best_effort(
                left,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            collect_expr_outer_table_refs_best_effort(
                right,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            collect_expr_outer_table_refs_best_effort(
                expr,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            collect_expr_outer_table_refs_best_effort(
                low,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            collect_expr_outer_table_refs_best_effort(
                high,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
        }
        ExprKind::InList { expr, list, .. } => {
            collect_expr_outer_table_refs_best_effort(
                expr,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            for item in list {
                collect_expr_outer_table_refs_best_effort(
                    item,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            collect_expr_outer_table_refs_best_effort(
                expr,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            collect_expr_outer_table_refs_best_effort(
                pattern,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            if let Some(esc) = escape {
                collect_expr_outer_table_refs_best_effort(
                    esc,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            collect_expr_outer_table_refs_best_effort(
                expr,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            collect_expr_outer_table_refs_best_effort(
                pattern,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_expr_outer_table_refs_best_effort(
                    op,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
            for (c, r) in when_clauses {
                collect_expr_outer_table_refs_best_effort(
                    c,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
                collect_expr_outer_table_refs_best_effort(
                    r,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
            if let Some(el) = else_expr {
                collect_expr_outer_table_refs_best_effort(
                    el,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
        }
        ExprKind::FuncCall { args, .. } => {
            for a in args {
                collect_expr_outer_table_refs_best_effort(
                    a,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
        }
        ExprKind::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_expr_outer_table_refs_best_effort(
                    a,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
        }
        ExprKind::Window { args, over, .. } => {
            for a in args {
                collect_expr_outer_table_refs_best_effort(
                    a,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
            for p in &over.partition_by {
                collect_expr_outer_table_refs_best_effort(
                    p,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
            for ob in &over.order_by {
                collect_expr_outer_table_refs_best_effort(
                    &ob.expr,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            for e in exprs {
                collect_expr_outer_table_refs_best_effort(
                    e,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
            for ob in order_by {
                collect_expr_outer_table_refs_best_effort(
                    &ob.expr,
                    scope,
                    local_aliases,
                    out_tables,
                    out_cols,
                );
            }
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            collect_expr_outer_table_refs_best_effort(
                base,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            collect_expr_outer_table_refs_best_effort(
                amount,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
        }
        ExprKind::ScalarSubquery(q) | ExprKind::Exists { query: q, .. } => {
            collect_query_body_outer_table_refs(q, scope, out_tables, out_cols);
        }
        ExprKind::InSubquery { expr, query, .. } => {
            collect_expr_outer_table_refs_best_effort(
                expr,
                scope,
                local_aliases,
                out_tables,
                out_cols,
            );
            collect_query_body_outer_table_refs(query, scope, out_tables, out_cols);
        }
    }
}

fn collect_expr_table_refs(
    expr: &Expr<'_>,
    scope: &QueryScope,
    out_tables: &mut HashSet<usize>,
    out_cols: &mut Vec<(usize, usize)>,
) -> Result<(), SqlError> {
    match &expr.kind {
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            let (t_idx, local_idx, _) =
                scope.resolve_column(schema.as_deref(), table.as_ref(), column, "where clause")?;
            out_tables.insert(t_idx);
            out_cols.push((t_idx, local_idx));
            Ok(())
        }
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => Ok(()),
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => {
            collect_expr_table_refs(e, scope, out_tables, out_cols)
        }
        ExprKind::Binary { left, right, .. } => {
            collect_expr_table_refs(left, scope, out_tables, out_cols)?;
            collect_expr_table_refs(right, scope, out_tables, out_cols)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            collect_expr_table_refs(expr, scope, out_tables, out_cols)?;
            collect_expr_table_refs(low, scope, out_tables, out_cols)?;
            collect_expr_table_refs(high, scope, out_tables, out_cols)
        }
        ExprKind::InList { expr, list, .. } => {
            collect_expr_table_refs(expr, scope, out_tables, out_cols)?;
            for item in list {
                collect_expr_table_refs(item, scope, out_tables, out_cols)?;
            }
            Ok(())
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            collect_expr_table_refs(expr, scope, out_tables, out_cols)?;
            collect_expr_table_refs(pattern, scope, out_tables, out_cols)?;
            if let Some(esc) = escape {
                collect_expr_table_refs(esc, scope, out_tables, out_cols)?;
            }
            Ok(())
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            collect_expr_table_refs(expr, scope, out_tables, out_cols)?;
            collect_expr_table_refs(pattern, scope, out_tables, out_cols)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_expr_table_refs(op, scope, out_tables, out_cols)?;
            }
            for (c, r) in when_clauses {
                collect_expr_table_refs(c, scope, out_tables, out_cols)?;
                collect_expr_table_refs(r, scope, out_tables, out_cols)?;
            }
            if let Some(el) = else_expr {
                collect_expr_table_refs(el, scope, out_tables, out_cols)?;
            }
            Ok(())
        }
        ExprKind::FuncCall { args, .. } => {
            for a in args {
                collect_expr_table_refs(a, scope, out_tables, out_cols)?;
            }
            Ok(())
        }
        ExprKind::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_expr_table_refs(a, scope, out_tables, out_cols)?;
            }
            Ok(())
        }
        ExprKind::Window { args, over, .. } => {
            for a in args {
                collect_expr_table_refs(a, scope, out_tables, out_cols)?;
            }
            for p in &over.partition_by {
                collect_expr_table_refs(p, scope, out_tables, out_cols)?;
            }
            for ob in &over.order_by {
                collect_expr_table_refs(&ob.expr, scope, out_tables, out_cols)?;
            }
            Ok(())
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            for e in exprs {
                collect_expr_table_refs(e, scope, out_tables, out_cols)?;
            }
            for ob in order_by {
                collect_expr_table_refs(&ob.expr, scope, out_tables, out_cols)?;
            }
            Ok(())
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            collect_expr_table_refs(base, scope, out_tables, out_cols)?;
            collect_expr_table_refs(amount, scope, out_tables, out_cols)
        }
        ExprKind::ScalarSubquery(q) | ExprKind::Exists { query: q, .. } => {
            collect_query_body_outer_table_refs(q, scope, out_tables, out_cols);
            Ok(())
        }
        ExprKind::InSubquery { expr, query, .. } => {
            collect_expr_table_refs(expr, scope, out_tables, out_cols)?;
            collect_query_body_outer_table_refs(query, scope, out_tables, out_cols);
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarFunc {
    Coalesce,
    IfNull,
    NullIf,
    If,
    Lower,
    Upper,
    Length,
    CharLength,
    Concat,
    ConcatWs,
    Substring,
    Trim,
    Ltrim,
    Rtrim,
    Left,
    Right,
    Replace,
    Reverse,
    Lpad,
    Rpad,
    Instr,
    Locate,
    Abs,
    Round,
    Floor,
    Ceil,
    Mod,
    Now,
    CurrentDate,
    Year,
    Month,
    Day,
    Hour,
    Minute,
    Second,
    DateDiff,
    LastInsertId,
    RegexpLike,
    Database,
    // Block B5: binary & JSON functions
    BitLength,
    Hex,
    Unhex,
    JsonValid,
    JsonType,
    JsonExtract,
    JsonUnquote,
    JsonLength,
    JsonKeys,
    JsonObject,
    JsonArray,
    JsonSet,
    JsonInsert,
    JsonReplace,
    JsonRemove,
    JsonContains,
    JsonContainsPath,
}

fn resolve_scalar_func(name: &str) -> Option<ScalarFunc> {
    if name.eq_ignore_ascii_case("COALESCE") {
        Some(ScalarFunc::Coalesce)
    } else if name.eq_ignore_ascii_case("IFNULL") {
        Some(ScalarFunc::IfNull)
    } else if name.eq_ignore_ascii_case("NULLIF") {
        Some(ScalarFunc::NullIf)
    } else if name.eq_ignore_ascii_case("IF") {
        Some(ScalarFunc::If)
    } else if name.eq_ignore_ascii_case("LOWER") || name.eq_ignore_ascii_case("LCASE") {
        Some(ScalarFunc::Lower)
    } else if name.eq_ignore_ascii_case("UPPER") || name.eq_ignore_ascii_case("UCASE") {
        Some(ScalarFunc::Upper)
    } else if name.eq_ignore_ascii_case("LENGTH") || name.eq_ignore_ascii_case("OCTET_LENGTH") {
        Some(ScalarFunc::Length)
    } else if name.eq_ignore_ascii_case("CHAR_LENGTH")
        || name.eq_ignore_ascii_case("CHARACTER_LENGTH")
    {
        Some(ScalarFunc::CharLength)
    } else if name.eq_ignore_ascii_case("CONCAT") {
        Some(ScalarFunc::Concat)
    } else if name.eq_ignore_ascii_case("CONCAT_WS") {
        Some(ScalarFunc::ConcatWs)
    } else if name.eq_ignore_ascii_case("SUBSTRING") || name.eq_ignore_ascii_case("SUBSTR") {
        Some(ScalarFunc::Substring)
    } else if name.eq_ignore_ascii_case("TRIM") {
        Some(ScalarFunc::Trim)
    } else if name.eq_ignore_ascii_case("LTRIM") {
        Some(ScalarFunc::Ltrim)
    } else if name.eq_ignore_ascii_case("RTRIM") {
        Some(ScalarFunc::Rtrim)
    } else if name.eq_ignore_ascii_case("LEFT") {
        Some(ScalarFunc::Left)
    } else if name.eq_ignore_ascii_case("RIGHT") {
        Some(ScalarFunc::Right)
    } else if name.eq_ignore_ascii_case("REPLACE") {
        Some(ScalarFunc::Replace)
    } else if name.eq_ignore_ascii_case("REVERSE") {
        Some(ScalarFunc::Reverse)
    } else if name.eq_ignore_ascii_case("LPAD") {
        Some(ScalarFunc::Lpad)
    } else if name.eq_ignore_ascii_case("RPAD") {
        Some(ScalarFunc::Rpad)
    } else if name.eq_ignore_ascii_case("INSTR") {
        Some(ScalarFunc::Instr)
    } else if name.eq_ignore_ascii_case("LOCATE") {
        Some(ScalarFunc::Locate)
    } else if name.eq_ignore_ascii_case("ABS") {
        Some(ScalarFunc::Abs)
    } else if name.eq_ignore_ascii_case("ROUND") {
        Some(ScalarFunc::Round)
    } else if name.eq_ignore_ascii_case("FLOOR") {
        Some(ScalarFunc::Floor)
    } else if name.eq_ignore_ascii_case("CEIL") || name.eq_ignore_ascii_case("CEILING") {
        Some(ScalarFunc::Ceil)
    } else if name.eq_ignore_ascii_case("MOD") {
        Some(ScalarFunc::Mod)
    } else if name.eq_ignore_ascii_case("NOW") || name.eq_ignore_ascii_case("CURRENT_TIMESTAMP") {
        Some(ScalarFunc::Now)
    } else if name.eq_ignore_ascii_case("CURRENT_DATE") {
        Some(ScalarFunc::CurrentDate)
    } else if name.eq_ignore_ascii_case("YEAR") {
        Some(ScalarFunc::Year)
    } else if name.eq_ignore_ascii_case("MONTH") {
        Some(ScalarFunc::Month)
    } else if name.eq_ignore_ascii_case("DAY") || name.eq_ignore_ascii_case("DAYOFMONTH") {
        Some(ScalarFunc::Day)
    } else if name.eq_ignore_ascii_case("HOUR") {
        Some(ScalarFunc::Hour)
    } else if name.eq_ignore_ascii_case("MINUTE") {
        Some(ScalarFunc::Minute)
    } else if name.eq_ignore_ascii_case("SECOND") {
        Some(ScalarFunc::Second)
    } else if name.eq_ignore_ascii_case("DATEDIFF") {
        Some(ScalarFunc::DateDiff)
    } else if name.eq_ignore_ascii_case("LAST_INSERT_ID") {
        Some(ScalarFunc::LastInsertId)
    } else if name.eq_ignore_ascii_case("REGEXP_LIKE") {
        Some(ScalarFunc::RegexpLike)
    } else if name.eq_ignore_ascii_case("DATABASE") || name.eq_ignore_ascii_case("SCHEMA") {
        Some(ScalarFunc::Database)
    } else if name.eq_ignore_ascii_case("BIT_LENGTH") {
        Some(ScalarFunc::BitLength)
    } else if name.eq_ignore_ascii_case("HEX") {
        Some(ScalarFunc::Hex)
    } else if name.eq_ignore_ascii_case("UNHEX") {
        Some(ScalarFunc::Unhex)
    } else if name.eq_ignore_ascii_case("JSON_VALID") {
        Some(ScalarFunc::JsonValid)
    } else if name.eq_ignore_ascii_case("JSON_TYPE") {
        Some(ScalarFunc::JsonType)
    } else if name.eq_ignore_ascii_case("JSON_EXTRACT") {
        Some(ScalarFunc::JsonExtract)
    } else if name.eq_ignore_ascii_case("JSON_UNQUOTE") {
        Some(ScalarFunc::JsonUnquote)
    } else if name.eq_ignore_ascii_case("JSON_LENGTH") {
        Some(ScalarFunc::JsonLength)
    } else if name.eq_ignore_ascii_case("JSON_KEYS") {
        Some(ScalarFunc::JsonKeys)
    } else if name.eq_ignore_ascii_case("JSON_OBJECT") {
        Some(ScalarFunc::JsonObject)
    } else if name.eq_ignore_ascii_case("JSON_ARRAY") {
        Some(ScalarFunc::JsonArray)
    } else if name.eq_ignore_ascii_case("JSON_SET") {
        Some(ScalarFunc::JsonSet)
    } else if name.eq_ignore_ascii_case("JSON_INSERT") {
        Some(ScalarFunc::JsonInsert)
    } else if name.eq_ignore_ascii_case("JSON_REPLACE") {
        Some(ScalarFunc::JsonReplace)
    } else if name.eq_ignore_ascii_case("JSON_REMOVE") {
        Some(ScalarFunc::JsonRemove)
    } else if name.eq_ignore_ascii_case("JSON_CONTAINS") {
        Some(ScalarFunc::JsonContains)
    } else if name.eq_ignore_ascii_case("JSON_CONTAINS_PATH") {
        Some(ScalarFunc::JsonContainsPath)
    } else {
        None
    }
}

impl ScalarFunc {
    fn validate_arity(self, name: &str, argc: usize, span: Span) -> Result<(), SqlError> {
        let ok = match self {
            Self::Now | Self::CurrentDate | Self::LastInsertId | Self::Database => argc == 0,
            Self::Lower
            | Self::Upper
            | Self::Length
            | Self::CharLength
            | Self::BitLength
            | Self::Hex
            | Self::Unhex
            | Self::JsonValid
            | Self::JsonType
            | Self::JsonUnquote
            | Self::Trim
            | Self::Ltrim
            | Self::Rtrim
            | Self::Reverse
            | Self::Abs
            | Self::Floor
            | Self::Ceil
            | Self::Year
            | Self::Month
            | Self::Day
            | Self::Hour
            | Self::Minute
            | Self::Second => argc == 1,
            Self::IfNull
            | Self::NullIf
            | Self::Left
            | Self::Right
            | Self::Instr
            | Self::Mod
            | Self::DateDiff => argc == 2,
            Self::If | Self::Replace | Self::Lpad | Self::Rpad => argc == 3,
            Self::Round | Self::JsonLength | Self::JsonKeys => matches!(argc, 1 | 2),
            Self::Substring | Self::Locate | Self::JsonContains | Self::RegexpLike => {
                matches!(argc, 2 | 3)
            }
            Self::Coalesce | Self::Concat => argc >= 1,
            Self::ConcatWs | Self::JsonExtract | Self::JsonRemove => argc >= 2,
            Self::JsonContainsPath => argc >= 3,
            Self::JsonArray => true,
            Self::JsonObject => argc.is_multiple_of(2),
            Self::JsonSet | Self::JsonInsert | Self::JsonReplace => {
                argc >= 3 && (argc - 1).is_multiple_of(2)
            }
        };
        if ok {
            Ok(())
        } else {
            Err(SqlError::incorrect_param_count(name, Some(span)))
        }
    }
}

fn unknown_function_error(name: &str, span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::Unsupported,
        1305,
        "42000",
        format!("FUNCTION {name} does not exist"),
        Some(span),
    )
}

fn validate_expr(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
    allow_aggregates: bool,
) -> Result<(), SqlError> {
    validate_expr_full(
        expr,
        scope,
        aliases,
        None,
        None,
        None,
        ctx,
        params,
        context,
        allow_aggregates,
        false,
        None,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_expr_with_upsert(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
    allow_aggregates: bool,
    upsert_ctx: Option<(&TableSchema, Option<&str>)>,
) -> Result<(), SqlError> {
    validate_expr_full(
        expr,
        scope,
        aliases,
        None,
        None,
        None,
        ctx,
        params,
        context,
        allow_aggregates,
        false,
        upsert_ctx,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_expr_full(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'_>>,
    store: Option<&QueryStore<'_>>,
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
    allow_aggregates: bool,
    allow_windows: bool,
    upsert_ctx: Option<(&TableSchema, Option<&str>)>,
    depth: usize,
) -> Result<(), SqlError> {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => Ok(()),
        ExprKind::DecLit(raw) => {
            DecimalVal::parse_str(raw).map_err(|msg| {
                SqlError::scalar_out_of_range(
                    format!("Decimal literal '{raw}': {msg}"),
                    Some(expr.span),
                )
            })?;
            Ok(())
        }
        ExprKind::SysVar { name, .. } => {
            let _ = resolve_sysvar(name, ctx, expr.span)?;
            Ok(())
        }
        ExprKind::UserVar(_) => Ok(()),
        ExprKind::AssignUserVar { value, .. } => validate_expr_full(
            value,
            scope,
            aliases,
            store,
            outer,
            ctes,
            ctx,
            params,
            context,
            allow_aggregates,
            allow_windows,
            upsert_ctx,
            depth,
        ),
        ExprKind::Placeholder(idx) => {
            if *idx >= params.len() {
                Err(SqlError::unbound_placeholder(Some(expr.span)))
            } else {
                Ok(())
            }
        }
        ExprKind::Column {
            schema: col_schema,
            table,
            column,
        } => {
            if col_schema.is_none()
                && let Some((schema, Some(row_alias))) = upsert_ctx
                && let Some(t_ident) = table
                && t_ident.name.eq_ignore_ascii_case(row_alias)
            {
                if schema.find_column(column.name.as_ref()).is_none() {
                    return Err(SqlError::unknown_column(
                        &format!("{}.{}", t_ident.name, column.name),
                        context,
                        Some(column.span),
                    ));
                }
                return Ok(());
            }
            if col_schema.is_none()
                && table.is_none()
                && let Some(am) = aliases
                && let Some(item) = am.find(column.name.as_ref())
            {
                if !allow_windows
                    && let ExpandedSelectKind::Expr(e) = item.kind
                    && expr_has_window(e)
                {
                    return Err(SqlError::window_not_allowed(context, Some(column.span)));
                }
                return Ok(());
            }
            if let Some(sc) = scope {
                match sc.resolve_column(col_schema.as_deref(), table.as_ref(), column, context) {
                    Ok(_) => return Ok(()),
                    Err(e) if e.errno == 1052 => return Err(e),
                    Err(inner_err) => {
                        if let Some(out) = outer
                            && out
                                .resolve_column_type(
                                    col_schema.as_deref(),
                                    table.as_ref(),
                                    column,
                                    context,
                                )?
                                .is_some()
                        {
                            return Ok(());
                        }
                        return Err(inner_err);
                    }
                }
            }
            if let Some(out) = outer
                && out
                    .resolve_column_type(col_schema.as_deref(), table.as_ref(), column, context)?
                    .is_some()
            {
                return Ok(());
            }
            let display = format_qualified_col(col_schema.as_deref(), table.as_ref(), column);
            Err(SqlError::unknown_column(
                &display,
                context,
                Some(column.span),
            ))
        }
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. } => validate_expr_full(
            e,
            scope,
            aliases,
            store,
            outer,
            ctes,
            ctx,
            params,
            context,
            allow_aggregates,
            allow_windows,
            upsert_ctx,
            depth,
        ),
        ExprKind::Cast { expr: e, target } => {
            if let CastType::Decimal { precision, scale } = *target
                && (precision == 0
                    || precision > MAX_DECIMAL_PRECISION
                    || scale > precision
                    || scale > MAX_DECIMAL_SCALE)
            {
                return Err(SqlError::syntax(
                    format!("Invalid DECIMAL({precision},{scale}) cast target"),
                    Some(expr.span),
                ));
            }
            validate_expr_full(
                e,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )
        }
        ExprKind::Binary { left, right, .. } => {
            validate_expr_full(
                left,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            validate_expr_full(
                right,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            validate_expr_full(
                expr,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            validate_expr_full(
                low,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            validate_expr_full(
                high,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )
        }
        ExprKind::InList { expr, list, .. } => {
            validate_expr_full(
                expr,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            for item in list {
                validate_expr_full(
                    item,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    allow_windows,
                    upsert_ctx,
                    depth,
                )?;
            }
            Ok(())
        }
        ExprKind::Regexp {
            expr: target,
            pattern,
            ..
        } => {
            validate_expr_full(
                target,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            validate_expr_full(
                pattern,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )
        }
        ExprKind::Like {
            expr: target,
            pattern,
            escape,
            ..
        } => {
            validate_expr_full(
                target,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            validate_expr_full(
                pattern,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            if let Some(esc) = escape {
                validate_expr_full(
                    esc,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    allow_windows,
                    upsert_ctx,
                    depth,
                )?;
            }
            Ok(())
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                validate_expr_full(
                    op,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    allow_windows,
                    upsert_ctx,
                    depth,
                )?;
            }
            for (c, r) in when_clauses {
                validate_expr_full(
                    c,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    allow_windows,
                    upsert_ctx,
                    depth,
                )?;
                validate_expr_full(
                    r,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    allow_windows,
                    upsert_ctx,
                    depth,
                )?;
            }
            if let Some(el) = else_expr {
                validate_expr_full(
                    el,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    allow_windows,
                    upsert_ctx,
                    depth,
                )?;
            }
            Ok(())
        }
        ExprKind::FuncCall { name, args } => {
            if name.eq_ignore_ascii_case("VALUES") {
                let Some((schema, _)) = upsert_ctx else {
                    return Err(SqlError::syntax(
                        "VALUES() is only valid inside INSERT ... ON DUPLICATE KEY UPDATE",
                        Some(expr.span),
                    ));
                };
                if args.len() != 1 {
                    return Err(SqlError::syntax(
                        "Incorrect parameter count in the call to native function 'VALUES'",
                        Some(expr.span),
                    ));
                }
                let ExprKind::Column {
                    schema: _,
                    table,
                    column,
                } = &args[0].kind
                else {
                    return Err(SqlError::syntax(
                        "VALUES() requires a column name argument",
                        Some(args[0].span),
                    ));
                };
                if let Some(t) = table
                    && !t.name.eq_ignore_ascii_case(&schema.name)
                {
                    return Err(SqlError::unknown_column(
                        &format!("{}.{}", t.name, column.name),
                        context,
                        Some(column.span),
                    ));
                }
                if schema.find_column(column.name.as_ref()).is_none() {
                    return Err(SqlError::unknown_column(
                        column.name.as_ref(),
                        context,
                        Some(column.span),
                    ));
                }
                return Ok(());
            }
            let func =
                resolve_scalar_func(name).ok_or_else(|| unknown_function_error(name, expr.span))?;
            func.validate_arity(name, args.len(), expr.span)?;
            for a in args {
                validate_expr_full(
                    a,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    allow_windows,
                    upsert_ctx,
                    depth,
                )?;
            }
            Ok(())
        }
        ExprKind::Aggregate { arg, .. } => {
            if !allow_aggregates {
                return Err(SqlError::syntax(
                    format!("Invalid use of group function in {context}"),
                    Some(expr.span),
                ));
            }
            if let Some(a) = arg {
                if expr_has_window(a) {
                    return Err(SqlError::window_not_allowed(
                        "aggregate argument",
                        Some(a.span),
                    ));
                }
                if expr_has_aggregate(a) {
                    return Err(SqlError::syntax(
                        "Nested aggregate functions are not allowed",
                        Some(a.span),
                    ));
                }
                validate_expr_full(
                    a, scope, None, store, outer, ctes, ctx, params, context, false, false,
                    upsert_ctx, depth,
                )?;
            }
            Ok(())
        }
        ExprKind::Window { args, over, .. } => {
            if !allow_windows {
                return Err(SqlError::window_not_allowed(context, Some(expr.span)));
            }
            for a in args {
                validate_expr_full(
                    a,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    false,
                    upsert_ctx,
                    depth,
                )?;
            }
            for p in &over.partition_by {
                validate_expr_full(
                    p,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    false,
                    upsert_ctx,
                    depth,
                )?;
            }
            for ob in &over.order_by {
                validate_expr_full(
                    &ob.expr,
                    scope,
                    aliases,
                    store,
                    outer,
                    ctes,
                    ctx,
                    params,
                    context,
                    allow_aggregates,
                    false,
                    upsert_ctx,
                    depth,
                )?;
            }
            Ok(())
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            if !allow_aggregates {
                return Err(SqlError::syntax(
                    format!("Invalid use of group function in {context}"),
                    Some(expr.span),
                ));
            }
            for e in exprs {
                if expr_has_window(e) {
                    return Err(SqlError::window_not_allowed(
                        "aggregate argument",
                        Some(e.span),
                    ));
                }
                if expr_has_aggregate(e) {
                    return Err(SqlError::syntax(
                        "Nested aggregate functions are not allowed",
                        Some(e.span),
                    ));
                }
                validate_expr_full(
                    e, scope, None, store, outer, ctes, ctx, params, context, false, false,
                    upsert_ctx, depth,
                )?;
            }
            for ob in order_by {
                if expr_has_window(&ob.expr) {
                    return Err(SqlError::window_not_allowed(
                        "aggregate argument",
                        Some(ob.expr.span),
                    ));
                }
                if expr_has_aggregate(&ob.expr) {
                    return Err(SqlError::syntax(
                        "Nested aggregate functions are not allowed",
                        Some(ob.expr.span),
                    ));
                }
                validate_expr_full(
                    &ob.expr, scope, None, store, outer, ctes, ctx, params, context, false, false,
                    upsert_ctx, depth,
                )?;
            }
            Ok(())
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            validate_expr_full(
                base,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            validate_expr_full(
                amount,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )
        }
        ExprKind::ScalarSubquery(query) => {
            if depth + 1 > ctx.config.max_nesting {
                return Err(SqlError::limit_exceeded(
                    format!(
                        "Expression nesting exceeds maximum depth of {}",
                        ctx.config.max_nesting
                    ),
                    Some(expr.span),
                ));
            }
            let Some(st) = store else {
                return Err(SqlError::unsupported(
                    "Subqueries are not supported in this context",
                    Some(expr.span),
                ));
            };
            let child_outer = scope.map(|sc| OuterScope::Scope {
                scope: sc,
                parent: outer,
            });
            let eff_outer = child_outer.as_ref().or(outer);
            let cols =
                validate_query_body_inner(st, query, ctx, params, eff_outer, ctes, depth + 1)?;
            if cols.len() != 1 {
                return Err(SqlError::subquery_operand_columns(1, Some(expr.span)));
            }
            Ok(())
        }
        ExprKind::Exists { query, .. } => {
            if depth + 1 > ctx.config.max_nesting {
                return Err(SqlError::limit_exceeded(
                    format!(
                        "Expression nesting exceeds maximum depth of {}",
                        ctx.config.max_nesting
                    ),
                    Some(expr.span),
                ));
            }
            let Some(st) = store else {
                return Err(SqlError::unsupported(
                    "Subqueries are not supported in this context",
                    Some(expr.span),
                ));
            };
            let child_outer = scope.map(|sc| OuterScope::Scope {
                scope: sc,
                parent: outer,
            });
            let eff_outer = child_outer.as_ref().or(outer);
            let _ = validate_query_body_inner(st, query, ctx, params, eff_outer, ctes, depth + 1)?;
            Ok(())
        }
        ExprKind::InSubquery {
            expr: lhs, query, ..
        } => {
            validate_expr_full(
                lhs,
                scope,
                aliases,
                store,
                outer,
                ctes,
                ctx,
                params,
                context,
                allow_aggregates,
                allow_windows,
                upsert_ctx,
                depth,
            )?;
            if depth + 1 > ctx.config.max_nesting {
                return Err(SqlError::limit_exceeded(
                    format!(
                        "Expression nesting exceeds maximum depth of {}",
                        ctx.config.max_nesting
                    ),
                    Some(expr.span),
                ));
            }
            let Some(st) = store else {
                return Err(SqlError::unsupported(
                    "Subqueries are not supported in this context",
                    Some(expr.span),
                ));
            };
            let child_outer = scope.map(|sc| OuterScope::Scope {
                scope: sc,
                parent: outer,
            });
            let eff_outer = child_outer.as_ref().or(outer);
            let cols =
                validate_query_body_inner(st, query, ctx, params, eff_outer, ctes, depth + 1)?;
            if cols.len() != 1 {
                return Err(SqlError::subquery_operand_columns(1, Some(expr.span)));
            }
            Ok(())
        }
    }
}

fn decimal_precision(d: DecimalVal) -> u8 {
    let mut abs = d.unscaled().unsigned_abs();
    let mut digits: u8 = if abs == 0 { 1 } else { 0 };
    while abs > 0 {
        digits = digits.saturating_add(1);
        abs /= 10;
    }
    digits.max(d.scale().max(1)).min(MAX_DECIMAL_PRECISION)
}

fn merge_column_types(types: &[ColumnType]) -> ColumnType {
    if types.is_empty() {
        return ColumnType::BigInt;
    }
    if types.iter().all(|t| matches!(t, ColumnType::Json)) {
        return ColumnType::Json;
    }
    if types.iter().all(|t| {
        matches!(
            t,
            ColumnType::Blob | ColumnType::VarBinary(_) | ColumnType::Binary(_)
        )
    }) {
        if types.iter().any(|t| matches!(t, ColumnType::Blob)) {
            return ColumnType::Blob;
        }
        let max_len = types
            .iter()
            .map(|t| match *t {
                ColumnType::VarBinary(n) | ColumnType::Binary(n) => n,
                _ => 64,
            })
            .max()
            .unwrap_or(255)
            .max(1);
        return ColumnType::VarBinary(max_len);
    }
    if types.iter().any(|t| matches!(t, ColumnType::Blob)) {
        return ColumnType::Blob;
    }
    if types
        .iter()
        .any(|t| matches!(t, ColumnType::VarBinary(_) | ColumnType::Binary(_)))
    {
        let max_len = types
            .iter()
            .map(|t| match *t {
                ColumnType::VarBinary(n) | ColumnType::Binary(n) | ColumnType::Varchar(n) => n,
                _ => 64,
            })
            .max()
            .unwrap_or(255)
            .max(1);
        return ColumnType::VarBinary(max_len);
    }
    if types
        .iter()
        .any(|t| matches!(t, ColumnType::Text | ColumnType::Json))
    {
        return ColumnType::Text;
    }
    if types.iter().any(|t| matches!(t, ColumnType::Varchar(_))) {
        let max_len = types
            .iter()
            .map(|t| match *t {
                ColumnType::Varchar(n) => n,
                _ => 64,
            })
            .max()
            .unwrap_or(255)
            .max(1);
        return ColumnType::Varchar(max_len);
    }
    let all_temporal = types.iter().all(|t| {
        matches!(
            t,
            ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
        )
    });
    if all_temporal {
        return if types.iter().all(|t| matches!(t, ColumnType::Date)) {
            ColumnType::Date
        } else {
            ColumnType::DateTime
        };
    }
    let all_numeric = types.iter().all(|t| {
        matches!(
            t,
            ColumnType::TinyInt
                | ColumnType::Int
                | ColumnType::BigInt
                | ColumnType::Decimal { .. }
                | ColumnType::Double
        )
    });
    if all_numeric {
        if types.iter().any(|t| matches!(t, ColumnType::Double)) {
            return ColumnType::Double;
        }
        if types
            .iter()
            .any(|t| matches!(t, ColumnType::Decimal { .. }))
        {
            let mut max_int: u8 = 1;
            let mut max_scale: u8 = 0;
            for t in types {
                let (int_d, s) = match *t {
                    ColumnType::Decimal { precision, scale } => {
                        (precision.saturating_sub(scale), scale)
                    }
                    ColumnType::TinyInt => (3, 0),
                    ColumnType::Int => (10, 0),
                    ColumnType::BigInt => (19, 0),
                    _ => (1, 0),
                };
                max_int = max_int.max(int_d);
                max_scale = max_scale.max(s);
            }
            let max_scale = max_scale.min(MAX_DECIMAL_SCALE);
            let precision = max_int
                .saturating_add(max_scale)
                .clamp(max_scale.max(1), MAX_DECIMAL_PRECISION);
            return ColumnType::Decimal {
                precision,
                scale: max_scale,
            };
        }
        if types.iter().any(|t| matches!(t, ColumnType::BigInt)) {
            return ColumnType::BigInt;
        }
        if types.iter().any(|t| matches!(t, ColumnType::Int)) {
            return ColumnType::Int;
        }
        return ColumnType::TinyInt;
    }
    ColumnType::Varchar(255)
}

fn is_untyped_null_expr(expr: &Expr<'_>, params: &[Value]) -> bool {
    match &expr.kind {
        ExprKind::NullLit => true,
        ExprKind::Placeholder(idx) => matches!(params.get(*idx), Some(Value::Null)),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn infer_common_type(
    exprs: &[&Expr<'_>],
    scope: Option<&QueryScope>,
    store: Option<&QueryStore<'_>>,
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<
    (
        ColumnType,
        bool, /* all_not_null */
        bool, /* any_not_null */
    ),
    SqlError,
> {
    let mut non_null_types: Vec<ColumnType> = Vec::with_capacity(exprs.len());
    let mut all_not_null = !exprs.is_empty();
    let mut any_not_null = false;
    for e in exprs {
        if is_untyped_null_expr(e, params) {
            all_not_null = false;
            continue;
        }
        let (ct, nn) = infer_expr_type(e, scope, store, outer, ctes, ctx, params, depth)?;
        if nn {
            any_not_null = true;
        } else {
            all_not_null = false;
        }
        non_null_types.push(ct);
    }
    Ok((
        merge_column_types(&non_null_types),
        all_not_null,
        any_not_null,
    ))
}

#[allow(clippy::too_many_arguments)]
fn infer_expr_type(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    store: Option<&QueryStore<'_>>,
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<(ColumnType, bool /* not_null */), SqlError> {
    match &expr.kind {
        ExprKind::NullLit => Ok((ColumnType::BigInt, false)),
        ExprKind::BoolLit(_) | ExprKind::IntLit(_) => Ok((ColumnType::BigInt, true)),
        ExprKind::DecLit(raw) => {
            let d = DecimalVal::parse_str(raw).map_err(|msg| {
                SqlError::scalar_out_of_range(
                    format!("Decimal literal '{raw}': {msg}"),
                    Some(expr.span),
                )
            })?;
            Ok((
                ColumnType::Decimal {
                    precision: decimal_precision(d),
                    scale: d.scale(),
                },
                true,
            ))
        }
        ExprKind::StrLit(s) => Ok((ColumnType::Varchar(s.chars().count() as u32), true)),
        ExprKind::HexLit(bytes) => Ok((ColumnType::VarBinary(bytes.len() as u32), true)),
        ExprKind::SysVar { name, .. } => {
            let (ct, _) = resolve_sysvar(name, ctx, expr.span)?;
            Ok((ct, true))
        }
        ExprKind::UserVar(name) => {
            let val = ctx.get_user_var(name.as_ref());
            let ct = match val {
                Value::TinyInt(_) | Value::Int(_) | Value::BigInt(_) => ColumnType::BigInt,
                Value::Float(_) => ColumnType::Double,
                Value::Decimal(d) => ColumnType::Decimal {
                    precision: decimal_precision(d),
                    scale: d.scale(),
                },
                Value::Date(_) => ColumnType::Date,
                Value::DateTime(_) => ColumnType::DateTime,
                Value::Text(ref s) => ColumnType::Varchar((s.chars().count().max(16)) as u32),
                Value::Json(_) => ColumnType::Json,
                Value::Bytes(ref b) => ColumnType::VarBinary((b.len().max(16)) as u32),
                Value::Null => ColumnType::Varchar(255),
            };
            Ok((ct, false))
        }
        ExprKind::AssignUserVar { value, .. } => {
            infer_expr_type(value, scope, store, outer, ctes, ctx, params, depth)
        }
        // Stage 7:
        ExprKind::CurrentUser => {
            let disp = ctx.config.current_user_display();
            Ok((
                ColumnType::Varchar(disp.chars().count().max(16) as u32),
                true,
            ))
        }
        ExprKind::ConnectionId => Ok((ColumnType::BigInt, true)),
        ExprKind::Placeholder(idx) => {
            let val = params
                .get(*idx)
                .ok_or_else(|| SqlError::unbound_placeholder(Some(expr.span)))?;
            let ct = match val {
                Value::TinyInt(_) | Value::Int(_) | Value::BigInt(_) | Value::Null => {
                    ColumnType::BigInt
                }
                Value::Float(_) => ColumnType::Double,
                Value::Decimal(d) => ColumnType::Decimal {
                    precision: decimal_precision(*d),
                    scale: d.scale(),
                },
                Value::Date(_) => ColumnType::Date,
                Value::DateTime(_) => ColumnType::DateTime,
                Value::Text(s) => ColumnType::Varchar(s.chars().count() as u32),
                Value::Json(_) => ColumnType::Json,
                Value::Bytes(b) => ColumnType::VarBinary(b.len() as u32),
            };
            Ok((ct, !matches!(val, Value::Null)))
        }
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            if let Some(sc) = scope {
                match sc.resolve_column(schema.as_deref(), table.as_ref(), column, "field list") {
                    Ok((t_idx, local_idx, _)) => {
                        let bt = &sc.tables[t_idx];
                        let col = &bt.schema.columns[local_idx];
                        return Ok((col.col_type, col.not_null && !bt.nullable_from_join));
                    }
                    Err(e) if e.errno == 1052 => return Err(e),
                    Err(inner_err) => {
                        if let Some(out) = outer
                            && let Some(found) = out.resolve_column_type(
                                schema.as_deref(),
                                table.as_ref(),
                                column,
                                "field list",
                            )?
                        {
                            return Ok(found);
                        }
                        return Err(inner_err);
                    }
                }
            }
            if let Some(out) = outer
                && let Some(found) = out.resolve_column_type(
                    schema.as_deref(),
                    table.as_ref(),
                    column,
                    "field list",
                )?
            {
                return Ok(found);
            }
            let display = format_qualified_col(schema.as_deref(), table.as_ref(), column);
            Err(SqlError::unknown_column(
                &display,
                "field list",
                Some(column.span),
            ))
        }
        ExprKind::UnaryPos(e) | ExprKind::UnaryNeg(e) => {
            let (ct, nn) = infer_expr_type(e, scope, store, outer, ctes, ctx, params, depth)?;
            let out_ct = match ct {
                ColumnType::Double => ColumnType::Double,
                ColumnType::Decimal { precision, scale } => {
                    ColumnType::Decimal { precision, scale }
                }
                _ => ColumnType::BigInt,
            };
            Ok((out_ct, nn))
        }
        ExprKind::Cast { expr: e, target } => {
            let (_, nn) = infer_expr_type(e, scope, store, outer, ctes, ctx, params, depth)?;
            let out_ct = match *target {
                CastType::Signed | CastType::Unsigned => ColumnType::BigInt,
                CastType::Decimal { precision, scale } => ColumnType::Decimal { precision, scale },
                CastType::Char(n) => ColumnType::Varchar(n.unwrap_or(255)),
                CastType::Double => ColumnType::Double,
                CastType::Date => ColumnType::Date,
                CastType::DateTime => ColumnType::DateTime,
                CastType::Json => ColumnType::Json,
            };
            Ok((out_ct, nn))
        }
        ExprKind::ScalarSubquery(query) => {
            if depth + 1 > ctx.config.max_nesting {
                return Err(SqlError::limit_exceeded(
                    format!(
                        "Expression nesting exceeds maximum depth of {}",
                        ctx.config.max_nesting
                    ),
                    Some(expr.span),
                ));
            }
            let Some(st) = store else {
                return Err(SqlError::unsupported(
                    "Subqueries are not supported in this context",
                    Some(expr.span),
                ));
            };
            let child_outer = scope.map(|sc| OuterScope::Scope {
                scope: sc,
                parent: outer,
            });
            let eff_outer = child_outer.as_ref().or(outer);
            let cols =
                infer_query_body_columns(st, query, ctx, params, eff_outer, ctes, depth + 1)?;
            if cols.len() != 1 {
                return Err(SqlError::subquery_operand_columns(1, Some(expr.span)));
            }
            Ok((cols[0].meta.col_type, false))
        }
        ExprKind::Exists { .. } => Ok((ColumnType::BigInt, true)),
        ExprKind::Not(_)
        | ExprKind::Between { .. }
        | ExprKind::InList { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::Like { .. }
        | ExprKind::Regexp { .. } => Ok((ColumnType::BigInt, false)),
        ExprKind::IsNull { .. } => Ok((ColumnType::BigInt, true)),
        ExprKind::Binary { op, left, right } => match op {
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul => {
                let (lt, lnn) =
                    infer_expr_type(left, scope, store, outer, ctes, ctx, params, depth)?;
                let (rt, rnn) =
                    infer_expr_type(right, scope, store, outer, ctes, ctx, params, depth)?;
                let out_ct = if lt == ColumnType::Double || rt == ColumnType::Double {
                    ColumnType::Double
                } else if matches!(lt, ColumnType::Decimal { .. })
                    || matches!(rt, ColumnType::Decimal { .. })
                {
                    let ls = match lt {
                        ColumnType::Decimal { scale, .. } => scale,
                        _ => 0,
                    };
                    let rs = match rt {
                        ColumnType::Decimal { scale, .. } => scale,
                        _ => 0,
                    };
                    let out_scale = if *op == BinaryOp::Mul {
                        ls.saturating_add(rs).min(MAX_DECIMAL_SCALE)
                    } else {
                        ls.max(rs)
                    };
                    ColumnType::Decimal {
                        precision: MAX_DECIMAL_PRECISION,
                        scale: out_scale,
                    }
                } else {
                    ColumnType::BigInt
                };
                Ok((out_ct, lnn && rnn))
            }
            BinaryOp::Div => {
                let (lt, _) = infer_expr_type(left, scope, store, outer, ctes, ctx, params, depth)?;
                let (rt, _) =
                    infer_expr_type(right, scope, store, outer, ctes, ctx, params, depth)?;
                let out_ct = if lt == ColumnType::Double || rt == ColumnType::Double {
                    ColumnType::Double
                } else {
                    let ls = match lt {
                        ColumnType::Decimal { scale, .. } => scale,
                        _ => 0,
                    };
                    ColumnType::Decimal {
                        precision: MAX_DECIMAL_PRECISION,
                        scale: ls.saturating_add(4).min(MAX_DECIMAL_SCALE),
                    }
                };
                Ok((out_ct, false))
            }
            BinaryOp::Mod => {
                let (lt, _) = infer_expr_type(left, scope, store, outer, ctes, ctx, params, depth)?;
                let (rt, _) =
                    infer_expr_type(right, scope, store, outer, ctes, ctx, params, depth)?;
                let out_ct = if lt == ColumnType::Double || rt == ColumnType::Double {
                    ColumnType::Double
                } else if matches!(lt, ColumnType::Decimal { .. })
                    || matches!(rt, ColumnType::Decimal { .. })
                {
                    let ls = match lt {
                        ColumnType::Decimal { scale, .. } => scale,
                        _ => 0,
                    };
                    let rs = match rt {
                        ColumnType::Decimal { scale, .. } => scale,
                        _ => 0,
                    };
                    ColumnType::Decimal {
                        precision: MAX_DECIMAL_PRECISION,
                        scale: ls.max(rs),
                    }
                } else {
                    ColumnType::BigInt
                };
                Ok((out_ct, false))
            }
            _ => Ok((ColumnType::BigInt, false)),
        },
        ExprKind::Case {
            when_clauses,
            else_expr,
            ..
        } => {
            let mut branches: Vec<&Expr<'_>> = Vec::with_capacity(when_clauses.len() + 1);
            for (_, r) in when_clauses {
                branches.push(r);
            }
            if let Some(el) = else_expr {
                branches.push(el);
            }
            let (ct, all_nn, _) =
                infer_common_type(&branches, scope, store, outer, ctes, ctx, params, depth)?;
            Ok((ct, else_expr.is_some() && all_nn))
        }
        ExprKind::FuncCall { name, args } => {
            let func =
                resolve_scalar_func(name).ok_or_else(|| unknown_function_error(name, expr.span))?;
            func.validate_arity(name, args.len(), expr.span)?;
            match func {
                ScalarFunc::Coalesce => {
                    let refs: Vec<&Expr<'_>> = args.iter().collect();
                    let (ct, _, any_nn) =
                        infer_common_type(&refs, scope, store, outer, ctes, ctx, params, depth)?;
                    Ok((ct, any_nn))
                }
                ScalarFunc::IfNull => {
                    let refs = [&args[0], &args[1]];
                    let (ct, _, any_nn) =
                        infer_common_type(&refs, scope, store, outer, ctes, ctx, params, depth)?;
                    Ok((ct, any_nn))
                }
                ScalarFunc::NullIf => {
                    let (ct, _) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    Ok((ct, false))
                }
                ScalarFunc::If => {
                    let refs = [&args[1], &args[2]];
                    let (ct, all_nn, _) =
                        infer_common_type(&refs, scope, store, outer, ctes, ctx, params, depth)?;
                    Ok((ct, all_nn))
                }
                ScalarFunc::Lower
                | ScalarFunc::Upper
                | ScalarFunc::Trim
                | ScalarFunc::Ltrim
                | ScalarFunc::Rtrim
                | ScalarFunc::Reverse => {
                    let (ct, nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    let out = match ct {
                        ColumnType::Text => ColumnType::Text,
                        ColumnType::Varchar(n) => ColumnType::Varchar(n),
                        _ => ColumnType::Varchar(255),
                    };
                    Ok((out, nn))
                }
                ScalarFunc::Substring | ScalarFunc::Left | ScalarFunc::Right => {
                    let (ct0, mut all_nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    for a in &args[1..] {
                        let (_, nn) =
                            infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?;
                        all_nn = all_nn && nn;
                    }
                    let out = match ct0 {
                        ColumnType::Text => ColumnType::Text,
                        ColumnType::Varchar(n) => ColumnType::Varchar(n),
                        _ => ColumnType::Varchar(255),
                    };
                    Ok((out, all_nn))
                }
                ScalarFunc::Replace => {
                    let (ct0, mut all_nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    for a in &args[1..] {
                        let (_, nn) =
                            infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?;
                        all_nn = all_nn && nn;
                    }
                    let out = if ct0 == ColumnType::Text {
                        ColumnType::Text
                    } else {
                        ColumnType::Varchar(255)
                    };
                    Ok((out, all_nn))
                }
                ScalarFunc::Lpad | ScalarFunc::Rpad => {
                    let (ct0, _) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    for a in &args[1..] {
                        let _ = infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?;
                    }
                    let out = if ct0 == ColumnType::Text {
                        ColumnType::Text
                    } else {
                        ColumnType::Varchar(255)
                    };
                    Ok((out, false))
                }
                ScalarFunc::Instr | ScalarFunc::Locate => {
                    let mut all_nn = true;
                    for a in args {
                        let (_, nn) =
                            infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?;
                        all_nn = all_nn && nn;
                    }
                    Ok((ColumnType::BigInt, all_nn))
                }
                ScalarFunc::Concat => {
                    let mut all_nn = true;
                    let mut has_text = false;
                    for a in args {
                        let (ct, nn) =
                            infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?;
                        all_nn = all_nn && nn;
                        if ct == ColumnType::Text {
                            has_text = true;
                        }
                    }
                    Ok((
                        if has_text {
                            ColumnType::Text
                        } else {
                            ColumnType::Varchar(255)
                        },
                        all_nn,
                    ))
                }
                ScalarFunc::ConcatWs => {
                    let (ct0, nn0) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    let mut has_text = ct0 == ColumnType::Text;
                    for a in &args[1..] {
                        let (ct, _) =
                            infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?;
                        if ct == ColumnType::Text {
                            has_text = true;
                        }
                    }
                    Ok((
                        if has_text {
                            ColumnType::Text
                        } else {
                            ColumnType::Varchar(255)
                        },
                        nn0,
                    ))
                }
                ScalarFunc::Length
                | ScalarFunc::CharLength
                | ScalarFunc::Floor
                | ScalarFunc::Ceil => {
                    let (_, nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    Ok((ColumnType::BigInt, nn))
                }
                ScalarFunc::Abs => {
                    let (ct, nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    let out = match ct {
                        ColumnType::Double | ColumnType::Varchar(_) | ColumnType::Text => {
                            ColumnType::Double
                        }
                        ColumnType::Decimal { precision, scale } => {
                            ColumnType::Decimal { precision, scale }
                        }
                        _ => ColumnType::BigInt,
                    };
                    Ok((out, nn))
                }
                ScalarFunc::Round => {
                    let (ct, mut nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    if let Some(d_arg) = args.get(1) {
                        let (_, dnn) =
                            infer_expr_type(d_arg, scope, store, outer, ctes, ctx, params, depth)?;
                        nn = nn && dnn;
                    }
                    let out = match ct {
                        ColumnType::Double | ColumnType::Varchar(_) | ColumnType::Text => {
                            ColumnType::Double
                        }
                        ColumnType::Decimal { precision, scale } => {
                            let out_scale = match args.get(1) {
                                None
                                | Some(Expr {
                                    kind: ExprKind::UnaryNeg(_),
                                    ..
                                }) => 0,
                                Some(Expr {
                                    kind: ExprKind::IntLit(d),
                                    ..
                                }) => {
                                    if *d <= 0 {
                                        0
                                    } else {
                                        (*d).min(i128::from(scale)) as u8
                                    }
                                }
                                Some(_) => scale,
                            };
                            ColumnType::Decimal {
                                precision,
                                scale: out_scale,
                            }
                        }
                        _ => ColumnType::BigInt,
                    };
                    Ok((out, nn))
                }
                ScalarFunc::Mod => {
                    let (lt, _) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    let (rt, _) =
                        infer_expr_type(&args[1], scope, store, outer, ctes, ctx, params, depth)?;
                    let out_ct = if lt == ColumnType::Double || rt == ColumnType::Double {
                        ColumnType::Double
                    } else if matches!(lt, ColumnType::Decimal { .. })
                        || matches!(rt, ColumnType::Decimal { .. })
                    {
                        let ls = match lt {
                            ColumnType::Decimal { scale, .. } => scale,
                            _ => 0,
                        };
                        let rs = match rt {
                            ColumnType::Decimal { scale, .. } => scale,
                            _ => 0,
                        };
                        ColumnType::Decimal {
                            precision: MAX_DECIMAL_PRECISION,
                            scale: ls.max(rs),
                        }
                    } else {
                        ColumnType::BigInt
                    };
                    Ok((out_ct, false))
                }
                ScalarFunc::Now => Ok((ColumnType::DateTime, true)),
                ScalarFunc::CurrentDate => Ok((ColumnType::Date, true)),
                ScalarFunc::Year
                | ScalarFunc::Month
                | ScalarFunc::Day
                | ScalarFunc::Hour
                | ScalarFunc::Minute
                | ScalarFunc::Second
                | ScalarFunc::DateDiff
                | ScalarFunc::RegexpLike => Ok((ColumnType::BigInt, false)),
                ScalarFunc::LastInsertId => Ok((ColumnType::BigInt, true)),
                ScalarFunc::Database => Ok((ColumnType::Varchar(64), false)),
                ScalarFunc::BitLength => {
                    let (_, nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    Ok((ColumnType::BigInt, nn))
                }
                ScalarFunc::Hex => {
                    let (ct, nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    let out = match ct {
                        ColumnType::Text | ColumnType::Blob | ColumnType::Json => ColumnType::Text,
                        _ => ColumnType::Varchar(255),
                    };
                    Ok((out, nn))
                }
                ScalarFunc::Unhex => {
                    let (ct, _) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    let out = match ct {
                        ColumnType::Text | ColumnType::Blob | ColumnType::Json => ColumnType::Blob,
                        _ => ColumnType::VarBinary(255),
                    };
                    Ok((out, false))
                }
                ScalarFunc::JsonValid => {
                    let (_, nn) =
                        infer_expr_type(&args[0], scope, store, outer, ctes, ctx, params, depth)?;
                    Ok((ColumnType::BigInt, nn))
                }
                ScalarFunc::JsonType => Ok((ColumnType::Varchar(32), false)),
                ScalarFunc::JsonExtract
                | ScalarFunc::JsonKeys
                | ScalarFunc::JsonSet
                | ScalarFunc::JsonInsert
                | ScalarFunc::JsonReplace
                | ScalarFunc::JsonRemove => Ok((ColumnType::Json, false)),
                ScalarFunc::JsonObject | ScalarFunc::JsonArray => Ok((ColumnType::Json, true)),
                ScalarFunc::JsonUnquote => Ok((ColumnType::Text, false)),
                ScalarFunc::JsonLength
                | ScalarFunc::JsonContains
                | ScalarFunc::JsonContainsPath => Ok((ColumnType::BigInt, false)),
            }
        }
        ExprKind::Aggregate {
            func,
            distinct: _,
            arg,
        } => match func {
            AggFunc::CountStar | AggFunc::Count => Ok((ColumnType::BigInt, true)),
            AggFunc::Sum => {
                let arg_ct = if let Some(a) = arg {
                    infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?.0
                } else {
                    ColumnType::BigInt
                };
                let out_ct = match arg_ct {
                    ColumnType::Double => ColumnType::Double,
                    ColumnType::Decimal { scale, .. } => ColumnType::Decimal {
                        precision: MAX_DECIMAL_PRECISION,
                        scale,
                    },
                    _ => ColumnType::BigInt,
                };
                Ok((out_ct, false))
            }
            AggFunc::Avg => {
                let arg_ct = if let Some(a) = arg {
                    infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?.0
                } else {
                    ColumnType::Double
                };
                let out_ct = match arg_ct {
                    ColumnType::Decimal { scale, .. } => ColumnType::Decimal {
                        precision: MAX_DECIMAL_PRECISION,
                        scale: scale.saturating_add(4).min(MAX_DECIMAL_SCALE),
                    },
                    _ => ColumnType::Double,
                };
                Ok((out_ct, false))
            }
            AggFunc::Min | AggFunc::Max => {
                let (ct, _) = if let Some(a) = arg {
                    infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?
                } else {
                    (ColumnType::BigInt, false)
                };
                Ok((ct, false))
            }
        },
        ExprKind::Window { func, args, .. } => match func {
            WindowFunc::RowNumber
            | WindowFunc::Rank
            | WindowFunc::DenseRank
            | WindowFunc::CountStar
            | WindowFunc::Count => Ok((ColumnType::BigInt, true)),
            WindowFunc::FirstValue | WindowFunc::LastValue => {
                let (ct, _) = if let Some(a) = args.first() {
                    infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?
                } else {
                    (ColumnType::BigInt, false)
                };
                Ok((ct, false))
            }
            WindowFunc::Lag | WindowFunc::Lead => {
                let ct = if let Some(a2) = args.get(2) {
                    let mut exprs: Vec<&Expr<'_>> = Vec::with_capacity(2);
                    if let Some(a0) = args.first() {
                        exprs.push(a0);
                    }
                    exprs.push(a2);
                    infer_common_type(&exprs, scope, store, outer, ctes, ctx, params, depth)?.0
                } else if let Some(a0) = args.first() {
                    infer_expr_type(a0, scope, store, outer, ctes, ctx, params, depth)?.0
                } else {
                    ColumnType::BigInt
                };
                Ok((ct, false))
            }
            WindowFunc::Sum => {
                let arg_ct = if let Some(a) = args.first() {
                    infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?.0
                } else {
                    ColumnType::BigInt
                };
                let out_ct = match arg_ct {
                    ColumnType::Double => ColumnType::Double,
                    ColumnType::Decimal { scale, .. } => ColumnType::Decimal {
                        precision: MAX_DECIMAL_PRECISION,
                        scale,
                    },
                    _ => ColumnType::BigInt,
                };
                Ok((out_ct, false))
            }
            WindowFunc::Avg => {
                let arg_ct = if let Some(a) = args.first() {
                    infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?.0
                } else {
                    ColumnType::Double
                };
                let out_ct = match arg_ct {
                    ColumnType::Decimal { scale, .. } => ColumnType::Decimal {
                        precision: MAX_DECIMAL_PRECISION,
                        scale: scale.saturating_add(4).min(MAX_DECIMAL_SCALE),
                    },
                    _ => ColumnType::Double,
                };
                Ok((out_ct, false))
            }
            WindowFunc::Min | WindowFunc::Max => {
                let (ct, _) = if let Some(a) = args.first() {
                    infer_expr_type(a, scope, store, outer, ctes, ctx, params, depth)?
                } else {
                    (ColumnType::BigInt, false)
                };
                Ok((ct, false))
            }
        },
        ExprKind::GroupConcat { .. } => Ok((ColumnType::Text, false)),
        ExprKind::DateAddSub {
            base, amount, unit, ..
        } => {
            let (base_ct, _) =
                infer_expr_type(base, scope, store, outer, ctes, ctx, params, depth)?;
            let _ = infer_expr_type(amount, scope, store, outer, ctes, ctx, params, depth)?;
            let is_date_unit = matches!(
                unit,
                IntervalUnit::Day
                    | IntervalUnit::Week
                    | IntervalUnit::Month
                    | IntervalUnit::Quarter
                    | IntervalUnit::Year
            );
            let out_ct = match base_ct {
                ColumnType::Date if is_date_unit => ColumnType::Date,
                ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp => {
                    ColumnType::DateTime
                }
                _ => ColumnType::Varchar(26),
            };
            Ok((out_ct, false))
        }
    }
}

fn check_col_const_type_compat(
    col_type: ColumnType,
    rhs: &EvalValue<'_>,
    span: Span,
) -> Result<(), SqlError> {
    match (col_type, rhs) {
        (_, EvalValue::Null) => Ok(()),
        (
            ColumnType::TinyInt
            | ColumnType::Int
            | ColumnType::BigInt
            | ColumnType::Double
            | ColumnType::Decimal { .. },
            EvalValue::Int(_) | EvalValue::Float(_) | EvalValue::Bool(_) | EvalValue::Decimal(_),
        ) => Ok(()),
        (
            ColumnType::TinyInt
            | ColumnType::Int
            | ColumnType::BigInt
            | ColumnType::Double
            | ColumnType::Decimal { .. },
            EvalValue::Text(s),
        ) => {
            // Stage 7: allow exact numeric strings (e.g. PHP PDO default PARAM_STR bindings).
            if s.trim().parse::<i128>().is_ok()
                || DecimalVal::parse_str(s).is_ok()
                || s.trim().parse::<f64>().is_ok_and(f64::is_finite)
            {
                Ok(())
            } else {
                Err(SqlError::type_error(
                    "Cannot compare numeric column against string literal",
                    Some(span),
                ))
            }
        }
        (
            ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp,
            EvalValue::Date(_) | EvalValue::DateTime(_),
        ) => Ok(()),
        (ColumnType::Date, EvalValue::Text(s)) => {
            if parse_date_str(s).is_ok() || parse_datetime_str(s).is_ok() {
                Ok(())
            } else {
                Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1292,
                    "22007",
                    format!("Incorrect DATE value: '{s}'"),
                    Some(span),
                ))
            }
        }
        (ColumnType::DateTime | ColumnType::Timestamp, EvalValue::Text(s)) => {
            if parse_datetime_str(s).is_ok() {
                Ok(())
            } else {
                Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1292,
                    "22007",
                    format!("Incorrect DATETIME value: '{s}'"),
                    Some(span),
                ))
            }
        }
        (
            ColumnType::Varchar(_) | ColumnType::Text,
            EvalValue::Text(_) | EvalValue::Bytes(_) | EvalValue::RawStringBytes(_),
        ) => Ok(()),
        (
            ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob,
            EvalValue::Bytes(_) | EvalValue::RawStringBytes(_) | EvalValue::Text(_),
        ) => Ok(()),
        (ColumnType::Json, _) => Ok(()),
        (
            ColumnType::TinyInt
            | ColumnType::Int
            | ColumnType::BigInt
            | ColumnType::Double
            | ColumnType::Decimal { .. },
            EvalValue::Bytes(_),
        ) => Ok(()),
        (
            ColumnType::Varchar(_) | ColumnType::Text,
            EvalValue::Int(_) | EvalValue::Float(_) | EvalValue::Bool(_) | EvalValue::Decimal(_),
        ) => Err(SqlError::type_error(
            "Cannot compare VARCHAR column against numeric literal",
            Some(span),
        )),
        _ => Err(SqlError::type_error(
            "Cannot compare incompatible column and literal types",
            Some(span),
        )),
    }
}

fn eval_to_json_value(val: &EvalValue<'_>, span: Span) -> Result<JsonValue, SqlError> {
    match val {
        EvalValue::Null => Ok(JsonValue::Null),
        EvalValue::Bool(b) => Ok(JsonValue::Bool(*b)),
        EvalValue::Int(n) => Ok(i64::try_from(*n)
            .map(JsonValue::Int)
            .unwrap_or_else(|_| JsonValue::Double(*n as f64))),
        EvalValue::Float(f) => {
            if !f.is_finite() {
                return Err(SqlError::invalid_json_text(
                    "Invalid JSON number (NaN/Inf)",
                    Some(span),
                ));
            }
            Ok(JsonValue::Double(normalize_f64(*f)))
        }
        EvalValue::Decimal(d) => {
            if d.scale() == 0
                && let Ok(i) = i64::try_from(d.unscaled())
            {
                Ok(JsonValue::Int(i))
            } else {
                Ok(JsonValue::Double(normalize_f64(d.to_f64())))
            }
        }
        EvalValue::Date(days) => Ok(JsonValue::String(format_date(*days))),
        EvalValue::DateTime(us) => Ok(JsonValue::String(format_datetime(*us))),
        EvalValue::Text(s) => Ok(JsonValue::String(s.as_ref().to_owned())),
        EvalValue::Json(s) => parse_json(s, Some(span)),
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => {
            Ok(JsonValue::String(String::from_utf8_lossy(b).into_owned()))
        }
    }
}

fn eval_to_json_doc(
    val: &EvalValue<'_>,
    func_name: &str,
    arg_pos: usize,
    span: Span,
) -> Result<JsonValue, SqlError> {
    match val {
        EvalValue::Json(s) | EvalValue::Text(s) => parse_json(s, Some(span)).map_err(|err| {
            SqlError::invalid_json_text_in_param(
                format!(
                    "Invalid JSON text in argument {arg_pos} to function {func_name}: {}",
                    err.message
                ),
                Some(span),
            )
        }),
        _ => Err(SqlError::invalid_json_data_type(Some(span))),
    }
}

fn compare_eval_values(
    l: &EvalValue<'_>,
    r: &EvalValue<'_>,
    op: BinaryOp,
    span: Span,
) -> Result<TriBool, SqlError> {
    if matches!(l, EvalValue::Null) || matches!(r, EvalValue::Null) {
        return Ok(TriBool::Unknown);
    }
    let ord = match (l, r) {
        (EvalValue::Int(a), EvalValue::Int(b)) => a.cmp(b),
        (EvalValue::Bool(a), EvalValue::Bool(b)) => a.cmp(b),
        (EvalValue::Bool(a), EvalValue::Int(b)) => i128::from(*a).cmp(b),
        (EvalValue::Int(a), EvalValue::Bool(b)) => a.cmp(&i128::from(*b)),
        (EvalValue::Decimal(a), EvalValue::Decimal(b)) => a.cmp_numeric(*b),
        (EvalValue::Decimal(a), EvalValue::Int(b)) => a.cmp_numeric(DecimalVal::from_i128(*b)),
        (EvalValue::Int(a), EvalValue::Decimal(b)) => DecimalVal::from_i128(*a).cmp_numeric(*b),
        (EvalValue::Decimal(a), EvalValue::Bool(b)) => {
            a.cmp_numeric(DecimalVal::from_i128(i128::from(*b)))
        }
        (EvalValue::Bool(a), EvalValue::Decimal(b)) => {
            DecimalVal::from_i128(i128::from(*a)).cmp_numeric(*b)
        }
        (EvalValue::Float(a), EvalValue::Float(b)) => {
            normalize_f64(*a).total_cmp(&normalize_f64(*b))
        }
        (EvalValue::Int(a), EvalValue::Float(b)) => {
            normalize_f64(*a as f64).total_cmp(&normalize_f64(*b))
        }
        (EvalValue::Float(a), EvalValue::Int(b)) => {
            normalize_f64(*a).total_cmp(&normalize_f64(*b as f64))
        }
        (EvalValue::Bool(a), EvalValue::Float(b)) => {
            normalize_f64(f64::from(u8::from(*a))).total_cmp(&normalize_f64(*b))
        }
        (EvalValue::Float(a), EvalValue::Bool(b)) => {
            normalize_f64(*a).total_cmp(&normalize_f64(f64::from(u8::from(*b))))
        }
        (EvalValue::Decimal(a), EvalValue::Float(b)) => {
            normalize_f64(a.to_f64()).total_cmp(&normalize_f64(*b))
        }
        (EvalValue::Float(a), EvalValue::Decimal(b)) => {
            normalize_f64(*a).total_cmp(&normalize_f64(b.to_f64()))
        }
        (EvalValue::Date(a), EvalValue::Date(b)) => a.cmp(b),
        (EvalValue::DateTime(a), EvalValue::DateTime(b)) => a.cmp(b),
        (EvalValue::Date(a), EvalValue::DateTime(b)) => (i64::from(*a) * MICROS_PER_DAY).cmp(b),
        (EvalValue::DateTime(a), EvalValue::Date(b)) => a.cmp(&(i64::from(*b) * MICROS_PER_DAY)),
        (EvalValue::Date(a), EvalValue::Text(s)) => {
            if let Ok(b) = parse_date_str(s) {
                a.cmp(&b)
            } else if let Ok(b_us) = parse_datetime_str(s) {
                (i64::from(*a) * MICROS_PER_DAY).cmp(&b_us)
            } else {
                return Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1292,
                    "22007",
                    format!("Incorrect DATE value: '{s}'"),
                    Some(span),
                ));
            }
        }
        (EvalValue::Text(s), EvalValue::Date(b)) => {
            if let Ok(a) = parse_date_str(s) {
                a.cmp(b)
            } else if let Ok(a_us) = parse_datetime_str(s) {
                a_us.cmp(&(i64::from(*b) * MICROS_PER_DAY))
            } else {
                return Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1292,
                    "22007",
                    format!("Incorrect DATE value: '{s}'"),
                    Some(span),
                ));
            }
        }
        (EvalValue::DateTime(a), EvalValue::Text(s)) => match parse_datetime_str(s) {
            Ok(b_us) => a.cmp(&b_us),
            Err(_) => {
                return Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1292,
                    "22007",
                    format!("Incorrect DATETIME value: '{s}'"),
                    Some(span),
                ));
            }
        },
        (EvalValue::Text(s), EvalValue::DateTime(b)) => match parse_datetime_str(s) {
            Ok(a_us) => a_us.cmp(b),
            Err(_) => {
                return Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1292,
                    "22007",
                    format!("Incorrect DATETIME value: '{s}'"),
                    Some(span),
                ));
            }
        },
        (EvalValue::Text(a), EvalValue::Text(b)) => a.as_ref().cmp(b.as_ref()),
        (
            EvalValue::Bytes(a) | EvalValue::RawStringBytes(a),
            EvalValue::Bytes(b) | EvalValue::RawStringBytes(b),
        ) => a.as_ref().cmp(b.as_ref()),
        (EvalValue::Bytes(a) | EvalValue::RawStringBytes(a), EvalValue::Text(b)) => {
            a.as_ref().cmp(b.as_bytes())
        }
        (EvalValue::Text(a), EvalValue::Bytes(b) | EvalValue::RawStringBytes(b)) => {
            a.as_bytes().cmp(b.as_ref())
        }
        (EvalValue::Bytes(a), EvalValue::Int(b)) => match bytes_to_u64_be(a) {
            Some(u) => i128::from(u).cmp(b),
            None => Ordering::Greater,
        },
        (EvalValue::Int(a), EvalValue::Bytes(b)) => match bytes_to_u64_be(b) {
            Some(u) => a.cmp(&i128::from(u)),
            None => Ordering::Less,
        },
        (EvalValue::Bytes(a), EvalValue::Bool(b)) => match bytes_to_u64_be(a) {
            Some(u) => i128::from(u).cmp(&i128::from(*b)),
            None => Ordering::Greater,
        },
        (EvalValue::Bool(a), EvalValue::Bytes(b)) => match bytes_to_u64_be(b) {
            Some(u) => i128::from(*a).cmp(&i128::from(u)),
            None => Ordering::Less,
        },
        (EvalValue::Bytes(a), EvalValue::Float(b)) => match bytes_to_u64_be(a) {
            Some(u) => normalize_f64(u as f64).total_cmp(&normalize_f64(*b)),
            None => Ordering::Greater,
        },
        (EvalValue::Float(a), EvalValue::Bytes(b)) => match bytes_to_u64_be(b) {
            Some(u) => normalize_f64(*a).total_cmp(&normalize_f64(u as f64)),
            None => Ordering::Less,
        },
        (EvalValue::Bytes(a), EvalValue::Decimal(b)) => match bytes_to_u64_be(a) {
            Some(u) => DecimalVal::from_i128(i128::from(u)).cmp_numeric(*b),
            None => Ordering::Greater,
        },
        (EvalValue::Decimal(a), EvalValue::Bytes(b)) => match bytes_to_u64_be(b) {
            Some(u) => a.cmp_numeric(DecimalVal::from_i128(i128::from(u))),
            None => Ordering::Less,
        },
        (EvalValue::Json(a), EvalValue::Json(b)) => json_compare_str(a, b),
        (EvalValue::Json(a), other) => {
            let ja = parse_json(a, Some(span))?;
            let jb = eval_to_json_value(other, span)?;
            json_compare(&ja, &jb)
        }
        (other, EvalValue::Json(b)) => {
            let ja = eval_to_json_value(other, span)?;
            let jb = parse_json(b, Some(span))?;
            json_compare(&ja, &jb)
        }
        // Stage 7: allow comparing numeric values against exact numeric strings (PDO PARAM_STR).
        (EvalValue::Int(a), EvalValue::Text(s)) => {
            if let Ok(b) = s.trim().parse::<i128>() {
                a.cmp(&b)
            } else if let Ok(d) = DecimalVal::parse_str(s) {
                DecimalVal::from_i128(*a).cmp_numeric(d)
            } else if let Ok(b) = s.trim().parse::<f64>()
                && b.is_finite()
            {
                normalize_f64(*a as f64).total_cmp(&normalize_f64(b))
            } else {
                return Err(SqlError::type_error(
                    "Cannot compare incompatible types (string vs numeric)",
                    Some(span),
                ));
            }
        }
        (EvalValue::Text(s), EvalValue::Int(b)) => {
            if let Ok(a) = s.trim().parse::<i128>() {
                a.cmp(b)
            } else if let Ok(d) = DecimalVal::parse_str(s) {
                d.cmp_numeric(DecimalVal::from_i128(*b))
            } else if let Ok(a) = s.trim().parse::<f64>()
                && a.is_finite()
            {
                normalize_f64(a).total_cmp(&normalize_f64(*b as f64))
            } else {
                return Err(SqlError::type_error(
                    "Cannot compare incompatible types (string vs numeric)",
                    Some(span),
                ));
            }
        }
        (EvalValue::Decimal(a), EvalValue::Text(s)) => {
            if let Ok(b) = DecimalVal::parse_str(s) {
                a.cmp_numeric(b)
            } else if let Ok(b) = s.trim().parse::<f64>()
                && b.is_finite()
            {
                normalize_f64(a.to_f64()).total_cmp(&normalize_f64(b))
            } else {
                return Err(SqlError::type_error(
                    "Cannot compare incompatible types (string vs numeric)",
                    Some(span),
                ));
            }
        }
        (EvalValue::Text(s), EvalValue::Decimal(b)) => {
            if let Ok(a) = DecimalVal::parse_str(s) {
                a.cmp_numeric(*b)
            } else if let Ok(a) = s.trim().parse::<f64>()
                && a.is_finite()
            {
                normalize_f64(a).total_cmp(&normalize_f64(b.to_f64()))
            } else {
                return Err(SqlError::type_error(
                    "Cannot compare incompatible types (string vs numeric)",
                    Some(span),
                ));
            }
        }
        (EvalValue::Float(a), EvalValue::Text(s)) => {
            if let Ok(b) = s.trim().parse::<f64>()
                && b.is_finite()
            {
                normalize_f64(*a).total_cmp(&normalize_f64(b))
            } else {
                return Err(SqlError::type_error(
                    "Cannot compare incompatible types (string vs numeric)",
                    Some(span),
                ));
            }
        }
        (EvalValue::Text(s), EvalValue::Float(b)) => {
            if let Ok(a) = s.trim().parse::<f64>()
                && a.is_finite()
            {
                normalize_f64(a).total_cmp(&normalize_f64(*b))
            } else {
                return Err(SqlError::type_error(
                    "Cannot compare incompatible types (string vs numeric)",
                    Some(span),
                ));
            }
        }
        _ => {
            return Err(SqlError::type_error(
                "Cannot compare incompatible types",
                Some(span),
            ));
        }
    };
    let b = match op {
        BinaryOp::Eq => ord == Ordering::Equal,
        BinaryOp::Neq => ord != Ordering::Equal,
        BinaryOp::Lt => ord == Ordering::Less,
        BinaryOp::LtEq => ord != Ordering::Greater,
        BinaryOp::Gt => ord == Ordering::Greater,
        BinaryOp::GtEq => ord != Ordering::Less,
        _ => unreachable!(),
    };
    Ok(TriBool::from_bool(b))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LikeToken {
    AnySeq,
    AnyChar,
    Literal(char),
}

fn parse_like_tokens(pat: &str, escape: Option<char>) -> Vec<LikeToken> {
    let mut tokens = Vec::with_capacity(pat.len());
    let mut chars = pat.chars();
    while let Some(c) = chars.next() {
        if Some(c) == escape {
            tokens.push(LikeToken::Literal(chars.next().unwrap_or(c)));
        } else if c == '%' {
            if tokens.last() != Some(&LikeToken::AnySeq) {
                tokens.push(LikeToken::AnySeq);
            }
        } else if c == '_' {
            tokens.push(LikeToken::AnyChar);
        } else {
            tokens.push(LikeToken::Literal(c));
        }
    }
    tokens
}

#[inline]
fn like_char_eq(a: char, b: char, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

/// Iterative O(N*M) two-pointer UTF-8 SQL `LIKE` matcher (zero recursion, zero exponential
/// backtracking on repeated `%` wildcards).
fn sql_like_match_inner(
    text: &str,
    pat: &str,
    escape: Option<char>,
    case_insensitive: bool,
) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p = parse_like_tokens(pat, escape);
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                LikeToken::AnySeq => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                LikeToken::AnyChar => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                LikeToken::Literal(pc) if like_char_eq(t[ti], pc, case_insensitive) => {
                    ti += 1;
                    pi += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == LikeToken::AnySeq {
        pi += 1;
    }
    pi == p.len()
}

/// Public O(N*M) UTF-8 SQL `LIKE` matcher (ASCII case-insensitive, used by `SHOW ... LIKE`).
pub fn sql_like_match(text: &str, pattern: &str, escape: char) -> bool {
    sql_like_match_inner(text, pattern, Some(escape), true)
}

fn parse_leading_int_nonstrict(s: &str) -> i128 {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    let mut pos = 0usize;
    let neg = match bytes.first() {
        Some(b'-') => {
            pos = 1;
            true
        }
        Some(b'+') => {
            pos = 1;
            false
        }
        _ => false,
    };
    let start = pos;
    let mut acc: i128 = 0;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        let d = i128::from(bytes[pos] - b'0');
        acc = acc.saturating_mul(10).saturating_add(d);
        pos += 1;
    }
    if pos == start {
        return 0;
    }
    if neg { acc.saturating_neg() } else { acc }
}

/// Parses a leading MySQL-compatible finite decimal/scientific numeric prefix from `s`,
/// returning `0.0` if no digits are present (never accepting `"inf"` / `"nan"` words).
fn parse_leading_f64_mysql(s: &str) -> f64 {
    let trimmed = s.trim_start();
    let bytes = trimmed.as_bytes();
    let mut pos = 0usize;
    if matches!(bytes.first(), Some(b'+' | b'-')) {
        pos = 1;
    }
    let mut has_digits = false;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        has_digits = true;
        pos += 1;
    }
    if pos < bytes.len() && bytes[pos] == b'.' {
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            has_digits = true;
            pos += 1;
        }
    }
    if !has_digits {
        return 0.0;
    }
    if pos < bytes.len() && matches!(bytes[pos], b'e' | b'E') {
        let exp_start = pos;
        pos += 1;
        if pos < bytes.len() && matches!(bytes[pos], b'+' | b'-') {
            pos += 1;
        }
        let exp_digits_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == exp_digits_start {
            pos = exp_start;
        }
    }
    match trimmed[..pos].parse::<f64>() {
        Ok(f) if f.is_finite() => f,
        Ok(f) if f.is_infinite() => f.signum(),
        _ => 0.0,
    }
}

fn eval_cast_to_i128(
    val: &EvalValue<'_>,
    target_label: &str,
    strict_mode: bool,
    span: Span,
) -> Result<i128, SqlError> {
    match val {
        EvalValue::Null => unreachable!("NULL handled by eval_cast_value"),
        EvalValue::Int(n) => Ok(*n),
        EvalValue::Bool(b) => Ok(i128::from(*b)),
        EvalValue::Decimal(d) => Ok(d.to_i128_rounded()),
        EvalValue::Float(f) => {
            if !f.is_finite() {
                return Err(SqlError::scalar_out_of_range(
                    format!("{target_label} value is out of range"),
                    Some(span),
                ));
            }
            let r = f.round();
            const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
            if (-TWO_POW_63..TWO_POW_63).contains(&r) {
                Ok(i128::from(r as i64))
            } else {
                Err(SqlError::scalar_out_of_range(
                    format!("{target_label} value is out of range"),
                    Some(span),
                ))
            }
        }
        EvalValue::Date(days) => {
            let (y, m, d) = days_to_ymd(*days);
            Ok(i128::from(y) * 10_000 + i128::from(m) * 100 + i128::from(d))
        }
        EvalValue::DateTime(us) => {
            let micros = us.rem_euclid(1_000_000);
            let rounded_us = if micros >= 500_000 {
                us.saturating_add(1_000_000 - micros)
            } else {
                *us
            };
            let (y, m, d, hh, mm, ss, _) = datetime_to_ymdhms_us(rounded_us);
            Ok(i128::from(y) * 10_000_000_000
                + i128::from(m) * 100_000_000
                + i128::from(d) * 1_000_000
                + i128::from(hh) * 10_000
                + i128::from(mm) * 100
                + i128::from(ss))
        }
        EvalValue::Json(s) => match parse_json(s, Some(span)) {
            Ok(JsonValue::Int(n)) => Ok(i128::from(n)),
            Ok(JsonValue::Double(f)) if f.is_finite() => Ok(f.round() as i128),
            Ok(JsonValue::Bool(b)) => Ok(i128::from(b)),
            Ok(JsonValue::String(inner)) => eval_cast_to_i128(
                &EvalValue::Text(Cow::Owned(inner)),
                target_label,
                strict_mode,
                span,
            ),
            _ if !strict_mode => Ok(0),
            _ => Err(SqlError::invalid_cast_value(target_label, s, Some(span))),
        },
        EvalValue::RawStringBytes(_) => Err(SqlError::invalid_cast_value(
            target_label,
            "<binary>",
            Some(span),
        )),
        EvalValue::Bytes(b) => match bytes_to_u64_be(b) {
            Some(u) => Ok(i128::from(u)),
            None => {
                if let Ok(s) = std::str::from_utf8(b) {
                    eval_cast_to_i128(
                        &EvalValue::Text(Cow::Borrowed(s)),
                        target_label,
                        strict_mode,
                        span,
                    )
                } else {
                    Err(SqlError::scalar_out_of_range(
                        format!("{target_label} value is out of range"),
                        Some(span),
                    ))
                }
            }
        },
        EvalValue::Text(s) => {
            let trimmed = s.trim();
            if let Ok(n) = trimmed.parse::<i128>() {
                Ok(n)
            } else if let Ok(d) = DecimalVal::parse_str(trimmed) {
                Ok(d.to_i128_rounded())
            } else if let Ok(f) = trimmed.parse::<f64>()
                && f.is_finite()
            {
                let r = f.round();
                const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
                if (-TWO_POW_63..TWO_POW_63).contains(&r) {
                    Ok(i128::from(r as i64))
                } else {
                    Err(SqlError::scalar_out_of_range(
                        format!("{target_label} value is out of range: '{s}'"),
                        Some(span),
                    ))
                }
            } else if !strict_mode {
                Ok(parse_leading_int_nonstrict(s))
            } else {
                let body = trimmed
                    .strip_prefix('-')
                    .or_else(|| trimmed.strip_prefix('+'))
                    .unwrap_or(trimmed);
                if !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit()) {
                    Err(SqlError::scalar_out_of_range(
                        format!("{target_label} value is out of range: '{s}'"),
                        Some(span),
                    ))
                } else {
                    Err(SqlError::invalid_cast_value(target_label, s, Some(span)))
                }
            }
        }
    }
}

fn eval_cast_value(
    val: EvalValue<'_>,
    target: CastType,
    strict_mode: bool,
    span: Span,
) -> Result<EvalValue<'static>, SqlError> {
    if matches!(val, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    match target {
        CastType::Signed => {
            let n = eval_cast_to_i128(&val, "SIGNED", strict_mode, span)?;
            let v = i64::try_from(n).map_err(|_| {
                SqlError::scalar_out_of_range(
                    format!("BIGINT value is out of range: {n}"),
                    Some(span),
                )
            })?;
            Ok(EvalValue::Int(i128::from(v)))
        }
        CastType::Unsigned => {
            let n = eval_cast_to_i128(&val, "UNSIGNED", strict_mode, span)?;
            if n < 0 {
                return Err(SqlError::scalar_out_of_range(
                    format!("UNSIGNED value is out of range: {n}"),
                    Some(span),
                ));
            }
            let v = i64::try_from(n).map_err(|_| {
                SqlError::scalar_out_of_range(
                    format!("UNSIGNED value is out of range: {n}"),
                    Some(span),
                )
            })?;
            Ok(EvalValue::Int(i128::from(v)))
        }
        CastType::Decimal { precision, scale } => {
            let dec = match &val {
                EvalValue::Null => unreachable!(),
                EvalValue::Decimal(d) => *d,
                EvalValue::Int(n) => DecimalVal::from_i128(*n),
                EvalValue::Bool(b) => DecimalVal::from_i128(i128::from(*b)),
                EvalValue::Float(f) => {
                    if !f.is_finite() || f.abs() >= 1e38 {
                        return Err(SqlError::scalar_out_of_range(
                            format!("DECIMAL({precision},{scale}) value is out of range"),
                            Some(span),
                        ));
                    }
                    let norm = normalize_f64(*f);
                    let fmt_prec = (usize::from(scale) + 4).min(usize::from(MAX_DECIMAL_SCALE));
                    DecimalVal::parse_str(&format!("{norm}"))
                        .or_else(|_| DecimalVal::parse_str(&format!("{norm:.fmt_prec$}")))
                        .map_err(|msg| {
                            SqlError::scalar_out_of_range(
                                format!(
                                    "DECIMAL({precision},{scale}) value is out of range: {msg}"
                                ),
                                Some(span),
                            )
                        })?
                }
                EvalValue::Date(days) => {
                    let (y, m, d) = days_to_ymd(*days);
                    DecimalVal::from_i128(
                        i128::from(y) * 10_000 + i128::from(m) * 100 + i128::from(d),
                    )
                }
                EvalValue::DateTime(us) => {
                    let (y, m, d, hh, mm, ss, micros) = datetime_to_ymdhms_us(*us);
                    let whole = i128::from(y) * 10_000_000_000
                        + i128::from(m) * 100_000_000
                        + i128::from(d) * 1_000_000
                        + i128::from(hh) * 10_000
                        + i128::from(mm) * 100
                        + i128::from(ss);
                    if micros == 0 {
                        DecimalVal::from_i128(whole)
                    } else {
                        DecimalVal::new(whole * 1_000_000 + i128::from(micros), 6)
                    }
                }
                EvalValue::Json(s) => match parse_json(s, Some(span)) {
                    Ok(JsonValue::Int(n)) => DecimalVal::from_i128(i128::from(n)),
                    Ok(JsonValue::Bool(b)) => DecimalVal::from_i128(i128::from(b)),
                    Ok(JsonValue::Double(f)) if f.is_finite() => {
                        let norm = normalize_f64(f);
                        DecimalVal::parse_str(&format!("{norm}")).map_err(|_| {
                            SqlError::scalar_out_of_range(
                                format!("DECIMAL({precision},{scale}) value is out of range"),
                                Some(span),
                            )
                        })?
                    }
                    Ok(JsonValue::String(inner)) => DecimalVal::parse_str(&inner)
                        .map_err(|_| SqlError::invalid_cast_value("DECIMAL", &inner, Some(span)))?,
                    _ => return Err(SqlError::invalid_cast_value("DECIMAL", s, Some(span))),
                },
                EvalValue::RawStringBytes(_) => {
                    return Err(SqlError::invalid_cast_value(
                        "DECIMAL",
                        "<binary>",
                        Some(span),
                    ));
                }
                EvalValue::Bytes(b) => match bytes_to_u64_be(b) {
                    Some(u) => DecimalVal::from_i128(i128::from(u)),
                    None => {
                        return Err(SqlError::scalar_out_of_range(
                            format!("DECIMAL({precision},{scale}) value is out of range"),
                            Some(span),
                        ));
                    }
                },
                EvalValue::Text(s) => {
                    if let Ok(d) = DecimalVal::parse_str(s) {
                        d
                    } else if let Ok(f) = s.trim().parse::<f64>()
                        && f.is_finite()
                    {
                        if f.abs() >= 1e38 {
                            return Err(SqlError::scalar_out_of_range(
                                format!(
                                    "DECIMAL({precision},{scale}) value is out of range: '{s}'"
                                ),
                                Some(span),
                            ));
                        }
                        let norm = normalize_f64(f);
                        let fmt_prec = (usize::from(scale) + 4).min(usize::from(MAX_DECIMAL_SCALE));
                        DecimalVal::parse_str(&format!("{norm}"))
                            .or_else(|_| DecimalVal::parse_str(&format!("{norm:.fmt_prec$}")))
                            .map_err(|_| {
                                SqlError::scalar_out_of_range(
                                    format!(
                                        "DECIMAL({precision},{scale}) value is out of range: '{s}'"
                                    ),
                                    Some(span),
                                )
                            })?
                    } else {
                        return Err(SqlError::invalid_cast_value("DECIMAL", s, Some(span)));
                    }
                }
            };
            dec.rescale(precision, scale)
                .map(EvalValue::Decimal)
                .map_err(|msg| {
                    SqlError::scalar_out_of_range(
                        format!("DECIMAL({precision},{scale}) value is out of range: {msg}"),
                        Some(span),
                    )
                })
        }
        CastType::Char(max_len) => {
            let s = eval_value_to_string(&val);
            let out = match max_len {
                Some(n) => s.chars().take(n as usize).collect(),
                None => s,
            };
            Ok(EvalValue::Text(Cow::Owned(out)))
        }
        CastType::Double => match &val {
            EvalValue::Null => unreachable!(),
            EvalValue::Float(f) => Ok(EvalValue::Float(normalize_f64(*f))),
            EvalValue::Int(n) => Ok(EvalValue::Float(normalize_f64(*n as f64))),
            EvalValue::Bool(b) => Ok(EvalValue::Float(f64::from(u8::from(*b)))),
            EvalValue::Decimal(d) => Ok(EvalValue::Float(normalize_f64(d.to_f64()))),
            EvalValue::Date(days) => {
                let (y, m, d) = days_to_ymd(*days);
                let num = i64::from(y) * 10_000 + i64::from(m) * 100 + i64::from(d);
                Ok(EvalValue::Float(normalize_f64(num as f64)))
            }
            EvalValue::DateTime(us) => {
                let (y, m, d, hh, mm, ss, micros) = datetime_to_ymdhms_us(*us);
                let whole = (i64::from(y) * 10_000_000_000
                    + i64::from(m) * 100_000_000
                    + i64::from(d) * 1_000_000
                    + i64::from(hh) * 10_000
                    + i64::from(mm) * 100
                    + i64::from(ss)) as f64;
                Ok(EvalValue::Float(normalize_f64(
                    whole + f64::from(micros) / 1_000_000.0,
                )))
            }
            EvalValue::Json(s) => match parse_json(s, Some(span)) {
                Ok(JsonValue::Int(n)) => Ok(EvalValue::Float(normalize_f64(n as f64))),
                Ok(JsonValue::Double(f)) if f.is_finite() => Ok(EvalValue::Float(normalize_f64(f))),
                Ok(JsonValue::Bool(b)) => Ok(EvalValue::Float(f64::from(u8::from(b)))),
                Ok(JsonValue::String(inner)) => match inner.trim().parse::<f64>() {
                    Ok(f) if f.is_finite() => Ok(EvalValue::Float(normalize_f64(f))),
                    _ => Err(SqlError::invalid_cast_value("DOUBLE", &inner, Some(span))),
                },
                _ => Err(SqlError::invalid_cast_value("DOUBLE", s, Some(span))),
            },
            EvalValue::RawStringBytes(_) => Err(SqlError::invalid_cast_value(
                "DOUBLE",
                "<binary>",
                Some(span),
            )),
            EvalValue::Bytes(b) => match bytes_to_u64_be(b) {
                Some(u) => Ok(EvalValue::Float(normalize_f64(u as f64))),
                None => Err(SqlError::scalar_out_of_range(
                    "DOUBLE value is out of range",
                    Some(span),
                )),
            },
            EvalValue::Text(s) => match s.trim().parse::<f64>() {
                Ok(f) if f.is_finite() => Ok(EvalValue::Float(normalize_f64(f))),
                _ => Err(SqlError::invalid_cast_value("DOUBLE", s, Some(span))),
            },
        },
        CastType::Date => match &val {
            EvalValue::Null => unreachable!(),
            EvalValue::Date(d) => Ok(EvalValue::Date(*d)),
            EvalValue::DateTime(us) => Ok(EvalValue::Date(us.div_euclid(MICROS_PER_DAY) as i32)),
            EvalValue::Text(s) => {
                let parsed = parse_date_str(s).or_else(|_| {
                    parse_datetime_str(s).map(|us| us.div_euclid(MICROS_PER_DAY) as i32)
                });
                parsed
                    .map(EvalValue::Date)
                    .map_err(|_| SqlError::invalid_cast_value("DATE", s, Some(span)))
            }
            EvalValue::Int(n) => {
                if (10_000_101..=99_991_231).contains(n) {
                    let y = (*n / 10_000) as i32;
                    let m = ((*n / 100) % 100) as u8;
                    let d = (*n % 100) as u8;
                    if let Some(days) = ymd_to_days(y, m, d) {
                        return Ok(EvalValue::Date(days));
                    }
                }
                Err(SqlError::invalid_cast_value(
                    "DATE",
                    &n.to_string(),
                    Some(span),
                ))
            }
            _ => Err(SqlError::invalid_cast_value(
                "DATE",
                &eval_value_to_string(&val),
                Some(span),
            )),
        },
        CastType::DateTime => match &val {
            EvalValue::Null => unreachable!(),
            EvalValue::DateTime(us) => Ok(EvalValue::DateTime(*us)),
            EvalValue::Date(d) => Ok(EvalValue::DateTime(i64::from(*d) * MICROS_PER_DAY)),
            EvalValue::Text(s) => parse_datetime_str(s)
                .map(EvalValue::DateTime)
                .map_err(|_| SqlError::invalid_cast_value("DATETIME", s, Some(span))),
            _ => Err(SqlError::invalid_cast_value(
                "DATETIME",
                &eval_value_to_string(&val),
                Some(span),
            )),
        },
        CastType::Json => match &val {
            EvalValue::Null => unreachable!(),
            EvalValue::Json(s) => Ok(EvalValue::Json(Cow::Owned(s.as_ref().to_owned()))),
            EvalValue::Text(s) => {
                let parsed = parse_json(s, Some(span)).map_err(|err| {
                    SqlError::invalid_json_text_in_param(
                        format!(
                            "Invalid JSON text in argument 1 to function cast_as_json: {}",
                            err.message
                        ),
                        Some(span),
                    )
                })?;
                Ok(EvalValue::Json(Cow::Owned(parsed.to_canonical_string())))
            }
            other => {
                let jv = eval_to_json_value(other, span)?;
                Ok(EvalValue::Json(Cow::Owned(jv.to_canonical_string())))
            }
        },
    }
}

fn value_in_family(v: &Value) -> Option<CachedInFamily> {
    match v {
        Value::Null => None,
        Value::TinyInt(_)
        | Value::Int(_)
        | Value::BigInt(_)
        | Value::Float(_)
        | Value::Decimal(_) => Some(CachedInFamily::Numeric),
        Value::Text(_) => Some(CachedInFamily::Text),
        Value::Date(_) | Value::DateTime(_) => Some(CachedInFamily::Temporal),
        Value::Json(_) => Some(CachedInFamily::Json),
        Value::Bytes(_) => Some(CachedInFamily::Bytes),
    }
}

fn eval_value_in_family(v: &EvalValue<'_>) -> Option<CachedInFamily> {
    match v {
        EvalValue::Null => None,
        EvalValue::Bool(_) | EvalValue::Int(_) | EvalValue::Float(_) | EvalValue::Decimal(_) => {
            Some(CachedInFamily::Numeric)
        }
        EvalValue::Text(_) => Some(CachedInFamily::Text),
        EvalValue::Date(_) | EvalValue::DateTime(_) => Some(CachedInFamily::Temporal),
        EvalValue::Json(_) => Some(CachedInFamily::Json),
        EvalValue::Bytes(_) | EvalValue::RawStringBytes(_) => Some(CachedInFamily::Bytes),
    }
}

fn build_cached_in_set(rows: Vec<Vec<Value>>) -> CachedInSet {
    let is_empty = rows.is_empty();
    let mut has_null = false;
    let mut family: Option<CachedInFamily> = None;
    let mut set = BTreeSet::new();
    let mut values = Vec::new();
    for mut row in rows {
        let Some(v) = row.pop() else {
            continue;
        };
        if matches!(v, Value::Null) {
            has_null = true;
            continue;
        }
        if let Some(vf) = value_in_family(&v) {
            family = match family {
                None => Some(vf),
                Some(prev) if prev == vf => Some(prev),
                Some(_) => Some(CachedInFamily::Mixed),
            };
        }
        if set.insert(GroupKey(v.clone())) {
            values.push(v);
        }
    }
    CachedInSet {
        is_empty,
        has_null,
        family,
        set,
        values,
    }
}

fn eval_in_set(
    lhs: &EvalValue<'_>,
    cached: &CachedInSet,
    negated: bool,
    span: Span,
) -> Result<TriBool, SqlError> {
    // SQL standard / MySQL 8.4: `x IN (empty)` is FALSE and `x NOT IN (empty)` is TRUE even for NULL!
    if cached.is_empty {
        return Ok(TriBool::from_bool(negated));
    }
    if matches!(lhs, EvalValue::Null) {
        return Ok(TriBool::Unknown);
    }
    if cached.values.is_empty() {
        // Non-empty result set containing only NULLs.
        return Ok(TriBool::Unknown);
    }
    let lhs_fam = eval_value_in_family(lhs);
    if lhs_fam.is_some() && lhs_fam == cached.family && cached.family != Some(CachedInFamily::Mixed)
    {
        let lhs_val_opt = match lhs {
            EvalValue::Null => None,
            EvalValue::Bool(b) => Some(Value::BigInt(i64::from(*b))),
            EvalValue::Int(n) => i64::try_from(*n).ok().map(Value::BigInt),
            EvalValue::Float(f) => Some(Value::float(*f)),
            EvalValue::Decimal(d) => Some(Value::Decimal(*d)),
            EvalValue::Date(d) => Some(Value::Date(*d)),
            EvalValue::DateTime(us) => Some(Value::DateTime(*us)),
            EvalValue::Text(s) => Some(Value::Text(s.as_ref().to_owned())),
            EvalValue::Json(s) => Some(Value::Json(s.as_ref().to_owned().into_boxed_str())),
            EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => {
                Some(Value::Bytes(b.as_ref().to_vec().into_boxed_slice()))
            }
        };
        if let Some(lhs_val) = lhs_val_opt {
            if cached.set.contains(&GroupKey(lhs_val)) {
                return Ok(TriBool::from_bool(!negated));
            }
            return Ok(if cached.has_null {
                TriBool::Unknown
            } else {
                TriBool::from_bool(negated)
            });
        }
    }
    for v in &cached.values {
        if compare_eval_values(lhs, &value_to_eval(v), BinaryOp::Eq, span)?.is_true() {
            return Ok(TriBool::from_bool(!negated));
        }
    }
    Ok(if cached.has_null {
        TriBool::Unknown
    } else {
        TriBool::from_bool(negated)
    })
}

fn eval_scalar_subquery_val(
    query: &QueryBody<'_>,
    expr_span: Span,
    scope: Option<&QueryScope>,
    src: EvalSource<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<Value, SqlError> {
    ctx.check_cancelled()?;
    let Some(sq) = subq else {
        return Err(SqlError::unsupported(
            "Subqueries are not supported in this context",
            Some(expr_span),
        ));
    };
    if sq.depth + 1 > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            Some(expr_span),
        ));
    }
    let key = (expr_span.start, expr_span.end);
    let is_uncorrelated = sq.uncorrelated.contains(&key);
    if is_uncorrelated && let Some(CachedSubquery::Scalar(v)) = sq.cache.get(&key) {
        return Ok(v.clone());
    }
    let next_outer = if is_uncorrelated {
        None
    } else {
        scope.map(|sc| OuterCtx {
            scope: sc,
            src,
            parent: sq.outer,
        })
    };
    let eff_outer = if is_uncorrelated {
        None
    } else {
        next_outer.as_ref().or(sq.outer)
    };
    let QueryRows {
        columns, mut rows, ..
    } = execute_query_body_inner(
        sq.store,
        query,
        ctx,
        params,
        eff_outer,
        sq.ctes,
        sq.depth + 1,
        false,
    )?;
    if columns.len() != 1 {
        return Err(SqlError::subquery_operand_columns(1, Some(expr_span)));
    }
    let val = match rows.len() {
        0 => Value::Null,
        1 => rows.pop().expect("1 row").pop().expect("1 col"),
        _ => return Err(SqlError::subquery_more_than_one_row(Some(expr_span))),
    };
    if is_uncorrelated {
        sq.cache.insert(key, CachedSubquery::Scalar(val.clone()));
    }
    Ok(val)
}

fn eval_exists_subquery(
    query: &QueryBody<'_>,
    expr_span: Span,
    scope: Option<&QueryScope>,
    src: EvalSource<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<bool, SqlError> {
    ctx.check_cancelled()?;
    let Some(sq) = subq else {
        return Err(SqlError::unsupported(
            "Subqueries are not supported in this context",
            Some(expr_span),
        ));
    };
    if sq.depth + 1 > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            Some(expr_span),
        ));
    }
    let key = (expr_span.start, expr_span.end);
    let is_uncorrelated = sq.uncorrelated.contains(&key);
    if is_uncorrelated && let Some(CachedSubquery::Exists(b)) = sq.cache.get(&key) {
        return Ok(*b);
    }
    let next_outer = if is_uncorrelated {
        None
    } else {
        scope.map(|sc| OuterCtx {
            scope: sc,
            src,
            parent: sq.outer,
        })
    };
    let eff_outer = if is_uncorrelated {
        None
    } else {
        next_outer.as_ref().or(sq.outer)
    };
    let QueryRows { rows, .. } = execute_query_body_inner(
        sq.store,
        query,
        ctx,
        params,
        eff_outer,
        sq.ctes,
        sq.depth + 1,
        true,
    )?;
    let exists = !rows.is_empty();
    if is_uncorrelated {
        sq.cache.insert(key, CachedSubquery::Exists(exists));
    }
    Ok(exists)
}

#[allow(clippy::too_many_arguments)]
fn eval_in_subquery(
    lhs: &EvalValue<'_>,
    query: &QueryBody<'_>,
    negated: bool,
    expr_span: Span,
    scope: Option<&QueryScope>,
    src: EvalSource<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<TriBool, SqlError> {
    ctx.check_cancelled()?;
    let Some(sq) = subq else {
        return Err(SqlError::unsupported(
            "Subqueries are not supported in this context",
            Some(expr_span),
        ));
    };
    if sq.depth + 1 > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            Some(expr_span),
        ));
    }
    let key = (expr_span.start, expr_span.end);
    let is_uncorrelated = sq.uncorrelated.contains(&key);
    if is_uncorrelated && let Some(CachedSubquery::InSet(cached)) = sq.cache.get(&key) {
        return eval_in_set(lhs, cached, negated, expr_span);
    }
    let next_outer = if is_uncorrelated {
        None
    } else {
        scope.map(|sc| OuterCtx {
            scope: sc,
            src,
            parent: sq.outer,
        })
    };
    let eff_outer = if is_uncorrelated {
        None
    } else {
        next_outer.as_ref().or(sq.outer)
    };
    let QueryRows { columns, rows, .. } = execute_query_body_inner(
        sq.store,
        query,
        ctx,
        params,
        eff_outer,
        sq.ctes,
        sq.depth + 1,
        false,
    )?;
    if columns.len() != 1 {
        return Err(SqlError::subquery_operand_columns(1, Some(expr_span)));
    }
    let in_set = build_cached_in_set(rows);
    if is_uncorrelated {
        sq.cache.insert(key, CachedSubquery::InSet(in_set));
        let Some(CachedSubquery::InSet(cached)) = sq.cache.get(&key) else {
            unreachable!();
        };
        eval_in_set(lhs, cached, negated, expr_span)
    } else {
        eval_in_set(lhs, &in_set, negated, expr_span)
    }
}

fn collect_uncorrelated_in_expr(
    expr: &Expr<'_>,
    store: &QueryStore<'_>,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
    out: &mut HashSet<(usize, usize)>,
) {
    match &expr.kind {
        ExprKind::ScalarSubquery(q) | ExprKind::Exists { query: q, .. } => {
            if depth < ctx.config.max_nesting
                && validate_query_body_inner(store, q, ctx, params, None, ctes, depth + 1).is_ok()
            {
                out.insert((expr.span.start, expr.span.end));
            }
        }
        ExprKind::InSubquery {
            expr: lhs, query, ..
        } => {
            collect_uncorrelated_in_expr(lhs, store, ctes, ctx, params, depth, out);
            if depth < ctx.config.max_nesting
                && validate_query_body_inner(store, query, ctx, params, None, ctes, depth + 1)
                    .is_ok()
            {
                out.insert((expr.span.start, expr.span.end));
            }
        }
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => {}
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. }
        | ExprKind::Cast { expr: e, .. } => {
            collect_uncorrelated_in_expr(e, store, ctes, ctx, params, depth, out);
        }
        ExprKind::Binary { left, right, .. } => {
            collect_uncorrelated_in_expr(left, store, ctes, ctx, params, depth, out);
            collect_uncorrelated_in_expr(right, store, ctes, ctx, params, depth, out);
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            collect_uncorrelated_in_expr(expr, store, ctes, ctx, params, depth, out);
            collect_uncorrelated_in_expr(low, store, ctes, ctx, params, depth, out);
            collect_uncorrelated_in_expr(high, store, ctes, ctx, params, depth, out);
        }
        ExprKind::InList { expr, list, .. } => {
            collect_uncorrelated_in_expr(expr, store, ctes, ctx, params, depth, out);
            for item in list {
                collect_uncorrelated_in_expr(item, store, ctes, ctx, params, depth, out);
            }
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            collect_uncorrelated_in_expr(expr, store, ctes, ctx, params, depth, out);
            collect_uncorrelated_in_expr(pattern, store, ctes, ctx, params, depth, out);
            if let Some(esc) = escape {
                collect_uncorrelated_in_expr(esc, store, ctes, ctx, params, depth, out);
            }
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            collect_uncorrelated_in_expr(expr, store, ctes, ctx, params, depth, out);
            collect_uncorrelated_in_expr(pattern, store, ctes, ctx, params, depth, out);
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_uncorrelated_in_expr(op, store, ctes, ctx, params, depth, out);
            }
            for (c, r) in when_clauses {
                collect_uncorrelated_in_expr(c, store, ctes, ctx, params, depth, out);
                collect_uncorrelated_in_expr(r, store, ctes, ctx, params, depth, out);
            }
            if let Some(el) = else_expr {
                collect_uncorrelated_in_expr(el, store, ctes, ctx, params, depth, out);
            }
        }
        ExprKind::FuncCall { args, .. } => {
            for a in args {
                collect_uncorrelated_in_expr(a, store, ctes, ctx, params, depth, out);
            }
        }
        ExprKind::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_uncorrelated_in_expr(a, store, ctes, ctx, params, depth, out);
            }
        }
        ExprKind::Window { args, over, .. } => {
            for a in args {
                collect_uncorrelated_in_expr(a, store, ctes, ctx, params, depth, out);
            }
            for p in &over.partition_by {
                collect_uncorrelated_in_expr(p, store, ctes, ctx, params, depth, out);
            }
            for ob in &over.order_by {
                collect_uncorrelated_in_expr(&ob.expr, store, ctes, ctx, params, depth, out);
            }
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            for e in exprs {
                collect_uncorrelated_in_expr(e, store, ctes, ctx, params, depth, out);
            }
            for ob in order_by {
                collect_uncorrelated_in_expr(&ob.expr, store, ctes, ctx, params, depth, out);
            }
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            collect_uncorrelated_in_expr(base, store, ctes, ctx, params, depth, out);
            collect_uncorrelated_in_expr(amount, store, ctes, ctx, params, depth, out);
        }
    }
}

fn collect_uncorrelated_subqueries_for_select(
    stmt: &SelectStmt<'_>,
    store: &QueryStore<'_>,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> HashSet<(usize, usize)> {
    let mut out = HashSet::new();
    for proj in &stmt.projection {
        if let SelectProjectionItem::Expr { expr, .. } = proj
            && expr_has_subquery(expr)
        {
            collect_uncorrelated_in_expr(expr, store, ctes, ctx, params, depth, &mut out);
        }
    }
    for j in &stmt.joins {
        if let Some(ref on) = j.on
            && expr_has_subquery(on)
        {
            collect_uncorrelated_in_expr(on, store, ctes, ctx, params, depth, &mut out);
        }
    }
    if let Some(ref w) = stmt.where_clause
        && expr_has_subquery(w)
    {
        collect_uncorrelated_in_expr(w, store, ctes, ctx, params, depth, &mut out);
    }
    for g in &stmt.group_by {
        if expr_has_subquery(g) {
            collect_uncorrelated_in_expr(g, store, ctes, ctx, params, depth, &mut out);
        }
    }
    if let Some(ref h) = stmt.having
        && expr_has_subquery(h)
    {
        collect_uncorrelated_in_expr(h, store, ctes, ctx, params, depth, &mut out);
    }
    for ob in &stmt.order_by {
        if expr_has_subquery(&ob.expr) {
            collect_uncorrelated_in_expr(&ob.expr, store, ctes, ctx, params, depth, &mut out);
        }
    }
    out
}

fn eval_bool_inner(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    src: EvalSource<'_>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
) -> Result<TriBool, SqlError> {
    eval_bool_with_upsert(expr, scope, src, aliases, ctx, params, context, None, None)
}

#[allow(clippy::too_many_arguments)]
fn eval_bool_with_upsert(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    src: EvalSource<'_>,
    aliases: Option<&AliasMap<'_>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    context: &str,
    upsert: Option<UpsertEvalCtx<'_, '_>>,
    mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<TriBool, SqlError> {
    match &expr.kind {
        ExprKind::NullLit => Ok(TriBool::Unknown),
        ExprKind::BoolLit(b) => Ok(TriBool::from_bool(*b)),
        ExprKind::Not(inner) => Ok(eval_bool_with_upsert(
            inner, scope, src, aliases, ctx, params, context, upsert, subq,
        )?
        .not()),
        ExprKind::Binary {
            op: BinaryOp::And,
            left,
            right,
        } => {
            let l = eval_bool_with_upsert(
                left,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if l == TriBool::False && expr_has_subquery(right) {
                return Ok(TriBool::False);
            }
            let r = eval_bool_with_upsert(
                right, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            Ok(l.and(r))
        }
        ExprKind::Binary {
            op: BinaryOp::Or,
            left,
            right,
        } => {
            let l = eval_bool_with_upsert(
                left,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if l == TriBool::True && expr_has_subquery(right) {
                return Ok(TriBool::True);
            }
            let r = eval_bool_with_upsert(
                right, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            Ok(l.or(r))
        }
        ExprKind::IsNull {
            expr: inner,
            negated,
        } => {
            let v = eval_expr_with_upsert(
                inner, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            let is_null = matches!(v, EvalValue::Null);
            Ok(TriBool::from_bool(if *negated {
                !is_null
            } else {
                is_null
            }))
        }
        ExprKind::Between {
            expr: target,
            low,
            high,
            negated,
        } => {
            let v = eval_expr_with_upsert(
                target,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let lo = eval_expr_with_upsert(
                low,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let hi = eval_expr_with_upsert(
                high, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            let ge = compare_eval_values(&v, &lo, BinaryOp::GtEq, expr.span)?;
            let le = compare_eval_values(&v, &hi, BinaryOp::LtEq, expr.span)?;
            let res = ge.and(le);
            Ok(if *negated { res.not() } else { res })
        }
        ExprKind::InList {
            expr: target,
            list,
            negated,
        } => {
            let v = eval_expr_with_upsert(
                target,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let mut acc = TriBool::False;
            for item in list {
                let iv = eval_expr_with_upsert(
                    item,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                let eq = compare_eval_values(&v, &iv, BinaryOp::Eq, expr.span)?;
                acc = acc.or(eq);
            }
            Ok(if *negated { acc.not() } else { acc })
        }
        ExprKind::Exists { query, negated } => {
            let exists = eval_exists_subquery(query, expr.span, scope, src, ctx, params, subq)?;
            Ok(TriBool::from_bool(if *negated { !exists } else { exists }))
        }
        ExprKind::InSubquery {
            expr: target,
            query,
            negated,
        } => {
            let lhs = eval_expr_with_upsert(
                target,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            eval_in_subquery(
                &lhs, query, *negated, expr.span, scope, src, ctx, params, subq,
            )
        }
        ExprKind::Like {
            expr: target,
            pattern,
            escape,
            negated,
        } => {
            let val = eval_expr_with_upsert(
                target,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let pat = eval_expr_with_upsert(
                pattern,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let esc_val = match escape {
                Some(e) => Some(eval_expr_with_upsert(
                    e, scope, src, aliases, ctx, params, context, upsert, subq,
                )?),
                None => None,
            };
            if matches!(esc_val, Some(EvalValue::Null)) {
                return Ok(TriBool::Unknown);
            }
            let esc_char = match esc_val {
                None => Some('\\'),
                Some(ref ev) => {
                    let es = eval_value_to_string(ev);
                    let mut chars = es.chars();
                    match (chars.next(), chars.next()) {
                        (None, _) => None,
                        (Some(c), None) => Some(c),
                        (Some(_), Some(_)) => {
                            return Err(SqlError::new(
                                ErrorCategory::Syntax,
                                1210,
                                "HY000",
                                "Incorrect arguments to ESCAPE",
                                Some(expr.span),
                            ));
                        }
                    }
                }
            };
            if matches!(val, EvalValue::Null) || matches!(pat, EvalValue::Null) {
                return Ok(TriBool::Unknown);
            }
            let text_str = eval_value_to_string(&val);
            let pat_str = eval_value_to_string(&pat);
            let case_insensitive = ctx.config.collation_connection.ends_with("_ci");
            let matched = sql_like_match_inner(&text_str, &pat_str, esc_char, case_insensitive);
            Ok(TriBool::from_bool(if *negated {
                !matched
            } else {
                matched
            }))
        }
        ExprKind::Regexp {
            expr: target,
            pattern,
            negated,
        } => {
            let val = eval_expr_with_upsert(
                target,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let pat = eval_expr_with_upsert(
                pattern, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(val, EvalValue::Null) || matches!(pat, EvalValue::Null) {
                return Ok(TriBool::Unknown);
            }
            let text_str = eval_value_to_string(&val);
            let pat_str = eval_value_to_string(&pat);
            let default_ci = ctx.config.collation_connection.ends_with("_ci");
            let flags =
                RegexFlags::from_collation_and_match_type(default_ci, None, Some(expr.span))?;
            let matched = regex_is_match(&text_str, &pat_str, flags, Some(expr.span))?;
            Ok(TriBool::from_bool(if *negated {
                !matched
            } else {
                matched
            }))
        }
        ExprKind::Binary {
            op:
                op @ (BinaryOp::Eq
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::LtEq
                | BinaryOp::Gt
                | BinaryOp::GtEq),
            left,
            right,
        } => {
            let l = eval_expr_with_upsert(
                left,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let r = eval_expr_with_upsert(
                right, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            compare_eval_values(&l, &r, *op, expr.span)
        }
        _ => {
            match eval_expr_with_upsert(
                expr, scope, src, aliases, ctx, params, context, upsert, subq,
            )? {
                EvalValue::Null => Ok(TriBool::Unknown),
                EvalValue::Bool(b) => Ok(TriBool::from_bool(b)),
                EvalValue::Int(n) => Ok(TriBool::from_bool(n != 0)),
                EvalValue::Float(f) => Ok(TriBool::from_bool(f != 0.0)),
                EvalValue::Decimal(d) => Ok(TriBool::from_bool(!d.is_zero())),
                EvalValue::Bytes(b) => Ok(TriBool::from_bool(
                    bytes_to_u64_be(&b).is_some_and(|u| u != 0),
                )),
                EvalValue::Date(_)
                | EvalValue::DateTime(_)
                | EvalValue::Text(_)
                | EvalValue::Json(_)
                | EvalValue::RawStringBytes(_) => Err(SqlError::type_error(
                    "Boolean expression expected",
                    Some(expr.span),
                )),
            }
        }
    }
}

fn value_to_eval<'a>(val: &'a Value) -> EvalValue<'a> {
    match val {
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
    }
}

#[inline]
fn eval_as_f64(val: &EvalValue<'_>) -> Option<f64> {
    match val {
        EvalValue::Float(f) => Some(*f),
        EvalValue::Int(n) => Some(*n as f64),
        EvalValue::Bool(b) => Some(f64::from(u8::from(*b))),
        EvalValue::Decimal(d) => Some(d.to_f64()),
        EvalValue::Bytes(b) => bytes_to_u64_be(b).map(|u| u as f64),
        _ => None,
    }
}

#[inline]
fn eval_as_decimal(val: &EvalValue<'_>) -> Option<DecimalVal> {
    match val {
        EvalValue::Decimal(d) => Some(*d),
        EvalValue::Int(n) => Some(DecimalVal::from_i128(*n)),
        EvalValue::Bool(b) => Some(DecimalVal::from_i128(i128::from(*b))),
        EvalValue::Bytes(b) => bytes_to_u64_be(b).map(|u| DecimalVal::from_i128(i128::from(u))),
        _ => None,
    }
}

#[inline]
fn eval_as_i128(val: &EvalValue<'_>) -> Option<i128> {
    match val {
        EvalValue::Int(n) => Some(*n),
        EvalValue::Bool(b) => Some(i128::from(*b)),
        EvalValue::Bytes(b) => bytes_to_u64_be(b).map(i128::from),
        _ => None,
    }
}

fn eval_to_int_arg(val: &EvalValue<'_>, span: Span) -> Result<i128, SqlError> {
    match val {
        EvalValue::Int(n) => Ok(*n),
        EvalValue::Bool(b) => Ok(i128::from(*b)),
        EvalValue::Decimal(d) => Ok(d.to_i128_rounded()),
        EvalValue::Float(f) if f.is_finite() => Ok(f.round() as i128),
        EvalValue::Bytes(b) => bytes_to_u64_be(b).map(i128::from).ok_or_else(|| {
            SqlError::scalar_out_of_range("Integer argument out of range", Some(span))
        }),
        EvalValue::Text(s) => s.trim().parse::<i128>().map_err(|_| {
            SqlError::type_error(format!("Incorrect integer argument: '{s}'"), Some(span))
        }),
        _ => Err(SqlError::type_error(
            "Integer argument expected",
            Some(span),
        )),
    }
}

fn locate_char_pos(haystack: &str, needle: &str, pos: i128) -> i128 {
    if pos < 1 {
        return 0;
    }
    let hay_chars: Vec<char> = haystack.chars().collect();
    let total = hay_chars.len() as i128;
    if needle.is_empty() {
        return if pos <= total + 1 { pos } else { 0 };
    }
    if pos > total {
        return 0;
    }
    let needle_chars: Vec<char> = needle.chars().collect();
    let start = (pos - 1) as usize;
    if needle_chars.len() > hay_chars.len().saturating_sub(start) {
        return 0;
    }
    for i in start..=(hay_chars.len() - needle_chars.len()) {
        if hay_chars[i..i + needle_chars.len()] == needle_chars[..] {
            return (i + 1) as i128;
        }
    }
    0
}

fn parse_time_str(raw: &str) -> Option<(i64, u8, u8)> {
    let s = raw.trim();
    let s = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    let mut parts = s.split(':');
    let h_str = parts.next()?;
    let m_str = parts.next()?;
    let s_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if h_str.is_empty()
        || h_str.len() > 3
        || !h_str.bytes().all(|b| b.is_ascii_digit())
        || m_str.is_empty()
        || m_str.len() > 2
        || !m_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let (sec_int, frac_opt) = match s_str.split_once('.') {
        Some((a, b)) => (a, Some(b)),
        None => (s_str, None),
    };
    if sec_int.is_empty() || sec_int.len() > 2 || !sec_int.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(frac) = frac_opt
        && (frac.is_empty() || frac.len() > 6 || !frac.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let hh: u32 = h_str.parse().ok()?;
    let mm: u8 = m_str.parse().ok()?;
    let ss: u8 = sec_int.parse().ok()?;
    if hh > 838 || mm > 59 || ss > 59 {
        return None;
    }
    Some((i64::from(hh), mm, ss))
}

fn eval_to_hms_opt(val: &EvalValue<'_>) -> Option<(i64, u8, u8)> {
    match val {
        EvalValue::Date(_) => Some((0, 0, 0)),
        EvalValue::DateTime(us) => {
            let (_, _, _, hh, mm, ss, _) = datetime_to_ymdhms_us(*us);
            Some((i64::from(hh), mm, ss))
        }
        EvalValue::Text(s) => {
            if let Ok(us) = parse_datetime_str(s) {
                let (_, _, _, hh, mm, ss, _) = datetime_to_ymdhms_us(us);
                Some((i64::from(hh), mm, ss))
            } else {
                parse_time_str(s)
            }
        }
        _ => None,
    }
}

fn eval_to_days_opt(val: &EvalValue<'_>) -> Option<i32> {
    match val {
        EvalValue::Date(days) => Some(*days),
        EvalValue::DateTime(us) => Some(us.div_euclid(MICROS_PER_DAY) as i32),
        EvalValue::Text(s) => {
            if let Ok(days) = parse_date_str(s) {
                Some(days)
            } else if let Ok(us) = parse_datetime_str(s) {
                Some(us.div_euclid(MICROS_PER_DAY) as i32)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn eval_date_add_sub(
    base_val: &EvalValue<'_>,
    amt_val: &EvalValue<'_>,
    unit: IntervalUnit,
    add: bool,
    amount_span: Span,
) -> Result<EvalValue<'static>, SqlError> {
    if matches!(base_val, EvalValue::Null) || matches!(amt_val, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    let raw_amt = eval_to_int_arg(amt_val, amount_span)?;
    let Ok(amt_i64) = i64::try_from(raw_amt) else {
        return Ok(EvalValue::Null);
    };
    let Some(signed_amt) = (if add {
        Some(amt_i64)
    } else {
        amt_i64.checked_neg()
    }) else {
        return Ok(EvalValue::Null);
    };

    let (is_pure_date, y, m, d, hh, mm, ss, us) = match base_val {
        EvalValue::Date(days) => {
            let (y, m, d) = days_to_ymd(*days);
            (true, y, m, d, 0u8, 0u8, 0u8, 0u32)
        }
        EvalValue::DateTime(dt_us) => {
            let (y, m, d, hh, mm, ss, us) = datetime_to_ymdhms_us(*dt_us);
            (false, y, m, d, hh, mm, ss, us)
        }
        EvalValue::Text(s) => {
            if let Ok(days) = parse_date_str(s) {
                let (y, m, d) = days_to_ymd(days);
                (true, y, m, d, 0u8, 0u8, 0u8, 0u32)
            } else if let Ok(dt_us) = parse_datetime_str(s) {
                let (y, m, d, hh, mm, ss, us) = datetime_to_ymdhms_us(dt_us);
                (false, y, m, d, hh, mm, ss, us)
            } else {
                return Ok(EvalValue::Null);
            }
        }
        _ => return Ok(EvalValue::Null),
    };

    let is_date_unit = matches!(
        unit,
        IntervalUnit::Day
            | IntervalUnit::Week
            | IntervalUnit::Month
            | IntervalUnit::Quarter
            | IntervalUnit::Year
    );
    let return_date = is_pure_date && is_date_unit;

    match unit {
        IntervalUnit::Year | IntervalUnit::Quarter | IntervalUnit::Month => {
            let delta_months: i128 = match unit {
                IntervalUnit::Year => i128::from(signed_amt) * 12,
                IntervalUnit::Quarter => i128::from(signed_amt) * 3,
                IntervalUnit::Month => i128::from(signed_amt),
                _ => unreachable!(),
            };
            let total_months: i128 = i128::from(y) * 12 + i128::from(m - 1) + delta_months;
            let new_y_128 = total_months.div_euclid(12);
            let new_m = (total_months.rem_euclid(12) + 1) as u8;
            if !(1..=9999).contains(&new_y_128) {
                return Ok(EvalValue::Null);
            }
            let new_y = new_y_128 as i32;
            let new_d = d.min(days_in_month(new_y, new_m));
            if return_date {
                let Some(new_days) = ymd_to_days(new_y, new_m, new_d) else {
                    return Ok(EvalValue::Null);
                };
                Ok(EvalValue::Date(new_days))
            } else {
                let Some(new_us) = ymdhms_us_to_datetime(new_y, new_m, new_d, hh, mm, ss, us)
                else {
                    return Ok(EvalValue::Null);
                };
                Ok(EvalValue::DateTime(new_us))
            }
        }
        IntervalUnit::Day | IntervalUnit::Week => {
            let delta_days: i128 = match unit {
                IntervalUnit::Day => i128::from(signed_amt),
                IntervalUnit::Week => i128::from(signed_amt) * 7,
                _ => unreachable!(),
            };
            let Some(base_days) = ymd_to_days(y, m, d) else {
                return Ok(EvalValue::Null);
            };
            let min_days = ymd_to_days(1, 1, 1).expect("0001-01-01 valid");
            let max_days = ymd_to_days(9999, 12, 31).expect("9999-12-31 valid");
            let new_days_128 = i128::from(base_days) + delta_days;
            if new_days_128 < i128::from(min_days) || new_days_128 > i128::from(max_days) {
                return Ok(EvalValue::Null);
            }
            let new_days = new_days_128 as i32;
            if return_date {
                Ok(EvalValue::Date(new_days))
            } else {
                let sod_us = (i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss))
                    * MICROS_PER_SEC
                    + i64::from(us);
                Ok(EvalValue::DateTime(
                    i64::from(new_days) * MICROS_PER_DAY + sod_us,
                ))
            }
        }
        IntervalUnit::Hour
        | IntervalUnit::Minute
        | IntervalUnit::Second
        | IntervalUnit::Microsecond => {
            let delta_us: i128 = match unit {
                IntervalUnit::Microsecond => i128::from(signed_amt),
                IntervalUnit::Second => i128::from(signed_amt) * i128::from(MICROS_PER_SEC),
                IntervalUnit::Minute => i128::from(signed_amt) * 60 * i128::from(MICROS_PER_SEC),
                IntervalUnit::Hour => i128::from(signed_amt) * 3600 * i128::from(MICROS_PER_SEC),
                _ => unreachable!(),
            };
            let Some(base_us) = ymdhms_us_to_datetime(y, m, d, hh, mm, ss, us) else {
                return Ok(EvalValue::Null);
            };
            let min_us =
                ymdhms_us_to_datetime(1, 1, 1, 0, 0, 0, 0).expect("0001-01-01 00:00:00 valid");
            let max_us = ymdhms_us_to_datetime(9999, 12, 31, 23, 59, 59, 999_999)
                .expect("9999-12-31 23:59:59.999999 valid");
            let new_us_128 = i128::from(base_us) + delta_us;
            if new_us_128 < i128::from(min_us) || new_us_128 > i128::from(max_us) {
                return Ok(EvalValue::Null);
            }
            Ok(EvalValue::DateTime(new_us_128 as i64))
        }
    }
}

fn eval_to_ymd(val: &EvalValue<'_>, span: Span) -> Result<(i32, u8, u8), SqlError> {
    match val {
        EvalValue::Date(days) => Ok(days_to_ymd(*days)),
        EvalValue::DateTime(us) => {
            let (y, m, d, _, _, _, _) = datetime_to_ymdhms_us(*us);
            Ok((y, m, d))
        }
        EvalValue::Text(s) => {
            if let Ok(days) = parse_date_str(s) {
                Ok(days_to_ymd(days))
            } else if let Ok(us) = parse_datetime_str(s) {
                let (y, m, d, _, _, _, _) = datetime_to_ymdhms_us(us);
                Ok((y, m, d))
            } else {
                Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1292,
                    "22007",
                    format!("Incorrect datetime value: '{s}'"),
                    Some(span),
                ))
            }
        }
        _ => Err(SqlError::new(
            ErrorCategory::TypeError,
            1292,
            "22007",
            "Incorrect datetime value",
            Some(span),
        )),
    }
}

fn round_f64(f: f64, d: i32) -> f64 {
    if !f.is_finite() {
        return f;
    }
    let out = if d == 0 {
        f.round()
    } else if d > 0 {
        let factor = 10f64.powi(d.min(308));
        let scaled = f * factor;
        if scaled.is_finite() {
            scaled.round() / factor
        } else {
            f
        }
    } else {
        let factor = 10f64.powi(d.saturating_abs().min(308));
        if factor.is_finite() {
            (f / factor).round() * factor
        } else {
            0.0
        }
    };
    normalize_f64(out)
}

fn floor_or_ceil_f64(f: f64, is_floor: bool, span: Span) -> Result<EvalValue<'static>, SqlError> {
    if !f.is_finite() {
        return Err(SqlError::scalar_out_of_range(
            "Numeric value out of range",
            Some(span),
        ));
    }
    let v = if is_floor { f.floor() } else { f.ceil() };
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    if (-TWO_POW_63..TWO_POW_63).contains(&v) {
        Ok(EvalValue::Int(v as i128))
    } else {
        Err(SqlError::scalar_out_of_range(
            "Numeric value out of range",
            Some(span),
        ))
    }
}

fn eval_mod_values<'a>(
    l: EvalValue<'a>,
    r: EvalValue<'a>,
    span: Span,
) -> Result<EvalValue<'a>, SqlError> {
    if matches!(l, EvalValue::Null) || matches!(r, EvalValue::Null) {
        return Ok(EvalValue::Null);
    }
    if matches!(l, EvalValue::Float(_)) || matches!(r, EvalValue::Float(_)) {
        let (Some(a), Some(b)) = (eval_as_f64(&l), eval_as_f64(&r)) else {
            return Err(SqlError::type_error(
                "Modulo operator requires numeric operands",
                Some(span),
            ));
        };
        if b == 0.0 {
            return Ok(EvalValue::Null);
        }
        let rem = a % b;
        if !rem.is_finite() {
            return Ok(EvalValue::Null);
        }
        return Ok(EvalValue::Float(normalize_f64(rem)));
    }
    if matches!(l, EvalValue::Decimal(_)) || matches!(r, EvalValue::Decimal(_)) {
        let (Some(a), Some(b)) = (eval_as_decimal(&l), eval_as_decimal(&r)) else {
            return Err(SqlError::type_error(
                "Modulo operator requires numeric operands",
                Some(span),
            ));
        };
        if b.is_zero() {
            return Ok(EvalValue::Null);
        }
        if a.scale() == 0 && b.scale() == 0 && a.unscaled() == i128::MIN && b.unscaled() == -1 {
            return Ok(EvalValue::Decimal(DecimalVal::new(0, 0)));
        }
        return match a.checked_rem(b) {
            Ok(None) => Ok(EvalValue::Null),
            Ok(Some(rem)) => Ok(EvalValue::Decimal(rem)),
            Err(msg) => Err(SqlError::scalar_out_of_range(
                format!("Decimal modulo overflow: {msg}"),
                Some(span),
            )),
        };
    }
    if let (Some(a), Some(b)) = (eval_as_i128(&l), eval_as_i128(&r)) {
        if b == 0 {
            Ok(EvalValue::Null)
        } else if a == i128::MIN && b == -1 {
            Ok(EvalValue::Int(0))
        } else {
            Ok(EvalValue::Int(a % b))
        }
    } else {
        Err(SqlError::type_error(
            "Modulo operator requires numeric operands",
            Some(span),
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_scalar_func<'a>(
    func: ScalarFunc,
    args: &'a [Expr<'a>],
    scope: Option<&QueryScope>,
    src: EvalSource<'a>,
    aliases: Option<&AliasMap<'a>>,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
    context: &str,
    upsert: Option<UpsertEvalCtx<'a, '_>>,
    mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
    span: Span,
) -> Result<EvalValue<'a>, SqlError> {
    match func {
        ScalarFunc::Coalesce => {
            for a in args {
                let v = eval_expr_with_upsert(
                    a,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if !matches!(v, EvalValue::Null) {
                    return Ok(v);
                }
            }
            Ok(EvalValue::Null)
        }
        ScalarFunc::IfNull => {
            let a = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if !matches!(a, EvalValue::Null) {
                return Ok(a);
            }
            eval_expr_with_upsert(
                &args[1], scope, src, aliases, ctx, params, context, upsert, subq,
            )
        }
        ScalarFunc::NullIf => {
            let a = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if matches!(a, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let b = eval_expr_with_upsert(
                &args[1], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if compare_eval_values(&a, &b, BinaryOp::Eq, span)?.is_true() {
                Ok(EvalValue::Null)
            } else {
                Ok(a)
            }
        }
        ScalarFunc::If => {
            let cond = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let is_true = match cond {
                EvalValue::Null => false,
                EvalValue::Bool(b) => b,
                EvalValue::Int(n) => n != 0,
                EvalValue::Float(f) => f != 0.0,
                EvalValue::Decimal(d) => !d.is_zero(),
                EvalValue::Date(_) | EvalValue::DateTime(_) => true,
                EvalValue::Text(ref s) => parse_leading_f64_mysql(s) != 0.0,
                EvalValue::Json(ref s) => match parse_json(s, None) {
                    Ok(JsonValue::Bool(b)) => b,
                    Ok(JsonValue::Int(n)) => n != 0,
                    Ok(JsonValue::Double(f)) => f != 0.0,
                    Ok(JsonValue::Null) => false,
                    _ => true,
                },
                EvalValue::Bytes(ref b) => bytes_to_u64_be(b).is_some_and(|u| u != 0),
                EvalValue::RawStringBytes(_) => false,
            };
            if is_true {
                eval_expr_with_upsert(
                    &args[1], scope, src, aliases, ctx, params, context, upsert, subq,
                )
            } else {
                eval_expr_with_upsert(
                    &args[2], scope, src, aliases, ctx, params, context, upsert, subq,
                )
            }
        }
        ScalarFunc::Lower | ScalarFunc::Upper => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let s = eval_value_to_string(&v);
            let out = if matches!(func, ScalarFunc::Lower) {
                s.to_lowercase()
            } else {
                s.to_uppercase()
            };
            Ok(EvalValue::Text(Cow::Owned(out)))
        }
        ScalarFunc::Length | ScalarFunc::CharLength | ScalarFunc::BitLength => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let len = match &v {
                EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => match func {
                    ScalarFunc::BitLength => b.len() * 8,
                    ScalarFunc::Length | ScalarFunc::CharLength => b.len(),
                    _ => unreachable!(),
                },
                _ => {
                    let s = eval_value_to_string(&v);
                    match func {
                        ScalarFunc::Length => s.len(),
                        ScalarFunc::CharLength => s.chars().count(),
                        ScalarFunc::BitLength => s.len() * 8,
                        _ => unreachable!(),
                    }
                }
            };
            Ok(EvalValue::Int(len as i128))
        }
        ScalarFunc::Concat => {
            let mut out = String::new();
            for a in args {
                let v = eval_expr_with_upsert(
                    a,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if matches!(v, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                out.push_str(&eval_value_to_string(&v));
            }
            Ok(EvalValue::Text(Cow::Owned(out)))
        }
        ScalarFunc::ConcatWs => {
            let sep = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if matches!(sep, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let sep_str = eval_value_to_string(&sep);
            let mut out = String::new();
            let mut first = true;
            for a in &args[1..] {
                let v = eval_expr_with_upsert(
                    a,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if matches!(v, EvalValue::Null) {
                    continue;
                }
                if !first {
                    out.push_str(&sep_str);
                }
                out.push_str(&eval_value_to_string(&v));
                first = false;
            }
            Ok(EvalValue::Text(Cow::Owned(out)))
        }
        ScalarFunc::Substring => {
            let s_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let pos_val = eval_expr_with_upsert(
                &args[1],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let len_val = match args.get(2) {
                Some(e) => Some(eval_expr_with_upsert(
                    e, scope, src, aliases, ctx, params, context, upsert, subq,
                )?),
                None => None,
            };
            if matches!(s_val, EvalValue::Null)
                || matches!(pos_val, EvalValue::Null)
                || matches!(len_val, Some(EvalValue::Null))
            {
                return Ok(EvalValue::Null);
            }
            let s = eval_value_to_string(&s_val);
            let pos = eval_to_int_arg(&pos_val, args[1].span)?;
            let len_opt = match len_val {
                Some(ref lv) => Some(eval_to_int_arg(lv, args[2].span)?),
                None => None,
            };
            if pos == 0 {
                return Ok(EvalValue::Text(Cow::Borrowed("")));
            }
            let chars: Vec<char> = s.chars().collect();
            let total = chars.len() as i128;
            let start_i128 = if pos > 0 { pos - 1 } else { total + pos };
            if start_i128 < 0 || start_i128 >= total {
                return Ok(EvalValue::Text(Cow::Borrowed("")));
            }
            let start = start_i128 as usize;
            let out: String = match len_opt {
                None => chars[start..].iter().collect(),
                Some(l) if l <= 0 => String::new(),
                Some(l) => {
                    let take_n = usize::try_from(l).unwrap_or(usize::MAX);
                    chars[start..].iter().take(take_n).collect()
                }
            };
            Ok(EvalValue::Text(Cow::Owned(out)))
        }
        ScalarFunc::Trim | ScalarFunc::Ltrim | ScalarFunc::Rtrim => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let s = eval_value_to_string(&v);
            let trimmed = match func {
                ScalarFunc::Trim => s.trim_matches(' '),
                ScalarFunc::Ltrim => s.trim_start_matches(' '),
                ScalarFunc::Rtrim => s.trim_end_matches(' '),
                _ => unreachable!(),
            };
            Ok(EvalValue::Text(Cow::Owned(trimmed.to_owned())))
        }
        ScalarFunc::Left | ScalarFunc::Right => {
            let s_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let n_val = eval_expr_with_upsert(
                &args[1], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(s_val, EvalValue::Null) || matches!(n_val, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let s = eval_value_to_string(&s_val);
            let n = eval_to_int_arg(&n_val, args[1].span)?;
            if n <= 0 {
                return Ok(EvalValue::Text(Cow::Borrowed("")));
            }
            let count = usize::try_from(n).unwrap_or(usize::MAX);
            let out: String = if matches!(func, ScalarFunc::Left) {
                s.chars().take(count).collect()
            } else {
                let chars: Vec<char> = s.chars().collect();
                let start = chars.len().saturating_sub(count);
                chars[start..].iter().collect()
            };
            Ok(EvalValue::Text(Cow::Owned(out)))
        }
        ScalarFunc::Replace => {
            let s_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let from_val = eval_expr_with_upsert(
                &args[1],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let to_val = eval_expr_with_upsert(
                &args[2], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(s_val, EvalValue::Null)
                || matches!(from_val, EvalValue::Null)
                || matches!(to_val, EvalValue::Null)
            {
                return Ok(EvalValue::Null);
            }
            let s = eval_value_to_string(&s_val);
            let from = eval_value_to_string(&from_val);
            let to = eval_value_to_string(&to_val);
            if from.is_empty() {
                Ok(EvalValue::Text(Cow::Owned(s)))
            } else {
                Ok(EvalValue::Text(Cow::Owned(s.replace(&from, &to))))
            }
        }
        ScalarFunc::Reverse => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let s = eval_value_to_string(&v);
            let out: String = s.chars().rev().collect();
            Ok(EvalValue::Text(Cow::Owned(out)))
        }
        ScalarFunc::Lpad | ScalarFunc::Rpad => {
            let s_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let len_val = eval_expr_with_upsert(
                &args[1],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let pad_val = eval_expr_with_upsert(
                &args[2], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(s_val, EvalValue::Null)
                || matches!(len_val, EvalValue::Null)
                || matches!(pad_val, EvalValue::Null)
            {
                return Ok(EvalValue::Null);
            }
            const MAX_PAD_LEN: i128 = 16_777_216;
            let target_i128 = eval_to_int_arg(&len_val, args[1].span)?;
            if !(0..=MAX_PAD_LEN).contains(&target_i128) {
                return Ok(EvalValue::Null);
            }
            if target_i128 == 0 {
                return Ok(EvalValue::Text(Cow::Borrowed("")));
            }
            let target_len = target_i128 as usize;
            let s = eval_value_to_string(&s_val);
            let s_chars: Vec<char> = s.chars().collect();
            if s_chars.len() >= target_len {
                let out: String = s_chars[..target_len].iter().collect();
                return Ok(EvalValue::Text(Cow::Owned(out)));
            }
            let pad = eval_value_to_string(&pad_val);
            let pad_chars: Vec<char> = pad.chars().collect();
            if pad_chars.is_empty() {
                return Ok(EvalValue::Text(Cow::Borrowed("")));
            }
            let pad_needed = target_len - s_chars.len();
            let mut out = String::with_capacity(target_len);
            if matches!(func, ScalarFunc::Lpad) {
                out.extend(pad_chars.iter().cycle().take(pad_needed).copied());
                out.extend(s_chars.iter().copied());
            } else {
                out.extend(s_chars.iter().copied());
                out.extend(pad_chars.iter().cycle().take(pad_needed).copied());
            }
            Ok(EvalValue::Text(Cow::Owned(out)))
        }
        ScalarFunc::Instr => {
            let str_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let sub_val = eval_expr_with_upsert(
                &args[1], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(str_val, EvalValue::Null) || matches!(sub_val, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let haystack = eval_value_to_string(&str_val);
            let needle = eval_value_to_string(&sub_val);
            Ok(EvalValue::Int(locate_char_pos(&haystack, &needle, 1)))
        }
        ScalarFunc::Locate => {
            let sub_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let str_val = eval_expr_with_upsert(
                &args[1],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let pos_val = match args.get(2) {
                Some(e) => Some(eval_expr_with_upsert(
                    e, scope, src, aliases, ctx, params, context, upsert, subq,
                )?),
                None => None,
            };
            if matches!(sub_val, EvalValue::Null)
                || matches!(str_val, EvalValue::Null)
                || matches!(pos_val, Some(EvalValue::Null))
            {
                return Ok(EvalValue::Null);
            }
            let needle = eval_value_to_string(&sub_val);
            let haystack = eval_value_to_string(&str_val);
            let pos = match pos_val {
                Some(ref pv) => eval_to_int_arg(pv, args[2].span)?,
                None => 1,
            };
            Ok(EvalValue::Int(locate_char_pos(&haystack, &needle, pos)))
        }
        ScalarFunc::Abs => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            match v {
                EvalValue::Null => Ok(EvalValue::Null),
                EvalValue::Int(n) => n.checked_abs().map(EvalValue::Int).ok_or_else(|| {
                    SqlError::scalar_out_of_range("ABS integer overflow", Some(span))
                }),
                EvalValue::Bool(b) => Ok(EvalValue::Int(i128::from(b))),
                EvalValue::Decimal(d) => d.abs().map(EvalValue::Decimal).ok_or_else(|| {
                    SqlError::scalar_out_of_range("ABS decimal overflow", Some(span))
                }),
                EvalValue::Float(f) => Ok(EvalValue::Float(normalize_f64(f.abs()))),
                EvalValue::Text(ref s) => {
                    if let Ok(d) = DecimalVal::parse_str(s) {
                        d.abs().map(EvalValue::Decimal).ok_or_else(|| {
                            SqlError::scalar_out_of_range("ABS decimal overflow", Some(span))
                        })
                    } else if let Ok(f) = s.trim().parse::<f64>()
                        && f.is_finite()
                    {
                        Ok(EvalValue::Float(normalize_f64(f.abs())))
                    } else {
                        Err(SqlError::type_error(
                            "ABS requires numeric argument",
                            Some(span),
                        ))
                    }
                }
                EvalValue::Date(_)
                | EvalValue::DateTime(_)
                | EvalValue::Json(_)
                | EvalValue::Bytes(_)
                | EvalValue::RawStringBytes(_) => Err(SqlError::type_error(
                    "ABS requires numeric argument",
                    Some(span),
                )),
            }
        }
        ScalarFunc::Round => {
            let x_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let d_val = match args.get(1) {
                Some(e) => Some(eval_expr_with_upsert(
                    e, scope, src, aliases, ctx, params, context, upsert, subq,
                )?),
                None => None,
            };
            if matches!(x_val, EvalValue::Null) || matches!(d_val, Some(EvalValue::Null)) {
                return Ok(EvalValue::Null);
            }
            let d: i32 = match d_val {
                None => 0,
                Some(ref dv) => eval_to_int_arg(dv, args[1].span)?
                    .clamp(i128::from(i32::MIN), i128::from(i32::MAX))
                    as i32,
            };
            match x_val {
                EvalValue::Int(n) => {
                    if d >= 0 {
                        Ok(EvalValue::Int(n))
                    } else {
                        let r = DecimalVal::from_i128(n).round_to(d).map_err(|msg| {
                            SqlError::scalar_out_of_range(
                                format!("ROUND overflow: {msg}"),
                                Some(span),
                            )
                        })?;
                        Ok(EvalValue::Int(r.unscaled()))
                    }
                }
                EvalValue::Bool(b) => {
                    let n = i128::from(b);
                    if d >= 0 {
                        Ok(EvalValue::Int(n))
                    } else {
                        let r = DecimalVal::from_i128(n).round_to(d).map_err(|msg| {
                            SqlError::scalar_out_of_range(
                                format!("ROUND overflow: {msg}"),
                                Some(span),
                            )
                        })?;
                        Ok(EvalValue::Int(r.unscaled()))
                    }
                }
                EvalValue::Decimal(dec) => dec.round_to(d).map(EvalValue::Decimal).map_err(|msg| {
                    SqlError::scalar_out_of_range(format!("ROUND overflow: {msg}"), Some(span))
                }),
                EvalValue::Float(f) => Ok(EvalValue::Float(round_f64(f, d))),
                EvalValue::Text(ref s) => {
                    if let Ok(dec) = DecimalVal::parse_str(s) {
                        dec.round_to(d).map(EvalValue::Decimal).map_err(|msg| {
                            SqlError::scalar_out_of_range(
                                format!("ROUND overflow: {msg}"),
                                Some(span),
                            )
                        })
                    } else if let Ok(f) = s.trim().parse::<f64>()
                        && f.is_finite()
                    {
                        Ok(EvalValue::Float(round_f64(f, d)))
                    } else {
                        Err(SqlError::type_error(
                            "ROUND requires numeric argument",
                            Some(span),
                        ))
                    }
                }
                EvalValue::Date(_)
                | EvalValue::DateTime(_)
                | EvalValue::Json(_)
                | EvalValue::Bytes(_)
                | EvalValue::RawStringBytes(_)
                | EvalValue::Null => Err(SqlError::type_error(
                    "ROUND requires numeric argument",
                    Some(span),
                )),
            }
        }
        ScalarFunc::Floor | ScalarFunc::Ceil => {
            let is_floor = matches!(func, ScalarFunc::Floor);
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            match v {
                EvalValue::Null => Ok(EvalValue::Null),
                EvalValue::Int(n) => Ok(EvalValue::Int(n)),
                EvalValue::Bool(b) => Ok(EvalValue::Int(i128::from(b))),
                EvalValue::Decimal(d) => Ok(EvalValue::Int(if is_floor {
                    d.floor_i128()
                } else {
                    d.ceil_i128()
                })),
                EvalValue::Float(f) => floor_or_ceil_f64(f, is_floor, span),
                EvalValue::Text(ref s) => {
                    if let Ok(d) = DecimalVal::parse_str(s) {
                        Ok(EvalValue::Int(if is_floor {
                            d.floor_i128()
                        } else {
                            d.ceil_i128()
                        }))
                    } else if let Ok(f) = s.trim().parse::<f64>()
                        && f.is_finite()
                    {
                        floor_or_ceil_f64(f, is_floor, span)
                    } else {
                        Err(SqlError::type_error(
                            "FLOOR/CEIL requires numeric argument",
                            Some(span),
                        ))
                    }
                }
                EvalValue::Date(_)
                | EvalValue::DateTime(_)
                | EvalValue::Json(_)
                | EvalValue::Bytes(_)
                | EvalValue::RawStringBytes(_) => Err(SqlError::type_error(
                    "FLOOR/CEIL requires numeric argument",
                    Some(span),
                )),
            }
        }
        ScalarFunc::Mod => {
            let l = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let r = eval_expr_with_upsert(
                &args[1], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            eval_mod_values(l, r, span)
        }
        ScalarFunc::Now => Ok(EvalValue::DateTime(ctx.now_utc_us)),
        ScalarFunc::CurrentDate => Ok(EvalValue::Date(
            ctx.now_utc_us.div_euclid(MICROS_PER_DAY) as i32
        )),
        ScalarFunc::Year | ScalarFunc::Month | ScalarFunc::Day => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let (y, m, d) = eval_to_ymd(&v, span)?;
            Ok(EvalValue::Int(match func {
                ScalarFunc::Year => i128::from(y),
                ScalarFunc::Month => i128::from(m),
                ScalarFunc::Day => i128::from(d),
                _ => unreachable!(),
            }))
        }
        ScalarFunc::Hour | ScalarFunc::Minute | ScalarFunc::Second => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let Some((hh, mm, ss)) = eval_to_hms_opt(&v) else {
                return Ok(EvalValue::Null);
            };
            Ok(EvalValue::Int(match func {
                ScalarFunc::Hour => i128::from(hh),
                ScalarFunc::Minute => i128::from(mm),
                ScalarFunc::Second => i128::from(ss),
                _ => unreachable!(),
            }))
        }
        ScalarFunc::DateDiff => {
            let v1 = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let v2 = eval_expr_with_upsert(
                &args[1], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v1, EvalValue::Null) || matches!(v2, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let (Some(d1), Some(d2)) = (eval_to_days_opt(&v1), eval_to_days_opt(&v2)) else {
                return Ok(EvalValue::Null);
            };
            Ok(EvalValue::Int(i128::from(d1) - i128::from(d2)))
        }
        ScalarFunc::LastInsertId => Ok(EvalValue::Int(i128::from(ctx.last_insert_id))),
        ScalarFunc::RegexpLike => {
            let v_text = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let v_pat = eval_expr_with_upsert(
                &args[1],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let v_mt = if let Some(arg2) = args.get(2) {
                Some(eval_expr_with_upsert(
                    arg2, scope, src, aliases, ctx, params, context, upsert, subq,
                )?)
            } else {
                None
            };
            if matches!(v_text, EvalValue::Null)
                || matches!(v_pat, EvalValue::Null)
                || matches!(v_mt, Some(EvalValue::Null))
            {
                return Ok(EvalValue::Null);
            }
            let text_str = eval_value_to_string(&v_text);
            let pat_str = eval_value_to_string(&v_pat);
            let mt_str = v_mt.as_ref().map(eval_value_to_string);
            let default_ci = ctx.config.collation_connection.ends_with("_ci");
            let flags = RegexFlags::from_collation_and_match_type(
                default_ci,
                mt_str.as_deref(),
                Some(span),
            )?;
            let matched = regex_is_match(&text_str, &pat_str, flags, Some(span))?;
            Ok(EvalValue::Int(i128::from(matched)))
        }
        ScalarFunc::Database => {
            let db_opt = ctx.live_database.unwrap_or(ctx.config.database.as_deref());
            match db_opt {
                Some(db) => Ok(EvalValue::Text(Cow::Owned(db.to_owned()))),
                None => Ok(EvalValue::Null),
            }
        }
        ScalarFunc::Hex => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            match v {
                EvalValue::Null => Ok(EvalValue::Null),
                EvalValue::Int(n) => Ok(EvalValue::Text(Cow::Owned(format!("{:X}", n as u64)))),
                EvalValue::Bool(b) => Ok(EvalValue::Text(Cow::Borrowed(if b { "1" } else { "0" }))),
                EvalValue::Float(f) => Ok(EvalValue::Text(Cow::Owned(format!(
                    "{:X}",
                    f.round() as i64 as u64
                )))),
                EvalValue::Decimal(d) => Ok(EvalValue::Text(Cow::Owned(format!(
                    "{:X}",
                    d.to_i128_rounded() as i64 as u64
                )))),
                EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => {
                    let mut out = String::with_capacity(b.len() * 2);
                    for byte in b.as_ref() {
                        use std::fmt::Write as _;
                        let _ = write!(&mut out, "{byte:02X}");
                    }
                    Ok(EvalValue::Text(Cow::Owned(out)))
                }
                other => {
                    let s = eval_value_to_string(&other);
                    let mut out = String::with_capacity(s.len() * 2);
                    for byte in s.as_bytes() {
                        use std::fmt::Write as _;
                        let _ = write!(&mut out, "{byte:02X}");
                    }
                    Ok(EvalValue::Text(Cow::Owned(out)))
                }
            }
        }
        ScalarFunc::Unhex => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let s = match &v {
                EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => {
                    match std::str::from_utf8(b) {
                        Ok(s) => s.to_owned(),
                        Err(_) => return Ok(EvalValue::Null),
                    }
                }
                other => eval_value_to_string(other),
            };
            match crate::lexer::decode_hex_digits(s.as_bytes(), true) {
                Some(bytes) => Ok(EvalValue::Bytes(Cow::Owned(bytes))),
                None => Ok(EvalValue::Null),
            }
        }
        ScalarFunc::JsonValid => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            match v {
                EvalValue::Null => Ok(EvalValue::Null),
                EvalValue::Json(_) => Ok(EvalValue::Int(1)),
                EvalValue::Text(s) => Ok(EvalValue::Int(i128::from(parse_json(&s, None).is_ok()))),
                _ => Ok(EvalValue::Int(0)),
            }
        }
        ScalarFunc::JsonType => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            if matches!(v, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let doc = eval_to_json_doc(&v, "json_type", 1, args[0].span)?;
            Ok(EvalValue::Text(Cow::Borrowed(doc.type_name())))
        }
        ScalarFunc::JsonExtract => {
            let doc_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if matches!(doc_val, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let doc = eval_to_json_doc(&doc_val, "json_extract", 1, args[0].span)?;
            let mut paths = Vec::with_capacity(args.len() - 1);
            for path_expr in &args[1..] {
                let pv = eval_expr_with_upsert(
                    path_expr,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if matches!(pv, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                let pstr = eval_value_to_string(&pv);
                let parsed = parse_json_path(&pstr, Some(path_expr.span))?;
                paths.push(parsed);
            }
            match json_extract(&doc, &paths, Some(args[0].span))? {
                Some(jval) => Ok(EvalValue::Json(Cow::Owned(jval.to_canonical_string()))),
                None => Ok(EvalValue::Null),
            }
        }
        ScalarFunc::JsonUnquote => {
            let v = eval_expr_with_upsert(
                &args[0], scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            match v {
                EvalValue::Null => Ok(EvalValue::Null),
                EvalValue::Json(s) => match parse_json(&s, Some(args[0].span)) {
                    Ok(JsonValue::String(inner)) => Ok(EvalValue::Text(Cow::Owned(inner))),
                    Ok(_) => Ok(EvalValue::Text(Cow::Owned(s.into_owned()))),
                    Err(err) => Err(err),
                },
                EvalValue::Text(s) => {
                    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
                        match parse_json(&s, Some(args[0].span)) {
                            Ok(JsonValue::String(inner)) => Ok(EvalValue::Text(Cow::Owned(inner))),
                            _ => Err(SqlError::invalid_json_text_in_param(
                                "Invalid JSON text in argument 1 to function json_unquote",
                                Some(args[0].span),
                            )),
                        }
                    } else {
                        Ok(EvalValue::Text(Cow::Owned(s.into_owned())))
                    }
                }
                other => Ok(EvalValue::Text(Cow::Owned(eval_value_to_string(&other)))),
            }
        }
        ScalarFunc::JsonLength => {
            let doc_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if matches!(doc_val, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let doc = eval_to_json_doc(&doc_val, "json_length", 1, args[0].span)?;
            if let Some(path_expr) = args.get(1) {
                let pv = eval_expr_with_upsert(
                    path_expr, scope, src, aliases, ctx, params, context, upsert, subq,
                )?;
                if matches!(pv, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                let pstr = eval_value_to_string(&pv);
                let path = parse_json_path(&pstr, Some(path_expr.span))?;
                require_single_target_path(&path, Some(path_expr.span))?;
                match json_extract(&doc, &[path], Some(path_expr.span))? {
                    Some(node) => Ok(EvalValue::Int(json_node_length(&node) as i128)),
                    None => Ok(EvalValue::Null),
                }
            } else {
                Ok(EvalValue::Int(json_node_length(&doc) as i128))
            }
        }
        ScalarFunc::JsonKeys => {
            let doc_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if matches!(doc_val, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let doc = eval_to_json_doc(&doc_val, "json_keys", 1, args[0].span)?;
            let target = if let Some(path_expr) = args.get(1) {
                let pv = eval_expr_with_upsert(
                    path_expr, scope, src, aliases, ctx, params, context, upsert, subq,
                )?;
                if matches!(pv, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                let pstr = eval_value_to_string(&pv);
                let path = parse_json_path(&pstr, Some(path_expr.span))?;
                require_single_target_path(&path, Some(path_expr.span))?;
                match json_extract(&doc, &[path], Some(path_expr.span))? {
                    Some(node) => node,
                    None => return Ok(EvalValue::Null),
                }
            } else {
                doc
            };
            match json_node_keys(&target) {
                Some(arr) => Ok(EvalValue::Json(Cow::Owned(arr.to_canonical_string()))),
                None => Ok(EvalValue::Null),
            }
        }
        ScalarFunc::JsonObject => {
            let mut map = BTreeMap::new();
            for pair in args.as_chunks::<2>().0 {
                let kv = eval_expr_with_upsert(
                    &pair[0],
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if matches!(kv, EvalValue::Null) {
                    return Err(SqlError::new(
                        ErrorCategory::TypeError,
                        3158,
                        "22032",
                        "JSON documents may not contain NULL member names.",
                        Some(pair[0].span),
                    ));
                }
                let key_str = eval_value_to_string(&kv);
                let vv = eval_expr_with_upsert(
                    &pair[1],
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                let jval = eval_to_json_value(&vv, pair[1].span)?;
                map.insert(JsonKey(key_str), jval);
            }
            let obj = JsonValue::Object(map);
            Ok(EvalValue::Json(Cow::Owned(obj.to_canonical_string())))
        }
        ScalarFunc::JsonArray => {
            let mut items = Vec::with_capacity(args.len());
            for a in args {
                let vv = eval_expr_with_upsert(
                    a,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                items.push(eval_to_json_value(&vv, a.span)?);
            }
            let arr = JsonValue::Array(items);
            Ok(EvalValue::Json(Cow::Owned(arr.to_canonical_string())))
        }
        ScalarFunc::JsonSet | ScalarFunc::JsonInsert | ScalarFunc::JsonReplace => {
            let (func_name, mode) = match func {
                ScalarFunc::JsonSet => ("json_set", JsonModifyMode::Set),
                ScalarFunc::JsonInsert => ("json_insert", JsonModifyMode::Insert),
                ScalarFunc::JsonReplace => ("json_replace", JsonModifyMode::Replace),
                _ => unreachable!(),
            };
            let doc_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if matches!(doc_val, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let mut doc = eval_to_json_doc(&doc_val, func_name, 1, args[0].span)?;
            for pair in args[1..].as_chunks::<2>().0 {
                let pv = eval_expr_with_upsert(
                    &pair[0],
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                let vv = eval_expr_with_upsert(
                    &pair[1],
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if matches!(pv, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                let pstr = eval_value_to_string(&pv);
                let path = parse_json_path(&pstr, Some(pair[0].span))?;
                require_single_target_path(&path, Some(pair[0].span))?;
                let jval = eval_to_json_value(&vv, pair[1].span)?;
                json_modify(&mut doc, &path, jval, mode);
            }
            Ok(EvalValue::Json(Cow::Owned(doc.to_canonical_string())))
        }
        ScalarFunc::JsonRemove => {
            let doc_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if matches!(doc_val, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let mut doc = eval_to_json_doc(&doc_val, "json_remove", 1, args[0].span)?;
            for path_expr in &args[1..] {
                let pv = eval_expr_with_upsert(
                    path_expr,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if matches!(pv, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                let pstr = eval_value_to_string(&pv);
                let path = parse_json_path(&pstr, Some(path_expr.span))?;
                require_single_target_path(&path, Some(path_expr.span))?;
                json_remove(&mut doc, &path, Some(path_expr.span))?;
            }
            Ok(EvalValue::Json(Cow::Owned(doc.to_canonical_string())))
        }
        ScalarFunc::JsonContains => {
            let target_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let cand_val = eval_expr_with_upsert(
                &args[1],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let path_val = match args.get(2) {
                Some(pe) => Some(eval_expr_with_upsert(
                    pe, scope, src, aliases, ctx, params, context, upsert, subq,
                )?),
                None => None,
            };
            if matches!(target_val, EvalValue::Null)
                || matches!(cand_val, EvalValue::Null)
                || matches!(path_val, Some(EvalValue::Null))
            {
                return Ok(EvalValue::Null);
            }
            let target_doc = eval_to_json_doc(&target_val, "json_contains", 1, args[0].span)?;
            let cand_doc = eval_to_json_doc(&cand_val, "json_contains", 2, args[1].span)?;
            let node = if let Some(ref pv) = path_val {
                let pstr = eval_value_to_string(pv);
                let path = parse_json_path(&pstr, Some(args[2].span))?;
                require_single_target_path(&path, Some(args[2].span))?;
                match json_extract(&target_doc, &[path], Some(args[2].span))? {
                    Some(n) => n,
                    None => return Ok(EvalValue::Null),
                }
            } else {
                target_doc
            };
            Ok(EvalValue::Int(i128::from(json_contains(&node, &cand_doc))))
        }
        ScalarFunc::JsonContainsPath => {
            let doc_val = eval_expr_with_upsert(
                &args[0],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let mode_val = eval_expr_with_upsert(
                &args[1],
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            if matches!(doc_val, EvalValue::Null) || matches!(mode_val, EvalValue::Null) {
                return Ok(EvalValue::Null);
            }
            let doc = eval_to_json_doc(&doc_val, "json_contains_path", 1, args[0].span)?;
            let mode_str = eval_value_to_string(&mode_val);
            let want_all = if mode_str.eq_ignore_ascii_case("one") {
                false
            } else if mode_str.eq_ignore_ascii_case("all") {
                true
            } else {
                return Err(SqlError::new(
                    ErrorCategory::TypeError,
                    3149,
                    "42000",
                    "The oneOrAll argument to json_contains_path may take these values only: 'one' or 'all'.",
                    Some(args[1].span),
                ));
            };
            let mut any_match = false;
            let mut all_match = true;
            for path_expr in &args[2..] {
                let pv = eval_expr_with_upsert(
                    path_expr,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if matches!(pv, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                let pstr = eval_value_to_string(&pv);
                let path = parse_json_path(&pstr, Some(path_expr.span))?;
                let matched = json_extract(&doc, &[path], Some(path_expr.span))?.is_some();
                if matched {
                    any_match = true;
                } else {
                    all_match = false;
                }
            }
            let result = if want_all { all_match } else { any_match };
            Ok(EvalValue::Int(i128::from(result)))
        }
    }
}

fn eval_expr_inner<'a>(
    expr: &'a Expr<'a>,
    scope: Option<&QueryScope>,
    src: EvalSource<'a>,
    aliases: Option<&AliasMap<'a>>,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
    context: &str,
) -> Result<EvalValue<'a>, SqlError> {
    eval_expr_with_upsert(expr, scope, src, aliases, ctx, params, context, None, None)
}

#[allow(clippy::too_many_arguments)]
fn eval_expr_with_upsert<'a>(
    expr: &'a Expr<'a>,
    scope: Option<&QueryScope>,
    src: EvalSource<'a>,
    aliases: Option<&AliasMap<'a>>,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
    context: &str,
    upsert: Option<UpsertEvalCtx<'a, '_>>,
    mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<EvalValue<'a>, SqlError> {
    match &expr.kind {
        ExprKind::NullLit => Ok(EvalValue::Null),
        ExprKind::BoolLit(b) => Ok(EvalValue::Bool(*b)),
        ExprKind::IntLit(n) => Ok(EvalValue::Int(*n)),
        ExprKind::DecLit(raw) => {
            DecimalVal::parse_str(raw)
                .map(EvalValue::Decimal)
                .map_err(|msg| {
                    SqlError::scalar_out_of_range(
                        format!("Decimal literal '{raw}': {msg}"),
                        Some(expr.span),
                    )
                })
        }
        ExprKind::StrLit(s) => Ok(EvalValue::Text(Cow::Borrowed(s.as_ref()))),
        ExprKind::HexLit(bytes) => Ok(EvalValue::Bytes(Cow::Borrowed(bytes.as_ref()))),
        ExprKind::SysVar { name, .. } => {
            let (_, val) = resolve_sysvar(name, ctx, expr.span)?;
            Ok(val)
        }
        ExprKind::UserVar(name) => {
            let v = ctx.get_user_var(name.as_ref());
            Ok(value_to_eval(&v).into_owned())
        }
        ExprKind::AssignUserVar { name, value } => {
            let ev = eval_expr_with_upsert(
                value, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            let sql_val = ev.to_sql_value(expr.span)?;
            ctx.set_user_var(name.as_ref(), sql_val);
            Ok(ev.into_owned())
        }
        // Stage 7:
        ExprKind::CurrentUser => Ok(EvalValue::Text(Cow::Owned(
            ctx.config.current_user_display(),
        ))),
        ExprKind::ConnectionId => Ok(EvalValue::Int(i128::from(ctx.config.connection_id))),
        ExprKind::Placeholder(idx) => {
            let val = params
                .get(*idx)
                .ok_or_else(|| SqlError::unbound_placeholder(Some(expr.span)))?;
            if ctx.string_wire_params.get(*idx).copied().unwrap_or(false)
                && let Value::Bytes(b) = val
            {
                Ok(EvalValue::RawStringBytes(Cow::Borrowed(b.as_ref())))
            } else {
                Ok(value_to_eval(val))
            }
        }
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            if schema.is_none()
                && let Some(u) = upsert
                && let Some(t_ident) = table
                && let Some(alias) = u.row_alias
                && t_ident.name.eq_ignore_ascii_case(alias)
            {
                let Some((local_idx, _)) = u.schema.find_column(column.name.as_ref()) else {
                    return Err(SqlError::unknown_column(
                        &format!("{}.{}", t_ident.name, column.name),
                        context,
                        Some(column.span),
                    ));
                };
                return Ok(value_to_eval(&u.inserted_row[local_idx]));
            }
            if schema.is_none()
                && table.is_none()
                && let Some(am) = aliases
                && let Some(item) = am.find(column.name.as_ref())
            {
                return match item.kind {
                    ExpandedSelectKind::ColumnGlobal(g_idx) => match src.base() {
                        BaseEvalSource::Row(r) => Ok(value_to_eval(&r[g_idx])),
                        BaseEvalSource::Group(rows) => match rows.first() {
                            Some(r) => Ok(value_to_eval(&r[g_idx])),
                            None => Ok(EvalValue::Null),
                        },
                        BaseEvalSource::None => Ok(EvalValue::Null),
                    },
                    ExpandedSelectKind::Expr(e) => eval_expr_with_upsert(
                        e, scope, src, None, ctx, params, context, upsert, subq,
                    ),
                };
            }
            if let Some(sc) = scope {
                match sc.resolve_column(schema.as_deref(), table.as_ref(), column, context) {
                    Ok((_, _, g_idx)) => {
                        return match src.base() {
                            BaseEvalSource::Row(r) => Ok(value_to_eval(&r[g_idx])),
                            BaseEvalSource::Group(rows) => match rows.first() {
                                Some(r) => Ok(value_to_eval(&r[g_idx])),
                                None => Ok(EvalValue::Null),
                            },
                            BaseEvalSource::None => Err(SqlError::unknown_column(
                                column.name.as_ref(),
                                context,
                                Some(column.span),
                            )),
                        };
                    }
                    Err(e) if e.errno == 1052 => return Err(e),
                    Err(inner_err) => {
                        if let Some(outer) = subq.as_deref().and_then(|sq| sq.outer) {
                            match outer.resolve_value(
                                schema.as_deref(),
                                table.as_ref(),
                                column,
                                context,
                            )? {
                                OuterValLookup::Found(v) => {
                                    return Ok(value_to_eval(v).into_owned());
                                }
                                OuterValLookup::FoundNull => return Ok(EvalValue::Null),
                                OuterValLookup::NotFound => {}
                            }
                        }
                        return Err(inner_err);
                    }
                }
            }
            if let Some(outer) = subq.as_deref().and_then(|sq| sq.outer) {
                match outer.resolve_value(schema.as_deref(), table.as_ref(), column, context)? {
                    OuterValLookup::Found(v) => return Ok(value_to_eval(v).into_owned()),
                    OuterValLookup::FoundNull => return Ok(EvalValue::Null),
                    OuterValLookup::NotFound => {}
                }
            }
            let display = format_qualified_col(schema.as_deref(), table.as_ref(), column);
            Err(SqlError::unknown_column(
                &display,
                context,
                Some(column.span),
            ))
        }
        ExprKind::UnaryPos(inner) => {
            match eval_expr_with_upsert(
                inner, scope, src, aliases, ctx, params, context, upsert, subq,
            )? {
                EvalValue::Int(n) => Ok(EvalValue::Int(n)),
                EvalValue::Float(f) => Ok(EvalValue::Float(f)),
                EvalValue::Decimal(d) => Ok(EvalValue::Decimal(d)),
                EvalValue::Bool(b) => Ok(EvalValue::Int(i128::from(b))),
                EvalValue::Bytes(b) => bytes_to_u64_be(&b)
                    .map(|u| EvalValue::Int(i128::from(u)))
                    .ok_or_else(|| {
                        SqlError::scalar_out_of_range("Numeric value out of range", Some(expr.span))
                    }),
                EvalValue::Null => Ok(EvalValue::Null),
                EvalValue::Date(_)
                | EvalValue::DateTime(_)
                | EvalValue::Text(_)
                | EvalValue::Json(_)
                | EvalValue::RawStringBytes(_) => Err(SqlError::type_error(
                    "Unary '+' requires a numeric operand",
                    Some(expr.span),
                )),
            }
        }
        ExprKind::UnaryNeg(inner) => {
            match eval_expr_with_upsert(
                inner, scope, src, aliases, ctx, params, context, upsert, subq,
            )? {
                EvalValue::Int(n) => n.checked_neg().map(EvalValue::Int).ok_or_else(|| {
                    SqlError::scalar_out_of_range("Integer negation overflow", Some(expr.span))
                }),
                EvalValue::Float(f) => Ok(EvalValue::Float(normalize_f64(-f))),
                EvalValue::Decimal(d) => d.checked_neg().map(EvalValue::Decimal).ok_or_else(|| {
                    SqlError::scalar_out_of_range("Decimal negation overflow", Some(expr.span))
                }),
                EvalValue::Bool(b) => Ok(EvalValue::Int(-i128::from(b))),
                EvalValue::Bytes(b) => bytes_to_u64_be(&b)
                    .map(|u| EvalValue::Int(-i128::from(u)))
                    .ok_or_else(|| {
                        SqlError::scalar_out_of_range("Numeric value out of range", Some(expr.span))
                    }),
                EvalValue::Null => Ok(EvalValue::Null),
                EvalValue::Date(_)
                | EvalValue::DateTime(_)
                | EvalValue::Text(_)
                | EvalValue::Json(_)
                | EvalValue::RawStringBytes(_) => Err(SqlError::type_error(
                    "Unary '-' requires a numeric operand",
                    Some(expr.span),
                )),
            }
        }
        ExprKind::Cast {
            expr: inner,
            target,
        } => {
            let val = eval_expr_with_upsert(
                inner, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            eval_cast_value(val, *target, ctx.config.strict_mode, expr.span)
        }
        ExprKind::ScalarSubquery(query) => {
            let v = eval_scalar_subquery_val(query, expr.span, scope, src, ctx, params, subq)?;
            Ok(value_to_eval(&v).into_owned())
        }
        ExprKind::Not(_)
        | ExprKind::IsNull { .. }
        | ExprKind::Between { .. }
        | ExprKind::InList { .. }
        | ExprKind::Like { .. }
        | ExprKind::Regexp { .. }
        | ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. } => {
            match eval_bool_with_upsert(
                expr, scope, src, aliases, ctx, params, context, upsert, subq,
            )? {
                TriBool::True => Ok(EvalValue::Bool(true)),
                TriBool::False => Ok(EvalValue::Bool(false)),
                TriBool::Unknown => Ok(EvalValue::Null),
            }
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op_expr) = operand {
                let op_val = eval_expr_with_upsert(
                    op_expr,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                if !matches!(op_val, EvalValue::Null) {
                    for (when_expr, then_expr) in when_clauses {
                        let w_val = eval_expr_with_upsert(
                            when_expr,
                            scope,
                            src,
                            aliases,
                            ctx,
                            params,
                            context,
                            upsert,
                            subq.as_deref_mut(),
                        )?;
                        if compare_eval_values(&op_val, &w_val, BinaryOp::Eq, when_expr.span)?
                            .is_true()
                        {
                            return eval_expr_with_upsert(
                                then_expr, scope, src, aliases, ctx, params, context, upsert, subq,
                            );
                        }
                    }
                }
            } else {
                for (cond_expr, then_expr) in when_clauses {
                    if eval_bool_with_upsert(
                        cond_expr,
                        scope,
                        src,
                        aliases,
                        ctx,
                        params,
                        context,
                        upsert,
                        subq.as_deref_mut(),
                    )?
                    .is_true()
                    {
                        return eval_expr_with_upsert(
                            then_expr, scope, src, aliases, ctx, params, context, upsert, subq,
                        );
                    }
                }
            }
            match else_expr {
                Some(e) => eval_expr_with_upsert(
                    e, scope, src, aliases, ctx, params, context, upsert, subq,
                ),
                None => Ok(EvalValue::Null),
            }
        }
        ExprKind::FuncCall { name, args } => {
            if name.eq_ignore_ascii_case("VALUES") {
                let Some(u) = upsert else {
                    return Err(SqlError::syntax(
                        "VALUES() is only valid inside INSERT ... ON DUPLICATE KEY UPDATE",
                        Some(expr.span),
                    ));
                };
                if args.len() != 1 {
                    return Err(SqlError::syntax(
                        "Incorrect parameter count in the call to native function 'VALUES'",
                        Some(expr.span),
                    ));
                }
                let ExprKind::Column {
                    schema: _,
                    table,
                    column,
                } = &args[0].kind
                else {
                    return Err(SqlError::syntax(
                        "VALUES() requires a column name argument",
                        Some(args[0].span),
                    ));
                };
                if let Some(t) = table
                    && !t.name.eq_ignore_ascii_case(&u.schema.name)
                {
                    return Err(SqlError::unknown_column(
                        &format!("{}.{}", t.name, column.name),
                        context,
                        Some(column.span),
                    ));
                }
                let Some((local_idx, _)) = u.schema.find_column(column.name.as_ref()) else {
                    return Err(SqlError::unknown_column(
                        column.name.as_ref(),
                        context,
                        Some(column.span),
                    ));
                };
                return Ok(value_to_eval(&u.inserted_row[local_idx]));
            }
            let func =
                resolve_scalar_func(name).ok_or_else(|| unknown_function_error(name, expr.span))?;
            func.validate_arity(name, args.len(), expr.span)?;
            eval_scalar_func(
                func, args, scope, src, aliases, ctx, params, context, upsert, subq, expr.span,
            )
        }
        ExprKind::Binary { op, left, right } => match op {
            BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul => {
                let l = eval_expr_with_upsert(
                    left,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                let r = eval_expr_with_upsert(
                    right, scope, src, aliases, ctx, params, context, upsert, subq,
                )?;
                if matches!(l, EvalValue::Null) || matches!(r, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                if matches!(l, EvalValue::Float(_)) || matches!(r, EvalValue::Float(_)) {
                    let (Some(a), Some(b)) = (eval_as_f64(&l), eval_as_f64(&r)) else {
                        return Err(SqlError::type_error(
                            "Arithmetic operators require numeric operands",
                            Some(expr.span),
                        ));
                    };
                    return Ok(EvalValue::Float(eval_f64_arith(*op, a, b)));
                }
                if matches!(l, EvalValue::Decimal(_)) || matches!(r, EvalValue::Decimal(_)) {
                    let (Some(a), Some(b)) = (eval_as_decimal(&l), eval_as_decimal(&r)) else {
                        return Err(SqlError::type_error(
                            "Arithmetic operators require numeric operands",
                            Some(expr.span),
                        ));
                    };
                    let res = match op {
                        BinaryOp::Add => a.checked_add(b),
                        BinaryOp::Sub => a.checked_sub(b),
                        BinaryOp::Mul => a.checked_mul(b),
                        _ => unreachable!(),
                    };
                    return res.map(EvalValue::Decimal).ok_or_else(|| {
                        SqlError::scalar_out_of_range(
                            "Decimal arithmetic overflow",
                            Some(expr.span),
                        )
                    });
                }
                if let (Some(a), Some(b)) = (eval_as_i128(&l), eval_as_i128(&r)) {
                    let res = match op {
                        BinaryOp::Add => a.checked_add(b),
                        BinaryOp::Sub => a.checked_sub(b),
                        BinaryOp::Mul => a.checked_mul(b),
                        _ => unreachable!(),
                    };
                    res.map(EvalValue::Int).ok_or_else(|| {
                        SqlError::scalar_out_of_range(
                            "Integer arithmetic overflow",
                            Some(expr.span),
                        )
                    })
                } else {
                    Err(SqlError::type_error(
                        "Arithmetic operators require numeric operands",
                        Some(expr.span),
                    ))
                }
            }
            BinaryOp::Div => {
                let l = eval_expr_with_upsert(
                    left,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                let r = eval_expr_with_upsert(
                    right, scope, src, aliases, ctx, params, context, upsert, subq,
                )?;
                if matches!(l, EvalValue::Null) || matches!(r, EvalValue::Null) {
                    return Ok(EvalValue::Null);
                }
                if matches!(l, EvalValue::Float(_)) || matches!(r, EvalValue::Float(_)) {
                    let (Some(a), Some(b)) = (eval_as_f64(&l), eval_as_f64(&r)) else {
                        return Err(SqlError::type_error(
                            "Division operator requires numeric operands",
                            Some(expr.span),
                        ));
                    };
                    if b == 0.0 {
                        return Ok(EvalValue::Null);
                    }
                    let q = a / b;
                    if !q.is_finite() {
                        return Err(SqlError::scalar_out_of_range(
                            "DOUBLE value is out of range in division",
                            Some(expr.span),
                        ));
                    }
                    return Ok(EvalValue::Float(normalize_f64(q)));
                }
                if let (Some(a), Some(b)) = (eval_as_decimal(&l), eval_as_decimal(&r)) {
                    match a.checked_div(b) {
                        Ok(None) => Ok(EvalValue::Null),
                        Ok(Some(q)) => Ok(EvalValue::Decimal(q)),
                        Err(msg) => Err(SqlError::scalar_out_of_range(
                            format!("Decimal division overflow: {msg}"),
                            Some(expr.span),
                        )),
                    }
                } else {
                    Err(SqlError::type_error(
                        "Division operator requires numeric operands",
                        Some(expr.span),
                    ))
                }
            }
            BinaryOp::Mod => {
                let l = eval_expr_with_upsert(
                    left,
                    scope,
                    src,
                    aliases,
                    ctx,
                    params,
                    context,
                    upsert,
                    subq.as_deref_mut(),
                )?;
                let r = eval_expr_with_upsert(
                    right, scope, src, aliases, ctx, params, context, upsert, subq,
                )?;
                eval_mod_values(l, r, expr.span)
            }
            BinaryOp::Eq
            | BinaryOp::Neq
            | BinaryOp::Lt
            | BinaryOp::LtEq
            | BinaryOp::Gt
            | BinaryOp::GtEq
            | BinaryOp::And
            | BinaryOp::Or => {
                match eval_bool_with_upsert(
                    expr, scope, src, aliases, ctx, params, context, upsert, subq,
                )? {
                    TriBool::True => Ok(EvalValue::Bool(true)),
                    TriBool::False => Ok(EvalValue::Bool(false)),
                    TriBool::Unknown => Ok(EvalValue::Null),
                }
            }
        },
        ExprKind::Aggregate {
            func,
            distinct,
            arg,
        } => {
            let Some(group_rows) = src.group_rows() else {
                return Err(SqlError::syntax(
                    "Invalid use of group function",
                    Some(expr.span),
                ));
            };
            eval_aggregate(
                *func,
                *distinct,
                arg.as_deref(),
                group_rows,
                scope,
                ctx,
                params,
                subq,
                expr.span,
            )
        }
        ExprKind::Window { .. } => {
            let Some(v) = src.window_value(expr) else {
                return Err(SqlError::window_not_allowed(context, Some(expr.span)));
            };
            Ok(value_to_eval(v))
        }
        ExprKind::GroupConcat {
            distinct,
            exprs,
            order_by,
            separator,
        } => {
            let Some(group_rows) = src.group_rows() else {
                return Err(SqlError::syntax(
                    "Invalid use of group function",
                    Some(expr.span),
                ));
            };
            eval_group_concat(
                *distinct,
                exprs,
                order_by,
                separator.as_deref(),
                group_rows,
                scope,
                ctx,
                params,
                subq,
            )
        }
        ExprKind::DateAddSub {
            base,
            amount,
            unit,
            add,
        } => {
            let base_val = eval_expr_with_upsert(
                base,
                scope,
                src,
                aliases,
                ctx,
                params,
                context,
                upsert,
                subq.as_deref_mut(),
            )?;
            let amt_val = eval_expr_with_upsert(
                amount, scope, src, aliases, ctx, params, context, upsert, subq,
            )?;
            eval_date_add_sub(&base_val, &amt_val, *unit, *add, amount.span)
        }
    }
}

fn eval_f64_arith(op: BinaryOp, a: f64, b: f64) -> f64 {
    normalize_f64(match op {
        BinaryOp::Add => a + b,
        BinaryOp::Sub => a - b,
        BinaryOp::Mul => a * b,
        _ => unreachable!(),
    })
}

#[derive(Clone, Copy)]
enum SumAcc {
    Empty,
    Int(i128),
    Decimal(DecimalVal),
    Float(f64),
}

impl SumAcc {
    fn from_eval(
        val: &EvalValue<'_>,
        func_name: &str,
        span: Span,
    ) -> Result<(Self, u64), SqlError> {
        match val {
            EvalValue::Null => Ok((Self::Empty, 0)),
            EvalValue::Int(n) => Ok((Self::Int(*n), 1)),
            EvalValue::Bool(b) => Ok((Self::Int(i128::from(*b)), 1)),
            EvalValue::Decimal(d) => Ok((Self::Decimal(*d), 1)),
            EvalValue::Float(f) => Ok((Self::Float(*f), 1)),
            EvalValue::Text(_)
            | EvalValue::Date(_)
            | EvalValue::DateTime(_)
            | EvalValue::Json(_)
            | EvalValue::Bytes(_)
            | EvalValue::RawStringBytes(_) => Err(SqlError::type_error(
                format!("{func_name} requires numeric argument"),
                Some(span),
            )),
        }
    }

    fn combine_checked(self, rhs: Self) -> Option<Self> {
        match (self, rhs) {
            (Self::Empty, other) | (other, Self::Empty) => Some(other),
            (Self::Int(a), Self::Int(b)) => a.checked_add(b).map(Self::Int),
            (Self::Int(a), Self::Decimal(b)) => {
                DecimalVal::from_i128(a).checked_add(b).map(Self::Decimal)
            }
            (Self::Decimal(a), Self::Int(b)) => {
                a.checked_add(DecimalVal::from_i128(b)).map(Self::Decimal)
            }
            (Self::Decimal(a), Self::Decimal(b)) => a.checked_add(b).map(Self::Decimal),
            (Self::Float(a), Self::Float(b)) => Some(Self::Float(a + b)),
            (Self::Float(a), Self::Int(b)) => Some(Self::Float(a + (b as f64))),
            (Self::Int(a), Self::Float(b)) => Some(Self::Float((a as f64) + b)),
            (Self::Float(a), Self::Decimal(b)) => Some(Self::Float(a + b.to_f64())),
            (Self::Decimal(a), Self::Float(b)) => Some(Self::Float(a.to_f64() + b)),
        }
    }

    fn add_value(&mut self, val: &Value, func_name: &str, span: Span) -> Result<bool, SqlError> {
        let ev = value_to_eval(val);
        self.add_eval(&ev, func_name, span)
    }

    fn add_eval(
        &mut self,
        val: &EvalValue<'_>,
        func_name: &str,
        span: Span,
    ) -> Result<bool, SqlError> {
        match val {
            EvalValue::Null => Ok(false),
            EvalValue::Int(n) => {
                match self {
                    Self::Empty => *self = Self::Int(*n),
                    Self::Int(cur) => {
                        *cur = cur.checked_add(*n).ok_or_else(|| {
                            SqlError::scalar_out_of_range(
                                format!("{func_name} overflow"),
                                Some(span),
                            )
                        })?;
                    }
                    Self::Decimal(cur) => {
                        *cur = cur.checked_add(DecimalVal::from_i128(*n)).ok_or_else(|| {
                            SqlError::scalar_out_of_range(
                                format!("{func_name} overflow"),
                                Some(span),
                            )
                        })?;
                    }
                    Self::Float(cur) => *cur += *n as f64,
                }
                Ok(true)
            }
            EvalValue::Bool(b) => self.add_eval(&EvalValue::Int(i128::from(*b)), func_name, span),
            EvalValue::Decimal(d) => {
                match self {
                    Self::Empty => *self = Self::Decimal(*d),
                    Self::Int(cur) => {
                        let sum = DecimalVal::from_i128(*cur).checked_add(*d).ok_or_else(|| {
                            SqlError::scalar_out_of_range(
                                format!("{func_name} overflow"),
                                Some(span),
                            )
                        })?;
                        *self = Self::Decimal(sum);
                    }
                    Self::Decimal(cur) => {
                        *cur = cur.checked_add(*d).ok_or_else(|| {
                            SqlError::scalar_out_of_range(
                                format!("{func_name} overflow"),
                                Some(span),
                            )
                        })?;
                    }
                    Self::Float(cur) => *cur += d.to_f64(),
                }
                Ok(true)
            }
            EvalValue::Float(f) => {
                match self {
                    Self::Empty => *self = Self::Float(*f),
                    Self::Int(cur) => *self = Self::Float((*cur as f64) + *f),
                    Self::Decimal(cur) => *self = Self::Float(cur.to_f64() + *f),
                    Self::Float(cur) => *cur += *f,
                }
                Ok(true)
            }
            EvalValue::Text(_)
            | EvalValue::Date(_)
            | EvalValue::DateTime(_)
            | EvalValue::Json(_)
            | EvalValue::Bytes(_)
            | EvalValue::RawStringBytes(_) => Err(SqlError::type_error(
                format!("{func_name} requires numeric argument"),
                Some(span),
            )),
        }
    }

    fn finalize_sum_eval(self) -> EvalValue<'static> {
        match self {
            Self::Empty => EvalValue::Null,
            Self::Int(s) => EvalValue::Int(s),
            Self::Decimal(d) => EvalValue::Decimal(d),
            Self::Float(f) => EvalValue::Float(normalize_f64(f)),
        }
    }

    fn finalize_avg_eval(self, count: u64, span: Span) -> Result<EvalValue<'static>, SqlError> {
        if count == 0 {
            return Ok(EvalValue::Null);
        }
        match self {
            Self::Empty => Ok(EvalValue::Null),
            Self::Int(s) => Ok(EvalValue::Float(normalize_f64((s as f64) / (count as f64)))),
            Self::Float(f) => Ok(EvalValue::Float(normalize_f64(f / (count as f64)))),
            Self::Decimal(d) => match d.checked_div(DecimalVal::from_i128(i128::from(count))) {
                Ok(Some(q)) => Ok(EvalValue::Decimal(q)),
                Ok(None) => Ok(EvalValue::Null),
                Err(msg) => Err(SqlError::scalar_out_of_range(
                    format!("AVG overflow: {msg}"),
                    Some(span),
                )),
            },
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_aggregate(
    func: AggFunc,
    distinct: bool,
    arg: Option<&Expr<'_>>,
    group_rows: &[Vec<Value>],
    scope: Option<&QueryScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
    span: Span,
) -> Result<EvalValue<'static>, SqlError> {
    match func {
        AggFunc::CountStar => Ok(EvalValue::Int(group_rows.len() as i128)),
        AggFunc::Count => {
            let arg_expr = arg.expect("COUNT(expr) has argument");
            if distinct {
                let mut seen: BTreeSet<GroupKey> = BTreeSet::new();
                for (row_idx, r) in group_rows.iter().enumerate() {
                    if (row_idx & 0xFF) == 0 {
                        ctx.check_cancelled()?;
                    }
                    let v = eval_projected_with_subq(
                        arg_expr,
                        scope,
                        EvalSource::Row(r),
                        None,
                        ctx,
                        params,
                        "field list",
                        subq.as_deref_mut(),
                    )?;
                    if !matches!(v, Value::Null) {
                        seen.insert(GroupKey(v));
                    }
                }
                Ok(EvalValue::Int(seen.len() as i128))
            } else {
                let mut count = 0i128;
                for (row_idx, r) in group_rows.iter().enumerate() {
                    if (row_idx & 0xFF) == 0 {
                        ctx.check_cancelled()?;
                    }
                    let v = eval_expr_with_upsert(
                        arg_expr,
                        scope,
                        EvalSource::Row(r),
                        None,
                        ctx,
                        params,
                        "field list",
                        None,
                        subq.as_deref_mut(),
                    )?;
                    if !matches!(v, EvalValue::Null) {
                        count += 1;
                    }
                }
                Ok(EvalValue::Int(count))
            }
        }
        AggFunc::Sum => {
            let arg_expr = arg.expect("SUM(expr) has argument");
            let mut acc = SumAcc::Empty;
            let mut seen: Option<BTreeSet<GroupKey>> = distinct.then(BTreeSet::new);
            for (row_idx, r) in group_rows.iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let v = eval_expr_with_upsert(
                    arg_expr,
                    scope,
                    EvalSource::Row(r),
                    None,
                    ctx,
                    params,
                    "field list",
                    None,
                    subq.as_deref_mut(),
                )?;
                if matches!(v, EvalValue::Null) {
                    continue;
                }
                if let Some(ref mut s) = seen {
                    let sql_v = v.to_sql_value(arg_expr.span)?;
                    if !s.insert(GroupKey(sql_v)) {
                        continue;
                    }
                }
                let _ = acc.add_eval(&v, "SUM", span)?;
            }
            Ok(acc.finalize_sum_eval())
        }
        AggFunc::Avg => {
            let arg_expr = arg.expect("AVG(expr) has argument");
            let mut acc = SumAcc::Empty;
            let mut count = 0u64;
            let mut seen: Option<BTreeSet<GroupKey>> = distinct.then(BTreeSet::new);
            for (row_idx, r) in group_rows.iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let v = eval_expr_with_upsert(
                    arg_expr,
                    scope,
                    EvalSource::Row(r),
                    None,
                    ctx,
                    params,
                    "field list",
                    None,
                    subq.as_deref_mut(),
                )?;
                if matches!(v, EvalValue::Null) {
                    continue;
                }
                if let Some(ref mut s) = seen {
                    let sql_v = v.to_sql_value(arg_expr.span)?;
                    if !s.insert(GroupKey(sql_v)) {
                        continue;
                    }
                }
                if acc.add_eval(&v, "AVG", span)? {
                    count += 1;
                }
            }
            acc.finalize_avg_eval(count, span)
        }
        AggFunc::Min | AggFunc::Max => {
            let arg_expr = arg.expect("MIN/MAX has argument");
            let mut best: Option<Value> = None;
            for (row_idx, r) in group_rows.iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let v = eval_projected_with_subq(
                    arg_expr,
                    scope,
                    EvalSource::Row(r),
                    None,
                    ctx,
                    params,
                    "field list",
                    subq.as_deref_mut(),
                )?;
                if matches!(v, Value::Null) {
                    continue;
                }
                match &best {
                    None => best = Some(v),
                    Some(cur) => {
                        let ord = sql_cmp_values(&v, cur);
                        let better = match func {
                            AggFunc::Min => ord == Ordering::Less,
                            AggFunc::Max => ord == Ordering::Greater,
                            _ => unreachable!(),
                        };
                        if better {
                            best = Some(v);
                        }
                    }
                }
            }
            Ok(match best {
                None | Some(Value::Null) => EvalValue::Null,
                Some(Value::TinyInt(v)) => EvalValue::Int(i128::from(v)),
                Some(Value::Int(v)) => EvalValue::Int(i128::from(v)),
                Some(Value::BigInt(v)) => EvalValue::Int(i128::from(v)),
                Some(Value::Float(v)) => EvalValue::Float(v),
                Some(Value::Decimal(d)) => EvalValue::Decimal(d),
                Some(Value::Date(d)) => EvalValue::Date(d),
                Some(Value::DateTime(us)) => EvalValue::DateTime(us),
                Some(Value::Text(s)) => EvalValue::Text(Cow::Owned(s)),
                Some(Value::Json(s)) => EvalValue::Json(Cow::Owned(s.into_string())),
                Some(Value::Bytes(b)) => EvalValue::Bytes(Cow::Owned(b.into_vec())),
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_group_concat(
    distinct: bool,
    exprs: &[Expr<'_>],
    order_by: &[OrderByItem<'_>],
    separator: Option<&str>,
    group_rows: &[Vec<Value>],
    scope: Option<&QueryScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<EvalValue<'static>, SqlError> {
    let mut entries: Vec<(String, Vec<String>, Vec<Value>)> = Vec::with_capacity(group_rows.len());
    for (row_idx, r) in group_rows.iter().enumerate() {
        if (row_idx & 0xFF) == 0 {
            ctx.check_cancelled()?;
        }
        let mut item = String::new();
        let mut parts: Vec<String> = if distinct {
            Vec::with_capacity(exprs.len())
        } else {
            Vec::new()
        };
        let mut has_null = false;
        for e in exprs {
            let v = eval_expr_with_upsert(
                e,
                scope,
                EvalSource::Row(r),
                None,
                ctx,
                params,
                "field list",
                None,
                subq.as_deref_mut(),
            )?;
            if matches!(v, EvalValue::Null) {
                has_null = true;
                break;
            }
            let part = eval_value_to_string(&v);
            item.push_str(&part);
            if distinct {
                parts.push(part);
            }
        }
        if has_null {
            continue;
        }
        let mut keys = Vec::with_capacity(order_by.len());
        for ob in order_by {
            let key_expr = match ob.expr.kind {
                ExprKind::IntLit(n) if n >= 1 && (n as usize) <= exprs.len() => {
                    &exprs[(n as usize) - 1]
                }
                _ => &ob.expr,
            };
            let k = eval_projected_with_subq(
                key_expr,
                scope,
                EvalSource::Row(r),
                None,
                ctx,
                params,
                "order clause",
                subq.as_deref_mut(),
            )?;
            keys.push(k);
        }
        entries.push((item, parts, keys));
    }

    if entries.is_empty() {
        return Ok(EvalValue::Null);
    }

    if !order_by.is_empty() && entries.len() > 1 {
        let dirs: Vec<SortDirection> = order_by.iter().map(|o| o.direction).collect();
        entries.sort_by(|a, b| {
            for ((va, vb), &dir) in a.2.iter().zip(b.2.iter()).zip(dirs.iter()) {
                let ord = sql_cmp_values(va, vb);
                let directed = match dir {
                    SortDirection::Asc => ord,
                    SortDirection::Desc => ord.reverse(),
                };
                if directed != Ordering::Equal {
                    return directed;
                }
            }
            Ordering::Equal
        });
    }

    let sep = separator.unwrap_or(",");
    let mut out = String::new();
    let mut first = true;
    if distinct {
        let mut seen: HashSet<Vec<String>> = HashSet::with_capacity(entries.len());
        for (item, parts, _) in entries {
            if seen.insert(parts) {
                if !first {
                    out.push_str(sep);
                }
                out.push_str(&item);
                first = false;
            }
        }
    } else {
        for (item, _, _) in entries {
            if !first {
                out.push_str(sep);
            }
            out.push_str(&item);
            first = false;
        }
    }
    Ok(EvalValue::Text(Cow::Owned(out)))
}

#[allow(clippy::too_many_arguments)]
fn eval_projected_with_subq<'a>(
    expr: &'a Expr<'a>,
    scope: Option<&QueryScope>,
    src: EvalSource<'a>,
    aliases: Option<&AliasMap<'a>>,
    ctx: EvalCtx<'_>,
    params: &'a [Value],
    context: &str,
    mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<Value, SqlError> {
    // Preserve exact column Value variant (e.g. Value::Int vs Value::BigInt) on direct column refs.
    if let ExprKind::Column {
        schema,
        table,
        column,
    } = &expr.kind
    {
        if schema.is_none()
            && table.is_none()
            && let Some(am) = aliases
            && let Some(item) = am.find(column.name.as_ref())
        {
            return match item.kind {
                ExpandedSelectKind::ColumnGlobal(g_idx) => match src.base() {
                    BaseEvalSource::Row(r) => Ok(r[g_idx].clone()),
                    BaseEvalSource::Group(rows) => {
                        Ok(rows.first().map_or(Value::Null, |r| r[g_idx].clone()))
                    }
                    BaseEvalSource::None => Ok(Value::Null),
                },
                ExpandedSelectKind::Expr(e) => {
                    eval_projected_with_subq(e, scope, src, None, ctx, params, context, subq)
                }
            };
        }
        if let Some(sc) = scope {
            match sc.resolve_column(schema.as_deref(), table.as_ref(), column, context) {
                Ok((_, _, g_idx)) => {
                    return match src.base() {
                        BaseEvalSource::Row(r) => Ok(r[g_idx].clone()),
                        BaseEvalSource::Group(rows) => {
                            Ok(rows.first().map_or(Value::Null, |r| r[g_idx].clone()))
                        }
                        BaseEvalSource::None => Err(SqlError::unknown_column(
                            column.name.as_ref(),
                            context,
                            Some(column.span),
                        )),
                    };
                }
                Err(e) if e.errno == 1052 => return Err(e),
                Err(inner_err) => {
                    if let Some(outer) = subq.as_deref().and_then(|sq| sq.outer) {
                        match outer.resolve_value(
                            schema.as_deref(),
                            table.as_ref(),
                            column,
                            context,
                        )? {
                            OuterValLookup::Found(v) => return Ok(v.clone()),
                            OuterValLookup::FoundNull => return Ok(Value::Null),
                            OuterValLookup::NotFound => {}
                        }
                    }
                    return Err(inner_err);
                }
            }
        }
        if let Some(outer) = subq.as_deref().and_then(|sq| sq.outer) {
            match outer.resolve_value(schema.as_deref(), table.as_ref(), column, context)? {
                OuterValLookup::Found(v) => return Ok(v.clone()),
                OuterValLookup::FoundNull => return Ok(Value::Null),
                OuterValLookup::NotFound => {}
            }
        }
    }
    // Preserve exact Value variant returned by a direct scalar subquery.
    if let ExprKind::ScalarSubquery(query) = &expr.kind {
        return eval_scalar_subquery_val(query, expr.span, scope, src, ctx, params, subq);
    }
    // Preserve exact Value variant returned by a direct window function (e.g. FIRST_VALUE/LAG/MIN/MAX).
    if let ExprKind::Window { .. } = &expr.kind {
        let Some(v) = src.window_value(expr) else {
            return Err(SqlError::window_not_allowed(context, Some(expr.span)));
        };
        return Ok(v.clone());
    }
    // Preserve original column Value variant for MIN/MAX on a direct column.
    if let ExprKind::Aggregate {
        func: func @ (AggFunc::Min | AggFunc::Max),
        distinct: _,
        arg: Some(inner),
    } = &expr.kind
        && let Some(group_rows) = src.group_rows()
    {
        let mut best: Option<Value> = None;
        for r in group_rows {
            let v = eval_projected_with_subq(
                inner,
                scope,
                EvalSource::Row(r),
                None,
                ctx,
                params,
                context,
                subq.as_deref_mut(),
            )?;
            if matches!(v, Value::Null) {
                continue;
            }
            match &best {
                None => best = Some(v),
                Some(cur) => {
                    let ord = sql_cmp_values(&v, cur);
                    let better = match func {
                        AggFunc::Min => ord == Ordering::Less,
                        AggFunc::Max => ord == Ordering::Greater,
                        _ => unreachable!(),
                    };
                    if better {
                        best = Some(v);
                    }
                }
            }
        }
        return Ok(best.unwrap_or(Value::Null));
    }

    eval_expr_with_upsert(expr, scope, src, aliases, ctx, params, context, None, subq)?
        .to_sql_value(expr.span)
}

// ============================================================================
// Query Planner (Index Selection, Covering Index Detection, Join Probes, EXPLAIN)
// ============================================================================

#[derive(Debug, Clone)]
struct KeyRange {
    start: Option<Vec<u8>>,
    start_inc: bool,
    end: Option<Vec<u8>>,
    end_inc: bool,
}

#[derive(Debug, Clone)]
enum ColPred {
    Eq(Value),
    IsNull,
    IsNotNull,
    Lt(Value),
    LtEq(Value),
    Gt(Value),
    GtEq(Value),
    In(Vec<Value>),
    Impossible,
}

#[derive(Debug, Clone)]
enum AccessMethod {
    Impossible,
    PrimaryConst {
        raw_pk: Vec<u8>,
        covering: bool,
    },
    UniqueIndexConst {
        idx_pos: usize,
        prefix: Vec<u8>,
        matched_cols: usize,
        covering: bool,
    },
    SecondaryRef {
        idx_pos: usize,
        prefix: Vec<u8>,
        matched_cols: usize,
        covering: bool,
    },
    PrimaryRange {
        ranges: Vec<KeyRange>,
        matched_cols: usize,
        covering: bool,
    },
    SecondaryRange {
        idx_pos: usize,
        ranges: Vec<KeyRange>,
        matched_cols: usize,
        covering: bool,
    },
    CoveringIndexScan {
        idx_pos: usize,
    },
    CoveringPkScan,
    FullScan,
}

#[derive(Debug, Clone)]
enum JoinKeySource<'a> {
    OuterExpr(&'a Expr<'a>),
    ConstVal(Value),
}

#[derive(Debug, Clone)]
enum JoinAccessMethod<'a> {
    PrimaryEqRef {
        outer_expr: &'a Expr<'a>,
        outer_col_global: Option<usize>,
        exact_on: bool,
        ref_label: String,
        covering: bool,
    },
    SecondaryRef {
        idx_pos: usize,
        key_sources: Vec<JoinKeySource<'a>>,
        outer_col_global: Option<usize>,
        exact_on: bool,
        is_eq_ref: bool,
        ref_labels: Vec<String>,
        covering: bool,
    },
    NestedLoopScan,
}

#[derive(Debug, Clone)]
struct BaseTablePlan {
    method: AccessMethod,
    possible_keys: Vec<String>,
    has_where: bool,
}

#[derive(Debug, Clone)]
struct JoinStepPlan<'a> {
    join_idx: usize,
    on_chain_start: usize,
    method: JoinAccessMethod<'a>,
    possible_keys: Vec<String>,
}

struct QueryPlan<'a> {
    scope: QueryScope,
    base: BaseTablePlan,
    joins: Vec<JoinStepPlan<'a>>,
    needed: Vec<HashSet<usize>>,
    has_group_or_agg: bool,
    has_window: bool,
    has_order_by: bool,
    has_distinct: bool,
}

fn flatten_and_terms<'a>(expr: &'a Expr<'a>, out: &mut Vec<&'a Expr<'a>>) {
    match &expr.kind {
        ExprKind::Binary {
            op: BinaryOp::And,
            left,
            right,
        } => {
            flatten_and_terms(left, out);
            flatten_and_terms(right, out);
        }
        _ => out.push(expr),
    }
}

/// Coerces a constant comparison value against column type `col_type` for index bound construction.
/// Returns:
/// - `BoundConst::Exact(v)` when representable in `col_type`'s domain
/// - `BoundConst::BelowMin` when integer literal < type MIN
/// - `BoundConst::AboveMax` when integer literal > type MAX
/// - `BoundConst::Null` when literal is NULL
enum BoundConst {
    Null,
    Exact(Value),
    BelowMin,
    AboveMax,
    NonIndexable,
}

fn classify_i128_bound_tinyint(n: i128) -> BoundConst {
    if let Ok(v) = i8::try_from(n) {
        BoundConst::Exact(Value::TinyInt(v))
    } else if n < i128::from(i8::MIN) {
        BoundConst::BelowMin
    } else {
        BoundConst::AboveMax
    }
}

fn classify_i128_bound_int(n: i128) -> BoundConst {
    if let Ok(v) = i32::try_from(n) {
        BoundConst::Exact(Value::Int(v))
    } else if n < i128::from(i32::MIN) {
        BoundConst::BelowMin
    } else {
        BoundConst::AboveMax
    }
}

fn classify_i128_bound_bigint(n: i128) -> BoundConst {
    if let Ok(v) = i64::try_from(n) {
        BoundConst::Exact(Value::BigInt(v))
    } else if n < i128::from(i64::MIN) {
        BoundConst::BelowMin
    } else {
        BoundConst::AboveMax
    }
}

fn classify_bound_const(
    col_type: ColumnType,
    ev: &EvalValue<'_>,
    span: Span,
) -> Result<BoundConst, SqlError> {
    check_col_const_type_compat(col_type, ev, span)?;
    match (col_type, ev) {
        (_, EvalValue::Null) => Ok(BoundConst::Null),
        (ColumnType::TinyInt, EvalValue::Int(n)) => Ok(classify_i128_bound_tinyint(*n)),
        (ColumnType::TinyInt, EvalValue::Bool(b)) => {
            Ok(BoundConst::Exact(Value::TinyInt(i8::from(*b))))
        }
        (ColumnType::TinyInt, EvalValue::Decimal(d)) => Ok(d
            .to_i128_exact()
            .map_or(BoundConst::NonIndexable, classify_i128_bound_tinyint)),
        (ColumnType::TinyInt, EvalValue::Text(s)) => Ok(s
            .trim()
            .parse::<i128>()
            .ok()
            .map_or(BoundConst::NonIndexable, classify_i128_bound_tinyint)),
        (ColumnType::Int, EvalValue::Int(n)) => Ok(classify_i128_bound_int(*n)),
        (ColumnType::Int, EvalValue::Bool(b)) => Ok(BoundConst::Exact(Value::Int(i32::from(*b)))),
        (ColumnType::Int, EvalValue::Decimal(d)) => Ok(d
            .to_i128_exact()
            .map_or(BoundConst::NonIndexable, classify_i128_bound_int)),
        (ColumnType::Int, EvalValue::Text(s)) => Ok(s
            .trim()
            .parse::<i128>()
            .ok()
            .map_or(BoundConst::NonIndexable, classify_i128_bound_int)),
        (ColumnType::BigInt, EvalValue::Int(n)) => Ok(classify_i128_bound_bigint(*n)),
        (ColumnType::BigInt, EvalValue::Bool(b)) => {
            Ok(BoundConst::Exact(Value::BigInt(i64::from(*b))))
        }
        (ColumnType::BigInt, EvalValue::Decimal(d)) => Ok(d
            .to_i128_exact()
            .map_or(BoundConst::NonIndexable, classify_i128_bound_bigint)),
        (ColumnType::BigInt, EvalValue::Text(s)) => Ok(s
            .trim()
            .parse::<i128>()
            .ok()
            .map_or(BoundConst::NonIndexable, classify_i128_bound_bigint)),
        (ColumnType::Double, EvalValue::Float(f)) => Ok(BoundConst::Exact(Value::float(*f))),
        (ColumnType::Double, EvalValue::Int(n)) => Ok(BoundConst::Exact(Value::float(*n as f64))),
        (ColumnType::Double, EvalValue::Bool(b)) => {
            Ok(BoundConst::Exact(Value::float(f64::from(u8::from(*b)))))
        }
        (ColumnType::Double, EvalValue::Decimal(d)) => {
            Ok(BoundConst::Exact(Value::float(d.to_f64())))
        }
        (ColumnType::Decimal { precision, scale }, _) => {
            let d_opt = match ev {
                EvalValue::Decimal(d) => Some(*d),
                EvalValue::Int(n) => Some(DecimalVal::from_i128(*n)),
                EvalValue::Bool(b) => Some(DecimalVal::from_i128(i128::from(*b))),
                EvalValue::Text(s) => DecimalVal::parse_str(s).ok(),
                _ => None,
            };
            let Some(d) = d_opt else {
                return Ok(BoundConst::NonIndexable);
            };
            match d.rescale(precision, scale) {
                Ok(rescaled) if rescaled.cmp_numeric(d) == Ordering::Equal => {
                    Ok(BoundConst::Exact(Value::Decimal(rescaled)))
                }
                Ok(_) => Ok(BoundConst::NonIndexable),
                Err(_) => {
                    let p = precision.clamp(1, MAX_DECIMAL_PRECISION);
                    let max_u = pow10_i128(p) - 1;
                    let min_val = DecimalVal::new(-max_u, scale);
                    let max_val = DecimalVal::new(max_u, scale);
                    if d.cmp_numeric(min_val) == Ordering::Less {
                        Ok(BoundConst::BelowMin)
                    } else if d.cmp_numeric(max_val) == Ordering::Greater {
                        Ok(BoundConst::AboveMax)
                    } else {
                        Ok(BoundConst::NonIndexable)
                    }
                }
            }
        }
        (ColumnType::Date, EvalValue::Date(d)) => Ok(BoundConst::Exact(Value::Date(*d))),
        (ColumnType::Date, EvalValue::DateTime(us)) => {
            if us.rem_euclid(MICROS_PER_DAY) == 0 {
                Ok(BoundConst::Exact(Value::Date(
                    us.div_euclid(MICROS_PER_DAY) as i32,
                )))
            } else {
                Ok(BoundConst::NonIndexable)
            }
        }
        (ColumnType::Date, EvalValue::Text(s)) => {
            if let Ok(d) = parse_date_str(s) {
                Ok(BoundConst::Exact(Value::Date(d)))
            } else if let Ok(us) = parse_datetime_str(s)
                && us.rem_euclid(MICROS_PER_DAY) == 0
            {
                Ok(BoundConst::Exact(Value::Date(
                    us.div_euclid(MICROS_PER_DAY) as i32,
                )))
            } else {
                Ok(BoundConst::NonIndexable)
            }
        }
        (ColumnType::DateTime | ColumnType::Timestamp, EvalValue::DateTime(us)) => {
            Ok(BoundConst::Exact(Value::DateTime(*us)))
        }
        (ColumnType::DateTime | ColumnType::Timestamp, EvalValue::Date(d)) => Ok(
            BoundConst::Exact(Value::DateTime(i64::from(*d) * MICROS_PER_DAY)),
        ),
        (ColumnType::DateTime | ColumnType::Timestamp, EvalValue::Text(s)) => {
            if let Ok(us) = parse_datetime_str(s) {
                Ok(BoundConst::Exact(Value::DateTime(us)))
            } else {
                Ok(BoundConst::NonIndexable)
            }
        }
        (ColumnType::Varchar(_) | ColumnType::Text, EvalValue::Text(s)) => {
            if s.len() <= MAX_KEY_BYTES {
                Ok(BoundConst::Exact(Value::Text(s.as_ref().to_owned())))
            } else {
                Ok(BoundConst::NonIndexable)
            }
        }
        (
            ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob,
            EvalValue::Bytes(b) | EvalValue::RawStringBytes(b),
        ) => {
            if b.len() <= MAX_KEY_BYTES {
                Ok(BoundConst::Exact(Value::Bytes(
                    b.as_ref().to_vec().into_boxed_slice(),
                )))
            } else {
                Ok(BoundConst::NonIndexable)
            }
        }
        (
            ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob,
            EvalValue::Text(s),
        ) => {
            if s.len() <= MAX_KEY_BYTES {
                Ok(BoundConst::Exact(Value::Bytes(
                    s.as_bytes().to_vec().into_boxed_slice(),
                )))
            } else {
                Ok(BoundConst::NonIndexable)
            }
        }
        _ => Ok(BoundConst::NonIndexable),
    }
}

fn flip_cmp(op: BinaryOp) -> BinaryOp {
    match op {
        BinaryOp::Eq => BinaryOp::Eq,
        BinaryOp::Neq => BinaryOp::Neq,
        BinaryOp::Lt => BinaryOp::Gt,
        BinaryOp::LtEq => BinaryOp::GtEq,
        BinaryOp::Gt => BinaryOp::Lt,
        BinaryOp::GtEq => BinaryOp::LtEq,
        other => other,
    }
}

fn extract_table_predicates(
    where_expr: &Expr<'_>,
    scope: &QueryScope,
    target_table_idx: usize,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<BTreeMap<usize, Vec<ColPred>>, SqlError> {
    let mut terms = Vec::new();
    flatten_and_terms(where_expr, &mut terms);
    let mut preds: BTreeMap<usize, Vec<ColPred>> = BTreeMap::new();
    let schema = &scope.tables[target_table_idx].schema;

    for term in terms {
        match &term.kind {
            ExprKind::IsNull { expr, negated } => {
                if let ExprKind::Column {
                    schema: col_schema,
                    table,
                    column,
                } = &expr.kind
                    && let Ok((t_idx, local_idx, _)) = scope.resolve_column(
                        col_schema.as_deref(),
                        table.as_ref(),
                        column,
                        "where clause",
                    )
                    && t_idx == target_table_idx
                {
                    preds.entry(local_idx).or_default().push(if *negated {
                        ColPred::IsNotNull
                    } else {
                        ColPred::IsNull
                    });
                }
            }
            ExprKind::Between {
                expr,
                low,
                high,
                negated: false,
            } => {
                if let ExprKind::Column {
                    schema: col_schema,
                    table,
                    column,
                } = &expr.kind
                    && !expr_has_any_column(low)
                    && !expr_has_any_column(high)
                    && let Ok((t_idx, local_idx, _)) = scope.resolve_column(
                        col_schema.as_deref(),
                        table.as_ref(),
                        column,
                        "where clause",
                    )
                    && t_idx == target_table_idx
                {
                    let col_type = schema.columns[local_idx].col_type;
                    let lo_ev = eval_expr_inner(
                        low,
                        None,
                        EvalSource::None,
                        None,
                        ctx,
                        params,
                        "where clause",
                    )?;
                    let hi_ev = eval_expr_inner(
                        high,
                        None,
                        EvalSource::None,
                        None,
                        ctx,
                        params,
                        "where clause",
                    )?;
                    push_cmp_pred(
                        preds.entry(local_idx).or_default(),
                        BinaryOp::GtEq,
                        classify_bound_const(col_type, &lo_ev, low.span)?,
                    );
                    push_cmp_pred(
                        preds.entry(local_idx).or_default(),
                        BinaryOp::LtEq,
                        classify_bound_const(col_type, &hi_ev, high.span)?,
                    );
                }
            }
            ExprKind::InList {
                expr,
                list,
                negated: false,
            } => {
                if let ExprKind::Column {
                    schema: col_schema,
                    table,
                    column,
                } = &expr.kind
                    && list.iter().all(|e| !expr_has_any_column(e))
                    && let Ok((t_idx, local_idx, _)) = scope.resolve_column(
                        col_schema.as_deref(),
                        table.as_ref(),
                        column,
                        "where clause",
                    )
                    && t_idx == target_table_idx
                {
                    let col_type = schema.columns[local_idx].col_type;
                    let mut vals = Vec::new();
                    let mut all_indexable = true;
                    for item in list {
                        let iv = eval_expr_inner(
                            item,
                            None,
                            EvalSource::None,
                            None,
                            ctx,
                            params,
                            "where clause",
                        )?;
                        match classify_bound_const(col_type, &iv, item.span)? {
                            BoundConst::Exact(v) => vals.push(v),
                            BoundConst::Null | BoundConst::BelowMin | BoundConst::AboveMax => {}
                            BoundConst::NonIndexable => {
                                all_indexable = false;
                                break;
                            }
                        }
                    }
                    if all_indexable {
                        vals.sort_by(sql_cmp_values);
                        vals.dedup_by(|a, b| sql_cmp_values(a, b) == Ordering::Equal);
                        if vals.is_empty() {
                            preds
                                .entry(local_idx)
                                .or_default()
                                .push(ColPred::Impossible);
                        } else if vals.len() == 1 {
                            preds
                                .entry(local_idx)
                                .or_default()
                                .push(ColPred::Eq(vals.into_iter().next().unwrap()));
                        } else {
                            preds.entry(local_idx).or_default().push(ColPred::In(vals));
                        }
                    }
                }
            }
            ExprKind::Binary {
                op:
                    op @ (BinaryOp::Eq | BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq),
                left,
                right,
            } => {
                let matched = if let ExprKind::Column {
                    schema: col_schema,
                    table,
                    column,
                } = &left.kind
                    && !expr_has_any_column(right)
                {
                    scope
                        .resolve_column(
                            col_schema.as_deref(),
                            table.as_ref(),
                            column,
                            "where clause",
                        )
                        .ok()
                        .filter(|(t, _, _)| *t == target_table_idx)
                        .map(|(_, local, _)| (local, *op, right.as_ref()))
                } else if let ExprKind::Column {
                    schema: col_schema,
                    table,
                    column,
                } = &right.kind
                    && !expr_has_any_column(left)
                {
                    scope
                        .resolve_column(
                            col_schema.as_deref(),
                            table.as_ref(),
                            column,
                            "where clause",
                        )
                        .ok()
                        .filter(|(t, _, _)| *t == target_table_idx)
                        .map(|(_, local, _)| (local, flip_cmp(*op), left.as_ref()))
                } else {
                    None
                };

                if let Some((local_idx, eff_op, val_expr)) = matched {
                    let col_type = schema.columns[local_idx].col_type;
                    let ev = eval_expr_inner(
                        val_expr,
                        None,
                        EvalSource::None,
                        None,
                        ctx,
                        params,
                        "where clause",
                    )?;
                    let bc = classify_bound_const(col_type, &ev, val_expr.span)?;
                    push_cmp_pred(preds.entry(local_idx).or_default(), eff_op, bc);
                }
            }
            _ => {}
        }
    }

    Ok(preds)
}

fn push_cmp_pred(out: &mut Vec<ColPred>, op: BinaryOp, bc: BoundConst) {
    match (op, bc) {
        (_, BoundConst::Null) => out.push(ColPred::Impossible),
        (BinaryOp::Eq, BoundConst::Exact(v)) => out.push(ColPred::Eq(v)),
        (BinaryOp::Eq, BoundConst::BelowMin | BoundConst::AboveMax) => {
            out.push(ColPred::Impossible)
        }
        (BinaryOp::Lt, BoundConst::Exact(v)) => out.push(ColPred::Lt(v)),
        (BinaryOp::Lt, BoundConst::BelowMin) => out.push(ColPred::Impossible),
        (BinaryOp::Lt, BoundConst::AboveMax) => out.push(ColPred::IsNotNull),
        (BinaryOp::LtEq, BoundConst::Exact(v)) => out.push(ColPred::LtEq(v)),
        (BinaryOp::LtEq, BoundConst::BelowMin) => out.push(ColPred::Impossible),
        (BinaryOp::LtEq, BoundConst::AboveMax) => out.push(ColPred::IsNotNull),
        (BinaryOp::Gt, BoundConst::Exact(v)) => out.push(ColPred::Gt(v)),
        (BinaryOp::Gt, BoundConst::AboveMax) => out.push(ColPred::Impossible),
        (BinaryOp::Gt, BoundConst::BelowMin) => out.push(ColPred::IsNotNull),
        (BinaryOp::GtEq, BoundConst::Exact(v)) => out.push(ColPred::GtEq(v)),
        (BinaryOp::GtEq, BoundConst::AboveMax) => out.push(ColPred::Impossible),
        (BinaryOp::GtEq, BoundConst::BelowMin) => out.push(ColPred::IsNotNull),
        (_, BoundConst::NonIndexable) => {}
        _ => {}
    }
}

/// Summarized single-column constraint derived from a list of `ColPred`s.
enum ColConstraint {
    Impossible,
    IsNull,
    Eq(Value),
    In(Vec<Value>),
    Range {
        low: Option<(Value, bool /* inclusive */)>,
        high: Option<(Value, bool /* inclusive */)>,
        not_null: bool,
    },
    None,
}

fn summarize_col_preds(preds: &[ColPred]) -> ColConstraint {
    if preds.is_empty() {
        return ColConstraint::None;
    }
    let mut eq_val: Option<Value> = None;
    let mut is_null = false;
    let mut not_null = false;
    let mut low: Option<(Value, bool)> = None;
    let mut high: Option<(Value, bool)> = None;
    let mut in_list: Option<Vec<Value>> = None;

    for p in preds {
        match p {
            ColPred::Impossible => return ColConstraint::Impossible,
            ColPred::IsNull => is_null = true,
            ColPred::IsNotNull => not_null = true,
            ColPred::Eq(v) => {
                not_null = true;
                if let Some(ref prev) = eq_val {
                    if sql_cmp_values(prev, v) != Ordering::Equal {
                        return ColConstraint::Impossible;
                    }
                } else {
                    eq_val = Some(v.clone());
                }
            }
            ColPred::Gt(v) => {
                not_null = true;
                tighten_low(&mut low, v.clone(), false);
            }
            ColPred::GtEq(v) => {
                not_null = true;
                tighten_low(&mut low, v.clone(), true);
            }
            ColPred::Lt(v) => {
                not_null = true;
                tighten_high(&mut high, v.clone(), false);
            }
            ColPred::LtEq(v) => {
                not_null = true;
                tighten_high(&mut high, v.clone(), true);
            }
            ColPred::In(vals) => {
                not_null = true;
                if let Some(ref mut existing) = in_list {
                    existing
                        .retain(|x| vals.iter().any(|y| sql_cmp_values(x, y) == Ordering::Equal));
                } else {
                    in_list = Some(vals.clone());
                }
            }
        }
    }

    if is_null && not_null {
        return ColConstraint::Impossible;
    }
    if is_null {
        return ColConstraint::IsNull;
    }

    if let Some(eq) = eq_val {
        if !value_satisfies_bounds(&eq, low.as_ref(), high.as_ref()) {
            return ColConstraint::Impossible;
        }
        if let Some(ref list) = in_list
            && !list
                .iter()
                .any(|x| sql_cmp_values(x, &eq) == Ordering::Equal)
        {
            return ColConstraint::Impossible;
        }
        return ColConstraint::Eq(eq);
    }

    if let Some(mut list) = in_list {
        list.retain(|x| value_satisfies_bounds(x, low.as_ref(), high.as_ref()));
        return if list.is_empty() {
            ColConstraint::Impossible
        } else if list.len() == 1 {
            ColConstraint::Eq(list.into_iter().next().unwrap())
        } else {
            ColConstraint::In(list)
        };
    }

    if let (Some((lo, lo_inc)), Some((hi, hi_inc))) = (&low, &high) {
        match sql_cmp_values(lo, hi) {
            Ordering::Greater => return ColConstraint::Impossible,
            Ordering::Equal if !*lo_inc || !*hi_inc => return ColConstraint::Impossible,
            Ordering::Equal => return ColConstraint::Eq(lo.clone()),
            Ordering::Less => {}
        }
    }

    if low.is_some() || high.is_some() || not_null {
        ColConstraint::Range {
            low,
            high,
            not_null,
        }
    } else {
        ColConstraint::None
    }
}

fn tighten_low(cur: &mut Option<(Value, bool)>, val: Value, inc: bool) {
    match cur {
        None => *cur = Some((val, inc)),
        Some((prev, prev_inc)) => match sql_cmp_values(&val, prev) {
            Ordering::Greater => *cur = Some((val, inc)),
            Ordering::Equal => *prev_inc = *prev_inc && inc,
            Ordering::Less => {}
        },
    }
}

fn tighten_high(cur: &mut Option<(Value, bool)>, val: Value, inc: bool) {
    match cur {
        None => *cur = Some((val, inc)),
        Some((prev, prev_inc)) => match sql_cmp_values(&val, prev) {
            Ordering::Less => *cur = Some((val, inc)),
            Ordering::Equal => *prev_inc = *prev_inc && inc,
            Ordering::Greater => {}
        },
    }
}

fn value_satisfies_bounds(
    v: &Value,
    low: Option<&(Value, bool)>,
    high: Option<&(Value, bool)>,
) -> bool {
    if let Some((lo, inc)) = low {
        match sql_cmp_values(v, lo) {
            Ordering::Less => return false,
            Ordering::Equal if !*inc => return false,
            _ => {}
        }
    }
    if let Some((hi, inc)) = high {
        match sql_cmp_values(v, hi) {
            Ordering::Greater => return false,
            Ordering::Equal if !*inc => return false,
            _ => {}
        }
    }
    true
}

fn is_secondary_covering(bt: &BoundTable, idx: &IndexDef, needed_cols: &HashSet<usize>) -> bool {
    needed_cols.iter().all(|c| {
        idx.columns.contains(c)
            || (bt.layout_mode == TableLayoutMode::Clustered && bt.schema.pk_index == Some(*c))
    })
}

fn is_pk_map_covering(bt: &BoundTable, needed_cols: &HashSet<usize>) -> bool {
    bt.has_pk_map
        && bt
            .schema
            .pk_index
            .is_some_and(|pk| needed_cols.iter().all(|&c| c == pk))
}

fn plan_base_table(
    bt: &BoundTable,
    where_expr: Option<&Expr<'_>>,
    scope: &QueryScope,
    needed_cols: &HashSet<usize>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<BaseTablePlan, SqlError> {
    let has_where = where_expr.is_some();
    if ctx.config.force_full_scan || !bt.is_user_table() {
        return Ok(BaseTablePlan {
            method: AccessMethod::FullScan,
            possible_keys: Vec::new(),
            has_where,
        });
    }

    let preds = match where_expr {
        Some(w) => extract_table_predicates(w, scope, 0, ctx, params)?,
        None => BTreeMap::new(),
    };

    // Check for any column-level contradiction -> Impossible WHERE (0 rows).
    let mut col_summaries: BTreeMap<usize, ColConstraint> = BTreeMap::new();
    for (&col_idx, list) in &preds {
        let sum = summarize_col_preds(list);
        if matches!(sum, ColConstraint::Impossible) {
            return Ok(BaseTablePlan {
                method: AccessMethod::Impossible,
                possible_keys: Vec::new(),
                has_where,
            });
        }
        col_summaries.insert(col_idx, sum);
    }

    let mut possible_keys: Vec<String> = Vec::new();
    // Candidate tuple: (priority_rank_lower_is_better, tie_breaker_higher_is_better, AccessMethod)
    let mut best: Option<(u8, usize, AccessMethod)> = None;
    let mut consider = |rank: u8, score: usize, method: AccessMethod| {
        let replace = match &best {
            None => true,
            Some((br, bs, _)) => rank < *br || (rank == *br && score > *bs),
        };
        if replace {
            best = Some((rank, score, method));
        }
    };

    // 1. Evaluate PRIMARY key access paths.
    if let Some(pk_col) = bt.schema.pk_index {
        let pk_type = bt.schema.columns[pk_col].col_type;
        let pk_cov = is_pk_map_covering(bt, needed_cols);
        if let Some(c) = col_summaries.get(&pk_col) {
            match c {
                ColConstraint::Eq(val) => {
                    if let Ok(raw_pk) = encode_raw_pk_val(pk_type, val) {
                        possible_keys.push("PRIMARY".to_owned());
                        consider(
                            1,
                            1000,
                            AccessMethod::PrimaryConst {
                                raw_pk,
                                covering: pk_cov,
                            },
                        );
                    }
                }
                ColConstraint::IsNull => {
                    // PK is NOT NULL -> impossible!
                    return Ok(BaseTablePlan {
                        method: AccessMethod::Impossible,
                        possible_keys: vec!["PRIMARY".to_owned()],
                        has_where,
                    });
                }
                ColConstraint::In(vals) => {
                    let mut ranges = Vec::with_capacity(vals.len());
                    for v in vals {
                        if let Ok(raw) = encode_raw_pk_val(pk_type, v) {
                            ranges.push(KeyRange {
                                start: Some(raw.clone()),
                                start_inc: true,
                                end: Some(raw),
                                end_inc: true,
                            });
                        }
                    }
                    if !ranges.is_empty() {
                        possible_keys.push("PRIMARY".to_owned());
                        consider(
                            3,
                            500 + usize::from(pk_cov) * 10,
                            AccessMethod::PrimaryRange {
                                ranges,
                                matched_cols: 1,
                                covering: pk_cov,
                            },
                        );
                    }
                }
                ColConstraint::Range { low, high, .. } if low.is_some() || high.is_some() => {
                    let start = low
                        .as_ref()
                        .and_then(|(v, _)| encode_raw_pk_val(pk_type, v).ok());
                    let start_inc = low.as_ref().is_none_or(|(_, inc)| *inc);
                    let end = high
                        .as_ref()
                        .and_then(|(v, _)| encode_raw_pk_val(pk_type, v).ok());
                    let end_inc = high.as_ref().is_none_or(|(_, inc)| *inc);
                    if start.is_some() || end.is_some() {
                        possible_keys.push("PRIMARY".to_owned());
                        let tightness = usize::from(start.is_some()) + usize::from(end.is_some());
                        consider(
                            3,
                            400 + tightness * 50 + usize::from(pk_cov) * 10,
                            AccessMethod::PrimaryRange {
                                ranges: vec![KeyRange {
                                    start,
                                    start_inc,
                                    end,
                                    end_inc,
                                }],
                                matched_cols: 1,
                                covering: pk_cov,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        if pk_cov {
            consider(4, 50, AccessMethod::CoveringPkScan);
        }
    } else if bt.schema.pk_cols().len() > 1 {
        let pk_cols = bt.schema.pk_cols();
        // Every column of a composite PRIMARY KEY is NOT NULL -> IS NULL is impossible.
        if pk_cols
            .iter()
            .any(|c| matches!(col_summaries.get(c), Some(ColConstraint::IsNull)))
        {
            return Ok(BaseTablePlan {
                method: AccessMethod::Impossible,
                possible_keys: vec!["PRIMARY".to_owned()],
                has_where,
            });
        }

        let mut eq_prefix = Vec::new();
        let mut eq_cols = 0usize;
        for &col_idx in pk_cols {
            let col_type = bt.schema.columns[col_idx].col_type;
            if let Some(ColConstraint::Eq(val)) = col_summaries.get(&col_idx)
                && encode_index_col(&mut eq_prefix, col_type, val).is_ok()
            {
                eq_cols += 1;
            } else {
                break;
            }
        }

        if eq_cols == pk_cols.len() && eq_prefix.len() <= MAX_KEY_BYTES {
            possible_keys.push("PRIMARY".to_owned());
            consider(
                1,
                1000,
                AccessMethod::PrimaryConst {
                    raw_pk: eq_prefix,
                    covering: false,
                },
            );
        } else {
            let next_col_range = if eq_cols < pk_cols.len() {
                let next_col = pk_cols[eq_cols];
                let next_type = bt.schema.columns[next_col].col_type;
                match col_summaries.get(&next_col) {
                    Some(ColConstraint::In(vals)) => {
                        let mut ranges = Vec::with_capacity(vals.len());
                        for v in vals {
                            let mut p = eq_prefix.clone();
                            if encode_index_col(&mut p, next_type, v).is_ok()
                                && p.len() <= MAX_KEY_BYTES
                            {
                                let end = next_prefix_key(&p);
                                ranges.push(KeyRange {
                                    start: Some(p),
                                    start_inc: true,
                                    end,
                                    end_inc: false,
                                });
                            }
                        }
                        if ranges.is_empty() {
                            None
                        } else {
                            Some((ranges, eq_cols + 1, 2usize))
                        }
                    }
                    Some(ColConstraint::Range { low, high, .. })
                        if low.is_some() || high.is_some() =>
                    {
                        let mut impossible_range = false;
                        let start = if let Some((v, inc)) = low {
                            let mut p = eq_prefix.clone();
                            if encode_index_col(&mut p, next_type, v).is_ok() {
                                if *inc {
                                    Some(p)
                                } else if let Some(np) = next_prefix_key(&p) {
                                    Some(np)
                                } else {
                                    impossible_range = true;
                                    None
                                }
                            } else if eq_cols > 0 {
                                Some(eq_prefix.clone())
                            } else {
                                None
                            }
                        } else if eq_cols > 0 {
                            Some(eq_prefix.clone())
                        } else {
                            None
                        };
                        let end = if let Some((v, inc)) = high {
                            let mut p = eq_prefix.clone();
                            if encode_index_col(&mut p, next_type, v).is_ok() {
                                if *inc { next_prefix_key(&p) } else { Some(p) }
                            } else if eq_cols > 0 {
                                next_prefix_key(&eq_prefix)
                            } else {
                                None
                            }
                        } else if eq_cols > 0 {
                            next_prefix_key(&eq_prefix)
                        } else {
                            None
                        };
                        if !impossible_range && (start.is_some() || end.is_some()) {
                            let tightness =
                                usize::from(low.is_some()) + usize::from(high.is_some());
                            Some((
                                vec![KeyRange {
                                    start,
                                    start_inc: true,
                                    end,
                                    end_inc: false,
                                }],
                                eq_cols + 1,
                                tightness,
                            ))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            } else {
                None
            };

            if let Some((ranges, matched_cols, tightness)) = next_col_range {
                possible_keys.push("PRIMARY".to_owned());
                let rank = if eq_cols > 0 { 2 } else { 3 };
                let score = matched_cols * 100 + tightness * 30 + 25;
                consider(
                    rank,
                    score,
                    AccessMethod::PrimaryRange {
                        ranges,
                        matched_cols,
                        covering: false,
                    },
                );
            } else if eq_cols > 0 {
                possible_keys.push("PRIMARY".to_owned());
                let end = next_prefix_key(&eq_prefix);
                let score = eq_cols * 100 + 25;
                consider(
                    2,
                    score,
                    AccessMethod::PrimaryRange {
                        ranges: vec![KeyRange {
                            start: Some(eq_prefix),
                            start_inc: true,
                            end,
                            end_inc: false,
                        }],
                        matched_cols: eq_cols,
                        covering: false,
                    },
                );
            }
        }
    }

    // 2. Evaluate all secondary & unique indexes.
    for (idx_pos, idx) in bt.schema.indexes.iter().enumerate() {
        let covering = is_secondary_covering(bt, idx, needed_cols);
        let mut eq_prefix = Vec::new();
        let mut eq_cols = 0usize;
        let mut any_eq_is_null = false;

        for &col_idx in &idx.columns {
            let col_type = bt.schema.columns[col_idx].col_type;
            match col_summaries.get(&col_idx) {
                Some(ColConstraint::Eq(val)) => {
                    if encode_index_col(&mut eq_prefix, col_type, val).is_ok() {
                        eq_cols += 1;
                    } else {
                        break;
                    }
                }
                Some(ColConstraint::IsNull) => {
                    eq_prefix.push(INDEX_NULL_PREFIX);
                    eq_cols += 1;
                    any_eq_is_null = true;
                }
                _ => break,
            }
        }

        // Check if the column immediately following the equality prefix has a range/IN predicate!
        let next_col_range = if eq_cols < idx.columns.len() {
            let next_col = idx.columns[eq_cols];
            let next_type = bt.schema.columns[next_col].col_type;
            match col_summaries.get(&next_col) {
                Some(ColConstraint::In(vals)) => {
                    let mut ranges = Vec::with_capacity(vals.len());
                    for v in vals {
                        let mut p = eq_prefix.clone();
                        if encode_index_col(&mut p, next_type, v).is_ok() {
                            let end = next_prefix_key(&p);
                            ranges.push(KeyRange {
                                start: Some(p),
                                start_inc: true,
                                end,
                                end_inc: false,
                            });
                        }
                    }
                    if ranges.is_empty() {
                        None
                    } else {
                        Some((ranges, eq_cols + 1, 2usize))
                    }
                }
                Some(ColConstraint::Range {
                    low,
                    high,
                    not_null,
                }) => {
                    if low.is_none() && high.is_none() && !*not_null {
                        None
                    } else if low.is_none() && high.is_none() && *not_null {
                        // Pure `IS NOT NULL` on leading column: only beneficial if covering or chained after eq prefix!
                        if eq_cols > 0 || covering {
                            let mut lo_p = eq_prefix.clone();
                            lo_p.push(INDEX_NON_NULL_PREFIX);
                            let hi_p = if eq_cols > 0 {
                                next_prefix_key(&eq_prefix)
                            } else {
                                None
                            };
                            Some((
                                vec![KeyRange {
                                    start: Some(lo_p),
                                    start_inc: true,
                                    end: hi_p,
                                    end_inc: false,
                                }],
                                eq_cols + 1,
                                1usize,
                            ))
                        } else {
                            None
                        }
                    } else {
                        let start = if let Some((v, inc)) = low {
                            let mut p = eq_prefix.clone();
                            if encode_index_col(&mut p, next_type, v).is_ok() {
                                if *inc { Some(p) } else { next_prefix_key(&p) }
                            } else {
                                None
                            }
                        } else {
                            // Exclude NULLs when only an upper bound is specified!
                            let mut p = eq_prefix.clone();
                            p.push(INDEX_NON_NULL_PREFIX);
                            Some(p)
                        };
                        let end = if let Some((v, inc)) = high {
                            let mut p = eq_prefix.clone();
                            if encode_index_col(&mut p, next_type, v).is_ok() {
                                if *inc { next_prefix_key(&p) } else { Some(p) }
                            } else {
                                None
                            }
                        } else if eq_cols > 0 {
                            next_prefix_key(&eq_prefix)
                        } else {
                            None
                        };
                        let tightness = usize::from(low.is_some()) + usize::from(high.is_some());
                        Some((
                            vec![KeyRange {
                                start,
                                start_inc: true,
                                end,
                                end_inc: false,
                            }],
                            eq_cols + 1,
                            tightness,
                        ))
                    }
                }
                _ => None,
            }
        } else {
            None
        };

        if eq_cols > 0 || next_col_range.is_some() {
            possible_keys.push(idx.name.clone());
        }

        if idx.unique && eq_cols == idx.columns.len() && !any_eq_is_null {
            // Full non-null unique match -> `const`!
            consider(
                1,
                900 + eq_cols * 20 + usize::from(covering) * 10,
                AccessMethod::UniqueIndexConst {
                    idx_pos,
                    prefix: eq_prefix,
                    matched_cols: eq_cols,
                    covering,
                },
            );
        } else if let Some((ranges, matched_cols, tightness)) = next_col_range {
            let rank = if eq_cols > 0 { 2 } else { 3 };
            let score = matched_cols * 100
                + tightness * 30
                + usize::from(idx.unique) * 15
                + usize::from(covering) * 10;
            consider(
                rank,
                score,
                AccessMethod::SecondaryRange {
                    idx_pos,
                    ranges,
                    matched_cols,
                    covering,
                },
            );
        } else if eq_cols > 0 {
            let score = eq_cols * 100 + usize::from(idx.unique) * 20 + usize::from(covering) * 10;
            consider(
                2,
                score,
                AccessMethod::SecondaryRef {
                    idx_pos,
                    prefix: eq_prefix,
                    matched_cols: eq_cols,
                    covering,
                },
            );
        } else if covering {
            // Full covering index scan avoids reading wide primary rows!
            let score = 40usize.saturating_sub(idx.columns.len());
            consider(4, score, AccessMethod::CoveringIndexScan { idx_pos });
        }
    }

    let method = best.map_or(AccessMethod::FullScan, |(_, _, m)| m);
    Ok(BaseTablePlan {
        method,
        possible_keys,
        has_where,
    })
}

/// Returns `true` iff every value of `outer_type` that can compare SQL-equal to a value of
/// `inner_type` is guaranteed to map to `BoundConst::Exact` in `classify_bound_const` (never
/// `BoundConst::NonIndexable`). Incompatible mixed-type joins (e.g. `DOUBLE` = `DECIMAL`,
/// `DOUBLE` = `INT`, `VARCHAR` = `INT`, `DATETIME` = `DATE`) fall back to `NestedLoopScan` so
/// index probes never miss valid SQL matches.
fn is_join_probe_compatible(outer_type: ColumnType, inner_type: ColumnType) -> bool {
    matches!(
        (outer_type, inner_type),
        (
            ColumnType::TinyInt | ColumnType::Int | ColumnType::BigInt,
            ColumnType::TinyInt | ColumnType::Int | ColumnType::BigInt,
        ) | (
            ColumnType::Decimal { .. },
            ColumnType::TinyInt | ColumnType::Int | ColumnType::BigInt,
        ) | (
            ColumnType::TinyInt | ColumnType::Int | ColumnType::BigInt | ColumnType::Decimal { .. },
            ColumnType::Decimal { .. },
        ) | (
            ColumnType::TinyInt
                | ColumnType::Int
                | ColumnType::BigInt
                | ColumnType::Decimal { .. }
                | ColumnType::Double,
            ColumnType::Double,
        ) | (
            ColumnType::Varchar(_) | ColumnType::Text,
            ColumnType::Varchar(_) | ColumnType::Text,
        ) | (
            ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp,
            ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp,
        ) | (
            ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob,
            ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob,
        )
    )
}

#[allow(clippy::too_many_arguments)]
fn plan_join_step<'a>(
    join_idx: usize,
    on_chain_start: usize,
    target_table_idx: usize,
    join_type: JoinType,
    on_expr: Option<&'a Expr<'a>>,
    scope: &QueryScope,
    needed_cols: &HashSet<usize>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<JoinStepPlan<'a>, SqlError> {
    let bt = &scope.tables[target_table_idx];
    if join_type == JoinType::Right
        || on_expr.is_none()
        || ctx.config.force_full_scan
        || !bt.is_user_table()
    {
        return Ok(JoinStepPlan {
            join_idx,
            on_chain_start,
            method: JoinAccessMethod::NestedLoopScan,
            possible_keys: Vec::new(),
        });
    }
    let on_expr = on_expr.expect("checked is_none above");

    let mut terms = Vec::new();
    flatten_and_terms(on_expr, &mut terms);
    let single_on_term = terms.len() == 1;

    // Map `local_col_idx -> (JoinKeySource, ref_label)` from top-level `AND` equalities in `ON`.
    let mut eq_sources: BTreeMap<usize, (JoinKeySource<'a>, String)> = BTreeMap::new();

    for term in terms {
        let ExprKind::Binary {
            op: BinaryOp::Eq,
            left,
            right,
        } = &term.kind
        else {
            continue;
        };

        let pair = if let ExprKind::Column {
            schema,
            table,
            column,
        } = &left.kind
            && let Ok((t_idx, local_idx, _)) =
                scope.resolve_column(schema.as_deref(), table.as_ref(), column, "on clause")
            && t_idx == target_table_idx
        {
            Some((local_idx, right.as_ref()))
        } else if let ExprKind::Column {
            schema,
            table,
            column,
        } = &right.kind
            && let Ok((t_idx, local_idx, _)) =
                scope.resolve_column(schema.as_deref(), table.as_ref(), column, "on clause")
            && t_idx == target_table_idx
        {
            Some((local_idx, left.as_ref()))
        } else {
            None
        };

        let Some((local_idx, other_expr)) = pair else {
            continue;
        };
        if expr_has_subquery(other_expr) {
            continue;
        }

        let mut refs = HashSet::new();
        let mut cols = Vec::new();
        if collect_expr_table_refs(other_expr, scope, &mut refs, &mut cols).is_err() {
            continue;
        }
        if refs.is_empty() {
            // Constant equality on inner table column.
            let col_type = bt.schema.columns[local_idx].col_type;
            if let Ok(ev) = eval_expr_inner(
                other_expr,
                None,
                EvalSource::None,
                None,
                ctx,
                params,
                "on clause",
            ) && let Ok(BoundConst::Exact(v)) =
                classify_bound_const(col_type, &ev, other_expr.span)
            {
                eq_sources
                    .entry(local_idx)
                    .or_insert((JoinKeySource::ConstVal(v), "const".to_owned()));
            }
        } else if refs.iter().all(|&t| t < target_table_idx) {
            let inner_type = bt.schema.columns[local_idx].col_type;
            let outer_compatible =
                infer_expr_type(other_expr, Some(scope), None, None, None, ctx, params, 0)
                    .ok()
                    .is_some_and(|(outer_type, _)| {
                        is_join_probe_compatible(outer_type, inner_type)
                    });
            if !outer_compatible {
                continue;
            }
            let label = match &other_expr.kind {
                ExprKind::Column {
                    schema,
                    table,
                    column,
                } => {
                    if let Ok((ot, ol, _)) =
                        scope.resolve_column(schema.as_deref(), table.as_ref(), column, "on clause")
                    {
                        format!(
                            "{}.{}",
                            scope.tables[ot].alias, scope.tables[ot].schema.columns[ol].name
                        )
                    } else {
                        column.name.as_ref().to_owned()
                    }
                }
                _ => "func".to_owned(),
            };
            eq_sources
                .entry(local_idx)
                .or_insert((JoinKeySource::OuterExpr(other_expr), label));
        }
    }

    let mut possible_keys = Vec::new();
    let mut best: Option<(u8, usize, JoinAccessMethod<'a>)> = None;

    // 1. Primary key eq_ref probe!
    if let Some(pk_col) = bt.schema.pk_index
        && let Some((JoinKeySource::OuterExpr(outer_expr), ref_label)) = eq_sources.get(&pk_col)
    {
        possible_keys.push("PRIMARY".to_owned());
        let pk_type = bt.schema.columns[pk_col].col_type;
        let (outer_col_global, exact_on) = if let ExprKind::Column {
            schema,
            table,
            column,
        } = &outer_expr.kind
            && let Ok((ot, ol, og)) =
                scope.resolve_column(schema.as_deref(), table.as_ref(), column, "on clause")
        {
            let outer_type = scope.tables[ot].schema.columns[ol].col_type;
            (
                Some(og),
                single_on_term && same_pk_type_family(outer_type, pk_type),
            )
        } else {
            (None, false)
        };
        best = Some((
            1,
            1000,
            JoinAccessMethod::PrimaryEqRef {
                outer_expr,
                outer_col_global,
                exact_on,
                ref_label: ref_label.clone(),
                covering: is_pk_map_covering(bt, needed_cols),
            },
        ));
    }

    // 2. Secondary / Unique index eq_ref / ref probes!
    for (idx_pos, idx) in bt.schema.indexes.iter().enumerate() {
        let mut key_sources = Vec::new();
        let mut ref_labels = Vec::new();
        for &col_idx in &idx.columns {
            if let Some((src, lbl)) = eq_sources.get(&col_idx) {
                key_sources.push(src.clone());
                ref_labels.push(lbl.clone());
            } else {
                break;
            }
        }
        if key_sources.is_empty() {
            continue;
        }
        possible_keys.push(idx.name.clone());
        let is_eq_ref = idx.unique && key_sources.len() == idx.columns.len();
        let covering = is_secondary_covering(bt, idx, needed_cols);
        let rank = if is_eq_ref { 1 } else { 2 };
        let score =
            key_sources.len() * 100 + usize::from(is_eq_ref) * 500 + usize::from(covering) * 10;
        let replace = match &best {
            None => true,
            Some((br, bs, _)) => rank < *br || (rank == *br && score > *bs),
        };
        if replace {
            let (outer_col_global, exact_on) = if single_on_term
                && key_sources.len() == 1
                && let JoinKeySource::OuterExpr(outer_expr) = key_sources[0]
                && let ExprKind::Column {
                    schema,
                    table,
                    column,
                } = &outer_expr.kind
                && let Ok((ot, ol, og)) =
                    scope.resolve_column(schema.as_deref(), table.as_ref(), column, "on clause")
            {
                let outer_type = scope.tables[ot].schema.columns[ol].col_type;
                let inner_type = bt.schema.columns[idx.columns[0]].col_type;
                (Some(og), same_pk_type_family(outer_type, inner_type))
            } else {
                (None, false)
            };
            best = Some((
                rank,
                score,
                JoinAccessMethod::SecondaryRef {
                    idx_pos,
                    key_sources,
                    outer_col_global,
                    exact_on,
                    is_eq_ref,
                    ref_labels,
                    covering,
                },
            ));
        }
    }

    Ok(JoinStepPlan {
        join_idx,
        on_chain_start,
        method: best.map_or(JoinAccessMethod::NestedLoopScan, |(_, _, m)| m),
        possible_keys,
    })
}

fn expr_references_cte(expr: &Expr<'_>, target: &str) -> bool {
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
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => false,
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => expr_references_cte(e, target),
        ExprKind::Binary { left, right, .. } => {
            expr_references_cte(left, target) || expr_references_cte(right, target)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            expr_references_cte(expr, target)
                || expr_references_cte(low, target)
                || expr_references_cte(high, target)
        }
        ExprKind::InList { expr, list, .. } => {
            expr_references_cte(expr, target) || list.iter().any(|e| expr_references_cte(e, target))
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_references_cte(expr, target)
                || expr_references_cte(pattern, target)
                || escape
                    .as_deref()
                    .is_some_and(|e| expr_references_cte(e, target))
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            expr_references_cte(expr, target) || expr_references_cte(pattern, target)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_some_and(|e| expr_references_cte(e, target))
                || when_clauses
                    .iter()
                    .any(|(c, r)| expr_references_cte(c, target) || expr_references_cte(r, target))
                || else_expr
                    .as_deref()
                    .is_some_and(|e| expr_references_cte(e, target))
        }
        ExprKind::FuncCall { args, .. } => args.iter().any(|a| expr_references_cte(a, target)),
        ExprKind::Aggregate { arg, .. } => arg
            .as_deref()
            .is_some_and(|a| expr_references_cte(a, target)),
        ExprKind::Window { args, over, .. } => {
            args.iter().any(|a| expr_references_cte(a, target))
                || over
                    .partition_by
                    .iter()
                    .any(|p| expr_references_cte(p, target))
                || over
                    .order_by
                    .iter()
                    .any(|ob| expr_references_cte(&ob.expr, target))
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            exprs.iter().any(|e| expr_references_cte(e, target))
                || order_by
                    .iter()
                    .any(|ob| expr_references_cte(&ob.expr, target))
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_references_cte(base, target) || expr_references_cte(amount, target)
        }
        ExprKind::ScalarSubquery(q) | ExprKind::Exists { query: q, .. } => {
            query_body_references_cte(q, target)
        }
        ExprKind::InSubquery { expr, query, .. } => {
            expr_references_cte(expr, target) || query_body_references_cte(query, target)
        }
    }
}

fn table_ref_references_cte(tr: &TableRef<'_>, target: &str) -> bool {
    match &tr.source {
        TableSource::Named { schema: None, name } => name.name.eq_ignore_ascii_case(target),
        TableSource::Named {
            schema: Some(_), ..
        } => false,
        TableSource::Derived(q) => query_body_references_cte(q, target),
    }
}

fn select_references_cte(sel: &SelectStmt<'_>, target: &str) -> bool {
    let mut shadowed = false;
    for inner_cte in &sel.ctes {
        if inner_cte.recursive && inner_cte.name.name.eq_ignore_ascii_case(target) {
            shadowed = true;
            break;
        }
        if query_body_references_cte(&inner_cte.query, target) {
            return true;
        }
        if inner_cte.name.name.eq_ignore_ascii_case(target) {
            shadowed = true;
            break;
        }
    }
    if shadowed {
        return false;
    }
    if sel
        .from
        .as_ref()
        .is_some_and(|f| table_ref_references_cte(f, target))
    {
        return true;
    }
    for j in &sel.joins {
        if table_ref_references_cte(&j.table, target) {
            return true;
        }
        if j.on
            .as_ref()
            .is_some_and(|e| expr_references_cte(e, target))
        {
            return true;
        }
    }
    for item in &sel.projection {
        if let SelectProjectionItem::Expr { expr, .. } = item
            && expr_references_cte(expr, target)
        {
            return true;
        }
    }
    if sel
        .where_clause
        .as_ref()
        .is_some_and(|e| expr_references_cte(e, target))
    {
        return true;
    }
    if sel.group_by.iter().any(|e| expr_references_cte(e, target)) {
        return true;
    }
    if sel
        .having
        .as_ref()
        .is_some_and(|e| expr_references_cte(e, target))
    {
        return true;
    }
    sel.order_by
        .iter()
        .any(|ob| expr_references_cte(&ob.expr, target))
}

fn query_body_references_cte(body: &QueryBody<'_>, target: &str) -> bool {
    match body {
        QueryBody::Select(sel) => select_references_cte(sel, target),
        QueryBody::Union(u) => {
            let mut shadowed = false;
            for inner_cte in &u.ctes {
                if inner_cte.recursive && inner_cte.name.name.eq_ignore_ascii_case(target) {
                    shadowed = true;
                    break;
                }
                if query_body_references_cte(&inner_cte.query, target) {
                    return true;
                }
                if inner_cte.name.name.eq_ignore_ascii_case(target) {
                    shadowed = true;
                    break;
                }
            }
            if shadowed {
                return false;
            }
            select_references_cte(&u.first, target)
                || u.branches
                    .iter()
                    .any(|b| select_references_cte(&b.select, target))
                || u.order_by
                    .iter()
                    .any(|ob| expr_references_cte(&ob.expr, target))
        }
    }
}

/// Validates MySQL 8.4 structural restrictions on a recursive query block inside a
/// `WITH RECURSIVE` CTE.
fn validate_recursive_cte_branch(
    cte_name: &str,
    sel: &SelectStmt<'_>,
    span: Span,
) -> Result<(), SqlError> {
    // 1. No GROUP BY, HAVING, aggregates, or window functions.
    if !sel.group_by.is_empty() || sel.having.is_some() {
        return Err(SqlError::cte_recursive_forbids_aggregation(
            cte_name,
            Some(span),
        ));
    }
    for item in &sel.projection {
        if let SelectProjectionItem::Expr { expr, .. } = item {
            if expr_has_aggregate(expr) || expr_has_window(expr) {
                return Err(SqlError::cte_recursive_forbids_aggregation(
                    cte_name,
                    Some(expr.span),
                ));
            }
            if expr_references_cte(expr, cte_name) {
                return Err(SqlError::cte_recursive_requires_single_reference(
                    cte_name,
                    Some(expr.span),
                ));
            }
        }
    }
    if let Some(ref w) = sel.where_clause {
        if expr_has_aggregate(w) || expr_has_window(w) {
            return Err(SqlError::cte_recursive_forbids_aggregation(
                cte_name,
                Some(w.span),
            ));
        }
        if expr_references_cte(w, cte_name) {
            return Err(SqlError::cte_recursive_requires_single_reference(
                cte_name,
                Some(w.span),
            ));
        }
    }
    // 2. No DISTINCT, ORDER BY, or LIMIT inside a recursive query block (MySQL 8.4 -> 1235).
    if sel.distinct {
        return Err(SqlError::unsupported(
            format!(
                "SELECT DISTINCT in the recursive part of a recursive common table expression '{cte_name}'"
            ),
            Some(span),
        ));
    }
    if !sel.order_by.is_empty() {
        return Err(SqlError::unsupported(
            format!(
                "ORDER BY in recursive query block of Recursive Common Table Expression '{cte_name}' is not supported"
            ),
            Some(sel.order_by[0].expr.span),
        ));
    }
    if sel.limit.is_some() {
        return Err(SqlError::unsupported(
            format!(
                "LIMIT in recursive query block of Recursive Common Table Expression '{cte_name}' is not supported"
            ),
            Some(span),
        ));
    }
    // 3. Check FROM/JOIN references: must appear exactly once, not in any subquery/derived table,
    //    and not on the nullable side of an outer join.
    let mut direct_refs = 0usize;
    let mut rec_table_idx: Option<usize> = None;
    if let Some(ref from) = sel.from {
        match &from.source {
            TableSource::Named { schema: None, name }
                if name.name.eq_ignore_ascii_case(cte_name) =>
            {
                direct_refs += 1;
                rec_table_idx = Some(0);
            }
            TableSource::Derived(q) if query_body_references_cte(q, cte_name) => {
                return Err(SqlError::cte_recursive_requires_single_reference(
                    cte_name,
                    Some(from.span),
                ));
            }
            _ => {}
        }
    }
    for (j_idx, j) in sel.joins.iter().enumerate() {
        if let Some(ref on) = j.on {
            if expr_has_aggregate(on) || expr_has_window(on) {
                return Err(SqlError::cte_recursive_forbids_aggregation(
                    cte_name,
                    Some(on.span),
                ));
            }
            if expr_references_cte(on, cte_name) {
                return Err(SqlError::cte_recursive_requires_single_reference(
                    cte_name,
                    Some(on.span),
                ));
            }
        }
        match &j.table.source {
            TableSource::Named { schema: None, name }
                if name.name.eq_ignore_ascii_case(cte_name) =>
            {
                direct_refs += 1;
                rec_table_idx = Some(j_idx + 1);
            }
            TableSource::Derived(q) if query_body_references_cte(q, cte_name) => {
                return Err(SqlError::cte_recursive_requires_single_reference(
                    cte_name,
                    Some(j.table.span),
                ));
            }
            _ => {}
        }
    }
    if direct_refs != 1 {
        return Err(SqlError::cte_recursive_requires_single_reference(
            cte_name,
            Some(span),
        ));
    }
    if let Some(t_idx) = rec_table_idx
        && table_nullable_from_joins(&sel.joins, t_idx)
    {
        return Err(SqlError::cte_recursive_forbidden_join_order(
            cte_name,
            Some(span),
        ));
    }
    Ok(())
}

/// Partitions a recursive CTE's `SetOpQuery` into `(anchor_branches_slice_end, recursive_branches_slice_start)`
/// after validating MySQL 8.4 rules: must be a UNION with >= 1 non-recursive anchor first and all
/// recursive branches following without interleaving.
fn split_recursive_cte_union<'a>(
    cte: &'a CteDef<'a>,
) -> Result<(&'a SetOpQuery<'a>, usize), SqlError> {
    let name = cte.name.name.as_ref();
    let QueryBody::Union(u) = cte.query.as_ref() else {
        return Err(SqlError::cte_recursive_requires_union(name, Some(cte.span)));
    };
    if select_references_cte(&u.first, name) {
        return Err(SqlError::cte_recursive_requires_nonrecursive_first(
            name,
            Some(cte.span),
        ));
    }
    let mut first_rec: Option<usize> = None;
    for (idx, branch) in u.branches.iter().enumerate() {
        let is_rec = select_references_cte(&branch.select, name);
        if is_rec {
            if first_rec.is_none() {
                first_rec = Some(idx);
            }
        } else if first_rec.is_some() {
            return Err(SqlError::cte_recursive_requires_nonrecursive_first(
                name,
                Some(branch.span),
            ));
        }
    }
    let rec_start = first_rec
        .ok_or_else(|| SqlError::cte_recursive_requires_nonrecursive_first(name, Some(cte.span)))?;
    Ok((u, rec_start))
}

#[allow(clippy::too_many_arguments)]
fn validate_or_infer_recursive_cte(
    store: &QueryStore<'_>,
    cte: &CteDef<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    scope: &CteScope,
    depth: usize,
    full_validate: bool,
) -> Result<(TableSchema, Vec<ColumnMeta>, Vec<bool>), SqlError> {
    let (u, rec_start) = split_recursive_cte_union(cte)?;
    let cte_name = cte.name.name.as_ref();

    let owned_inner = if u.ctes.is_empty() {
        None
    } else if full_validate {
        Some(materialize_ctes_validate(
            store,
            &u.ctes,
            ctx,
            params,
            outer,
            Some(scope),
            depth + 1,
        )?)
    } else {
        Some(materialize_ctes_infer(
            store,
            &u.ctes,
            ctx,
            params,
            outer,
            Some(scope),
            depth + 1,
        )?)
    };
    let anchor_ctes = owned_inner.as_ref().unwrap_or(scope);

    // 1. Validate/infer all anchor branches (without self in scope).
    let first_cols = if full_validate {
        validate_select_inner(
            store,
            &u.first,
            ctx,
            params,
            outer,
            Some(anchor_ctes),
            depth + 1,
        )?
    } else {
        infer_select_columns(
            store,
            &u.first,
            ctx,
            params,
            outer,
            Some(anchor_ctes),
            depth + 1,
        )?
    };
    let ncols = first_cols.len();
    let mut anchor_branch_cols: Vec<Vec<TypedCol>> = Vec::with_capacity(1 + u.branches.len());
    anchor_branch_cols.push(first_cols);
    for branch in &u.branches[..rec_start] {
        let br_cols = if full_validate {
            validate_select_inner(
                store,
                &branch.select,
                ctx,
                params,
                outer,
                Some(anchor_ctes),
                depth + 1,
            )?
        } else {
            infer_select_columns(
                store,
                &branch.select,
                ctx,
                params,
                outer,
                Some(anchor_ctes),
                depth + 1,
            )?
        };
        if br_cols.len() != ncols {
            return Err(SqlError::union_column_count_mismatch(Some(branch.span)));
        }
        anchor_branch_cols.push(br_cols);
    }

    let anchor_merged = merge_union_column_metas(&anchor_branch_cols);
    let mut anchor_metas: Vec<ColumnMeta> = anchor_merged.iter().map(|c| c.meta.clone()).collect();
    let anchor_untyped_nulls: Vec<bool> = anchor_merged.iter().map(|c| c.is_untyped_null).collect();
    let anchor_schema = build_cte_schema(cte, &anchor_metas)?;

    // 2. Validate/infer recursive branches with anchor schema bound under `cte.name`.
    // Per MySQL 8.4, recursive CTE column TYPES are fixed strictly by the non-recursive anchor
    // term(s) alone (recursive branches NEVER widen types), while NULLABILITY is the union of
    // anchor and recursive branches (if any recursive branch can produce NULL, the CTE column is
    // nullable).
    let mut rec_scope = anchor_ctes.clone();
    rec_scope.push(CteEntry {
        name: cte_name.to_owned(),
        schema: anchor_schema,
        rows: Arc::new(Vec::new()),
    });

    for branch in &u.branches[rec_start..] {
        validate_recursive_cte_branch(cte_name, &branch.select, branch.span)?;
        let br_cols = if full_validate {
            validate_select_inner(
                store,
                &branch.select,
                ctx,
                params,
                outer,
                Some(&rec_scope),
                depth + 1,
            )?
        } else {
            infer_select_columns(
                store,
                &branch.select,
                ctx,
                params,
                outer,
                Some(&rec_scope),
                depth + 1,
            )?
        };
        if br_cols.len() != ncols {
            return Err(SqlError::union_column_count_mismatch(Some(branch.span)));
        }
        for (meta, br_col) in anchor_metas.iter_mut().zip(br_cols.iter()) {
            if br_col.is_untyped_null || !br_col.meta.not_null {
                meta.not_null = false;
            }
        }
    }

    let final_schema = build_cte_schema(cte, &anchor_metas)?;
    if full_validate {
        let mut order_scope = anchor_ctes.clone();
        order_scope.push(CteEntry {
            name: cte_name.to_owned(),
            schema: final_schema.clone(),
            rows: Arc::new(Vec::new()),
        });
        validate_union_order_by(
            &u.order_by,
            &anchor_metas,
            store,
            outer,
            Some(&order_scope),
            ctx,
            params,
            depth + 1,
        )?;
    }
    Ok((final_schema, anchor_metas, anchor_untyped_nulls))
}

fn coerce_recursive_cte_value(
    val: Value,
    col_name: &str,
    target: ColumnType,
    is_untyped_null: bool,
) -> Result<Value, SqlError> {
    if matches!(val, Value::Null) {
        return Ok(Value::Null);
    }
    if is_untyped_null {
        // MySQL 8.4 treats an untyped NULL anchor column as BINARY(0); any non-NULL recursive
        // value overflows with 1406 (`Data too long for column`).
        return Err(SqlError::data_too_long(col_name, 1));
    }
    let to_rounded_i128 = |v: &Value| -> Result<i128, SqlError> {
        match v {
            Value::TinyInt(n) => Ok(i128::from(*n)),
            Value::Int(n) => Ok(i128::from(*n)),
            Value::BigInt(n) => Ok(i128::from(*n)),
            Value::Decimal(d) => d
                .rescale(MAX_DECIMAL_PRECISION, 0)
                .map(|r| r.unscaled())
                .map_err(|_| SqlError::out_of_range(col_name, 1)),
            Value::Float(f) => {
                let raw = *f;
                if !raw.is_finite() {
                    return Err(SqlError::out_of_range(col_name, 1));
                }
                let rounded = raw.round();
                if rounded < i128::MIN as f64 || rounded > i128::MAX as f64 {
                    return Err(SqlError::out_of_range(col_name, 1));
                }
                Ok(rounded as i128)
            }
            Value::Text(s) => DecimalVal::parse_str(s.trim())
                .and_then(|d| d.rescale(MAX_DECIMAL_PRECISION, 0))
                .map(|r| r.unscaled())
                .map_err(|_| SqlError::out_of_range(col_name, 1)),
            _ => Err(SqlError::out_of_range(col_name, 1)),
        }
    };
    match target {
        ColumnType::TinyInt => {
            let n = to_rounded_i128(&val)?;
            let v = i8::try_from(n).map_err(|_| SqlError::out_of_range(col_name, 1))?;
            Ok(Value::TinyInt(v))
        }
        ColumnType::Int => {
            let n = to_rounded_i128(&val)?;
            let v = i32::try_from(n).map_err(|_| SqlError::out_of_range(col_name, 1))?;
            Ok(Value::Int(v))
        }
        ColumnType::BigInt => {
            let n = to_rounded_i128(&val)?;
            let v = i64::try_from(n).map_err(|_| SqlError::out_of_range(col_name, 1))?;
            Ok(Value::BigInt(v))
        }
        ColumnType::Double => match val {
            Value::Float(_) => Ok(val),
            Value::TinyInt(v) => Ok(Value::float(f64::from(v))),
            Value::Int(v) => Ok(Value::float(f64::from(v))),
            Value::BigInt(v) => Ok(Value::float(v as f64)),
            Value::Decimal(d) => Ok(Value::float(d.to_f64())),
            Value::Text(s) => s
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map(Value::float)
                .ok_or_else(|| SqlError::out_of_range(col_name, 1)),
            other => Ok(coerce_union_value(other, target)),
        },
        ColumnType::Decimal { precision, scale } => {
            let dec = match val {
                Value::TinyInt(v) => DecimalVal::from_i128(i128::from(v)),
                Value::Int(v) => DecimalVal::from_i128(i128::from(v)),
                Value::BigInt(v) => DecimalVal::from_i128(i128::from(v)),
                Value::Decimal(d) => d,
                Value::Float(f) => {
                    let raw = f;
                    if !raw.is_finite() {
                        return Err(SqlError::out_of_range(col_name, 1));
                    }
                    DecimalVal::parse_str(&format!("{raw}"))
                        .map_err(|_| SqlError::out_of_range(col_name, 1))?
                }
                Value::Text(s) => DecimalVal::parse_str(s.trim())
                    .map_err(|_| SqlError::out_of_range(col_name, 1))?,
                _ => return Err(SqlError::out_of_range(col_name, 1)),
            };
            dec.rescale(precision, scale)
                .map(Value::Decimal)
                .map_err(|_| SqlError::out_of_range(col_name, 1))
        }
        ColumnType::Varchar(max_len) => {
            let s = match val {
                Value::Text(t) => t,
                other => eval_value_to_string(&value_to_eval(&other)),
            };
            if s.chars().count() > max_len as usize {
                return Err(SqlError::data_too_long(col_name, 1));
            }
            Ok(Value::Text(s))
        }
        ColumnType::Text => Ok(match val {
            Value::Text(_) => val,
            other => Value::Text(eval_value_to_string(&value_to_eval(&other))),
        }),
        ColumnType::Date => match val {
            Value::Date(_) => Ok(val),
            Value::DateTime(us) => Ok(Value::Date(us.div_euclid(MICROS_PER_DAY) as i32)),
            Value::Text(s) => {
                if let Ok(d) = parse_date_str(&s) {
                    Ok(Value::Date(d))
                } else if let Ok(us) = parse_datetime_str(&s) {
                    Ok(Value::Date(us.div_euclid(MICROS_PER_DAY) as i32))
                } else {
                    Err(SqlError::invalid_cast_value("DATE", &s, None))
                }
            }
            other => Ok(coerce_union_value(other, target)),
        },
        ColumnType::DateTime | ColumnType::Timestamp => match val {
            Value::DateTime(_) => Ok(val),
            Value::Date(d) => Ok(Value::DateTime(i64::from(d) * MICROS_PER_DAY)),
            Value::Text(s) => {
                if let Ok(us) = parse_datetime_str(&s) {
                    Ok(Value::DateTime(us))
                } else if let Ok(d) = parse_date_str(&s) {
                    Ok(Value::DateTime(i64::from(d) * MICROS_PER_DAY))
                } else {
                    Err(SqlError::invalid_cast_value("DATETIME", &s, None))
                }
            }
            other => Ok(coerce_union_value(other, target)),
        },
        ColumnType::Blob => Ok(match val {
            Value::Bytes(_) => val,
            other => Value::Bytes(
                eval_value_to_string(&value_to_eval(&other))
                    .into_bytes()
                    .into_boxed_slice(),
            ),
        }),
        ColumnType::VarBinary(max_len) => {
            let bytes = match val {
                Value::Bytes(b) => b,
                other => eval_value_to_string(&value_to_eval(&other))
                    .into_bytes()
                    .into_boxed_slice(),
            };
            if bytes.len() > max_len as usize {
                return Err(SqlError::data_too_long(col_name, 1));
            }
            Ok(Value::Bytes(bytes))
        }
        ColumnType::Binary(width) => {
            let mut bytes = match val {
                Value::Bytes(b) => b.into_vec(),
                other => eval_value_to_string(&value_to_eval(&other)).into_bytes(),
            };
            if bytes.len() > width as usize {
                return Err(SqlError::data_too_long(col_name, 1));
            }
            bytes.resize(width as usize, 0);
            Ok(Value::Bytes(bytes.into_boxed_slice()))
        }
        ColumnType::Json => match val {
            Value::Json(_) => Ok(val),
            other => {
                let jv = eval_to_json_value(&value_to_eval(&other), Span::new(0, 0, 1, 1))?;
                Ok(Value::Json(jv.to_canonical_string().into_boxed_str()))
            }
        },
    }
}

fn coerce_recursive_cte_rows(
    rows: &mut [Vec<Value>],
    schema: &TableSchema,
    untyped_nulls: &[bool],
) -> Result<(), SqlError> {
    for row in rows {
        for ((cell, col), &is_untyped_null) in row
            .iter_mut()
            .zip(schema.columns.iter())
            .zip(untyped_nulls.iter())
        {
            let v = std::mem::replace(cell, Value::Null);
            *cell = coerce_recursive_cte_value(v, &col.name, col.col_type, is_untyped_null)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn execute_recursive_cte(
    store: &mut QueryStore<'_>,
    cte: &CteDef<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer_ctx: Option<&OuterCtx<'_>>,
    scope: &CteScope,
    depth: usize,
) -> Result<(TableSchema, Vec<Vec<Value>>), SqlError> {
    let (u, rec_start) = split_recursive_cte_union(cte)?;
    let cte_name = cte.name.name.as_ref();
    let outer_scope = outer_ctx.map(OuterScope::Ctx);

    // Pre-validate the entire recursive CTE (including recursive branches even if anchor is empty!)
    // and compute the anchor-fixed column metadata & schema.
    let (final_schema, final_metas, anchor_untyped_nulls) = validate_or_infer_recursive_cte(
        store,
        cte,
        ctx,
        params,
        outer_scope.as_ref(),
        scope,
        depth,
        true,
    )?;

    let owned_inner = if u.ctes.is_empty() {
        None
    } else {
        Some(materialize_ctes_exec(
            store,
            &u.ctes,
            ctx,
            params,
            outer_ctx,
            Some(scope),
            depth + 1,
        )?)
    };
    let anchor_ctes = owned_inner.as_ref().unwrap_or(scope);

    // 1. Execute anchor branch(es).
    let first_res = execute_select_inner(
        store,
        &u.first,
        ctx,
        params,
        outer_ctx,
        Some(anchor_ctes),
        depth + 1,
        false,
    )?;
    let mut anchor_rows = first_res.rows;
    coerce_union_rows(&mut anchor_rows, &final_metas);

    for branch in &u.branches[..rec_start] {
        ctx.check_cancelled()?;
        let mut br_res = execute_select_inner(
            store,
            &branch.select,
            ctx,
            params,
            outer_ctx,
            Some(anchor_ctes),
            depth + 1,
            false,
        )?;
        coerce_union_rows(&mut br_res.rows, &final_metas);
        anchor_rows.append(&mut br_res.rows);
        if !branch.all {
            let mut seen_a: BTreeSet<Vec<GroupKey>> = BTreeSet::new();
            let mut uniq = Vec::with_capacity(anchor_rows.len());
            for row in anchor_rows {
                let key: Vec<GroupKey> = row.iter().cloned().map(GroupKey).collect();
                if seen_a.insert(key) {
                    uniq.push(row);
                }
            }
            anchor_rows = uniq;
        }
    }

    let rec_branches = &u.branches[rec_start..];
    let dedup = rec_branches.iter().any(|b| !b.all);
    let mut seen: BTreeSet<Vec<GroupKey>> = BTreeSet::new();
    let mut total_rows: Vec<Vec<Value>>;
    let mut working_rows: Vec<Vec<Value>>;

    if dedup {
        total_rows = Vec::with_capacity(anchor_rows.len());
        working_rows = Vec::with_capacity(anchor_rows.len());
        for row in anchor_rows {
            let key: Vec<GroupKey> = row.iter().cloned().map(GroupKey).collect();
            if seen.insert(key) {
                total_rows.push(row.clone());
                working_rows.push(row);
            }
        }
    } else {
        total_rows = anchor_rows.clone();
        working_rows = anchor_rows;
    }

    // 2. Fixed-point working-table iteration bounded by `cte_max_recursion_depth`.
    let max_depth = ctx.config.cte_max_recursion_depth;
    let mut iterations: usize = 0;

    while !working_rows.is_empty() {
        ctx.check_cancelled()?;
        if u.order_by.is_empty()
            && let Some(lim) = u.limit
            && total_rows.len() >= lim.offset.saturating_add(lim.count)
        {
            break;
        }
        iterations += 1;
        if iterations > max_depth {
            return Err(SqlError::cte_max_recursion_depth_exceeded(
                iterations,
                Some(cte.span),
            ));
        }

        let mut iter_scope = anchor_ctes.clone();
        iter_scope.push(CteEntry {
            name: cte_name.to_owned(),
            schema: final_schema.clone(),
            rows: Arc::new(working_rows),
        });

        let mut next_working: Vec<Vec<Value>> = Vec::new();
        for branch in rec_branches {
            ctx.check_cancelled()?;
            let mut br_res = execute_select_inner(
                store,
                &branch.select,
                ctx,
                params,
                outer_ctx,
                Some(&iter_scope),
                depth + 1,
                false,
            )?;
            coerce_recursive_cte_rows(&mut br_res.rows, &final_schema, &anchor_untyped_nulls)?;
            if dedup || !branch.all {
                for (row_idx, row) in br_res.rows.into_iter().enumerate() {
                    if (row_idx & 0xFF) == 0 {
                        ctx.check_cancelled()?;
                    }
                    let key: Vec<GroupKey> = row.iter().cloned().map(GroupKey).collect();
                    if seen.insert(key) {
                        total_rows.push(row.clone());
                        next_working.push(row);
                    }
                }
            } else {
                total_rows.reserve(br_res.rows.len());
                for row in &br_res.rows {
                    total_rows.push(row.clone());
                }
                next_working.append(&mut br_res.rows);
            }
        }
        working_rows = next_working;
    }

    // 3. Apply outer ORDER BY / LIMIT on the CTE's SetOpQuery if present.
    if !u.order_by.is_empty() && total_rows.len() > 1 {
        let union_schema = schema_from_column_metas("", &final_metas, None, false)?;
        let union_scope = QueryScope::single_table(union_schema, TableLayoutMode::RowId, false);
        let mut uncorrelated = HashSet::new();
        for ob in &u.order_by {
            if expr_has_subquery(&ob.expr) {
                collect_uncorrelated_in_expr(
                    &ob.expr,
                    store,
                    Some(anchor_ctes),
                    ctx,
                    params,
                    depth + 1,
                    &mut uncorrelated,
                );
            }
        }
        let mut subq_cache: HashMap<(usize, usize), CachedSubquery> = HashMap::new();
        let mut rows_with_keys: Vec<(Vec<Value>, Vec<Value>)> =
            Vec::with_capacity(total_rows.len());
        for (row_idx, row) in total_rows.into_iter().enumerate() {
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let mut keys = Vec::with_capacity(u.order_by.len());
            for ob in &u.order_by {
                let k = if let ExprKind::IntLit(n) = ob.expr.kind {
                    row[(n as usize) - 1].clone()
                } else {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: outer_ctx,
                        ctes: Some(anchor_ctes),
                        depth: depth + 1,
                        cache: &mut subq_cache,
                        uncorrelated: &uncorrelated,
                    };
                    eval_projected_with_subq(
                        &ob.expr,
                        Some(&union_scope),
                        EvalSource::Row(&row),
                        None,
                        ctx,
                        params,
                        "order clause",
                        Some(&mut sq),
                    )?
                };
                keys.push(k);
            }
            rows_with_keys.push((row, keys));
        }
        let dirs: Vec<SortDirection> = u.order_by.iter().map(|o| o.direction).collect();
        rows_with_keys.sort_by(|a, b| {
            for ((va, vb), &dir) in a.1.iter().zip(b.1.iter()).zip(dirs.iter()) {
                let ord = sql_cmp_values(va, vb);
                let directed = match dir {
                    SortDirection::Asc => ord,
                    SortDirection::Desc => ord.reverse(),
                };
                if directed != Ordering::Equal {
                    return directed;
                }
            }
            Ordering::Equal
        });
        total_rows = rows_with_keys.into_iter().map(|(r, _)| r).collect();
    }
    if let Some(lim) = u.limit {
        total_rows = total_rows
            .into_iter()
            .skip(lim.offset)
            .take(lim.count)
            .collect();
    }

    Ok((final_schema, total_rows))
}

fn build_cte_schema(cte: &CteDef<'_>, cols: &[ColumnMeta]) -> Result<TableSchema, SqlError> {
    if !cte.columns.is_empty() {
        if cte.columns.len() != cols.len() {
            return Err(SqlError::cte_column_count_mismatch(Some(cte.span)));
        }
        let renamed: Vec<ColumnMeta> = cols
            .iter()
            .zip(cte.columns.iter())
            .map(|(m, ident)| {
                let mut m = m.clone();
                m.name = ident.name.as_ref().to_owned();
                m
            })
            .collect();
        schema_from_column_metas(cte.name.name.as_ref(), &renamed, Some(cte.span), true)
    } else {
        schema_from_column_metas(cte.name.name.as_ref(), cols, Some(cte.span), true)
    }
}

fn materialize_ctes_validate(
    store: &QueryStore<'_>,
    ctes: &[CteDef<'_>],
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    parent_ctes: Option<&CteScope>,
    depth: usize,
) -> Result<CteScope, SqlError> {
    let mut scope = parent_ctes.cloned().unwrap_or_default();
    for cte in ctes {
        if depth + 1 > ctx.config.max_nesting {
            return Err(SqlError::limit_exceeded(
                format!(
                    "Expression nesting exceeds maximum depth of {}",
                    ctx.config.max_nesting
                ),
                Some(cte.span),
            ));
        }
        let schema = if cte.recursive
            && query_body_references_cte(&cte.query, cte.name.name.as_ref())
        {
            validate_or_infer_recursive_cte(store, cte, ctx, params, outer, &scope, depth, true)?.0
        } else {
            let cols = validate_query_body_inner(
                store,
                &cte.query,
                ctx,
                params,
                outer,
                Some(&scope),
                depth + 1,
            )?;
            let metas: Vec<ColumnMeta> = cols.into_iter().map(|c| c.meta).collect();
            build_cte_schema(cte, &metas)?
        };
        scope.push(CteEntry {
            name: cte.name.name.as_ref().to_owned(),
            schema,
            rows: Arc::new(Vec::new()),
        });
    }
    Ok(scope)
}

fn materialize_ctes_infer(
    store: &QueryStore<'_>,
    ctes: &[CteDef<'_>],
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    parent_ctes: Option<&CteScope>,
    depth: usize,
) -> Result<CteScope, SqlError> {
    let mut scope = parent_ctes.cloned().unwrap_or_default();
    for cte in ctes {
        if depth + 1 > ctx.config.max_nesting {
            return Err(SqlError::limit_exceeded(
                format!(
                    "Expression nesting exceeds maximum depth of {}",
                    ctx.config.max_nesting
                ),
                Some(cte.span),
            ));
        }
        let schema = if cte.recursive
            && query_body_references_cte(&cte.query, cte.name.name.as_ref())
        {
            validate_or_infer_recursive_cte(store, cte, ctx, params, outer, &scope, depth, false)?.0
        } else {
            let cols = infer_query_body_columns(
                store,
                &cte.query,
                ctx,
                params,
                outer,
                Some(&scope),
                depth + 1,
            )?;
            let metas: Vec<ColumnMeta> = cols.into_iter().map(|c| c.meta).collect();
            build_cte_schema(cte, &metas)?
        };
        scope.push(CteEntry {
            name: cte.name.name.as_ref().to_owned(),
            schema,
            rows: Arc::new(Vec::new()),
        });
    }
    Ok(scope)
}

fn materialize_ctes_exec(
    store: &mut QueryStore<'_>,
    ctes: &[CteDef<'_>],
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer_ctx: Option<&OuterCtx<'_>>,
    parent_ctes: Option<&CteScope>,
    depth: usize,
) -> Result<CteScope, SqlError> {
    let mut scope = parent_ctes.cloned().unwrap_or_default();
    for cte in ctes {
        ctx.check_cancelled()?;
        if depth + 1 > ctx.config.max_nesting {
            return Err(SqlError::limit_exceeded(
                format!(
                    "Expression nesting exceeds maximum depth of {}",
                    ctx.config.max_nesting
                ),
                Some(cte.span),
            ));
        }
        let (schema, rows) =
            if cte.recursive && query_body_references_cte(&cte.query, cte.name.name.as_ref()) {
                execute_recursive_cte(store, cte, ctx, params, outer_ctx, &scope, depth)?
            } else {
                let QueryRows { columns, rows, .. } = execute_query_body_inner(
                    store,
                    &cte.query,
                    ctx,
                    params,
                    outer_ctx,
                    Some(&scope),
                    depth + 1,
                    false,
                )?;
                let schema = build_cte_schema(cte, &columns)?;
                (schema, rows)
            };
        scope.push(CteEntry {
            name: cte.name.name.as_ref().to_owned(),
            schema,
            rows: Arc::new(rows),
        });
    }
    Ok(scope)
}

#[allow(clippy::too_many_arguments)]
fn resolve_named_table(
    store: &QueryStore<'_>,
    ctes: Option<&CteScope>,
    schema: Option<&Ident<'_>>,
    name: &Ident<'_>,
    alias: Option<&Ident<'_>>,
    col_offset: usize,
    nullable_from_join: bool,
    ctx: EvalCtx<'_>,
) -> Result<BoundTable, SqlError> {
    let has_explicit_alias = alias.is_some();
    if let Some(s) = schema {
        if s.name.eq_ignore_ascii_case("INFORMATION_SCHEMA") {
            let tbl = store.get_virtual_table(name.name.as_ref()).ok_or_else(|| {
                SqlError::unknown_table(&format!("{}.{}", s.name, name.name), Some(name.span))
            })?;
            let bound_alias = alias.map_or_else(
                || name.name.as_ref().to_owned(),
                |a| a.name.as_ref().to_owned(),
            );
            return Ok(BoundTable {
                table_name: tbl.schema.name.clone(),
                db_name: Some("information_schema".to_owned()),
                alias: bound_alias,
                has_explicit_alias,
                schema: tbl.schema.clone(),
                layout_mode: tbl.layout_mode,
                has_pk_map: false,
                col_offset,
                nullable_from_join,
                source: BoundTableSource::VirtualTable,
            });
        }
        let Some(canonical_db) = store.resolve_database_name(s.name.as_ref()) else {
            return Err(SqlError::unknown_table(
                &format!("{}.{}", s.name, name.name),
                Some(name.span),
            ));
        };
        let Some(storage_key) = store.resolve_table_key(&canonical_db, name.name.as_ref()) else {
            return Err(SqlError::unknown_table(
                &format!("{}.{}", s.name, name.name),
                Some(name.span),
            ));
        };
        let info = store.get_table_info(&storage_key).ok_or_else(|| {
            SqlError::unknown_table(&format!("{}.{}", s.name, name.name), Some(name.span))
        })?;
        let bound_alias = alias.map_or_else(
            || name.name.as_ref().to_owned(),
            |a| a.name.as_ref().to_owned(),
        );
        return Ok(BoundTable {
            table_name: storage_key,
            db_name: Some(canonical_db),
            alias: bound_alias,
            has_explicit_alias,
            schema: info.schema,
            layout_mode: info.layout_mode,
            has_pk_map: info.has_pk_map,
            col_offset,
            nullable_from_join,
            source: BoundTableSource::UserTable,
        });
    }

    if let Some(cte_scope) = ctes
        && let Some(entry) = cte_scope.find(name.name.as_ref())
    {
        let bound_alias = alias.map_or_else(
            || name.name.as_ref().to_owned(),
            |a| a.name.as_ref().to_owned(),
        );
        return Ok(BoundTable {
            table_name: entry.name.clone(),
            db_name: None,
            alias: bound_alias,
            has_explicit_alias,
            schema: entry.schema.clone(),
            layout_mode: TableLayoutMode::RowId,
            has_pk_map: false,
            col_offset,
            nullable_from_join,
            source: BoundTableSource::Cte {
                rows: Arc::clone(&entry.rows),
            },
        });
    }

    let Some(cur_db) = ctx.config.database.as_deref() else {
        return Err(SqlError::no_database_selected(Some(name.span)));
    };
    if cur_db.eq_ignore_ascii_case("INFORMATION_SCHEMA") {
        let tbl = store.get_virtual_table(name.name.as_ref()).ok_or_else(|| {
            SqlError::unknown_table(&format!("{cur_db}.{}", name.name), Some(name.span))
        })?;
        let bound_alias = alias.map_or_else(
            || name.name.as_ref().to_owned(),
            |a| a.name.as_ref().to_owned(),
        );
        return Ok(BoundTable {
            table_name: tbl.schema.name.clone(),
            db_name: Some("information_schema".to_owned()),
            alias: bound_alias,
            has_explicit_alias,
            schema: tbl.schema.clone(),
            layout_mode: tbl.layout_mode,
            has_pk_map: false,
            col_offset,
            nullable_from_join,
            source: BoundTableSource::VirtualTable,
        });
    }
    let Some(canonical_db) = store.resolve_database_name(cur_db) else {
        return Err(SqlError::unknown_table(
            &format!("{cur_db}.{}", name.name),
            Some(name.span),
        ));
    };
    let Some(storage_key) = store.resolve_table_key(&canonical_db, name.name.as_ref()) else {
        return Err(SqlError::unknown_table(
            &format!("{cur_db}.{}", name.name),
            Some(name.span),
        ));
    };
    let info = store.get_table_info(&storage_key).ok_or_else(|| {
        SqlError::unknown_table(&format!("{cur_db}.{}", name.name), Some(name.span))
    })?;
    let bound_alias = alias.map_or_else(
        || name.name.as_ref().to_owned(),
        |a| a.name.as_ref().to_owned(),
    );
    Ok(BoundTable {
        table_name: storage_key,
        db_name: Some(canonical_db),
        alias: bound_alias,
        has_explicit_alias,
        schema: info.schema,
        layout_mode: info.layout_mode,
        has_pk_map: info.has_pk_map,
        col_offset,
        nullable_from_join,
        source: BoundTableSource::UserTable,
    })
}

fn view_cycle_key(view_db: &str, view_name: &str) -> String {
    format!(
        "{}\0{}",
        view_db.to_ascii_lowercase(),
        view_name.to_ascii_lowercase()
    )
}

fn lookup_named_view(
    store: &QueryStore<'_>,
    ctes: Option<&CteScope>,
    schema: Option<&Ident<'_>>,
    name: &Ident<'_>,
    ctx: EvalCtx<'_>,
) -> Option<(String, ViewDef)> {
    let target_db = if let Some(s) = schema {
        if s.name.eq_ignore_ascii_case("INFORMATION_SCHEMA") {
            return None;
        }
        s.name.as_ref()
    } else {
        if let Some(cte_scope) = ctes
            && cte_scope.find(name.name.as_ref()).is_some()
        {
            return None;
        }
        let cur_db = ctx.config.database.as_deref()?;
        if cur_db.eq_ignore_ascii_case("INFORMATION_SCHEMA") {
            return None;
        }
        cur_db
    };
    let canonical_db = store.resolve_database_name(target_db)?;
    if store
        .resolve_table_key(&canonical_db, name.name.as_ref())
        .is_some()
    {
        return None;
    }
    let view = store.get_view_in_db(&canonical_db, name.name.as_ref())?;
    Some((canonical_db, view))
}

fn apply_view_column_names(
    view: &ViewDef,
    cols: &[ColumnMeta],
    span: Option<Span>,
) -> Result<TableSchema, SqlError> {
    if !view.columns.is_empty() {
        if view.columns.len() != cols.len() {
            return Err(SqlError::view_invalid(&view.name, span));
        }
        let renamed: Vec<ColumnMeta> = cols
            .iter()
            .zip(view.columns.iter())
            .map(|(m, col_name)| {
                let mut m = m.clone();
                m.name = col_name.clone();
                m
            })
            .collect();
        schema_from_column_metas(&view.name, &renamed, span, true)
    } else {
        schema_from_column_metas(&view.name, cols, span, true)
    }
}

fn map_view_expand_err(view_name: &str, err: SqlError, span: Option<Span>) -> SqlError {
    if matches!(err.errno, 1146 | 1054 | 1353) {
        SqlError::view_invalid(view_name, span)
    } else {
        err
    }
}

/// Resolves the output columns of a stored view (with cycle detection and explicit column names).
pub fn infer_view_columns(
    store: &QueryStore<'_>,
    view_db: &str,
    view: &ViewDef,
    ctx: EvalCtx<'_>,
) -> Result<Vec<ColumnMeta>, SqlError> {
    let cycle_key = view_cycle_key(view_db, &view.name);
    if ctx
        .active_views
        .iter()
        .any(|v| v == &cycle_key || v.eq_ignore_ascii_case(&view.name))
    {
        return Err(SqlError::view_invalid(&view.name, None));
    }
    let mut view_cfg = ctx.config.clone();
    view_cfg.database = Some(view_db.to_owned());
    let body = parse_query_body_standalone(&view.definition_sql, &view_cfg)
        .map_err(|_| SqlError::view_invalid(&view.name, None))?;
    let mut next_views = ctx.active_views.to_vec();
    next_views.push(cycle_key);
    let view_ctx = EvalCtx {
        config: &view_cfg,
        active_views: &next_views,
        live_database: Some(ctx.live_database.unwrap_or(ctx.config.database.as_deref())),
        ..ctx
    };
    let cols = infer_query_body_columns(store, &body, view_ctx, &[], None, None, 1)
        .map_err(|e| map_view_expand_err(&view.name, e, None))?;
    let mut metas: Vec<ColumnMeta> = cols.into_iter().map(|c| c.meta).collect();
    if !view.columns.is_empty() {
        if view.columns.len() != metas.len() {
            return Err(SqlError::view_invalid(&view.name, None));
        }
        for (m, name) in metas.iter_mut().zip(view.columns.iter()) {
            m.name = name.clone();
        }
    }
    Ok(metas)
}

#[allow(clippy::too_many_arguments)]
fn bind_table_ref_readonly(
    store: &QueryStore<'_>,
    ctes: Option<&CteScope>,
    tref: &TableRef<'_>,
    col_offset: usize,
    nullable_from_join: bool,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<BoundTable, SqlError> {
    match &tref.source {
        TableSource::Named { schema, name } => {
            if let Some((view_db, view)) =
                lookup_named_view(store, ctes, schema.as_ref(), name, ctx)
            {
                let cycle_key = view_cycle_key(&view_db, &view.name);
                if ctx.active_views.iter().any(|v| v == &cycle_key) {
                    return Err(SqlError::view_invalid(&view.name, Some(name.span)));
                }
                if depth + 1 > ctx.config.max_nesting {
                    return Err(SqlError::limit_exceeded(
                        format!(
                            "Expression nesting exceeds maximum depth of {}",
                            ctx.config.max_nesting
                        ),
                        Some(tref.span),
                    ));
                }
                let mut view_cfg = ctx.config.clone();
                view_cfg.database = Some(view_db.clone());
                let body = parse_query_body_standalone(&view.definition_sql, &view_cfg)
                    .map_err(|_| SqlError::view_invalid(&view.name, Some(name.span)))?;
                let mut next_views = ctx.active_views.to_vec();
                next_views.push(cycle_key);
                let view_ctx = EvalCtx {
                    config: &view_cfg,
                    active_views: &next_views,
                    live_database: Some(
                        ctx.live_database.unwrap_or(ctx.config.database.as_deref()),
                    ),
                    ..ctx
                };
                let cols =
                    validate_query_body_inner(store, &body, view_ctx, &[], None, None, depth + 1)
                        .map_err(|e| map_view_expand_err(&view.name, e, Some(name.span)))?;
                let metas: Vec<ColumnMeta> = cols.into_iter().map(|c| c.meta).collect();
                let view_schema = apply_view_column_names(&view, &metas, Some(name.span))?;
                let bound_alias = tref.alias.as_ref().map_or_else(
                    || name.name.as_ref().to_owned(),
                    |a| a.name.as_ref().to_owned(),
                );
                return Ok(BoundTable {
                    table_name: view.name,
                    db_name: Some(view_db),
                    alias: bound_alias,
                    has_explicit_alias: tref.alias.is_some(),
                    schema: view_schema,
                    layout_mode: TableLayoutMode::RowId,
                    has_pk_map: false,
                    col_offset,
                    nullable_from_join,
                    source: BoundTableSource::Derived { rows: Vec::new() },
                });
            }
            resolve_named_table(
                store,
                ctes,
                schema.as_ref(),
                name,
                tref.alias.as_ref(),
                col_offset,
                nullable_from_join,
                ctx,
            )
        }
        TableSource::Derived(query_body) => {
            let Some(alias_ident) = tref.alias.as_ref() else {
                return Err(SqlError::derived_table_must_have_alias(Some(tref.span)));
            };
            if depth + 1 > ctx.config.max_nesting {
                return Err(SqlError::limit_exceeded(
                    format!(
                        "Expression nesting exceeds maximum depth of {}",
                        ctx.config.max_nesting
                    ),
                    Some(tref.span),
                ));
            }
            let cols =
                validate_query_body_inner(store, query_body, ctx, params, None, ctes, depth + 1)?;
            let metas: Vec<ColumnMeta> = cols.into_iter().map(|c| c.meta).collect();
            let schema =
                schema_from_column_metas(alias_ident.name.as_ref(), &metas, Some(tref.span), true)?;
            let alias = alias_ident.name.as_ref().to_owned();
            Ok(BoundTable {
                table_name: alias.clone(),
                db_name: None,
                alias,
                has_explicit_alias: true,
                schema,
                layout_mode: TableLayoutMode::RowId,
                has_pk_map: false,
                col_offset,
                nullable_from_join,
                source: BoundTableSource::Derived { rows: Vec::new() },
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_table_ref_infer(
    store: &QueryStore<'_>,
    ctes: Option<&CteScope>,
    tref: &TableRef<'_>,
    col_offset: usize,
    nullable_from_join: bool,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<BoundTable, SqlError> {
    match &tref.source {
        TableSource::Named { schema, name } => {
            if let Some((view_db, view)) =
                lookup_named_view(store, ctes, schema.as_ref(), name, ctx)
            {
                let cycle_key = view_cycle_key(&view_db, &view.name);
                if ctx.active_views.iter().any(|v| v == &cycle_key) {
                    return Err(SqlError::view_invalid(&view.name, Some(name.span)));
                }
                if depth + 1 > ctx.config.max_nesting {
                    return Err(SqlError::limit_exceeded(
                        format!(
                            "Expression nesting exceeds maximum depth of {}",
                            ctx.config.max_nesting
                        ),
                        Some(tref.span),
                    ));
                }
                let mut view_cfg = ctx.config.clone();
                view_cfg.database = Some(view_db.clone());
                let body = parse_query_body_standalone(&view.definition_sql, &view_cfg)
                    .map_err(|_| SqlError::view_invalid(&view.name, Some(name.span)))?;
                let mut next_views = ctx.active_views.to_vec();
                next_views.push(cycle_key);
                let view_ctx = EvalCtx {
                    config: &view_cfg,
                    active_views: &next_views,
                    live_database: Some(
                        ctx.live_database.unwrap_or(ctx.config.database.as_deref()),
                    ),
                    ..ctx
                };
                let cols =
                    infer_query_body_columns(store, &body, view_ctx, &[], None, None, depth + 1)
                        .map_err(|e| map_view_expand_err(&view.name, e, Some(name.span)))?;
                let metas: Vec<ColumnMeta> = cols.into_iter().map(|c| c.meta).collect();
                let view_schema = apply_view_column_names(&view, &metas, Some(name.span))?;
                let bound_alias = tref.alias.as_ref().map_or_else(
                    || name.name.as_ref().to_owned(),
                    |a| a.name.as_ref().to_owned(),
                );
                return Ok(BoundTable {
                    table_name: view.name,
                    db_name: Some(view_db),
                    alias: bound_alias,
                    has_explicit_alias: tref.alias.is_some(),
                    schema: view_schema,
                    layout_mode: TableLayoutMode::RowId,
                    has_pk_map: false,
                    col_offset,
                    nullable_from_join,
                    source: BoundTableSource::Derived { rows: Vec::new() },
                });
            }
            resolve_named_table(
                store,
                ctes,
                schema.as_ref(),
                name,
                tref.alias.as_ref(),
                col_offset,
                nullable_from_join,
                ctx,
            )
        }
        TableSource::Derived(query_body) => {
            let Some(alias_ident) = tref.alias.as_ref() else {
                return Err(SqlError::derived_table_must_have_alias(Some(tref.span)));
            };
            if depth + 1 > ctx.config.max_nesting {
                return Err(SqlError::limit_exceeded(
                    format!(
                        "Expression nesting exceeds maximum depth of {}",
                        ctx.config.max_nesting
                    ),
                    Some(tref.span),
                ));
            }
            let cols =
                infer_query_body_columns(store, query_body, ctx, params, None, ctes, depth + 1)?;
            let metas: Vec<ColumnMeta> = cols.into_iter().map(|c| c.meta).collect();
            let schema =
                schema_from_column_metas(alias_ident.name.as_ref(), &metas, Some(tref.span), true)?;
            let alias = alias_ident.name.as_ref().to_owned();
            Ok(BoundTable {
                table_name: alias.clone(),
                db_name: None,
                alias,
                has_explicit_alias: true,
                schema,
                layout_mode: TableLayoutMode::RowId,
                has_pk_map: false,
                col_offset,
                nullable_from_join,
                source: BoundTableSource::Derived { rows: Vec::new() },
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_table_ref_exec(
    store: &mut QueryStore<'_>,
    ctes: Option<&CteScope>,
    tref: &TableRef<'_>,
    col_offset: usize,
    nullable_from_join: bool,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<BoundTable, SqlError> {
    match &tref.source {
        TableSource::Named { schema, name } => {
            if let Some((view_db, view)) =
                lookup_named_view(store, ctes, schema.as_ref(), name, ctx)
            {
                let cycle_key = view_cycle_key(&view_db, &view.name);
                if ctx.active_views.iter().any(|v| v == &cycle_key) {
                    return Err(SqlError::view_invalid(&view.name, Some(name.span)));
                }
                if depth + 1 > ctx.config.max_nesting {
                    return Err(SqlError::limit_exceeded(
                        format!(
                            "Expression nesting exceeds maximum depth of {}",
                            ctx.config.max_nesting
                        ),
                        Some(tref.span),
                    ));
                }
                let mut view_cfg = ctx.config.clone();
                view_cfg.database = Some(view_db.clone());
                let body = parse_query_body_standalone(&view.definition_sql, &view_cfg)
                    .map_err(|_| SqlError::view_invalid(&view.name, Some(name.span)))?;
                let mut next_views = ctx.active_views.to_vec();
                next_views.push(cycle_key);
                let view_ctx = EvalCtx {
                    config: &view_cfg,
                    active_views: &next_views,
                    live_database: Some(
                        ctx.live_database.unwrap_or(ctx.config.database.as_deref()),
                    ),
                    ..ctx
                };
                let QueryRows { columns, rows, .. } = execute_query_body_inner(
                    store,
                    &body,
                    view_ctx,
                    &[],
                    None,
                    None,
                    depth + 1,
                    false,
                )
                .map_err(|e| map_view_expand_err(&view.name, e, Some(name.span)))?;
                let view_schema = apply_view_column_names(&view, &columns, Some(name.span))?;
                let bound_alias = tref.alias.as_ref().map_or_else(
                    || name.name.as_ref().to_owned(),
                    |a| a.name.as_ref().to_owned(),
                );
                return Ok(BoundTable {
                    table_name: view.name,
                    db_name: Some(view_db),
                    alias: bound_alias,
                    has_explicit_alias: tref.alias.is_some(),
                    schema: view_schema,
                    layout_mode: TableLayoutMode::RowId,
                    has_pk_map: false,
                    col_offset,
                    nullable_from_join,
                    source: BoundTableSource::Derived { rows },
                });
            }
            resolve_named_table(
                store,
                ctes,
                schema.as_ref(),
                name,
                tref.alias.as_ref(),
                col_offset,
                nullable_from_join,
                ctx,
            )
        }
        TableSource::Derived(query_body) => {
            let Some(alias_ident) = tref.alias.as_ref() else {
                return Err(SqlError::derived_table_must_have_alias(Some(tref.span)));
            };
            if depth + 1 > ctx.config.max_nesting {
                return Err(SqlError::limit_exceeded(
                    format!(
                        "Expression nesting exceeds maximum depth of {}",
                        ctx.config.max_nesting
                    ),
                    Some(tref.span),
                ));
            }
            let QueryRows { columns, rows, .. } = execute_query_body_inner(
                store,
                query_body,
                ctx,
                params,
                None,
                ctes,
                depth + 1,
                false,
            )?;
            let schema = schema_from_column_metas(
                alias_ident.name.as_ref(),
                &columns,
                Some(tref.span),
                true,
            )?;
            let alias = alias_ident.name.as_ref().to_owned();
            Ok(BoundTable {
                table_name: alias.clone(),
                db_name: None,
                alias,
                has_explicit_alias: true,
                schema,
                layout_mode: TableLayoutMode::RowId,
                has_pk_map: false,
                col_offset,
                nullable_from_join,
                source: BoundTableSource::Derived { rows },
            })
        }
    }
}

fn on_clause_scope<'a>(
    scope: &'a QueryScope,
    range: std::ops::RangeInclusive<usize>,
) -> ScopeRef<'a> {
    if !scope.tables.is_empty()
        && *range.start() == 0
        && *range.end() + 1 == scope.tables.len()
        && scope.visible_tables.is_none()
    {
        return ScopeRef::Borrowed(scope);
    }
    let tables = scope
        .tables
        .iter()
        .map(|bt| BoundTable {
            table_name: bt.table_name.clone(),
            db_name: bt.db_name.clone(),
            alias: bt.alias.clone(),
            has_explicit_alias: bt.has_explicit_alias,
            schema: bt.schema.clone(),
            layout_mode: bt.layout_mode,
            has_pk_map: bt.has_pk_map,
            col_offset: bt.col_offset,
            nullable_from_join: bt.nullable_from_join,
            source: match &bt.source {
                BoundTableSource::UserTable => BoundTableSource::UserTable,
                BoundTableSource::VirtualTable => BoundTableSource::VirtualTable,
                BoundTableSource::Derived { .. } => BoundTableSource::Derived { rows: Vec::new() },
                BoundTableSource::Cte { rows } => BoundTableSource::Cte {
                    rows: Arc::clone(rows),
                },
            },
        })
        .collect();
    ScopeRef::Owned(QueryScope {
        tables,
        total_cols: scope.total_cols,
        visible_tables: Some(range),
    })
}

/// Returns `true` if table `t_idx` in `FROM` + `joins` can be NULL-extended by a `LEFT` or
/// `RIGHT` join, respecting SQL comma-join precedence (`,` has lower precedence than `JOIN`,
/// so a `RIGHT JOIN` only NULL-extends tables within its own comma-separated join chain).
fn table_nullable_from_joins(joins: &[JoinClause<'_>], t_idx: usize) -> bool {
    let left_nullable = t_idx > 0 && joins[t_idx - 1].join_type == JoinType::Left;
    if left_nullable {
        return true;
    }
    joins[t_idx..]
        .iter()
        .take_while(|j| !j.is_comma)
        .any(|j| j.join_type == JoinType::Right)
}

fn has_duplicate_table_alias(tables: &[BoundTable], candidate: &BoundTable) -> bool {
    tables.iter().any(|prev| {
        if !prev.alias.eq_ignore_ascii_case(&candidate.alias) {
            return false;
        }
        // MySQL 8.4 enforces uniqueness on `(db, alias)` across real tables (so `FROM alpha.users
        // JOIN beta.users` and `FROM alpha.users AS u JOIN beta.users AS u` are permitted, while
        // same-database collisions and CTE/derived alias collisions fail with 1066).
        if let (Some(d1), Some(d2)) = (prev.db_name.as_deref(), candidate.db_name.as_deref()) {
            return d1.eq_ignore_ascii_case(d2);
        }
        true
    })
}

fn build_query_scope_readonly(
    store: &QueryStore<'_>,
    ctes: Option<&CteScope>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<QueryScope, SqlError> {
    let mut tables = Vec::with_capacity(1 + stmt.joins.len());
    let mut offset = 0usize;

    let from_ref = stmt
        .from
        .as_ref()
        .expect("build_query_scope_readonly requires FROM");
    let base_bt = bind_table_ref_readonly(
        store,
        ctes,
        from_ref,
        offset,
        table_nullable_from_joins(&stmt.joins, 0),
        ctx,
        params,
        depth,
    )?;
    offset += base_bt.schema.columns.len();
    tables.push(base_bt);

    for (j_idx, join) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        let nullable_from_join = table_nullable_from_joins(&stmt.joins, t_idx);
        let bt = bind_table_ref_readonly(
            store,
            ctes,
            &join.table,
            offset,
            nullable_from_join,
            ctx,
            params,
            depth,
        )?;
        if has_duplicate_table_alias(&tables, &bt) {
            let span = join
                .table
                .alias
                .as_ref()
                .map_or(join.table.span, |a| a.span);
            return Err(SqlError::non_unique_table_alias(&bt.alias, Some(span)));
        }
        offset += bt.schema.columns.len();
        tables.push(bt);
    }

    Ok(QueryScope {
        tables,
        total_cols: offset,
        visible_tables: None,
    })
}

fn build_query_scope_infer(
    store: &QueryStore<'_>,
    ctes: Option<&CteScope>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<QueryScope, SqlError> {
    let mut tables = Vec::with_capacity(1 + stmt.joins.len());
    let mut offset = 0usize;

    let from_ref = stmt
        .from
        .as_ref()
        .expect("build_query_scope_infer requires FROM");
    let base_bt = bind_table_ref_infer(
        store,
        ctes,
        from_ref,
        offset,
        table_nullable_from_joins(&stmt.joins, 0),
        ctx,
        params,
        depth,
    )?;
    offset += base_bt.schema.columns.len();
    tables.push(base_bt);

    for (j_idx, join) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        let nullable_from_join = table_nullable_from_joins(&stmt.joins, t_idx);
        let bt = bind_table_ref_infer(
            store,
            ctes,
            &join.table,
            offset,
            nullable_from_join,
            ctx,
            params,
            depth,
        )?;
        if has_duplicate_table_alias(&tables, &bt) {
            let span = join
                .table
                .alias
                .as_ref()
                .map_or(join.table.span, |a| a.span);
            return Err(SqlError::non_unique_table_alias(&bt.alias, Some(span)));
        }
        offset += bt.schema.columns.len();
        tables.push(bt);
    }

    Ok(QueryScope {
        tables,
        total_cols: offset,
        visible_tables: None,
    })
}

fn build_query_scope_exec(
    store: &mut QueryStore<'_>,
    ctes: Option<&CteScope>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<QueryScope, SqlError> {
    let mut tables = Vec::with_capacity(1 + stmt.joins.len());
    let mut offset = 0usize;

    let from_ref = stmt
        .from
        .as_ref()
        .expect("build_query_scope_exec requires FROM");
    let base_bt = bind_table_ref_exec(
        store,
        ctes,
        from_ref,
        offset,
        table_nullable_from_joins(&stmt.joins, 0),
        ctx,
        params,
        depth,
    )?;
    offset += base_bt.schema.columns.len();
    tables.push(base_bt);

    for (j_idx, join) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        let nullable_from_join = table_nullable_from_joins(&stmt.joins, t_idx);
        let bt = bind_table_ref_exec(
            store,
            ctes,
            &join.table,
            offset,
            nullable_from_join,
            ctx,
            params,
            depth,
        )?;
        if has_duplicate_table_alias(&tables, &bt) {
            let span = join
                .table
                .alias
                .as_ref()
                .map_or(join.table.span, |a| a.span);
            return Err(SqlError::non_unique_table_alias(&bt.alias, Some(span)));
        }
        offset += bt.schema.columns.len();
        tables.push(bt);
    }

    Ok(QueryScope {
        tables,
        total_cols: offset,
        visible_tables: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn expand_select_projection<'a>(
    stmt: &'a SelectStmt<'a>,
    scope: Option<&QueryScope>,
    store: Option<&QueryStore<'_>>,
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<Vec<ExpandedSelectItem<'a>>, SqlError> {
    let mut items = Vec::with_capacity(stmt.projection.len());
    for proj in &stmt.projection {
        match proj {
            SelectProjectionItem::Wildcard {
                schema,
                table,
                span,
            } => {
                let Some(sc) = scope else {
                    return Err(SqlError::syntax(
                        "No tables used for '*' projection",
                        Some(*span),
                    ));
                };
                if let (Some(s_ident), Some(t_ident)) = (schema, table) {
                    let Some((_, bt)) = sc.find_table_by_schema_and_name(
                        s_ident.name.as_ref(),
                        t_ident.name.as_ref(),
                    ) else {
                        return Err(SqlError::unknown_table(
                            &format!("{}.{}", s_ident.name, t_ident.name),
                            Some(t_ident.span),
                        ));
                    };
                    for (local_idx, col) in bt.schema.columns.iter().enumerate() {
                        let meta = ColumnMeta::new(
                            col.name.clone(),
                            bt.alias.clone(),
                            col.col_type,
                            col.not_null && !bt.nullable_from_join,
                            col.primary_key && !bt.nullable_from_join,
                        )
                        .with_schema(bt.db_name.as_deref().unwrap_or(""));
                        items.push(ExpandedSelectItem {
                            alias_name: col.name.clone(),
                            meta,
                            kind: ExpandedSelectKind::ColumnGlobal(bt.col_offset + local_idx),
                            is_untyped_null: false,
                        });
                    }
                } else if let Some(t_ident) = table {
                    let (start, end) = sc.visible_bounds();
                    let matching: Vec<&BoundTable> = sc.tables[start..end]
                        .iter()
                        .filter(|t| t.alias.eq_ignore_ascii_case(t_ident.name.as_ref()))
                        .collect();
                    if matching.is_empty() {
                        return Err(SqlError::unknown_table(
                            t_ident.name.as_ref(),
                            Some(t_ident.span),
                        ));
                    }
                    for bt in matching {
                        for (local_idx, col) in bt.schema.columns.iter().enumerate() {
                            let meta = ColumnMeta::new(
                                col.name.clone(),
                                bt.alias.clone(),
                                col.col_type,
                                col.not_null && !bt.nullable_from_join,
                                col.primary_key && !bt.nullable_from_join,
                            )
                            .with_schema(bt.db_name.as_deref().unwrap_or(""));
                            items.push(ExpandedSelectItem {
                                alias_name: col.name.clone(),
                                meta,
                                kind: ExpandedSelectKind::ColumnGlobal(bt.col_offset + local_idx),
                                is_untyped_null: false,
                            });
                        }
                    }
                } else {
                    for bt in &sc.tables {
                        for (local_idx, col) in bt.schema.columns.iter().enumerate() {
                            let meta = ColumnMeta::new(
                                col.name.clone(),
                                bt.alias.clone(),
                                col.col_type,
                                col.not_null && !bt.nullable_from_join,
                                col.primary_key && !bt.nullable_from_join,
                            )
                            .with_schema(bt.db_name.as_deref().unwrap_or(""));
                            items.push(ExpandedSelectItem {
                                alias_name: col.name.clone(),
                                meta,
                                kind: ExpandedSelectKind::ColumnGlobal(bt.col_offset + local_idx),
                                is_untyped_null: false,
                            });
                        }
                    }
                }
            }
            SelectProjectionItem::Expr {
                expr,
                alias,
                raw_text,
            } => {
                let (meta, alias_name, kind, is_untyped_null) = match &expr.kind {
                    ExprKind::ScalarSubquery(query) => {
                        if depth + 1 > ctx.config.max_nesting {
                            return Err(SqlError::limit_exceeded(
                                format!(
                                    "Expression nesting exceeds maximum depth of {}",
                                    ctx.config.max_nesting
                                ),
                                Some(expr.span),
                            ));
                        }
                        let Some(st) = store else {
                            return Err(SqlError::unsupported(
                                "Subqueries are not supported in this context",
                                Some(expr.span),
                            ));
                        };
                        let child_outer = scope.map(|sc| OuterScope::Scope {
                            scope: sc,
                            parent: outer,
                        });
                        let eff_outer = child_outer.as_ref().or(outer);
                        let cols = validate_query_body_inner(
                            st,
                            query,
                            ctx,
                            params,
                            eff_outer,
                            ctes,
                            depth + 1,
                        )?;
                        if cols.len() != 1 {
                            return Err(SqlError::subquery_operand_columns(1, Some(expr.span)));
                        }
                        let out_name = alias
                            .as_ref()
                            .map_or_else(|| (*raw_text).to_owned(), |a| a.name.as_ref().to_owned());
                        let meta = ColumnMeta::new(
                            out_name.clone(),
                            "",
                            cols[0].meta.col_type,
                            false,
                            false,
                        );
                        (
                            meta,
                            out_name,
                            ExpandedSelectKind::Expr(expr),
                            cols[0].is_untyped_null,
                        )
                    }
                    _ => {
                        validate_expr_full(
                            expr,
                            scope,
                            None,
                            store,
                            outer,
                            ctes,
                            ctx,
                            params,
                            "field list",
                            true,
                            true,
                            None,
                            depth,
                        )?;
                        match &expr.kind {
                            ExprKind::Column {
                                schema,
                                table,
                                column,
                            } => {
                                if let Some(sc) = scope
                                    && let Ok((t_idx, local_idx, g_idx)) = sc.resolve_column(
                                        schema.as_deref(),
                                        table.as_ref(),
                                        column,
                                        "field list",
                                    )
                                {
                                    let bt = &sc.tables[t_idx];
                                    let col = &bt.schema.columns[local_idx];
                                    let out_name = alias.as_ref().map_or_else(
                                        || col.name.clone(),
                                        |a| a.name.as_ref().to_owned(),
                                    );
                                    let meta = ColumnMeta::new(
                                        out_name.clone(),
                                        bt.alias.clone(),
                                        col.col_type,
                                        col.not_null && !bt.nullable_from_join,
                                        col.primary_key && !bt.nullable_from_join,
                                    )
                                    .with_schema(bt.db_name.as_deref().unwrap_or(""));
                                    (
                                        meta,
                                        out_name,
                                        ExpandedSelectKind::ColumnGlobal(g_idx),
                                        false,
                                    )
                                } else if let Some(out_sc) = outer
                                    && let Some((col_type, not_null)) = out_sc.resolve_column_type(
                                        schema.as_deref(),
                                        table.as_ref(),
                                        column,
                                        "field list",
                                    )?
                                {
                                    let out_name = alias.as_ref().map_or_else(
                                        || column.name.as_ref().to_owned(),
                                        |a| a.name.as_ref().to_owned(),
                                    );
                                    let meta = ColumnMeta::new(
                                        out_name.clone(),
                                        "",
                                        col_type,
                                        not_null,
                                        false,
                                    );
                                    (meta, out_name, ExpandedSelectKind::Expr(expr), false)
                                } else {
                                    let display = format_qualified_col(
                                        schema.as_deref(),
                                        table.as_ref(),
                                        column,
                                    );
                                    return Err(SqlError::unknown_column(
                                        &display,
                                        "field list",
                                        Some(column.span),
                                    ));
                                }
                            }
                            ExprKind::StrLit(s) => {
                                let out_name = alias.as_ref().map_or_else(
                                    || s.as_ref().to_owned(),
                                    |a| a.name.as_ref().to_owned(),
                                );
                                let meta = ColumnMeta::new(
                                    out_name.clone(),
                                    "",
                                    ColumnType::Varchar(s.chars().count() as u32),
                                    true,
                                    false,
                                );
                                (meta, out_name, ExpandedSelectKind::Expr(expr), false)
                            }
                            _ => {
                                let (col_type, not_null) = infer_expr_type(
                                    expr, scope, store, outer, ctes, ctx, params, depth,
                                )?;
                                let out_name = alias.as_ref().map_or_else(
                                    || (*raw_text).to_owned(),
                                    |a| a.name.as_ref().to_owned(),
                                );
                                let meta = ColumnMeta::new(
                                    out_name.clone(),
                                    "",
                                    col_type,
                                    not_null,
                                    false,
                                );
                                (
                                    meta,
                                    out_name,
                                    ExpandedSelectKind::Expr(expr),
                                    is_untyped_null_expr(expr, params),
                                )
                            }
                        }
                    }
                };
                items.push(ExpandedSelectItem {
                    meta,
                    alias_name,
                    kind,
                    is_untyped_null,
                });
            }
        }
    }
    Ok(items)
}

fn record_global_col(g_idx: usize, scope: &QueryScope, needed: &mut [HashSet<usize>]) {
    for (t_idx, bt) in scope.tables.iter().enumerate() {
        if g_idx >= bt.col_offset && g_idx < bt.col_offset + bt.schema.columns.len() {
            needed[t_idx].insert(g_idx - bt.col_offset);
            break;
        }
    }
}

/// Alias-aware column dependency walker matching expression evaluation precedence so clauses like
/// `SELECT id AS n FROM t ORDER BY n + score` record both `id` and `score` without dropping deps.
fn record_expr_deps_with_aliases(
    expr: &Expr<'_>,
    scope: &QueryScope,
    aliases: Option<&AliasMap<'_>>,
    needed: &mut [HashSet<usize>],
) {
    match &expr.kind {
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            if schema.is_none()
                && table.is_none()
                && let Some(am) = aliases
                && let Some(item) = am.find(column.name.as_ref())
            {
                match item.kind {
                    ExpandedSelectKind::ColumnGlobal(g_idx) => {
                        record_global_col(g_idx, scope, needed);
                    }
                    ExpandedSelectKind::Expr(e) => {
                        record_expr_deps_with_aliases(e, scope, None, needed);
                    }
                }
                return;
            }
            if let Ok((t_idx, local_idx, _)) =
                scope.resolve_column(schema.as_deref(), table.as_ref(), column, "where clause")
            {
                needed[t_idx].insert(local_idx);
            }
        }
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId => {}
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => {
            record_expr_deps_with_aliases(e, scope, aliases, needed);
        }
        ExprKind::Binary { left, right, .. } => {
            record_expr_deps_with_aliases(left, scope, aliases, needed);
            record_expr_deps_with_aliases(right, scope, aliases, needed);
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            record_expr_deps_with_aliases(expr, scope, aliases, needed);
            record_expr_deps_with_aliases(low, scope, aliases, needed);
            record_expr_deps_with_aliases(high, scope, aliases, needed);
        }
        ExprKind::InList { expr, list, .. } => {
            record_expr_deps_with_aliases(expr, scope, aliases, needed);
            for item in list {
                record_expr_deps_with_aliases(item, scope, aliases, needed);
            }
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            record_expr_deps_with_aliases(expr, scope, aliases, needed);
            record_expr_deps_with_aliases(pattern, scope, aliases, needed);
            if let Some(esc) = escape {
                record_expr_deps_with_aliases(esc, scope, aliases, needed);
            }
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            record_expr_deps_with_aliases(expr, scope, aliases, needed);
            record_expr_deps_with_aliases(pattern, scope, aliases, needed);
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                record_expr_deps_with_aliases(op, scope, aliases, needed);
            }
            for (c, r) in when_clauses {
                record_expr_deps_with_aliases(c, scope, aliases, needed);
                record_expr_deps_with_aliases(r, scope, aliases, needed);
            }
            if let Some(el) = else_expr {
                record_expr_deps_with_aliases(el, scope, aliases, needed);
            }
        }
        ExprKind::FuncCall { args, .. } => {
            for a in args {
                record_expr_deps_with_aliases(a, scope, aliases, needed);
            }
        }
        ExprKind::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                record_expr_deps_with_aliases(a, scope, None, needed);
            }
        }
        ExprKind::Window { args, over, .. } => {
            for a in args {
                record_expr_deps_with_aliases(a, scope, aliases, needed);
            }
            for p in &over.partition_by {
                record_expr_deps_with_aliases(p, scope, aliases, needed);
            }
            for ob in &over.order_by {
                record_expr_deps_with_aliases(&ob.expr, scope, aliases, needed);
            }
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            for e in exprs {
                record_expr_deps_with_aliases(e, scope, None, needed);
            }
            for ob in order_by {
                record_expr_deps_with_aliases(&ob.expr, scope, None, needed);
            }
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            record_expr_deps_with_aliases(base, scope, aliases, needed);
            record_expr_deps_with_aliases(amount, scope, aliases, needed);
        }
        ExprKind::ScalarSubquery(q) | ExprKind::Exists { query: q, .. } => {
            let mut out_tables = HashSet::new();
            let mut out_cols = Vec::new();
            collect_query_body_outer_table_refs(q, scope, &mut out_tables, &mut out_cols);
            for (t_idx, local_idx) in out_cols {
                needed[t_idx].insert(local_idx);
            }
        }
        ExprKind::InSubquery { expr, query, .. } => {
            record_expr_deps_with_aliases(expr, scope, aliases, needed);
            let mut out_tables = HashSet::new();
            let mut out_cols = Vec::new();
            collect_query_body_outer_table_refs(query, scope, &mut out_tables, &mut out_cols);
            for (t_idx, local_idx) in out_cols {
                needed[t_idx].insert(local_idx);
            }
        }
    }
}

fn collect_all_needed_cols(
    stmt: &SelectStmt<'_>,
    expanded: &[ExpandedSelectItem<'_>],
    scope: &QueryScope,
) -> Vec<HashSet<usize>> {
    let aliases = AliasMap { items: expanded };
    let mut needed: Vec<HashSet<usize>> = vec![HashSet::new(); scope.tables.len()];

    for item in expanded {
        match item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => {
                record_global_col(g_idx, scope, &mut needed);
            }
            ExpandedSelectKind::Expr(e) => {
                record_expr_deps_with_aliases(e, scope, None, &mut needed);
            }
        }
    }
    let mut chain_t0 = 0usize;
    for (j_idx, j) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        if j.is_comma {
            chain_t0 = t_idx;
            continue;
        }
        if let Some(ref on) = j.on {
            let on_scope = on_clause_scope(scope, chain_t0..=t_idx);
            record_expr_deps_with_aliases(on, on_scope.as_ref(), None, &mut needed);
        }
    }
    if let Some(ref w) = stmt.where_clause {
        record_expr_deps_with_aliases(w, scope, None, &mut needed);
    }
    for g in &stmt.group_by {
        record_expr_deps_with_aliases(g, scope, Some(&aliases), &mut needed);
    }
    if let Some(ref h) = stmt.having {
        record_expr_deps_with_aliases(h, scope, Some(&aliases), &mut needed);
    }
    for ob in &stmt.order_by {
        record_expr_deps_with_aliases(&ob.expr, scope, Some(&aliases), &mut needed);
    }
    needed
}

#[allow(clippy::too_many_arguments)]
fn build_plan<'a>(
    scope: QueryScope,
    stmt: &'a SelectStmt<'a>,
    expanded: &[ExpandedSelectItem<'a>],
    store: &QueryStore<'_>,
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<QueryPlan<'a>, SqlError> {
    let aliases = AliasMap { items: expanded };

    // Validate all clauses upfront before executing any I/O.
    // SQL comma-join precedence: `,` binds looser than explicit `JOIN`, so an `ON` clause only
    // sees tables within its own comma-separated join chain up to and including the joined table.
    let mut chain_t0 = 0usize;
    for (j_idx, j) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        if j.is_comma {
            chain_t0 = t_idx;
            continue;
        }
        if let Some(ref on) = j.on {
            let on_scope = on_clause_scope(&scope, chain_t0..=t_idx);
            validate_expr_full(
                on,
                Some(on_scope.as_ref()),
                None,
                Some(store),
                outer,
                ctes,
                ctx,
                params,
                "on clause",
                false,
                false,
                None,
                depth,
            )?;
        }
    }
    if let Some(ref w) = stmt.where_clause {
        validate_expr_full(
            w,
            Some(&scope),
            None,
            Some(store),
            outer,
            ctes,
            ctx,
            params,
            "where clause",
            false,
            false,
            None,
            depth,
        )?;
    }
    for g in &stmt.group_by {
        validate_expr_full(
            g,
            Some(&scope),
            Some(&aliases),
            Some(store),
            outer,
            ctes,
            ctx,
            params,
            "group statement",
            false,
            false,
            None,
            depth,
        )?;
    }
    if let Some(ref h) = stmt.having {
        validate_expr_full(
            h,
            Some(&scope),
            Some(&aliases),
            Some(store),
            outer,
            ctes,
            ctx,
            params,
            "having clause",
            true,
            false,
            None,
            depth,
        )?;
    }
    for ob in &stmt.order_by {
        validate_expr_full(
            &ob.expr,
            Some(&scope),
            Some(&aliases),
            Some(store),
            outer,
            ctes,
            ctx,
            params,
            "order clause",
            true,
            true,
            None,
            depth,
        )?;
    }

    let needed = collect_all_needed_cols(stmt, expanded, &scope);
    let has_right_join = stmt.joins.iter().any(|j| j.join_type == JoinType::Right);
    let base_where = if has_right_join {
        None
    } else {
        stmt.where_clause.as_ref()
    };
    let base = plan_base_table(
        &scope.tables[0],
        base_where,
        &scope,
        &needed[0],
        ctx,
        params,
    )?;

    let mut joins = Vec::with_capacity(stmt.joins.len());
    let mut plan_chain_t0 = 0usize;
    for (j_idx, join) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        if join.is_comma {
            plan_chain_t0 = t_idx;
        }
        let on_scope = if join.on.is_some() {
            on_clause_scope(&scope, plan_chain_t0..=t_idx)
        } else {
            ScopeRef::Borrowed(&scope)
        };
        joins.push(plan_join_step(
            j_idx,
            plan_chain_t0,
            t_idx,
            join.join_type,
            join.on.as_ref(),
            on_scope.as_ref(),
            &needed[t_idx],
            ctx,
            params,
        )?);
    }

    let has_agg_in_select = expanded.iter().any(|it| match it.kind {
        ExpandedSelectKind::Expr(e) => expr_has_aggregate(e),
        ExpandedSelectKind::ColumnGlobal(_) => false,
    });
    let has_agg_in_having = stmt.having.as_ref().is_some_and(expr_has_aggregate);
    let has_agg_in_order = stmt.order_by.iter().any(|ob| expr_has_aggregate(&ob.expr));
    let has_group_or_agg =
        !stmt.group_by.is_empty() || has_agg_in_select || has_agg_in_having || has_agg_in_order;

    let has_window_in_select = expanded.iter().any(|it| match it.kind {
        ExpandedSelectKind::Expr(e) => expr_has_window(e),
        ExpandedSelectKind::ColumnGlobal(_) => false,
    });
    let has_window_in_order = stmt.order_by.iter().any(|ob| expr_has_window(&ob.expr));
    let has_window = has_window_in_select || has_window_in_order;

    Ok(QueryPlan {
        scope,
        base,
        joins,
        needed,
        has_group_or_agg,
        has_window,
        has_order_by: !stmt.order_by.is_empty(),
        has_distinct: stmt.distinct,
    })
}

// ============================================================================
// Query Execution & EXPLAIN Output
// ============================================================================

fn merge_union_column_metas(branches: &[Vec<TypedCol>]) -> Vec<TypedCol> {
    let Some(first) = branches.first() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(first.len());
    for (col_idx, first_col) in first.iter().enumerate() {
        let mut typed = Vec::with_capacity(branches.len());
        let mut all_not_null = true;
        for br in branches {
            let col = &br[col_idx];
            if col.is_untyped_null {
                all_not_null = false;
            } else {
                typed.push(col.meta.col_type);
                if !col.meta.not_null {
                    all_not_null = false;
                }
            }
        }
        let all_untyped_null = typed.is_empty();
        let col_type = merge_column_types(&typed);
        out.push(TypedCol {
            meta: ColumnMeta::new(
                first_col.meta.name.clone(),
                "",
                col_type,
                all_not_null && !all_untyped_null,
                false,
            ),
            is_untyped_null: all_untyped_null,
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn infer_select_columns(
    store: &QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Vec<TypedCol>, SqlError> {
    if depth > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            None,
        ));
    }
    let owned_ctes = if stmt.ctes.is_empty() {
        None
    } else {
        Some(materialize_ctes_infer(
            store, &stmt.ctes, ctx, params, outer, ctes, depth,
        )?)
    };
    let active_ctes = owned_ctes.as_ref().or(ctes);
    let scope = if stmt.from.is_some() {
        Some(build_query_scope_infer(
            store,
            active_ctes,
            stmt,
            ctx,
            params,
            depth,
        )?)
    } else {
        None
    };
    let scope_ref = scope.as_ref();
    let mut cols = Vec::with_capacity(stmt.projection.len());
    for proj in &stmt.projection {
        match proj {
            SelectProjectionItem::Wildcard {
                schema,
                table,
                span,
            } => {
                let Some(sc) = scope_ref else {
                    return Err(SqlError::syntax(
                        "No tables used for '*' projection",
                        Some(*span),
                    ));
                };
                if let (Some(s_ident), Some(t_ident)) = (schema, table) {
                    let Some((_, bt)) = sc.find_table_by_schema_and_name(
                        s_ident.name.as_ref(),
                        t_ident.name.as_ref(),
                    ) else {
                        return Err(SqlError::unknown_table(
                            &format!("{}.{}", s_ident.name, t_ident.name),
                            Some(t_ident.span),
                        ));
                    };
                    for col in &bt.schema.columns {
                        cols.push(TypedCol {
                            meta: ColumnMeta::new(
                                col.name.clone(),
                                bt.alias.clone(),
                                col.col_type,
                                col.not_null && !bt.nullable_from_join,
                                col.primary_key && !bt.nullable_from_join,
                            )
                            .with_schema(bt.db_name.as_deref().unwrap_or("")),
                            is_untyped_null: false,
                        });
                    }
                } else if let Some(t_ident) = table {
                    let (start, end) = sc.visible_bounds();
                    let matching: Vec<&BoundTable> = sc.tables[start..end]
                        .iter()
                        .filter(|t| t.alias.eq_ignore_ascii_case(t_ident.name.as_ref()))
                        .collect();
                    if matching.is_empty() {
                        return Err(SqlError::unknown_table(
                            t_ident.name.as_ref(),
                            Some(t_ident.span),
                        ));
                    }
                    for bt in matching {
                        for col in &bt.schema.columns {
                            cols.push(TypedCol {
                                meta: ColumnMeta::new(
                                    col.name.clone(),
                                    bt.alias.clone(),
                                    col.col_type,
                                    col.not_null && !bt.nullable_from_join,
                                    col.primary_key && !bt.nullable_from_join,
                                )
                                .with_schema(bt.db_name.as_deref().unwrap_or("")),
                                is_untyped_null: false,
                            });
                        }
                    }
                } else {
                    for bt in &sc.tables {
                        for col in &bt.schema.columns {
                            cols.push(TypedCol {
                                meta: ColumnMeta::new(
                                    col.name.clone(),
                                    bt.alias.clone(),
                                    col.col_type,
                                    col.not_null && !bt.nullable_from_join,
                                    col.primary_key && !bt.nullable_from_join,
                                )
                                .with_schema(bt.db_name.as_deref().unwrap_or("")),
                                is_untyped_null: false,
                            });
                        }
                    }
                }
            }
            SelectProjectionItem::Expr {
                expr,
                alias,
                raw_text,
            } => {
                let (meta, is_untyped_null) = match &expr.kind {
                    ExprKind::Column {
                        schema,
                        table,
                        column,
                    } => {
                        let resolved = if let Some(sc) = scope_ref {
                            match sc.resolve_column(
                                schema.as_deref(),
                                table.as_ref(),
                                column,
                                "field list",
                            ) {
                                Ok((t_idx, local_idx, _)) => {
                                    let bt = &sc.tables[t_idx];
                                    let col = &bt.schema.columns[local_idx];
                                    let out_name = alias.as_ref().map_or_else(
                                        || col.name.clone(),
                                        |a| a.name.as_ref().to_owned(),
                                    );
                                    Some(
                                        ColumnMeta::new(
                                            out_name,
                                            bt.alias.clone(),
                                            col.col_type,
                                            col.not_null && !bt.nullable_from_join,
                                            col.primary_key && !bt.nullable_from_join,
                                        )
                                        .with_schema(bt.db_name.as_deref().unwrap_or("")),
                                    )
                                }
                                Err(e) if e.errno == 1052 => return Err(e),
                                Err(_) => None,
                            }
                        } else {
                            None
                        };
                        if let Some(m) = resolved {
                            (m, false)
                        } else if let Some(out_sc) = outer
                            && let Some((col_type, not_null)) = out_sc.resolve_column_type(
                                schema.as_deref(),
                                table.as_ref(),
                                column,
                                "field list",
                            )?
                        {
                            let out_name = alias.as_ref().map_or_else(
                                || column.name.as_ref().to_owned(),
                                |a| a.name.as_ref().to_owned(),
                            );
                            (
                                ColumnMeta::new(out_name, "", col_type, not_null, false),
                                false,
                            )
                        } else {
                            let display =
                                format_qualified_col(schema.as_deref(), table.as_ref(), column);
                            return Err(SqlError::unknown_column(
                                &display,
                                "field list",
                                Some(column.span),
                            ));
                        }
                    }
                    ExprKind::StrLit(s) => {
                        let out_name = alias
                            .as_ref()
                            .map_or_else(|| s.as_ref().to_owned(), |a| a.name.as_ref().to_owned());
                        (
                            ColumnMeta::new(
                                out_name,
                                "",
                                ColumnType::Varchar(s.chars().count() as u32),
                                true,
                                false,
                            ),
                            false,
                        )
                    }
                    ExprKind::ScalarSubquery(query) => {
                        if depth + 1 > ctx.config.max_nesting {
                            return Err(SqlError::limit_exceeded(
                                format!(
                                    "Expression nesting exceeds maximum depth of {}",
                                    ctx.config.max_nesting
                                ),
                                Some(expr.span),
                            ));
                        }
                        let child_outer = scope_ref.map(|sc| OuterScope::Scope {
                            scope: sc,
                            parent: outer,
                        });
                        let eff_outer = child_outer.as_ref().or(outer);
                        let sub_cols = infer_query_body_columns(
                            store,
                            query,
                            ctx,
                            params,
                            eff_outer,
                            active_ctes,
                            depth + 1,
                        )?;
                        if sub_cols.len() != 1 {
                            return Err(SqlError::subquery_operand_columns(1, Some(expr.span)));
                        }
                        let out_name = alias
                            .as_ref()
                            .map_or_else(|| (*raw_text).to_owned(), |a| a.name.as_ref().to_owned());
                        (
                            ColumnMeta::new(out_name, "", sub_cols[0].meta.col_type, false, false),
                            sub_cols[0].is_untyped_null,
                        )
                    }
                    _ => {
                        let (col_type, not_null) = infer_expr_type(
                            expr,
                            scope_ref,
                            Some(store),
                            outer,
                            active_ctes,
                            ctx,
                            params,
                            depth,
                        )?;
                        let out_name = alias
                            .as_ref()
                            .map_or_else(|| (*raw_text).to_owned(), |a| a.name.as_ref().to_owned());
                        (
                            ColumnMeta::new(out_name, "", col_type, not_null, false),
                            is_untyped_null_expr(expr, params),
                        )
                    }
                };
                cols.push(TypedCol {
                    meta,
                    is_untyped_null,
                });
            }
        }
    }
    Ok(cols)
}

#[allow(clippy::too_many_arguments)]
fn infer_union_columns(
    store: &QueryStore<'_>,
    stmt: &SetOpQuery<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Vec<TypedCol>, SqlError> {
    if depth > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            None,
        ));
    }
    let owned_ctes = if stmt.ctes.is_empty() {
        None
    } else {
        Some(materialize_ctes_infer(
            store, &stmt.ctes, ctx, params, outer, ctes, depth,
        )?)
    };
    let active_ctes = owned_ctes.as_ref().or(ctes);
    let first_cols =
        infer_select_columns(store, &stmt.first, ctx, params, outer, active_ctes, depth)?;
    let mut all_cols = Vec::with_capacity(1 + stmt.branches.len());
    all_cols.push(first_cols);
    for branch in &stmt.branches {
        let cols = infer_select_columns(
            store,
            &branch.select,
            ctx,
            params,
            outer,
            active_ctes,
            depth,
        )?;
        if cols.len() != all_cols[0].len() {
            return Err(SqlError::union_column_count_mismatch(Some(branch.span)));
        }
        all_cols.push(cols);
    }
    Ok(merge_union_column_metas(&all_cols))
}

#[allow(clippy::too_many_arguments)]
fn infer_query_body_columns(
    store: &QueryStore<'_>,
    body: &QueryBody<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Vec<TypedCol>, SqlError> {
    match body {
        QueryBody::Select(stmt) => {
            infer_select_columns(store, stmt, ctx, params, outer, ctes, depth)
        }
        QueryBody::Union(u) => infer_union_columns(store, u, ctx, params, outer, ctes, depth),
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_union_order_by(
    order_by: &[OrderByItem<'_>],
    output_cols: &[ColumnMeta],
    store: &QueryStore<'_>,
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<(), SqlError> {
    if order_by.is_empty() {
        return Ok(());
    }
    let union_schema = schema_from_column_metas("", output_cols, None, false)?;
    let union_scope = QueryScope::single_table(union_schema, TableLayoutMode::RowId, false);
    for ob in order_by {
        if let ExprKind::IntLit(n) = ob.expr.kind {
            if n < 1 || (n as usize) > output_cols.len() {
                return Err(SqlError::unknown_column(
                    &n.to_string(),
                    "order clause",
                    Some(ob.expr.span),
                ));
            }
            continue;
        }
        validate_expr_full(
            &ob.expr,
            Some(&union_scope),
            None,
            Some(store),
            outer,
            ctes,
            ctx,
            params,
            "order clause",
            false,
            false,
            None,
            depth,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reject_locking_read_on_views(
    store: &QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    active_ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
) -> Result<(), SqlError> {
    let Some(lock_clause) = stmt.lock else {
        return Ok(());
    };
    let check_ref = |tr: &TableRef<'_>| -> Result<(), SqlError> {
        if let TableSource::Named { schema, name } = &tr.source {
            if schema.is_none() && active_ctes.is_some_and(|c| c.find(name.name.as_ref()).is_some())
            {
                return Ok(());
            }
            let target_db = schema
                .as_ref()
                .map(|s| s.name.as_ref())
                .or(ctx.config.database.as_deref());
            if let Some(db) = target_db
                && !db.eq_ignore_ascii_case("INFORMATION_SCHEMA")
                && store.get_view_in_db(db, name.name.as_ref()).is_some()
            {
                return Err(SqlError::unsupported(
                    "Locking reads on views are not supported",
                    Some(lock_clause.span),
                ));
            }
        }
        Ok(())
    };
    if let Some(ref from_ref) = stmt.from {
        check_ref(from_ref)?;
    }
    for j in &stmt.joins {
        check_ref(&j.table)?;
    }
    Ok(())
}

fn validate_select_inner(
    store: &QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Vec<TypedCol>, SqlError> {
    if depth > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            None,
        ));
    }
    let owned_ctes = if stmt.ctes.is_empty() {
        None
    } else {
        Some(materialize_ctes_validate(
            store, &stmt.ctes, ctx, params, outer, ctes, depth,
        )?)
    };
    let active_ctes = owned_ctes.as_ref().or(ctes);
    reject_locking_read_on_views(store, stmt, active_ctes, ctx)?;
    if stmt.from.is_none() {
        let expanded = expand_select_projection(
            stmt,
            None,
            Some(store),
            outer,
            active_ctes,
            ctx,
            params,
            depth,
        )?;
        let aliases = AliasMap { items: &expanded };
        if let Some(ref w) = stmt.where_clause {
            validate_expr_full(
                w,
                None,
                None,
                Some(store),
                outer,
                active_ctes,
                ctx,
                params,
                "where clause",
                false,
                false,
                None,
                depth,
            )?;
        }
        for g in &stmt.group_by {
            validate_expr_full(
                g,
                None,
                Some(&aliases),
                Some(store),
                outer,
                active_ctes,
                ctx,
                params,
                "group statement",
                false,
                false,
                None,
                depth,
            )?;
        }
        if let Some(ref h) = stmt.having {
            validate_expr_full(
                h,
                None,
                Some(&aliases),
                Some(store),
                outer,
                active_ctes,
                ctx,
                params,
                "having clause",
                true,
                false,
                None,
                depth,
            )?;
        }
        for ob in &stmt.order_by {
            validate_expr_full(
                &ob.expr,
                None,
                Some(&aliases),
                Some(store),
                outer,
                active_ctes,
                ctx,
                params,
                "order clause",
                true,
                true,
                None,
                depth,
            )?;
        }
        return Ok(expanded
            .into_iter()
            .map(|it| TypedCol {
                meta: it.meta,
                is_untyped_null: it.is_untyped_null,
            })
            .collect());
    }
    let scope = build_query_scope_readonly(store, active_ctes, stmt, ctx, params, depth)?;
    let expanded = expand_select_projection(
        stmt,
        Some(&scope),
        Some(store),
        outer,
        active_ctes,
        ctx,
        params,
        depth,
    )?;
    let aliases = AliasMap { items: &expanded };
    let mut chain_t0 = 0usize;
    for (j_idx, j) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        if j.is_comma {
            chain_t0 = t_idx;
            continue;
        }
        if let Some(ref on) = j.on {
            let on_scope = on_clause_scope(&scope, chain_t0..=t_idx);
            validate_expr_full(
                on,
                Some(on_scope.as_ref()),
                None,
                Some(store),
                outer,
                active_ctes,
                ctx,
                params,
                "on clause",
                false,
                false,
                None,
                depth,
            )?;
        }
    }
    if let Some(ref w) = stmt.where_clause {
        validate_expr_full(
            w,
            Some(&scope),
            None,
            Some(store),
            outer,
            active_ctes,
            ctx,
            params,
            "where clause",
            false,
            false,
            None,
            depth,
        )?;
    }
    for g in &stmt.group_by {
        validate_expr_full(
            g,
            Some(&scope),
            Some(&aliases),
            Some(store),
            outer,
            active_ctes,
            ctx,
            params,
            "group statement",
            false,
            false,
            None,
            depth,
        )?;
    }
    if let Some(ref h) = stmt.having {
        validate_expr_full(
            h,
            Some(&scope),
            Some(&aliases),
            Some(store),
            outer,
            active_ctes,
            ctx,
            params,
            "having clause",
            true,
            false,
            None,
            depth,
        )?;
    }
    for ob in &stmt.order_by {
        validate_expr_full(
            &ob.expr,
            Some(&scope),
            Some(&aliases),
            Some(store),
            outer,
            active_ctes,
            ctx,
            params,
            "order clause",
            true,
            true,
            None,
            depth,
        )?;
    }
    Ok(expanded
        .into_iter()
        .map(|it| TypedCol {
            meta: it.meta,
            is_untyped_null: it.is_untyped_null,
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
fn validate_union_inner(
    store: &QueryStore<'_>,
    stmt: &SetOpQuery<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Vec<TypedCol>, SqlError> {
    if depth > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            None,
        ));
    }
    let owned_ctes = if stmt.ctes.is_empty() {
        None
    } else {
        Some(materialize_ctes_validate(
            store, &stmt.ctes, ctx, params, outer, ctes, depth,
        )?)
    };
    let active_ctes = owned_ctes.as_ref().or(ctes);
    let first_cols =
        validate_select_inner(store, &stmt.first, ctx, params, outer, active_ctes, depth)?;
    let mut all_cols = Vec::with_capacity(1 + stmt.branches.len());
    all_cols.push(first_cols);
    for branch in &stmt.branches {
        let cols = validate_select_inner(
            store,
            &branch.select,
            ctx,
            params,
            outer,
            active_ctes,
            depth,
        )?;
        if cols.len() != all_cols[0].len() {
            return Err(SqlError::union_column_count_mismatch(Some(branch.span)));
        }
        all_cols.push(cols);
    }
    let output_cols = merge_union_column_metas(&all_cols);
    let output_metas: Vec<ColumnMeta> = output_cols.iter().map(|c| c.meta.clone()).collect();
    validate_union_order_by(
        &stmt.order_by,
        &output_metas,
        store,
        outer,
        active_ctes,
        ctx,
        params,
        depth,
    )?;
    Ok(output_cols)
}

#[allow(clippy::too_many_arguments)]
fn validate_query_body_inner(
    store: &QueryStore<'_>,
    body: &QueryBody<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterScope<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Vec<TypedCol>, SqlError> {
    match body {
        QueryBody::Select(stmt) => {
            validate_select_inner(store, stmt, ctx, params, outer, ctes, depth)
        }
        QueryBody::Union(u) => validate_union_inner(store, u, ctx, params, outer, ctes, depth),
    }
}

// Stage 7: validates a `SELECT` statement at `COM_STMT_PREPARE` time and returns its output
// column metadata without reading any table rows.
pub fn validate_select_and_columns(
    store: &QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    num_params: usize,
) -> Result<Vec<ColumnMeta>, SqlError> {
    let dummy_params = vec![Value::Null; num_params];
    Ok(
        validate_select_inner(store, stmt, ctx, &dummy_params, None, None, 0)?
            .into_iter()
            .map(|c| c.meta)
            .collect(),
    )
}

/// Validates a `SELECT` or `UNION` query body at `COM_STMT_PREPARE` time and returns its output
/// column metadata without reading any table rows.
pub fn validate_query_body_and_columns(
    store: &QueryStore<'_>,
    body: &QueryBody<'_>,
    ctx: EvalCtx<'_>,
    num_params: usize,
) -> Result<Vec<ColumnMeta>, SqlError> {
    let dummy_params = vec![Value::Null; num_params];
    Ok(
        validate_query_body_inner(store, body, ctx, &dummy_params, None, None, 0)?
            .into_iter()
            .map(|c| c.meta)
            .collect(),
    )
}

fn resolve_order_by_base_col(
    item: &crate::ast::OrderByItem<'_>,
    scope: &QueryScope,
    aliases: &AliasMap<'_>,
) -> Option<usize> {
    let ExprKind::Column {
        schema,
        table,
        column,
    } = &item.expr.kind
    else {
        return None;
    };
    if schema.is_none()
        && table.is_none()
        && let Some(alias_item) = aliases.find(column.name.as_ref())
    {
        return match alias_item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => Some(g_idx),
            ExpandedSelectKind::Expr(e) => {
                if let ExprKind::Column {
                    schema: es,
                    table: et,
                    column: ec,
                } = &e.kind
                {
                    match scope.resolve_column(es.as_deref(), et.as_ref(), ec, "order clause") {
                        Ok((0, local_idx, _)) => Some(local_idx),
                        _ => None,
                    }
                } else {
                    None
                }
            }
        };
    }
    match scope.resolve_column(schema.as_deref(), table.as_ref(), column, "order clause") {
        Ok((0, local_idx, _)) => Some(local_idx),
        _ => None,
    }
}

/// Zero-allocation direct-to-wire fast path for single-table secondary-index `SELECT` queries
/// on clean committed persistent storage (`retained_chains == 0 && staged_commits == 0`).
///
/// Returns `Ok(Some((columns, batch)))` when the query can be served directly from borrowed B+ tree
/// leaf pages into pre-encoded MySQL text-protocol row payloads, or `Ok(None)` to fall back to
/// general `execute_select`.
pub fn try_execute_select_wire_text(
    store: &mut PersistentStore,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Option<(Vec<ColumnMeta>, WireTextRowBatch)>, SqlError> {
    ctx.check_cancelled()?;
    if ctx.config.force_full_scan
        || stmt.lock.is_some()
        || !stmt.ctes.is_empty()
        || stmt.from.is_none()
        || !stmt.joins.is_empty()
        || stmt.distinct
        || !stmt.group_by.is_empty()
        || stmt.having.is_some()
        || stmt.order_by.len() > 4
    {
        return Ok(None);
    }

    if let Some(ref from_ref) = stmt.from {
        match &from_ref.source {
            TableSource::Derived(_) => return Ok(None),
            TableSource::Named {
                schema: Some(s), ..
            } if s.name.eq_ignore_ascii_case("INFORMATION_SCHEMA") => return Ok(None),
            TableSource::Named { schema: None, .. }
                if ctx
                    .config
                    .database
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case("INFORMATION_SCHEMA")) =>
            {
                return Ok(None);
            }
            TableSource::Named { schema, name } => {
                let target_db = schema
                    .as_ref()
                    .map(|s| s.name.as_ref())
                    .or(ctx.config.database.as_deref());
                if let Some(db) = target_db
                    && store
                        .get_view_in_db_in_tx(None, db, name.name.as_ref())
                        .is_some()
                {
                    return Ok(None);
                }
            }
        }
    }
    if stmt.where_clause.as_ref().is_some_and(expr_has_subquery)
        || stmt
            .joins
            .iter()
            .any(|j| matches!(j.join_type, JoinType::Right | JoinType::Cross) || j.on.is_none())
        || stmt.projection.iter().any(|p| match p {
            SelectProjectionItem::Expr { expr, .. } => {
                expr_has_subquery(expr)
                    || expr_has_window(expr)
                    || expr_has_distinct_aggregate(expr)
            }
            SelectProjectionItem::Wildcard { .. } => false,
        })
        || stmt.order_by.iter().any(|ob| {
            expr_has_subquery(&ob.expr)
                || expr_has_window(&ob.expr)
                || expr_has_distinct_aggregate(&ob.expr)
        })
    {
        return Ok(None);
    }

    let (expanded, plan) = {
        let qs = QueryStore::Persistent {
            store,
            overlay: None,
            snapshot: None,
            virtual_tables: None,
        };
        let scope = build_query_scope_readonly(&qs, None, stmt, ctx, params, 0)?;
        let expanded =
            expand_select_projection(stmt, Some(&scope), Some(&qs), None, None, ctx, params, 0)?;
        let plan = build_plan(scope, stmt, &expanded, &qs, None, None, ctx, params, 0)?;
        (expanded, plan)
    };
    if plan.has_group_or_agg || plan.has_window {
        return Ok(None);
    }

    let base_bt = &plan.scope.tables[0];
    if base_bt.schema.columns.len() > 64 {
        return Ok(None);
    }

    let mut proj_cols = Vec::with_capacity(expanded.len());
    for item in &expanded {
        match item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => proj_cols.push(g_idx),
            ExpandedSelectKind::Expr(_) => return Ok(None),
        }
    }

    struct WireRangePlan {
        idx_pos: usize,
        start: Option<Vec<u8>>,
        start_inc: bool,
        end: Option<Vec<u8>>,
        end_inc: bool,
        is_unique_const: bool,
    }

    let range_plan = match &plan.base.method {
        AccessMethod::SecondaryRange {
            idx_pos, ranges, ..
        } if ranges.len() == 1 => {
            let lead_col = base_bt.schema.indexes[*idx_pos].columns[0];
            if !where_fully_covered_by_single_col(
                stmt.where_clause.as_ref(),
                &plan.scope,
                lead_col,
                ctx,
                params,
            )? {
                return Ok(None);
            }
            let r = &ranges[0];
            WireRangePlan {
                idx_pos: *idx_pos,
                start: r.start.clone(),
                start_inc: r.start_inc,
                end: r.end.clone(),
                end_inc: r.end_inc,
                is_unique_const: false,
            }
        }
        AccessMethod::SecondaryRef {
            idx_pos,
            prefix,
            matched_cols: 1,
            ..
        } => {
            let lead_col = base_bt.schema.indexes[*idx_pos].columns[0];
            if !where_fully_covered_by_single_col(
                stmt.where_clause.as_ref(),
                &plan.scope,
                lead_col,
                ctx,
                params,
            )? {
                return Ok(None);
            }
            WireRangePlan {
                idx_pos: *idx_pos,
                start: Some(prefix.clone()),
                start_inc: true,
                end: next_prefix_key(prefix),
                end_inc: false,
                is_unique_const: false,
            }
        }
        AccessMethod::UniqueIndexConst {
            idx_pos,
            prefix,
            matched_cols: 1,
            ..
        } => {
            let lead_col = base_bt.schema.indexes[*idx_pos].columns[0];
            if !where_fully_covered_by_single_col(
                stmt.where_clause.as_ref(),
                &plan.scope,
                lead_col,
                ctx,
                params,
            )? {
                return Ok(None);
            }
            WireRangePlan {
                idx_pos: *idx_pos,
                start: Some(prefix.clone()),
                start_inc: true,
                end: next_prefix_key(prefix),
                end_inc: false,
                is_unique_const: true,
            }
        }
        _ => return Ok(None),
    };

    let aliases = AliasMap { items: &expanded };
    let (order_specs, prefix_group_limit): (Vec<(usize, SortDirection)>, bool) = if range_plan
        .is_unique_const
    {
        (Vec::new(), false)
    } else {
        let mode = base_scan_order_mode(
            base_bt,
            &plan.base.method,
            stmt.where_clause.as_ref(),
            &stmt.order_by,
            &plan.scope,
            &aliases,
            ctx,
            params,
        )?;
        match mode {
            BaseScanOrderMode::ExactOrder => (Vec::new(), false),
            BaseScanOrderMode::PrefixTieGroup => {
                let mut specs = Vec::with_capacity(stmt.order_by.len());
                for ob in &stmt.order_by {
                    let Some(col_idx) = resolve_order_by_base_col(ob, &plan.scope, &aliases) else {
                        return Ok(None);
                    };
                    specs.push((col_idx, ob.direction));
                }
                (specs, true)
            }
            BaseScanOrderMode::None => {
                let mut specs = Vec::with_capacity(stmt.order_by.len());
                for ob in &stmt.order_by {
                    let Some(col_idx) = resolve_order_by_base_col(ob, &plan.scope, &aliases) else {
                        return Ok(None);
                    };
                    specs.push((col_idx, ob.direction));
                }
                (specs, false)
            }
        }
    };

    let limit_offset = stmt.limit.map(|l| (l.offset, l.count));
    let batch = store
        .scan_secondary_wire_text(
            &base_bt.table_name,
            range_plan.idx_pos,
            range_plan.start.as_deref(),
            range_plan.start_inc,
            range_plan.end.as_deref(),
            range_plan.end_inc,
            &proj_cols,
            &order_specs,
            limit_offset,
            prefix_group_limit,
        )
        .map_err(SqlError::from)?;
    ctx.check_cancelled()?;
    let columns: Vec<ColumnMeta> = expanded.into_iter().map(|it| it.meta).collect();
    Ok(Some((columns, batch)))
}

pub fn execute_select(
    store: &mut QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let qr = execute_select_inner(store, stmt, ctx, params, None, None, 0, false)?;
    Ok(QueryOutput::Rows {
        columns: qr.columns,
        rows: qr.rows,
    })
}

pub fn execute_union(
    store: &mut QueryStore<'_>,
    stmt: &SetOpQuery<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let qr = execute_union_inner(store, stmt, ctx, params, None, None, 0, false)?;
    Ok(QueryOutput::Rows {
        columns: qr.columns,
        rows: qr.rows,
    })
}

pub fn execute_query_body(
    store: &mut QueryStore<'_>,
    body: &QueryBody<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let qr = execute_query_body_inner(store, body, ctx, params, None, None, 0, false)?;
    Ok(QueryOutput::Rows {
        columns: qr.columns,
        rows: qr.rows,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_query_body_inner(
    store: &mut QueryStore<'_>,
    body: &QueryBody<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer_ctx: Option<&OuterCtx<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
    exists_early_stop: bool,
) -> Result<QueryRows, SqlError> {
    match body {
        QueryBody::Select(stmt) => execute_select_inner(
            store,
            stmt,
            ctx,
            params,
            outer_ctx,
            ctes,
            depth,
            exists_early_stop,
        ),
        QueryBody::Union(u) => execute_union_inner(
            store,
            u,
            ctx,
            params,
            outer_ctx,
            ctes,
            depth,
            exists_early_stop,
        ),
    }
}

fn coerce_union_value(val: Value, target: ColumnType) -> Value {
    if matches!(val, Value::Null) {
        return Value::Null;
    }
    match target {
        ColumnType::BigInt => match val {
            Value::TinyInt(v) => Value::BigInt(i64::from(v)),
            Value::Int(v) => Value::BigInt(i64::from(v)),
            other => other,
        },
        ColumnType::Int => match val {
            Value::TinyInt(v) => Value::Int(i32::from(v)),
            other => other,
        },
        ColumnType::Double => match val {
            Value::TinyInt(v) => Value::float(f64::from(v)),
            Value::Int(v) => Value::float(f64::from(v)),
            Value::BigInt(v) => Value::float(v as f64),
            Value::Decimal(d) => Value::float(d.to_f64()),
            other => other,
        },
        ColumnType::Decimal { precision, scale } => match val {
            Value::TinyInt(v) => DecimalVal::from_i128(i128::from(v))
                .rescale(precision, scale)
                .map_or(val, Value::Decimal),
            Value::Int(v) => DecimalVal::from_i128(i128::from(v))
                .rescale(precision, scale)
                .map_or(val, Value::Decimal),
            Value::BigInt(v) => DecimalVal::from_i128(i128::from(v))
                .rescale(precision, scale)
                .map_or(val, Value::Decimal),
            Value::Decimal(d) => d.rescale(precision, scale).map_or(val, Value::Decimal),
            other => other,
        },
        ColumnType::DateTime | ColumnType::Timestamp => match val {
            Value::Date(d) => Value::DateTime(i64::from(d) * MICROS_PER_DAY),
            other => other,
        },
        ColumnType::Varchar(_) | ColumnType::Text => match val {
            Value::Text(_) => val,
            other => Value::Text(eval_value_to_string(&value_to_eval(&other))),
        },
        ColumnType::VarBinary(_) | ColumnType::Binary(_) | ColumnType::Blob => match val {
            Value::Bytes(_) => val,
            other => Value::Bytes(
                eval_value_to_string(&value_to_eval(&other))
                    .into_bytes()
                    .into_boxed_slice(),
            ),
        },
        ColumnType::Json => match val {
            Value::Json(_) => val,
            other => {
                if let Ok(jv) = eval_to_json_value(&value_to_eval(&other), Span::new(0, 0, 1, 1)) {
                    Value::Json(jv.to_canonical_string().into_boxed_str())
                } else {
                    other
                }
            }
        },
        ColumnType::TinyInt | ColumnType::Date => val,
    }
}

fn coerce_union_rows(rows: &mut [Vec<Value>], columns: &[ColumnMeta]) {
    for row in rows {
        for (cell, meta) in row.iter_mut().zip(columns.iter()) {
            let v = std::mem::replace(cell, Value::Null);
            *cell = coerce_union_value(v, meta.col_type);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_union_inner(
    store: &mut QueryStore<'_>,
    stmt: &SetOpQuery<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer_ctx: Option<&OuterCtx<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
    exists_early_stop: bool,
) -> Result<QueryRows, SqlError> {
    ctx.check_cancelled()?;
    if depth > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            None,
        ));
    }

    let outer_scope = outer_ctx.map(OuterScope::Ctx);

    if exists_early_stop && stmt.limit.is_none_or(|l| l.count == 0 || l.offset == 0) {
        let typed_cols =
            validate_union_inner(store, stmt, ctx, params, outer_scope.as_ref(), ctes, depth)?;
        let output_cols: Vec<ColumnMeta> = typed_cols.iter().map(|c| c.meta.clone()).collect();
        let untyped_nulls: Vec<bool> = typed_cols.iter().map(|c| c.is_untyped_null).collect();
        let ncols = output_cols.len();
        if stmt.limit.is_some_and(|l| l.count == 0) {
            return Ok(QueryRows {
                columns: output_cols,
                untyped_nulls,
                rows: Vec::new(),
            });
        }
        let owned_ctes = if stmt.ctes.is_empty() {
            None
        } else {
            Some(materialize_ctes_exec(
                store, &stmt.ctes, ctx, params, outer_ctx, ctes, depth,
            )?)
        };
        let active_ctes = owned_ctes.as_ref().or(ctes);
        let first_res = execute_select_inner(
            store,
            &stmt.first,
            ctx,
            params,
            outer_ctx,
            active_ctes,
            depth,
            true,
        )?;
        if !first_res.rows.is_empty() {
            return Ok(QueryRows {
                columns: output_cols,
                untyped_nulls,
                rows: vec![vec![Value::Null; ncols]],
            });
        }
        for branch in &stmt.branches {
            ctx.check_cancelled()?;
            let br_res = execute_select_inner(
                store,
                &branch.select,
                ctx,
                params,
                outer_ctx,
                active_ctes,
                depth,
                true,
            )?;
            if !br_res.rows.is_empty() {
                return Ok(QueryRows {
                    columns: output_cols,
                    untyped_nulls,
                    rows: vec![vec![Value::Null; ncols]],
                });
            }
        }
        return Ok(QueryRows {
            columns: output_cols,
            untyped_nulls,
            rows: Vec::new(),
        });
    }

    let owned_ctes = if stmt.ctes.is_empty() {
        None
    } else {
        Some(materialize_ctes_exec(
            store, &stmt.ctes, ctx, params, outer_ctx, ctes, depth,
        )?)
    };
    let active_ctes = owned_ctes.as_ref().or(ctes);

    let first_res = execute_select_inner(
        store,
        &stmt.first,
        ctx,
        params,
        outer_ctx,
        active_ctes,
        depth,
        false,
    )?;
    let ncols = first_res.columns.len();
    let mut all_branch_cols: Vec<Vec<TypedCol>> = Vec::with_capacity(1 + stmt.branches.len());
    let mut branch_results: Vec<(bool, Vec<Vec<Value>>)> = Vec::with_capacity(stmt.branches.len());
    all_branch_cols.push(
        first_res
            .columns
            .into_iter()
            .zip(first_res.untyped_nulls)
            .map(|(meta, is_untyped_null)| TypedCol {
                meta,
                is_untyped_null,
            })
            .collect(),
    );

    for branch in &stmt.branches {
        ctx.check_cancelled()?;
        let br_res = execute_select_inner(
            store,
            &branch.select,
            ctx,
            params,
            outer_ctx,
            active_ctes,
            depth,
            false,
        )?;
        if br_res.columns.len() != ncols {
            return Err(SqlError::union_column_count_mismatch(Some(branch.span)));
        }
        all_branch_cols.push(
            br_res
                .columns
                .into_iter()
                .zip(br_res.untyped_nulls)
                .map(|(meta, is_untyped_null)| TypedCol {
                    meta,
                    is_untyped_null,
                })
                .collect(),
        );
        branch_results.push((branch.all, br_res.rows));
    }

    let merged_cols = merge_union_column_metas(&all_branch_cols);
    let output_cols: Vec<ColumnMeta> = merged_cols.iter().map(|c| c.meta.clone()).collect();
    let untyped_nulls: Vec<bool> = merged_cols.iter().map(|c| c.is_untyped_null).collect();
    validate_union_order_by(
        &stmt.order_by,
        &output_cols,
        store,
        outer_scope.as_ref(),
        active_ctes,
        ctx,
        params,
        depth,
    )?;

    let mut rows = first_res.rows;
    coerce_union_rows(&mut rows, &output_cols);

    for (all, mut br_rows) in branch_results {
        ctx.check_cancelled()?;
        coerce_union_rows(&mut br_rows, &output_cols);
        rows.append(&mut br_rows);
        if !all {
            let mut seen: BTreeSet<Vec<GroupKey>> = BTreeSet::new();
            let mut unique = Vec::with_capacity(rows.len());
            for (row_idx, row) in rows.into_iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let key: Vec<GroupKey> = row.iter().cloned().map(GroupKey).collect();
                if seen.insert(key) {
                    unique.push(row);
                }
            }
            rows = unique;
        }
    }

    if !stmt.order_by.is_empty() && rows.len() > 1 {
        let union_schema = schema_from_column_metas("", &output_cols, None, false)?;
        let union_scope = QueryScope::single_table(union_schema, TableLayoutMode::RowId, false);
        let mut uncorrelated = HashSet::new();
        for ob in &stmt.order_by {
            if expr_has_subquery(&ob.expr) {
                collect_uncorrelated_in_expr(
                    &ob.expr,
                    store,
                    active_ctes,
                    ctx,
                    params,
                    depth,
                    &mut uncorrelated,
                );
            }
        }
        let mut subq_cache: HashMap<(usize, usize), CachedSubquery> = HashMap::new();
        let mut rows_with_keys: Vec<(Vec<Value>, Vec<Value>)> = Vec::with_capacity(rows.len());
        for (row_idx, row) in rows.into_iter().enumerate() {
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let mut keys = Vec::with_capacity(stmt.order_by.len());
            for ob in &stmt.order_by {
                let k = if let ExprKind::IntLit(n) = ob.expr.kind {
                    row[(n as usize) - 1].clone()
                } else {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: outer_ctx,
                        ctes: active_ctes,
                        depth,
                        cache: &mut subq_cache,
                        uncorrelated: &uncorrelated,
                    };
                    eval_projected_with_subq(
                        &ob.expr,
                        Some(&union_scope),
                        EvalSource::Row(&row),
                        None,
                        ctx,
                        params,
                        "order clause",
                        Some(&mut sq),
                    )?
                };
                keys.push(k);
            }
            rows_with_keys.push((row, keys));
        }
        let dirs: Vec<SortDirection> = stmt.order_by.iter().map(|o| o.direction).collect();
        rows_with_keys.sort_by(|a, b| {
            for ((va, vb), &dir) in a.1.iter().zip(b.1.iter()).zip(dirs.iter()) {
                let ord = sql_cmp_values(va, vb);
                let directed = match dir {
                    SortDirection::Asc => ord,
                    SortDirection::Desc => ord.reverse(),
                };
                if directed != Ordering::Equal {
                    return directed;
                }
            }
            Ordering::Equal
        });
        rows = rows_with_keys.into_iter().map(|(r, _)| r).collect();
    }

    if let Some(lim) = stmt.limit {
        rows = rows.into_iter().skip(lim.offset).take(lim.count).collect();
    }

    Ok(QueryRows {
        columns: output_cols,
        untyped_nulls,
        rows,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_select_inner(
    store: &mut QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer_ctx: Option<&OuterCtx<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
    exists_early_stop: bool,
) -> Result<QueryRows, SqlError> {
    // Stage 7: check cancellation / deadline before starting query work.
    ctx.check_cancelled()?;
    if depth > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            None,
        ));
    }

    let outer_scope = outer_ctx.map(OuterScope::Ctx);
    let owned_ctes = if stmt.ctes.is_empty() {
        None
    } else {
        Some(materialize_ctes_exec(
            store, &stmt.ctes, ctx, params, outer_ctx, ctes, depth,
        )?)
    };
    let active_ctes = owned_ctes.as_ref().or(ctes);
    reject_locking_read_on_views(store, stmt, active_ctes, ctx)?;
    let uncorrelated =
        collect_uncorrelated_subqueries_for_select(stmt, store, active_ctes, ctx, params, depth);
    let mut subq_cache: HashMap<(usize, usize), CachedSubquery> = HashMap::new();

    if stmt.from.is_none() {
        let expanded = expand_select_projection(
            stmt,
            None,
            Some(store),
            outer_scope.as_ref(),
            active_ctes,
            ctx,
            params,
            depth,
        )?;
        let aliases = AliasMap { items: &expanded };
        if let Some(ref w) = stmt.where_clause {
            validate_expr_full(
                w,
                None,
                None,
                Some(store),
                outer_scope.as_ref(),
                active_ctes,
                ctx,
                params,
                "where clause",
                false,
                false,
                None,
                depth,
            )?;
        }
        for g in &stmt.group_by {
            validate_expr_full(
                g,
                None,
                Some(&aliases),
                Some(store),
                outer_scope.as_ref(),
                active_ctes,
                ctx,
                params,
                "group statement",
                false,
                false,
                None,
                depth,
            )?;
        }
        if let Some(ref h) = stmt.having {
            validate_expr_full(
                h,
                None,
                Some(&aliases),
                Some(store),
                outer_scope.as_ref(),
                active_ctes,
                ctx,
                params,
                "having clause",
                true,
                false,
                None,
                depth,
            )?;
        }
        for ob in &stmt.order_by {
            validate_expr_full(
                &ob.expr,
                None,
                Some(&aliases),
                Some(store),
                outer_scope.as_ref(),
                active_ctes,
                ctx,
                params,
                "order clause",
                true,
                true,
                None,
                depth,
            )?;
        }
        let columns: Vec<ColumnMeta> = expanded.iter().map(|it| it.meta.clone()).collect();
        let untyped_nulls: Vec<bool> = expanded.iter().map(|it| it.is_untyped_null).collect();

        let has_agg = expanded.iter().any(|it| match it.kind {
            ExpandedSelectKind::Expr(e) => expr_has_aggregate(e),
            ExpandedSelectKind::ColumnGlobal(_) => false,
        }) || stmt.having.as_ref().is_some_and(expr_has_aggregate)
            || stmt.order_by.iter().any(|ob| expr_has_aggregate(&ob.expr));
        let has_window = expanded.iter().any(|it| match it.kind {
            ExpandedSelectKind::Expr(e) => expr_has_window(e),
            ExpandedSelectKind::ColumnGlobal(_) => false,
        }) || stmt.order_by.iter().any(|ob| expr_has_window(&ob.expr));

        let where_passed = if let Some(ref w) = stmt.where_clause {
            let mut sq = SubqueryExecCtx {
                store,
                outer: outer_ctx,
                ctes: active_ctes,
                depth,
                cache: &mut subq_cache,
                uncorrelated: &uncorrelated,
            };
            eval_bool_with_upsert(
                w,
                None,
                EvalSource::None,
                None,
                ctx,
                params,
                "where clause",
                None,
                Some(&mut sq),
            )?
            .is_true()
        } else {
            true
        };

        if !where_passed && !has_agg {
            return Ok(QueryRows {
                columns,
                untyped_nulls,
                rows: Vec::new(),
            });
        }

        let empty_group: [Vec<Value>; 0] = [];
        let single_group: [Vec<Value>; 1] = [Vec::new()];
        let base_src = if has_agg {
            if where_passed {
                BaseEvalSource::Group(&single_group)
            } else {
                BaseEvalSource::Group(&empty_group)
            }
        } else {
            BaseEvalSource::None
        };

        if let Some(ref h) = stmt.having {
            let mut sq = SubqueryExecCtx {
                store,
                outer: outer_ctx,
                ctes: active_ctes,
                depth,
                cache: &mut subq_cache,
                uncorrelated: &uncorrelated,
            };
            if !eval_bool_with_upsert(
                h,
                None,
                base_src.into_eval_source(),
                Some(&aliases),
                ctx,
                params,
                "having clause",
                None,
                Some(&mut sq),
            )?
            .is_true()
            {
                return Ok(QueryRows {
                    columns,
                    untyped_nulls,
                    rows: Vec::new(),
                });
            }
        }

        if exists_early_stop && !has_window {
            let rows = if stmt
                .limit
                .is_some_and(|lim| lim.offset >= 1 || lim.count == 0)
            {
                Vec::new()
            } else {
                vec![vec![Value::Null; columns.len()]]
            };
            return Ok(QueryRows {
                columns,
                untyped_nulls,
                rows,
            });
        }

        let win_results = if has_window {
            Some(evaluate_windows(
                &expanded,
                &stmt.order_by,
                &[base_src],
                None,
                Some(&aliases),
                store,
                outer_ctx,
                active_ctes,
                depth,
                &mut subq_cache,
                &uncorrelated,
                ctx,
                params,
            )?)
        } else {
            None
        };
        let eval_src = if let Some(ref wr) = win_results {
            EvalSource::Windowed {
                base: base_src,
                window: WindowLookup {
                    results: wr,
                    row_idx: 0,
                },
            }
        } else {
            base_src.into_eval_source()
        };

        let mut row = Vec::with_capacity(expanded.len());
        for item in &expanded {
            let val = match item.kind {
                ExpandedSelectKind::Expr(e) => {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: outer_ctx,
                        ctes: active_ctes,
                        depth,
                        cache: &mut subq_cache,
                        uncorrelated: &uncorrelated,
                    };
                    eval_projected_with_subq(
                        e,
                        None,
                        eval_src,
                        None,
                        ctx,
                        params,
                        "field list",
                        Some(&mut sq),
                    )?
                }
                ExpandedSelectKind::ColumnGlobal(_) => unreachable!(),
            };
            row.push(val);
        }
        let mut rows = vec![row];
        if let Some(lim) = stmt.limit {
            rows = rows.into_iter().skip(lim.offset).take(lim.count).collect();
        }
        return Ok(QueryRows {
            columns,
            untyped_nulls,
            rows,
        });
    }

    let scope = build_query_scope_exec(store, active_ctes, stmt, ctx, params, depth)?;
    let expanded = expand_select_projection(
        stmt,
        Some(&scope),
        Some(store),
        outer_scope.as_ref(),
        active_ctes,
        ctx,
        params,
        depth,
    )?;
    let plan = build_plan(
        scope,
        stmt,
        &expanded,
        store,
        outer_scope.as_ref(),
        active_ctes,
        ctx,
        params,
        depth,
    )?;
    let columns: Vec<ColumnMeta> = expanded.iter().map(|it| it.meta.clone()).collect();
    let untyped_nulls: Vec<bool> = expanded.iter().map(|it| it.is_untyped_null).collect();
    let aliases = AliasMap { items: &expanded };

    if exists_early_stop && stmt.limit.is_some_and(|l| l.count == 0) {
        return Ok(QueryRows {
            columns,
            untyped_nulls,
            rows: Vec::new(),
        });
    }

    // 0. Fast zero-allocation covering COUNT(*) path for single-table indexed queries.
    let base_bt = &plan.scope.tables[0];
    if base_bt.is_user_table()
        && stmt.joins.is_empty()
        && stmt.group_by.is_empty()
        && stmt.having.is_none()
        && stmt.order_by.is_empty()
        && !stmt.distinct
        && !plan.has_window
        && expanded.len() == 1
        && matches!(
            expanded[0].kind,
            ExpandedSelectKind::Expr(Expr {
                kind: ExprKind::Aggregate {
                    func: AggFunc::CountStar,
                    distinct: false,
                    arg: None,
                },
                ..
            })
        )
        && let Some(cnt) = try_fast_covering_count(
            store,
            base_bt,
            &plan.base.method,
            stmt.where_clause.as_ref(),
            &plan.scope,
            ctx,
            params,
        )?
    {
        // Stage 7: ensure elapsed deadlines are honored even on fast covering counts.
        ctx.check_cancelled()?;
        let mut rows = vec![vec![Value::BigInt(cnt as i64)]];
        if let Some(lim) = stmt.limit {
            rows = rows.into_iter().skip(lim.offset).take(lim.count).collect();
        }
        return Ok(QueryRows {
            columns,
            untyped_nulls,
            rows,
        });
    }

    // Check if single-table index-ordered LIMIT pushdown is exact (`ExactOrder`) or can stop after
    // completing the `LIMIT`-th row's leading-column tie group (`PrefixTieGroup`) before Step 4 sort.
    let base_order_mode = if base_bt.is_user_table()
        && stmt.joins.is_empty()
        && !plan.has_group_or_agg
        && !plan.has_window
        && !stmt.distinct
        && stmt.having.is_none()
    {
        base_scan_order_mode(
            base_bt,
            &plan.base.method,
            stmt.where_clause.as_ref(),
            &stmt.order_by,
            &plan.scope,
            &aliases,
            ctx,
            params,
        )?
    } else {
        BaseScanOrderMode::None
    };

    // Split top-level AND conjuncts of WHERE BEFORE scanning so simple `IS [NOT] NULL` filters
    // and base-table-only predicates push straight down into the B+ tree scan.
    // Note: if ANY later join is a RIGHT JOIN, table 0 becomes nullable (NULL-extended on
    // unmatched right rows), so WHERE predicates MUST NOT be pushed into the base table scan!
    let has_right_join = stmt.joins.iter().any(|j| j.join_type == JoinType::Right);
    let mut base_only_terms: Vec<&Expr<'_>> = Vec::new();
    let mut post_join_terms: Vec<&Expr<'_>> = Vec::new();
    if let Some(ref w) = stmt.where_clause {
        if stmt.joins.is_empty() {
            if base_order_mode == BaseScanOrderMode::None {
                flatten_and_terms(w, &mut base_only_terms);
            }
        } else if has_right_join {
            flatten_and_terms(w, &mut post_join_terms);
        } else {
            let mut terms = Vec::new();
            flatten_and_terms(w, &mut terms);
            for term in terms {
                let mut trefs = HashSet::new();
                let mut cols = Vec::new();
                if !expr_has_subquery(term)
                    && collect_expr_table_refs(term, &plan.scope, &mut trefs, &mut cols).is_ok()
                    && trefs.iter().all(|&t| t == 0)
                {
                    base_only_terms.push(term);
                } else {
                    post_join_terms.push(term);
                }
            }
        }
    }

    // Push a single `col IS NULL` / `col IS NOT NULL` base filter directly into raw-byte row scan.
    let pushed_base_filter = extract_raw_col_filter(&mut base_only_terms, &plan.scope);

    let exists_target_rows: Option<usize> = if exists_early_stop {
        let offset = stmt.limit.map_or(0, |l| l.offset);
        if !stmt.distinct || offset == 0 {
            Some(offset.saturating_add(1))
        } else {
            None
        }
    } else {
        None
    };
    let can_exists_stop = exists_target_rows.is_some()
        && !plan.has_group_or_agg
        && !plan.has_window
        && stmt.having.is_none();
    let exists_stop_limit = if can_exists_stop {
        exists_target_rows
    } else {
        None
    };

    let single_join_has_subq = stmt.joins.len() == 1
        && (stmt.where_clause.as_ref().is_some_and(expr_has_subquery)
            || stmt.joins[0].on.as_ref().is_some_and(expr_has_subquery));

    // Check if a 1-to-0/1 PK-ordered join can early-stop once LIMIT rows are produced!
    let join_early_limit: Option<usize> = if stmt.joins.len() == 1
        && outer_ctx.is_none()
        && !single_join_has_subq
        && base_bt.is_user_table()
        && plan.scope.tables[1].is_user_table()
        && post_join_terms.is_empty()
        && !plan.has_group_or_agg
        && !plan.has_window
        && !stmt.distinct
        && stmt.having.is_none()
        && matches!(plan.joins[0].method, JoinAccessMethod::PrimaryEqRef { .. })
        && base_scan_is_pk_asc(base_bt, &plan.base.method)
        && order_by_matches_base_col(
            &stmt.order_by,
            base_bt.schema.pk_index,
            &plan.scope,
            &aliases,
            true,
        ) {
        stmt.limit.map(|l| l.offset.saturating_add(l.count))
    } else {
        None
    };

    // For a single-table exact/tie-group query OR a LEFT JOIN with PrimaryEqRef where all base
    // WHERE terms were pushed into the scan filter, push LIMIT into the base B+ tree scan!
    let mut base_pushdown_limit = match base_order_mode {
        BaseScanOrderMode::ExactOrder | BaseScanOrderMode::PrefixTieGroup => {
            stmt.limit.map(|l| l.offset.saturating_add(l.count))
        }
        BaseScanOrderMode::None => {
            if join_early_limit.is_some()
                && base_only_terms.is_empty()
                && stmt.joins[0].join_type == JoinType::Left
            {
                join_early_limit
            } else {
                None
            }
        }
    };
    if let Some(target) = exists_stop_limit
        && stmt.joins.is_empty()
        && base_only_terms.is_empty()
    {
        base_pushdown_limit = Some(base_pushdown_limit.map_or(target, |cur| cur.min(target)));
    }

    // Compute exact projected column mask for base table scan (excluding a pushed IS [NOT] NULL
    // filter column if it is not referenced anywhere else in the query!).
    let base_needed_mask = if pushed_base_filter.is_some() {
        let needed_post_filter = collect_table_needed_without_where_filter(
            stmt,
            &expanded,
            &plan.scope,
            &base_only_terms,
            &post_join_terms,
            0,
        );
        needed_cols_to_mask(&needed_post_filter, base_bt.schema.columns.len())
    } else {
        needed_cols_to_mask(&plan.needed[0], base_bt.schema.columns.len())
    };

    // Detect single-join streaming chunked execution with LIMIT (covers anti-joins like
    // `wide_items LEFT JOIN orders ON o.item_id = w.id WHERE o.id IS NULL ORDER BY w.id LIMIT 50`
    // and filtered indexed joins without scanning the entire outer table upfront!).
    let single_join_anti_term: Option<usize> =
        if stmt.joins.len() == 1 && stmt.joins[0].join_type == JoinType::Left {
            detect_anti_join_term(&post_join_terms, 1, &plan.scope.tables[1], &plan.scope)
        } else {
            None
        };
    let single_join_at_most_one = stmt.joins.len() == 1
        && (single_join_anti_term.is_some()
            || matches!(
                plan.joins[0].method,
                JoinAccessMethod::PrimaryEqRef { .. }
                    | JoinAccessMethod::SecondaryRef {
                        is_eq_ref: true,
                        ..
                    }
            ));
    let streaming_join_limit: Option<usize> = if stmt.joins.len() == 1
        && outer_ctx.is_none()
        && !single_join_has_subq
        && base_bt.is_user_table()
        && plan.scope.tables[1].is_user_table()
        && base_pushdown_limit.is_none()
        && !plan.has_group_or_agg
        && !plan.has_window
        && !stmt.distinct
        && stmt.having.is_none()
        && base_bt.schema.pk_index.is_some()
        && matches!(
            plan.base.method,
            AccessMethod::FullScan | AccessMethod::CoveringPkScan
        )
        && matches!(
            plan.joins[0].method,
            JoinAccessMethod::PrimaryEqRef { .. } | JoinAccessMethod::SecondaryRef { .. }
        )
        && order_by_matches_base_col(
            &stmt.order_by,
            base_bt.schema.pk_index,
            &plan.scope,
            &aliases,
            single_join_at_most_one,
        )
        && store.can_fast_chunk_pk(&base_bt.table_name)?
    {
        stmt.limit.map(|l| l.offset.saturating_add(l.count))
    } else {
        None
    };

    let mut post_join_applied = false;
    let mut streaming_join_ordered = false;
    let mut combined_rows: Vec<Vec<Value>>;

    if let Some(target_limit) = streaming_join_limit {
        combined_rows = execute_streaming_single_join(
            store,
            stmt,
            &expanded,
            &plan,
            base_needed_mask,
            pushed_base_filter,
            &base_only_terms,
            &post_join_terms,
            single_join_anti_term,
            target_limit,
            ctx,
            params,
        )?;
        post_join_applied = true;
        streaming_join_ordered = true;
    } else {
        // 1. Scan base table using chosen access method, projection mask, pushed filter, and limit!
        combined_rows = execute_base_access(
            store,
            base_bt,
            &plan.base.method,
            base_needed_mask,
            pushed_base_filter,
            base_pushdown_limit,
            base_order_mode == BaseScanOrderMode::PrefixTieGroup && !can_exists_stop,
        )?;

        if !base_only_terms.is_empty() {
            let mut filtered = Vec::with_capacity(combined_rows.len());
            for (row_idx, row) in combined_rows.into_iter().enumerate() {
                // Stage 7:
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let mut keep = true;
                for term in &base_only_terms {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: outer_ctx,
                        ctes: active_ctes,
                        depth,
                        cache: &mut subq_cache,
                        uncorrelated: &uncorrelated,
                    };
                    if !eval_bool_with_upsert(
                        term,
                        Some(&plan.scope),
                        EvalSource::Row(&row),
                        None,
                        ctx,
                        params,
                        "where clause",
                        None,
                        Some(&mut sq),
                    )?
                    .is_true()
                    {
                        keep = false;
                        break;
                    }
                }
                if keep {
                    filtered.push(row);
                    if let Some(target) = exists_stop_limit
                        && stmt.joins.is_empty()
                        && filtered.len() >= target
                    {
                        break;
                    }
                }
            }
            combined_rows = filtered;
        }

        // 2. Execute each JOIN respecting SQL comma-join precedence: `,` has lower precedence
        //    than explicit `JOIN`, so `FROM a, b RIGHT JOIN c ON ...` evaluates
        //    `a CROSS JOIN (b RIGHT JOIN c ON ...)` rather than `((a CROSS JOIN b) RIGHT JOIN c)`.
        let has_comma_then_right = stmt.joins.iter().enumerate().any(|(i, j)| {
            j.is_comma
                && stmt.joins[i + 1..]
                    .iter()
                    .take_while(|k| !k.is_comma)
                    .any(|k| k.join_type == JoinType::Right)
        });

        if has_comma_then_right {
            // Partition `stmt.joins` into comma-separated join chains. Each chain executes its
            // explicit JOINs (INNER/LEFT/RIGHT/CROSS) in isolation at its global column offset
            // before cross-joining with the accumulated left chains.
            let mut chain_starts: Vec<usize> = vec![0];
            for (j_idx, jc) in stmt.joins.iter().enumerate() {
                if jc.is_comma {
                    chain_starts.push(j_idx + 1);
                }
            }
            let total_tables = plan.scope.tables.len();
            let mut accum_rows = combined_rows;

            for (c_idx, &chain_t0) in chain_starts.iter().enumerate() {
                let chain_t_end = chain_starts.get(c_idx + 1).copied().unwrap_or(total_tables);
                let chain_col_offset = plan.scope.tables[chain_t0].col_offset;

                let mut chain_rows: Vec<Vec<Value>> = if c_idx == 0 {
                    std::mem::take(&mut accum_rows)
                } else {
                    let t0_bt = &plan.scope.tables[chain_t0];
                    let t0_width = t0_bt.schema.columns.len();
                    let t0_mask = needed_cols_to_mask(&plan.needed[chain_t0], t0_width);
                    let raw_t0: Vec<Vec<Value>> = match &t0_bt.source {
                        BoundTableSource::UserTable => {
                            store.full_scan_projected(&t0_bt.table_name, t0_mask, None, None)?
                        }
                        BoundTableSource::VirtualTable => store
                            .get_virtual_table(&t0_bt.table_name)
                            .map(|t| t.rows.values().cloned().collect())
                            .unwrap_or_default(),
                        BoundTableSource::Derived { rows } => rows.clone(),
                        BoundTableSource::Cte { rows } => (**rows).clone(),
                    };
                    raw_t0
                        .into_iter()
                        .map(|r| {
                            let mut padded = Vec::with_capacity(chain_col_offset + t0_width);
                            padded.resize(chain_col_offset, Value::Null);
                            padded.extend(r);
                            padded
                        })
                        .collect()
                };

                for target_idx in (chain_t0 + 1)..chain_t_end {
                    let join_clause = &stmt.joins[target_idx - 1];
                    let inner_bt = &plan.scope.tables[target_idx];
                    let left_width = inner_bt.col_offset;
                    let inner_width = inner_bt.schema.columns.len();
                    let on_scope = if join_clause.on.is_some() {
                        on_clause_scope(&plan.scope, chain_t0..=target_idx)
                    } else {
                        ScopeRef::Borrowed(&plan.scope)
                    };
                    let inner_needed_mask =
                        needed_cols_to_mask(&plan.needed[target_idx], inner_width);
                    let right_rows: Vec<Vec<Value>> = match &inner_bt.source {
                        BoundTableSource::UserTable => store.full_scan_projected(
                            &inner_bt.table_name,
                            inner_needed_mask,
                            None,
                            None,
                        )?,
                        BoundTableSource::VirtualTable => store
                            .get_virtual_table(&inner_bt.table_name)
                            .map(|t| t.rows.values().cloned().collect())
                            .unwrap_or_default(),
                        BoundTableSource::Derived { rows } => rows.clone(),
                        BoundTableSource::Cte { rows } => (**rows).clone(),
                    };
                    let mut matched_right = vec![false; right_rows.len()];
                    let mut next_rows: Vec<Vec<Value>> = Vec::new();
                    let mut join_checks: usize = 0;

                    for outer in &chain_rows {
                        let mut any_match = false;
                        for (r_idx, cand) in right_rows.iter().enumerate() {
                            join_checks = join_checks.wrapping_add(1);
                            if (join_checks & 0xFF) == 0 {
                                ctx.check_cancelled()?;
                            }
                            let mut joined = Vec::with_capacity(left_width + inner_width);
                            joined.extend_from_slice(outer);
                            joined.extend_from_slice(cand);
                            let matched = if let Some(ref on_expr) = join_clause.on {
                                let mut sq = SubqueryExecCtx {
                                    store,
                                    outer: outer_ctx,
                                    ctes: active_ctes,
                                    depth,
                                    cache: &mut subq_cache,
                                    uncorrelated: &uncorrelated,
                                };
                                eval_bool_with_upsert(
                                    on_expr,
                                    Some(on_scope.as_ref()),
                                    EvalSource::Row(&joined),
                                    None,
                                    ctx,
                                    params,
                                    "on clause",
                                    None,
                                    Some(&mut sq),
                                )?
                                .is_true()
                            } else {
                                true
                            };
                            if matched {
                                any_match = true;
                                matched_right[r_idx] = true;
                                next_rows.push(joined);
                            }
                        }
                        if join_clause.join_type == JoinType::Left && !any_match {
                            let mut padded = Vec::with_capacity(left_width + inner_width);
                            padded.extend_from_slice(outer);
                            padded.resize(left_width + inner_width, Value::Null);
                            next_rows.push(padded);
                        }
                    }
                    if join_clause.join_type == JoinType::Right {
                        for (r_idx, cand) in right_rows.into_iter().enumerate() {
                            if !matched_right[r_idx] {
                                let mut padded = Vec::with_capacity(left_width + inner_width);
                                padded.resize(left_width, Value::Null);
                                padded.extend(cand);
                                next_rows.push(padded);
                            }
                        }
                    }
                    chain_rows = next_rows;
                }

                if c_idx == 0 {
                    accum_rows = chain_rows;
                } else {
                    let mut crossed = Vec::with_capacity(accum_rows.len() * chain_rows.len());
                    let mut checks: usize = 0;
                    for left_row in &accum_rows {
                        for right_chain in &chain_rows {
                            checks = checks.wrapping_add(1);
                            if (checks & 0xFF) == 0 {
                                ctx.check_cancelled()?;
                            }
                            let mut row = Vec::with_capacity(right_chain.len());
                            row.extend_from_slice(left_row);
                            row.extend_from_slice(&right_chain[chain_col_offset..]);
                            crossed.push(row);
                        }
                    }
                    accum_rows = crossed;
                }
            }
            combined_rows = accum_rows;
        } else {
            for (step, join_clause) in plan.joins.iter().zip(stmt.joins.iter()) {
                let target_idx = step.join_idx + 1;
                let inner_bt = &plan.scope.tables[target_idx];
                let inner_width = inner_bt.schema.columns.len();
                let on_scope = if join_clause.on.is_some() {
                    on_clause_scope(&plan.scope, step.on_chain_start..=target_idx)
                } else {
                    ScopeRef::Borrowed(&plan.scope)
                };

                if join_clause.join_type == JoinType::Right {
                    let left_width = inner_bt.col_offset;
                    let inner_needed_mask =
                        needed_cols_to_mask(&plan.needed[target_idx], inner_width);
                    let right_rows: Vec<Vec<Value>> = match &inner_bt.source {
                        BoundTableSource::UserTable => store.full_scan_projected(
                            &inner_bt.table_name,
                            inner_needed_mask,
                            None,
                            None,
                        )?,
                        BoundTableSource::VirtualTable => store
                            .get_virtual_table(&inner_bt.table_name)
                            .map(|t| t.rows.values().cloned().collect())
                            .unwrap_or_default(),
                        BoundTableSource::Derived { rows } => rows.clone(),
                        BoundTableSource::Cte { rows } => (**rows).clone(),
                    };
                    let mut matched_right = vec![false; right_rows.len()];
                    let mut next_rows: Vec<Vec<Value>> = Vec::with_capacity(right_rows.len());
                    let mut join_checks: usize = 0;

                    for outer in &combined_rows {
                        for (r_idx, cand) in right_rows.iter().enumerate() {
                            join_checks = join_checks.wrapping_add(1);
                            if (join_checks & 0xFF) == 0 {
                                ctx.check_cancelled()?;
                            }
                            let mut joined = Vec::with_capacity(left_width + inner_width);
                            joined.extend_from_slice(outer);
                            joined.extend_from_slice(cand);
                            let matched = if let Some(ref on_expr) = join_clause.on {
                                let mut sq = SubqueryExecCtx {
                                    store,
                                    outer: outer_ctx,
                                    ctes: active_ctes,
                                    depth,
                                    cache: &mut subq_cache,
                                    uncorrelated: &uncorrelated,
                                };
                                eval_bool_with_upsert(
                                    on_expr,
                                    Some(on_scope.as_ref()),
                                    EvalSource::Row(&joined),
                                    None,
                                    ctx,
                                    params,
                                    "on clause",
                                    None,
                                    Some(&mut sq),
                                )?
                                .is_true()
                            } else {
                                true
                            };
                            if matched {
                                matched_right[r_idx] = true;
                                next_rows.push(joined);
                            }
                        }
                    }
                    for (r_idx, cand) in right_rows.into_iter().enumerate() {
                        if !matched_right[r_idx] {
                            if (r_idx & 0xFF) == 0 {
                                ctx.check_cancelled()?;
                            }
                            let mut padded = Vec::with_capacity(left_width + inner_width);
                            padded.resize(left_width, Value::Null);
                            padded.extend(cand);
                            next_rows.push(padded);
                        }
                    }
                    combined_rows = next_rows;
                    continue;
                }

                let has_later_right_join = stmt.joins[step.join_idx + 1..]
                    .iter()
                    .any(|j| j.join_type == JoinType::Right);
                let is_anti_join = join_clause.join_type == JoinType::Left
                    && !has_later_right_join
                    && detect_anti_join_term(&post_join_terms, target_idx, inner_bt, &plan.scope)
                        .is_some();

                // Fast hoisted path for PrimaryEqRef joins (1-to-0/1): resolves B+ tree roots & MVCC
                // cleanliness ONCE before the loop, projects only needed inner columns, moves `outer`,
                // short-circuits anti-joins with zero-decode existence probes, and skips redundant ON
                // re-evaluation when `exact_on` holds.
                if let JoinAccessMethod::PrimaryEqRef {
                    outer_expr,
                    outer_col_global,
                    exact_on,
                    covering,
                    ..
                } = &step.method
                {
                    let pk_col = inner_bt.schema.pk_index.expect("PrimaryEqRef has PK");
                    let pk_type = inner_bt.schema.columns[pk_col].col_type;
                    let fast_roots = if !*covering || (is_anti_join && *exact_on) {
                        store.resolve_fast_pk_lookup(&inner_bt.table_name)?
                    } else {
                        None
                    };
                    let inner_needed_mask = if *exact_on {
                        let needed_no_on = collect_inner_needed_without_this_on(
                            stmt,
                            &expanded,
                            &plan.scope,
                            step.join_idx,
                            target_idx,
                        );
                        needed_cols_to_mask(&needed_no_on, inner_width)
                    } else {
                        needed_cols_to_mask(&plan.needed[target_idx], inner_width)
                    };

                    let mut next_rows: Vec<Vec<Value>> = Vec::with_capacity(
                        join_early_limit
                            .map_or(combined_rows.len(), |l| l.min(combined_rows.len())),
                    );
                    let mut join_checks: usize = 0;

                    for mut outer in combined_rows {
                        join_checks = join_checks.wrapping_add(1);
                        if (join_checks & 0xFF) == 0 {
                            ctx.check_cancelled()?;
                        }
                        if let Some(lim) = join_early_limit
                            && next_rows.len() >= lim
                        {
                            break;
                        }

                        // Anti-join exact_on fast path: O(log N) existence check, zero row decode!
                        if is_anti_join
                            && *exact_on
                            && let Some(og) = *outer_col_global
                        {
                            let exists = if let Some(pk_bytes) =
                                encode_raw_pk_zero_alloc(pk_type, &outer[og])
                            {
                                if let Some(roots) = fast_roots {
                                    store.pk_exists_by_roots(roots, pk_bytes.as_slice())?
                                } else {
                                    store
                                        .pk_get_projected(
                                            &inner_bt.table_name,
                                            pk_bytes.as_slice(),
                                            Some(0),
                                        )?
                                        .is_some()
                                }
                            } else {
                                false
                            };
                            if !exists {
                                outer.resize(outer.len() + inner_width, Value::Null);
                                next_rows.push(outer);
                            }
                            continue;
                        }

                        let inner_row_opt: Option<Vec<Value>> = if let Some(og) = *outer_col_global
                            && *exact_on
                            && !*covering
                        {
                            if let Some(pk_bytes) = encode_raw_pk_zero_alloc(pk_type, &outer[og]) {
                                if let Some(roots) = fast_roots {
                                    store.pk_get_by_roots_projected(
                                        roots,
                                        &inner_bt.schema.columns,
                                        pk_bytes.as_slice(),
                                        inner_needed_mask,
                                    )?
                                } else {
                                    store.pk_get_projected(
                                        &inner_bt.table_name,
                                        pk_bytes.as_slice(),
                                        inner_needed_mask,
                                    )?
                                }
                            } else {
                                None
                            }
                        } else {
                            let bc = {
                                let mut sq = SubqueryExecCtx {
                                    store,
                                    outer: outer_ctx,
                                    ctes: active_ctes,
                                    depth,
                                    cache: &mut subq_cache,
                                    uncorrelated: &uncorrelated,
                                };
                                let ev = eval_expr_with_upsert(
                                    outer_expr,
                                    Some(on_scope.as_ref()),
                                    EvalSource::Row(&outer),
                                    None,
                                    ctx,
                                    params,
                                    "on clause",
                                    None,
                                    Some(&mut sq),
                                )?;
                                classify_bound_const(pk_type, &ev, outer_expr.span)?
                            };
                            match bc {
                                BoundConst::Exact(v) => {
                                    if let Ok(raw_pk) = encode_raw_pk_val(pk_type, &v) {
                                        if *covering {
                                            store
                                                .pk_range(
                                                    &inner_bt.table_name,
                                                    Some(&raw_pk),
                                                    true,
                                                    Some(&raw_pk),
                                                    true,
                                                    true,
                                                )?
                                                .into_iter()
                                                .next()
                                        } else if let Some(roots) = fast_roots {
                                            store.pk_get_by_roots_projected(
                                                roots,
                                                &inner_bt.schema.columns,
                                                &raw_pk,
                                                inner_needed_mask,
                                            )?
                                        } else {
                                            store.pk_get_projected(
                                                &inner_bt.table_name,
                                                &raw_pk,
                                                inner_needed_mask,
                                            )?
                                        }
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            }
                        };

                        if let Some(cand) = inner_row_opt {
                            let outer_len = outer.len();
                            outer.extend(cand);
                            let passed = if *exact_on {
                                true
                            } else if let Some(ref on_expr) = join_clause.on {
                                let mut sq = SubqueryExecCtx {
                                    store,
                                    outer: outer_ctx,
                                    ctes: active_ctes,
                                    depth,
                                    cache: &mut subq_cache,
                                    uncorrelated: &uncorrelated,
                                };
                                eval_bool_with_upsert(
                                    on_expr,
                                    Some(on_scope.as_ref()),
                                    EvalSource::Row(&outer),
                                    None,
                                    ctx,
                                    params,
                                    "on clause",
                                    None,
                                    Some(&mut sq),
                                )?
                                .is_true()
                            } else {
                                true
                            };
                            if passed {
                                if !is_anti_join {
                                    next_rows.push(outer);
                                }
                                continue;
                            }
                            outer.truncate(outer_len);
                        }
                        if join_clause.join_type == JoinType::Left {
                            outer.resize(outer.len() + inner_width, Value::Null);
                            next_rows.push(outer);
                        }
                    }
                    combined_rows = next_rows;
                    continue;
                }

                // Anti-join exact_on fast path for SecondaryRef: O(log N) secondary-index prefix
                // existence check (zero row decode, zero primary table fetch!).
                if is_anti_join
                    && let JoinAccessMethod::SecondaryRef {
                        idx_pos,
                        outer_col_global: Some(og),
                        exact_on: true,
                        ..
                    } = &step.method
                {
                    let lead_col = inner_bt.schema.indexes[*idx_pos].columns[0];
                    let lead_type = inner_bt.schema.columns[lead_col].col_type;
                    let fast_sec = store.resolve_fast_sec_lookup(&inner_bt.table_name, *idx_pos)?;
                    let mut prefix_buf = Vec::with_capacity(64);
                    let mut next_rows: Vec<Vec<Value>> = Vec::with_capacity(combined_rows.len());
                    let mut join_checks: usize = 0;

                    for mut outer in combined_rows {
                        join_checks = join_checks.wrapping_add(1);
                        if (join_checks & 0xFF) == 0 {
                            ctx.check_cancelled()?;
                        }
                        let exists =
                            if encode_sec_prefix_val(&mut prefix_buf, lead_type, &outer[*og]) {
                                if let Some(roots) = fast_sec {
                                    store.sec_prefix_exists_by_root(roots, &prefix_buf)?
                                } else {
                                    let end = next_prefix_key(&prefix_buf);
                                    !store
                                        .sec_range_projected(
                                            &inner_bt.table_name,
                                            *idx_pos,
                                            Some(&prefix_buf),
                                            true,
                                            end.as_deref(),
                                            false,
                                            true,
                                            Some(0),
                                            None,
                                            Some(1),
                                            false,
                                        )?
                                        .is_empty()
                                }
                            } else {
                                false
                            };
                        if !exists {
                            outer.resize(outer.len() + inner_width, Value::Null);
                            next_rows.push(outer);
                        }
                    }
                    combined_rows = next_rows;
                    continue;
                }

                // For nested-loop full scan, read the inner table ONCE and reuse across all outer rows!
                let inner_needed_mask = needed_cols_to_mask(&plan.needed[target_idx], inner_width);
                let cached_inner: Option<Vec<Vec<Value>>> =
                    if matches!(step.method, JoinAccessMethod::NestedLoopScan) {
                        Some(match &inner_bt.source {
                            BoundTableSource::UserTable => store.full_scan_projected(
                                &inner_bt.table_name,
                                inner_needed_mask,
                                None,
                                None,
                            )?,
                            BoundTableSource::VirtualTable => store
                                .get_virtual_table(&inner_bt.table_name)
                                .map(|t| t.rows.values().cloned().collect())
                                .unwrap_or_default(),
                            BoundTableSource::Derived { rows } => rows.clone(),
                            BoundTableSource::Cte { rows } => (**rows).clone(),
                        })
                    } else {
                        None
                    };

                let mut next_rows: Vec<Vec<Value>> = Vec::with_capacity(
                    join_early_limit.map_or(combined_rows.len(), |l| l.min(combined_rows.len())),
                );
                // Stage 7: periodic cancellation check across nested join iterations.
                let mut join_checks: usize = 0;
                for outer in &combined_rows {
                    join_checks = join_checks.wrapping_add(1);
                    if (join_checks & 0xFF) == 0 {
                        ctx.check_cancelled()?;
                    }
                    if let Some(lim) = join_early_limit
                        && next_rows.len() >= lim
                    {
                        break;
                    }
                    let candidates: Cow<'_, [Vec<Value>]> = match &step.method {
                        JoinAccessMethod::NestedLoopScan => {
                            Cow::Borrowed(cached_inner.as_deref().unwrap_or(&[]))
                        }
                        JoinAccessMethod::PrimaryEqRef { .. } => unreachable!(),
                        JoinAccessMethod::SecondaryRef {
                            idx_pos,
                            key_sources,
                            covering,
                            ..
                        } => {
                            let idx_def = &inner_bt.schema.indexes[*idx_pos];
                            let mut prefix = Vec::new();
                            let mut valid = true;
                            for (k_i, src) in key_sources.iter().enumerate() {
                                let col_idx = idx_def.columns[k_i];
                                let col_type = inner_bt.schema.columns[col_idx].col_type;
                                let val_opt = match src {
                                    JoinKeySource::ConstVal(v) => Some(v.clone()),
                                    JoinKeySource::OuterExpr(oe) => {
                                        let bc = {
                                            let mut sq = SubqueryExecCtx {
                                                store,
                                                outer: outer_ctx,
                                                ctes: active_ctes,
                                                depth,
                                                cache: &mut subq_cache,
                                                uncorrelated: &uncorrelated,
                                            };
                                            let ev = eval_expr_with_upsert(
                                                oe,
                                                Some(on_scope.as_ref()),
                                                EvalSource::Row(outer),
                                                None,
                                                ctx,
                                                params,
                                                "on clause",
                                                None,
                                                Some(&mut sq),
                                            )?;
                                            classify_bound_const(col_type, &ev, oe.span)?
                                        };
                                        match bc {
                                            BoundConst::Exact(v) => Some(v),
                                            _ => None,
                                        }
                                    }
                                };
                                match val_opt {
                                    Some(v)
                                        if encode_index_col(&mut prefix, col_type, &v).is_ok() => {}
                                    _ => {
                                        valid = false;
                                        break;
                                    }
                                }
                            }
                            let hits = if valid {
                                let end = next_prefix_key(&prefix);
                                store.sec_range_projected(
                                    &inner_bt.table_name,
                                    *idx_pos,
                                    Some(&prefix),
                                    true,
                                    end.as_deref(),
                                    false,
                                    *covering,
                                    inner_needed_mask,
                                    None,
                                    None,
                                    false,
                                )?
                            } else {
                                Vec::new()
                            };
                            Cow::Owned(hits)
                        }
                    };

                    let mut matched_any = false;
                    for cand in candidates.iter() {
                        // Stage 7:
                        join_checks = join_checks.wrapping_add(1);
                        if (join_checks & 0xFF) == 0 {
                            ctx.check_cancelled()?;
                        }
                        let mut joined = Vec::with_capacity(outer.len() + inner_width);
                        joined.extend_from_slice(outer);
                        joined.extend_from_slice(cand);
                        let matched = if let Some(ref on_expr) = join_clause.on {
                            let mut sq = SubqueryExecCtx {
                                store,
                                outer: outer_ctx,
                                ctes: active_ctes,
                                depth,
                                cache: &mut subq_cache,
                                uncorrelated: &uncorrelated,
                            };
                            eval_bool_with_upsert(
                                on_expr,
                                Some(on_scope.as_ref()),
                                EvalSource::Row(&joined),
                                None,
                                ctx,
                                params,
                                "on clause",
                                None,
                                Some(&mut sq),
                            )?
                            .is_true()
                        } else {
                            true
                        };
                        if matched {
                            matched_any = true;
                            if is_anti_join {
                                break;
                            }
                            next_rows.push(joined);
                        }
                    }
                    if !matched_any && join_clause.join_type == JoinType::Left {
                        let mut padded = Vec::with_capacity(outer.len() + inner_width);
                        padded.extend_from_slice(outer);
                        padded.resize(outer.len() + inner_width, Value::Null);
                        next_rows.push(padded);
                    }
                }
                combined_rows = next_rows;
            }
        }
    }

    // Apply remaining post-join WHERE conjuncts when joins were present.
    if !post_join_applied && !post_join_terms.is_empty() {
        let mut filtered = Vec::with_capacity(combined_rows.len());
        for (row_idx, row) in combined_rows.into_iter().enumerate() {
            // Stage 7:
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let mut keep = true;
            for term in &post_join_terms {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: outer_ctx,
                    ctes: active_ctes,
                    depth,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                if !eval_bool_with_upsert(
                    term,
                    Some(&plan.scope),
                    EvalSource::Row(&row),
                    None,
                    ctx,
                    params,
                    "where clause",
                    None,
                    Some(&mut sq),
                )?
                .is_true()
                {
                    keep = false;
                    break;
                }
            }
            if keep {
                filtered.push(row);
                if let Some(target) = exists_stop_limit
                    && filtered.len() >= target
                {
                    break;
                }
            }
        }
        combined_rows = filtered;
    }

    if let Some(target) = exists_stop_limit {
        let rows = if combined_rows.len() >= target {
            vec![vec![Value::Null; columns.len()]]
        } else {
            Vec::new()
        };
        return Ok(QueryRows {
            columns,
            untyped_nulls,
            rows,
        });
    }

    // 3. Grouping / Aggregation / HAVING / WINDOW / Projection / ORDER BY!
    // Fast single-pass streaming GROUP BY accumulator (avoids materializing per-group row lists).
    if plan.has_group_or_agg
        && !plan.has_window
        && exists_target_rows.is_none()
        && let Some(mut rows) = try_execute_streaming_group_by(
            stmt,
            &expanded,
            &plan.scope,
            &aliases,
            &combined_rows,
            ctx,
        )?
    {
        if let Some(lim) = stmt.limit {
            rows = rows.into_iter().skip(lim.offset).take(lim.count).collect();
        }
        return Ok(QueryRows {
            columns,
            untyped_nulls,
            rows,
        });
    }

    // Skip re-sorting when base scan or PK-ordered join already emitted rows in exact order.
    let already_ordered = (base_order_mode == BaseScanOrderMode::ExactOrder
        && !plan.has_group_or_agg
        && !plan.has_window)
        || join_early_limit.is_some()
        || streaming_join_ordered;

    // Fast zero-clone move projection when no grouping, no HAVING, no WINDOW, already ordered
    // (or no ORDER BY), and every SELECT item is a distinct direct column reference!
    if !plan.has_group_or_agg
        && !plan.has_window
        && stmt.having.is_none()
        && (already_ordered || stmt.order_by.is_empty())
        && let Some(proj_cols) = distinct_column_projection(&expanded)
    {
        let mut rows: Vec<Vec<Value>> = Vec::with_capacity(combined_rows.len());
        for (row_idx, mut row) in combined_rows.into_iter().enumerate() {
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let mut out = Vec::with_capacity(proj_cols.len());
            for &g_idx in &proj_cols {
                out.push(std::mem::replace(&mut row[g_idx], Value::Null));
            }
            rows.push(out);
        }
        if stmt.distinct {
            let mut seen: BTreeMap<Vec<GroupKey>, ()> = BTreeMap::new();
            let mut unique_rows = Vec::with_capacity(rows.len());
            for (row_idx, row) in rows.into_iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let key: Vec<GroupKey> = row.iter().cloned().map(GroupKey).collect();
                if let std::collections::btree_map::Entry::Vacant(e) = seen.entry(key) {
                    e.insert(());
                    unique_rows.push(row);
                }
            }
            rows = unique_rows;
        }
        if let Some(lim) = stmt.limit {
            rows = rows.into_iter().skip(lim.offset).take(lim.count).collect();
        }
        return Ok(QueryRows {
            columns,
            untyped_nulls,
            rows,
        });
    }

    // Fast zero-clone in-place sort + move projection when no grouping, no HAVING, no WINDOW,
    // no DISTINCT, every ORDER BY item resolves to a direct column/alias, and every SELECT item
    // is a distinct direct column reference!
    if !plan.has_group_or_agg
        && !plan.has_window
        && stmt.having.is_none()
        && !stmt.distinct
        && !already_ordered
        && !stmt.order_by.is_empty()
        && let Some(proj_cols) = distinct_column_projection(&expanded)
        && let Some(order_specs) = stmt
            .order_by
            .iter()
            .map(|ob| {
                resolve_col_or_alias_global(&ob.expr, &plan.scope, &aliases, "order clause")
                    .map(|col_idx| (col_idx, ob.direction))
            })
            .collect::<Option<Vec<(usize, SortDirection)>>>()
    {
        ctx.check_cancelled()?;
        if combined_rows.len() > 1 {
            combined_rows.sort_by(|a, b| {
                for &(col_idx, dir) in &order_specs {
                    let ord = sql_cmp_values(&a[col_idx], &b[col_idx]);
                    let directed = match dir {
                        SortDirection::Asc => ord,
                        SortDirection::Desc => ord.reverse(),
                    };
                    if directed != Ordering::Equal {
                        return directed;
                    }
                }
                Ordering::Equal
            });
        }
        let (start, end) = if let Some(lim) = stmt.limit {
            let s = lim.offset.min(combined_rows.len());
            let e = s.saturating_add(lim.count).min(combined_rows.len());
            (s, e)
        } else {
            (0, combined_rows.len())
        };
        let mut rows: Vec<Vec<Value>> = Vec::with_capacity(end - start);
        for (row_idx, row) in combined_rows[start..end].iter_mut().enumerate() {
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let mut out = Vec::with_capacity(proj_cols.len());
            for &g_idx in &proj_cols {
                out.push(std::mem::replace(&mut row[g_idx], Value::Null));
            }
            rows.push(out);
        }
        return Ok(QueryRows {
            columns,
            untyped_nulls,
            rows,
        });
    }

    let mut rows_with_keys: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();

    if plan.has_group_or_agg {
        let groups: Vec<Vec<Vec<Value>>> = if stmt.group_by.is_empty() {
            // Ungrouped aggregate ALWAYS yields exactly 1 group (even on 0 input rows!).
            vec![combined_rows]
        } else {
            let mut map: BTreeMap<Vec<GroupKey>, Vec<Vec<Value>>> = BTreeMap::new();
            for (row_idx, row) in combined_rows.into_iter().enumerate() {
                // Stage 7:
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let mut gkey = Vec::with_capacity(stmt.group_by.len());
                for gexpr in &stmt.group_by {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: outer_ctx,
                        ctes: active_ctes,
                        depth,
                        cache: &mut subq_cache,
                        uncorrelated: &uncorrelated,
                    };
                    let gv = eval_projected_with_subq(
                        gexpr,
                        Some(&plan.scope),
                        EvalSource::Row(&row),
                        Some(&aliases),
                        ctx,
                        params,
                        "group statement",
                        Some(&mut sq),
                    )?;
                    gkey.push(GroupKey(gv));
                }
                map.entry(gkey).or_default().push(row);
            }
            map.into_values().collect()
        };

        if let Some(target) = exists_target_rows
            && !plan.has_window
        {
            let mut surviving = 0usize;
            for (grp_idx, group_rows) in groups.iter().enumerate() {
                if (grp_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let src = EvalSource::Group(group_rows);
                if let Some(ref h) = stmt.having {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: outer_ctx,
                        ctes: active_ctes,
                        depth,
                        cache: &mut subq_cache,
                        uncorrelated: &uncorrelated,
                    };
                    if !eval_bool_with_upsert(
                        h,
                        Some(&plan.scope),
                        src,
                        Some(&aliases),
                        ctx,
                        params,
                        "having clause",
                        None,
                        Some(&mut sq),
                    )?
                    .is_true()
                    {
                        continue;
                    }
                }
                surviving += 1;
                if surviving >= target {
                    let col_len = columns.len();
                    return Ok(QueryRows {
                        columns,
                        untyped_nulls,
                        rows: vec![vec![Value::Null; col_len]],
                    });
                }
            }
            return Ok(QueryRows {
                columns,
                untyped_nulls,
                rows: Vec::new(),
            });
        }

        let surviving_groups: Vec<Vec<Vec<Value>>> = if let Some(ref h) = stmt.having {
            let mut kept = Vec::with_capacity(groups.len());
            for (grp_idx, group_rows) in groups.into_iter().enumerate() {
                if (grp_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let src = EvalSource::Group(&group_rows);
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: outer_ctx,
                    ctes: active_ctes,
                    depth,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                if eval_bool_with_upsert(
                    h,
                    Some(&plan.scope),
                    src,
                    Some(&aliases),
                    ctx,
                    params,
                    "having clause",
                    None,
                    Some(&mut sq),
                )?
                .is_true()
                {
                    kept.push(group_rows);
                }
            }
            kept
        } else {
            groups
        };

        let win_results = if plan.has_window {
            let sources: Vec<BaseEvalSource<'_>> = surviving_groups
                .iter()
                .map(|g| BaseEvalSource::Group(g.as_slice()))
                .collect();
            Some(evaluate_windows(
                &expanded,
                &stmt.order_by,
                &sources,
                Some(&plan.scope),
                Some(&aliases),
                store,
                outer_ctx,
                active_ctes,
                depth,
                &mut subq_cache,
                &uncorrelated,
                ctx,
                params,
            )?)
        } else {
            None
        };

        rows_with_keys.reserve(surviving_groups.len());
        for (grp_idx, group_rows) in surviving_groups.iter().enumerate() {
            // Stage 7:
            if (grp_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let src = if let Some(ref wr) = win_results {
                EvalSource::Windowed {
                    base: BaseEvalSource::Group(group_rows.as_slice()),
                    window: WindowLookup {
                        results: wr,
                        row_idx: grp_idx,
                    },
                }
            } else {
                EvalSource::Group(group_rows.as_slice())
            };

            let proj = {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: outer_ctx,
                    ctes: active_ctes,
                    depth,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_expanded_row(&expanded, &plan.scope, src, ctx, params, Some(&mut sq))?
            };
            let sort_keys = {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: outer_ctx,
                    ctes: active_ctes,
                    depth,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_order_keys(stmt, &plan.scope, src, &aliases, ctx, params, Some(&mut sq))?
            };
            rows_with_keys.push((proj, sort_keys));
        }
    } else {
        if let Some(target) = exists_target_rows
            && !plan.has_window
        {
            let mut surviving = 0usize;
            for (row_idx, row) in combined_rows.iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let src = EvalSource::Row(row);
                if let Some(ref h) = stmt.having {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: outer_ctx,
                        ctes: active_ctes,
                        depth,
                        cache: &mut subq_cache,
                        uncorrelated: &uncorrelated,
                    };
                    if !eval_bool_with_upsert(
                        h,
                        Some(&plan.scope),
                        src,
                        Some(&aliases),
                        ctx,
                        params,
                        "having clause",
                        None,
                        Some(&mut sq),
                    )?
                    .is_true()
                    {
                        continue;
                    }
                }
                surviving += 1;
                if surviving >= target {
                    let col_len = columns.len();
                    return Ok(QueryRows {
                        columns,
                        untyped_nulls,
                        rows: vec![vec![Value::Null; col_len]],
                    });
                }
            }
            return Ok(QueryRows {
                columns,
                untyped_nulls,
                rows: Vec::new(),
            });
        }

        let surviving_rows: Vec<Vec<Value>> = if let Some(ref h) = stmt.having {
            let mut kept = Vec::with_capacity(combined_rows.len());
            for (row_idx, row) in combined_rows.into_iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let src = EvalSource::Row(&row);
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: outer_ctx,
                    ctes: active_ctes,
                    depth,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                if eval_bool_with_upsert(
                    h,
                    Some(&plan.scope),
                    src,
                    Some(&aliases),
                    ctx,
                    params,
                    "having clause",
                    None,
                    Some(&mut sq),
                )?
                .is_true()
                {
                    kept.push(row);
                }
            }
            kept
        } else {
            combined_rows
        };

        let win_results = if plan.has_window {
            let sources: Vec<BaseEvalSource<'_>> = surviving_rows
                .iter()
                .map(|r| BaseEvalSource::Row(r.as_slice()))
                .collect();
            Some(evaluate_windows(
                &expanded,
                &stmt.order_by,
                &sources,
                Some(&plan.scope),
                Some(&aliases),
                store,
                outer_ctx,
                active_ctes,
                depth,
                &mut subq_cache,
                &uncorrelated,
                ctx,
                params,
            )?)
        } else {
            None
        };

        let need_sort_keys = !already_ordered && !stmt.order_by.is_empty();
        rows_with_keys.reserve(surviving_rows.len());
        for (row_idx, row) in surviving_rows.iter().enumerate() {
            // Stage 7:
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let src = if let Some(ref wr) = win_results {
                EvalSource::Windowed {
                    base: BaseEvalSource::Row(row.as_slice()),
                    window: WindowLookup {
                        results: wr,
                        row_idx,
                    },
                }
            } else {
                EvalSource::Row(row.as_slice())
            };
            let proj = {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: outer_ctx,
                    ctes: active_ctes,
                    depth,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_expanded_row(&expanded, &plan.scope, src, ctx, params, Some(&mut sq))?
            };
            let sort_keys = if need_sort_keys {
                let mut sq = SubqueryExecCtx {
                    store,
                    outer: outer_ctx,
                    ctes: active_ctes,
                    depth,
                    cache: &mut subq_cache,
                    uncorrelated: &uncorrelated,
                };
                eval_order_keys(stmt, &plan.scope, src, &aliases, ctx, params, Some(&mut sq))?
            } else {
                Vec::new()
            };
            rows_with_keys.push((proj, sort_keys));
        }
    }

    // 4. ORDER BY (MySQL NULL ordering: NULL sorts FIRST in ASC, LAST in DESC!).
    if !already_ordered && !stmt.order_by.is_empty() && rows_with_keys.len() > 1 {
        let dirs: Vec<SortDirection> = stmt.order_by.iter().map(|o| o.direction).collect();
        rows_with_keys.sort_by(|a, b| {
            for ((va, vb), &dir) in a.1.iter().zip(b.1.iter()).zip(dirs.iter()) {
                let ord = sql_cmp_values(va, vb);
                let directed = match dir {
                    SortDirection::Asc => ord,
                    SortDirection::Desc => ord.reverse(),
                };
                if directed != Ordering::Equal {
                    return directed;
                }
            }
            Ordering::Equal
        });
    }

    let mut rows: Vec<Vec<Value>> = rows_with_keys.into_iter().map(|(r, _)| r).collect();

    // 5. DISTINCT (preserving sorted order).
    if stmt.distinct {
        let mut seen: BTreeMap<Vec<GroupKey>, ()> = BTreeMap::new();
        let mut unique_rows = Vec::with_capacity(rows.len());
        for (row_idx, row) in rows.into_iter().enumerate() {
            // Stage 7:
            if (row_idx & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            let key: Vec<GroupKey> = row.iter().cloned().map(GroupKey).collect();
            if let std::collections::btree_map::Entry::Vacant(e) = seen.entry(key) {
                e.insert(());
                unique_rows.push(row);
            }
        }
        rows = unique_rows;
    }

    // 6. LIMIT / OFFSET.
    if let Some(lim) = stmt.limit {
        rows = rows.into_iter().skip(lim.offset).take(lim.count).collect();
    }

    Ok(QueryRows {
        columns,
        untyped_nulls,
        rows,
    })
}

fn collect_window_exprs<'a>(
    expr: &'a Expr<'a>,
    use_aliases: bool,
    seen: &mut HashSet<usize>,
    out: &mut Vec<(&'a Expr<'a>, bool)>,
) {
    match &expr.kind {
        ExprKind::Window { .. } => {
            if seen.insert(expr_ptr_key(expr)) {
                out.push((expr, use_aliases));
            }
        }
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. }
        | ExprKind::Aggregate { .. }
        | ExprKind::GroupConcat { .. } => {}
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::InSubquery { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. } => {
            collect_window_exprs(e, use_aliases, seen, out);
        }
        ExprKind::Binary { left, right, .. } => {
            collect_window_exprs(left, use_aliases, seen, out);
            collect_window_exprs(right, use_aliases, seen, out);
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            collect_window_exprs(base, use_aliases, seen, out);
            collect_window_exprs(amount, use_aliases, seen, out);
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            collect_window_exprs(expr, use_aliases, seen, out);
            collect_window_exprs(low, use_aliases, seen, out);
            collect_window_exprs(high, use_aliases, seen, out);
        }
        ExprKind::InList { expr, list, .. } => {
            collect_window_exprs(expr, use_aliases, seen, out);
            for item in list {
                collect_window_exprs(item, use_aliases, seen, out);
            }
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            collect_window_exprs(expr, use_aliases, seen, out);
            collect_window_exprs(pattern, use_aliases, seen, out);
            if let Some(esc) = escape {
                collect_window_exprs(esc, use_aliases, seen, out);
            }
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            collect_window_exprs(expr, use_aliases, seen, out);
            collect_window_exprs(pattern, use_aliases, seen, out);
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_window_exprs(op, use_aliases, seen, out);
            }
            for (c, r) in when_clauses {
                collect_window_exprs(c, use_aliases, seen, out);
                collect_window_exprs(r, use_aliases, seen, out);
            }
            if let Some(el) = else_expr {
                collect_window_exprs(el, use_aliases, seen, out);
            }
        }
        ExprKind::FuncCall { args, .. } => {
            for a in args {
                collect_window_exprs(a, use_aliases, seen, out);
            }
        }
    }
}

#[inline]
fn order_keys_equal(a: &[Value], b: &[Value]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| sql_cmp_values(x, y) == Ordering::Equal)
}

fn window_frame_bounds(
    frame: WindowFrame,
    i: usize,
    len: usize,
    peer_lo: &[usize],
    peer_hi: &[usize],
) -> Option<(usize, usize)> {
    if len == 0 {
        return None;
    }
    match frame.unit {
        WindowFrameUnit::Rows => {
            let lo = match frame.start {
                WindowFrameBound::UnboundedPreceding => 0,
                WindowFrameBound::Preceding(n) => i.saturating_sub(n),
                WindowFrameBound::CurrentRow => i,
                WindowFrameBound::Following(n) => i.saturating_add(n),
                WindowFrameBound::UnboundedFollowing => len,
            };
            let hi = match frame.end {
                WindowFrameBound::UnboundedPreceding => return None,
                WindowFrameBound::Preceding(n) => {
                    if i >= n {
                        i - n
                    } else {
                        return None;
                    }
                }
                WindowFrameBound::CurrentRow => i,
                WindowFrameBound::Following(n) => i.saturating_add(n).min(len - 1),
                WindowFrameBound::UnboundedFollowing => len - 1,
            };
            if lo >= len || lo > hi {
                None
            } else {
                Some((lo, hi))
            }
        }
        WindowFrameUnit::Range => {
            let lo = match frame.start {
                WindowFrameBound::UnboundedPreceding => 0,
                WindowFrameBound::CurrentRow => peer_lo[i],
                WindowFrameBound::UnboundedFollowing => len,
                WindowFrameBound::Preceding(_) | WindowFrameBound::Following(_) => peer_lo[i],
            };
            let hi = match frame.end {
                WindowFrameBound::UnboundedPreceding => return None,
                WindowFrameBound::CurrentRow => peer_hi[i],
                WindowFrameBound::UnboundedFollowing => len - 1,
                WindowFrameBound::Preceding(_) | WindowFrameBound::Following(_) => peer_hi[i],
            };
            if lo >= len || lo > hi {
                None
            } else {
                Some((lo, hi))
            }
        }
    }
}

/// Monotonic two-stack sliding-window aggregate queue (SWAG) supporting any associative binary
/// combine operation without subtraction. Each element in a partition of length `P` is pushed at
/// most once, moved from `in_stack` to `out_stack` at most once, and popped at most once (`O(P)`).
struct SlidingWindowAgg<T> {
    out_stack: Vec<T>,
    in_stack: Vec<(T, T)>,
    win_lo: usize,
    win_hi: usize,
}

impl<T: Clone> SlidingWindowAgg<T> {
    fn new() -> Self {
        Self {
            out_stack: Vec::new(),
            in_stack: Vec::new(),
            win_lo: 0,
            win_hi: 0,
        }
    }

    fn clear_at(&mut self, pos: usize) {
        self.out_stack.clear();
        self.in_stack.clear();
        self.win_lo = pos;
        self.win_hi = pos;
    }

    fn push(&mut self, elem: T, combine: &impl Fn(&T, &T) -> T) {
        let agg = match self.in_stack.last() {
            Some((_, prev_agg)) => combine(prev_agg, &elem),
            None => elem.clone(),
        };
        self.in_stack.push((elem, agg));
        self.win_hi += 1;
    }

    fn pop_front(&mut self, combine: &impl Fn(&T, &T) -> T) {
        debug_assert!(self.win_lo < self.win_hi);
        if self.out_stack.is_empty() {
            while let Some((elem, _)) = self.in_stack.pop() {
                if self.in_stack.is_empty() {
                    self.win_lo += 1;
                    return;
                }
                let agg = match self.out_stack.last() {
                    Some(suffix_agg) => combine(&elem, suffix_agg),
                    None => elem,
                };
                self.out_stack.push(agg);
            }
            unreachable!("SlidingWindowAgg::pop_front called on empty window");
        }
        self.out_stack.pop();
        self.win_lo += 1;
    }

    fn query(&self, combine: &impl Fn(&T, &T) -> T) -> Option<T> {
        match (self.out_stack.last(), self.in_stack.last()) {
            (Some(left), Some((_, right))) => Some(combine(left, right)),
            (Some(left), None) => Some(left.clone()),
            (None, Some((_, right))) => Some(right.clone()),
            (None, None) => None,
        }
    }
}

#[derive(Clone, Copy)]
struct SumWindowState {
    acc: Option<SumAcc>,
    count: u64,
}

impl SumWindowState {
    fn from_eval(val: &EvalValue<'_>, func_name: &str, span: Span) -> Result<Self, SqlError> {
        let (acc, count) = SumAcc::from_eval(val, func_name, span)?;
        Ok(Self {
            acc: Some(acc),
            count,
        })
    }

    fn combine(lhs: &Self, rhs: &Self) -> Self {
        Self {
            acc: lhs
                .acc
                .and_then(|a| rhs.acc.and_then(|b| a.combine_checked(b))),
            count: lhs.count + rhs.count,
        }
    }
}

/// Returns `true` iff summing any slice of `part_evals` is provably associative and
/// overflow-free in every grouping order (pure `i64`-backed integers in `i128`, or fixed-point
/// decimals / int+decimal mixes whose rescaled `sum(|m_i|)` fits within `i128::MAX`).
/// Floating-point inputs (non-associative IEEE-754) and huge decimals that could overflow
/// return `false` so sliding windows evaluate strictly left-to-right.
fn sliding_sum_is_associative(part_evals: &[EvalValue<'_>]) -> bool {
    let mut has_dec = false;
    let mut max_scale: u8 = 0;
    for ev in part_evals {
        match ev {
            EvalValue::Null | EvalValue::Bool(_) => {}
            EvalValue::Int(v) if i64::try_from(*v).is_ok() => {}
            EvalValue::Decimal(d) => {
                if d.scale() > 38 {
                    return false;
                }
                has_dec = true;
                max_scale = max_scale.max(d.scale());
            }
            _ => return false,
        }
    }
    if !has_dec {
        return (part_evals.len() as u128)
            .checked_mul(i64::MAX as u128)
            .is_some_and(|bound| bound <= i128::MAX as u128);
    }
    let int_factor = pow10_i128(max_scale) as u128;
    let mut abs_sum: u128 = 0;
    for ev in part_evals {
        let scaled_abs: u128 = match ev {
            EvalValue::Null => 0,
            EvalValue::Bool(b) => {
                if *b {
                    int_factor
                } else {
                    0
                }
            }
            EvalValue::Int(v) => {
                let Some(m) = v.unsigned_abs().checked_mul(int_factor) else {
                    return false;
                };
                m
            }
            EvalValue::Decimal(d) => {
                let factor = pow10_i128(max_scale - d.scale()) as u128;
                let Some(m) = d.unscaled().unsigned_abs().checked_mul(factor) else {
                    return false;
                };
                m
            }
            _ => return false,
        };
        let Some(next) = abs_sum.checked_add(scaled_abs) else {
            return false;
        };
        if next > i128::MAX as u128 {
            return false;
        }
        abs_sum = next;
    }
    true
}

/// Returns `true` iff `sql_cmp_values` forms a strict transitive weak order over all non-NULL
/// values in `part_vals` (no mixed `Float` + `Decimal`, where `Decimal::to_f64` can tie two
/// unequal decimals to the same double).
fn sliding_minmax_is_associative(part_vals: &[Value]) -> bool {
    let mut has_float = false;
    let mut has_decimal = false;
    for v in part_vals {
        match v {
            Value::Float(_) => has_float = true,
            Value::Decimal(_) => has_decimal = true,
            _ => {}
        }
        if has_float && has_decimal {
            return false;
        }
    }
    true
}

#[inline]
fn combine_minmax_idx(
    left: &Option<usize>,
    right: &Option<usize>,
    vals: &[Value],
    is_max: bool,
) -> Option<usize> {
    match (*left, *right) {
        (None, r) => r,
        (l, None) => l,
        (Some(li), Some(ri)) => {
            let ord = sql_cmp_values(&vals[ri], &vals[li]);
            let better = if is_max {
                ord == Ordering::Greater
            } else {
                ord == Ordering::Less
            };
            if better { Some(ri) } else { Some(li) }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_windows<'a>(
    expanded: &[ExpandedSelectItem<'a>],
    order_by: &'a [OrderByItem<'a>],
    sources: &[BaseEvalSource<'_>],
    scope: Option<&QueryScope>,
    aliases: Option<&AliasMap<'a>>,
    store: &mut QueryStore<'_>,
    outer_ctx: Option<&OuterCtx<'_>>,
    active_ctes: Option<&CteScope>,
    depth: usize,
    subq_cache: &mut HashMap<(usize, usize), CachedSubquery>,
    uncorrelated: &HashSet<(usize, usize)>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<WindowResults, SqlError> {
    let mut seen_ptrs: HashSet<usize> = HashSet::new();
    let mut win_exprs: Vec<(&'a Expr<'a>, bool)> = Vec::new();
    for item in expanded {
        if let ExpandedSelectKind::Expr(e) = item.kind {
            collect_window_exprs(e, false, &mut seen_ptrs, &mut win_exprs);
        }
    }
    for ob in order_by {
        collect_window_exprs(&ob.expr, true, &mut seen_ptrs, &mut win_exprs);
    }

    let n = sources.len();
    let mut values: HashMap<usize, Vec<Value>> = HashMap::with_capacity(win_exprs.len());

    for (win_expr, use_aliases) in win_exprs {
        ctx.check_cancelled()?;
        let ExprKind::Window { func, args, over } = &win_expr.kind else {
            unreachable!();
        };
        let mut out_vals = vec![Value::Null; n];
        if n == 0 {
            values.insert(expr_ptr_key(win_expr), out_vals);
            continue;
        }

        let win_aliases = if use_aliases { aliases } else { None };
        let eval_ctx_name = if use_aliases {
            "order clause"
        } else {
            "field list"
        };

        // 1. Partition row/group indices 0..N by `PARTITION BY` (preserving insertion order,
        //    with NULLs comparing equal via `GroupKey`).
        let mut partitions: Vec<Vec<usize>> = Vec::new();
        if over.partition_by.is_empty() {
            partitions.push((0..n).collect());
        } else {
            let mut part_map: BTreeMap<Vec<GroupKey>, usize> = BTreeMap::new();
            for (row_idx, &src_base) in sources.iter().enumerate() {
                if (row_idx & 0xFF) == 0 {
                    ctx.check_cancelled()?;
                }
                let mut pkey = Vec::with_capacity(over.partition_by.len());
                for pexpr in &over.partition_by {
                    let mut sq = SubqueryExecCtx {
                        store,
                        outer: outer_ctx,
                        ctes: active_ctes,
                        depth,
                        cache: subq_cache,
                        uncorrelated,
                    };
                    let pv = eval_projected_with_subq(
                        pexpr,
                        scope,
                        src_base.into_eval_source(),
                        win_aliases,
                        ctx,
                        params,
                        eval_ctx_name,
                        Some(&mut sq),
                    )?;
                    pkey.push(GroupKey(pv));
                }
                if let Some(&p_idx) = part_map.get(&pkey) {
                    partitions[p_idx].push(row_idx);
                } else {
                    let p_idx = partitions.len();
                    part_map.insert(pkey, p_idx);
                    partitions.push(vec![row_idx]);
                }
            }
        }

        let dirs: Vec<SortDirection> = over.order_by.iter().map(|o| o.direction).collect();

        // 2. Sort each partition stably by `ORDER BY` and evaluate the window function.
        for part in partitions {
            ctx.check_cancelled()?;
            let len = part.len();
            let mut items: Vec<(usize, Vec<Value>)> = Vec::with_capacity(len);
            if over.order_by.is_empty() {
                for row_idx in part {
                    items.push((row_idx, Vec::new()));
                }
            } else {
                for (p_i, row_idx) in part.into_iter().enumerate() {
                    if (p_i & 0xFF) == 0 {
                        ctx.check_cancelled()?;
                    }
                    let mut keys = Vec::with_capacity(over.order_by.len());
                    for ob in &over.order_by {
                        let mut sq = SubqueryExecCtx {
                            store,
                            outer: outer_ctx,
                            ctes: active_ctes,
                            depth,
                            cache: subq_cache,
                            uncorrelated,
                        };
                        let kv = eval_projected_with_subq(
                            &ob.expr,
                            scope,
                            sources[row_idx].into_eval_source(),
                            win_aliases,
                            ctx,
                            params,
                            eval_ctx_name,
                            Some(&mut sq),
                        )?;
                        keys.push(kv);
                    }
                    items.push((row_idx, keys));
                }
                if items.len() > 1 {
                    items.sort_by(|a, b| {
                        for ((va, vb), &dir) in a.1.iter().zip(b.1.iter()).zip(dirs.iter()) {
                            let ord = sql_cmp_values(va, vb);
                            let directed = match dir {
                                SortDirection::Asc => ord,
                                SortDirection::Desc => ord.reverse(),
                            };
                            if directed != Ordering::Equal {
                                return directed;
                            }
                        }
                        Ordering::Equal
                    });
                }
            }

            match func {
                WindowFunc::RowNumber => {
                    for (i, &(row_idx, _)) in items.iter().enumerate() {
                        out_vals[row_idx] = Value::BigInt((i + 1) as i64);
                    }
                }
                WindowFunc::Rank => {
                    let mut cur_rank: i64 = 1;
                    for i in 0..len {
                        if i > 0 && !order_keys_equal(&items[i - 1].1, &items[i].1) {
                            cur_rank = (i + 1) as i64;
                        }
                        out_vals[items[i].0] = Value::BigInt(cur_rank);
                    }
                }
                WindowFunc::DenseRank => {
                    let mut cur_rank: i64 = 1;
                    for i in 0..len {
                        if i > 0 && !order_keys_equal(&items[i - 1].1, &items[i].1) {
                            cur_rank += 1;
                        }
                        out_vals[items[i].0] = Value::BigInt(cur_rank);
                    }
                }
                WindowFunc::Lag | WindowFunc::Lead => {
                    for i in 0..len {
                        if (i & 0xFF) == 0 {
                            ctx.check_cancelled()?;
                        }
                        let cur_row_idx = items[i].0;
                        let offset: usize = if let Some(off_expr) = args.get(1) {
                            let ev = {
                                let mut sq = SubqueryExecCtx {
                                    store,
                                    outer: outer_ctx,
                                    ctes: active_ctes,
                                    depth,
                                    cache: subq_cache,
                                    uncorrelated,
                                };
                                eval_expr_with_upsert(
                                    off_expr,
                                    scope,
                                    sources[cur_row_idx].into_eval_source(),
                                    win_aliases,
                                    ctx,
                                    params,
                                    eval_ctx_name,
                                    None,
                                    Some(&mut sq),
                                )?
                            };
                            if matches!(ev, EvalValue::Null) {
                                out_vals[cur_row_idx] = Value::Null;
                                continue;
                            }
                            let n_off = eval_to_int_arg(&ev, off_expr.span)?;
                            if n_off < 0 {
                                return Err(SqlError::syntax(
                                    "LAG/LEAD offset must be non-negative",
                                    Some(off_expr.span),
                                ));
                            }
                            usize::try_from(n_off).unwrap_or(usize::MAX)
                        } else {
                            1
                        };
                        let target = match func {
                            WindowFunc::Lag => i.checked_sub(offset),
                            WindowFunc::Lead => i.checked_add(offset).filter(|&t| t < len),
                            _ => unreachable!(),
                        };
                        let val = if let Some(t) = target {
                            let target_row_idx = items[t].0;
                            let mut sq = SubqueryExecCtx {
                                store,
                                outer: outer_ctx,
                                ctes: active_ctes,
                                depth,
                                cache: subq_cache,
                                uncorrelated,
                            };
                            eval_projected_with_subq(
                                &args[0],
                                scope,
                                sources[target_row_idx].into_eval_source(),
                                win_aliases,
                                ctx,
                                params,
                                eval_ctx_name,
                                Some(&mut sq),
                            )?
                        } else if let Some(def_expr) = args.get(2) {
                            let mut sq = SubqueryExecCtx {
                                store,
                                outer: outer_ctx,
                                ctes: active_ctes,
                                depth,
                                cache: subq_cache,
                                uncorrelated,
                            };
                            eval_projected_with_subq(
                                def_expr,
                                scope,
                                sources[cur_row_idx].into_eval_source(),
                                win_aliases,
                                ctx,
                                params,
                                eval_ctx_name,
                                Some(&mut sq),
                            )?
                        } else {
                            Value::Null
                        };
                        out_vals[cur_row_idx] = val;
                    }
                }
                WindowFunc::FirstValue
                | WindowFunc::LastValue
                | WindowFunc::CountStar
                | WindowFunc::Count
                | WindowFunc::Sum
                | WindowFunc::Avg
                | WindowFunc::Min
                | WindowFunc::Max => {
                    let effective_frame = over.frame.unwrap_or(if over.order_by.is_empty() {
                        WindowFrame {
                            unit: WindowFrameUnit::Range,
                            start: WindowFrameBound::UnboundedPreceding,
                            end: WindowFrameBound::UnboundedFollowing,
                        }
                    } else {
                        WindowFrame {
                            unit: WindowFrameUnit::Range,
                            start: WindowFrameBound::UnboundedPreceding,
                            end: WindowFrameBound::CurrentRow,
                        }
                    });

                    let mut peer_lo = vec![0usize; len];
                    let mut peer_hi = vec![len.saturating_sub(1); len];
                    if !over.order_by.is_empty() && len > 0 {
                        let mut start = 0usize;
                        while start < len {
                            let mut end = start;
                            while end + 1 < len
                                && order_keys_equal(&items[start].1, &items[end + 1].1)
                            {
                                end += 1;
                            }
                            for k in start..=end {
                                peer_lo[k] = start;
                                peer_hi[k] = end;
                            }
                            start = end + 1;
                        }
                    }

                    let is_full_partition = effective_frame.start
                        == WindowFrameBound::UnboundedPreceding
                        && effective_frame.end == WindowFrameBound::UnboundedFollowing;
                    let is_prefix_frame =
                        effective_frame.start == WindowFrameBound::UnboundedPreceding;

                    match func {
                        WindowFunc::CountStar => {
                            for i in 0..len {
                                if (i & 0xFF) == 0 {
                                    ctx.check_cancelled()?;
                                }
                                let cnt = window_frame_bounds(
                                    effective_frame,
                                    i,
                                    len,
                                    &peer_lo,
                                    &peer_hi,
                                )
                                .map_or(0i64, |(lo, hi)| (hi - lo + 1) as i64);
                                out_vals[items[i].0] = Value::BigInt(cnt);
                            }
                        }
                        WindowFunc::FirstValue
                        | WindowFunc::LastValue
                        | WindowFunc::Count
                        | WindowFunc::Min
                        | WindowFunc::Max => {
                            let mut part_vals = Vec::with_capacity(len);
                            for (j, &(row_idx, _)) in items.iter().enumerate() {
                                if (j & 0xFF) == 0 {
                                    ctx.check_cancelled()?;
                                }
                                let mut sq = SubqueryExecCtx {
                                    store,
                                    outer: outer_ctx,
                                    ctes: active_ctes,
                                    depth,
                                    cache: subq_cache,
                                    uncorrelated,
                                };
                                part_vals.push(eval_projected_with_subq(
                                    &args[0],
                                    scope,
                                    sources[row_idx].into_eval_source(),
                                    win_aliases,
                                    ctx,
                                    params,
                                    eval_ctx_name,
                                    Some(&mut sq),
                                )?);
                            }
                            match func {
                                WindowFunc::FirstValue => {
                                    for i in 0..len {
                                        if (i & 0xFF) == 0 {
                                            ctx.check_cancelled()?;
                                        }
                                        out_vals[items[i].0] = window_frame_bounds(
                                            effective_frame,
                                            i,
                                            len,
                                            &peer_lo,
                                            &peer_hi,
                                        )
                                        .map_or(Value::Null, |(lo, _)| part_vals[lo].clone());
                                    }
                                }
                                WindowFunc::LastValue => {
                                    for i in 0..len {
                                        if (i & 0xFF) == 0 {
                                            ctx.check_cancelled()?;
                                        }
                                        out_vals[items[i].0] = window_frame_bounds(
                                            effective_frame,
                                            i,
                                            len,
                                            &peer_lo,
                                            &peer_hi,
                                        )
                                        .map_or(Value::Null, |(_, hi)| part_vals[hi].clone());
                                    }
                                }
                                WindowFunc::Count => {
                                    let mut prefix_non_null = Vec::with_capacity(len + 1);
                                    prefix_non_null.push(0i64);
                                    let mut non_null_acc = 0i64;
                                    for v in &part_vals {
                                        if !matches!(v, Value::Null) {
                                            non_null_acc += 1;
                                        }
                                        prefix_non_null.push(non_null_acc);
                                    }
                                    for i in 0..len {
                                        if (i & 0xFF) == 0 {
                                            ctx.check_cancelled()?;
                                        }
                                        let cnt = window_frame_bounds(
                                            effective_frame,
                                            i,
                                            len,
                                            &peer_lo,
                                            &peer_hi,
                                        )
                                        .map_or(
                                            0i64,
                                            |(lo, hi)| {
                                                prefix_non_null[hi + 1] - prefix_non_null[lo]
                                            },
                                        );
                                        out_vals[items[i].0] = Value::BigInt(cnt);
                                    }
                                }
                                WindowFunc::Min | WindowFunc::Max => {
                                    let is_max = matches!(func, WindowFunc::Max);
                                    if is_full_partition && len > 0 {
                                        let mut best: Option<usize> = None;
                                        for (k, v) in part_vals.iter().enumerate() {
                                            if (k & 0xFF) == 0 {
                                                ctx.check_cancelled()?;
                                            }
                                            if !matches!(v, Value::Null) {
                                                best = combine_minmax_idx(
                                                    &best,
                                                    &Some(k),
                                                    &part_vals,
                                                    is_max,
                                                );
                                            }
                                        }
                                        let val =
                                            best.map_or(Value::Null, |idx| part_vals[idx].clone());
                                        for &(row_idx, _) in &items {
                                            out_vals[row_idx] = val.clone();
                                        }
                                    } else if is_prefix_frame {
                                        let mut best: Option<usize> = None;
                                        let mut next_idx = 0usize;
                                        for i in 0..len {
                                            if (i & 0xFF) == 0 {
                                                ctx.check_cancelled()?;
                                            }
                                            if let Some((lo, hi)) = window_frame_bounds(
                                                effective_frame,
                                                i,
                                                len,
                                                &peer_lo,
                                                &peer_hi,
                                            ) {
                                                debug_assert_eq!(lo, 0);
                                                while next_idx <= hi {
                                                    if (next_idx & 0xFF) == 0 {
                                                        ctx.check_cancelled()?;
                                                    }
                                                    if !matches!(part_vals[next_idx], Value::Null) {
                                                        best = combine_minmax_idx(
                                                            &best,
                                                            &Some(next_idx),
                                                            &part_vals,
                                                            is_max,
                                                        );
                                                    }
                                                    next_idx += 1;
                                                }
                                                out_vals[items[i].0] = best
                                                    .map_or(Value::Null, |idx| {
                                                        part_vals[idx].clone()
                                                    });
                                            } else {
                                                out_vals[items[i].0] = Value::Null;
                                            }
                                        }
                                    } else if sliding_minmax_is_associative(&part_vals) {
                                        let combine = |l: &Option<usize>, r: &Option<usize>| {
                                            combine_minmax_idx(l, r, &part_vals, is_max)
                                        };
                                        let mut swag: SlidingWindowAgg<Option<usize>> =
                                            SlidingWindowAgg::new();
                                        let mut prev_bounds: Option<(usize, usize)> = None;
                                        let mut prev_best: Option<usize> = None;
                                        for i in 0..len {
                                            if (i & 0xFF) == 0 {
                                                ctx.check_cancelled()?;
                                            }
                                            if let Some((lo, hi)) = window_frame_bounds(
                                                effective_frame,
                                                i,
                                                len,
                                                &peer_lo,
                                                &peer_hi,
                                            ) {
                                                let best = if prev_bounds == Some((lo, hi)) {
                                                    prev_best
                                                } else {
                                                    let target_hi = hi + 1;
                                                    if lo >= swag.win_hi {
                                                        swag.clear_at(lo);
                                                    } else {
                                                        while swag.win_lo < lo {
                                                            if (swag.win_lo & 0xFF) == 0 {
                                                                ctx.check_cancelled()?;
                                                            }
                                                            swag.pop_front(&combine);
                                                        }
                                                    }
                                                    while swag.win_hi < target_hi {
                                                        if (swag.win_hi & 0xFF) == 0 {
                                                            ctx.check_cancelled()?;
                                                        }
                                                        let elem = if matches!(
                                                            part_vals[swag.win_hi],
                                                            Value::Null
                                                        ) {
                                                            None
                                                        } else {
                                                            Some(swag.win_hi)
                                                        };
                                                        swag.push(elem, &combine);
                                                    }
                                                    let res = swag.query(&combine).flatten();
                                                    prev_bounds = Some((lo, hi));
                                                    prev_best = res;
                                                    res
                                                };
                                                out_vals[items[i].0] = best
                                                    .map_or(Value::Null, |idx| {
                                                        part_vals[idx].clone()
                                                    });
                                            } else {
                                                out_vals[items[i].0] = Value::Null;
                                            }
                                        }
                                    } else {
                                        // Mixed Decimal + Float partition: sql_cmp_values is not
                                        // transitive across Decimal::to_f64 ties, so evaluate each
                                        // sliding frame strictly left-to-right.
                                        let mut prev_bounds: Option<(usize, usize)> = None;
                                        let mut prev_best: Option<usize> = None;
                                        for i in 0..len {
                                            if (i & 0xFF) == 0 {
                                                ctx.check_cancelled()?;
                                            }
                                            if let Some((lo, hi)) = window_frame_bounds(
                                                effective_frame,
                                                i,
                                                len,
                                                &peer_lo,
                                                &peer_hi,
                                            ) {
                                                let best = if prev_bounds == Some((lo, hi)) {
                                                    prev_best
                                                } else {
                                                    let mut b: Option<usize> = None;
                                                    for j in lo..=hi {
                                                        if (j & 0xFF) == 0 {
                                                            ctx.check_cancelled()?;
                                                        }
                                                        if !matches!(part_vals[j], Value::Null) {
                                                            b = combine_minmax_idx(
                                                                &b,
                                                                &Some(j),
                                                                &part_vals,
                                                                is_max,
                                                            );
                                                        }
                                                    }
                                                    prev_bounds = Some((lo, hi));
                                                    prev_best = b;
                                                    b
                                                };
                                                out_vals[items[i].0] = best
                                                    .map_or(Value::Null, |idx| {
                                                        part_vals[idx].clone()
                                                    });
                                            } else {
                                                out_vals[items[i].0] = Value::Null;
                                            }
                                        }
                                    }
                                }
                                _ => unreachable!(),
                            }
                        }
                        WindowFunc::Sum | WindowFunc::Avg => {
                            let mut part_evals: Vec<EvalValue<'static>> = Vec::with_capacity(len);
                            for (j, &(row_idx, _)) in items.iter().enumerate() {
                                if (j & 0xFF) == 0 {
                                    ctx.check_cancelled()?;
                                }
                                let mut sq = SubqueryExecCtx {
                                    store,
                                    outer: outer_ctx,
                                    ctes: active_ctes,
                                    depth,
                                    cache: subq_cache,
                                    uncorrelated,
                                };
                                let ev = eval_expr_with_upsert(
                                    &args[0],
                                    scope,
                                    sources[row_idx].into_eval_source(),
                                    win_aliases,
                                    ctx,
                                    params,
                                    eval_ctx_name,
                                    None,
                                    Some(&mut sq),
                                )?;
                                part_evals.push(ev.into_owned());
                            }
                            let func_name = match func {
                                WindowFunc::Sum => "SUM",
                                WindowFunc::Avg => "AVG",
                                _ => unreachable!(),
                            };
                            let finalize_acc =
                                |acc: SumAcc, count: u64| -> Result<Value, SqlError> {
                                    match func {
                                        WindowFunc::Sum => {
                                            acc.finalize_sum_eval().to_sql_value(win_expr.span)
                                        }
                                        WindowFunc::Avg => acc
                                            .finalize_avg_eval(count, win_expr.span)?
                                            .to_sql_value(win_expr.span),
                                        _ => unreachable!(),
                                    }
                                };
                            if is_full_partition && len > 0 {
                                let mut acc = SumAcc::Empty;
                                let mut count = 0u64;
                                for (k, ev) in part_evals.iter().enumerate() {
                                    if (k & 0xFF) == 0 {
                                        ctx.check_cancelled()?;
                                    }
                                    if acc.add_eval(ev, func_name, win_expr.span)? {
                                        count += 1;
                                    }
                                }
                                let val = finalize_acc(acc, count)?;
                                for &(row_idx, _) in &items {
                                    out_vals[row_idx] = val.clone();
                                }
                            } else if is_prefix_frame {
                                let mut acc = SumAcc::Empty;
                                let mut count = 0u64;
                                let mut next_idx = 0usize;
                                let mut prev_bounds: Option<(usize, usize)> = None;
                                let mut prev_val = Value::Null;
                                for i in 0..len {
                                    if (i & 0xFF) == 0 {
                                        ctx.check_cancelled()?;
                                    }
                                    let val = if let Some((lo, hi)) = window_frame_bounds(
                                        effective_frame,
                                        i,
                                        len,
                                        &peer_lo,
                                        &peer_hi,
                                    ) {
                                        debug_assert_eq!(lo, 0);
                                        if prev_bounds == Some((lo, hi)) {
                                            prev_val.clone()
                                        } else {
                                            while next_idx <= hi {
                                                if (next_idx & 0xFF) == 0 {
                                                    ctx.check_cancelled()?;
                                                }
                                                if acc.add_eval(
                                                    &part_evals[next_idx],
                                                    func_name,
                                                    win_expr.span,
                                                )? {
                                                    count += 1;
                                                }
                                                next_idx += 1;
                                            }
                                            let v = finalize_acc(acc, count)?;
                                            prev_bounds = Some((lo, hi));
                                            prev_val = v.clone();
                                            v
                                        }
                                    } else {
                                        Value::Null
                                    };
                                    out_vals[items[i].0] = val;
                                }
                            } else if sliding_sum_is_associative(&part_evals) {
                                let mut swag: SlidingWindowAgg<SumWindowState> =
                                    SlidingWindowAgg::new();
                                let mut prev_bounds: Option<(usize, usize)> = None;
                                let mut prev_val = Value::Null;
                                for i in 0..len {
                                    if (i & 0xFF) == 0 {
                                        ctx.check_cancelled()?;
                                    }
                                    let val = if let Some((lo, hi)) = window_frame_bounds(
                                        effective_frame,
                                        i,
                                        len,
                                        &peer_lo,
                                        &peer_hi,
                                    ) {
                                        if prev_bounds == Some((lo, hi)) {
                                            prev_val.clone()
                                        } else {
                                            let target_hi = hi + 1;
                                            if lo >= swag.win_hi {
                                                swag.clear_at(lo);
                                            } else {
                                                while swag.win_lo < lo {
                                                    if (swag.win_lo & 0xFF) == 0 {
                                                        ctx.check_cancelled()?;
                                                    }
                                                    swag.pop_front(&SumWindowState::combine);
                                                }
                                            }
                                            while swag.win_hi < target_hi {
                                                if (swag.win_hi & 0xFF) == 0 {
                                                    ctx.check_cancelled()?;
                                                }
                                                let elem = SumWindowState::from_eval(
                                                    &part_evals[swag.win_hi],
                                                    func_name,
                                                    win_expr.span,
                                                )?;
                                                swag.push(elem, &SumWindowState::combine);
                                            }
                                            let state = swag
                                                .query(&SumWindowState::combine)
                                                .expect("non-empty window frame");
                                            let acc = state
                                                .acc
                                                .expect("associative check guarantees no overflow");
                                            let v = finalize_acc(acc, state.count)?;
                                            prev_bounds = Some((lo, hi));
                                            prev_val = v.clone();
                                            v
                                        }
                                    } else {
                                        Value::Null
                                    };
                                    out_vals[items[i].0] = val;
                                }
                            } else {
                                // Non-associative IEEE-754 floats or huge decimals near overflow:
                                // evaluate each sliding frame strictly left-to-right so rounding
                                // and overflow semantics match ordered evaluation exactly.
                                let mut prev_bounds: Option<(usize, usize)> = None;
                                let mut prev_val = Value::Null;
                                for i in 0..len {
                                    if (i & 0xFF) == 0 {
                                        ctx.check_cancelled()?;
                                    }
                                    let val = if let Some((lo, hi)) = window_frame_bounds(
                                        effective_frame,
                                        i,
                                        len,
                                        &peer_lo,
                                        &peer_hi,
                                    ) {
                                        if prev_bounds == Some((lo, hi)) {
                                            prev_val.clone()
                                        } else {
                                            let mut acc = SumAcc::Empty;
                                            let mut count = 0u64;
                                            for (k, ev) in part_evals[lo..=hi].iter().enumerate() {
                                                if (k & 0xFF) == 0 {
                                                    ctx.check_cancelled()?;
                                                }
                                                if acc.add_eval(ev, func_name, win_expr.span)? {
                                                    count += 1;
                                                }
                                            }
                                            let v = finalize_acc(acc, count)?;
                                            prev_bounds = Some((lo, hi));
                                            prev_val = v.clone();
                                            v
                                        }
                                    } else {
                                        Value::Null
                                    };
                                    out_vals[items[i].0] = val;
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }

        values.insert(expr_ptr_key(win_expr), out_vals);
    }

    Ok(WindowResults { values })
}

fn eval_expanded_row(
    expanded: &[ExpandedSelectItem<'_>],
    scope: &QueryScope,
    src: EvalSource<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<Vec<Value>, SqlError> {
    let mut out = Vec::with_capacity(expanded.len());
    for item in expanded {
        let val = match item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => match src.base() {
                BaseEvalSource::Row(r) => r[g_idx].clone(),
                BaseEvalSource::Group(rows) => {
                    rows.first().map_or(Value::Null, |r| r[g_idx].clone())
                }
                BaseEvalSource::None => Value::Null,
            },
            ExpandedSelectKind::Expr(e) => eval_projected_with_subq(
                e,
                Some(scope),
                src,
                None,
                ctx,
                params,
                "field list",
                subq.as_deref_mut(),
            )?,
        };
        out.push(val);
    }
    Ok(out)
}

fn eval_order_keys(
    stmt: &SelectStmt<'_>,
    scope: &QueryScope,
    src: EvalSource<'_>,
    aliases: &AliasMap<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    mut subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<Vec<Value>, SqlError> {
    if stmt.order_by.is_empty() {
        return Ok(Vec::new());
    }
    let mut keys = Vec::with_capacity(stmt.order_by.len());
    for ob in &stmt.order_by {
        keys.push(eval_projected_with_subq(
            &ob.expr,
            Some(scope),
            src,
            Some(aliases),
            ctx,
            params,
            "order clause",
            subq.as_deref_mut(),
        )?);
    }
    Ok(keys)
}

fn where_fully_covered_by_single_col(
    where_expr: Option<&Expr<'_>>,
    scope: &QueryScope,
    target_col: usize,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<bool, SqlError> {
    let Some(w) = where_expr else {
        return Ok(true);
    };
    let schema = &scope.tables[0].schema;
    let col_type = schema.columns[target_col].col_type;
    let mut terms = Vec::new();
    flatten_and_terms(w, &mut terms);
    for term in terms {
        match &term.kind {
            ExprKind::Binary {
                op: BinaryOp::Eq | BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq,
                left,
                right,
            } => {
                let pair = if let ExprKind::Column {
                    schema,
                    table,
                    column,
                } = &left.kind
                    && !expr_has_any_column(right)
                    && let Ok((0, local_idx, _)) = scope.resolve_column(
                        schema.as_deref(),
                        table.as_ref(),
                        column,
                        "where clause",
                    )
                    && local_idx == target_col
                {
                    Some(right.as_ref())
                } else if let ExprKind::Column {
                    schema,
                    table,
                    column,
                } = &right.kind
                    && !expr_has_any_column(left)
                    && let Ok((0, local_idx, _)) = scope.resolve_column(
                        schema.as_deref(),
                        table.as_ref(),
                        column,
                        "where clause",
                    )
                    && local_idx == target_col
                {
                    Some(left.as_ref())
                } else {
                    None
                };
                let Some(val_expr) = pair else {
                    return Ok(false);
                };
                let ev = eval_expr_inner(
                    val_expr,
                    None,
                    EvalSource::None,
                    None,
                    ctx,
                    params,
                    "where clause",
                )?;
                if !matches!(
                    classify_bound_const(col_type, &ev, val_expr.span)?,
                    BoundConst::Exact(_)
                ) {
                    return Ok(false);
                }
            }
            ExprKind::Between {
                expr,
                low,
                high,
                negated: false,
            } => {
                let ExprKind::Column {
                    schema,
                    table,
                    column,
                } = &expr.kind
                else {
                    return Ok(false);
                };
                if expr_has_any_column(low) || expr_has_any_column(high) {
                    return Ok(false);
                }
                let Ok((0, local_idx, _)) =
                    scope.resolve_column(schema.as_deref(), table.as_ref(), column, "where clause")
                else {
                    return Ok(false);
                };
                if local_idx != target_col {
                    return Ok(false);
                }
                let lo_ev = eval_expr_inner(
                    low,
                    None,
                    EvalSource::None,
                    None,
                    ctx,
                    params,
                    "where clause",
                )?;
                let hi_ev = eval_expr_inner(
                    high,
                    None,
                    EvalSource::None,
                    None,
                    ctx,
                    params,
                    "where clause",
                )?;
                if !matches!(
                    classify_bound_const(col_type, &lo_ev, low.span)?,
                    BoundConst::Exact(_)
                ) || !matches!(
                    classify_bound_const(col_type, &hi_ev, high.span)?,
                    BoundConst::Exact(_)
                ) {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaseScanOrderMode {
    ExactOrder,
    PrefixTieGroup,
    None,
}

fn order_by_item_is_base_col(
    item: &crate::ast::OrderByItem<'_>,
    expected_col: usize,
    scope: &QueryScope,
    aliases: &AliasMap<'_>,
) -> bool {
    if item.direction != SortDirection::Asc {
        return false;
    }
    let ExprKind::Column {
        schema,
        table,
        column,
    } = &item.expr.kind
    else {
        return false;
    };
    // Guard against a SELECT output alias shadowing a base table column name!
    if schema.is_none()
        && table.is_none()
        && let Some(alias_item) = aliases.find(column.name.as_ref())
    {
        return match alias_item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => g_idx == expected_col,
            ExpandedSelectKind::Expr(e) => {
                if let ExprKind::Column {
                    schema: es,
                    table: et,
                    column: ec,
                } = &e.kind
                {
                    matches!(
                        scope.resolve_column(es.as_deref(), et.as_ref(), ec, "order clause"),
                        Ok((0, local_idx, _)) if local_idx == expected_col
                    )
                } else {
                    false
                }
            }
        };
    }
    matches!(
        scope.resolve_column(schema.as_deref(), table.as_ref(), column, "order clause"),
        Ok((0, local_idx, _)) if local_idx == expected_col
    )
}

fn order_by_matches_base_col(
    order_by: &[crate::ast::OrderByItem<'_>],
    target_col: Option<usize>,
    scope: &QueryScope,
    aliases: &AliasMap<'_>,
    allow_pk_tie_breakers: bool,
) -> bool {
    if order_by.is_empty() {
        return true;
    }
    let Some(expected_col) = target_col else {
        return false;
    };
    if !order_by_item_is_base_col(&order_by[0], expected_col, scope, aliases) {
        return false;
    }
    if order_by.len() == 1 {
        return true;
    }
    // When `expected_col` is a unique PK and each outer row produces at most 1 result row,
    // simple column tie-breakers can never reorder any pair of rows.
    allow_pk_tie_breakers
        && order_by[1..]
            .iter()
            .all(|ob| matches!(ob.expr.kind, ExprKind::Column { .. }))
}

fn base_scan_is_pk_asc(bt: &BoundTable, method: &AccessMethod) -> bool {
    bt.is_user_table()
        && bt.schema.pk_index.is_some()
        && matches!(
            method,
            AccessMethod::FullScan
                | AccessMethod::PrimaryConst { .. }
                | AccessMethod::PrimaryRange { .. }
                | AccessMethod::CoveringPkScan
        )
}

fn order_by_matches_index_prefix(
    order_by: &[crate::ast::OrderByItem<'_>],
    index_order_cols: &[usize],
    scope: &QueryScope,
    aliases: &AliasMap<'_>,
) -> bool {
    if order_by.is_empty() {
        return true;
    }
    if order_by.len() > index_order_cols.len() {
        return false;
    }
    order_by
        .iter()
        .zip(index_order_cols.iter())
        .all(|(ob, &col)| order_by_item_is_base_col(ob, col, scope, aliases))
}

#[allow(clippy::too_many_arguments)]
fn base_scan_order_mode(
    bt: &BoundTable,
    method: &AccessMethod,
    where_expr: Option<&Expr<'_>>,
    order_by: &[crate::ast::OrderByItem<'_>],
    scope: &QueryScope,
    aliases: &AliasMap<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<BaseScanOrderMode, SqlError> {
    if !bt.is_user_table() {
        return Ok(BaseScanOrderMode::None);
    }
    match method {
        AccessMethod::SecondaryRange {
            idx_pos, ranges, ..
        } if ranges.len() == 1 => {
            let idx = &bt.schema.indexes[*idx_pos];
            let lead_col = idx.columns[0];
            if !where_fully_covered_by_single_col(where_expr, scope, lead_col, ctx, params)? {
                return Ok(BaseScanOrderMode::None);
            }
            let mut order_cols = idx.columns.clone();
            if bt.layout_mode == TableLayoutMode::Clustered
                && let Some(pk_col) = bt.schema.pk_index
                && !order_cols.contains(&pk_col)
            {
                order_cols.push(pk_col);
            }
            if order_by_matches_index_prefix(order_by, &order_cols, scope, aliases) {
                Ok(BaseScanOrderMode::ExactOrder)
            } else if !order_by.is_empty()
                && order_by_item_is_base_col(&order_by[0], lead_col, scope, aliases)
            {
                Ok(BaseScanOrderMode::PrefixTieGroup)
            } else {
                Ok(BaseScanOrderMode::None)
            }
        }
        AccessMethod::SecondaryRef {
            idx_pos,
            matched_cols: 1,
            ..
        } => {
            let idx = &bt.schema.indexes[*idx_pos];
            let lead_col = idx.columns[0];
            if !where_fully_covered_by_single_col(where_expr, scope, lead_col, ctx, params)? {
                return Ok(BaseScanOrderMode::None);
            }
            let mut order_cols = idx.columns.clone();
            if bt.layout_mode == TableLayoutMode::Clustered
                && let Some(pk_col) = bt.schema.pk_index
                && !order_cols.contains(&pk_col)
            {
                order_cols.push(pk_col);
            }
            if order_by_matches_index_prefix(order_by, &order_cols, scope, aliases) {
                Ok(BaseScanOrderMode::ExactOrder)
            } else {
                Ok(BaseScanOrderMode::None)
            }
        }
        AccessMethod::PrimaryRange { ranges, .. } if ranges.len() == 1 => {
            let Some(pk_col) = bt.schema.pk_index else {
                return Ok(BaseScanOrderMode::None);
            };
            if order_by_matches_base_col(order_by, Some(pk_col), scope, aliases, true)
                && where_fully_covered_by_single_col(where_expr, scope, pk_col, ctx, params)?
            {
                Ok(BaseScanOrderMode::ExactOrder)
            } else {
                Ok(BaseScanOrderMode::None)
            }
        }
        AccessMethod::FullScan | AccessMethod::CoveringPkScan if where_expr.is_none() => {
            if bt.schema.pk_index.is_some()
                && order_by_matches_base_col(order_by, bt.schema.pk_index, scope, aliases, true)
            {
                Ok(BaseScanOrderMode::ExactOrder)
            } else {
                Ok(BaseScanOrderMode::None)
            }
        }
        _ => Ok(BaseScanOrderMode::None),
    }
}

/// Detects a `LEFT JOIN ... WHERE inner.not_null_col IS NULL` anti-join term in `post_join_terms`,
/// returning its index in `post_join_terms` when present.
fn detect_anti_join_term(
    post_join_terms: &[&Expr<'_>],
    target_idx: usize,
    inner_bt: &BoundTable,
    scope: &QueryScope,
) -> Option<usize> {
    for (idx, term) in post_join_terms.iter().enumerate() {
        if let ExprKind::IsNull {
            expr,
            negated: false,
        } = &term.kind
            && let ExprKind::Column {
                schema,
                table,
                column,
            } = &expr.kind
            && let Ok((t_idx, local_idx, _)) =
                scope.resolve_column(schema.as_deref(), table.as_ref(), column, "where clause")
            && t_idx == target_idx
            && inner_bt.schema.columns[local_idx].not_null
        {
            return Some(idx);
        }
    }
    None
}

/// Streams a single PK-ordered `JOIN` (especially `LEFT JOIN ... WHERE inner.pk IS NULL LIMIT K`)
/// in small PK chunks so `LIMIT` queries stop as soon as `target_limit` surviving rows are found
/// without scanning the entire outer table upfront!
#[allow(clippy::too_many_arguments)]
fn execute_streaming_single_join(
    store: &mut QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    expanded: &[ExpandedSelectItem<'_>],
    plan: &QueryPlan<'_>,
    base_needed_mask: Option<u64>,
    pushed_base_filter: Option<RowColFilter>,
    base_only_terms: &[&Expr<'_>],
    post_join_terms: &[&Expr<'_>],
    anti_join_term_idx: Option<usize>,
    target_limit: usize,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Vec<Vec<Value>>, SqlError> {
    if target_limit == 0 {
        return Ok(Vec::new());
    }
    let base_bt = &plan.scope.tables[0];
    let step = &plan.joins[0];
    let join_clause = &stmt.joins[0];
    let inner_bt = &plan.scope.tables[1];
    let inner_width = inner_bt.schema.columns.len();
    let is_anti_join = anti_join_term_idx.is_some();
    let on_scope = if join_clause.on.is_some() {
        on_clause_scope(&plan.scope, step.on_chain_start..=1)
    } else {
        ScopeRef::Borrowed(&plan.scope)
    };

    let (fast_pk_roots, fast_sec_roots, inner_needed_mask) = match &step.method {
        JoinAccessMethod::PrimaryEqRef {
            exact_on, covering, ..
        } => {
            let roots = if !*covering || (is_anti_join && *exact_on) {
                store.resolve_fast_pk_lookup(&inner_bt.table_name)?
            } else {
                None
            };
            let mask = if *exact_on {
                let needed_no_on =
                    collect_inner_needed_without_this_on(stmt, expanded, &plan.scope, 0, 1);
                needed_cols_to_mask(&needed_no_on, inner_width)
            } else {
                needed_cols_to_mask(&plan.needed[1], inner_width)
            };
            (roots, None, mask)
        }
        JoinAccessMethod::SecondaryRef {
            idx_pos, exact_on, ..
        } => {
            let sec_roots = if is_anti_join && *exact_on {
                store.resolve_fast_sec_lookup(&inner_bt.table_name, *idx_pos)?
            } else {
                None
            };
            let mask = needed_cols_to_mask(&plan.needed[1], inner_width);
            (None, sec_roots, mask)
        }
        JoinAccessMethod::NestedLoopScan => unreachable!("streaming join requires indexed probe"),
    };

    let mut out_rows: Vec<Vec<Value>> = Vec::with_capacity(target_limit.min(1024));
    let mut cursor: Option<Vec<u8>> = None;
    let mut chunk_size = if is_anti_join {
        target_limit.saturating_add(target_limit / 2).clamp(48, 256)
    } else {
        target_limit.clamp(32, 256)
    };
    let mut prefix_buf = Vec::with_capacity(64);
    let mut checks: usize = 0;

    let eval_post_join = |row: &[Value], skip_term: Option<usize>| -> Result<bool, SqlError> {
        for (idx, term) in post_join_terms.iter().enumerate() {
            if skip_term == Some(idx) {
                continue;
            }
            if !eval_bool_inner(
                term,
                Some(&plan.scope),
                EvalSource::Row(row),
                None,
                ctx,
                params,
                "where clause",
            )?
            .is_true()
            {
                return Ok(false);
            }
        }
        Ok(true)
    };

    while out_rows.len() < target_limit {
        ctx.check_cancelled()?;
        let (chunk, next_cursor) = store.pk_chunk_projected(
            &base_bt.table_name,
            cursor.as_deref(),
            base_needed_mask,
            pushed_base_filter,
            chunk_size,
        )?;

        for mut outer in chunk {
            checks = checks.wrapping_add(1);
            if (checks & 0xFF) == 0 {
                ctx.check_cancelled()?;
            }
            if out_rows.len() >= target_limit {
                break;
            }

            if !base_only_terms.is_empty() {
                let mut keep = true;
                for term in base_only_terms {
                    if !eval_bool_inner(
                        term,
                        Some(&plan.scope),
                        EvalSource::Row(&outer),
                        None,
                        ctx,
                        params,
                        "where clause",
                    )?
                    .is_true()
                    {
                        keep = false;
                        break;
                    }
                }
                if !keep {
                    continue;
                }
            }

            match &step.method {
                JoinAccessMethod::PrimaryEqRef {
                    outer_expr,
                    outer_col_global,
                    exact_on,
                    covering,
                    ..
                } => {
                    let pk_col = inner_bt.schema.pk_index.expect("PrimaryEqRef has PK");
                    let pk_type = inner_bt.schema.columns[pk_col].col_type;

                    if is_anti_join
                        && *exact_on
                        && let Some(og) = *outer_col_global
                    {
                        let exists =
                            if let Some(pk_bytes) = encode_raw_pk_zero_alloc(pk_type, &outer[og]) {
                                if let Some(roots) = fast_pk_roots {
                                    store.pk_exists_by_roots(roots, pk_bytes.as_slice())?
                                } else {
                                    store
                                        .pk_get_projected(
                                            &inner_bt.table_name,
                                            pk_bytes.as_slice(),
                                            Some(0),
                                        )?
                                        .is_some()
                                }
                            } else {
                                false
                            };
                        if !exists {
                            outer.resize(outer.len() + inner_width, Value::Null);
                            if eval_post_join(&outer, anti_join_term_idx)? {
                                out_rows.push(outer);
                            }
                        }
                        continue;
                    }

                    let inner_row_opt: Option<Vec<Value>> = if let Some(og) = *outer_col_global
                        && *exact_on
                        && !*covering
                    {
                        if let Some(pk_bytes) = encode_raw_pk_zero_alloc(pk_type, &outer[og]) {
                            if let Some(roots) = fast_pk_roots {
                                store.pk_get_by_roots_projected(
                                    roots,
                                    &inner_bt.schema.columns,
                                    pk_bytes.as_slice(),
                                    inner_needed_mask,
                                )?
                            } else {
                                store.pk_get_projected(
                                    &inner_bt.table_name,
                                    pk_bytes.as_slice(),
                                    inner_needed_mask,
                                )?
                            }
                        } else {
                            None
                        }
                    } else {
                        let ev = eval_expr_inner(
                            outer_expr,
                            Some(on_scope.as_ref()),
                            EvalSource::Row(&outer),
                            None,
                            ctx,
                            params,
                            "on clause",
                        )?;
                        match classify_bound_const(pk_type, &ev, outer_expr.span)? {
                            BoundConst::Exact(v) => {
                                if let Ok(raw_pk) = encode_raw_pk_val(pk_type, &v) {
                                    if *covering {
                                        store
                                            .pk_range(
                                                &inner_bt.table_name,
                                                Some(&raw_pk),
                                                true,
                                                Some(&raw_pk),
                                                true,
                                                true,
                                            )?
                                            .into_iter()
                                            .next()
                                    } else if let Some(roots) = fast_pk_roots {
                                        store.pk_get_by_roots_projected(
                                            roots,
                                            &inner_bt.schema.columns,
                                            &raw_pk,
                                            inner_needed_mask,
                                        )?
                                    } else {
                                        store.pk_get_projected(
                                            &inner_bt.table_name,
                                            &raw_pk,
                                            inner_needed_mask,
                                        )?
                                    }
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        }
                    };

                    if let Some(cand) = inner_row_opt {
                        let outer_len = outer.len();
                        outer.extend(cand);
                        let passed = if *exact_on {
                            true
                        } else if let Some(ref on_expr) = join_clause.on {
                            eval_bool_inner(
                                on_expr,
                                Some(on_scope.as_ref()),
                                EvalSource::Row(&outer),
                                None,
                                ctx,
                                params,
                                "on clause",
                            )?
                            .is_true()
                        } else {
                            true
                        };
                        if passed {
                            if !is_anti_join && eval_post_join(&outer, None)? {
                                out_rows.push(outer);
                            }
                            continue;
                        }
                        outer.truncate(outer_len);
                    }
                    if join_clause.join_type == JoinType::Left {
                        outer.resize(outer.len() + inner_width, Value::Null);
                        if eval_post_join(&outer, anti_join_term_idx)? {
                            out_rows.push(outer);
                        }
                    }
                }
                JoinAccessMethod::SecondaryRef {
                    idx_pos,
                    key_sources,
                    outer_col_global,
                    exact_on,
                    covering,
                    ..
                } => {
                    let idx_def = &inner_bt.schema.indexes[*idx_pos];
                    if is_anti_join
                        && *exact_on
                        && let Some(og) = *outer_col_global
                    {
                        let lead_type = inner_bt.schema.columns[idx_def.columns[0]].col_type;
                        let exists =
                            if encode_sec_prefix_val(&mut prefix_buf, lead_type, &outer[og]) {
                                if let Some(roots) = fast_sec_roots {
                                    store.sec_prefix_exists_by_root(roots, &prefix_buf)?
                                } else {
                                    let end = next_prefix_key(&prefix_buf);
                                    !store
                                        .sec_range_projected(
                                            &inner_bt.table_name,
                                            *idx_pos,
                                            Some(&prefix_buf),
                                            true,
                                            end.as_deref(),
                                            false,
                                            true,
                                            Some(0),
                                            None,
                                            Some(1),
                                            false,
                                        )?
                                        .is_empty()
                                }
                            } else {
                                false
                            };
                        if !exists {
                            outer.resize(outer.len() + inner_width, Value::Null);
                            if eval_post_join(&outer, anti_join_term_idx)? {
                                out_rows.push(outer);
                            }
                        }
                        continue;
                    }

                    prefix_buf.clear();
                    let mut valid = true;
                    if *exact_on && let Some(og) = *outer_col_global {
                        let lead_type = inner_bt.schema.columns[idx_def.columns[0]].col_type;
                        valid = encode_sec_prefix_val(&mut prefix_buf, lead_type, &outer[og]);
                    } else {
                        for (k_i, src) in key_sources.iter().enumerate() {
                            let col_idx = idx_def.columns[k_i];
                            let col_type = inner_bt.schema.columns[col_idx].col_type;
                            let val_opt = match src {
                                JoinKeySource::ConstVal(v) => Some(v.clone()),
                                JoinKeySource::OuterExpr(oe) => {
                                    let ev = eval_expr_inner(
                                        oe,
                                        Some(on_scope.as_ref()),
                                        EvalSource::Row(&outer),
                                        None,
                                        ctx,
                                        params,
                                        "on clause",
                                    )?;
                                    match classify_bound_const(col_type, &ev, oe.span)? {
                                        BoundConst::Exact(v) => Some(v),
                                        _ => None,
                                    }
                                }
                            };
                            match val_opt {
                                Some(v)
                                    if encode_index_col(&mut prefix_buf, col_type, &v).is_ok() => {}
                                _ => {
                                    valid = false;
                                    break;
                                }
                            }
                        }
                    }

                    let hits = if valid {
                        let end = next_prefix_key(&prefix_buf);
                        store.sec_range_projected(
                            &inner_bt.table_name,
                            *idx_pos,
                            Some(&prefix_buf),
                            true,
                            end.as_deref(),
                            false,
                            *covering,
                            inner_needed_mask,
                            None,
                            None,
                            false,
                        )?
                    } else {
                        Vec::new()
                    };

                    if !hits.is_empty() {
                        ctx.check_cancelled()?;
                    }

                    let mut matched_any = false;
                    for cand in hits {
                        checks = checks.wrapping_add(1);
                        if (checks & 0xFF) == 0 {
                            ctx.check_cancelled()?;
                        }
                        let mut joined = Vec::with_capacity(outer.len() + inner_width);
                        joined.extend_from_slice(&outer);
                        joined.extend(cand);
                        let passed = if *exact_on {
                            true
                        } else if let Some(ref on_expr) = join_clause.on {
                            eval_bool_inner(
                                on_expr,
                                Some(on_scope.as_ref()),
                                EvalSource::Row(&joined),
                                None,
                                ctx,
                                params,
                                "on clause",
                            )?
                            .is_true()
                        } else {
                            true
                        };
                        if passed {
                            matched_any = true;
                            if is_anti_join {
                                break;
                            }
                            if eval_post_join(&joined, None)? {
                                out_rows.push(joined);
                                if out_rows.len() >= target_limit {
                                    break;
                                }
                            }
                        }
                    }
                    if !matched_any
                        && join_clause.join_type == JoinType::Left
                        && out_rows.len() < target_limit
                    {
                        outer.resize(outer.len() + inner_width, Value::Null);
                        if eval_post_join(&outer, anti_join_term_idx)? {
                            out_rows.push(outer);
                        }
                    }
                }
                JoinAccessMethod::NestedLoopScan => unreachable!(),
            }
        }

        if out_rows.len() >= target_limit {
            break;
        }
        match next_cursor {
            Some(pk) => {
                cursor = Some(pk);
                chunk_size = chunk_size.saturating_mul(2).min(4096);
            }
            None => break,
        }
    }

    ctx.check_cancelled()?;
    Ok(out_rows)
}

fn try_fast_covering_count(
    store: &mut QueryStore<'_>,
    bt: &BoundTable,
    method: &AccessMethod,
    where_expr: Option<&Expr<'_>>,
    scope: &QueryScope,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Option<u64>, SqlError> {
    if !bt.is_user_table() {
        return Ok(None);
    }
    match method {
        AccessMethod::Impossible => Ok(Some(0)),
        AccessMethod::SecondaryRef {
            idx_pos,
            matched_cols: 1,
            prefix,
            ..
        } => {
            let lead_col = bt.schema.indexes[*idx_pos].columns[0];
            if !where_fully_covered_by_single_col(where_expr, scope, lead_col, ctx, params)? {
                return Ok(None);
            }
            let end = next_prefix_key(prefix);
            let cnt = store.sec_count(
                &bt.table_name,
                *idx_pos,
                Some(prefix),
                true,
                end.as_deref(),
                false,
            )?;
            Ok(Some(cnt))
        }
        AccessMethod::SecondaryRange {
            idx_pos, ranges, ..
        } if ranges.len() == 1 => {
            let lead_col = bt.schema.indexes[*idx_pos].columns[0];
            if !where_fully_covered_by_single_col(where_expr, scope, lead_col, ctx, params)? {
                return Ok(None);
            }
            let r = &ranges[0];
            let cnt = store.sec_count(
                &bt.table_name,
                *idx_pos,
                r.start.as_deref(),
                r.start_inc,
                r.end.as_deref(),
                r.end_inc,
            )?;
            Ok(Some(cnt))
        }
        AccessMethod::CoveringIndexScan { idx_pos } if where_expr.is_none() => {
            let cnt = store.sec_count(&bt.table_name, *idx_pos, None, true, None, true)?;
            Ok(Some(cnt))
        }
        AccessMethod::CoveringPkScan if where_expr.is_none() => {
            let cnt = store.pk_count(&bt.table_name, None, true, None, true)?;
            Ok(Some(cnt))
        }
        AccessMethod::PrimaryRange { ranges, .. } if ranges.len() == 1 => {
            let Some(pk_col) = bt.schema.pk_index else {
                return Ok(None);
            };
            if !where_fully_covered_by_single_col(where_expr, scope, pk_col, ctx, params)? {
                return Ok(None);
            }
            let r = &ranges[0];
            let cnt = store.pk_count(
                &bt.table_name,
                r.start.as_deref(),
                r.start_inc,
                r.end.as_deref(),
                r.end_inc,
            )?;
            Ok(Some(cnt))
        }
        _ => Ok(None),
    }
}

fn collect_table_needed_without_where_filter(
    stmt: &SelectStmt<'_>,
    expanded: &[ExpandedSelectItem<'_>],
    scope: &QueryScope,
    remaining_base_terms: &[&Expr<'_>],
    post_join_terms: &[&Expr<'_>],
    target_table_idx: usize,
) -> HashSet<usize> {
    let aliases = AliasMap { items: expanded };
    let mut all_needed: Vec<HashSet<usize>> = vec![HashSet::new(); scope.tables.len()];
    for item in expanded {
        match item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => {
                record_global_col(g_idx, scope, &mut all_needed);
            }
            ExpandedSelectKind::Expr(e) => {
                record_expr_deps_with_aliases(e, scope, None, &mut all_needed);
            }
        }
    }
    let mut chain_t0 = 0usize;
    for (j_idx, j) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        if j.is_comma {
            chain_t0 = t_idx;
            continue;
        }
        if let Some(ref on) = j.on {
            let on_scope = on_clause_scope(scope, chain_t0..=t_idx);
            record_expr_deps_with_aliases(on, on_scope.as_ref(), None, &mut all_needed);
        }
    }
    for term in remaining_base_terms {
        record_expr_deps_with_aliases(term, scope, None, &mut all_needed);
    }
    for term in post_join_terms {
        record_expr_deps_with_aliases(term, scope, None, &mut all_needed);
    }
    for g in &stmt.group_by {
        record_expr_deps_with_aliases(g, scope, Some(&aliases), &mut all_needed);
    }
    if let Some(ref h) = stmt.having {
        record_expr_deps_with_aliases(h, scope, Some(&aliases), &mut all_needed);
    }
    for ob in &stmt.order_by {
        record_expr_deps_with_aliases(&ob.expr, scope, Some(&aliases), &mut all_needed);
    }
    std::mem::take(&mut all_needed[target_table_idx])
}

fn collect_inner_needed_without_this_on(
    stmt: &SelectStmt<'_>,
    expanded: &[ExpandedSelectItem<'_>],
    scope: &QueryScope,
    skip_join_idx: usize,
    target_table_idx: usize,
) -> HashSet<usize> {
    let aliases = AliasMap { items: expanded };
    let mut all_needed: Vec<HashSet<usize>> = vec![HashSet::new(); scope.tables.len()];
    for item in expanded {
        match item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => {
                record_global_col(g_idx, scope, &mut all_needed);
            }
            ExpandedSelectKind::Expr(e) => {
                record_expr_deps_with_aliases(e, scope, None, &mut all_needed);
            }
        }
    }
    let mut chain_t0 = 0usize;
    for (j_idx, j) in stmt.joins.iter().enumerate() {
        let t_idx = j_idx + 1;
        if j.is_comma {
            chain_t0 = t_idx;
            continue;
        }
        if j_idx != skip_join_idx
            && let Some(ref on) = j.on
        {
            let on_scope = on_clause_scope(scope, chain_t0..=t_idx);
            record_expr_deps_with_aliases(on, on_scope.as_ref(), None, &mut all_needed);
        }
    }
    if let Some(ref w) = stmt.where_clause {
        record_expr_deps_with_aliases(w, scope, None, &mut all_needed);
    }
    for g in &stmt.group_by {
        record_expr_deps_with_aliases(g, scope, Some(&aliases), &mut all_needed);
    }
    if let Some(ref h) = stmt.having {
        record_expr_deps_with_aliases(h, scope, Some(&aliases), &mut all_needed);
    }
    for ob in &stmt.order_by {
        record_expr_deps_with_aliases(&ob.expr, scope, Some(&aliases), &mut all_needed);
    }
    std::mem::take(&mut all_needed[target_table_idx])
}

fn distinct_column_projection(expanded: &[ExpandedSelectItem<'_>]) -> Option<Vec<usize>> {
    let mut cols = Vec::with_capacity(expanded.len());
    for item in expanded {
        let ExpandedSelectKind::ColumnGlobal(g_idx) = item.kind else {
            return None;
        };
        if cols.contains(&g_idx) {
            return None;
        }
        cols.push(g_idx);
    }
    Some(cols)
}

#[derive(Clone, Copy)]
enum StreamProjSpec {
    FirstCol(usize),
    CountStar,
    CountCol(usize),
    SumCol(usize, Span),
    AvgCol(usize, Span),
    MinCol(usize),
    MaxCol(usize),
}

enum StreamProjAcc {
    FirstVal(Option<Value>),
    Count(i64),
    Sum { acc: SumAcc, span: Span },
    Avg { acc: SumAcc, count: u64, span: Span },
    Min(Option<Value>),
    Max(Option<Value>),
}

impl StreamProjAcc {
    fn from_spec(spec: &StreamProjSpec) -> Self {
        match *spec {
            StreamProjSpec::FirstCol(_) => Self::FirstVal(None),
            StreamProjSpec::CountStar | StreamProjSpec::CountCol(_) => Self::Count(0),
            StreamProjSpec::SumCol(_, span) => Self::Sum {
                acc: SumAcc::Empty,
                span,
            },
            StreamProjSpec::AvgCol(_, span) => Self::Avg {
                acc: SumAcc::Empty,
                count: 0,
                span,
            },
            StreamProjSpec::MinCol(_) => Self::Min(None),
            StreamProjSpec::MaxCol(_) => Self::Max(None),
        }
    }

    fn update(&mut self, spec: &StreamProjSpec, row: &[Value]) -> Result<(), SqlError> {
        match (self, *spec) {
            (Self::FirstVal(slot), StreamProjSpec::FirstCol(col)) => {
                if slot.is_none() {
                    *slot = Some(row[col].clone());
                }
            }
            (Self::Count(c), StreamProjSpec::CountStar) => {
                *c += 1;
            }
            (Self::Count(c), StreamProjSpec::CountCol(col)) => {
                if !matches!(row[col], Value::Null) {
                    *c += 1;
                }
            }
            (Self::Sum { acc, span }, StreamProjSpec::SumCol(col, _)) => {
                let _ = acc.add_value(&row[col], "SUM", *span)?;
            }
            (Self::Avg { acc, count, span }, StreamProjSpec::AvgCol(col, _)) => {
                if acc.add_value(&row[col], "AVG", *span)? {
                    *count += 1;
                }
            }
            (Self::Min(best), StreamProjSpec::MinCol(col)) => {
                let v = &row[col];
                if !matches!(v, Value::Null)
                    && best
                        .as_ref()
                        .is_none_or(|cur| sql_cmp_values(v, cur) == Ordering::Less)
                {
                    *best = Some(v.clone());
                }
            }
            (Self::Max(best), StreamProjSpec::MaxCol(col)) => {
                let v = &row[col];
                if !matches!(v, Value::Null)
                    && best
                        .as_ref()
                        .is_none_or(|cur| sql_cmp_values(v, cur) == Ordering::Greater)
                {
                    *best = Some(v.clone());
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn finalize(self) -> Result<Value, SqlError> {
        match self {
            Self::FirstVal(v) => Ok(v.unwrap_or(Value::Null)),
            Self::Count(c) => Ok(Value::BigInt(c)),
            Self::Sum { acc, span } => acc.finalize_sum_eval().to_sql_value(span),
            Self::Avg { acc, count, span } => {
                acc.finalize_avg_eval(count, span)?.to_sql_value(span)
            }
            Self::Min(v) | Self::Max(v) => Ok(v.unwrap_or(Value::Null)),
        }
    }
}

fn resolve_col_or_alias_global(
    expr: &Expr<'_>,
    scope: &QueryScope,
    aliases: &AliasMap<'_>,
    context: &str,
) -> Option<usize> {
    let ExprKind::Column {
        schema,
        table,
        column,
    } = &expr.kind
    else {
        return None;
    };
    if schema.is_none()
        && table.is_none()
        && let Some(item) = aliases.find(column.name.as_ref())
    {
        return match item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => Some(g_idx),
            ExpandedSelectKind::Expr(e) => {
                if let ExprKind::Column {
                    schema: es,
                    table: et,
                    column: ec,
                } = &e.kind
                {
                    scope
                        .resolve_column(es.as_deref(), et.as_ref(), ec, context)
                        .ok()
                        .map(|(_, _, g)| g)
                } else {
                    None
                }
            }
        };
    }
    scope
        .resolve_column(schema.as_deref(), table.as_ref(), column, context)
        .ok()
        .map(|(_, _, g)| g)
}

fn try_execute_streaming_group_by(
    stmt: &SelectStmt<'_>,
    expanded: &[ExpandedSelectItem<'_>],
    scope: &QueryScope,
    aliases: &AliasMap<'_>,
    combined_rows: &[Vec<Value>],
    ctx: EvalCtx<'_>,
) -> Result<Option<Vec<Vec<Value>>>, SqlError> {
    if stmt.group_by.len() != 1 || stmt.having.is_some() || stmt.distinct {
        return Ok(None);
    }
    let Some(group_col) =
        resolve_col_or_alias_global(&stmt.group_by[0], scope, aliases, "group statement")
    else {
        return Ok(None);
    };

    // Order by must either be empty or order by the single GROUP BY column (ASC or DESC).
    let reverse_order = match stmt.order_by.as_slice() {
        [] => false,
        [ob] => {
            let Some(ob_col) =
                resolve_col_or_alias_global(&ob.expr, scope, aliases, "order clause")
            else {
                return Ok(None);
            };
            if ob_col != group_col {
                return Ok(None);
            }
            ob.direction == SortDirection::Desc
        }
        _ => return Ok(None),
    };

    let mut specs = Vec::with_capacity(expanded.len());
    for item in expanded {
        match item.kind {
            ExpandedSelectKind::ColumnGlobal(g_idx) => {
                specs.push(StreamProjSpec::FirstCol(g_idx));
            }
            ExpandedSelectKind::Expr(e) => match &e.kind {
                ExprKind::Aggregate {
                    func: AggFunc::CountStar,
                    distinct: false,
                    arg: None,
                } => specs.push(StreamProjSpec::CountStar),
                ExprKind::Aggregate {
                    func,
                    distinct: false,
                    arg: Some(arg_expr),
                } => {
                    let ExprKind::Column {
                        schema,
                        table,
                        column,
                    } = &arg_expr.kind
                    else {
                        return Ok(None);
                    };
                    let Ok((_, _, arg_g)) = scope.resolve_column(
                        schema.as_deref(),
                        table.as_ref(),
                        column,
                        "field list",
                    ) else {
                        return Ok(None);
                    };
                    let spec = match func {
                        AggFunc::Count => StreamProjSpec::CountCol(arg_g),
                        AggFunc::Sum => StreamProjSpec::SumCol(arg_g, e.span),
                        AggFunc::Avg => StreamProjSpec::AvgCol(arg_g, e.span),
                        AggFunc::Min => StreamProjSpec::MinCol(arg_g),
                        AggFunc::Max => StreamProjSpec::MaxCol(arg_g),
                        AggFunc::CountStar => StreamProjSpec::CountStar,
                    };
                    specs.push(spec);
                }
                _ => return Ok(None),
            },
        }
    }

    let mut groups: BTreeMap<GroupKey, Vec<StreamProjAcc>> = BTreeMap::new();
    for (row_idx, row) in combined_rows.iter().enumerate() {
        if (row_idx & 0xFF) == 0 {
            ctx.check_cancelled()?;
        }
        let gkey = GroupKey(row[group_col].clone());
        let accs = groups
            .entry(gkey)
            .or_insert_with(|| specs.iter().map(StreamProjAcc::from_spec).collect());
        for (acc, spec) in accs.iter_mut().zip(specs.iter()) {
            acc.update(spec, row)?;
        }
    }

    let mut rows = Vec::with_capacity(groups.len());
    if reverse_order {
        for (_, accs) in groups.into_iter().rev() {
            let mut out = Vec::with_capacity(accs.len());
            for acc in accs {
                out.push(acc.finalize()?);
            }
            rows.push(out);
        }
    } else {
        for (_, accs) in groups {
            let mut out = Vec::with_capacity(accs.len());
            for acc in accs {
                out.push(acc.finalize()?);
            }
            rows.push(out);
        }
    }
    Ok(Some(rows))
}

fn execute_base_access(
    store: &mut QueryStore<'_>,
    bt: &BoundTable,
    method: &AccessMethod,
    needed_mask: Option<u64>,
    filter: Option<RowColFilter>,
    limit: Option<usize>,
    prefix_group_limit: bool,
) -> Result<Vec<Vec<Value>>, SqlError> {
    if matches!(method, AccessMethod::Impossible) {
        return Ok(Vec::new());
    }
    match &bt.source {
        BoundTableSource::VirtualTable => {
            let mut rows: Vec<Vec<Value>> = store
                .get_virtual_table(&bt.table_name)
                .map(|t| {
                    t.rows
                        .values()
                        .filter(|r| row_matches_col_filter(r, filter))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            if let Some(lim) = limit {
                rows.truncate(lim);
            }
            return Ok(rows);
        }
        BoundTableSource::Derived { rows } => {
            let mut out: Vec<Vec<Value>> = rows
                .iter()
                .filter(|r| row_matches_col_filter(r, filter))
                .cloned()
                .collect();
            if let Some(lim) = limit {
                out.truncate(lim);
            }
            return Ok(out);
        }
        BoundTableSource::Cte { rows } => {
            let mut out: Vec<Vec<Value>> = rows
                .iter()
                .filter(|r| row_matches_col_filter(r, filter))
                .cloned()
                .collect();
            if let Some(lim) = limit {
                out.truncate(lim);
            }
            return Ok(out);
        }
        BoundTableSource::UserTable => {}
    }
    match method {
        AccessMethod::Impossible => Ok(Vec::new()),
        AccessMethod::PrimaryConst { raw_pk, covering } => {
            if *covering && filter.is_none() {
                store.pk_range_projected(
                    &bt.table_name,
                    Some(raw_pk),
                    true,
                    Some(raw_pk),
                    true,
                    true,
                    needed_mask,
                    None,
                    limit,
                )
            } else {
                // Ensure any post-lookup NULL filter column is decoded before testing `row_matches_col_filter`.
                let lookup_mask = match (needed_mask, filter) {
                    (Some(m), Some(RowColFilter::IsNull(c) | RowColFilter::IsNotNull(c)))
                        if c < 64 =>
                    {
                        Some(m | (1u64 << c))
                    }
                    (Some(_), Some(_)) => None,
                    (m, _) => m,
                };
                Ok(store
                    .pk_get_projected(&bt.table_name, raw_pk, lookup_mask)?
                    .into_iter()
                    .filter(|r| row_matches_col_filter(r, filter))
                    .collect())
            }
        }
        AccessMethod::UniqueIndexConst {
            idx_pos,
            prefix,
            covering,
            ..
        }
        | AccessMethod::SecondaryRef {
            idx_pos,
            prefix,
            covering,
            ..
        } => {
            let end = next_prefix_key(prefix);
            store.sec_range_projected(
                &bt.table_name,
                *idx_pos,
                Some(prefix),
                true,
                end.as_deref(),
                false,
                *covering && filter.is_none(),
                needed_mask,
                filter,
                limit,
                prefix_group_limit,
            )
        }
        AccessMethod::PrimaryRange {
            ranges, covering, ..
        } => {
            let mut out = Vec::new();
            for r in ranges {
                let rem = limit.map(|l| l.saturating_sub(out.len()));
                if rem == Some(0) {
                    break;
                }
                let mut part = store.pk_range_projected(
                    &bt.table_name,
                    r.start.as_deref(),
                    r.start_inc,
                    r.end.as_deref(),
                    r.end_inc,
                    *covering && filter.is_none(),
                    needed_mask,
                    filter,
                    rem,
                )?;
                out.append(&mut part);
            }
            Ok(out)
        }
        AccessMethod::SecondaryRange {
            idx_pos,
            ranges,
            covering,
            ..
        } => {
            let mut out = Vec::new();
            for r in ranges {
                let rem = limit.map(|l| l.saturating_sub(out.len()));
                if rem == Some(0) {
                    break;
                }
                let mut part = store.sec_range_projected(
                    &bt.table_name,
                    *idx_pos,
                    r.start.as_deref(),
                    r.start_inc,
                    r.end.as_deref(),
                    r.end_inc,
                    *covering && filter.is_none(),
                    needed_mask,
                    filter,
                    rem,
                    prefix_group_limit,
                )?;
                out.append(&mut part);
            }
            Ok(out)
        }
        AccessMethod::CoveringIndexScan { idx_pos } => store.sec_range_projected(
            &bt.table_name,
            *idx_pos,
            None,
            true,
            None,
            true,
            filter.is_none(),
            needed_mask,
            filter,
            limit,
            false,
        ),
        AccessMethod::CoveringPkScan => store.pk_range_projected(
            &bt.table_name,
            None,
            true,
            None,
            true,
            filter.is_none(),
            needed_mask,
            filter,
            limit,
        ),
        AccessMethod::FullScan => {
            store.full_scan_projected(&bt.table_name, needed_mask, filter, limit)
        }
    }
}

fn col_type_key_len(col: &ColumnDef) -> usize {
    let base = match col.col_type {
        ColumnType::TinyInt => 1,
        ColumnType::Int | ColumnType::Date => 4,
        ColumnType::BigInt | ColumnType::Double | ColumnType::DateTime | ColumnType::Timestamp => 8,
        ColumnType::Decimal { .. } => 16,
        ColumnType::Varchar(n) => (n as usize) * 4 + 2,
        ColumnType::VarBinary(n) => (n as usize) + 2,
        ColumnType::Binary(n) => n as usize,
        ColumnType::Text | ColumnType::Blob | ColumnType::Json => 256,
    };
    base + usize::from(!col.not_null)
}

fn index_prefix_key_len(schema: &TableSchema, idx: &IndexDef, matched_cols: usize) -> usize {
    idx.columns
        .iter()
        .take(matched_cols)
        .map(|&c| col_type_key_len(&schema.columns[c]))
        .sum()
}

fn pk_prefix_key_len(schema: &TableSchema, matched_cols: usize) -> usize {
    schema
        .pk_cols()
        .iter()
        .take(matched_cols)
        .map(|&c| col_type_key_len(&schema.columns[c]))
        .sum()
}

fn bound_table_row_count(store: &mut QueryStore<'_>, bt: &BoundTable) -> Result<u64, SqlError> {
    match &bt.source {
        BoundTableSource::UserTable => store.table_row_count(&bt.table_name),
        BoundTableSource::VirtualTable => Ok(store
            .get_virtual_table(&bt.table_name)
            .map_or(0, |t| t.row_count() as u64)),
        BoundTableSource::Derived { rows } => Ok(rows.len() as u64),
        BoundTableSource::Cte { rows } => Ok(rows.len() as u64),
    }
}

#[allow(clippy::too_many_arguments)]
fn explain_select_rows(
    store: &mut QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    next_id: &mut i64,
    select_type: &str,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<Vec<Vec<Value>>, SqlError> {
    if depth > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            None,
        ));
    }
    let owned_ctes = if stmt.ctes.is_empty() {
        None
    } else {
        Some(materialize_ctes_validate(
            store, &stmt.ctes, ctx, params, None, ctes, depth,
        )?)
    };
    let active_ctes = owned_ctes.as_ref().or(ctes);
    let id = *next_id;
    *next_id += 1;
    let eff_select_type = if !stmt.ctes.is_empty() && select_type == "SIMPLE" {
        "PRIMARY"
    } else {
        select_type
    };

    let mut out_rows = if stmt.from.is_none() {
        let _ = expand_select_projection(
            stmt,
            None,
            Some(store),
            None,
            active_ctes,
            ctx,
            params,
            depth,
        )?;
        vec![vec![
            Value::BigInt(id),
            Value::Text(eff_select_type.to_owned()),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Text("No tables used".to_owned()),
        ]]
    } else {
        let scope = build_query_scope_readonly(store, active_ctes, stmt, ctx, params, depth)?;
        let expanded = expand_select_projection(
            stmt,
            Some(&scope),
            Some(store),
            None,
            active_ctes,
            ctx,
            params,
            depth,
        )?;
        let plan = build_plan(
            scope,
            stmt,
            &expanded,
            store,
            None,
            active_ctes,
            ctx,
            params,
            depth,
        )?;

        let mut main_rows = Vec::with_capacity(plan.scope.tables.len());

        // Base table EXPLAIN row.
        let base_bt = &plan.scope.tables[0];
        let total_base = bound_table_row_count(store, base_bt)?;
        let poss = if plan.base.possible_keys.is_empty() {
            Value::Null
        } else {
            Value::Text(plan.base.possible_keys.join(","))
        };

        let (access_type, key, key_len, ref_col, est_rows, mut extras): (
            &str,
            Value,
            Value,
            Value,
            Value,
            Vec<&str>,
        ) = match &plan.base.method {
            AccessMethod::Impossible => (
                "const",
                Value::Null,
                Value::Null,
                Value::Null,
                Value::BigInt(0),
                vec!["Impossible WHERE"],
            ),
            AccessMethod::PrimaryConst { covering, .. } => {
                let pk_cols = base_bt.schema.pk_cols();
                let klen = pk_prefix_key_len(&base_bt.schema, pk_cols.len());
                let refs = vec!["const"; pk_cols.len().max(1)].join(",");
                let mut ex = Vec::new();
                if *covering {
                    ex.push("Using index");
                }
                (
                    "const",
                    Value::Text("PRIMARY".to_owned()),
                    Value::Text(klen.to_string()),
                    Value::Text(refs),
                    Value::BigInt(1),
                    ex,
                )
            }
            AccessMethod::UniqueIndexConst {
                idx_pos,
                matched_cols,
                covering,
                ..
            } => {
                let idx = &base_bt.schema.indexes[*idx_pos];
                let klen = index_prefix_key_len(&base_bt.schema, idx, *matched_cols);
                let refs = vec!["const"; *matched_cols].join(",");
                let mut ex = Vec::new();
                if *covering {
                    ex.push("Using index");
                }
                (
                    "const",
                    Value::Text(idx.name.clone()),
                    Value::Text(klen.to_string()),
                    Value::Text(refs),
                    Value::BigInt(1),
                    ex,
                )
            }
            AccessMethod::SecondaryRef {
                idx_pos,
                matched_cols,
                covering,
                ..
            } => {
                let idx = &base_bt.schema.indexes[*idx_pos];
                let klen = index_prefix_key_len(&base_bt.schema, idx, *matched_cols);
                let refs = vec!["const"; *matched_cols].join(",");
                let mut ex = Vec::new();
                if plan.base.has_where && !*covering {
                    ex.push("Using where");
                }
                if *covering {
                    ex.push("Using index");
                }
                (
                    "ref",
                    Value::Text(idx.name.clone()),
                    Value::Text(klen.to_string()),
                    Value::Text(refs),
                    Value::BigInt((total_base / 10).max(1) as i64),
                    ex,
                )
            }
            AccessMethod::PrimaryRange {
                matched_cols,
                covering,
                ..
            } => {
                let klen = pk_prefix_key_len(&base_bt.schema, *matched_cols);
                let mut ex = vec!["Using where"];
                if *covering {
                    ex.push("Using index");
                }
                (
                    "range",
                    Value::Text("PRIMARY".to_owned()),
                    Value::Text(klen.to_string()),
                    Value::Null,
                    Value::BigInt((total_base / 4).max(1) as i64),
                    ex,
                )
            }
            AccessMethod::SecondaryRange {
                idx_pos,
                matched_cols,
                covering,
                ..
            } => {
                let idx = &base_bt.schema.indexes[*idx_pos];
                let klen = index_prefix_key_len(&base_bt.schema, idx, *matched_cols);
                let mut ex = vec!["Using where"];
                if *covering {
                    ex.push("Using index");
                }
                (
                    "range",
                    Value::Text(idx.name.clone()),
                    Value::Text(klen.to_string()),
                    Value::Null,
                    Value::BigInt((total_base / 4).max(1) as i64),
                    ex,
                )
            }
            AccessMethod::CoveringIndexScan { idx_pos } => {
                let idx = &base_bt.schema.indexes[*idx_pos];
                let klen = index_prefix_key_len(&base_bt.schema, idx, idx.columns.len());
                let mut ex = Vec::new();
                if plan.base.has_where {
                    ex.push("Using where");
                }
                ex.push("Using index");
                (
                    "index",
                    Value::Text(idx.name.clone()),
                    Value::Text(klen.to_string()),
                    Value::Null,
                    Value::BigInt(total_base as i64),
                    ex,
                )
            }
            AccessMethod::CoveringPkScan => {
                let klen = pk_prefix_key_len(&base_bt.schema, base_bt.schema.pk_cols().len());
                let mut ex = Vec::new();
                if plan.base.has_where {
                    ex.push("Using where");
                }
                ex.push("Using index");
                (
                    "index",
                    Value::Text("PRIMARY".to_owned()),
                    Value::Text(klen.to_string()),
                    Value::Null,
                    Value::BigInt(total_base as i64),
                    ex,
                )
            }
            AccessMethod::FullScan => {
                let mut ex = Vec::new();
                if plan.base.has_where {
                    ex.push("Using where");
                }
                (
                    "ALL",
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::BigInt(total_base as i64),
                    ex,
                )
            }
        };

        if plan.has_group_or_agg || plan.has_distinct || plan.has_window {
            extras.push("Using temporary");
        }
        if plan.has_order_by {
            extras.push("Using filesort");
        }

        main_rows.push(vec![
            Value::BigInt(id),
            Value::Text(eff_select_type.to_owned()),
            Value::Text(base_bt.alias.clone()),
            Value::Text(access_type.to_owned()),
            poss,
            key,
            key_len,
            ref_col,
            est_rows,
            if extras.is_empty() {
                Value::Null
            } else {
                Value::Text(extras.join("; "))
            },
        ]);

        // Joined table EXPLAIN rows.
        for step in &plan.joins {
            let bt = &plan.scope.tables[step.join_idx + 1];
            let total_inner = bound_table_row_count(store, bt)?;
            let jposs = if step.possible_keys.is_empty() {
                Value::Null
            } else {
                Value::Text(step.possible_keys.join(","))
            };
            let (jtype, jkey, jklen, jref, jrows, jextra) = match &step.method {
                JoinAccessMethod::PrimaryEqRef {
                    ref_label,
                    covering,
                    ..
                } => {
                    let klen = pk_prefix_key_len(&bt.schema, bt.schema.pk_cols().len());
                    (
                        "eq_ref",
                        Value::Text("PRIMARY".to_owned()),
                        Value::Text(klen.to_string()),
                        Value::Text(ref_label.clone()),
                        Value::BigInt(1),
                        if *covering {
                            Value::Text("Using index".to_owned())
                        } else {
                            Value::Null
                        },
                    )
                }
                JoinAccessMethod::SecondaryRef {
                    idx_pos,
                    key_sources,
                    is_eq_ref,
                    ref_labels,
                    covering,
                    ..
                } => {
                    let idx = &bt.schema.indexes[*idx_pos];
                    let klen = index_prefix_key_len(&bt.schema, idx, key_sources.len());
                    (
                        if *is_eq_ref { "eq_ref" } else { "ref" },
                        Value::Text(idx.name.clone()),
                        Value::Text(klen.to_string()),
                        Value::Text(ref_labels.join(",")),
                        Value::BigInt(if *is_eq_ref {
                            1
                        } else {
                            (total_inner / 10).max(1) as i64
                        }),
                        if *covering {
                            Value::Text("Using index".to_owned())
                        } else {
                            Value::Null
                        },
                    )
                }
                JoinAccessMethod::NestedLoopScan => (
                    "ALL",
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::BigInt(total_inner as i64),
                    if stmt.joins[step.join_idx].on.is_some() {
                        Value::Text("Using where; Using join buffer".to_owned())
                    } else {
                        Value::Text("Using join buffer".to_owned())
                    },
                ),
            };

            main_rows.push(vec![
                Value::BigInt(id),
                Value::Text(eff_select_type.to_owned()),
                Value::Text(bt.alias.clone()),
                Value::Text(jtype.to_owned()),
                jposs,
                jkey,
                jklen,
                jref,
                jrows,
                jextra,
            ]);
        }

        main_rows
    };

    if !stmt.ctes.is_empty() {
        let mut cte_rows = explain_cte_list(store, &stmt.ctes, next_id, ctes, ctx, params, depth)?;
        out_rows.append(&mut cte_rows);
    }

    Ok(out_rows)
}

#[allow(clippy::too_many_arguments)]
fn explain_cte_list(
    store: &mut QueryStore<'_>,
    ctes: &[CteDef<'_>],
    next_id: &mut i64,
    parent_ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<Vec<Vec<Value>>, SqlError> {
    let mut out = Vec::new();
    let mut inc_ctes = parent_ctes.cloned().unwrap_or_default();
    for cte in ctes {
        if cte.recursive && query_body_references_cte(&cte.query, cte.name.name.as_ref()) {
            let (schema, _, _) = validate_or_infer_recursive_cte(
                store, cte, ctx, params, None, &inc_ctes, depth, true,
            )?;
            inc_ctes.push(CteEntry {
                name: cte.name.name.as_ref().to_owned(),
                schema,
                rows: Arc::new(Vec::new()),
            });
            let mut cte_rows = explain_query_body_rows(
                store,
                &cte.query,
                next_id,
                "DERIVED",
                Some(&inc_ctes),
                ctx,
                params,
                depth + 1,
            )?;
            out.append(&mut cte_rows);
        } else {
            let mut cte_rows = explain_query_body_rows(
                store,
                &cte.query,
                next_id,
                "DERIVED",
                Some(&inc_ctes),
                ctx,
                params,
                depth + 1,
            )?;
            out.append(&mut cte_rows);
            let cols = validate_query_body_inner(
                store,
                &cte.query,
                ctx,
                params,
                None,
                Some(&inc_ctes),
                depth + 1,
            )?;
            let metas: Vec<ColumnMeta> = cols.into_iter().map(|c| c.meta).collect();
            let schema = build_cte_schema(cte, &metas)?;
            inc_ctes.push(CteEntry {
                name: cte.name.name.as_ref().to_owned(),
                schema,
                rows: Arc::new(Vec::new()),
            });
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn explain_query_body_rows(
    store: &mut QueryStore<'_>,
    body: &QueryBody<'_>,
    next_id: &mut i64,
    primary_select_type: &str,
    ctes: Option<&CteScope>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    depth: usize,
) -> Result<Vec<Vec<Value>>, SqlError> {
    if depth > ctx.config.max_nesting {
        return Err(SqlError::limit_exceeded(
            format!(
                "Expression nesting exceeds maximum depth of {}",
                ctx.config.max_nesting
            ),
            None,
        ));
    }
    match body {
        QueryBody::Select(stmt) => explain_select_rows(
            store,
            stmt,
            next_id,
            primary_select_type,
            ctes,
            ctx,
            params,
            depth,
        ),
        QueryBody::Union(u) => {
            let _ = validate_union_inner(store, u, ctx, params, None, ctes, depth)?;
            let owned_ctes = if u.ctes.is_empty() {
                None
            } else {
                Some(materialize_ctes_validate(
                    store, &u.ctes, ctx, params, None, ctes, depth,
                )?)
            };
            let active_ctes = owned_ctes.as_ref().or(ctes);
            let first_select_type = if primary_select_type == "SIMPLE" {
                "PRIMARY"
            } else {
                primary_select_type
            };
            let mut branch_ids = Vec::with_capacity(1 + u.branches.len());
            branch_ids.push(*next_id);
            let mut out = explain_select_rows(
                store,
                &u.first,
                next_id,
                first_select_type,
                active_ctes,
                ctx,
                params,
                depth,
            )?;
            for branch in &u.branches {
                branch_ids.push(*next_id);
                let mut part = explain_select_rows(
                    store,
                    &branch.select,
                    next_id,
                    "UNION",
                    active_ctes,
                    ctx,
                    params,
                    depth,
                )?;
                out.append(&mut part);
            }
            if !u.ctes.is_empty() {
                let mut cte_rows =
                    explain_cte_list(store, &u.ctes, next_id, ctes, ctx, params, depth)?;
                out.append(&mut cte_rows);
            }
            if u.branches.iter().any(|b| !b.all) {
                let mut union_table = String::from("<union");
                for (i, bid) in branch_ids.iter().enumerate() {
                    if i > 0 {
                        union_table.push(',');
                    }
                    union_table.push_str(&bid.to_string());
                }
                union_table.push('>');
                let mut extra = "Using temporary".to_owned();
                if !u.order_by.is_empty() {
                    extra.push_str("; Using filesort");
                }
                out.push(vec![
                    Value::Null,
                    Value::Text("UNION RESULT".to_owned()),
                    Value::Text(union_table),
                    Value::Text("ALL".to_owned()),
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Text(extra),
                ]);
            }
            Ok(out)
        }
    }
}

/// Executes `EXPLAIN <SELECT ... | UNION ...>` returning standard 10-column MySQL EXPLAIN metadata.
pub fn execute_explain(
    store: &mut QueryStore<'_>,
    body: &QueryBody<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<QueryOutput, SqlError> {
    let columns = vec![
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
    ];

    let mut next_id = 1i64;
    let rows = explain_query_body_rows(store, body, &mut next_id, "SIMPLE", None, ctx, params, 0)?;

    Ok(QueryOutput::Rows { columns, rows })
}

// ============================================================================
// Block B5: CHECK Constraint Validation, Evaluation, and Column Rewriting
// ============================================================================

fn check_expr_disallowed_constructs(
    expr: &Expr<'_>,
    constraint_name: &str,
    single_col_only: Option<&str>,
    table_name: &str,
) -> Result<(), SqlError> {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_) => Ok(()),
        ExprKind::Placeholder(_)
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::AssignUserVar { .. }
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::Aggregate { .. }
        | ExprKind::GroupConcat { .. }
        | ExprKind::Window { .. } => Err(SqlError::check_constraint_disallowed(
            constraint_name,
            "expression",
            Some(expr.span),
        )),
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            if let Some(s) = schema {
                let tname = table.as_ref().map_or("", |t| t.name.as_ref());
                return Err(SqlError::unknown_column(
                    &format!("{}.{}.{}", s.name, tname, column.name),
                    "check constraint",
                    Some(column.span),
                ));
            }
            if let Some(t) = table
                && !t.name.eq_ignore_ascii_case(table_name)
            {
                return Err(SqlError::unknown_column(
                    &format!("{}.{}", t.name, column.name),
                    "check constraint",
                    Some(column.span),
                ));
            }
            if let Some(allowed) = single_col_only
                && !column.name.eq_ignore_ascii_case(allowed)
            {
                return Err(SqlError::column_check_references_other(
                    constraint_name,
                    Some(column.span),
                ));
            }
            Ok(())
        }
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. } => {
            check_expr_disallowed_constructs(e, constraint_name, single_col_only, table_name)
        }
        ExprKind::Binary { left, right, .. } => {
            check_expr_disallowed_constructs(left, constraint_name, single_col_only, table_name)?;
            check_expr_disallowed_constructs(right, constraint_name, single_col_only, table_name)
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            check_expr_disallowed_constructs(base, constraint_name, single_col_only, table_name)?;
            check_expr_disallowed_constructs(amount, constraint_name, single_col_only, table_name)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            check_expr_disallowed_constructs(expr, constraint_name, single_col_only, table_name)?;
            check_expr_disallowed_constructs(low, constraint_name, single_col_only, table_name)?;
            check_expr_disallowed_constructs(high, constraint_name, single_col_only, table_name)
        }
        ExprKind::InList { expr, list, .. } => {
            check_expr_disallowed_constructs(expr, constraint_name, single_col_only, table_name)?;
            for item in list {
                check_expr_disallowed_constructs(
                    item,
                    constraint_name,
                    single_col_only,
                    table_name,
                )?;
            }
            Ok(())
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            check_expr_disallowed_constructs(expr, constraint_name, single_col_only, table_name)?;
            check_expr_disallowed_constructs(
                pattern,
                constraint_name,
                single_col_only,
                table_name,
            )?;
            if let Some(esc) = escape {
                check_expr_disallowed_constructs(
                    esc,
                    constraint_name,
                    single_col_only,
                    table_name,
                )?;
            }
            Ok(())
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            check_expr_disallowed_constructs(expr, constraint_name, single_col_only, table_name)?;
            check_expr_disallowed_constructs(pattern, constraint_name, single_col_only, table_name)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                check_expr_disallowed_constructs(op, constraint_name, single_col_only, table_name)?;
            }
            for (c, r) in when_clauses {
                check_expr_disallowed_constructs(c, constraint_name, single_col_only, table_name)?;
                check_expr_disallowed_constructs(r, constraint_name, single_col_only, table_name)?;
            }
            if let Some(el) = else_expr {
                check_expr_disallowed_constructs(el, constraint_name, single_col_only, table_name)?;
            }
            Ok(())
        }
        ExprKind::FuncCall { name, args } => {
            if name.eq_ignore_ascii_case("NOW")
                || name.eq_ignore_ascii_case("CURRENT_TIMESTAMP")
                || name.eq_ignore_ascii_case("CURRENT_DATE")
                || name.eq_ignore_ascii_case("LAST_INSERT_ID")
                || name.eq_ignore_ascii_case("VALUES")
            {
                return Err(SqlError::check_constraint_disallowed(
                    constraint_name,
                    "function",
                    Some(expr.span),
                ));
            }
            for a in args {
                check_expr_disallowed_constructs(a, constraint_name, single_col_only, table_name)?;
            }
            Ok(())
        }
    }
}

/// Validates a `CHECK (expr)` definition against `schema` (rejecting disallowed non-deterministic
/// functions, subqueries, aggregates, placeholders, unknown columns, and cross-column refs in
/// column-level constraints).
fn quote_sql_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn format_canonical_sql_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\0' => out.push_str("\\0"),
            '\x08' => out.push_str("\\b"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x1a' => out.push_str("\\Z"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Canonicalizes string literals in a `CHECK` constraint expression from the creator's
/// `no_backslash_escapes` SQL mode into standard backslash-escaping mode (`no_backslash_escapes = false`)
/// so stored `CHECK` predicates are immune to subsequent session `sql_mode` changes (`Finding #9`).
pub fn canonicalize_check_constraint_sql(expr_sql: &str, no_backslash_escapes: bool) -> String {
    let Ok(tokens) = Lexer::new(expr_sql, no_backslash_escapes).tokenize() else {
        return expr_sql.to_owned();
    };
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    for tok in &tokens {
        if let TokenKind::StrLit(decoded) = &tok.kind {
            replacements.push((
                tok.span.start,
                tok.span.end,
                format_canonical_sql_string(decoded.as_ref()),
            ));
        }
    }
    if replacements.is_empty() {
        return expr_sql.to_owned();
    }
    let mut out = String::with_capacity(expr_sql.len() + 16);
    let mut cursor = 0usize;
    for (start, end, rep) in replacements {
        out.push_str(&expr_sql[cursor..start]);
        out.push_str(&rep);
        cursor = end;
    }
    out.push_str(&expr_sql[cursor..]);
    out
}

/// Freezes all `SELECT *` and `table.*` wildcards inside a view definition SQL string into
/// explicit backtick-quoted column projections at `CREATE [OR REPLACE] VIEW` time (`SEC_0002`),
/// matching SQL standard and MySQL 8.4 so later `ALTER TABLE ADD COLUMN` cannot expose new columns.
/// Also schema-qualifies unqualified non-CTE table references when creating a view in `view_db`
/// while the session's active database differs from `view_db`.
pub fn freeze_view_definition_wildcards(
    store: &QueryStore<'_>,
    definition_sql: &str,
    view_db: &str,
    ctx: EvalCtx<'_>,
) -> Result<String, SqlError> {
    let body = parse_query_body_standalone(definition_sql, ctx.config)?;
    let qualify_db = ctx
        .config
        .database
        .as_deref()
        .filter(|sdb| !sdb.eq_ignore_ascii_case(view_db));
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    collect_query_body_wildcard_rewrites(
        store,
        &body,
        ctx,
        None,
        None,
        0,
        qualify_db,
        false,
        &mut replacements,
    )?;
    if replacements.is_empty() {
        return Ok(definition_sql.to_owned());
    }
    replacements.sort_by_key(|(start, end, _)| (*start, *end));
    let mut out = String::with_capacity(definition_sql.len() + 64);
    let mut cursor = 0usize;
    for (start, end, rep) in replacements {
        if start < cursor {
            continue;
        }
        out.push_str(&definition_sql[cursor..start]);
        out.push_str(&rep);
        cursor = end;
    }
    out.push_str(&definition_sql[cursor..]);
    let max_stored = ctx.config.max_sql_bytes.max(MAX_STORED_SQL_BYTES);
    if out.len() > max_stored {
        return Err(SqlError::limit_exceeded(
            format!("Expanded view definition exceeds maximum stored size of {max_stored} bytes"),
            None,
        ));
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn collect_query_body_wildcard_rewrites(
    store: &QueryStore<'_>,
    body: &QueryBody<'_>,
    ctx: EvalCtx<'_>,
    outer: Option<&OuterScope<'_>>,
    outer_ctes: Option<&CteScope>,
    depth: usize,
    qualify_db: Option<&str>,
    skip_wildcards: bool,
    replacements: &mut Vec<(usize, usize, String)>,
) -> Result<(), SqlError> {
    if depth > ctx.config.max_nesting {
        return Ok(());
    }
    match body {
        QueryBody::Select(sel) => collect_select_wildcard_rewrites(
            store,
            sel,
            ctx,
            outer,
            outer_ctes,
            depth,
            qualify_db,
            skip_wildcards,
            replacements,
        ),
        QueryBody::Union(u) => {
            let owned_ctes = if u.ctes.is_empty() {
                None
            } else {
                collect_cte_wildcard_rewrites(
                    store,
                    &u.ctes,
                    ctx,
                    outer,
                    outer_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
                Some(materialize_ctes_validate(
                    store,
                    &u.ctes,
                    ctx,
                    &[],
                    outer,
                    outer_ctes,
                    depth,
                )?)
            };
            let active_ctes = owned_ctes.as_ref().or(outer_ctes);
            collect_select_wildcard_rewrites(
                store,
                &u.first,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                skip_wildcards,
                replacements,
            )?;
            for branch in &u.branches {
                collect_select_wildcard_rewrites(
                    store,
                    &branch.select,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    skip_wildcards,
                    replacements,
                )?;
            }
            for ob in &u.order_by {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    &ob.expr,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_cte_wildcard_rewrites(
    store: &QueryStore<'_>,
    ctes: &[CteDef<'_>],
    ctx: EvalCtx<'_>,
    outer: Option<&OuterScope<'_>>,
    outer_ctes: Option<&CteScope>,
    depth: usize,
    qualify_db: Option<&str>,
    replacements: &mut Vec<(usize, usize, String)>,
) -> Result<(), SqlError> {
    let mut progressive = outer_ctes.cloned().unwrap_or_default();
    for cte in ctes {
        collect_query_body_wildcard_rewrites(
            store,
            &cte.query,
            ctx,
            outer,
            Some(&progressive),
            depth + 1,
            qualify_db,
            false,
            replacements,
        )?;
        let single_scope = materialize_ctes_validate(
            store,
            std::slice::from_ref(cte),
            ctx,
            &[],
            outer,
            Some(&progressive),
            depth,
        )?;
        progressive = single_scope;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_expr_subquery_wildcard_rewrites(
    store: &QueryStore<'_>,
    expr: &Expr<'_>,
    ctx: EvalCtx<'_>,
    outer: Option<&OuterScope<'_>>,
    active_ctes: Option<&CteScope>,
    depth: usize,
    qualify_db: Option<&str>,
    replacements: &mut Vec<(usize, usize, String)>,
) -> Result<(), SqlError> {
    match &expr.kind {
        ExprKind::ScalarSubquery(q) => collect_query_body_wildcard_rewrites(
            store,
            q,
            ctx,
            outer,
            active_ctes,
            depth + 1,
            qualify_db,
            false,
            replacements,
        ),
        ExprKind::InSubquery { expr, query, .. } => {
            collect_expr_subquery_wildcard_rewrites(
                store,
                expr,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            collect_query_body_wildcard_rewrites(
                store,
                query,
                ctx,
                outer,
                active_ctes,
                depth + 1,
                qualify_db,
                false,
                replacements,
            )
        }
        // `EXISTS (SELECT * FROM ...)` never projects columns; leave projection wildcards
        // untouched per MySQL 8.4, but still qualify cross-DB unqualified table names if needed.
        ExprKind::Exists { query, .. } => {
            if qualify_db.is_some() {
                collect_query_body_wildcard_rewrites(
                    store,
                    query,
                    ctx,
                    outer,
                    active_ctes,
                    depth + 1,
                    qualify_db,
                    true,
                    replacements,
                )
            } else {
                Ok(())
            }
        }
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. } => collect_expr_subquery_wildcard_rewrites(
            store,
            e,
            ctx,
            outer,
            active_ctes,
            depth,
            qualify_db,
            replacements,
        ),
        ExprKind::Binary { left, right, .. } => {
            collect_expr_subquery_wildcard_rewrites(
                store,
                left,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            collect_expr_subquery_wildcard_rewrites(
                store,
                right,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            collect_expr_subquery_wildcard_rewrites(
                store,
                base,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            collect_expr_subquery_wildcard_rewrites(
                store,
                amount,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            collect_expr_subquery_wildcard_rewrites(
                store,
                expr,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            collect_expr_subquery_wildcard_rewrites(
                store,
                low,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            collect_expr_subquery_wildcard_rewrites(
                store,
                high,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )
        }
        ExprKind::InList { expr, list, .. } => {
            collect_expr_subquery_wildcard_rewrites(
                store,
                expr,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            for it in list {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    it,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            Ok(())
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            collect_expr_subquery_wildcard_rewrites(
                store,
                expr,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            collect_expr_subquery_wildcard_rewrites(
                store,
                pattern,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            if let Some(esc) = escape {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    esc,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            Ok(())
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(op) = operand {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    op,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            for (c, r) in when_clauses {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    c,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    r,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            if let Some(el) = else_expr {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    el,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            Ok(())
        }
        ExprKind::FuncCall { args, .. } => {
            for a in args {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    a,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            Ok(())
        }
        ExprKind::Aggregate { arg, .. } => {
            if let Some(a) = arg {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    a,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            Ok(())
        }
        ExprKind::Window { args, over, .. } => {
            for a in args {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    a,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            for p in &over.partition_by {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    p,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            for ob in &over.order_by {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    &ob.expr,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            Ok(())
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            for e in exprs {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    e,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            for ob in order_by {
                collect_expr_subquery_wildcard_rewrites(
                    store,
                    &ob.expr,
                    ctx,
                    outer,
                    active_ctes,
                    depth,
                    qualify_db,
                    replacements,
                )?;
            }
            Ok(())
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            collect_expr_subquery_wildcard_rewrites(
                store,
                expr,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            collect_expr_subquery_wildcard_rewrites(
                store,
                pattern,
                ctx,
                outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )
        }
        ExprKind::AssignUserVar { value, .. } => collect_expr_subquery_wildcard_rewrites(
            store,
            value,
            ctx,
            outer,
            active_ctes,
            depth,
            qualify_db,
            replacements,
        ),
        _ => Ok(()),
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_select_wildcard_rewrites(
    store: &QueryStore<'_>,
    sel: &SelectStmt<'_>,
    ctx: EvalCtx<'_>,
    outer: Option<&OuterScope<'_>>,
    outer_ctes: Option<&CteScope>,
    depth: usize,
    qualify_db: Option<&str>,
    skip_wildcards: bool,
    replacements: &mut Vec<(usize, usize, String)>,
) -> Result<(), SqlError> {
    let owned_ctes = if sel.ctes.is_empty() {
        None
    } else {
        collect_cte_wildcard_rewrites(
            store,
            &sel.ctes,
            ctx,
            outer,
            outer_ctes,
            depth,
            qualify_db,
            replacements,
        )?;
        Some(materialize_ctes_validate(
            store,
            &sel.ctes,
            ctx,
            &[],
            outer,
            outer_ctes,
            depth,
        )?)
    };
    let active_ctes = owned_ctes.as_ref().or(outer_ctes);

    if let Some(ref from_ref) = sel.from {
        match &from_ref.source {
            TableSource::Named { schema, name } => {
                if schema.is_none()
                    && let Some(sdb) = qualify_db
                    && !active_ctes.is_some_and(|c| c.find(name.name.as_ref()).is_some())
                {
                    replacements.push((
                        name.span.start,
                        name.span.start,
                        format!("{}.", quote_sql_ident(sdb)),
                    ));
                }
            }
            TableSource::Derived(sub) => {
                collect_query_body_wildcard_rewrites(
                    store,
                    sub,
                    ctx,
                    None,
                    active_ctes,
                    depth + 1,
                    qualify_db,
                    false,
                    replacements,
                )?;
            }
        }
    }
    for j in &sel.joins {
        match &j.table.source {
            TableSource::Named { schema, name } => {
                if schema.is_none()
                    && let Some(sdb) = qualify_db
                    && !active_ctes.is_some_and(|c| c.find(name.name.as_ref()).is_some())
                {
                    replacements.push((
                        name.span.start,
                        name.span.start,
                        format!("{}.", quote_sql_ident(sdb)),
                    ));
                }
            }
            TableSource::Derived(sub) => {
                collect_query_body_wildcard_rewrites(
                    store,
                    sub,
                    ctx,
                    None,
                    active_ctes,
                    depth + 1,
                    qualify_db,
                    false,
                    replacements,
                )?;
            }
        }
    }

    let scope_opt = if sel.from.is_some() {
        Some(build_query_scope_readonly(
            store,
            active_ctes,
            sel,
            ctx,
            &[],
            depth,
        )?)
    } else {
        None
    };
    let child_outer = scope_opt.as_ref().map(|sc| OuterScope::Scope {
        scope: sc,
        parent: outer,
    });
    let eff_outer = child_outer.as_ref().or(outer);

    for j in &sel.joins {
        if let Some(ref on_expr) = j.on {
            collect_expr_subquery_wildcard_rewrites(
                store,
                on_expr,
                ctx,
                eff_outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
        }
    }

    if !skip_wildcards && let Some(ref scope) = scope_opt {
        for item in &sel.projection {
            if let SelectProjectionItem::Wildcard {
                schema,
                table,
                span,
            } = item
            {
                let mut cols_sql = Vec::new();
                let format_table_qual = |bt: &BoundTable| -> String {
                    let dup_alias = scope
                        .tables
                        .iter()
                        .filter(|other| other.alias.eq_ignore_ascii_case(&bt.alias))
                        .count()
                        > 1;
                    if (schema.is_some() || dup_alias)
                        && !bt.has_explicit_alias
                        && let Some(ref db) = bt.db_name
                    {
                        format!("{}.{}", quote_sql_ident(db), quote_sql_ident(&bt.alias))
                    } else {
                        quote_sql_ident(&bt.alias)
                    }
                };
                match table {
                    None => {
                        for bt in &scope.tables {
                            let qtbl = format_table_qual(bt);
                            for col in &bt.schema.columns {
                                cols_sql.push(format!("{qtbl}.{}", quote_sql_ident(&col.name)));
                            }
                        }
                    }
                    Some(t_ident) => {
                        let tname = t_ident.name.as_ref();
                        let matched = scope.tables.iter().find(|bt| match schema {
                            Some(s_ident) => {
                                !bt.has_explicit_alias
                                    && bt.db_name.as_deref().is_some_and(|d| {
                                        d.eq_ignore_ascii_case(s_ident.name.as_ref())
                                    })
                                    && bt.alias.eq_ignore_ascii_case(tname)
                            }
                            None => bt.alias.eq_ignore_ascii_case(tname),
                        });
                        if let Some(bt) = matched {
                            let qtbl = format_table_qual(bt);
                            for col in &bt.schema.columns {
                                cols_sql.push(format!("{qtbl}.{}", quote_sql_ident(&col.name)));
                            }
                        }
                    }
                }
                if !cols_sql.is_empty() {
                    replacements.push((span.start, span.end, cols_sql.join(", ")));
                }
            }
        }
    }

    for item in &sel.projection {
        if let SelectProjectionItem::Expr {
            expr,
            alias,
            raw_text,
        } = item
        {
            let before = replacements.len();
            collect_expr_subquery_wildcard_rewrites(
                store,
                expr,
                ctx,
                eff_outer,
                active_ctes,
                depth,
                qualify_db,
                replacements,
            )?;
            // Preserve the original unaliased column name whenever an inner wildcard inside this
            // projection expression was rewritten so outer derived-table references and view
            // output column names never vanish (`Finding #1`).
            if alias.is_none() && replacements.len() > before {
                replacements.push((
                    expr.span.end,
                    expr.span.end,
                    format!(" AS {}", quote_sql_ident(raw_text)),
                ));
            }
        }
    }
    if let Some(ref w) = sel.where_clause {
        collect_expr_subquery_wildcard_rewrites(
            store,
            w,
            ctx,
            eff_outer,
            active_ctes,
            depth,
            qualify_db,
            replacements,
        )?;
    }
    for g in &sel.group_by {
        collect_expr_subquery_wildcard_rewrites(
            store,
            g,
            ctx,
            eff_outer,
            active_ctes,
            depth,
            qualify_db,
            replacements,
        )?;
    }
    if let Some(ref h) = sel.having {
        collect_expr_subquery_wildcard_rewrites(
            store,
            h,
            ctx,
            eff_outer,
            active_ctes,
            depth,
            qualify_db,
            replacements,
        )?;
    }
    for ob in &sel.order_by {
        collect_expr_subquery_wildcard_rewrites(
            store,
            &ob.expr,
            ctx,
            eff_outer,
            active_ctes,
            depth,
            qualify_db,
            replacements,
        )?;
    }
    Ok(())
}

/// Validates a `CHECK` constraint expression against `schema` under the creator's SQL mode,
/// returning the canonicalized (`no_backslash_escapes = false`) SQL string for storage.
pub fn validate_check_constraint_expr(
    constraint_name: &str,
    expr_sql: &str,
    schema: &TableSchema,
    ctx: EvalCtx<'_>,
    single_col_only: Option<&str>,
) -> Result<String, SqlError> {
    let expr = parse_expr_standalone(expr_sql, ctx.config)?;
    check_expr_disallowed_constructs(&expr, constraint_name, single_col_only, &schema.name)?;
    validate_single_table_expr(&expr, Some(schema), ctx, &[], "check constraint")?;
    let canonical = canonicalize_check_constraint_sql(expr_sql, ctx.config.no_backslash_escapes);
    let max_stored = ctx.config.max_sql_bytes.max(MAX_STORED_SQL_BYTES);
    if canonical.len() > max_stored {
        return Err(SqlError::limit_exceeded(
            format!(
                "Canonicalized CHECK constraint '{constraint_name}' exceeds maximum stored size of {max_stored} bytes"
            ),
            None,
        ));
    }
    Ok(canonical)
}

/// Re-validates an already-stored (canonical `no_backslash_escapes = false`) `CHECK` constraint
/// expression against `schema` (independent of the caller's live `NO_BACKSLASH_ESCAPES` setting).
pub fn validate_stored_check_constraint_expr(
    constraint_name: &str,
    expr_sql: &str,
    schema: &TableSchema,
    ctx: EvalCtx<'_>,
) -> Result<(), SqlError> {
    let canonical_cfg = SessionConfig {
        no_backslash_escapes: false,
        ..ctx.config.clone()
    };
    let canonical_ctx = EvalCtx {
        config: &canonical_cfg,
        ..ctx
    };
    let expr = parse_expr_standalone(expr_sql, &canonical_cfg)?;
    check_expr_disallowed_constructs(&expr, constraint_name, None, &schema.name)?;
    validate_single_table_expr(&expr, Some(schema), canonical_ctx, &[], "check constraint")?;
    Ok(())
}

/// Evaluates all `CHECK` constraints defined on `schema` against `row`.
/// Per SQL standard / MySQL 8.4: `TRUE` and `UNKNOWN` (`NULL`) pass; only `FALSE` fails with 3819.
/// Stored `CHECK` SQL is always parsed under canonical `no_backslash_escapes = false` mode so
/// changing a writer's session `NO_BACKSLASH_ESCAPES` cannot alter stored predicates.
pub fn eval_check_constraints(
    schema: &TableSchema,
    row: &[Value],
    ctx: EvalCtx<'_>,
    _span: Option<Span>,
) -> Result<(), SqlError> {
    if schema.check_constraints.is_empty() {
        return Ok(());
    }
    let canonical_cfg = SessionConfig {
        no_backslash_escapes: false,
        ..ctx.config.clone()
    };
    let canonical_ctx = EvalCtx {
        config: &canonical_cfg,
        ..ctx
    };
    let scope = QueryScope::single_table(schema.clone(), TableLayoutMode::Clustered, false);
    for chk in &schema.check_constraints {
        let expr = parse_expr_standalone(&chk.expr_sql, &canonical_cfg)?;
        let res = eval_bool_inner(
            &expr,
            Some(&scope),
            EvalSource::Row(row),
            None,
            canonical_ctx,
            &[],
            "check constraint",
        )?;
        if res == TriBool::False {
            return Err(SqlError::check_constraint_violated(&chk.name));
        }
    }
    Ok(())
}

fn expr_references_column(expr: &Expr<'_>, col_name: &str) -> bool {
    match &expr.kind {
        ExprKind::Column { column, .. } => column.name.eq_ignore_ascii_case(col_name),
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. } => false,
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. }
        | ExprKind::InSubquery { expr: e, .. } => expr_references_column(e, col_name),
        ExprKind::Binary { left, right, .. } => {
            expr_references_column(left, col_name) || expr_references_column(right, col_name)
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            expr_references_column(expr, col_name) || expr_references_column(pattern, col_name)
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_references_column(base, col_name) || expr_references_column(amount, col_name)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            expr_references_column(expr, col_name)
                || expr_references_column(low, col_name)
                || expr_references_column(high, col_name)
        }
        ExprKind::InList { expr, list, .. } => {
            expr_references_column(expr, col_name)
                || list.iter().any(|i| expr_references_column(i, col_name))
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_references_column(expr, col_name)
                || expr_references_column(pattern, col_name)
                || escape
                    .as_deref()
                    .is_some_and(|e| expr_references_column(e, col_name))
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_some_and(|e| expr_references_column(e, col_name))
                || when_clauses.iter().any(|(c, r)| {
                    expr_references_column(c, col_name) || expr_references_column(r, col_name)
                })
                || else_expr
                    .as_deref()
                    .is_some_and(|e| expr_references_column(e, col_name))
        }
        ExprKind::FuncCall { args, .. } => args.iter().any(|a| expr_references_column(a, col_name)),
        ExprKind::Aggregate { arg, .. } => arg
            .as_deref()
            .is_some_and(|a| expr_references_column(a, col_name)),
        ExprKind::Window { args, over, .. } => {
            args.iter().any(|a| expr_references_column(a, col_name))
                || over
                    .partition_by
                    .iter()
                    .any(|p| expr_references_column(p, col_name))
                || over
                    .order_by
                    .iter()
                    .any(|ob| expr_references_column(&ob.expr, col_name))
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            exprs.iter().any(|e| expr_references_column(e, col_name))
                || order_by
                    .iter()
                    .any(|ob| expr_references_column(&ob.expr, col_name))
        }
    }
}

/// Returns `true` if `expr_sql` references column `col_name` (case-insensitive).
pub fn check_constraint_references_column(expr_sql: &str, col_name: &str) -> bool {
    parse_expr_standalone(expr_sql, &SessionConfig::default())
        .map(|expr| expr_references_column(&expr, col_name))
        .unwrap_or(false)
}

/// Token-accurately rewrites column references from `old_col` to `new_col` in a `CHECK` expression
/// SQL string (never modifying string literals or function names).
pub fn rewrite_check_constraint_column(
    expr_sql: &str,
    table_name: &str,
    old_col: &str,
    new_col: &str,
) -> String {
    let Ok(tokens) = Lexer::new(expr_sql, false).tokenize() else {
        return expr_sql.to_owned();
    };
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        let ident_name: &str = match &tok.kind {
            TokenKind::Word(s) => s,
            TokenKind::QuotedIdent(s) => s.as_ref(),
            _ => continue,
        };
        if !ident_name.eq_ignore_ascii_case(old_col) {
            continue;
        }
        // Skip function calls like `old_col(...)`.
        if matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::LParen)) {
            continue;
        }
        // If preceded by `.`, only rewrite when qualified by `table_name`.
        if i >= 1 && matches!(tokens[i - 1].kind, TokenKind::Dot) {
            let qualifies_table = i >= 2
                && match &tokens[i - 2].kind {
                    TokenKind::Word(t) => t.eq_ignore_ascii_case(table_name),
                    TokenKind::QuotedIdent(t) => t.eq_ignore_ascii_case(table_name),
                    _ => false,
                };
            if !qualifies_table {
                continue;
            }
        }
        let replacement = quote_sql_ident(new_col);
        replacements.push((tok.span.start, tok.span.end, replacement));
    }
    if replacements.is_empty() {
        return expr_sql.to_owned();
    }
    let mut out = String::with_capacity(expr_sql.len());
    let mut cursor = 0usize;
    for (start, end, rep) in replacements {
        out.push_str(&expr_sql[cursor..start]);
        out.push_str(&rep);
        cursor = end;
    }
    out.push_str(&expr_sql[cursor..]);
    out
}

/// Token-accurately rewrites table qualifiers (`old_table.col` -> `` `new_table`.col ``) in a
/// stored canonical `CHECK` expression SQL string on `RENAME TABLE` / `ALTER TABLE ... RENAME TO`.
pub fn rewrite_check_constraint_table(expr_sql: &str, old_table: &str, new_table: &str) -> String {
    let Ok(tokens) = Lexer::new(expr_sql, false).tokenize() else {
        return expr_sql.to_owned();
    };
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    for (i, tok) in tokens.iter().enumerate() {
        let ident_name: &str = match &tok.kind {
            TokenKind::Word(s) => s,
            TokenKind::QuotedIdent(s) => s.as_ref(),
            _ => continue,
        };
        if !ident_name.eq_ignore_ascii_case(old_table) {
            continue;
        }
        // Only rewrite table qualifiers immediately followed by `.` (and not preceded by `.`).
        if !matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Dot)) {
            continue;
        }
        if i >= 1 && matches!(tokens[i - 1].kind, TokenKind::Dot) {
            continue;
        }
        replacements.push((tok.span.start, tok.span.end, quote_sql_ident(new_table)));
    }
    if replacements.is_empty() {
        return expr_sql.to_owned();
    }
    let mut out = String::with_capacity(expr_sql.len() + 16);
    let mut cursor = 0usize;
    for (start, end, rep) in replacements {
        out.push_str(&expr_sql[cursor..start]);
        out.push_str(&rep);
        cursor = end;
    }
    out.push_str(&expr_sql[cursor..]);
    out
}
