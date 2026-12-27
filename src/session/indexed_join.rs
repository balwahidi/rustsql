//! Indexed outer scans and join-key index probes for multi-table DML and locking reads.
//!
//! Instead of unconditionally full-scanning every table in a multi-table `UPDATE`, `DELETE`, or
//! joined `SELECT ... FOR UPDATE/SHARE`, this module:
//! 1. Uses single-table `WHERE` conjuncts on non-nullable slots to plan PK or secondary index
//!    range scans via `plan_dml_row_ranges`.
//! 2. Extracts constant probe keys from pure-literal `Derived` tables (`SELECT ... UNION ALL ...`
//!    with no `FROM` clause) joined by equality onto an indexed user table.
//! 3. Propagates join keys across safe equi-join edges (`INNER`, `CROSS`, `LEFT`, `RIGHT`, and
//!    non-nullable `WHERE` equalities) to probe PK or secondary indexes on remaining tables.
//! 4. Falls back to `scan_latest_canonical_rows` for any slot without a safe bounded index plan.
//!
//! Every scanned row still passes through the full `eval_keyed_join_with_store` predicate and
//! lock-reverify pipeline, preserving exact SQL, MVCC, and concurrency semantics.

use std::collections::{BTreeMap, HashSet};

use crate::ast::{
    BinaryOp, Expr, ExprKind, JoinClause, JoinType, QueryBody, SelectProjectionItem, SelectStmt,
    SetOpKind, TableRef, TableSource,
};
use crate::catalog::{Catalog, ColumnDef, IndexKeyPart, SharedCatalog};
use crate::error::SqlError;
use crate::exec::{
    EvalCtx, KeyRange, expr_has_subquery, expr_has_user_var_assign, plan_dml_row_ranges,
    prefix_supports_lookup, table_nullable_from_joins,
};
use crate::storage::format::{encode_index_col, encode_index_col_with_prefix, next_prefix_key};
use crate::storage::mvcc::{KeyBounds, RowMutation, TxWriteBuffer};
use crate::storage::{KeyedRow, encode_raw_pk_val};
use crate::types::{ColumnType, Value};

use super::{CachedTableMeta, scan_latest_canonical_rows};

/// Maximum distinct probe keys before falling back to a full scan + hash join.
const MAX_PROBE_KEYS: usize = 4096;

pub(super) struct JoinSlot<'a> {
    pub(super) table: &'a TableRef<'a>,
    pub(super) meta: Option<&'a CachedTableMeta>,
}

#[derive(Clone, Copy)]
enum ProbeIndex {
    SinglePk(usize),
    CompositePkFirst(usize),
    SecondaryFirst {
        idx_pos: usize,
        col_idx: usize,
        prefix_len: Option<u32>,
    },
}

impl ProbeIndex {
    fn idx_pos(self) -> Option<usize> {
        match self {
            Self::SinglePk(_) | Self::CompositePkFirst(_) => None,
            Self::SecondaryFirst { idx_pos, .. } => Some(idx_pos),
        }
    }
}

/// Loads rows for each user-table slot using indexed WHERE scans and join-key index probes
/// whenever safe, falling back to `scan_latest_canonical_rows` for unindexed slots.
#[allow(clippy::too_many_arguments)]
pub(super) fn load_join_slots(
    cat: &mut Catalog,
    sc: &SharedCatalog,
    write_buf: &TxWriteBuffer,
    slots: &[JoinSlot<'_>],
    joins: &[JoinClause<'_>],
    where_clause: Option<&Expr<'_>>,
    skipped: Option<&HashSet<(u32, Vec<u8>)>>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Vec<Option<Vec<KeyedRow>>>, SqlError> {
    let mut loaded: Vec<Option<Vec<KeyedRow>>> = vec![None; slots.len()];

    let has_user_var_assign = where_clause.is_some_and(expr_has_user_var_assign)
        || joins
            .iter()
            .any(|j| j.on.as_ref().is_some_and(expr_has_user_var_assign));
    let all_ons_error_free = joins.iter().enumerate().all(|(i, j)| {
        implicit_join_is_error_free(j, i + 1, slots)
            && j.on
                .as_ref()
                .is_none_or(|on| on_is_error_free(on, slots, params))
    });

    let has_staged = cat
        .persistent_store_mut()
        .is_some_and(|s| s.has_staged_commits());

    if !ctx.config.force_full_scan && !has_staged && !has_user_var_assign && all_ons_error_free {
        let nullable: Vec<bool> = (0..slots.len())
            .map(|s| table_nullable_from_joins(joins, s))
            .collect();

        // Step A: WHERE-driven index range scan on each eligible non-nullable user table slot.
        if let Some(w) = where_clause {
            let mut and_terms = Vec::new();
            flatten_and_terms(w, &mut and_terms);

            for (s, slot) in slots.iter().enumerate() {
                if nullable[s] {
                    continue;
                }
                let Some(meta) = eligible_meta(slot) else {
                    continue;
                };
                let slot_terms: Vec<&Expr<'_>> = and_terms
                    .iter()
                    .copied()
                    .filter(|term| expr_references_only_slot(term, s, slots))
                    .collect();
                if slot_terms.is_empty() {
                    continue;
                }
                let alias = table_slot_alias(slot.table);
                let mut slot_ctx = ctx;
                slot_ctx.dml_target_db = Some(meta.db_name.as_str());
                let stats = sc.cached_table_stats(&meta.storage_key);
                let planned = if slot_terms.len() == 1 {
                    plan_dml_row_ranges(
                        slot_terms[0],
                        &meta.schema,
                        alias,
                        meta.layout_mode,
                        stats,
                        slot_ctx,
                        params,
                    )
                } else {
                    let combined = fold_and_exprs(&slot_terms);
                    plan_dml_row_ranges(
                        &combined,
                        &meta.schema,
                        alias,
                        meta.layout_mode,
                        stats,
                        slot_ctx,
                        params,
                    )
                };
                if let Some(row_ranges) = planned {
                    let rows = scan_slot_ranges(
                        cat,
                        meta,
                        write_buf,
                        row_ranges.idx_pos,
                        &row_ranges.ranges,
                        skipped,
                        ctx,
                    )?;
                    loaded[s] = Some(rows);
                }
            }
        }

        // Collect safe equi-join edges across ON clauses and non-nullable WHERE conjuncts.
        let (table_edges, derived_edges) =
            collect_join_edges(slots, joins, where_clause, &nullable);

        // Step B: Pure-literal Derived tables (e.g. `JOIN (SELECT ? AS id ... UNION ALL ...)`)
        // driving PK/secondary index probes on joined user tables.
        for &(src, src_col_name, dst, dst_col) in &derived_edges {
            if loaded[dst].is_some() {
                continue;
            }
            let Some(dst_meta) = eligible_meta(&slots[dst]) else {
                continue;
            };
            let Some(probe_idx) = find_probe_index(dst_meta, dst_col) else {
                continue;
            };
            let TableSource::Derived(query) = &slots[src].table.source else {
                continue;
            };
            let Some(raw_vals) = extract_pure_literal_derived_col(query, src_col_name, params)
            else {
                continue;
            };
            let dst_col_def = &dst_meta.schema.columns[dst_col];
            if let Some(ranges) =
                build_probe_ranges_from_literals(dst_meta, probe_idx, dst_col_def, &raw_vals)
            {
                let rows = scan_slot_ranges(
                    cat,
                    dst_meta,
                    write_buf,
                    probe_idx.idx_pos(),
                    &ranges,
                    skipped,
                    ctx,
                )?;
                loaded[dst] = Some(rows);
            }
        }

        // Step C: Fixed-point join-key-driven index probes from already-loaded user table slots.
        loop {
            let mut progressed = false;
            for &(src, src_col, dst, dst_col) in &table_edges {
                if loaded[dst].is_some() {
                    continue;
                }
                let Some(src_rows) = loaded[src].as_ref() else {
                    continue;
                };
                let Some(src_meta) = slots[src].meta else {
                    continue;
                };
                let Some(dst_meta) = eligible_meta(&slots[dst]) else {
                    continue;
                };
                let Some(probe_idx) = find_probe_index(dst_meta, dst_col) else {
                    continue;
                };
                let src_col_def = &src_meta.schema.columns[src_col];
                let dst_col_def = &dst_meta.schema.columns[dst_col];
                if !probe_types_compatible(src_col_def, dst_col_def) {
                    continue;
                }
                let Some(ranges) = build_probe_ranges_from_rows(
                    dst_meta,
                    probe_idx,
                    src_col,
                    src_col_def,
                    dst_col_def,
                    src_rows,
                ) else {
                    continue;
                };
                let rows = scan_slot_ranges(
                    cat,
                    dst_meta,
                    write_buf,
                    probe_idx.idx_pos(),
                    &ranges,
                    skipped,
                    ctx,
                )?;
                loaded[dst] = Some(rows);
                progressed = true;
            }
            if !progressed {
                break;
            }
        }
    }

    // Fallback: full scan for any remaining unloaded user table slot.
    for (s, slot) in slots.iter().enumerate() {
        if loaded[s].is_some() {
            continue;
        }
        let Some(meta) = slot.meta else {
            continue;
        };
        let mut rows = scan_latest_canonical_rows(
            cat,
            &meta.storage_key,
            &meta.schema,
            meta.layout_mode,
            meta.table_id,
            write_buf,
        )?;
        if let Some(skipped) = skipped
            && !skipped.is_empty()
        {
            rows.retain(|(ck, _)| !skipped.contains(&(meta.table_id, ck.clone())));
        }
        loaded[s] = Some(rows);
    }

    Ok(loaded)
}

fn eligible_meta<'a>(slot: &JoinSlot<'a>) -> Option<&'a CachedTableMeta> {
    let meta = slot.meta?;
    if !slot.table.index_hints.is_empty() || meta.schema.has_virtual_column() {
        return None;
    }
    Some(meta)
}

fn table_slot_alias<'a>(table: &'a TableRef<'a>) -> Option<&'a str> {
    table
        .alias
        .as_ref()
        .map(|a| a.name.as_ref())
        .or_else(|| match &table.source {
            TableSource::Named { name, .. } => Some(name.name.as_ref()),
            TableSource::Derived(_) => None,
        })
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

fn fold_and_exprs<'a>(terms: &[&Expr<'a>]) -> Expr<'a> {
    let mut iter = terms.iter();
    let mut acc = (*iter.next().expect("non-empty terms")).clone();
    for term in iter {
        let span = acc.span;
        acc = Expr {
            kind: ExprKind::Binary {
                op: BinaryOp::And,
                left: Box::new(acc),
                right: Box::new((*term).clone()),
            },
            span,
        };
    }
    acc
}

fn resolve_slot_by_qualifier(
    schema: Option<&str>,
    table: &str,
    slots: &[JoinSlot<'_>],
) -> Option<usize> {
    let mut found = None;
    for (i, slot) in slots.iter().enumerate() {
        let Some(alias) = table_slot_alias(slot.table) else {
            continue;
        };
        if !alias.eq_ignore_ascii_case(table) {
            continue;
        }
        if let Some(sc) = schema {
            let Some(meta) = slot.meta else {
                continue;
            };
            if !meta.db_name.eq_ignore_ascii_case(sc) {
                continue;
            }
        }
        if found.is_some() {
            return None;
        }
        found = Some(i);
    }
    found
}

fn resolve_column_ref<'a>(
    expr: &'a Expr<'a>,
    slots: &[JoinSlot<'_>],
) -> Option<(usize, Option<usize>, &'a str)> {
    let ExprKind::Column {
        schema,
        table,
        column,
    } = &expr.kind
    else {
        return None;
    };
    if let Some(tbl) = table {
        let s = resolve_slot_by_qualifier(
            schema.as_ref().map(|i| i.name.as_ref()),
            tbl.name.as_ref(),
            slots,
        )?;
        let col_idx = slots[s]
            .meta
            .and_then(|m| m.schema.find_column(column.name.as_ref()))
            .map(|(idx, _)| idx);
        Some((s, col_idx, column.name.as_ref()))
    } else {
        // Only resolve unqualified columns when every slot is a known user table.
        if slots.iter().any(|s| s.meta.is_none()) {
            return None;
        }
        let mut found = None;
        for (i, slot) in slots.iter().enumerate() {
            if let Some((col_idx, _)) = slot
                .meta
                .and_then(|m| m.schema.find_column(column.name.as_ref()))
            {
                if found.is_some() {
                    return None;
                }
                found = Some((i, Some(col_idx), column.name.as_ref()));
            }
        }
        found
    }
}

fn expr_references_only_slot(expr: &Expr<'_>, target: usize, slots: &[JoinSlot<'_>]) -> bool {
    if expr_has_subquery(expr) || expr_has_user_var_assign(expr) {
        return false;
    }
    expr_cols_only_slot(expr, target, slots)
}

fn expr_cols_only_slot(expr: &Expr<'_>, target: usize, slots: &[JoinSlot<'_>]) -> bool {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::BitLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::UserVar(_)
        | ExprKind::SysVar { .. } => true,
        ExprKind::Column { .. } => {
            matches!(resolve_column_ref(expr, slots), Some((s, Some(_), _)) if s == target)
        }
        ExprKind::UnaryPos(inner)
        | ExprKind::UnaryNeg(inner)
        | ExprKind::UnaryBinary(inner)
        | ExprKind::Not(inner)
        | ExprKind::IsNull { expr: inner, .. }
        | ExprKind::Cast { expr: inner, .. }
        | ExprKind::Collate { expr: inner, .. } => expr_cols_only_slot(inner, target, slots),
        ExprKind::Binary { left, right, .. } => {
            expr_cols_only_slot(left, target, slots) && expr_cols_only_slot(right, target, slots)
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            expr_cols_only_slot(expr, target, slots)
                && expr_cols_only_slot(low, target, slots)
                && expr_cols_only_slot(high, target, slots)
        }
        ExprKind::InList { expr, list, .. } => {
            expr_cols_only_slot(expr, target, slots)
                && list.iter().all(|e| expr_cols_only_slot(e, target, slots))
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            expr_cols_only_slot(expr, target, slots)
                && expr_cols_only_slot(pattern, target, slots)
                && escape
                    .as_ref()
                    .is_none_or(|e| expr_cols_only_slot(e, target, slots))
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            expr_cols_only_slot(expr, target, slots) && expr_cols_only_slot(pattern, target, slots)
        }
        ExprKind::FuncCall { args, .. } => {
            args.iter().all(|e| expr_cols_only_slot(e, target, slots))
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            expr_cols_only_slot(base, target, slots) && expr_cols_only_slot(amount, target, slots)
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand
                .as_ref()
                .is_none_or(|e| expr_cols_only_slot(e, target, slots))
                && when_clauses.iter().all(|(w, t)| {
                    expr_cols_only_slot(w, target, slots) && expr_cols_only_slot(t, target, slots)
                })
                && else_expr
                    .as_ref()
                    .is_none_or(|e| expr_cols_only_slot(e, target, slots))
        }
        _ => false,
    }
}

type TableEdge = (usize, usize, usize, usize);
type DerivedEdge<'a> = (usize, &'a str, usize, usize);

fn collect_join_edges<'a>(
    slots: &[JoinSlot<'a>],
    joins: &'a [JoinClause<'a>],
    where_clause: Option<&'a Expr<'a>>,
    nullable: &[bool],
) -> (Vec<TableEdge>, Vec<DerivedEdge<'a>>) {
    let mut table_edges = Vec::new();
    let mut derived_edges = Vec::new();

    let mut push_dir = |src: (usize, Option<usize>, &'a str),
                        dst: (usize, Option<usize>, &'a str)| {
        let Some(dst_col) = dst.1 else {
            return;
        };
        if let Some(src_col) = src.1 {
            table_edges.push((src.0, src_col, dst.0, dst_col));
        } else if matches!(slots[src.0].table.source, TableSource::Derived(_)) {
            derived_edges.push((src.0, src.2, dst.0, dst_col));
        }
    };

    for (j_idx, join) in joins.iter().enumerate() {
        if join.natural || !join.using_cols.is_empty() || join.is_comma || join.starts_left_pair {
            continue;
        }
        let Some(on) = join.on.as_ref() else {
            continue;
        };
        let t_idx = j_idx + 1;
        let mut terms = Vec::new();
        flatten_and_terms(on, &mut terms);
        for term in terms {
            let ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } = &term.kind
            else {
                continue;
            };
            let (Some(a), Some(b)) = (
                resolve_column_ref(left, slots),
                resolve_column_ref(right, slots),
            ) else {
                continue;
            };
            if a.0 == b.0 {
                continue;
            }
            let (outer, inner) = if a.0 < t_idx && b.0 == t_idx {
                (a, b)
            } else if b.0 < t_idx && a.0 == t_idx {
                (b, a)
            } else {
                continue;
            };
            match join.join_type {
                JoinType::Inner | JoinType::Cross => {
                    push_dir(outer, inner);
                    push_dir(inner, outer);
                }
                JoinType::Left => {
                    push_dir(outer, inner);
                }
                JoinType::Right if t_idx == 1 => {
                    push_dir(inner, outer);
                }
                JoinType::Right => {}
            }
        }
    }

    if let Some(w) = where_clause {
        let mut terms = Vec::new();
        flatten_and_terms(w, &mut terms);
        for term in terms {
            let ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } = &term.kind
            else {
                continue;
            };
            let (Some(a), Some(b)) = (
                resolve_column_ref(left, slots),
                resolve_column_ref(right, slots),
            ) else {
                continue;
            };
            if a.0 != b.0 && !nullable[a.0] && !nullable[b.0] {
                push_dir(a, b);
                push_dir(b, a);
            }
        }
    }

    (table_edges, derived_edges)
}

fn find_probe_index(meta: &CachedTableMeta, col_idx: usize) -> Option<ProbeIndex> {
    if meta.schema.has_usable_pk() {
        let pk_cols = meta.schema.pk_cols();
        if pk_cols.first() == Some(&col_idx) {
            return Some(if pk_cols.len() == 1 {
                ProbeIndex::SinglePk(col_idx)
            } else {
                ProbeIndex::CompositePkFirst(col_idx)
            });
        }
    }
    let col_def = &meta.schema.columns[col_idx];
    for (idx_pos, idx) in meta.schema.indexes.iter().enumerate() {
        if idx.is_fulltext() || idx.has_expr_part() {
            continue;
        }
        if let Some(IndexKeyPart::Column {
            col_idx: first_col,
            prefix_len,
        }) = idx.key_parts.first()
            && *first_col == col_idx
            && prefix_supports_lookup(*prefix_len, col_def.collation)
        {
            return Some(ProbeIndex::SecondaryFirst {
                idx_pos,
                col_idx,
                prefix_len: *prefix_len,
            });
        }
    }
    None
}

fn probe_types_compatible(src: &ColumnDef, dst: &ColumnDef) -> bool {
    if src.col_type.is_integer() && dst.col_type.is_integer() {
        return true;
    }
    if matches!(src.col_type, ColumnType::Enum | ColumnType::Set)
        || matches!(dst.col_type, ColumnType::Enum | ColumnType::Set)
    {
        return src.col_type == dst.col_type
            && src.collation == dst.collation
            && src.enum_values == dst.enum_values;
    }
    src.col_type == dst.col_type && src.collation == dst.collation
}

fn implicit_join_is_error_free(
    join: &JoinClause<'_>,
    right_slot: usize,
    slots: &[JoinSlot<'_>],
) -> bool {
    if !join.natural && join.using_cols.is_empty() {
        return true;
    }
    let Some(rmeta) = slots[right_slot].meta else {
        return false;
    };
    if slots[..right_slot].iter().any(|s| s.meta.is_none()) {
        return false;
    }
    if !join.using_cols.is_empty() {
        return join.using_cols.iter().all(|col| {
            let Some((_, rdef)) = rmeta.schema.find_column(&col.name) else {
                return false;
            };
            let mut left_match: Option<&ColumnDef> = None;
            for s in &slots[..right_slot] {
                let lmeta = s.meta.unwrap();
                if let Some((_, ldef)) = lmeta.schema.find_column(&col.name) {
                    if left_match.is_some() {
                        return false;
                    }
                    left_match = Some(ldef);
                }
            }
            left_match.is_some_and(|ldef| cols_compare_error_free(ldef, rdef))
        });
    }
    // NATURAL JOIN: every shared column name between prefix and right_slot must compare error-free.
    for rdef in &rmeta.schema.columns {
        for s in &slots[..right_slot] {
            let lmeta = s.meta.unwrap();
            if let Some((_, ldef)) = lmeta.schema.find_column(&rdef.name)
                && !cols_compare_error_free(ldef, rdef)
            {
                return false;
            }
        }
    }
    true
}

fn on_is_error_free(on: &Expr<'_>, slots: &[JoinSlot<'_>], params: &[Value]) -> bool {
    let mut terms = Vec::new();
    flatten_and_terms(on, &mut terms);
    terms
        .iter()
        .all(|term| on_term_is_error_free(term, slots, params))
}

fn on_term_is_error_free(term: &Expr<'_>, slots: &[JoinSlot<'_>], params: &[Value]) -> bool {
    match &term.kind {
        ExprKind::IsNull { expr, .. } => resolve_column_ref(expr, slots).is_some(),
        ExprKind::Binary {
            op: BinaryOp::Eq,
            left,
            right,
        } => {
            if let (Some(l), Some(r)) = (
                resolve_column_ref(left, slots),
                resolve_column_ref(right, slots),
            ) {
                return col_refs_compare_error_free(l, r, slots, params);
            }
            is_int_col_and_lit(left, right, slots) || is_int_col_and_lit(right, left, slots)
        }
        _ => false,
    }
}

fn col_refs_compare_error_free(
    l: (usize, Option<usize>, &str),
    r: (usize, Option<usize>, &str),
    slots: &[JoinSlot<'_>],
    params: &[Value],
) -> bool {
    match (l, r) {
        ((ls, Some(lc), _), (rs, Some(rc), _)) => {
            let (Some(lm), Some(rm)) = (slots[ls].meta, slots[rs].meta) else {
                return false;
            };
            cols_compare_error_free(&lm.schema.columns[lc], &rm.schema.columns[rc])
        }
        ((ds, None, dcol), (ts, Some(tc), _)) | ((ts, Some(tc), _), (ds, None, dcol)) => {
            let Some(tm) = slots[ts].meta else {
                return false;
            };
            let TableSource::Derived(query) = &slots[ds].table.source else {
                return false;
            };
            let tdef = &tm.schema.columns[tc];
            let Some(vals) = extract_pure_literal_derived_col(query, dcol, params) else {
                return false;
            };
            vals.iter().all(|v| match v {
                Value::Null => true,
                _ if value_as_i128(v).is_some() => tdef.col_type.is_integer(),
                Value::Text(_) => matches!(
                    tdef.col_type,
                    ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text
                ),
                _ => false,
            })
        }
        _ => false,
    }
}

fn is_numeric_col_type(col_type: ColumnType) -> bool {
    col_type.is_integer()
        || matches!(
            col_type,
            ColumnType::Decimal { .. } | ColumnType::Float | ColumnType::Double
        )
}

fn cols_compare_error_free(a: &ColumnDef, b: &ColumnDef) -> bool {
    if is_numeric_col_type(a.col_type) && is_numeric_col_type(b.col_type) {
        return true;
    }
    match (a.col_type, b.col_type) {
        (
            ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text,
            ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text,
        ) => a.collation == b.collation,
        (
            ColumnType::Binary(_) | ColumnType::VarBinary(_) | ColumnType::Blob,
            ColumnType::Binary(_) | ColumnType::VarBinary(_) | ColumnType::Blob,
        ) => true,
        (ColumnType::Date, ColumnType::Date)
        | (ColumnType::DateTime, ColumnType::DateTime)
        | (ColumnType::Timestamp, ColumnType::Timestamp)
        | (ColumnType::Time, ColumnType::Time) => true,
        (ColumnType::Enum, ColumnType::Enum) | (ColumnType::Set, ColumnType::Set) => {
            a.collation == b.collation && a.enum_values == b.enum_values
        }
        _ => false,
    }
}

fn is_int_col_and_lit(col_expr: &Expr<'_>, lit_expr: &Expr<'_>, slots: &[JoinSlot<'_>]) -> bool {
    let Some((slot, Some(col_idx), _)) = resolve_column_ref(col_expr, slots) else {
        return false;
    };
    let Some(meta) = slots[slot].meta else {
        return false;
    };
    if !meta.schema.columns[col_idx].col_type.is_integer() {
        return false;
    }
    match &lit_expr.kind {
        ExprKind::IntLit(n) => i64::try_from(*n).is_ok() || u64::try_from(*n).is_ok(),
        ExprKind::UnaryPos(inner) => {
            matches!(inner.kind, ExprKind::IntLit(n) if i64::try_from(n).is_ok() || u64::try_from(n).is_ok())
        }
        ExprKind::UnaryNeg(inner) => {
            matches!(inner.kind, ExprKind::IntLit(n) if i64::try_from(n).ok().and_then(i64::checked_neg).is_some())
        }
        ExprKind::BoolLit(_) => true,
        _ => false,
    }
}

fn coerce_int_to_col_type(v: i128, dst_type: ColumnType) -> Option<Value> {
    match dst_type {
        ColumnType::TinyInt => i8::try_from(v).ok().map(Value::TinyInt),
        ColumnType::SmallInt => i16::try_from(v).ok().map(Value::SmallInt),
        ColumnType::MediumInt => {
            if (-8_388_608..=8_388_607).contains(&v) {
                Some(Value::Int(v as i32))
            } else {
                None
            }
        }
        ColumnType::Int => i32::try_from(v).ok().map(Value::Int),
        ColumnType::BigInt => i64::try_from(v).ok().map(Value::BigInt),
        ColumnType::TinyIntUnsigned => u8::try_from(v).ok().map(|n| Value::UInt(u64::from(n))),
        ColumnType::SmallIntUnsigned => u16::try_from(v).ok().map(|n| Value::UInt(u64::from(n))),
        ColumnType::MediumIntUnsigned => {
            if (0..=16_777_215).contains(&v) {
                Some(Value::UInt(v as u64))
            } else {
                None
            }
        }
        ColumnType::IntUnsigned => u32::try_from(v).ok().map(|n| Value::UInt(u64::from(n))),
        ColumnType::BigIntUnsigned => u64::try_from(v).ok().map(Value::UInt),
        _ => None,
    }
}

fn value_as_i128(val: &Value) -> Option<i128> {
    match val {
        Value::TinyInt(n) => Some(i128::from(*n)),
        Value::SmallInt(n) => Some(i128::from(*n)),
        Value::Int(n) => Some(i128::from(*n)),
        Value::BigInt(n) => Some(i128::from(*n)),
        Value::UInt(n) => Some(i128::from(*n)),
        _ => None,
    }
}

fn encode_probe_range(meta: &CachedTableMeta, probe: ProbeIndex, val: &Value) -> Option<KeyRange> {
    match probe {
        ProbeIndex::SinglePk(col_idx) => {
            let raw = encode_raw_pk_val(&meta.schema.columns[col_idx], val).ok()?;
            Some(KeyRange {
                start: Some(raw.clone()),
                start_inc: true,
                end: Some(raw),
                end_inc: true,
            })
        }
        ProbeIndex::CompositePkFirst(col_idx) => {
            let mut prefix = Vec::new();
            encode_index_col(&mut prefix, &meta.schema.columns[col_idx], val).ok()?;
            let end = next_prefix_key(&prefix);
            Some(KeyRange {
                start: Some(prefix),
                start_inc: true,
                end,
                end_inc: false,
            })
        }
        ProbeIndex::SecondaryFirst {
            col_idx,
            prefix_len,
            ..
        } => {
            let col = &meta.schema.columns[col_idx];
            let mut prefix = Vec::new();
            encode_index_col_with_prefix(&mut prefix, col.col_type, col.collation, val, prefix_len)
                .ok()?;
            let end = next_prefix_key(&prefix);
            Some(KeyRange {
                start: Some(prefix),
                start_inc: true,
                end,
                end_inc: false,
            })
        }
    }
}

fn build_probe_ranges_from_rows(
    dst_meta: &CachedTableMeta,
    probe: ProbeIndex,
    src_col: usize,
    src_col_def: &ColumnDef,
    dst_col_def: &ColumnDef,
    src_rows: &[KeyedRow],
) -> Option<Vec<KeyRange>> {
    let mut seen: BTreeMap<Vec<u8>, KeyRange> = BTreeMap::new();
    for (_, row) in src_rows {
        let Some(val) = row.get(src_col) else {
            return None;
        };
        if matches!(val, Value::Null) {
            continue;
        }
        let coerced = if src_col_def.col_type.is_integer() && dst_col_def.col_type.is_integer() {
            let Some(n) = value_as_i128(val) else {
                return None;
            };
            let Some(c) = coerce_int_to_col_type(n, dst_col_def.col_type) else {
                continue;
            };
            c
        } else {
            val.clone()
        };
        let range = encode_probe_range(dst_meta, probe, &coerced)?;
        let key = range.start.clone()?;
        seen.entry(key).or_insert(range);
        if seen.len() > MAX_PROBE_KEYS {
            return None;
        }
    }
    Some(seen.into_values().collect())
}

fn build_probe_ranges_from_literals(
    dst_meta: &CachedTableMeta,
    probe: ProbeIndex,
    dst_col_def: &ColumnDef,
    raw_vals: &[Value],
) -> Option<Vec<KeyRange>> {
    let mut seen: BTreeMap<Vec<u8>, KeyRange> = BTreeMap::new();
    for val in raw_vals {
        if matches!(val, Value::Null) {
            continue;
        }
        let coerced = if dst_col_def.col_type.is_integer() {
            let n = value_as_i128(val)?;
            let Some(c) = coerce_int_to_col_type(n, dst_col_def.col_type) else {
                continue;
            };
            c
        } else if matches!(
            (&dst_col_def.col_type, val),
            (
                ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text,
                Value::Text(_)
            )
        ) {
            val.clone()
        } else {
            return None;
        };
        let range = encode_probe_range(dst_meta, probe, &coerced)?;
        let key = range.start.clone()?;
        seen.entry(key).or_insert(range);
        if seen.len() > MAX_PROBE_KEYS {
            return None;
        }
    }
    Some(seen.into_values().collect())
}

fn extract_pure_literal_derived_col(
    query: &QueryBody<'_>,
    col_name: &str,
    params: &[Value],
) -> Option<Vec<Value>> {
    let mut branches = Vec::new();
    collect_pure_union_selects(query, &mut branches)?;
    let first = *branches.first()?;
    let col_pos = first.projection.iter().position(|item| match item {
        SelectProjectionItem::Expr { alias: Some(a), .. } => a.name.eq_ignore_ascii_case(col_name),
        SelectProjectionItem::Expr {
            expr:
                Expr {
                    kind: ExprKind::Column { column, .. },
                    ..
                },
            alias: None,
            ..
        } => column.name.eq_ignore_ascii_case(col_name),
        _ => false,
    })?;
    let mut vals = Vec::with_capacity(branches.len());
    for sel in branches {
        let Some(SelectProjectionItem::Expr { expr, .. }) = sel.projection.get(col_pos) else {
            return None;
        };
        vals.push(eval_pure_literal(expr, params)?);
        if vals.len() > MAX_PROBE_KEYS {
            return None;
        }
    }
    Some(vals)
}

fn collect_pure_union_selects<'a>(
    query: &'a QueryBody<'a>,
    out: &mut Vec<&'a SelectStmt<'a>>,
) -> Option<()> {
    match query {
        QueryBody::Select(sel) => {
            if sel.from.is_some()
                || !sel.joins.is_empty()
                || sel.where_clause.is_some()
                || !sel.group_by.is_empty()
                || sel.having.is_some()
                || sel.limit.is_some()
                || !sel.ctes.is_empty()
            {
                return None;
            }
            out.push(sel);
            Some(())
        }
        QueryBody::Union(set_op) => {
            if !set_op.ctes.is_empty() || set_op.limit.is_some() {
                return None;
            }
            collect_pure_union_selects(&set_op.first, out)?;
            for branch in &set_op.branches {
                if branch.op != SetOpKind::Union {
                    return None;
                }
                collect_pure_union_selects(&branch.body, out)?;
            }
            Some(())
        }
    }
}

fn eval_pure_literal(expr: &Expr<'_>, params: &[Value]) -> Option<Value> {
    match &expr.kind {
        ExprKind::Placeholder(idx) => params.get(*idx).cloned(),
        ExprKind::NullLit => Some(Value::Null),
        ExprKind::IntLit(n) => {
            if let Ok(v) = i64::try_from(*n) {
                Some(Value::BigInt(v))
            } else {
                u64::try_from(*n).ok().map(Value::UInt)
            }
        }
        ExprKind::StrLit(s) => Some(Value::Text(s.clone().into_owned())),
        ExprKind::UnaryPos(inner) => eval_pure_literal(inner, params),
        ExprKind::UnaryNeg(inner) => match eval_pure_literal(inner, params)? {
            Value::BigInt(n) => n.checked_neg().map(Value::BigInt),
            Value::UInt(n) => i64::try_from(n)
                .ok()
                .and_then(i64::checked_neg)
                .map(Value::BigInt),
            _ => None,
        },
        _ => None,
    }
}

fn scan_slot_ranges(
    cat: &mut Catalog,
    meta: &CachedTableMeta,
    write_buf: &TxWriteBuffer,
    idx_pos: Option<usize>,
    ranges: &[KeyRange],
    skipped: Option<&HashSet<(u32, Vec<u8>)>>,
    ctx: EvalCtx<'_>,
) -> Result<Vec<KeyedRow>, SqlError> {
    if ranges.is_empty() {
        return Ok(Vec::new());
    }

    let mut rows: Vec<KeyedRow> = Vec::new();
    for range in ranges {
        ctx.check_cancelled()?;
        let start = range.start.as_deref();
        let end = range.end.as_deref();
        let batch = if let Some(store) = cat.persistent_store_mut() {
            match idx_pos {
                Some(idx) => store
                    .scan_committed_secondary_keyed(
                        &meta.storage_key,
                        idx,
                        start,
                        range.start_inc,
                        end,
                        range.end_inc,
                    )
                    .map_err(SqlError::from)?,
                None => store
                    .scan_committed_pk_range_keyed(
                        &meta.storage_key,
                        start,
                        range.start_inc,
                        end,
                        range.end_inc,
                        None,
                    )
                    .map_err(SqlError::from)?,
            }
        } else {
            let table = cat
                .in_memory_tables()
                .expect("in-memory catalog")
                .get(&meta.storage_key)
                .ok_or_else(|| SqlError::unknown_table(&meta.schema.name, None))?;
            match idx_pos {
                Some(idx) => table
                    .scan_secondary_keyed(idx, start, range.start_inc, end, range.end_inc)
                    .map_err(SqlError::from)?,
                None => table.scan_pk_range_keyed(start, range.start_inc, end, range.end_inc),
            }
        };
        rows.extend(batch);
    }

    if let Some(muts) = write_buf.table_mutations(meta.table_id) {
        rows.retain(|(ck, _)| !muts.contains_key(ck));
        for range in ranges {
            ctx.check_cancelled()?;
            let bounds = KeyBounds {
                start: range.start.as_deref(),
                start_inc: range.start_inc,
                end: range.end.as_deref(),
                end_inc: range.end_inc,
            };
            let keys = write_buf
                .keys_in_bounds(
                    meta.table_id,
                    idx_pos,
                    &meta.schema,
                    Some(meta.layout_mode),
                    bounds,
                )
                .map_err(SqlError::from)?;
            for ck in keys {
                if let Some(RowMutation::Upsert { row, .. }) = muts.get(&ck) {
                    rows.push((ck, row.clone()));
                }
            }
        }
    }

    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.dedup_by(|a, b| a.0 == b.0);
    if let Some(skipped) = skipped
        && !skipped.is_empty()
    {
        rows.retain(|(ck, _)| !skipped.contains(&(meta.table_id, ck.clone())));
    }
    Ok(rows)
}
