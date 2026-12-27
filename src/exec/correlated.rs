//! Correlated subqueries without a table scan per outer row.
//!
//! A subquery like `EXISTS (SELECT 1 FROM t2 WHERE t2.k = t1.k AND ...)` runs once per outer row.
//! When its `WHERE` clause ties inner columns to outer columns with `=`, the matching inner rows are
//! found through an index of the inner table, or through a hash table that is built once and used for
//! every outer row. Everything else about the row is evaluated by the normal expression code, so
//! results are the same as from running the subquery from scratch. Subqueries of any other shape, and
//! those that fail while being prepared, take the normal path.

use crate::fast_hash::FastSet;
use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::ast::{Ident, SelectProjectionItem, TableSource};
use crate::hash_join::{
    HashJoinKey, canonicalize_hash_key_from_slice, canonicalize_hash_key_from_values,
};

/// Index lookups before a hash table is considered. The threshold doubles after each try.
const FIRST_HASH_CHECK: u64 = 128;
/// A hash table pays off when the inner table has at most this many rows per lookup so far.
pub(super) const HASH_ROWS_PER_PROBE: u64 = 8;
/// Largest number of inner rows kept in memory for one subquery.
const MAX_HASHED_ROWS: usize = 2_000_000;

/// What the caller needs from the subquery.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Want {
    /// Whether there is a row.
    Exists,
    /// The values of its single column.
    Values,
}

pub(super) struct SubqueryValues {
    pub(super) rows: Vec<Vec<Value>>,
    pub(super) collation: DerivedCollation,
}

/// `inner column = outer column`, a term of the `WHERE` clause.
struct KeyTerm {
    term: usize,
    outer_is_left: bool,
    local_col: usize,
    global_col: usize,
    outer_type: ColumnType,
    domain: HashJoinDomain,
}

/// Index of the single inner table whose leading columns are all key columns.
struct IndexProbe {
    /// Position in `TableSchema::indexes`, or `None` for the primary key.
    idx_pos: Option<usize>,
    /// For each leading index column: the position in `CorrelatedQuery::keys`.
    key_order: Vec<usize>,
    /// Whether the key terms cover the whole primary key.
    whole_pk: bool,
}

struct HashedRows {
    /// Rows with equal keys are next to each other.
    rows: Vec<Vec<Value>>,
    ranges: HashMap<HashJoinKey, std::ops::Range<usize>>,
    /// Results that depend on nothing but the key.
    memo: HashMap<usize, Vec<Vec<Value>>>,
}

#[derive(Default)]
struct State {
    runs: u64,
    next_hash_check: u64,
    hash_ruled_out: bool,
    hashed: Option<Rc<RefCell<HashedRows>>>,
}

pub(super) struct CorrelatedQuery {
    scope: QueryScope,
    keys: Vec<KeyTerm>,
    /// `WHERE` terms that use inner columns only.
    inner_terms: Vec<usize>,
    /// `WHERE` terms that also use outer columns, except the key terms.
    mixed_terms: Vec<usize>,
    needed_cols: BTreeSet<usize>,
    probe: Option<IndexProbe>,
    has_aggregate: bool,
    projects_outer: bool,
    /// The column that is selected, if the select list is a column.
    selected: Option<usize>,
    collation: DerivedCollation,
    state: RefCell<State>,
}

impl std::fmt::Debug for CorrelatedQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CorrelatedQuery").finish_non_exhaustive()
    }
}

/// Columns an expression uses.
#[derive(Default)]
struct Uses {
    inner: BTreeSet<usize>,
    outer: bool,
}

/// Runs the subquery at `key` for the current outer row. Returns `None` when it has to take the
/// normal path.
pub(super) fn run(
    sq: &mut SubqueryExecCtx<'_, '_>,
    key: (usize, usize),
    query: &QueryBody<'_>,
    outer: Option<&OuterCtx<'_>>,
    want: Want,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<Option<SubqueryValues>, SqlError> {
    let (QueryBody::Select(stmt), Some(outer)) = (query, outer) else {
        return Ok(None);
    };
    if ctx.config.force_full_scan {
        return Ok(None);
    }
    match prepared(sq, key, stmt, outer, want, ctx, params) {
        Some(prepared) => {
            let _env = crate::stmt_env::enter_query();
            prepared.run(sq, stmt, outer, want, ctx, params)
        }
        None => Ok(None),
    }
}

/// The subquery at `key`, prepared for any outer row. The values of the outer row are not used.
pub(super) fn prepared(
    sq: &mut SubqueryExecCtx<'_, '_>,
    key: (usize, usize),
    stmt: &SelectStmt<'_>,
    outer: &OuterCtx<'_>,
    want: Want,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Option<Rc<CorrelatedQuery>> {
    if let Some(CachedSubquery::Correlated(prepared)) = sq.cache.get(&key) {
        return prepared.clone();
    }
    let prepared = CorrelatedQuery::prepare(sq, stmt, outer, want, ctx, params)
        .ok()
        .flatten()
        .map(Rc::new);
    sq.cache
        .insert(key, CachedSubquery::Correlated(prepared.clone()));
    prepared
}

impl CorrelatedQuery {
    fn prepare(
        sq: &mut SubqueryExecCtx<'_, '_>,
        stmt: &SelectStmt<'_>,
        outer: &OuterCtx<'_>,
        want: Want,
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<Option<Self>, SqlError> {
        let (Some(from), Some(where_clause)) = (&stmt.from, &stmt.where_clause) else {
            return Ok(None);
        };
        let named = |t: &TableRef<'_>| !t.lateral && matches!(t.source, TableSource::Named { .. });
        if !stmt.ctes.is_empty()
            || !stmt.group_by.is_empty()
            || stmt.having.is_some()
            || stmt.lock.is_some()
            || (stmt.distinct && want == Want::Values)
            || !named(from)
            || stmt
                .joins
                .iter()
                .any(|j| !named(&j.table) || j.natural || !j.using_cols.is_empty())
        {
            return Ok(None);
        }
        // The terms are memoized by their outer values, which a volatile function ignores.
        let projects_volatile = stmt.projection.iter().any(
            |p| matches!(p, SelectProjectionItem::Expr { expr, .. } if expr_is_volatile(expr)),
        );
        let joins_volatile = (stmt.joins.iter())
            .filter_map(|j| j.on.as_ref())
            .any(expr_is_volatile);
        if expr_is_volatile(where_clause) || projects_volatile || joins_volatile {
            return Ok(None);
        }
        if let Some(limit) = stmt.limit {
            let limit = limit.resolve(params)?;
            if limit.offset > 0 || limit.count == 0 {
                return Ok(None);
            }
        }
        let depth = sq.depth + 1;
        let scope = build_query_scope_exec(
            sq.store,
            sq.ctes,
            stmt,
            Some(outer),
            ctx,
            params,
            depth,
            None,
        )?;
        let outer_scope = OuterScope::Ctx(outer);
        let expanded = expand_select_projection(
            stmt,
            Some(&scope),
            Some(sq.store),
            Some(&outer_scope),
            sq.ctes,
            ctx,
            params,
            depth,
        )?;
        let has_aggregate = expanded
            .iter()
            .any(|it| matches!(it.kind, ExpandedSelectKind::Expr(e) if expr_has_aggregate(e)));
        // Aggregates in a condition are of an enclosing query.
        if expr_has_aggregate(where_clause)
            || outer_aggregates::selects_foreign(stmt, &expanded, &scope, Some(&outer_scope))
        {
            return Ok(None);
        }
        if want == Want::Exists && has_aggregate {
            // Always one row.
            return Ok(None);
        }

        for on in stmt.joins.iter().filter_map(|j| j.on.as_ref()) {
            match uses(on, &scope, &outer_scope)? {
                Some(u) if !u.outer => {}
                _ => return Ok(None),
            }
        }
        let mut needed_cols = BTreeSet::new();
        let mut keys = Vec::new();
        let mut inner_terms = Vec::new();
        let mut mixed_terms = Vec::new();
        let mut terms = Vec::new();
        flatten_and_terms(where_clause, &mut terms);
        for (i, term) in terms.iter().enumerate() {
            let Some(u) = uses(term, &scope, &outer_scope)? else {
                return Ok(None);
            };
            needed_cols.extend(u.inner.iter().copied());
            if !u.outer {
                inner_terms.push(i);
            } else if let Some(key) = key_term(i, term, &scope, &outer_scope)? {
                keys.push(key);
            } else {
                mixed_terms.push(i);
            }
        }
        if keys.is_empty() {
            return Ok(None);
        }

        let mut projects_outer = false;
        let mut selected = None;
        let mut collation = DerivedCollation::ignorable();
        if want == Want::Values {
            let [item] = expanded.as_slice() else {
                return Ok(None);
            };
            collation = item.derived_collation;
            match item.kind {
                ExpandedSelectKind::ColumnGlobal(g) => {
                    needed_cols.insert(g);
                    selected = Some(g);
                }
                ExpandedSelectKind::Expr(e) => {
                    let Some(u) = uses(e, &scope, &outer_scope)? else {
                        return Ok(None);
                    };
                    if expr_has_window(e) {
                        return Ok(None);
                    }
                    if matches!(e.kind, ExprKind::Column { .. }) {
                        selected = u.inner.first().copied();
                    }
                    needed_cols.extend(u.inner);
                    projects_outer = u.outer;
                }
                ExpandedSelectKind::Coalesced(_) => return Ok(None),
            }
            let ordered = stmt.limit.is_some() && !has_aggregate;
            for ob in stmt.order_by.iter().filter(|_| ordered) {
                let ExprKind::Column {
                    schema,
                    table,
                    column,
                } = &ob.expr.kind
                else {
                    return Ok(None);
                };
                let Ok((_, _, global)) =
                    scope.resolve_column(schema.as_deref(), table.as_ref(), column, "order clause")
                else {
                    return Ok(None);
                };
                // A bare name may mean the projected column instead.
                let means_projection = table.is_none()
                    && expanded
                        .iter()
                        .any(|it| it.alias_name.eq_ignore_ascii_case(column.name.as_ref()));
                if means_projection
                    && !matches!(item.kind, ExpandedSelectKind::ColumnGlobal(g) if g == global)
                {
                    return Ok(None);
                }
                needed_cols.insert(global);
            }
        }

        let probe = (scope.tables.len() == 1)
            .then(|| index_probe(&scope.tables[0], &keys))
            .flatten();
        Ok(Some(Self {
            scope,
            keys,
            inner_terms,
            mixed_terms,
            needed_cols,
            probe,
            has_aggregate,
            projects_outer,
            selected,
            collation,
            state: RefCell::default(),
        }))
    }

    /// Whether the outer row matters through the key terms only, so that sets of the inner values
    /// answer the condition.
    pub(super) fn is_set_lookup(&self, stmt: &SelectStmt<'_>, want: Want) -> bool {
        self.mixed_terms.is_empty()
            && !self.has_aggregate
            && !self.projects_outer
            && (want == Want::Exists || (stmt.limit.is_none() && self.selected.is_some()))
    }

    /// The inner table, if it is the only one and the key terms are found through an index.
    pub(super) fn indexed_table(&self) -> Option<&BoundTable> {
        self.probe.as_ref().map(|_| &self.scope.tables[0])
    }

    /// Type and collation of the column that is selected.
    pub(super) fn selected_column(&self) -> Option<(ColumnType, DerivedCollation)> {
        let (_, column) = find_col_def_by_global(&self.scope, self.selected?)?;
        Some((column.col_type, self.collation))
    }

    /// The outer sides of the key terms.
    pub(super) fn outer_keys<'t>(
        &self,
        terms: &[&'t Expr<'t>],
    ) -> Vec<(&'t Expr<'t>, HashJoinDomain)> {
        self.keys
            .iter()
            .filter_map(|key| match &terms[key.term].kind {
                ExprKind::Binary { left, right, .. } => {
                    let outer_side = if key.outer_is_left { left } else { right };
                    Some((&**outer_side, key.domain))
                }
                _ => None,
            })
            .collect()
    }

    /// The inner sides of the key terms, and then the selected column if `with_value`, of all rows
    /// that some outer row can match. Returns `None` if there are too many.
    pub(super) fn set_rows(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        stmt: &SelectStmt<'_>,
        terms: &[&Expr<'_>],
        with_value: bool,
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<Option<Vec<Vec<Value>>>, SqlError> {
        let selected = self.selected.filter(|_| with_value);
        let cols: Vec<usize> = self
            .keys
            .iter()
            .map(|k| k.global_col)
            .chain(selected)
            .collect();
        let rows = self.inner_rows(sq, stmt, terms, &cols, ctx, params)?;
        Ok((rows.len() <= MAX_HASHED_ROWS).then_some(rows))
    }

    fn run(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        stmt: &SelectStmt<'_>,
        outer: &OuterCtx<'_>,
        want: Want,
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<Option<SubqueryValues>, SqlError> {
        let mut terms = Vec::new();
        if let Some(w) = &stmt.where_clause {
            flatten_and_terms(w, &mut terms);
        }
        let mut key_values = Vec::with_capacity(self.keys.len());
        for key in &self.keys {
            let ExprKind::Binary { left, right, .. } = &terms[key.term].kind else {
                return Ok(None);
            };
            let outer_side = if key.outer_is_left { left } else { right };
            let ExprKind::Column {
                schema,
                table,
                column,
            } = &outer_side.kind
            else {
                return Ok(None);
            };
            let value = match outer.resolve_value(
                schema.as_deref(),
                table.as_ref(),
                column,
                "where clause",
            )? {
                OuterValLookup::Found(v) => v.clone(),
                OuterValLookup::FoundNull => Value::Null,
                OuterValLookup::NotFound => return Ok(None),
            };
            if !value_matches_hash_domain(key.domain, &value) {
                return Ok(None);
            }
            key_values.push(value);
        }

        let hashed = self.hashed_rows(sq, stmt, &terms, ctx, params);
        if let Some(hashed) = hashed {
            let domains: Vec<HashJoinDomain> = self.keys.iter().map(|k| k.domain).collect();
            let mut hashed = hashed.borrow_mut();
            let HashedRows { rows, ranges, memo } = &mut *hashed;
            let range = canonicalize_hash_key_from_values(&key_values, &domains)
                .and_then(|key| ranges.get(&key).cloned())
                .unwrap_or(0..0);
            let rows = &rows[range.clone()];
            if want == Want::Exists && self.mixed_terms.is_empty() {
                return Ok(Some(self.exists(!rows.is_empty())));
            }
            let by_key_only = self.mixed_terms.is_empty() && !self.projects_outer;
            if by_key_only && let Some(rows) = memo.get(&range.start).filter(|_| !range.is_empty())
            {
                return Ok(Some(self.values(rows.clone())));
            }
            let matched = self.filter(
                sq,
                &terms,
                &self.mixed_terms,
                rows,
                want,
                outer,
                ctx,
                params,
            )?;
            let result = self.project(sq, stmt, matched, want, outer, ctx, params)?;
            if by_key_only && !range.is_empty() {
                memo.insert(range.start, result.rows.clone());
            }
            return Ok(Some(result));
        }

        let Some(rows) = self.probe_index(sq, &key_values, ctx)? else {
            return Ok(None);
        };
        // The index has taken care of its own key terms only.
        let by_index = self.probe.as_ref().map_or(&[][..], |p| &p.key_order);
        let row_terms: Vec<usize> = (0..terms.len())
            .filter(|i| !by_index.iter().any(|&k| self.keys[k].term == *i))
            .collect();
        let matched = self.filter(sq, &terms, &row_terms, &rows, want, outer, ctx, params)?;
        self.project(sq, stmt, matched, want, outer, ctx, params)
            .map(Some)
    }

    /// Rows found through the index, or `None` if there is none for these values.
    fn probe_index(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        key_values: &[Value],
        ctx: EvalCtx<'_>,
    ) -> Result<Option<Vec<Vec<Value>>>, SqlError> {
        let Some(probe) = &self.probe else {
            return Ok(None);
        };
        let bt = &self.scope.tables[0];
        let mut prefix = Vec::new();
        for &k in &probe.key_order {
            let col = &bt.schema.columns[self.keys[k].local_col];
            let span = Span::new(0, 0, 0, 0);
            match classify_bound_const(col.col_type, &value_to_eval(&key_values[k]), ctx, span)? {
                // `is_join_probe_compatible`: a value that can match has an exact key.
                BoundConst::Null
                | BoundConst::BelowMin
                | BoundConst::AboveMax
                | BoundConst::NonIndexable => return Ok(Some(Vec::new())),
                BoundConst::Exact(v) => {
                    let encoded = if probe.idx_pos.is_none() && bt.schema.pk_index.is_some() {
                        encode_raw_pk_val(col, &v).map(|raw| prefix = raw)
                    } else {
                        encode_index_col(&mut prefix, col, &v)
                    };
                    if encoded.is_err() {
                        return Ok(None);
                    }
                }
            }
        }
        ctx.check_cancelled()?;
        let mask = self.needed_mask();
        if probe.whole_pk {
            let row = sq.store.pk_get_projected(&bt.table_name, &prefix, mask)?;
            return Ok(Some(row.into_iter().collect()));
        }
        let end = next_prefix_key(&prefix);
        match probe.idx_pos {
            Some(idx) => sq.store.sec_range_projected(
                &bt.table_name,
                idx,
                Some(&prefix),
                true,
                end.as_deref(),
                false,
                false,
                mask,
                None,
                None,
                false,
            ),
            None => sq.store.pk_range_projected(
                &bt.table_name,
                Some(&prefix),
                true,
                end.as_deref(),
                false,
                false,
                mask,
                None,
                None,
            ),
        }
        .map(Some)
    }

    fn needed_mask(&self) -> Option<u64> {
        needed_cols_to_mask(&self.needed_cols, self.scope.total_cols)
    }

    /// The hash table, building it when that is likely to pay off.
    fn hashed_rows(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        stmt: &SelectStmt<'_>,
        terms: &[&Expr<'_>],
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Option<Rc<RefCell<HashedRows>>> {
        let mut state = self.state.borrow_mut();
        state.runs += 1;
        if state.hashed.is_some() || state.hash_ruled_out {
            return state.hashed.clone();
        }
        if self.probe.is_some() {
            let check_at = state.next_hash_check.max(FIRST_HASH_CHECK);
            if state.runs < check_at {
                return None;
            }
            state.next_hash_check = check_at * 2;
            // It would read, and lock, more than the statement needs.
            if read_log::recording() {
                return None;
            }
            let max_rows = (state.runs * HASH_ROWS_PER_PROBE) as usize;
            let bt = &self.scope.tables[0];
            // The statistics tell most large tables without a look at their rows.
            if (bt.table_stats.as_ref()).is_some_and(|s| s.row_count / 4 > max_rows as u64) {
                return None;
            }
            let seen = sq
                .store
                .full_scan_projected(&bt.table_name, Some(0), None, Some(max_rows + 1))
                .ok()?;
            if seen.len() > max_rows {
                return None;
            }
        } else if state.runs < 2 {
            // One run is no reason to read more than that run needs.
            return None;
        }
        match self.build_hash(sq, stmt, terms, ctx, params) {
            Ok(Some(hashed)) => state.hashed = Some(Rc::new(RefCell::new(hashed))),
            Ok(None) | Err(_) => state.hash_ruled_out = true,
        }
        state.hashed.clone()
    }

    /// The given columns of the inner rows that pass the terms without outer columns.
    fn inner_rows(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        stmt: &SelectStmt<'_>,
        terms: &[&Expr<'_>],
        cols: &[usize],
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        let span = Span::new(0, 0, 0, 0);
        let ident = |name: &str| Ident {
            name: Cow::Owned(name.to_owned()),
            quoted: true,
            span,
        };
        let mut projection = Vec::with_capacity(cols.len());
        for &global in cols {
            let (bt, col) = find_col_def_by_global(&self.scope, global)
                .ok_or_else(|| SqlError::unsupported("unknown column", None))?;
            projection.push(SelectProjectionItem::Expr {
                expr: Expr {
                    kind: ExprKind::Column {
                        schema: None,
                        table: Some(ident(&bt.alias)),
                        column: ident(&col.name),
                    },
                    span,
                },
                alias: None,
                raw_text: Cow::Borrowed(""),
            });
        }
        let inner_terms: Vec<&Expr<'_>> = self.inner_terms.iter().map(|&i| terms[i]).collect();
        let inner = SelectStmt {
            ctes: Vec::new(),
            distinct: false,
            projection,
            from: stmt.from.clone(),
            joins: stmt.joins.clone(),
            where_clause: combine_and_exprs(&inner_terms),
            group_by: Vec::new(),
            rollup: false,
            into: Vec::new(),
            json_table: None,
            outfile: None,
            calc_found_rows: false,
            buffer_result: false,
            into_before_lock: false,
            statement_time: None,
            lock_of: Vec::new(),
            having: None,
            order_by: Vec::new(),
            limit: None,
            lock: None,
        };
        Ok(execute_select_inner(
            sq.store,
            &inner,
            ctx,
            params,
            None,
            sq.ctes,
            sq.depth + 1,
            false,
            None,
        )?
        .rows)
    }

    /// Runs the subquery without its outer terms and groups the rows by key.
    fn build_hash(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        stmt: &SelectStmt<'_>,
        terms: &[&Expr<'_>],
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<Option<HashedRows>, SqlError> {
        let cols: Vec<usize> = self.needed_cols.iter().copied().collect();
        let found = self.inner_rows(sq, stmt, terms, &cols, ctx, params)?;
        if found.len() > MAX_HASHED_ROWS {
            return Ok(None);
        }

        let domains: Vec<HashJoinDomain> = self.keys.iter().map(|k| k.domain).collect();
        let key_pos: Vec<usize> = self
            .keys
            .iter()
            .map(|k| cols.binary_search(&k.global_col).unwrap_or(0))
            .collect();
        let mut by_key: HashMap<HashJoinKey, Vec<usize>> = HashMap::with_capacity(found.len());
        for (i, row) in found.iter().enumerate() {
            if slice_has_unexpected_non_null_key(row, &key_pos, &domains) {
                return Ok(None);
            }
            // No key: a NULL in a key column never matches.
            if let Some(key) = canonicalize_hash_key_from_slice(row, &key_pos, &domains) {
                by_key.entry(key).or_default().push(i);
            }
        }
        let mut found: Vec<Option<Vec<Value>>> = found.into_iter().map(Some).collect();
        let mut rows = Vec::with_capacity(found.len());
        let mut ranges = HashMap::with_capacity(by_key.len());
        for (key, members) in by_key {
            let start = rows.len();
            for i in members {
                let mut row = vec![Value::Null; self.scope.total_cols];
                for (&global, v) in cols.iter().zip(found[i].take().unwrap_or_default()) {
                    row[global] = v;
                }
                rows.push(row);
            }
            ranges.insert(key, start..rows.len());
        }
        Ok(Some(HashedRows {
            rows,
            ranges,
            memo: HashMap::new(),
        }))
    }

    /// Rows for which the `WHERE` terms numbered `which` are true.
    #[allow(clippy::too_many_arguments)]
    fn filter<'r>(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        terms: &[&Expr<'_>],
        which: &[usize],
        rows: &'r [Vec<Value>],
        want: Want,
        outer: &OuterCtx<'_>,
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<Cow<'r, [Vec<Value>]>, SqlError> {
        if which.is_empty() {
            return Ok(Cow::Borrowed(rows));
        }
        let mut out = Vec::new();
        for (n, row) in rows.iter().enumerate() {
            if n % 256 == 255 {
                ctx.check_cancelled()?;
            }
            let mut keep = true;
            for &i in which {
                keep = self
                    .with_inner_ctx(sq, outer, |inner| {
                        eval_bool_with_upsert(
                            terms[i],
                            Some(&self.scope),
                            EvalSource::Row(row),
                            None,
                            ctx,
                            params,
                            "where clause",
                            None,
                            Some(inner),
                        )
                    })?
                    .is_true();
                if !keep {
                    break;
                }
            }
            if keep {
                out.push(row.clone());
                if want == Want::Exists {
                    break;
                }
            }
        }
        Ok(Cow::Owned(out))
    }

    #[allow(clippy::too_many_arguments)]
    fn project(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        stmt: &SelectStmt<'_>,
        rows: Cow<'_, [Vec<Value>]>,
        want: Want,
        outer: &OuterCtx<'_>,
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<SubqueryValues, SqlError> {
        if want == Want::Exists {
            return Ok(self.exists(!rows.is_empty()));
        }
        let [SelectProjectionItem::Expr { expr, .. }] = stmt.projection.as_slice() else {
            // `SELECT *` from a table with one column.
            let global = self.scope.tables[0].col_offset;
            return Ok(self.values(rows.iter().map(|r| vec![r[global].clone()]).collect()));
        };
        let mut project = |src: EvalSource<'_>| {
            self.with_inner_ctx(sq, outer, |inner| {
                eval_projected_with_subq(
                    expr,
                    Some(&self.scope),
                    src,
                    None,
                    ctx,
                    params,
                    "field list",
                    Some(inner),
                )
            })
        };
        if self.has_aggregate {
            return Ok(self.values(vec![vec![project(EvalSource::Group(&rows))?]]));
        }
        let limit = stmt.limit.map(|l| l.resolve(params)).transpose()?;
        let mut rows = rows;
        if let Some(limit) = limit
            && !stmt.order_by.is_empty()
            && rows.len() > 1
        {
            let specs = order_specs(&stmt.order_by, Some(&self.scope), None, None, ctx)?;
            let mut keyed = Vec::with_capacity(rows.len());
            for row in rows.iter() {
                let mut keys = Vec::with_capacity(specs.len());
                for ob in &stmt.order_by {
                    keys.push(eval_projected_with_subq(
                        &ob.expr,
                        Some(&self.scope),
                        EvalSource::Row(row),
                        None,
                        ctx,
                        params,
                        "order clause",
                        None,
                    )?);
                }
                keyed.push((keys, row));
            }
            keyed.sort_by(|a, b| compare_order_keys(&a.0, &b.0, &specs));
            rows = Cow::Owned(
                keyed
                    .into_iter()
                    .take(limit.count)
                    .map(|(_, row)| row.clone())
                    .collect(),
            );
        }
        let take = limit.map_or(usize::MAX, |l| l.count);
        let mut out = Vec::with_capacity(rows.len().min(take));
        for row in rows.iter().take(take) {
            out.push(vec![project(EvalSource::Row(row))?]);
        }
        Ok(self.values(out))
    }

    /// Runs `f` with the outer row in reach, as in the normal path.
    fn with_inner_ctx<R>(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        outer: &OuterCtx<'_>,
        f: impl FnOnce(&mut SubqueryExecCtx<'_, '_>) -> Result<R, SqlError>,
    ) -> Result<R, SqlError> {
        f(&mut SubqueryExecCtx {
            store: sq.store,
            outer: Some(outer),
            ctes: sq.ctes,
            depth: sq.depth + 1,
            cache: &mut HashMap::new(),
            uncorrelated: &HashSet::new(),
        })
    }

    fn exists(&self, exists: bool) -> SubqueryValues {
        self.values(if exists { vec![Vec::new()] } else { Vec::new() })
    }

    fn values(&self, rows: Vec<Vec<Value>>) -> SubqueryValues {
        SubqueryValues {
            rows,
            collation: self.collation,
        }
    }
}

/// Columns that `expr` uses, or `None` if it has parts that are not handled here.
fn uses(
    expr: &Expr<'_>,
    scope: &QueryScope,
    outer: &OuterScope<'_>,
) -> Result<Option<Uses>, SqlError> {
    if expr_has_subquery(expr) || expr_has_user_var_assign(expr) {
        return Ok(None);
    }
    let mut out = Uses::default();
    let mut tables = FastSet::default();
    let mut cols = Vec::new();
    if collect_expr_table_refs(expr, scope, &mut tables, &mut cols).is_ok() {
        out.inner
            .extend(cols.iter().map(|&(t, c)| scope.tables[t].col_offset + c));
        return Ok(Some(out));
    }
    // Some column belongs to the outer query: look at the operands one by one.
    match &expr.kind {
        ExprKind::Column {
            schema,
            table,
            column,
        } => {
            let known = outer.resolve_column_meta(
                schema.as_deref(),
                table.as_ref(),
                column,
                "where clause",
            )?;
            out.outer = true;
            Ok(known.map(|_| out))
        }
        ExprKind::Binary { left, right, .. } => {
            for e in [left, right] {
                match uses(e, scope, outer)? {
                    Some(u) => {
                        out.inner.extend(u.inner);
                        out.outer |= u.outer;
                    }
                    None => return Ok(None),
                }
            }
            Ok(Some(out))
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            for e in [expr, low, high] {
                match uses(e, scope, outer)? {
                    Some(u) => {
                        out.inner.extend(u.inner);
                        out.outer |= u.outer;
                    }
                    None => return Ok(None),
                }
            }
            Ok(Some(out))
        }
        ExprKind::Not(e) | ExprKind::IsNull { expr: e, .. } | ExprKind::UnaryNeg(e) => {
            uses(e, scope, outer)
        }
        ExprKind::FuncCall { args, .. } => {
            for e in args {
                match uses(e, scope, outer)? {
                    Some(u) => {
                        out.inner.extend(u.inner);
                        out.outer |= u.outer;
                    }
                    None => return Ok(None),
                }
            }
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

/// Recognizes `inner column = outer column` for types whose equality is hash equality.
fn key_term(
    term: usize,
    expr: &Expr<'_>,
    scope: &QueryScope,
    outer: &OuterScope<'_>,
) -> Result<Option<KeyTerm>, SqlError> {
    let ExprKind::Binary {
        op: BinaryOp::Eq,
        left,
        right,
    } = &expr.kind
    else {
        return Ok(None);
    };
    for (inner_side, outer_side, outer_is_left) in [(left, right, false), (right, left, true)] {
        let (
            ExprKind::Column {
                schema,
                table,
                column,
            },
            ExprKind::Column {
                schema: o_schema,
                table: o_table,
                column: o_column,
            },
        ) = (&inner_side.kind, &outer_side.kind)
        else {
            return Ok(None);
        };
        let Ok((t, local_col, global_col)) =
            scope.resolve_column(schema.as_deref(), table.as_ref(), column, "where clause")
        else {
            continue;
        };
        let in_outer_only = scope
            .resolve_column(
                o_schema.as_deref(),
                o_table.as_ref(),
                o_column,
                "where clause",
            )
            .is_err();
        if !in_outer_only {
            return Ok(None);
        }
        let Some((_, outer_col, _)) = outer.resolve_column_meta(
            o_schema.as_deref(),
            o_table.as_ref(),
            o_column,
            "where clause",
        )?
        else {
            return Ok(None);
        };
        let inner_col = &scope.tables[t].schema.columns[local_col];
        let domain = hash_join_domain_with_collations(
            inner_col.col_type,
            outer_col.col_type,
            inner_col.collation,
            Coercibility::Implicit,
            outer_col.collation,
            Coercibility::Implicit,
        );
        return Ok(domain.map(|domain| KeyTerm {
            term,
            outer_is_left,
            local_col,
            global_col,
            outer_type: outer_col.col_type,
            domain,
        }));
    }
    Ok(None)
}

/// The index that uses the most key columns.
fn index_probe(bt: &BoundTable, keys: &[KeyTerm]) -> Option<IndexProbe> {
    if !bt.is_user_table() {
        return None;
    }
    let leading = |cols: &[usize]| -> Vec<usize> {
        cols.iter()
            .map_while(|&col| {
                keys.iter().position(|k| {
                    k.local_col == col
                        && is_join_probe_compatible(k.outer_type, bt.schema.columns[col].col_type)
                })
            })
            .collect()
    };
    let pk_cols: Vec<usize> = match bt.schema.pk_index {
        Some(c) => vec![c],
        None => bt.schema.pk_cols().to_vec(),
    };
    let pk = leading(&pk_cols);
    if !pk.is_empty() && pk.len() == pk_cols.len() && !bt.banned_access.contains(&hints::PRIMARY) {
        return Some(IndexProbe {
            idx_pos: None,
            key_order: pk,
            whole_pk: true,
        });
    }
    let secondary = bt
        .schema
        .indexes
        .iter()
        .enumerate()
        .filter(|(i, idx)| idx.is_plain_col_index() && !bt.banned_access.contains(i))
        .map(|(i, idx)| (Some(i), leading(&idx.columns)));
    std::iter::once((None, pk))
        .chain(secondary)
        .filter(|(_, order)| !order.is_empty())
        .max_by_key(|(_, order)| order.len())
        .map(|(idx_pos, key_order)| IndexProbe {
            idx_pos,
            key_order,
            whole_pk: false,
        })
}
