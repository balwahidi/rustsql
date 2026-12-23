//! What happens to joined rows: accumulate them per group, project (and order, deduplicate and
//! limit) them one at a time, or keep them for the general SELECT path.

use super::*;

/// The expression can be evaluated as rows arrive: no subquery, variable assignment, window
/// function, or aggregate that needs the group's rows. Collects its aggregate calls.
fn collect_aggregates<'a>(expr: &'a Expr<'a>, out: &mut Vec<&'a Expr<'a>>) -> bool {
    let all = |exprs: &[&'a Expr<'a>], out: &mut Vec<&'a Expr<'a>>| {
        exprs.iter().all(|e| collect_aggregates(e, out))
    };
    match &expr.kind {
        ExprKind::Aggregate { func, .. } => {
            out.push(expr);
            !matches!(func, AggFunc::JsonArrayAgg | AggFunc::JsonObjectAgg)
        }
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::BitLit(_, _)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::CurrentUser
        | ExprKind::ConnectionId
        | ExprKind::DefaultVal => true,
        ExprKind::GroupConcat { .. }
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::QuantifiedSubquery { .. }
        | ExprKind::AssignUserVar { .. }
        | ExprKind::Window { .. } => false,
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::UnaryBinary(e)
        | ExprKind::Collate { expr: e, .. }
        | ExprKind::ConvertUsing { expr: e, .. }
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. } => collect_aggregates(e, out),
        ExprKind::Binary { left, right, .. } => all(&[left, right], out),
        ExprKind::DateAddSub { base, amount, .. } => all(&[base, amount], out),
        ExprKind::Between {
            expr, low, high, ..
        } => all(&[expr, low, high], out),
        ExprKind::InList { expr, list, .. } => {
            collect_aggregates(expr, out) && list.iter().all(|e| collect_aggregates(e, out))
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            all(&[expr, pattern], out)
                && escape.as_deref().is_none_or(|e| collect_aggregates(e, out))
        }
        ExprKind::Regexp { expr, pattern, .. } => all(&[expr, pattern], out),
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            operand
                .as_deref()
                .is_none_or(|e| collect_aggregates(e, out))
                && when_clauses
                    .iter()
                    .all(|(c, r)| collect_aggregates(c, out) && collect_aggregates(r, out))
                && else_expr
                    .as_deref()
                    .is_none_or(|e| collect_aggregates(e, out))
        }
        ExprKind::FuncCall { args, .. } => args.iter().all(|e| collect_aggregates(e, out)),
    }
}

/// Aggregate calls of the select list, HAVING and ORDER BY, or `None` when some part of the
/// SELECT needs the joined rows kept.
pub(in crate::exec) fn streamable_aggregates<'a>(
    stmt: &'a SelectStmt<'a>,
    expanded: &'a [ExpandedSelectItem<'a>],
) -> Option<Vec<&'a Expr<'a>>> {
    let mut out = Vec::new();
    let items = expanded.iter().filter_map(|item| match item.kind {
        ExpandedSelectKind::Expr(e) => Some(e),
        _ => None,
    });
    let exprs = items
        .chain(stmt.having.iter())
        .chain(stmt.order_by.iter().map(|o| &o.expr))
        .chain(stmt.group_by.iter());
    for expr in exprs {
        if !collect_aggregates(expr, &mut out) {
            return None;
        }
    }
    Some(out)
}

struct GroupExpr<'a> {
    expr: &'a Expr<'a>,
    column: Option<usize>,
    collation: Option<Collation>,
}

/// GROUP BY and aggregates, holding one row and one running state per group.
pub(in crate::exec) struct AggregateSink<'a> {
    aliases: &'a AliasMap<'a>,
    nodes: Vec<(usize, AggSpec<'a>)>,
    group_by: Vec<GroupExpr<'a>>,
    groups: BTreeMap<Vec<GroupKey>, usize>,
    key: Vec<GroupKey>,
    /// The column values and group of the last row, when every GROUP BY item is a column.
    last: Option<(Vec<Value>, usize)>,
    /// First row of each group, and its aggregate states.
    states: Vec<(Vec<Vec<Value>>, Vec<AggState>)>,
    counts_only: bool,
    charge: Charge<'a>,
}

impl<'a> AggregateSink<'a> {
    pub(in crate::exec) fn new(
        stmt: &'a SelectStmt<'a>,
        expanded: &'a [ExpandedSelectItem<'a>],
        aliases: &'a AliasMap<'a>,
        scope: &'a QueryScope,
        ctx: EvalCtx<'_>,
        budget: &'a SpillBudget,
    ) -> Result<Option<Self>, SqlError> {
        let Some(aggregates) = streamable_aggregates(stmt, expanded) else {
            return Ok(None);
        };
        let mut nodes = Vec::with_capacity(aggregates.len());
        for node in aggregates {
            let ExprKind::Aggregate {
                func,
                distinct,
                args,
            } = &node.kind
            else {
                continue;
            };
            let spec = AggSpec::new(*func, *distinct, args, Some(scope), ctx, node.span)?;
            nodes.push((expr_ptr_key(node), spec));
        }
        let group_by: Vec<GroupExpr<'a>> = stmt
            .group_by
            .iter()
            .map(|expr| GroupExpr {
                expr,
                column: resolve_col_or_alias_global(expr, scope, aliases, "group statement"),
                collation: None,
            })
            .collect();
        let counts_only = group_by.is_empty()
            && stmt.having.is_none()
            && stmt.order_by.is_empty()
            && expanded.iter().all(|item| {
                matches!(item.kind, ExpandedSelectKind::Expr(e) if matches!(
                    e.kind,
                    ExprKind::Aggregate { .. }
                ))
            })
            && nodes.iter().all(|(_, spec)| spec.arg.is_none());
        let mut sink = Self {
            aliases,
            nodes,
            group_by,
            groups: BTreeMap::new(),
            key: Vec::new(),
            last: None,
            states: Vec::new(),
            counts_only,
            charge: Charge::new(budget),
        };
        if sink.group_by.is_empty() {
            // Aggregation without GROUP BY yields one group even from no rows.
            sink.push_group();
        }
        Ok(Some(sink))
    }

    fn push_group(&mut self) {
        let states = self.nodes.iter().map(|(_, s)| AggState::new(s)).collect();
        self.states.push((Vec::new(), states));
    }

    fn group_of(&mut self, env: &mut Env<'_, '_>, row: &[Value]) -> Result<usize, SqlError> {
        if self.group_by.is_empty() {
            return Ok(0);
        }
        // Joined rows often arrive in runs of one group.
        if let Some((values, idx)) = &self.last
            && self
                .group_by
                .iter()
                .zip(values)
                .all(|(g, v)| g.column.is_some_and(|i| row[i] == *v))
        {
            return Ok(*idx);
        }
        let idx = self.lookup_group(env, row)?;
        if self.group_by.iter().all(|g| g.column.is_some()) {
            let (values, last) = self.last.get_or_insert_with(Default::default);
            values.clear();
            values.extend(
                self.group_by
                    .iter()
                    .filter_map(|g| g.column.map(|i| row[i].clone())),
            );
            *last = idx;
        }
        Ok(idx)
    }

    fn lookup_group(&mut self, env: &mut Env<'_, '_>, row: &[Value]) -> Result<usize, SqlError> {
        let (scope, ctx, params) = (env.scope, env.ctx, env.params);
        self.key.clear();
        for group in &mut self.group_by {
            let value = match group.column {
                Some(i) => row[i].clone(),
                None => {
                    let mut sq = env.sq();
                    eval_projected_with_subq(
                        group.expr,
                        Some(scope),
                        EvalSource::Row(row),
                        Some(self.aliases),
                        ctx,
                        params,
                        "group statement",
                        Some(&mut sq),
                    )?
                }
            };
            let collation = match group.collation {
                Some(c) => c,
                None => {
                    let c = infer_expr_collation(group.expr, Some(scope), Some(self.aliases), ctx)?
                        .collation;
                    group.collation = Some(c);
                    c
                }
            };
            self.key.push(GroupKey::with_collation(value, collation));
        }
        if let Some(&idx) = self.groups.get(self.key.as_slice()) {
            return Ok(idx);
        }
        let idx = self.states.len();
        let key_bytes: usize = self
            .key
            .iter()
            .map(|k| estimate_row_bytes(std::slice::from_ref(&k.val)))
            .sum();
        self.charge
            .add(key_bytes + self.nodes.len() * std::mem::size_of::<AggState>() + 64)?;
        self.groups.insert(self.key.clone(), idx);
        self.push_group();
        Ok(idx)
    }

    /// HAVING, projection and sort keys for every group, in group key order.
    pub(in crate::exec) fn finish(
        mut self,
        env: &mut Env<'_, '_>,
        stmt: &SelectStmt<'_>,
        expanded: &[ExpandedSelectItem<'_>],
        having_timing: &mut Option<(Option<OpTiming>, u64)>,
        collect_timing: bool,
    ) -> Result<Vec<SortPair>, SqlError> {
        let order: Vec<usize> = if self.group_by.is_empty() {
            vec![0]
        } else {
            std::mem::take(&mut self.groups).into_values().collect()
        };
        let mut rows = Vec::with_capacity(order.len());
        let mut results: Vec<Vec<AggResult>> = (0..self.nodes.len())
            .map(|_| Vec::with_capacity(order.len()))
            .collect();
        for idx in order {
            env.tick()?;
            let (rep, states) = std::mem::take(&mut self.states[idx]);
            rows.push(rep);
            for ((state, (_, spec)), out) in states.into_iter().zip(&self.nodes).zip(&mut results) {
                out.push(state.finish(spec)?);
            }
        }
        let group_count = rows.len() as u64;
        let window = WindowResults {
            values: HashMap::new(),
            aggregates: self
                .nodes
                .iter()
                .map(|&(key, _)| key)
                .zip(results)
                .collect(),
            last_order: None,
        };
        let (scope, ctx, params) = (env.scope, env.ctx, env.params);
        let started = collect_timing.then(Instant::now);
        let mut kept = 0u64;
        let mut pairs = Vec::with_capacity(rows.len());
        for (row_idx, group_rows) in rows.iter().enumerate() {
            env.tick()?;
            let src = EvalSource::Windowed {
                base: BaseEvalSource::Group(group_rows),
                window: WindowLookup {
                    results: &window,
                    row_idx,
                },
            };
            if let Some(having) = &stmt.having
                && !env.is_true(having, scope, src, Some(self.aliases), "having clause")?
            {
                continue;
            }
            kept += 1;
            let projected = {
                let mut sq = env.sq();
                eval_expanded_row(expanded, scope, src, ctx, params, Some(&mut sq))?
            };
            let keys = {
                let mut sq = env.sq();
                eval_order_keys(
                    stmt,
                    scope,
                    src,
                    self.aliases,
                    Some(&projected),
                    ctx,
                    params,
                    Some(&mut sq),
                )?
            };
            pairs.push((projected, keys));
        }
        *having_timing = stmt.having.as_ref().map(|_| {
            (
                started.map(|s| OpTiming::from_elapsed(s.elapsed(), kept, 1)),
                group_count,
            )
        });
        if having_timing.is_none() {
            *having_timing = Some((None, group_count));
        }
        Ok(pairs)
    }
}

impl Sink for AggregateSink<'_> {
    fn push(&mut self, env: &mut Env<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        let idx = self.group_of(env, row)?;
        let (scope, ctx, params) = (env.scope, env.ctx, env.params);
        let (rep, states) = &mut self.states[idx];
        if rep.is_empty() && !self.counts_only {
            self.charge.add(estimate_row_bytes(row))?;
            rep.push(row.to_vec());
        }
        for (state, (_, spec)) in states.iter_mut().zip(&self.nodes) {
            let mut sq = env.sq();
            let held = state.add(spec, row, Some(scope), ctx, params, Some(&mut sq))?;
            if held > 0 {
                self.charge.add(held)?;
            }
        }
        Ok(Flow::Continue)
    }

    fn counts_only(&self) -> bool {
        self.counts_only
    }

    fn add(&mut self, rows: usize) {
        if let Some((_, states)) = self.states.first_mut() {
            for state in states {
                state.count += rows as u64;
            }
        }
    }
}

type Comparator<'a> = Box<dyn Fn(&SortPair, &SortPair) -> Ordering + 'a>;

/// ORDER BY direction and collation per key; ties keep arrival order (the last key).
fn compare_keys(order: &[(SortDirection, Collation)], a: &[Value], b: &[Value]) -> Ordering {
    for ((va, vb), &(direction, collation)) in a.iter().zip(b).zip(order) {
        let ord = sql_cmp_values_with_collation(va, vb, collation);
        let ord = match direction {
            SortDirection::Asc => ord,
            SortDirection::Desc => ord.reverse(),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    match (a.last(), b.last()) {
        (Some(a), Some(b)) => sql_cmp_values_with_collation(a, b, Collation::Binary),
        _ => Ordering::Equal,
    }
}

/// HAVING, projection, ORDER BY, DISTINCT and LIMIT for a SELECT without aggregates.
pub(in crate::exec) struct ProjectSink<'a> {
    stmt: &'a SelectStmt<'a>,
    expanded: &'a [ExpandedSelectItem<'a>],
    aliases: &'a AliasMap<'a>,
    /// Collation of each output column, for DISTINCT.
    collations: Vec<Collation>,
    /// Empty when rows already arrive in the requested order.
    order: Vec<(SortDirection, Collation)>,
    offset: usize,
    count: Option<usize>,
    arena: Option<&'a SpillArena>,
    /// Output rows when nothing has to be sorted.
    rows: Vec<Vec<Value>>,
    skipped: usize,
    /// DISTINCT: the rows seen, and for a sort the first of each in ORDER BY order.
    distinct: Option<BTreeMap<Vec<GroupKey>, Option<SortPair>>>,
    pairs: Vec<SortPair>,
    pairs_bytes: usize,
    sorter: Option<ExternalPairSorter<'a, Comparator<'a>>>,
    arrived: usize,
    /// ORDER BY columns, when a row outside the top-k can be told apart before projecting it.
    order_columns: Option<Vec<usize>>,
    /// Sort keys of the last row the top-k still keeps.
    bound: Option<Vec<Value>>,
    charge: Charge<'a>,
}

/// What [`ProjectSink::finish`] did, for EXPLAIN ANALYZE.
pub(in crate::exec) struct Projected {
    pub(in crate::exec) rows: Vec<Vec<Value>>,
    pub(in crate::exec) sorted: bool,
    pub(in crate::exec) used_top_k: bool,
    pub(in crate::exec) distinct: bool,
}

impl<'a> ProjectSink<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::exec) fn new(
        stmt: &'a SelectStmt<'a>,
        expanded: &'a [ExpandedSelectItem<'a>],
        aliases: &'a AliasMap<'a>,
        columns: &[ColumnMeta],
        order: Vec<(SortDirection, Collation)>,
        limit: Option<(usize, usize)>,
        arena: Option<&'a SpillArena>,
        budget: &'a SpillBudget,
        order_columns: Option<Vec<usize>>,
    ) -> Option<Self> {
        streamable_aggregates(stmt, expanded)?;
        Some(Self {
            stmt,
            expanded,
            aliases,
            collations: columns
                .iter()
                .map(|m| Collation::from_wire_id(m.collation_id).unwrap_or(Collation::Utf8mb4Bin))
                .collect(),
            order,
            offset: limit.map_or(0, |l| l.0),
            count: limit.map(|l| l.1),
            arena,
            rows: Vec::new(),
            skipped: 0,
            distinct: stmt.distinct.then(BTreeMap::new),
            pairs: Vec::new(),
            pairs_bytes: 0,
            sorter: None,
            arrived: 0,
            order_columns,
            bound: None,
            charge: Charge::new(budget),
        })
    }

    /// True when `row` sorts no earlier than the last row LIMIT can still return.
    fn beyond_limit(&self, row: &[Value]) -> bool {
        let (Some(columns), Some(bound)) = (&self.order_columns, &self.bound) else {
            return false;
        };
        for ((&column, last), &(direction, collation)) in columns.iter().zip(bound).zip(&self.order)
        {
            let ord = sql_cmp_values_with_collation(&row[column], last, collation);
            let ord = match direction {
                SortDirection::Asc => ord,
                SortDirection::Desc => ord.reverse(),
            };
            if ord != Ordering::Equal {
                return ord == Ordering::Greater;
            }
        }
        // Equal keys keep arrival order.
        true
    }

    /// Rows a sort has to keep for LIMIT.
    fn keep(&self) -> Option<usize> {
        self.count.map(|c| self.offset.saturating_add(c))
    }

    fn distinct_key(&self, row: &[Value]) -> Vec<GroupKey> {
        row.iter()
            .zip(&self.collations)
            .map(|(v, &collation)| GroupKey::with_collation(v.clone(), collation))
            .collect()
    }

    fn sort_push(&mut self, env: &mut Env<'_, '_>, pair: SortPair) -> Result<(), SqlError> {
        let ctx = env.ctx;
        if let Some(sorter) = &mut self.sorter {
            return sorter.push_with_cancel(pair.0, pair.1, &mut || ctx.check_cancelled());
        }
        let size = |p: &SortPair| estimate_row_bytes(&p.0) + estimate_row_bytes(&p.1);
        let bytes = size(&pair);
        self.charge.add(bytes)?;
        self.pairs_bytes += bytes;
        self.pairs.push(pair);
        if let Some(keep) = self.keep()
            && self.pairs.len() >= keep.saturating_mul(2).max(64)
        {
            // Top-K: only the first `keep` rows can be returned.
            let order = &self.order;
            self.pairs.sort_by(|a, b| compare_keys(order, &a.1, &b.1));
            self.pairs.truncate(keep);
            let left: usize = self.pairs.iter().map(size).sum();
            self.charge.sub(self.pairs_bytes.saturating_sub(left));
            self.pairs_bytes = left;
            self.bound = self.pairs.get(keep.wrapping_sub(1)).map(|p| p.1.clone());
        }
        if let Some(arena) = self.arena
            && self.pairs_bytes > ctx.config.sort_buffer_size
        {
            let order = self.order.clone();
            let cmp: Comparator<'a> =
                Box::new(move |a: &SortPair, b: &SortPair| compare_keys(&order, &a.1, &b.1));
            let mut sorter = ExternalPairSorter::new(arena, ctx.config.sort_buffer_size, cmp);
            for (row, keys) in self.pairs.drain(..) {
                sorter.push_with_cancel(row, keys, &mut || ctx.check_cancelled())?;
            }
            self.charge.sub(self.pairs_bytes);
            self.pairs_bytes = 0;
            self.sorter = Some(sorter);
        }
        Ok(())
    }

    pub(in crate::exec) fn finish(mut self, env: &mut Env<'_, '_>) -> Result<Projected, SqlError> {
        let distinct = self.distinct.is_some();
        if self.order.is_empty() {
            return Ok(Projected {
                rows: self.rows,
                sorted: false,
                used_top_k: false,
                distinct,
            });
        }
        if let Some(seen) = self.distinct.take() {
            // The rows are already charged; sorting moves them.
            for pair in seen.into_values().flatten() {
                self.pairs.push(pair);
            }
        }
        let ctx = env.ctx;
        let offset = self.offset;
        let count = self.count.unwrap_or(usize::MAX);
        let used_top_k = self.sorter.is_none()
            && !distinct
            && self
                .keep()
                .is_some_and(|keep| should_use_top_k(self.arrived, keep));
        let mut rows = std::mem::take(&mut self.rows);
        match self.sorter.take() {
            Some(sorter) => {
                let mut skipped = 0usize;
                let charge = &mut self.charge;
                sorter.finish_streaming(
                    |row, _| {
                        if skipped < offset {
                            skipped += 1;
                        } else if rows.len() < count {
                            charge.add(estimate_row_bytes(&row))?;
                            rows.push(row);
                        }
                        Ok(())
                    },
                    || ctx.check_cancelled(),
                )?;
            }
            None => {
                let keep = self.keep();
                let order = &self.order;
                sort_query_pairs(&mut self.pairs, keep, ctx, |a, b| {
                    compare_keys(order, &a.1, &b.1)
                })?;
                rows.extend(
                    std::mem::take(&mut self.pairs)
                        .into_iter()
                        .skip(offset)
                        .take(count)
                        .map(|p| p.0),
                );
            }
        }
        Ok(Projected {
            rows,
            sorted: true,
            used_top_k,
            distinct,
        })
    }
}

impl Sink for ProjectSink<'_> {
    fn push(&mut self, env: &mut Env<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        if self.count == Some(0) {
            return Ok(Flow::Stop);
        }
        let (scope, ctx, params) = (env.scope, env.ctx, env.params);
        let src = EvalSource::Row(row);
        if let Some(having) = &self.stmt.having
            && !env.is_true(having, scope, src, Some(self.aliases), "having clause")?
        {
            return Ok(Flow::Continue);
        }
        if self.beyond_limit(row) {
            self.arrived += 1;
            return Ok(Flow::Continue);
        }
        let projected = {
            let mut sq = env.sq();
            eval_expanded_row(self.expanded, scope, src, ctx, params, Some(&mut sq))?
        };
        if self.order.is_empty() {
            if self.distinct.is_some() {
                let key = self.distinct_key(&projected);
                if let Some(seen) = &mut self.distinct {
                    if seen.contains_key(&key) {
                        return Ok(Flow::Continue);
                    }
                    self.charge.add(estimate_row_bytes(&projected))?;
                    seen.insert(key, None);
                }
            }
            if self.skipped < self.offset {
                self.skipped += 1;
                return Ok(Flow::Continue);
            }
            self.charge.add(estimate_row_bytes(&projected))?;
            self.rows.push(projected);
            return Ok(if self.count.is_some_and(|c| self.rows.len() >= c) {
                Flow::Stop
            } else {
                Flow::Continue
            });
        }
        let mut keys = {
            let mut sq = env.sq();
            eval_order_keys(
                self.stmt,
                scope,
                src,
                self.aliases,
                Some(&projected),
                ctx,
                params,
                Some(&mut sq),
            )?
        };
        keys.push(Value::UInt(self.arrived as u64));
        self.arrived += 1;
        let key = self
            .distinct
            .is_some()
            .then(|| self.distinct_key(&projected));
        match (&mut self.distinct, key) {
            (Some(seen), Some(key)) => match seen.entry(key) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    self.charge
                        .add(2 * estimate_row_bytes(&projected) + estimate_row_bytes(&keys))?;
                    e.insert(Some((projected, keys)));
                }
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    let earlier = e.get().as_ref().is_some_and(|best| {
                        compare_keys(&self.order, &keys, &best.1) == Ordering::Less
                    });
                    if earlier {
                        e.insert(Some((projected, keys)));
                    }
                }
            },
            _ => self.sort_push(env, (projected, keys))?,
        }
        Ok(Flow::Continue)
    }
}

/// Keeps the joined rows for the SELECT paths that need them all.
pub(in crate::exec) struct CollectSink<'a> {
    pub(in crate::exec) rows: Vec<Vec<Value>>,
    stop_at: Option<usize>,
    charge: Charge<'a>,
}

impl<'a> CollectSink<'a> {
    pub(in crate::exec) fn new(stop_at: Option<usize>, budget: &'a SpillBudget) -> Self {
        Self {
            rows: Vec::new(),
            stop_at,
            charge: Charge::new(budget),
        }
    }
}

impl Sink for CollectSink<'_> {
    fn push(&mut self, _env: &mut Env<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        self.charge.add(estimate_row_bytes(row))?;
        self.rows.push(row.to_vec());
        Ok(if self.stop_at.is_some_and(|n| self.rows.len() >= n) {
            Flow::Stop
        } else {
            Flow::Continue
        })
    }
}
