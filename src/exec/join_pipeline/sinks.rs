//! What happens to joined rows: group them, project (and order, deduplicate and limit) them one
//! at a time, write them as text, or keep them for the general SELECT path.

use super::*;
use crate::exec::scan::{GroupPlan, GroupedRows, Groups};
use crate::exec::text_rows::TextOutput;

/// Whether nothing in `expr` needs more than the row at hand.
fn is_per_row(expr: &Expr<'_>) -> bool {
    !scan::expr_any(expr, &|kind| {
        matches!(
            kind,
            ExprKind::Aggregate { .. }
                | ExprKind::GroupConcat { .. }
                | ExprKind::ScalarSubquery(_)
                | ExprKind::Exists { .. }
                | ExprKind::InSubquery { .. }
                | ExprKind::QuantifiedSubquery { .. }
                | ExprKind::AssignUserVar { .. }
                | ExprKind::Window { .. }
        )
    })
}

/// GROUP BY and aggregates, holding one row and the running aggregates of each group.
pub(in crate::exec) struct GroupSink<'p, 'e> {
    groups: Groups<'p, 'e>,
    env: scan::Env<'p>,
    counts_only: bool,
    supported: bool,
}

impl<'p, 'e> GroupSink<'p, 'e> {
    pub(in crate::exec) fn new(
        plan: &'p GroupPlan<'e>,
        stmt: &SelectStmt<'_>,
        expanded: &[ExpandedSelectItem<'_>],
        env: scan::Env<'p>,
    ) -> Self {
        let only_aggregates = expanded.iter().all(|item| {
            matches!(item.kind, ExpandedSelectKind::Expr(e) if matches!(
                e.kind,
                ExprKind::Aggregate { .. }
            ))
        });
        Self {
            groups: Groups::new(plan, env.ctx),
            env,
            counts_only: plan.only_counts_rows()
                && only_aggregates
                && stmt.having.is_none()
                && stmt.order_by.is_empty(),
            supported: true,
        }
    }

    /// The groups, or `None` if a row had a value that cannot be grouped here.
    pub(in crate::exec) fn finish(self) -> Result<Option<GroupedRows>, SqlError> {
        if !self.supported {
            return Ok(None);
        }
        self.groups.finish().map(Some)
    }
}

impl Sink for GroupSink<'_, '_> {
    fn push(&mut self, _env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        self.supported = self.groups.add(&RowRef::values(row), &self.env)?;
        Ok(if self.supported {
            Flow::Continue
        } else {
            Flow::Stop
        })
    }

    fn counts_only(&self) -> bool {
        self.counts_only
    }

    fn add(&mut self, rows: usize) {
        self.groups.add_counted(rows as u64);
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
    order: Vec<sort::SortTerm>,
    offset: usize,
    count: Option<usize>,
    /// Output rows when nothing has to be sorted.
    rows: Vec<Vec<Value>>,
    skipped: usize,
    /// DISTINCT: the rows seen, and for a sort where each is in `pairs`.
    distinct: Option<BTreeMap<Vec<GroupKey>, usize>>,
    /// Rows to sort, with their sort keys.
    pairs: Vec<SortPair>,
    pairs_bytes: usize,
    arrived: usize,
    /// ORDER BY columns, when a row outside the top-k can be told apart before projecting it.
    order_columns: Option<Vec<usize>>,
    /// Sort keys of the last row the top-k still keeps.
    bound: Option<Vec<Value>>,
    charge: Charge,
}

/// What [`ProjectSink::finish`] did, for EXPLAIN ANALYZE.
pub(in crate::exec) struct Projected {
    pub(in crate::exec) rows: Vec<Vec<Value>>,
    pub(in crate::exec) sorted: bool,
    pub(in crate::exec) used_top_k: bool,
    pub(in crate::exec) distinct: bool,
}

/// Fewest rows that are sorted to find the first ones.
const MIN_TOP_K_BATCH: usize = 1024;

impl<'a> ProjectSink<'a> {
    /// `None` if some part of the SELECT needs the joined rows kept.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::exec) fn new(
        stmt: &'a SelectStmt<'a>,
        expanded: &'a [ExpandedSelectItem<'a>],
        aliases: &'a AliasMap<'a>,
        columns: &[ColumnMeta],
        order: Vec<sort::SortTerm>,
        limit: Option<(usize, usize)>,
        order_columns: Option<Vec<usize>>,
        ctx: EvalCtx<'_>,
    ) -> Option<Self> {
        let items = expanded.iter().filter_map(|item| match item.kind {
            ExpandedSelectKind::Expr(e) => Some(e),
            _ => None,
        });
        let mut exprs = items
            .chain(&stmt.having)
            .chain(stmt.order_by.iter().map(|o| &o.expr));
        exprs.all(is_per_row).then(|| Self {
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
            rows: Vec::new(),
            skipped: 0,
            distinct: stmt.distinct.then(BTreeMap::new),
            pairs: Vec::new(),
            pairs_bytes: 0,
            arrived: 0,
            order_columns,
            bound: None,
            charge: memory_charge(ctx),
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

    /// Whether the sort keys `a` come before `b`.
    fn sorts_before(&self, a: &[Value], b: &[Value]) -> bool {
        a.iter()
            .zip(b)
            .zip(&self.order)
            .map(|((a, b), &(direction, collation))| {
                let ord = sql_cmp_values_with_collation(a, b, collation);
                match direction {
                    SortDirection::Asc => ord,
                    SortDirection::Desc => ord.reverse(),
                }
            })
            .find(|ord| ord.is_ne())
            .is_some_and(Ordering::is_lt)
    }

    fn sort_push(&mut self, ctx: EvalCtx<'_>, pair: SortPair) -> Result<(), SqlError> {
        let size = |p: &SortPair| estimate_row_bytes(&p.0) + estimate_row_bytes(&p.1);
        let bytes = size(&pair);
        self.charge.add(bytes)?;
        self.pairs_bytes += bytes;
        self.pairs.push(pair);
        if self.distinct.is_none()
            && let Some(keep) = self.keep()
            && self.pairs.len() >= keep.saturating_mul(2).max(MIN_TOP_K_BATCH)
        {
            sort_query_pairs(&mut self.pairs, Some(keep), ctx, &self.order)?;
            let left = self.pairs.iter().map(size).sum();
            self.charge.sub(self.pairs_bytes.saturating_sub(left));
            self.pairs_bytes = left;
            self.bound = self.pairs.get(keep.wrapping_sub(1)).map(|p| p.1.clone());
        }
        Ok(())
    }

    pub(in crate::exec) fn finish(mut self, ctx: EvalCtx<'_>) -> Result<Projected, SqlError> {
        let distinct = self.distinct.is_some();
        if self.order.is_empty() {
            return Ok(Projected {
                rows: self.rows,
                sorted: false,
                used_top_k: false,
                distinct,
            });
        }
        let keep = self.keep();
        sort_query_pairs(&mut self.pairs, keep, ctx, &self.order)?;
        Ok(Projected {
            rows: self
                .pairs
                .into_iter()
                .skip(self.offset)
                .take(self.count.unwrap_or(usize::MAX))
                .map(|p| p.0)
                .collect(),
            sorted: true,
            used_top_k: !distinct && keep.is_some_and(|keep| should_use_top_k(self.arrived, keep)),
            distinct,
        })
    }
}

impl Sink for ProjectSink<'_> {
    fn push(&mut self, env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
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
                    seen.insert(key, 0);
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
        let keys = {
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
        self.arrived += 1;
        if self.distinct.is_some() {
            let key = self.distinct_key(&projected);
            let next = self.pairs.len();
            let seen = self.distinct.as_ref().and_then(|seen| seen.get(&key));
            if let Some(&at) = seen {
                if self.sorts_before(&keys, &self.pairs[at].1) {
                    self.pairs[at] = (projected, keys);
                }
                return Ok(Flow::Continue);
            }
            self.charge.add(estimate_row_bytes(&projected))?;
            if let Some(seen) = &mut self.distinct {
                seen.insert(key, next);
            }
        }
        self.sort_push(ctx, (projected, keys))?;
        Ok(Flow::Continue)
    }
}

/// Writes plain columns of the joined rows in the form in which they are sent.
pub(in crate::exec) struct TextSink<'b, 'a> {
    output: TextOutput<'a>,
    batch: &'b mut WireTextRowBatch,
    skip: usize,
    left: usize,
    charge: Charge,
}

impl<'b, 'a> TextSink<'b, 'a> {
    pub(in crate::exec) fn new(
        output: TextOutput<'a>,
        batch: &'b mut WireTextRowBatch,
        (offset, count): (usize, usize),
        ctx: EvalCtx<'_>,
    ) -> Self {
        Self {
            output,
            batch,
            skip: offset,
            left: count,
            charge: memory_charge(ctx),
        }
    }
}

impl Sink for TextSink<'_, '_> {
    fn push(&mut self, _env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        if self.left == 0 {
            return Ok(Flow::Stop);
        }
        if self.skip > 0 {
            self.skip -= 1;
            return Ok(Flow::Continue);
        }
        self.output.add(&RowRef::values(row), self.batch)?;
        let held = self.batch.arena.len() + self.batch.rows.len() * size_of::<(usize, usize)>();
        self.charge.grow_to(held)?;
        self.left -= 1;
        Ok(if self.left == 0 {
            Flow::Stop
        } else {
            Flow::Continue
        })
    }
}

/// Keeps the joined rows for the SELECT paths that need them all.
pub(in crate::exec) struct CollectSink {
    rows: Vec<Vec<Value>>,
    stop_at: Option<usize>,
    charge: Charge,
}

impl CollectSink {
    pub(in crate::exec) fn new(stop_at: Option<usize>, ctx: EvalCtx<'_>) -> Self {
        Self {
            rows: Vec::new(),
            stop_at,
            charge: memory_charge(ctx),
        }
    }

    /// The rows, and the charge for them, which is to be kept as long as they are.
    pub(in crate::exec) fn finish(self) -> (Vec<Vec<Value>>, Charge) {
        (self.rows, self.charge)
    }
}

impl Sink for CollectSink {
    fn push(&mut self, _env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<Flow, SqlError> {
        self.charge.add(estimate_row_bytes(row))?;
        self.rows.push(row.to_vec());
        Ok(if self.stop_at.is_some_and(|n| self.rows.len() >= n) {
            Flow::Stop
        } else {
            Flow::Continue
        })
    }
}
