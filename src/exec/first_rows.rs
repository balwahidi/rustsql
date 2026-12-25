//! Joins that need only their first rows: one table is read in the order of the result, and the
//! others are looked up for each of its rows until there are enough.

use super::ordered::{self, Conditions, IndexCursor, OrderedPlan, Target};
use super::*;
use crate::fast_hash::FastSet;
use crate::storage::ordered::IndexRead;

/// How the first table of a join is read in the order that `ORDER BY` asks for.
pub(super) struct FirstRows {
    pub(super) read: OrderedPlan,
    /// Rows of the result up to the end of the `LIMIT`.
    pub(super) wanted: usize,
}

/// Whether a join can stop once it has the rows of its `LIMIT`, provided that they come in the
/// order of the result.
pub(super) fn may_stop_early(stmt: &SelectStmt<'_>, plan: &QueryPlan<'_>) -> bool {
    stmt.limit.is_some()
        && !plan.has_group_or_agg
        && !plan.has_window
        && !stmt.distinct
        && stmt.having.is_none()
}

/// Looks for a table that an index returns in the order of the result, and puts it first.
pub(super) fn plan_first_rows<'a>(
    store: &mut QueryStore<'_>,
    stmt: &'a SelectStmt<'a>,
    expanded: &[ExpandedSelectItem<'a>],
    plan: &mut QueryPlan<'a>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    let assigns = |e: &Expr<'_>| expr_has_user_var_assign(e);
    if stmt.joins.is_empty()
        || stmt.order_by.is_empty()
        || !may_stop_early(stmt, plan)
        || ctx.config.force_full_scan
        || stmt.lock.is_some()
        || stmt.joins.iter().any(|j| j.table.lateral)
        || plan.joins.iter().any(|j| j.join_type == JoinType::Right)
        || stmt.where_clause.as_ref().is_some_and(assigns)
        || stmt
            .joins
            .iter()
            .any(|j| j.on.as_ref().is_some_and(assigns))
        || expanded
            .iter()
            .any(|item| matches!(item.kind, ExpandedSelectKind::Expr(e) if assigns(e)))
    {
        return Ok(());
    }
    let limit = stmt.limit.map(|l| l.resolve(params)).transpose()?;
    let Some(wanted) = limit
        .filter(|l| l.count > 0)
        .map(|l| l.offset.saturating_add(l.count))
    else {
        return Ok(());
    };

    // All of `ORDER BY` is columns of one table.
    let aliases = AliasMap::new(expanded);
    let mut table = None;
    let mut order = Vec::with_capacity(stmt.order_by.len());
    for item in &stmt.order_by {
        let Some(column) =
            resolve_col_or_alias_global(&item.expr, &plan.scope, &aliases, "order clause")
        else {
            return Ok(());
        };
        let owner = plan
            .scope
            .tables
            .iter()
            .rposition(|bt| bt.col_offset <= column)
            .expect("column belongs to a joined table");
        if *table.get_or_insert(owner) != owner {
            return Ok(());
        }
        order.push((
            column - plan.scope.tables[owner].col_offset,
            item.direction == SortDirection::Desc,
        ));
    }
    let Some(first) = table else {
        return Ok(());
    };
    if !plan.scope.tables[first].is_user_table() {
        return Ok(());
    }

    let mut where_terms = Vec::new();
    if let Some(w) = &stmt.where_clause {
        flatten_and_terms(w, &mut where_terms);
    }
    let all_inner = plan
        .joins
        .iter()
        .all(|j| matches!(j.join_type, JoinType::Inner | JoinType::Cross));
    let mut terms = where_terms.clone();
    if all_inner {
        for on in stmt.joins.iter().filter_map(|j| j.on.as_ref()) {
            flatten_and_terms(on, &mut terms);
        }
    }
    let exec_order = if first == 0 && is_identity_order(&plan.exec_order) {
        plan.exec_order.clone()
    } else if all_inner && may_reorder(stmt, &plan.scope, &terms, params) {
        order_from(first, &plan.scope, &terms)
    } else {
        return Ok(());
    };

    let scope = &plan.scope;
    let terms_of = |table: usize, terms: &[&'a Expr<'a>]| -> Vec<&'a Expr<'a>> {
        let is_on_table = |term: &Expr<'_>| {
            let mut tables = FastSet::default();
            !expr_has_subquery(term)
                && collect_expr_table_refs(term, scope, &mut tables, &mut Vec::new()).is_ok()
                && tables.iter().eq([&table])
        };
        terms.iter().copied().filter(|t| is_on_table(t)).collect()
    };
    let method_of = |table: usize, terms: &[&Expr<'_>]| -> Result<AccessMethod, SqlError> {
        let clause = combine_and_exprs(terms);
        let (bt, needed) = (&scope.tables[table], &plan.needed[table]);
        plan_base_table_at(bt, table, clause.as_ref(), scope, needed, ctx, params)
            .map(|plan| plan.method)
    };
    // `ON` of an outer join does not limit the rows of its first table.
    let first_terms = terms_of(first, &terms);
    let method = method_of(first, &first_terms)?;
    let target = Target {
        bt: &scope.tables[first],
        idx: first,
        needed: &plan.needed[first],
        method: &method,
        terms: first_terms,
        scope,
        ctx,
        params,
    };
    let Some(read) = ordered::choose_order(&target, &Conditions::of(&target)?, &order) else {
        return Ok(());
    };

    // Most rows of the first table have to be in the result. If a condition that an index answers
    // leaves few rows of another table, it is better to start from those.
    let first_rows = store.estimated_row_count(&scope.tables[first].table_name)? as f64;
    let least_share = (2.0 * wanted as f64 / first_rows.max(1.0)).sqrt();
    let is_inner = |table: usize| {
        table == 0
            || matches!(
                plan.joins[table - 1].join_type,
                JoinType::Inner | JoinType::Cross
            )
    };
    for table in (0..scope.tables.len()).filter(|&t| t != first && is_inner(t)) {
        let bt = &scope.tables[table];
        let on_table = terms_of(table, &terms);
        if on_table.is_empty() || !bt.is_user_table() {
            continue;
        }
        let method = method_of(table, &on_table)?;
        if matches!(
            method,
            AccessMethod::Impossible
                | AccessMethod::PrimaryConst { .. }
                | AccessMethod::UniqueIndexConst { .. }
        ) {
            return Ok(());
        }
        let Some(found) = access_ranges(method) else {
            continue;
        };
        let rows = store.estimated_row_count(&bt.table_name)? as f64;
        let enough = ((rows * least_share) as u64).clamp(1, MOST_ENTRIES_COUNTED);
        if count_entries(store, bt, &found, enough)? < enough {
            return Ok(());
        }
    }
    plan.exec_order = exec_order;
    plan.first_rows = Some(FirstRows { read, wanted });
    Ok(())
}

/// Index entries read to find out whether a condition leaves many rows.
const MOST_ENTRIES_COUNTED: u64 = 1000;

/// The number of entries in the ranges, or `enough` if there are more.
fn count_entries(
    store: &mut QueryStore<'_>,
    bt: &BoundTable,
    found: &RowRanges,
    enough: u64,
) -> Result<u64, SqlError> {
    let mut count = 0;
    for range in &found.ranges {
        let read = IndexRead {
            index: found.idx_pos,
            bounds: crate::storage::btree::ScanBounds {
                lower: range.start.as_deref(),
                lower_inclusive: range.start_inc,
                upper: range.end.as_deref(),
                upper_inclusive: range.end_inc,
            },
            reverse: false,
            skip: 0,
            limit: Some(enough - count),
            test: None,
            covering: true,
            needed_mask: Some(0),
            distinct_cols: None,
            keep_keys: false,
        };
        count += store.read_index(&bt.table_name, &read)?.read;
        if count >= enough {
            break;
        }
    }
    Ok(count)
}

/// Whether the tables of an inner join may be read in another order than they are written: no
/// condition can fail for a combination of rows that it would not have seen.
fn may_reorder(
    stmt: &SelectStmt<'_>,
    scope: &QueryScope,
    terms: &[&Expr<'_>],
    params: &[Value],
) -> bool {
    stmt.joins
        .iter()
        .all(|j| !j.natural && j.using_cols.is_empty())
        && scope.tables.iter().all(BoundTable::is_user_table)
        && terms.iter().all(|&term| {
            cannot_fail(term, scope, params)
                && collect_expr_table_refs(term, scope, &mut FastSet::default(), &mut Vec::new())
                    .is_ok()
        })
}

/// An order that starts with `first` and goes on with tables that an index finds the rows of, if
/// there is one, or else that are connected to the ones before.
fn order_from(first: usize, scope: &QueryScope, terms: &[&Expr<'_>]) -> Vec<usize> {
    let column = |expr: &Expr<'_>| match &expr.kind {
        ExprKind::Column {
            schema,
            table,
            column,
        } => scope
            .resolve_column(schema.as_deref(), table.as_ref(), column, "join order")
            .ok()
            .map(|(table, column, _)| (table, column)),
        _ => None,
    };
    let edges: Vec<_> = terms
        .iter()
        .filter_map(|term| match &term.kind {
            ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } => column(left).zip(column(right)),
            _ => None,
        })
        .collect();
    let mut order = vec![first];
    while order.len() < scope.tables.len() {
        let rank = |t: usize| {
            let joined: FastSet<usize> = edges
                .iter()
                .flat_map(|&(a, b)| [(a, b), (b, a)])
                .filter(|((table, _), (other, _))| *table == t && order.contains(other))
                .map(|((_, column), _)| column)
                .collect();
            let bt = &scope.tables[t];
            if joined.is_empty() {
                3
            } else if table_has_unique_or_pk_on(bt, &joined) {
                0
            } else if table_has_sec_index_leading_on(bt, &joined) {
                1
            } else {
                2
            }
        };
        let next = (0..scope.tables.len())
            .filter(|t| !order.contains(t))
            .min_by_key(|&t| rank(t))
            .expect("a table is left");
        order.push(next);
    }
    order
}

impl FirstRows {
    /// `None` when the statement's view of the table cannot be read in index order.
    pub(super) fn open(
        &self,
        store: &mut QueryStore<'_>,
        plan: &QueryPlan<'_>,
    ) -> Result<Option<IndexCursor>, SqlError> {
        let first = plan.exec_order[0];
        let cursor = self
            .read
            .cursor(&plan.scope.tables[first], &plan.needed[first], 0);
        IndexCursor::open(store, cursor)
    }
}
