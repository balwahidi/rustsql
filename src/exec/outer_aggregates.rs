//! Aggregates that a subquery has but an enclosing query computes, such as the one in
//! `SELECT a, (SELECT SUM(t.b)) FROM t GROUP BY a`.
//!
//! An aggregate over columns of enclosing queries belongs to the query of its innermost column.
//! If the subquery stands where that query cannot have an aggregate, for example in `WHERE`, it
//! belongs to the next query inwards that can, and else to the subquery itself. One without a
//! column, such as `COUNT(*)`, belongs to the nearest query that can have it.

use std::cell::Cell;

use super::{
    EvalSource, ExpandedSelectItem, ExpandedSelectKind, OuterCtx, OuterScope, QueryScope,
    expr_has_aggregate, scan::for_each_operand,
};
use crate::ast::{Expr, ExprKind, SelectStmt};

/// What the validation of a query leaves in its scope.
#[derive(Debug, Clone, Default)]
pub(super) struct Marks {
    /// The clause that is being validated can have an aggregate.
    allowed: Cell<bool>,
    /// A subquery has an aggregate of this query.
    in_subquery: Cell<bool>,
    /// The query has groups that MySQL keeps in a temporary table.
    grouped: Cell<bool>,
}

impl QueryScope {
    /// Notes whether the subquery to validate next stands where this query can aggregate.
    pub(super) fn allow_aggregates(&self, allowed: bool) {
        self.aggregates.allowed.set(allowed);
    }

    /// Whether a subquery has an aggregate of this query, as found by the validation.
    pub(super) fn aggregates_in_subquery(&self) -> bool {
        self.aggregates.in_subquery.get()
    }

    pub(super) fn keep_members(&self, stmt: &SelectStmt<'_>) {
        let grouped =
            !stmt.group_by.is_empty() && !stmt.rollup && !self.has_groups_in_key_order(stmt);
        self.aggregates.grouped.set(grouped);
    }

    /// Whether a key has the rows of each group next to each other, so that MySQL needs no
    /// temporary table for them.
    fn has_groups_in_key_order(&self, stmt: &SelectStmt<'_>) -> bool {
        let [table] = &self.tables[..] else {
            return false;
        };
        let mut columns = Vec::with_capacity(stmt.group_by.len());
        for expr in &stmt.group_by {
            let ExprKind::Column {
                schema,
                table,
                column,
            } = &expr.kind
            else {
                return false;
            };
            match self.resolve_column(schema.as_deref(), table.as_ref(), column, "group statement")
            {
                Ok((_, position, _)) => columns.push(position),
                Err(_) => return false,
            }
        }
        table.schema.pk_cols().starts_with(&columns)
            || table
                .schema
                .indexes
                .iter()
                .any(|index| index.is_plain_col_index() && index.columns.starts_with(&columns))
    }

    /// Whether an aggregate over a member of an `ENUM` or a `SET` keeps its number.
    pub(super) fn keeps_members(&self) -> bool {
        self.aggregates.grouped.get()
    }

    /// Whether a subquery in what `validate` validates has an aggregate of this query.
    pub(super) fn aggregates_in<E>(
        &self,
        validate: impl FnOnce() -> Result<(), E>,
    ) -> Result<bool, E> {
        let before = self.aggregates.in_subquery.replace(false);
        let result = validate();
        let found = self.aggregates_in_subquery();
        self.aggregates.in_subquery.set(before || found);
        result.map(|()| found)
    }

    fn has_column(&self, column: &Expr<'_>) -> bool {
        let ExprKind::Column {
            schema,
            table,
            column,
        } = &column.kind
        else {
            return false;
        };
        match self.resolve_column_or_coalesced(schema.as_deref(), table.as_ref(), column, "") {
            Ok(_) => true,
            Err(e) => e.errno == 1052,
        }
    }
}

impl<'a> OuterScope<'a> {
    fn scope(self) -> &'a QueryScope {
        match self {
            Self::Scope { scope, .. } => scope,
            Self::Ctx(c) => c.scope,
        }
    }

    fn parent(self) -> Option<Self> {
        match self {
            Self::Scope { parent, .. } => parent.copied(),
            Self::Ctx(c) => c.parent.map(Self::Ctx),
        }
    }

    fn can_aggregate(self) -> bool {
        match self {
            Self::Scope { scope, .. } => scope.aggregates.allowed.get(),
            Self::Ctx(c) => c.src.group_rows().is_some(),
        }
    }
}

/// Collects the columns of `expr`. Returns `false` if it has a part whose columns are not known.
fn collect_columns<'e>(expr: &'e Expr<'e>, columns: &mut Vec<&'e Expr<'e>>) -> bool {
    match &expr.kind {
        ExprKind::Column { .. } => {
            columns.push(expr);
            true
        }
        ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::QuantifiedSubquery { .. }
        | ExprKind::MatchAgainst { .. } => false,
        _ => {
            let mut known = true;
            for_each_operand(expr, &mut |e| known = known && collect_columns(e, columns));
            known
        }
    }
}

/// The enclosing query that computes `aggregate`, or `None` if it is the query itself. `allowed`
/// tells whether the aggregate stands where the query itself can have one.
fn owner<'a>(
    aggregate: &Expr<'_>,
    allowed: bool,
    scope: Option<&QueryScope>,
    outer: Option<OuterScope<'a>>,
) -> Option<OuterScope<'a>> {
    let mut queries = Vec::new();
    let mut next = outer;
    while let Some(query) = next {
        queries.push(query);
        next = query.parent();
    }
    if !queries.iter().any(|q| q.can_aggregate()) {
        return None;
    }
    let mut columns = Vec::new();
    if !collect_columns(aggregate, &mut columns)
        || columns
            .iter()
            .any(|c| scope.is_some_and(|sc| sc.has_column(c)))
    {
        return None;
    }
    if columns.is_empty() {
        return (!allowed)
            .then(|| queries.into_iter().find(|q| q.can_aggregate()))
            .flatten();
    }
    let innermost = queries
        .iter()
        .position(|q| columns.iter().any(|c| q.scope().has_column(c)))?;
    queries[..=innermost]
        .iter()
        .rev()
        .find(|q| q.can_aggregate())
        .copied()
}

/// Notes in its scope that an enclosing query has to compute `aggregate`. Returns `false` if the
/// query itself has to.
pub(super) fn mark_owner(
    aggregate: &Expr<'_>,
    allowed: bool,
    scope: Option<&QueryScope>,
    outer: Option<&OuterScope<'_>>,
) -> bool {
    let Some(owner) = owner(aggregate, allowed, scope, outer.copied()) else {
        return false;
    };
    owner.scope().aggregates.in_subquery.set(true);
    true
}

/// The enclosing query that computes `aggregate`, with its rows.
pub(super) fn owner_ctx<'a>(
    aggregate: &Expr<'_>,
    allowed: bool,
    scope: Option<&QueryScope>,
    outer: Option<&'a OuterCtx<'a>>,
) -> Option<(&'a OuterCtx<'a>, &'a [Vec<super::Value>])> {
    match owner(aggregate, allowed, scope, outer.map(OuterScope::Ctx))? {
        OuterScope::Ctx(ctx) => Some((ctx, EvalSource::group_rows(ctx.src)?)),
        OuterScope::Scope { .. } => None,
    }
}

/// Whether `expr` has an aggregate for which `test` holds.
fn any_aggregate(expr: &Expr<'_>, test: &dyn Fn(&Expr<'_>) -> bool) -> bool {
    match &expr.kind {
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } => test(expr),
        _ => {
            let mut found = false;
            for_each_operand(expr, &mut |e| found = found || any_aggregate(e, test));
            found
        }
    }
}

/// Whether `expr` has an aggregate that the query itself computes.
pub(super) fn has_own(
    expr: &Expr<'_>,
    scope: Option<&QueryScope>,
    outer: Option<&OuterScope<'_>>,
) -> bool {
    expr_has_aggregate(expr)
        && (outer.is_none()
            || any_aggregate(expr, &|e| owner(e, true, scope, outer.copied()).is_none()))
}

/// Whether the select list, `HAVING` or `ORDER BY` has an aggregate that an enclosing query
/// computes.
pub(super) fn selects_foreign(
    stmt: &SelectStmt<'_>,
    expanded: &[ExpandedSelectItem<'_>],
    scope: &QueryScope,
    outer: Option<&OuterScope<'_>>,
) -> bool {
    let foreign = |e: &Expr<'_>| {
        any_aggregate(e, &|e| {
            owner(e, true, Some(scope), outer.copied()).is_some()
        })
    };
    outer.is_some()
        && (expanded
            .iter()
            .any(|it| matches!(it.kind, ExpandedSelectKind::Expr(e) if foreign(e)))
            || stmt.having.as_ref().is_some_and(foreign)
            || stmt.order_by.iter().any(|o| foreign(&o.expr)))
}
