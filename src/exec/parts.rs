//! Searches all parts of an expression or a query, also its subqueries and derived tables.

use super::*;

type Test<'t> = &'t dyn Fn(&ExprKind<'_>) -> bool;

/// Whether `test` holds for `expr` or anything in it.
pub(crate) fn has_part(expr: &Expr<'_>, test: Test<'_>) -> bool {
    any_part(expr, &|part| {
        test(&part.kind)
            || match &part.kind {
                ExprKind::ScalarSubquery(query)
                | ExprKind::Exists { query, .. }
                | ExprKind::InSubquery { query, .. }
                | ExprKind::QuantifiedSubquery { query, .. } => query_has_part(query, test),
                _ => false,
            }
    })
}

/// Whether `test` holds for anything in `query`.
pub(crate) fn query_has_part(query: &QueryBody<'_>, test: Test<'_>) -> bool {
    match query {
        QueryBody::Select(select) => select_has_part(select, test),
        QueryBody::Union(union) => {
            (union.ctes.iter()).any(|cte| query_has_part(&cte.query, test))
                || query_has_part(&union.first, test)
                || (union.branches.iter()).any(|branch| query_has_part(&branch.body, test))
                || (union.order_by.iter()).any(|item| has_part(&item.expr, test))
        }
    }
}

fn select_has_part(select: &SelectStmt<'_>, test: Test<'_>) -> bool {
    let of_table = |table: &TableRef<'_>| match &table.source {
        TableSource::Named { .. } => false,
        TableSource::Derived(query) => query_has_part(query, test),
    };
    let of_item = |item: &SelectProjectionItem<'_>| match item {
        SelectProjectionItem::Wildcard { .. } => false,
        SelectProjectionItem::Expr { expr, .. } => has_part(expr, test),
    };
    let of_expr = |expr: &Expr<'_>| has_part(expr, test);
    (select.ctes.iter()).any(|cte| query_has_part(&cte.query, test))
        || select.from.as_ref().is_some_and(of_table)
        || (select.joins.iter())
            .any(|join| of_table(&join.table) || join.on.as_ref().is_some_and(of_expr))
        || select.projection.iter().any(of_item)
        || select.where_clause.as_ref().is_some_and(of_expr)
        || select.group_by.iter().any(of_expr)
        || select.having.as_ref().is_some_and(of_expr)
        || select.order_by.iter().any(|item| of_expr(&item.expr))
}

/// Whether `test` holds for anything in `query` that is not in a derived table or a `WITH` table.
pub(super) fn has_part_outside_derived(query: &QueryBody<'_>, test: Test<'_>) -> bool {
    match query {
        QueryBody::Select(select) => {
            let of_item = |item: &SelectProjectionItem<'_>| matches!(item, SelectProjectionItem::Expr { expr, .. } if has_part(expr, test));
            select.projection.iter().any(of_item)
                || (select.joins.iter().filter_map(|join| join.on.as_ref()))
                    .chain(&select.where_clause)
                    .chain(&select.group_by)
                    .chain(&select.having)
                    .chain(select.order_by.iter().map(|item| &item.expr))
                    .any(|expr| has_part(expr, test))
        }
        QueryBody::Union(union) => {
            has_part_outside_derived(&union.first, test)
                || (union.branches.iter())
                    .any(|branch| has_part_outside_derived(&branch.body, test))
        }
    }
}
