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
