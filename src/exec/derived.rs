//! The rows of derived tables, views and common table expressions.

use super::*;

/// Whether MySQL makes `query` a part of the query that reads its rows. It keeps the rows of any
/// other one in a temporary table, where a quotient loses the digits that it does not show.
fn is_merged(query: &QueryBody<'_>) -> bool {
    let QueryBody::Select(stmt) = query else {
        return false;
    };
    let is_kept = |expr: &Expr<'_>| {
        expr_has_aggregate(expr)
            || expr_has_window(expr)
            || expr_has_subquery(expr)
            || expr_has_user_var_assign(expr)
    };
    stmt.from.is_some()
        && !stmt.distinct
        && stmt.group_by.is_empty()
        && stmt.having.is_none()
        && stmt.limit.is_none()
        && !stmt
            .projection
            .iter()
            .any(|item| matches!(item, SelectProjectionItem::Expr { expr, .. } if is_kept(expr)))
        && !stmt.order_by.iter().any(|order| is_kept(&order.expr))
}

/// `result` of `query` as the query that reads it sees it.
pub(super) fn as_derived(query: &QueryBody<'_>, mut result: QueryRows) -> QueryRows {
    let is_decimal = |c: &ColumnMeta| matches!(c.col_type, ColumnType::Decimal { .. });
    if result.columns.iter().any(is_decimal) && !is_merged(query) {
        for value in result.rows.iter_mut().flatten() {
            if let Value::Decimal(d) = value {
                *d = d.materialized();
            }
        }
    }
    result
}

/// Runs the query of a derived table.
#[allow(clippy::too_many_arguments)]
pub(super) fn execute(
    store: &mut QueryStore<'_>,
    query: &QueryBody<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer: Option<&OuterCtx<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<QueryRows, SqlError> {
    execute_query_body_inner(store, query, ctx, params, outer, ctes, depth, false)
        .map(|result| as_derived(query, result))
}
