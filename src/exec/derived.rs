//! The rows of derived tables, views and common table expressions.

use super::*;

/// Whether MySQL makes `query` a part of the query that reads its rows. It keeps the rows of any
/// other one in a temporary table, where a quotient loses the digits that it does not show.
pub(crate) fn is_merged(query: &QueryBody<'_>) -> bool {
    let QueryBody::Select(stmt) = query else {
        return false;
    };
    let is_kept = |expr: &Expr<'_>| {
        expr_has_aggregate(expr)
            || expr_has_window(expr)
            || scan::expr_any(expr, &reads_rows)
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

/// Whether an expression is a subquery. One without tables stands for what it selects.
fn reads_rows(kind: &ExprKind<'_>) -> bool {
    match kind {
        ExprKind::ScalarSubquery(query) => match constants::selected(query) {
            Some(selected) => scan::expr_any(selected, &reads_rows),
            None => true,
        },
        ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::QuantifiedSubquery { .. } => true,
        _ => false,
    }
}

/// Keeps in the columns of a view, a derived table or a CTE how strong their collations are, and
/// whether MySQL has a temporary table with its rows, which has no full-text index.
pub(super) fn keep_details(
    schema: &mut TableSchema,
    collations: impl IntoIterator<Item = DerivedCollation>,
    is_kept: bool,
) {
    for (column, derived) in schema.columns.iter_mut().zip(collations) {
        if column.col_type.is_text_like()
            && matches!(
                derived.coercibility,
                Coercibility::Explicit | Coercibility::SysConst | Coercibility::Coercible
            )
        {
            column.extra.get_or_insert_default().coercibility = Some(derived.coercibility);
        }
    }
    if is_kept {
        schema.extra.get_or_insert_default().kept = true;
        for extra in schema.columns.iter_mut().flat_map(|c| &mut c.extra) {
            extra.searched = None;
            extra.temporal_choice = false;
        }
    }
}

pub(super) fn temporal_choice(scope: &QueryScope, idx: usize) -> bool {
    find_col_def_by_global(scope, idx).is_some_and(|(_, col)| {
        col.extra
            .as_ref()
            .is_some_and(|extra| extra.temporal_choice)
    })
}

pub(super) fn numeric_choice(scope: &QueryScope, expr: &Expr<'_>, value: &mut EvalValue<'_>) {
    if let EvalValue::Text(text) = value
        && let ExprKind::Column {
            schema,
            table,
            column,
        } = &expr.kind
        && let Ok(ResolvedCol::Physical { global_idx, .. }) = scope.resolve_column_or_coalesced(
            schema.as_deref(),
            table.as_ref(),
            column,
            "field list",
        )
        && temporal_choice(scope, global_idx)
        && let Some(moment) = convert::parse_moment(text).filter(|m| !m.truncated)
    {
        let date = if moment.has_time {
            EvalValue::DateTime(moment.micros)
        } else {
            EvalValue::Date(moment.micros.div_euclid(MICROS_PER_DAY) as i32)
        };
        *value = convert::temporal_number(&date);
    }
}

/// Rows with the columns `columns` as the table `name`. The columns have their numbers as names.
pub(crate) fn numbered_columns(name: &str, columns: &[ColumnMeta]) -> TableSchema {
    let numbered = columns.iter().enumerate().map(|(at, column)| ColumnMeta {
        name: at.to_string(),
        ..column.clone()
    });
    schema_from_column_metas(name, &Vec::from_iter(numbered), None, false)
        .expect("only names that are there twice are an error")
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
