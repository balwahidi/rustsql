//! Columns of derived tables and common table expressions that the query around them does not name.
//!
//! Such a table is computed in full before it is read. `SELECT cat, COUNT(*) FROM (SELECT * FROM
//! items WHERE price > 9000) x GROUP BY cat` would copy every column of every row for nothing.

use super::scan::expr_any;
use super::*;
use std::cell::{Cell, RefCell};

/// Every common table expression is compared with every other one, so more than this many would take
/// longer than what leaving columns out can save.
const MAX_CTES: usize = 64;

/// `stmt` with `NULL` in place of the columns that it does not use, or `None` if there are none or
/// that is not certain.
pub(super) fn without_unused_columns<'a>(
    store: &QueryStore<'_>,
    stmt: &SelectStmt<'a>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    ctes: Option<&CteScope>,
    depth: usize,
) -> Option<SelectStmt<'a>> {
    let tables = || stmt.from.iter().chain(stmt.joins.iter().map(|j| &j.table));
    let has_derived = tables().any(|t| matches!(t.source, TableSource::Derived(_)));
    if !has_derived && stmt.ctes.is_empty() {
        return None;
    }
    if tables().any(|t| t.lateral)
        || stmt
            .joins
            .iter()
            .any(|j| j.natural || !j.using_cols.is_empty())
    {
        return None;
    }
    let names = names_in(stmt)?;
    let reduce = |body: &QueryBody<'a>, ctes: Option<&CteScope>| {
        reduced(store, body, &names, ctx, params, ctes, depth)
    };

    let mut changed: Option<SelectStmt<'a>> = None;
    if stmt.ctes.is_empty() {
        for (n, table) in tables().enumerate() {
            let TableSource::Derived(body) = &table.source else {
                continue;
            };
            if let Some(body) = reduce(body, ctes) {
                let stmt = changed.get_or_insert_with(|| stmt.clone());
                let table = match n {
                    0 => stmt.from.as_mut()?,
                    n => &mut stmt.joins[n - 1].table,
                };
                table.source = TableSource::Derived(Box::new(body));
            }
        }
    } else if !has_derived && stmt.ctes.len() <= MAX_CTES {
        for (n, cte) in stmt.ctes.iter().enumerate() {
            let name = cte.name.name.as_ref();
            let used_by_another = (stmt.ctes[n + 1..].iter())
                .any(|other| query_body_references_cte(&other.query, name));
            let is_plain = !cte.recursive && cte.columns.is_empty() && !used_by_another;
            // The table that it reads may be an earlier one of the list, which `reduced` would not
            // find.
            let reads_another = (stmt.ctes.iter())
                .any(|c| query_body_references_cte(&cte.query, c.name.name.as_ref()));
            if is_plain
                && !reads_another
                && let Some(body) = reduce(&cte.query, ctes)
            {
                let stmt = changed.get_or_insert_with(|| stmt.clone());
                *stmt.ctes[n].query = body;
            }
        }
    }
    changed
}

/// The names of all columns that `stmt` mentions, in lower case. `None` if it uses others too.
fn names_in(stmt: &SelectStmt<'_>) -> Option<HashSet<String>> {
    let names = RefCell::new(HashSet::new());
    let unclear = Cell::new(false);
    let mut look = |expr: &Expr<'_>| {
        if expr_has_subquery(expr) {
            unclear.set(true);
        }
        expr_any(expr, &|kind| {
            match kind {
                ExprKind::Column { column, .. } => {
                    names.borrow_mut().insert(column.name.to_lowercase());
                }
                ExprKind::MatchAgainst { .. } | ExprKind::DefaultVal => unclear.set(true),
                _ => {}
            }
            false
        });
    };
    for item in &stmt.projection {
        match item {
            SelectProjectionItem::Expr { expr, .. } => look(expr),
            SelectProjectionItem::Wildcard { .. } => return None,
        }
    }
    (stmt.joins.iter().filter_map(|j| j.on.as_ref()))
        .chain(&stmt.where_clause)
        .chain(&stmt.group_by)
        .chain(&stmt.having)
        .chain(stmt.order_by.iter().map(|o| &o.expr))
        .for_each(&mut look);
    (!unclear.get()).then(|| names.into_inner())
}

/// `body` with `NULL` for the columns that are not in `names`, if it only takes columns from one
/// table as they are.
fn reduced<'a>(
    store: &QueryStore<'_>,
    body: &QueryBody<'a>,
    names: &HashSet<String>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    ctes: Option<&CteScope>,
    depth: usize,
) -> Option<QueryBody<'a>> {
    let QueryBody::Select(select) = body else {
        return None;
    };
    let from = select.from.as_ref()?;
    if !matches!(from.source, TableSource::Named { .. })
        || select.distinct
        || select.rollup
        || select.calc_found_rows
        || select.json_table.is_some()
        || select.lock.is_some()
        || select.having.is_some()
        || !select.ctes.is_empty()
        || !select.joins.is_empty()
        || !select.group_by.is_empty()
        || !select.order_by.is_empty()
    {
        return None;
    }
    let as_item = |name: String, span: Span, is_used: bool| {
        let ident = Ident {
            name: Cow::Owned(name.clone()),
            quoted: true,
            span,
        };
        let kind = if is_used {
            ExprKind::Column {
                schema: None,
                table: None,
                column: ident.clone(),
            }
        } else {
            ExprKind::NullLit
        };
        SelectProjectionItem::Expr {
            expr: Expr { kind, span },
            alias: Some(ident),
            raw_text: Cow::Owned(name),
        }
    };
    let is_used = |name: &str| names.contains(&name.to_lowercase());
    let projection = match select.projection.as_slice() {
        [SelectProjectionItem::Wildcard { span, .. }] => {
            let columns = infer_select_columns(store, select, ctx, params, None, ctes, depth + 1);
            let columns = columns.ok()?;
            if columns.iter().all(|c| is_used(&c.meta.name)) {
                return None;
            }
            (columns.into_iter())
                .map(|c| {
                    let used = is_used(&c.meta.name);
                    as_item(c.meta.name, *span, used)
                })
                .collect()
        }
        items => {
            let mut changed = false;
            let mut reduced = Vec::with_capacity(items.len());
            for item in items {
                let SelectProjectionItem::Expr { expr, alias, .. } = item else {
                    return None;
                };
                let ExprKind::Column { column, .. } = &expr.kind else {
                    return None;
                };
                let name = alias.as_ref().unwrap_or(column).name.as_ref();
                reduced.push(if is_used(name) {
                    item.clone()
                } else {
                    changed = true;
                    as_item(name.to_owned(), expr.span, false)
                });
            }
            if !changed {
                return None;
            }
            reduced
        }
    };
    let mut select = select.clone();
    select.projection = projection;
    Some(QueryBody::Select(select))
}
