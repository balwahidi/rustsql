//! What a query that feeds an `INSERT` into a table with triggers is rewritten to, so that the
//! user variables in it follow the triggers as they do in MySQL.

use super::*;
use crate::ast::{BinaryOp, JoinType};
use crate::exec::{any_part, expr_any, expr_has_user_var_assign, is_merged, query_has_part};

/// `select` with the derived table that it reads taken apart, as MySQL merges one, if the values of
/// that table read user variables. Then they are read row by row like those of `select` itself.
pub(super) fn merge_derived(select: &SelectStmt<'_>) -> Option<SelectStmt<'static>> {
    let from = select.from.as_ref()?;
    let TableSource::Derived(query) = &from.source else {
        return None;
    };
    let QueryBody::Select(inner) = &**query else {
        return None;
    };
    let has_subquery = |expr: &Expr<'_>| expr_has_subquery(expr);
    let mut outer_values = (select.projection.iter())
        .filter_map(|item| match item {
            SelectProjectionItem::Expr { expr, .. } => Some(expr),
            SelectProjectionItem::Wildcard { .. } => None,
        })
        .chain(&select.where_clause)
        .chain(select.order_by.iter().map(|item| &item.expr));
    let is_star =
        |item: &SelectProjectionItem<'_>| !matches!(item, SelectProjectionItem::Expr { .. });
    // MySQL does not merge a derived table that assigns variables.
    if !select.joins.is_empty()
        || !select.ctes.is_empty()
        || !select.group_by.is_empty()
        || select.having.is_some()
        || !is_merged(query)
        || !inner.order_by.is_empty()
        || !inner.ctes.is_empty()
        || inner.from.is_none()
        || select.projection.iter().any(is_star)
        || inner.projection.iter().any(is_star)
        || outer_values.any(has_subquery)
        || !query_has_part(query, &|kind| matches!(kind, ExprKind::UserVar(_)))
        || query_has_part(query, &|kind| {
            matches!(kind, ExprKind::AssignUserVar { .. })
        })
    {
        return None;
    }
    let columns: Vec<(String, Expr<'static>)> = (inner.projection.iter())
        .filter_map(|item| match item {
            SelectProjectionItem::Expr {
                expr,
                alias,
                raw_text,
            } => {
                let name = match (alias, &expr.kind) {
                    (Some(alias), _) => &alias.name,
                    (None, ExprKind::Column { column, .. }) => &column.name,
                    (None, _) => raw_text,
                };
                Some((name.to_string(), expr.clone().into_owned()))
            }
            SelectProjectionItem::Wildcard { .. } => None,
        })
        .collect();
    fn replace(expr: &mut Expr<'static>, columns: &[(String, Expr<'static>)]) -> Result<(), ()> {
        if let ExprKind::Column { column, .. } = &expr.kind {
            let is_this = |(name, _): &&(String, Expr<'_>)| name.eq_ignore_ascii_case(&column.name);
            let (_, value) = columns.iter().find(is_this).ok_or(())?;
            *expr = value.clone();
            return Ok(());
        }
        expr.for_each_child_mut(&mut |child| replace(child, columns))
    }
    let mut merged = select.clone().into_owned();
    let inner = (**inner).clone().into_owned();
    for item in &mut merged.projection {
        if let SelectProjectionItem::Expr { expr, .. } = item {
            replace(expr, &columns).ok()?;
        }
    }
    if let Some(condition) = &mut merged.where_clause {
        replace(condition, &columns).ok()?;
    }
    for item in &mut merged.order_by {
        replace(&mut item.expr, &columns).ok()?;
    }
    merged.where_clause = match (inner.where_clause, merged.where_clause) {
        (Some(left), Some(right)) => Some(Expr {
            span: left.span,
            kind: ExprKind::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            },
        }),
        (left, right) => left.or(right),
    };
    merged.from = inner.from;
    merged.joins = inner.joins;
    Some(merged)
}

/// The assignments of `WHERE`, `ON` and `HAVING` that run again when a row is stored, so that the
/// variables hold what they had when MySQL read it. They are those that every row which passes
/// has made, and whose values come from the row alone.
pub(super) fn assignments_of_conditions(select: &SelectStmt<'_>) -> Vec<Expr<'static>> {
    fn walk(condition: &Expr<'_>, found: &mut Vec<Expr<'static>>) {
        let mut take = |expr: &Expr<'_>| {
            let ExprKind::AssignUserVar { value, .. } = &expr.kind else {
                return false;
            };
            let is_other = |kind: &ExprKind<'_>| {
                matches!(
                    kind,
                    ExprKind::UserVar(_)
                        | ExprKind::Aggregate { .. }
                        | ExprKind::GroupConcat { .. }
                        | ExprKind::Window { .. }
                )
            };
            if !expr_has_subquery(value)
                && !expr_has_user_var_assign(value)
                && !expr_any(value, &is_other)
                && any_part(value, &|part| matches!(part.kind, ExprKind::Column { .. }))
            {
                found.push(expr.clone().into_owned());
            }
            true
        };
        if take(condition) {
            return;
        }
        match &condition.kind {
            ExprKind::Binary {
                op: BinaryOp::And,
                left,
                right,
            } => {
                walk(left, found);
                walk(right, found);
            }
            ExprKind::Binary {
                op:
                    BinaryOp::Eq
                    | BinaryOp::Neq
                    | BinaryOp::Lt
                    | BinaryOp::LtEq
                    | BinaryOp::Gt
                    | BinaryOp::GtEq,
                left,
                right,
            } => {
                take(left);
                take(right);
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    // A row without a match in an outer join has not passed its condition.
    let joined = (select.joins.iter())
        .filter(|join| matches!(join.join_type, JoinType::Inner | JoinType::Cross))
        .filter_map(|join| join.on.as_ref());
    for condition in joined.chain(&select.where_clause).chain(&select.having) {
        walk(condition, &mut found);
    }
    found
}
