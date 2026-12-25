//! Which `IN (subquery)` conditions of a statement that writes MySQL runs as joins. It then compares
//! each value, where it otherwise looks the value up among the results of the subquery.

use super::*;
use crate::ast::{BinaryOp, SubqueryQuantifier};

/// The places of these conditions in `stmt`.
pub(super) fn of_statement(stmt: &Statement<'_>) -> Vec<Span> {
    let mut spans = Vec::new();
    match stmt {
        Statement::Insert(insert) => {
            if let InsertSource::Query(query) = &insert.source {
                in_query(query, &mut spans);
            }
        }
        Statement::CreateTable(create) => {
            if let Some(source) = &create.source {
                in_query(&source.query, &mut spans);
            }
        }
        Statement::Update(update) if update.order_by.is_empty() && update.limit.is_none() => {
            in_condition(update.where_clause.as_ref(), &mut spans);
        }
        Statement::Delete(delete) if delete.order_by.is_empty() && delete.limit.is_none() => {
            in_condition(delete.where_clause.as_ref(), &mut spans);
        }
        Statement::MultiUpdate(update) => in_condition(update.where_clause.as_ref(), &mut spans),
        Statement::MultiDelete(delete) => in_condition(delete.where_clause.as_ref(), &mut spans),
        _ => {}
    }
    spans
}

fn in_query(query: &QueryBody<'_>, spans: &mut Vec<Span>) {
    match query {
        QueryBody::Select(select) => in_condition(select.where_clause.as_ref(), spans),
        QueryBody::Union(union) => {
            in_query(&union.first, spans);
            for branch in &union.branches {
                in_query(&branch.body, spans);
            }
        }
    }
}

/// Only a condition that has to be true for each row can be a join.
fn in_condition(condition: Option<&Expr<'_>>, spans: &mut Vec<Span>) {
    let Some(condition) = condition else {
        return;
    };
    match &condition.kind {
        ExprKind::Binary {
            op: BinaryOp::And,
            left,
            right,
        } => {
            in_condition(Some(left), spans);
            in_condition(Some(right), spans);
        }
        ExprKind::InSubquery {
            query,
            negated: false,
            ..
        }
        | ExprKind::QuantifiedSubquery {
            query,
            op: BinaryOp::Eq,
            quantifier: SubqueryQuantifier::Any,
            ..
        } if can_be_joined(query) => {
            spans.push(condition.span);
            in_query(query, spans);
        }
        _ => {}
    }
}

/// A query that aggregates, or cuts off rows, runs before its results are compared. MySQL drops a
/// `GROUP BY` without aggregates.
fn can_be_joined(query: &QueryBody<'_>) -> bool {
    let QueryBody::Select(select) = query else {
        return false;
    };
    let aggregates = select.projection.iter().any(|item| {
        matches!(item, SelectProjectionItem::Expr { expr, .. } if crate::exec::expr_any(expr, &|kind| {
            matches!(kind, ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. })
        }))
    });
    select.from.is_some()
        && !select.rollup
        && select.having.is_none()
        && select.limit.is_none()
        && !aggregates
}
