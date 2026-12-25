//! A `DATE` next to a string that can have a time.
//!
//! If both are read from the rows, MySQL reads the string as a `DATE` too, without its time. A
//! constant keeps its time, so that no `DATE` equals `'2024-01-01 10:00:00'`.

use super::scan::{expr_any, for_each_operand};
use super::*;

/// Whether an operand is read from the rows of the query that it is in.
fn is_of_rows(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::Column { .. }
        | ExprKind::Aggregate { .. }
        | ExprKind::GroupConcat { .. }
        | ExprKind::Window { .. } => true,
        // MySQL replaces a subquery that reads no table by what it selects.
        ExprKind::ScalarSubquery(query) => match &**query {
            QueryBody::Select(select) if select.from.is_none() => {
                select.projection.iter().any(|item| {
                    matches!(item, SelectProjectionItem::Expr { expr, .. }
                        if expr_any(expr, &|kind| matches!(kind, ExprKind::Column { .. })))
                })
            }
            _ => false,
        },
        _ => {
            let mut found = false;
            for_each_operand(expr, &mut |operand| found = found || is_of_rows(operand));
            found
        }
    }
}

/// Whether the one of two operands of a comparison that is a string has no time if the other one
/// is a `DATE`. An `UPDATE` or `DELETE` of one table, a generated column and a `CHECK` compare with
/// the time.
pub(super) fn have_no_time(left: &Expr<'_>, right: &Expr<'_>) -> bool {
    crate::stmt_env::get().in_query && is_of_rows(left) && is_of_rows(right)
}

fn is_string(value: &EvalValue<'_>) -> bool {
    matches!(
        value,
        EvalValue::Text(_) | EvalValue::Bytes(_) | EvalValue::Enum { .. } | EvalValue::Set { .. }
    )
}

/// Takes the time from the one of two operands that is a string, if the other one is a `DATE`.
pub(super) fn cut_times<'a>(
    left: (&Expr<'_>, &mut EvalValue<'a>),
    right: (&Expr<'_>, &mut EvalValue<'a>),
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<(), SqlError> {
    let string = match (&*left.1, &*right.1) {
        (EvalValue::Date(_), value) if is_string(value) => right.1,
        (value, EvalValue::Date(_)) if is_string(value) => left.1,
        _ => return Ok(()),
    };
    if have_no_time(left.0, right.0) {
        convert::cut_time(string, ctx, span)?;
    }
    Ok(())
}

/// Notes the subqueries of a `WHERE` or `ON` condition that MySQL joins with the rows, among which
/// it finds dates and strings as a comparison of two columns does. They are in the set under the
/// end and the start of their span, unlike the subqueries that are not correlated.
pub(super) fn note_joined(condition: &Expr<'_>, found: &mut HashSet<(usize, usize)>) {
    let mut terms = Vec::new();
    flatten_and_terms(condition, &mut terms);
    for mut term in terms {
        while let ExprKind::FuncCall { name, args } = &term.kind
            && name == "IS TRUE"
        {
            term = &args[0];
        }
        let (operand, query) = match &term.kind {
            ExprKind::InSubquery {
                expr,
                query,
                negated: false,
            }
            | ExprKind::QuantifiedSubquery {
                expr,
                query,
                op: BinaryOp::Eq,
                quantifier: SubqueryQuantifier::Any,
            } => (expr, query),
            _ => continue,
        };
        if selects_rows(query) && row_subquery::row_operands(operand).iter().any(is_of_rows) {
            found.insert((term.span.end, term.span.start));
        }
    }
}

/// See [`note_joined`].
pub(super) fn is_joined(span: Span, found: &HashSet<(usize, usize)>) -> bool {
    crate::stmt_env::get().in_query && found.contains(&(span.end, span.start))
}

/// Whether MySQL can join the rows of a subquery: it has no `HAVING`, no aggregates and the like.
fn is_join(query: &QueryBody<'_>) -> bool {
    let QueryBody::Select(select) = query else {
        return false;
    };
    select.from.is_some()
        && select.having.is_none()
        && select.limit.is_none()
        && !select.projection.iter().any(|item| {
            matches!(item, SelectProjectionItem::Expr { expr, .. }
                if expr_has_aggregate(expr) || expr_has_window(expr))
        })
}

/// Whether a subquery only selects what it reads from its rows.
fn selects_rows(query: &QueryBody<'_>) -> bool {
    let QueryBody::Select(select) = query else {
        return false;
    };
    is_join(query)
        && select.projection.iter().all(|item| match item {
            SelectProjectionItem::Expr { expr, .. } => is_of_rows(expr),
            SelectProjectionItem::Wildcard { .. } => true,
        })
}

/// An `UPDATE` or `DELETE` of one table is a join, and compares like one, if its condition has a
/// subquery that MySQL joins. Returns the guard of [`crate::stmt_env::enter_query`].
pub(crate) fn enter_joining_change(
    condition: Option<&Expr<'_>>,
    order_by: &[OrderByItem<'_>],
    limit: Option<crate::ast::LimitParam>,
) -> Option<crate::stmt_env::EnvGuard> {
    let mut terms = Vec::new();
    flatten_and_terms(condition?, &mut terms);
    let joins = terms.iter().any(|term| match &term.kind {
        ExprKind::InSubquery { query, .. } | ExprKind::Exists { query, .. } => is_join(query),
        _ => false,
    });
    (joins && order_by.is_empty() && limit.is_none()).then(crate::stmt_env::enter_query)
}

/// Whether `value`, a `DATE` or a string, is one of `others`, which are of the other kind. `None`
/// if they are not.
pub(super) fn is_day_in(
    value: &EvalValue<'_>,
    others: &[Value],
    ctx: EvalCtx<'_>,
    span: Span,
) -> Result<Option<bool>, SqlError> {
    let is_date = |value: &EvalValue<'_>| matches!(value, EvalValue::Date(_));
    let mut value = value.clone();
    match others.first().map(value_to_eval) {
        Some(other) if is_date(&other) && is_string(&value) => {
            convert::cut_time(&mut value, ctx, span)?;
        }
        Some(other) if is_date(&value) && is_string(&other) => {}
        _ => return Ok(None),
    }
    for other in others {
        let mut other = value_to_eval(other);
        if !is_date(&other) {
            convert::cut_time(&mut other, ctx, span)?;
        }
        if matches!((&value, &other), (EvalValue::Date(a), EvalValue::Date(b)) if a == b) {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}
