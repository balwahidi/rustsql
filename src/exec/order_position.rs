//! `ORDER BY 2`: a number sorts by that output column.

use super::*;

fn position(expr: &Expr<'_>) -> Option<usize> {
    match expr.kind {
        ExprKind::IntLit(n) => usize::try_from(n).ok().and_then(|n| n.checked_sub(1)),
        _ => None,
    }
}

fn has_wildcard(stmt: &SelectStmt<'_>) -> bool {
    stmt.projection
        .iter()
        .any(|item| matches!(item, SelectProjectionItem::Wildcard { .. }))
}

/// Replaces positions by what `name` makes of them.
fn replace<'a>(
    stmt: &SelectStmt<'a>,
    name: impl Fn(usize, Span) -> Option<Expr<'a>>,
) -> Option<SelectStmt<'a>> {
    let mut named = stmt.clone();
    let mut changed = false;
    for order in &mut named.order_by {
        if let Some(replacement) =
            position(&order.expr).and_then(|index| name(index, order.expr.span))
        {
            order.expr = replacement;
            changed = true;
        }
    }
    changed.then_some(named)
}

/// `stmt`, whose columns are all written out, with every position in `ORDER BY` replaced by what
/// it stands for. `None` when there is nothing to replace; a position out of range is left for
/// planning to report.
pub fn resolve_listed_order_positions<'a>(stmt: &SelectStmt<'a>) -> Option<SelectStmt<'a>> {
    if has_wildcard(stmt) || !stmt.order_by.iter().any(|o| position(&o.expr).is_some()) {
        return None;
    }
    replace(stmt, |index, span| match stmt.projection.get(index)? {
        SelectProjectionItem::Expr {
            alias: Some(alias), ..
        } => Some(Expr {
            kind: ExprKind::Column {
                schema: None,
                table: None,
                column: alias.clone(),
            },
            span,
        }),
        // A number that names another number is not looked up again.
        SelectProjectionItem::Expr { expr, .. } if !matches!(expr.kind, ExprKind::IntLit(_)) => {
            Some(expr.clone())
        }
        _ => None,
    })
}

/// The same for any `SELECT`: `*` needs the tables to say which columns it stands for.
pub(super) fn resolve<'a>(
    store: &QueryStore<'_>,
    stmt: &SelectStmt<'a>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    outer_ctx: Option<&OuterCtx<'_>>,
    ctes: Option<&CteScope>,
    depth: usize,
) -> Result<Option<SelectStmt<'a>>, SqlError> {
    if !has_wildcard(stmt) {
        return Ok(resolve_listed_order_positions(stmt));
    }
    if !stmt.order_by.iter().any(|o| position(&o.expr).is_some()) {
        return Ok(None);
    }
    let outer = outer_ctx.map(OuterScope::Ctx);
    let columns = infer_select_columns(store, stmt, ctx, params, outer.as_ref(), ctes, depth)?;
    Ok(replace(stmt, |index, span| {
        let column = columns.get(index)?;
        let ident = |name: &str| Ident {
            name: Cow::Owned(name.to_owned()),
            quoted: true,
            span,
        };
        Some(Expr {
            kind: ExprKind::Column {
                schema: None,
                table: (!column.meta.table.is_empty()).then(|| ident(&column.meta.table)),
                column: ident(&column.meta.name),
            },
            span,
        })
    }))
}
