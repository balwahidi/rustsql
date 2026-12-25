//! `(a, b) IN (SELECT x, y ...)`, with MySQL's `NULL` rules: the result is true if a row matches,
//! unknown if none does but one could were its `NULL`s values, and false otherwise.

use std::rc::Rc;

use super::*;

/// The columns of a row constructor, or the expression itself.
pub(super) fn row_operands<'e, 'a>(expr: &'e Expr<'a>) -> &'e [Expr<'a>] {
    match &expr.kind {
        ExprKind::FuncCall { name, args } if name.eq_ignore_ascii_case("ROW") => args,
        _ => std::slice::from_ref(expr),
    }
}

pub(super) fn is_row(expr: &Expr<'_>) -> bool {
    row_operands(expr).len() > 1
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_row_in_subquery(
    lhs: &[(EvalValue<'_>, DerivedCollation)],
    query: &QueryBody<'_>,
    expr_span: Span,
    scope: Option<&QueryScope>,
    src: EvalSource<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
    subq: Option<&mut SubqueryExecCtx<'_, '_>>,
) -> Result<TriBool, SqlError> {
    ctx.check_cancelled()?;
    let Some(sq) = subq else {
        return Err(SqlError::unsupported(
            "Subqueries are not supported in this context",
            Some(expr_span),
        ));
    };
    if sq.depth + 1 > ctx.config.max_nesting {
        return Err(SqlError::select_nesting(Some(expr_span)));
    }
    let key = (expr_span.start, expr_span.end);
    let is_uncorrelated = sq.uncorrelated.contains(&key);
    let cached = match sq.cache.get(&key) {
        Some(CachedSubquery::Rows(rows)) if is_uncorrelated => Some(Rc::clone(rows)),
        _ => None,
    };
    let found = match cached {
        Some(found) => found,
        None => {
            let next_outer = if is_uncorrelated {
                None
            } else {
                scope.map(|sc| OuterCtx {
                    scope: sc,
                    src,
                    parent: sq.outer,
                })
            };
            let eff_outer = if is_uncorrelated {
                None
            } else {
                next_outer.as_ref().or(sq.outer)
            };
            let volatile_calls = ctx.config.functions.volatile_calls();
            let QueryRows {
                columns,
                derived_collations,
                rows,
                ..
            } = execute_query_body_inner(
                sq.store,
                query,
                ctx,
                params,
                eff_outer,
                sq.ctes,
                sq.depth + 1,
                false,
            )?;
            if columns.len() != lhs.len() {
                return Err(SqlError::subquery_operand_columns(
                    lhs.len(),
                    Some(expr_span),
                ));
            }
            let found = Rc::new((rows, derived_collations));
            if is_uncorrelated && ctx.config.functions.volatile_calls() == volatile_calls {
                sq.cache
                    .insert(key, CachedSubquery::Rows(Rc::clone(&found)));
            }
            found
        }
    };
    let (rows, rhs_collations) = &*found;
    let drops_times = dates::is_joined(expr_span, sq.uncorrelated);
    let collations = lhs
        .iter()
        .enumerate()
        .map(|(i, (_, left))| {
            let right = rhs_collations
                .get(i)
                .copied()
                .unwrap_or_else(DerivedCollation::ignorable);
            resolve_binary_collation(*left, right, Some(expr_span)).map(|c| c.collation)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut result = TriBool::False;
    for (n, row) in rows.iter().enumerate() {
        if n % 1024 == 1023 {
            ctx.check_cancelled()?;
        }
        let mut matched = TriBool::True;
        for (i, (left, _)) in lhs.iter().enumerate() {
            let right = value_to_eval(&row[i]);
            let same_day = if drops_times {
                dates::is_day_in(left, std::slice::from_ref(&row[i]), ctx, expr_span)?
            } else {
                None
            };
            matched = matched.and(match same_day {
                Some(same_day) => TriBool::from_bool(same_day),
                None => compare_eval_values_collated(
                    left,
                    &right,
                    BinaryOp::Eq,
                    collations[i],
                    ctx,
                    expr_span,
                )?,
            });
            if matched == TriBool::False {
                break;
            }
        }
        result = result.or(matched);
        if result == TriBool::True {
            break;
        }
    }
    Ok(result)
}
