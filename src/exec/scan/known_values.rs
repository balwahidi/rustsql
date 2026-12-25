//! Subqueries that have one value for the whole scan, as in `price > (SELECT AVG(price) FROM t)`.
//!
//! They are run once, before the rows are read, and are constants of the compiled condition.

use super::*;

/// A condition whose subqueries all have one value for the whole scan.
pub(super) struct KnownValues<'e> {
    term: &'e Expr<'e>,
    subqueries: Vec<&'e Expr<'e>>,
}

/// Adds the subqueries of `expr` to `found`. Returns `false` if one is not of the form that
/// [`KnownValues`] is for.
fn collect<'e>(
    expr: &'e Expr<'e>,
    uncorrelated: &HashSet<(usize, usize)>,
    found: &mut Vec<&'e Expr<'e>>,
) -> bool {
    match &expr.kind {
        ExprKind::ScalarSubquery(_) => {
            found.push(expr);
            uncorrelated.contains(&(expr.span.start, expr.span.end))
        }
        ExprKind::Exists { .. }
        | ExprKind::InSubquery { .. }
        | ExprKind::QuantifiedSubquery { .. } => false,
        _ => {
            let mut all_known = true;
            for_each_operand(expr, &mut |e| {
                all_known = all_known && collect(e, uncorrelated, found);
            });
            all_known
        }
    }
}

impl<'e> KnownValues<'e> {
    pub(super) fn new(term: &'e Expr<'e>, sq: &SubqueryExecCtx<'_, '_>) -> Option<Self> {
        let mut subqueries = Vec::new();
        collect(term, sq.uncorrelated, &mut subqueries).then_some(Self { term, subqueries })
    }

    /// Runs the subqueries. Returns `None` if the interpreter has to evaluate the condition.
    pub(super) fn build(
        &self,
        sq: &mut SubqueryExecCtx<'_, '_>,
        compiler: &Compiler<'_>,
    ) -> Result<Option<Pred<'e>>, SqlError> {
        let Env {
            scope, ctx, params, ..
        } = compiler.env;
        for expr in &self.subqueries {
            let ExprKind::ScalarSubquery(query) = &expr.kind else {
                return Ok(None);
            };
            let volatile_calls = ctx.config.functions.volatile_calls();
            let value = eval_scalar_subquery_val(
                query,
                expr.span,
                Some(scope),
                EvalSource::None,
                ctx,
                params,
                Some(&mut *sq),
            );
            let Ok(value) = value else {
                // It is an error of the statement only if a row needs the value.
                ctx.check_cancelled()?;
                return Ok(None);
            };
            // Its value is another one for each row.
            if ctx.config.functions.volatile_calls() != volatile_calls {
                return Ok(None);
            }
            let Some(collation) =
                subquery_collation(query, Some(scope), ctx, params, &mut Some(&mut *sq))
            else {
                return Ok(None);
            };
            let value = value_to_eval(&value).into_owned();
            let mut known = compiler.subqueries.borrow_mut();
            known.insert(address(query), (value, collation));
        }
        Ok(compiler.pred(self.term))
    }
}

/// What a subquery is known by while its statement runs.
pub(super) fn address(query: &QueryBody<'_>) -> usize {
    std::ptr::from_ref(query) as usize
}
