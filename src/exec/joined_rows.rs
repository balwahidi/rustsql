//! Whether a row of a join still passes the conditions of the join once a part of it has changed.

use super::conditions::Conditions;
use super::*;

/// `keys` are those of the row, one for each table: a left joined table without one has no row,
/// and its `ON` does not hold for it. Conditions with a subquery are taken to hold.
pub(crate) fn joined_row_holds(
    scope: &QueryScope,
    joins: &[JoinClause<'_>],
    where_clause: Option<&Expr<'_>>,
    keys: &[Option<Vec<u8>>],
    row: &[Value],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<bool, SqlError> {
    let mut chain_start = 0;
    for (at, join) in joins.iter().enumerate() {
        let table = at + 1;
        if join.is_comma {
            chain_start = table;
        }
        if join.join_type == JoinType::Left && keys[table].is_none() {
            continue;
        }
        if let Some(using) = &scope.using_conds[at] {
            if !eval_join_using_cond(using, row, ctx)? {
                return Ok(false);
            }
        } else if let Some(on) = &join.on {
            let on_scope = on_clause_scope(scope, chain_start..=table);
            if !condition_holds(on_scope.as_ref(), on, row, ctx, params)? {
                return Ok(false);
            }
        }
    }
    match where_clause {
        Some(condition) => condition_holds(scope, condition, row, ctx, params),
        None => Ok(true),
    }
}

/// Whether the row of the tables of `scope` passes `condition`.
pub(crate) fn condition_holds(
    scope: &QueryScope,
    condition: &Expr<'_>,
    row: &[Value],
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<bool, SqlError> {
    if expr_has_subquery(condition) {
        return Ok(true);
    }
    (Conditions {
        scope: Some(scope),
        aliases: None,
        ctx,
        params,
        context: "where clause",
    })
    .are_met(condition, EvalSource::Row(row), None)
}
