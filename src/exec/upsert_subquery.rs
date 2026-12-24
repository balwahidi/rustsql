//! Subqueries in `ON DUPLICATE KEY UPDATE`. They can read the row that is there already and the
//! one that was to be inserted.

use std::rc::Rc;

use super::{
    DmlSubqueryCache, EvalCtx, EvalSource, OuterCtx, OuterScope, QueryScope, QueryStore,
    SubqueryExecCtx, UpsertEvalCtx, collect_uncorrelated_in_expr, eval_expr_with_upsert, target_db,
    time_as_text, validate_expr_full,
};
use crate::ast::Expr;
use crate::catalog::TableSchema;
use crate::error::SqlError;
use crate::types::Value;

use super::stored_exprs::row_scope;

/// What a subquery calls the new row where the statement says `VALUES(column)`. No statement can
/// have this name.
pub(crate) const VALUES_ROW: &str = "\0VALUES";

/// The scopes in which the values of an upsert are evaluated.
pub(crate) struct UpsertScopes<'t> {
    schema: &'t TableSchema,
    row_alias: Option<&'t str>,
    /// The table, and the new row if it has a name.
    rows: Rc<QueryScope>,
    values_row: Rc<QueryScope>,
}

impl<'t> UpsertScopes<'t> {
    pub(crate) fn new(
        schema: &'t TableSchema,
        row_alias: Option<&'t str>,
        ctx: EvalCtx<'_>,
    ) -> Self {
        let mut rows = row_scope(target_db(ctx), schema, None);
        if let Some(alias) = row_alias {
            let mut both = (*rows).clone();
            let mut new_row = row_scope(None, schema, Some(alias)).tables[0].clone();
            new_row.col_offset = both.total_cols;
            both.total_cols += schema.columns.len();
            both.tables.push(new_row);
            rows = Rc::new(both);
        }
        Self {
            schema,
            row_alias,
            rows,
            values_row: row_scope(None, schema, Some(VALUES_ROW)),
        }
    }

    /// Checks an expression that has a subquery, whether or not it will be needed.
    pub(crate) fn validate(
        &self,
        store: &QueryStore<'_>,
        expr: &Expr<'_>,
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<(), SqlError> {
        let outer = OuterScope::Scope {
            scope: &self.values_row,
            parent: None,
        };
        validate_expr_full(
            expr,
            Some(&self.rows),
            None,
            Some(store),
            Some(&outer),
            None,
            ctx,
            params,
            "field list",
            false,
            false,
            Some((self.schema, self.row_alias)),
            0,
        )
    }

    /// The value of `expr` for the row `existing` in place of the row `new`.
    #[allow(clippy::too_many_arguments)] // Mirrors `eval_dml_set_subquery`.
    pub(crate) fn eval(
        &self,
        store: &mut QueryStore<'_>,
        expr: &Expr<'_>,
        existing: &[Value],
        new: &[Value],
        ctx: EvalCtx<'_>,
        params: &[Value],
        cache: &mut DmlSubqueryCache,
        times_as_text: bool,
    ) -> Result<Value, SqlError> {
        ctx.check_cancelled()?;
        if !cache.initialized {
            let found = &mut cache.uncorrelated;
            collect_uncorrelated_in_expr(expr, store, None, ctx, params, 0, found);
            cache.initialized = true;
        }
        let mut rows = existing.to_vec();
        if self.row_alias.is_some() {
            rows.extend_from_slice(new);
        }
        let values_row = OuterCtx {
            scope: &self.values_row,
            src: EvalSource::Row(new),
            parent: None,
        };
        let mut subquery = SubqueryExecCtx {
            store,
            outer: Some(&values_row),
            ctes: None,
            depth: 0,
            cache: &mut cache.entries,
            uncorrelated: &cache.uncorrelated,
        };
        let upsert = UpsertEvalCtx {
            schema: self.schema,
            inserted_row: new,
            row_alias: self.row_alias,
        };
        let value = eval_expr_with_upsert(
            expr,
            Some(&self.rows),
            EvalSource::Row(&rows),
            None,
            ctx,
            params,
            "field list",
            Some(upsert),
            Some(&mut subquery),
        )?;
        let value = if times_as_text {
            let store = Some(&*subquery.store);
            time_as_text(expr, value, Some(&self.rows), store, ctx, params)
        } else {
            value
        };
        value.to_sql_value(expr.span)
    }
}
