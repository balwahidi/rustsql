//! Reads for a statement that writes: they see the latest committed rows and the changes of the
//! open transaction, not the snapshot that its `SELECT`s read.

use super::*;
use crate::ast::Assignment;

impl Session {
    /// Runs `f` on a store that has the latest rows. `needs` says which virtual schemas `f` reads.
    pub(super) fn with_latest_store<R>(
        &mut self,
        needs: VirtualSchemaNeeds,
        f: impl FnOnce(&mut QueryStore<'_>, EvalCtx<'_>) -> Result<R, SqlError>,
    ) -> Result<R, SqlError> {
        let perf_schema_denied = !self.caller_is_super_or_admin();
        let perf_tables =
            (needs.perf && !perf_schema_denied).then(|| self.build_perf_schema_tables());
        let info_triggers = self.info_triggers_if_needed(needs.info);
        let user_filter = UserTableFilter::new(
            self.account_store.as_ref(),
            &self.config,
            needs.info,
            perf_tables.as_ref(),
            perf_schema_denied,
        )
        .with_info_triggers(info_triggers.as_deref());
        let db_coll = self.active_database_collation();
        let now_utc_us = self.config.now_us();
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us,
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            user_vars: Some(&self.user_vars),
            file_byte_vars: None,
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
            database_collation: db_coll,
            spill_arena: None,
            trigger_rows: self.active_trigger_ctx.as_ref(),
            text_rows: None,
        };
        match &mut self.catalog {
            CatalogBackend::Owned(cat) => {
                if let Some(store) = cat.persistent_store_mut() {
                    let overlay = self.active_tx.as_ref().and_then(|t| match &t.state {
                        ActiveTxState::Persistent { overlay } => Some(overlay.as_ref()),
                        _ => None,
                    });
                    let info_tables = build_persistent_info_schema_opt(
                        needs.info,
                        store,
                        overlay,
                        Some(ctx),
                        Some(user_filter),
                        true,
                    )?;
                    let mut qs = QueryStore::Persistent {
                        store,
                        overlay,
                        snapshot: None,
                        virtual_schemas: make_virtual_schemas(
                            info_tables.as_ref(),
                            Some(user_filter),
                        ),
                    };
                    f(&mut qs, ctx)
                } else {
                    let (_, views, databases, default_db) =
                        cat.in_memory_all_parts().expect("in-memory catalog");
                    let db_colls = cat.in_memory_database_collations();
                    let tables = match self.active_tx.as_ref().map(|t| &t.state) {
                        Some(ActiveTxState::InMemory { tables, .. }) => tables,
                        _ => cat.in_memory_tables().expect("in-memory catalog"),
                    };
                    let info_tables = build_in_memory_info_schema_opt(
                        needs.info,
                        tables,
                        Some(views),
                        databases,
                        db_colls,
                        default_db,
                        Some(ctx),
                        Some(user_filter),
                        true,
                    );
                    let mut qs = QueryStore::InMemory {
                        tables,
                        views: Some(views),
                        databases,
                        default_db,
                        snapshot: None,
                        virtual_schemas: make_virtual_schemas(
                            info_tables.as_ref(),
                            Some(user_filter),
                        ),
                        table_stats: None,
                    };
                    f(&mut qs, ctx)
                }
            }
            CatalogBackend::Shared(sc) => {
                let sc = sc.clone();
                let mut tx = match self.active_tx.as_mut().map(|t| &mut t.state) {
                    Some(ActiveTxState::Concurrent(tx)) => Some(tx.as_mut()),
                    _ => None,
                };
                let needs_schema_read =
                    (tx.as_ref()).is_none_or(|tx| tx.schema_read_guard.is_none());
                let _schema_read = needs_schema_read.then(|| sc.schema_lock().read());
                let latest = IsolationLevel::ReadCommitted;
                let mut read = open_statement_read(&sc, tx.as_deref_mut(), latest, false);
                read.run(
                    &sc,
                    tx.map(|tx| &tx.write_buf),
                    needs.info,
                    Some(user_filter),
                    Some(ctx),
                    |qs| f(qs, ctx),
                )
            }
        }
    }

    /// Runs the query of a statement that writes.
    pub(super) fn exec_latest_query_body(
        &mut self,
        query: &QueryBody<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let needs = self.query_virtual_schema_needs(QueryRef::Body(query));
        self.with_latest_store(needs, |store, ctx| {
            execute_query_body(store, query, ctx, params)
        })
    }

    pub(super) fn eval_expr_standalone(
        &mut self,
        expr: &Expr<'_>,
        params: &[Value],
        context: &str,
        times_as_text: bool,
    ) -> Result<Value, SqlError> {
        if !expr_has_subquery(expr) {
            let ctx = self.make_eval_ctx();
            let value =
                eval_single_table_expr_with_alias(expr, None, None, None, ctx, params, context)?;
            return Ok(eval_val_to_value(if times_as_text {
                time_as_text(expr, value, None, None, ctx, params)
            } else {
                value
            }));
        }
        let needs = self.expr_virtual_schema_needs(expr);
        self.with_latest_store(needs, |store, ctx| {
            eval_scalar_expr_with_store(expr, Some(store), ctx, params, context, times_as_text)
        })
    }

    /// Applies the `SET` of an `UPDATE`, which may have subqueries, to one row of the table.
    pub(super) fn set_row(
        &mut self,
        target: &SetTarget<'_>,
        row: &[Value],
        row_num: usize,
        params: &[Value],
    ) -> Result<Vec<Value>, SqlError> {
        let &SetTarget {
            db,
            schema,
            alias,
            columns,
            assignments,
            keep_nulls,
        } = target;
        let set = |ctx: EvalCtx<'_>, subquery: Option<&mut dml_syntax::SetSubquery<'_>>| {
            let ctx = EvalCtx {
                dml_target_db: Some(db),
                ..ctx
            };
            let _kept = keep_nulls.then(|| ctx.config.functions.keep_nulls());
            let mut new_row = row.to_vec();
            apply_set_assignments(
                schema,
                &single_table_scope(schema, alias, ctx),
                columns,
                assignments,
                &mut new_row,
                row_num,
                ctx,
                params,
                subquery,
            )?;
            Ok(new_row)
        };
        if !dml_syntax::assignments_have_subquery(assignments) {
            return set(self.make_eval_ctx(), None);
        }
        let mut refs = Vec::new();
        for assignment in assignments {
            collect_expr_table_refs(&assignment.value, &mut refs);
        }
        let needs = self.virtual_schema_needs_for_refs(&refs, self.config.database.as_deref());
        self.read_and_lock(|sess| {
            sess.with_latest_store(needs, |store, ctx| {
                dml_syntax::with_set_subqueries(store, schema, alias, ctx, params, |subquery| {
                    set(ctx, Some(subquery))
                })
            })
        })
    }
}

/// The table and the `SET` list of an `UPDATE`.
pub(super) struct SetTarget<'s> {
    pub(super) db: &'s str,
    pub(super) schema: &'s TableSchema,
    pub(super) alias: Option<&'s str>,
    pub(super) columns: &'s [usize],
    pub(super) assignments: &'s [Assignment<'s>],
    /// Whether a `BEFORE` trigger still replaces the `NULL`s that the columns refuse.
    pub(super) keep_nulls: bool,
}
