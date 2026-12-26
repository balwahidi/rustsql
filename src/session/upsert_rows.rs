//! The row that `ON DUPLICATE KEY UPDATE` leaves in place of the one that is there, for tables with
//! triggers and for assignments with subqueries.

use super::*;
use crate::exec::{UpsertScopes, VALUES_ROW};

const DEPRECATED_VALUES: &str = "'VALUES function' is deprecated and will be removed in a future \
     release. Please use an alias (INSERT INTO ... VALUES (...) AS alias) and replace VALUES(col) \
     in the ON DUPLICATE KEY UPDATE clause with alias.col instead";

/// What the `VALUES()` of a column of another table gives as a warning.
const VALUES_OF_OTHER: &str = "The VALUES function is deprecated and will be removed in a future \
     release. It always returns NULL in this context. If you meant to access a value from the \
     VALUES clause of the INSERT statement, consider using an alias (INSERT INTO ... VALUES (...) \
     AS alias) and reference alias.col instead of VALUES(col) in the ON DUPLICATE KEY UPDATE clause.";

/// The assignments of an upsert.
pub(super) struct Upsert<'s> {
    db: &'s str,
    schema: &'s TableSchema,
    row_alias: Option<&'s str>,
    assignments: Cow<'s, [Assignment<'s>]>,
    columns: Vec<usize>,
    has_subquery: bool,
    needs: VirtualSchemaNeeds,
    /// The subqueries of each assignment that read no row, once they have run.
    caches: Vec<DmlSubqueryCache>,
    /// The assignments whose subqueries read the row of the `SELECT` that the insert takes.
    reads_source: Vec<bool>,
}

impl Upsert<'_> {
    /// Whether the statement assigns to the column.
    pub(super) fn sets(&self, column: usize) -> bool {
        self.columns.contains(&column)
    }
}

/// The tables that the assignments read.
pub(super) fn tables_of_assignments<'s>(
    assignments: &'s [Assignment<'_>],
) -> Vec<(Option<&'s str>, &'s str)> {
    let mut tables = Vec::new();
    for assignment in assignments {
        collect_expr_table_refs(&assignment.value, &mut tables);
    }
    tables
}

impl Session {
    /// Checks the assignments of `stmt`, also if no row will need them.
    pub(super) fn prepare_upsert<'s>(
        &mut self,
        db: &'s str,
        schema: &'s TableSchema,
        stmt: &'s InsertStmt<'s>,
        params: &[Value],
    ) -> Result<Upsert<'s>, SqlError> {
        let ctx = EvalCtx {
            dml_target_db: Some(db),
            ..self.make_eval_ctx()
        };
        let columns = validate_upsert_assignments(schema, stmt, ctx, params)?;
        let row_alias = stmt.row_alias.as_ref().map(|alias| alias.name.as_ref());
        let has_subquery = dml_syntax::assignments_have_subquery(&stmt.on_duplicate);
        let mut upsert = Upsert {
            db,
            schema,
            row_alias,
            assignments: Cow::Borrowed(&stmt.on_duplicate),
            caches: Vec::new(),
            reads_source: vec![false; columns.len()],
            columns,
            has_subquery,
            needs: VirtualSchemaNeeds::default(),
        };
        if !has_subquery {
            return Ok(upsert);
        }
        let mut assignments = stmt.on_duplicate.clone();
        for (assignment, reads_source) in assignments.iter_mut().zip(&mut upsert.reads_source) {
            if expr_has_subquery(&assignment.value) {
                self.bind_values_calls(schema, &mut assignment.value)?;
                self.each_outer_name(&mut assignment.value, &mut |expr, _| {
                    *reads_source |=
                        matches!(expr.kind, ExprKind::Placeholder(n) if n >= params.len());
                    Ok(())
                })?;
            }
        }
        let refs = tables_of_assignments(&assignments);
        let needs = self.virtual_schema_needs_for_refs(&refs, self.config.database.as_deref());
        self.with_latest_store(needs, |store, ctx| {
            let ctx = EvalCtx {
                dml_target_db: Some(db),
                ..ctx
            };
            let params = upsert_names::with_source_row(ctx, 1, params);
            let scopes = UpsertScopes::new(schema, row_alias, ctx);
            for assignment in &assignments {
                if expr_has_subquery(&assignment.value) {
                    scopes.validate(store, &assignment.value, ctx, &params)?;
                }
            }
            Ok(())
        })?;
        upsert.assignments = Cow::Owned(assignments);
        upsert.needs = needs;
        upsert
            .caches
            .resize_with(upsert.columns.len(), DmlSubqueryCache::new);
        Ok(upsert)
    }

    /// Replaces the calls of `VALUES()` in the subqueries of `expr` by columns of the new row.
    fn bind_values_calls(&self, schema: &TableSchema, expr: &mut Expr<'_>) -> Result<(), SqlError> {
        self.each_outer_name(expr, &mut |expr, place| {
            let ExprKind::FuncCall { args, .. } = &expr.kind else {
                return Ok(());
            };
            if place.is_inner {
                expr.kind = ExprKind::NullLit;
                return Ok(());
            }
            let Some(ExprKind::Column { column, .. }) = args.first().map(|arg| &arg.kind) else {
                return Ok(());
            };
            if !place.in_subquery {
                return Ok(());
            }
            if schema.find_column(&column.name).is_none() {
                let span = Some(column.span);
                return Err(SqlError::unknown_column(&column.name, place.clause, span));
            }
            expr.kind = ExprKind::Column {
                schema: None,
                table: Some(Ident {
                    name: Cow::Borrowed(VALUES_ROW),
                    quoted: true,
                    span: column.span,
                }),
                column: column.clone(),
            };
            Ok(())
        })
    }

    /// Gives the new `row` its `AUTO_INCREMENT` value if that is the last one of the column again: the
    /// row that has it already is in the way. Any other value that is made is new.
    pub(super) fn repeat_last_id(
        &self,
        table_id: u32,
        storage_key: &str,
        schema: &TableSchema,
        row: &mut [Value],
        row_num: usize,
    ) -> Result<(), SqlError> {
        let Some(column) = schema.auto_increment_index() else {
            return Ok(());
        };
        let is_zero = row[column].as_u64() == Some(0) && !self.config.no_auto_value_on_zero;
        let col = &schema.columns[column];
        if !is_zero && !matches!(row[column], Value::Null)
            || col.col_type == ColumnType::BigIntUnsigned
        {
            return Ok(());
        }
        let next = match (&self.catalog, self.active_tx.as_ref().map(|tx| &tx.state)) {
            (CatalogBackend::Shared(sc), _) => {
                let stored = sc.lock().get_table_next_auto_inc(storage_key);
                stored.unwrap_or(1).max(sc.current_auto_inc(table_id))
            }
            (_, Some(ActiveTxState::InMemory { tables, .. })) => {
                (tables.get(storage_key)).map_or(1, |table| table.next_auto_inc)
            }
            (_, Some(ActiveTxState::Persistent { overlay })) => {
                (overlay.staged_entries.get(storage_key)).map_or(1, |entry| entry.next_auto_inc)
            }
            _ => return Ok(()),
        };
        let last = max_auto_inc_for_col(col);
        let next = self
            .config
            .functions
            .auto_values(|auto| auto.peek(next.max(1)));
        if crate::stmt_env::align_auto_inc(next) == u128::from(last) {
            row[column] = auto_inc_id_to_value(last, col, row_num)?;
        }
        Ok(())
    }

    /// Makes an `AUTO_INCREMENT` value that the new `row` is still to get `NULL`: no other row can
    /// have it, so the keys with that column find none that is in the way.
    pub(super) fn leave_out_new_id(&self, schema: &TableSchema, row: &mut [Value]) {
        if let Some(column) = schema.auto_increment_index()
            && row[column].as_u64() == Some(0)
            && !self.config.no_auto_value_on_zero
        {
            row[column] = Value::Null;
        }
    }

    /// Gives the new `row`, which another one is in the way of, the `AUTO_INCREMENT` value that it
    /// would have got: the assignments can read it.
    pub(super) fn make_upsert_id(
        &mut self,
        table_id: u32,
        storage_key: &str,
        schema: &TableSchema,
        row: &mut [Value],
        row_num: usize,
    ) -> Result<(), SqlError> {
        let Some(column) = schema.auto_increment_index() else {
            return Ok(());
        };
        let is_zero = row[column].as_u64() == Some(0) && !self.config.no_auto_value_on_zero;
        if !is_zero && !matches!(row[column], Value::Null) {
            return Ok(());
        }
        let col = &schema.columns[column];
        let state = self.active_tx.as_mut().map(|tx| &mut tx.state);
        let config = &self.config;
        let id = match (&mut self.catalog, state) {
            (CatalogBackend::Shared(sc), _) => {
                let floor = (sc.lock().get_table_next_auto_inc(storage_key)).unwrap_or(1);
                let reserve = auto_ids::shared_counter(sc, table_id, floor);
                auto_ids::make_id(config, col, row_num, reserve)?
            }
            (CatalogBackend::Owned(_), Some(ActiveTxState::InMemory { tables, .. })) => {
                let Some(table) = tables.get_mut(storage_key) else {
                    return Ok(());
                };
                let counter = Cell::new(table.next_auto_inc);
                let id = auto_ids::make_id(config, col, row_num, auto_ids::own_counter(&counter))?;
                table.next_auto_inc = counter.get();
                id
            }
            (CatalogBackend::Owned(cat), Some(ActiveTxState::Persistent { overlay })) => {
                let Some(entry) = overlay.staged_entries.get(storage_key) else {
                    return Ok(());
                };
                let counter = Cell::new(entry.next_auto_inc);
                let id = auto_ids::make_id(config, col, row_num, auto_ids::own_counter(&counter))?;
                let store = cat.persistent_store_mut().expect("persistent store");
                store.set_auto_inc_in_tx(overlay, storage_key, counter.get())?;
                id
            }
            _ => return Ok(()),
        };
        row[column] = auto_inc_id_to_value(id, col, row_num)?;
        Ok(())
    }

    /// Makes the counter of the table at least `next`.
    pub(super) fn raise_auto_inc(
        &mut self,
        table_id: u32,
        storage_key: &str,
        next: u64,
    ) -> Result<(), SqlError> {
        let state = self.active_tx.as_mut().map(|tx| &mut tx.state);
        match (&mut self.catalog, state) {
            (CatalogBackend::Shared(sc), _) => sc.raise_auto_inc(table_id, next),
            (CatalogBackend::Owned(_), Some(ActiveTxState::InMemory { tables, .. })) => {
                if let Some(table) = tables.get_mut(storage_key) {
                    table.next_auto_inc = table.next_auto_inc.max(next);
                }
            }
            (CatalogBackend::Owned(cat), Some(ActiveTxState::Persistent { overlay })) => {
                let entry = overlay.staged_entries.get(storage_key);
                if entry.is_some_and(|entry| entry.next_auto_inc < next) {
                    let store = cat.persistent_store_mut().expect("persistent store");
                    store.set_auto_inc_in_tx(overlay, storage_key, next)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// An upsert beside triggers has written `row` over the one that was in the way.
    pub(super) fn upserted(
        &mut self,
        schema: &TableSchema,
        table_id: u32,
        storage_key: &str,
        row: &[Value],
        has_changed: bool,
    ) -> Result<(), SqlError> {
        let ctx = self.make_eval_ctx();
        if let Some(to) = auto_ids::row_updated(ctx, schema, row, has_changed)? {
            self.raise_auto_inc(table_id, storage_key, to)?;
        }
        Ok(())
    }

    /// The new `row` of `INSERT IGNORE` was not inserted because of `error`: the next one gets its
    /// value. `mark` is from before it.
    pub(super) fn skipped_new_row(&mut self, schema: &TableSchema, row: &[Value], mark: u128) {
        let id = auto_ids::id_in_row(schema, row);
        self.config.functions.auto_values(|auto| {
            auto.put_back(mark);
            auto.last_value = id;
        });
    }

    /// The row that replaces `old`, which is in the way of the row `new`.
    pub(super) fn upserted_row(
        &mut self,
        upsert: &mut Upsert<'_>,
        old: &[Value],
        new: &[Value],
        row_num: usize,
        params: &[Value],
        // Whether a `BEFORE` trigger still replaces the `NULL`s that the columns refuse.
        keep_nulls: bool,
    ) -> Result<Vec<Value>, SqlError> {
        if !upsert.has_subquery {
            let mut caches = std::mem::take(&mut upsert.caches);
            let ctx = self.make_eval_ctx();
            return assign(
                upsert,
                &mut caches,
                None,
                old,
                new,
                row_num,
                ctx,
                params,
                keep_nulls,
            );
        }
        let mut caches = std::mem::take(&mut upsert.caches);
        for (cache, reads_source) in caches.iter_mut().zip(&upsert.reads_source) {
            if *reads_source {
                *cache = DmlSubqueryCache::new();
            }
        }
        // What an attempt reads that has to be repeated is not kept.
        let known: Vec<_> = caches.iter().map(DmlSubqueryCache::known).collect();
        let row = self.read_and_lock(|sess| {
            for (cache, known) in caches.iter_mut().zip(&known) {
                cache.keep_only(known);
            }
            sess.with_latest_store(upsert.needs, |store, ctx| {
                assign(
                    upsert,
                    &mut caches,
                    Some(store),
                    old,
                    new,
                    row_num,
                    ctx,
                    params,
                    keep_nulls,
                )
            })
        });
        upsert.caches = caches;
        row
    }

    /// A warning for each call of the deprecated `VALUES()` in the assignments of an upsert.
    pub(super) fn warn_of_values_calls(&mut self, assignments: &[Assignment<'_>]) {
        let mut calls = Vec::new();
        for assignment in assignments {
            // An assignment without calls is not copied.
            if !expr_has_subquery(&assignment.value) && !dml_syntax::calls_values(&assignment.value)
            {
                continue;
            }
            let _ = self.each_outer_name(&mut assignment.value.clone(), &mut |expr, place| {
                if matches!(expr.kind, ExprKind::FuncCall { .. }) {
                    calls.push(place.is_inner);
                }
                Ok(())
            });
        }
        let warnings = calls.into_iter().map(|of_other| WarningEntry {
            level: "Warning",
            code: 1287,
            message: if of_other {
                VALUES_OF_OTHER
            } else {
                DEPRECATED_VALUES
            }
            .into(),
        });
        self.last_warnings.extend(warnings);
    }
}

#[allow(clippy::too_many_arguments)] // The rows and the evaluation context.
fn assign(
    upsert: &Upsert<'_>,
    caches: &mut [DmlSubqueryCache],
    mut store: Option<&mut QueryStore<'_>>,
    old: &[Value],
    new: &[Value],
    row_num: usize,
    ctx: EvalCtx<'_>,
    params: &[Value],
    keep_nulls: bool,
) -> Result<Vec<Value>, SqlError> {
    let schema = upsert.schema;
    let ctx = EvalCtx {
        dml_target_db: Some(upsert.db),
        ..ctx
    };
    let _kept = keep_nulls.then(|| ctx.config.functions.keep_nulls());
    let params = &*upsert_names::with_source_row(ctx, row_num, params);
    let scopes = (upsert.has_subquery).then(|| UpsertScopes::new(schema, upsert.row_alias, ctx));
    let mut row = old.to_vec();
    for (i, (&index, assignment)) in upsert.columns.iter().zip(&*upsert.assignments).enumerate() {
        let column = &schema.columns[index];
        // Only `DEFAULT` may name it, and it is computed later.
        if column.is_generated() {
            continue;
        }
        let expr = &assignment.value;
        row[index] = if matches!(expr.kind, ExprKind::DefaultVal) {
            resolve_update_default_value(schema, index, &row, row_num, ctx)?
        } else {
            let value = match (&scopes, store.as_deref_mut()) {
                (Some(scopes), Some(store)) if expr_has_subquery(expr) => {
                    let cache = &mut caches[i];
                    let as_text = stores_times_as_text(column);
                    let value = scopes.eval(store, expr, &row, new, ctx, params, cache, as_text)?;
                    sql_value_to_eval_value(queried_value(expr, value, column))
                }
                _ => {
                    let alias = upsert.row_alias;
                    let value =
                        eval_upsert_expr(expr, schema, &row, new, alias, ctx, params, column)?;
                    crate::exec::to_store(expr, value).into_owned()
                }
            };
            match value {
                EvalValue::Null if column.auto_increment => make_zero_int_for_col(column.col_type),
                value => dml_syntax::coerce_assigned(
                    value,
                    column,
                    row_num,
                    ctx.config.strict_mode,
                    ctx,
                )?,
            }
        };
    }
    // As without triggers, `ON UPDATE` values are set before they run.
    stamp_on_update(schema, old, &mut row, |column| upsert.sets(column), ctx);
    Ok(row)
}

/// What a duplicate that an upsert has left as it was adds to the affected rows: one for a client
/// that counts found rows, and one more if MySQL counts the row as written all the same. Then the
/// OK packet may also name its id.
///
/// MySQL does that if the assignments changed the record before a trigger restored it, or if it
/// hands the row to the engine because of the bytes under a `NULL` (see [`rewrites_null`]).
pub(super) fn unchanged_upsert(ctx: EvalCtx<'_>, is_written: bool) -> u64 {
    if is_written {
        ctx.config.functions.auto_values(|auto| {
            auto.has_changed = true;
            auto.rewritten += 1;
        });
    }
    u64::from(ctx.config.found_rows) + u64::from(is_written)
}
