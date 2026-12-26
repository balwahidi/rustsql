//! What a new row has to pass, in MySQL's order: the check option of the view, the `CHECK`
//! constraints, and then key by key the foreign keys that belong to the key and whether the key
//! is still free. The rows of a statement are checked one after the other, each together with
//! those before it.

use std::collections::BTreeSet;

use super::own_references::Key;
use super::row_faults::key_of;
use super::*;
use crate::auto_values::{Block, Exhausted};
use crate::fast_hash::FastSet;

/// The tables as they were before the statement.
pub(super) trait NewRowStore {
    fn check_view(&mut self, row: &[Value]) -> Result<(), SqlError>;
    /// Whether `key`, a position in `TableSchema::indexes` or `None` for the primary key, has an
    /// entry `encoded`. `row` is the position of the new row in the statement.
    fn has_key(&mut self, row: usize, key: Option<usize>, encoded: &[u8])
    -> Result<bool, SqlError>;
    fn has_parent(
        &mut self,
        db: &str,
        fk: &ForeignKeyDef,
        tuple: &[Value],
    ) -> Result<bool, SqlError>;
    fn refers_to_itself(&mut self, fk: &ForeignKeyDef) -> bool;
}

/// A row that is to be inserted.
pub(super) struct NewRow<'r> {
    pub(super) raw_pk: Option<&'r [u8]>,
    pub(super) row: &'r [Value],
    pub(super) auto_generated_id: Option<u64>,
    /// Whether its `AUTO_INCREMENT` value is still to be made. What depends on it is not checked.
    pub(super) pending_auto_inc: bool,
}

/// Which values of the row `row` of `source` are hexadecimal literals or parameters: a numeric column
/// takes the number of their bytes, but the number that any other binary string spells.
pub(super) fn hex_literals(source: &InsertSource<'_>, row: usize) -> Vec<usize> {
    match source {
        InsertSource::Values(rows) => (rows.get(row).into_iter().flatten().enumerate())
            .filter(|(_, expr)| {
                crate::exec::is_hex_literal(expr) || matches!(expr.kind, ExprKind::Placeholder(_))
            })
            .map(|(at, _)| at)
            .collect(),
        InsertSource::Query(query) => match &**query {
            QueryBody::Select(select) => (select.projection.iter())
                .map_while(|item| match item {
                    SelectProjectionItem::Expr { expr, .. } => Some(expr),
                    SelectProjectionItem::Wildcard { .. } => None,
                })
                .enumerate()
                .filter(|(_, expr)| crate::exec::is_hex_literal(expr))
                .map(|(at, _)| at)
                .collect(),
            QueryBody::Union(_) => Vec::new(),
        },
    }
}

/// `value` as a column stores it, see [`hex_literals`].
pub(super) fn to_store(value: Value, is_literal: bool) -> EvalValue<'static> {
    match value {
        Value::Bytes(bytes) if is_literal => EvalValue::Bytes(Cow::Owned(bytes.into_vec())),
        value => sql_value_to_eval_value(value),
    }
}

impl StagedInsertEntry {
    pub(super) fn new_row(&self) -> NewRow<'_> {
        NewRow {
            raw_pk: self.raw_pk.as_deref(),
            row: &self.row,
            auto_generated_id: self.auto_generated_id,
            pending_auto_inc: self.pending_auto_inc,
        }
    }
}

struct NewReference<'a> {
    fk: &'a ForeignKeyDef,
    /// The key it is checked with, or `None` after all of them.
    key: Option<Option<usize>>,
    /// The referenced columns, if they are in the table itself.
    own_columns: Option<Vec<usize>>,
    /// The parents among the rows before.
    new_parents: BTreeSet<Key>,
}

pub(super) struct NewRowChecks<'a> {
    schema: &'a TableSchema,
    db: &'a str,
    ctx: EvalCtx<'a>,
    references: Vec<NewReference<'a>>,
    /// The entries of the rows before in the primary key and then in each index.
    new_keys: Vec<FastSet<Vec<u8>>>,
    /// The entries of the row checked last in the unique indexes.
    checked: Vec<(usize, Vec<u8>)>,
}

impl<'a> NewRowChecks<'a> {
    pub(super) fn new(
        schema: &'a TableSchema,
        db: &'a str,
        ctx: EvalCtx<'a>,
        store: &mut impl NewRowStore,
    ) -> Self {
        let foreign_keys = match ctx.config.foreign_key_checks {
            true => &schema.foreign_keys[..],
            false => &[],
        };
        let references = (foreign_keys.iter())
            .map(|fk| NewReference {
                fk,
                key: key_of(schema, fk),
                own_columns: (store.refers_to_itself(fk))
                    .then(|| resolve_fk_ref_indices(schema, &fk.ref_columns))
                    .flatten(),
                new_parents: BTreeSet::new(),
            })
            .collect();
        Self {
            schema,
            db,
            ctx,
            references,
            new_keys: vec![FastSet::default(); schema.indexes.len() + 1],
            checked: Vec::new(),
        }
    }

    /// Checks row number `at` of the statement.
    pub(super) fn check(
        &mut self,
        at: usize,
        new: &NewRow<'_>,
        store: &mut impl NewRowStore,
    ) -> Result<(), KeyFault> {
        let (schema, row) = (self.schema, new.row);
        self.checked.clear();
        let auto_inc = schema.auto_increment_index();
        let unknown = auto_inc.filter(|_| new.pending_auto_inc);
        let is_known = |columns: &[usize]| unknown.is_none_or(|column| !columns.contains(&column));

        // The check option comes before the row gets its value.
        let is_made = new.auto_generated_id.is_some();
        store.check_view(&auto_ids::before_id(schema, row, is_made))?;
        let checks_unknown = unknown.is_some_and(|column| {
            let name = &schema.columns[column].name;
            (schema.check_constraints.iter())
                .any(|check| check_constraint_references_column(&check.expr_sql, name))
        });
        if !schema.check_constraints.is_empty() && !checks_unknown {
            eval_check_constraints(schema, row, self.ctx, None)?;
        }

        let duplicate = |key: Option<usize>, columns: &[usize], error: SqlError| {
            let used_up = new.auto_generated_id == Some(u64::MAX)
                && auto_inc.is_some_and(|column| columns.contains(&column));
            match used_up {
                true => KeyFault::Other(SqlError::auto_inc_read_failed(None)),
                false => KeyFault::Duplicate {
                    row: at,
                    key,
                    error,
                },
            }
        };
        self.check_references(Some(None), row, unknown, store)?;
        if schema.has_pk()
            && is_known(schema.pk_cols())
            && let Some(raw_pk) = new.raw_pk
            && (self.new_keys[0].contains(raw_pk) || store.has_key(at, None, raw_pk)?)
        {
            let text = primary_key_text(schema, row);
            let error = SqlError::duplicate_primary_key(&schema.name, &text);
            return Err(duplicate(None, schema.pk_cols(), error));
        }
        for (position, index) in schema.indexes.iter().enumerate() {
            self.check_references(Some(Some(position)), row, unknown, store)?;
            if !index.unique || !is_known(&index.columns) {
                continue;
            }
            let (prefix, has_null) =
                encode_index_prefix_for_def(schema, index, row).map_err(SqlError::from)?;
            if has_null {
                continue;
            }
            if self.new_keys[position + 1].contains(&prefix)
                || store.has_key(at, Some(position), &prefix)?
            {
                let text = index_key_text(schema, index, row);
                let error = SqlError::duplicate_key(&schema.name, &index.name, &text);
                return Err(duplicate(Some(position), &index.columns, error));
            }
            self.checked.push((position, prefix));
        }
        self.check_references(None, row, unknown, store)?;
        Ok(())
    }

    /// Checks the foreign keys that belong to `key`.
    fn check_references(
        &self,
        key: Option<Option<usize>>,
        row: &[Value],
        unknown: Option<usize>,
        store: &mut impl NewRowStore,
    ) -> Result<(), SqlError> {
        for reference in self.references.iter().filter(|other| other.key == key) {
            let fk = reference.fk;
            if unknown.is_some_and(|column| {
                fk.columns.contains(&column) || reference.own_columns.is_some()
            }) {
                continue;
            }
            let Some(tuple) = extract_fk_tuple(row, &fk.columns) else {
                continue;
            };
            let columns = &self.schema.columns;
            let is_new = reference.own_columns.as_ref().is_some_and(|own| {
                let wanted = fk_values::child_key(row, (columns, &fk.columns), (columns, own));
                // A key checked with the primary key is checked before the row itself is there.
                let is_itself =
                    key != Some(None) && extract_fk_tuple_key(row, own, columns) == wanted;
                is_itself || wanted.is_some_and(|wanted| reference.new_parents.contains(&wanted))
            });
            let parent_db = fk.ref_db.as_deref().unwrap_or(self.db);
            if !is_new && !store.has_parent(parent_db, fk, &tuple)? {
                return Err(fk.no_parent_error(self.db, self.schema));
            }
        }
        Ok(())
    }

    /// Counts the row that was just checked as one of those before the next.
    pub(super) fn add(&mut self, new: &NewRow<'_>) {
        let schema = self.schema;
        if let Some(raw_pk) = new.raw_pk.filter(|_| schema.has_pk()) {
            self.new_keys[0].insert(raw_pk.to_vec());
        }
        for (position, entry) in self.checked.drain(..) {
            self.new_keys[position + 1].insert(entry);
        }
        for reference in &mut self.references {
            let own = reference.own_columns.as_ref();
            let parent = own.and_then(|own| extract_fk_tuple_key(new.row, own, &schema.columns));
            reference.new_parents.extend(parent);
        }
    }

    /// Whether a row before has the primary key of `new`.
    pub(super) fn has_primary_key_of(&self, new: &NewRow<'_>) -> bool {
        new.raw_pk
            .is_some_and(|raw_pk| self.new_keys[0].contains(raw_pk))
    }
}

/// Checks the rows of a statement that inserts all of them or none. An error says how many rows
/// before its one have passed.
pub(super) fn check_all(
    schema: &TableSchema,
    db: &str,
    ctx: EvalCtx<'_>,
    staged: &[StagedInsertEntry],
    store: &mut impl NewRowStore,
) -> Result<(), (usize, SqlError)> {
    let mut checks = NewRowChecks::new(schema, db, ctx, store);
    for (at, entry) in staged.iter().enumerate() {
        (checks.check(at, &entry.new_row(), store)).map_err(|fault| (at, fault.into()))?;
        if at + 1 < staged.len() {
            checks.add(&entry.new_row());
        }
    }
    Ok(())
}

/// Checks a row against the table as it is now and makes its `AUTO_INCREMENT` value with `make`,
/// unless it is refused before. A row with a duplicate gets one if `needs_id`.
#[allow(clippy::too_many_arguments)]
pub(super) fn check_one(
    schema: &TableSchema,
    db: &str,
    layout_mode: TableLayoutMode,
    ctx: EvalCtx<'_>,
    mut make: impl FnMut(u128, u64, u64) -> Result<Block, Exhausted>,
    needs_id: bool,
    row_num: usize,
    entry: &mut StagedInsertEntry,
    store: &mut impl NewRowStore,
) -> Result<(), KeyFault> {
    loop {
        let mut checks = NewRowChecks::new(schema, db, ctx, store);
        let checked = checks.check(row_num - 1, &entry.new_row(), store);
        // The row is handed to the table, which finds these.
        let is_taken = match &checked {
            Err(KeyFault::Duplicate { .. }) => true,
            Err(KeyFault::Other(err)) => err.errno == 1452,
            Ok(()) => false,
        };
        let auto_inc = (schema.auto_increment_index())
            .filter(|_| entry.pending_auto_inc && (checked.is_ok() || (is_taken && needs_id)));
        let Some(auto_inc) = auto_inc else {
            return checked;
        };
        let id = auto_ids::make_id(ctx.config, &schema.columns[auto_inc], row_num, &mut make)?;
        materialize_pending_auto_inc_local(
            schema,
            layout_mode,
            auto_inc,
            id,
            row_num,
            &mut entry.row,
            &mut entry.auto_generated_id,
            &mut entry.raw_pk,
        )?;
        entry.pending_auto_inc = false;
        if is_taken {
            return checked;
        }
    }
}

pub(super) struct InMemoryNewRows<'a> {
    pub(super) tables: &'a BTreeMap<String, Table>,
    pub(super) storage_key: &'a str,
    pub(super) db: &'a str,
    pub(super) schema: &'a TableSchema,
    pub(super) eff_default: &'a str,
    pub(super) ctx: EvalCtx<'a>,
    pub(super) view: Option<&'a InMemoryViewCheckEnv<'a>>,
}

impl NewRowStore for InMemoryNewRows<'_> {
    fn check_view(&mut self, row: &[Value]) -> Result<(), SqlError> {
        let view = self.view;
        view.map_or(Ok(()), |view| {
            view.eval(self.tables, self.schema, row, self.ctx)
        })
    }

    fn has_key(&mut self, _: usize, key: Option<usize>, encoded: &[u8]) -> Result<bool, SqlError> {
        let table = self.tables.get(self.storage_key).expect("validated table");
        Ok(match key {
            None => table.contains_pk(encoded),
            Some(position) => table.unique_prefix_locator(position, encoded).is_some(),
        })
    }

    fn has_parent(
        &mut self,
        db: &str,
        fk: &ForeignKeyDef,
        tuple: &[Value],
    ) -> Result<bool, SqlError> {
        parent_has_tuple_in_memory(
            self.tables,
            db,
            &fk.ref_table,
            &fk.ref_columns,
            tuple,
            (&self.schema.columns, &fk.columns),
            self.eff_default,
        )
    }

    fn refers_to_itself(&mut self, fk: &ForeignKeyDef) -> bool {
        let (db, name) = (self.db, &self.schema.name);
        fk_targets_table_in_map(self.tables, db, fk, db, name, self.eff_default)
    }
}

pub(super) struct PersistentNewRows<'a> {
    pub(super) store: &'a mut PersistentStore,
    pub(super) overlay: &'a TxOverlay,
    pub(super) storage_key: &'a str,
    pub(super) db: &'a str,
    pub(super) schema: &'a TableSchema,
    pub(super) ctx: EvalCtx<'a>,
    pub(super) view: Option<&'a PersistentViewCheckEnv<'a>>,
}

impl NewRowStore for PersistentNewRows<'_> {
    fn check_view(&mut self, row: &[Value]) -> Result<(), SqlError> {
        match self.view {
            Some(view) => view.eval(self.store, self.overlay, self.schema, row, self.ctx),
            None => Ok(()),
        }
    }

    fn has_key(&mut self, _: usize, key: Option<usize>, encoded: &[u8]) -> Result<bool, SqlError> {
        let (overlay, table) = (Some(self.overlay), self.storage_key);
        match key {
            None => self.store.contains_key_in_tx(overlay, table, encoded),
            Some(position) => (self.store)
                .unique_prefix_locator_in_tx(overlay, table, position, encoded)
                .map(|found| found.is_some()),
        }
        .map_err(SqlError::from)
    }

    fn has_parent(
        &mut self,
        db: &str,
        fk: &ForeignKeyDef,
        tuple: &[Value],
    ) -> Result<bool, SqlError> {
        parent_has_tuple_persistent(
            self.store,
            Some(self.overlay),
            db,
            &fk.ref_table,
            &fk.ref_columns,
            tuple,
            (&self.schema.columns, &fk.columns),
        )
    }

    fn refers_to_itself(&mut self, fk: &ForeignKeyDef) -> bool {
        let (db, name) = (self.db, &self.schema.name);
        let default = self.overlay.staged_default_db.as_deref();
        let default = default.unwrap_or(DEFAULT_DATABASE);
        fk_targets_table_in_map(&self.overlay.staged_entries, db, fk, db, name, default)
    }
}

pub(super) struct ConcurrentNewRows<'a> {
    pub(super) cat: &'a mut Catalog,
    pub(super) sc: &'a SharedCatalog,
    pub(super) tx: &'a ConcurrentTx,
    pub(super) table_id: u32,
    pub(super) storage_key: &'a str,
    pub(super) db: &'a str,
    pub(super) schema: &'a TableSchema,
    pub(super) ctx: EvalCtx<'a>,
    pub(super) view: Option<&'a ConcurrentViewCheckEnv<'a>>,
    /// Whether the primary key of each new row exists, where that is known already.
    pub(super) pk_exists: Vec<bool>,
}

impl NewRowStore for ConcurrentNewRows<'_> {
    fn check_view(&mut self, row: &[Value]) -> Result<(), SqlError> {
        match self.view {
            Some(view) => view.eval_locked(self.cat, self.sc, self.tx, self.schema, row, self.ctx),
            None => Ok(()),
        }
    }

    fn has_key(
        &mut self,
        row: usize,
        key: Option<usize>,
        encoded: &[u8],
    ) -> Result<bool, SqlError> {
        let (tx, table_id, table) = (self.tx, self.table_id, self.storage_key);
        let excluded = HashSet::new();
        match key {
            None => match self.pk_exists.get(row) {
                Some(exists) => Ok(*exists),
                None => {
                    pk_exists_in_concurrent_tx(self.cat, tx, table_id, table, encoded, &excluded)
                }
            },
            Some(position) => unique_key_exists_in_concurrent_tx(
                self.cat,
                tx,
                table_id,
                table,
                self.schema,
                position,
                encoded,
                &excluded,
            ),
        }
    }

    fn has_parent(
        &mut self,
        db: &str,
        fk: &ForeignKeyDef,
        tuple: &[Value],
    ) -> Result<bool, SqlError> {
        let child = (&self.schema.columns[..], &fk.columns[..]);
        parent_has_tuple_concurrent(
            self.cat,
            self.tx,
            db,
            &fk.ref_table,
            &fk.ref_columns,
            tuple,
            child,
        )
    }

    fn refers_to_itself(&mut self, fk: &ForeignKeyDef) -> bool {
        let (db, name) = (self.db, &self.schema.name);
        fk_targets_table_in_catalog(self.cat, db, fk, db, name)
    }
}

/// What a transaction has to do next with a new row.
pub(super) enum Probe {
    /// Lock these parents and look again.
    LockParents(Vec<LockKey>),
    /// Make its `AUTO_INCREMENT` value and look again.
    MakeId,
    /// Make another value: somebody else has inserted a row with this one.
    ReplaceId(u64),
    Insert,
    Duplicate {
        key: Option<usize>,
        error: SqlError,
    },
    Refused(SqlError),
}

impl ConcurrentNewRows<'_> {
    pub(super) fn probe(&mut self, row_num: usize, new: &NewRow<'_>) -> Result<Probe, SqlError> {
        let mut checks = NewRowChecks::new(self.schema, self.db, self.ctx, self);
        let checked = checks.check(row_num - 1, new, self);
        let needs_parents = match &checked {
            Ok(()) => true,
            Err(KeyFault::Other(err)) => err.errno == 1452,
            Err(KeyFault::Duplicate { .. }) => false,
        };
        if needs_parents && !self.schema.foreign_keys.is_empty() {
            let parents = fk_reference_locks(
                self.cat,
                self.sc,
                self.tx,
                self.db,
                self.schema,
                &[new.row],
                self.ctx.config.foreign_key_checks,
            )?;
            if !parents.is_empty() {
                return Ok(Probe::LockParents(parents));
            }
        }
        Ok(match checked {
            // The row has its value when the table finds what is wrong with it.
            Ok(()) if new.pending_auto_inc => Probe::MakeId,
            Err(KeyFault::Duplicate { .. }) if new.pending_auto_inc => Probe::MakeId,
            Err(KeyFault::Other(err)) if new.pending_auto_inc && err.errno == 1452 => Probe::MakeId,
            Ok(()) => Probe::Insert,
            Err(KeyFault::Duplicate { key, error, .. }) => match self.id_of_others(key, new) {
                Some(id) => Probe::ReplaceId(id),
                None => Probe::Duplicate { key, error },
            },
            Err(KeyFault::Other(err)) => Probe::Refused(err),
        })
    }

    /// The `AUTO_INCREMENT` value of a new row whose primary key somebody else has taken since.
    pub(super) fn id_of_others(&self, key: Option<usize>, new: &NewRow<'_>) -> Option<u64> {
        let auto_inc = self.schema.auto_increment_index()?;
        if key.is_some() || !self.schema.pk_cols().contains(&auto_inc) {
            return None;
        }
        let own = (self.tx.write_buf).get_mutation(self.table_id, new.raw_pk?);
        // The last value has no other after it: the row is a duplicate.
        let last = max_auto_inc_for_col(&self.schema.columns[auto_inc]);
        new.auto_generated_id
            .filter(|id| *id < last && !matches!(own, Some(RowMutation::Upsert { .. })))
    }
}

/// Whether MySQL finds `err` before it writes any row.
pub(super) fn is_found_first(err: &SqlError) -> bool {
    err.errno == 1241
        || !matches!(
            err.category,
            ErrorCategory::Constraint | ErrorCategory::RangeOverflow | ErrorCategory::TypeError
        )
}

/// Checks that the names in a value of a new row exist.
pub(super) fn check_names(
    schema: &TableSchema,
    value: &Expr<'_>,
    ctx: EvalCtx<'_>,
    params: &[Value],
) -> Result<(), SqlError> {
    match value.kind {
        ExprKind::DefaultVal => Ok(()),
        _ => validate_single_table_expr(value, Some(schema), ctx, params, "field list"),
    }
}
