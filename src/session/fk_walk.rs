//! Deletes rows and follows their foreign keys as InnoDB does: one row at a time, and for each row
//! its foreign keys one after the other, each child with all that follows from it before the next
//! one. A key that restricts is checked at that moment, against what is still there. So the order
//! of the rows and of the keys decides between an error and success, and which rows a statement
//! counts. The tables are not changed here: the changes are kept on top of them until the end.

use std::collections::{BTreeMap, BTreeSet};

use super::join_deletes::Reading;
use super::own_references::Key;
use super::*;

/// As in InnoDB, the 15th level of rows that a cascade reaches is one too many.
const TOO_DEEP: usize = 15;

/// A table as the walk sees it.
pub(super) struct FkTable<'a> {
    pub(super) key: &'a str,
    pub(super) db: &'a str,
    pub(super) schema: &'a TableSchema,
    pub(super) layout: TableLayoutMode,
}

/// Where the walk takes the rows of the tables from, each named by its storage key.
pub(super) trait FkRows {
    /// The rows of the table as they are before the statement.
    fn rows(&mut self, table: &str) -> Result<Vec<KeyedRow>, SqlError>;

    /// Whether to wait for the transaction that is changing the rows `keys` of that table, rather
    /// than to fail because they restrict.
    fn waits_for(&mut self, _table: &str, _keys: &[Vec<u8>]) -> bool {
        false
    }
}

/// Which of the rows given to [`plan_deletes`] are deleted, and in which order.
#[derive(Clone, Copy)]
pub(super) enum Order<'r> {
    /// All of them as given.
    AsGiven,
    /// As given until the statement has deleted this many itself: the ones that the keys have
    /// taken do not count to its `LIMIT`.
    Limited(usize),
    /// Those of a statement of several tables, as its join reads them.
    Joined(&'r Reading<'r>),
    /// As given, those that still share a unique key with the row `REPLACE` puts in: the keys
    /// may have set it to `NULL` since the row was found.
    Replaced(&'r [Value]),
}

/// Deletes `seeds`, the rows of each table, and everything that follows from that.
pub(super) fn plan_deletes<'a>(
    tables: Vec<FkTable<'a>>,
    refers: impl Fn(usize, &ForeignKeyDef, usize) -> bool,
    source: &mut dyn FkRows,
    seeds: Vec<(String, Vec<KeyedRow>)>,
    order: Order<'_>,
    ctx: EvalCtx<'a>,
) -> Result<DeleteFkPlan, Stop> {
    let mut walk = FkWalk::new(tables, refers, source, ctx);
    let mut plan = DeleteFkPlan::default();
    let followed = (seeds.iter()).any(|(key, rows)| {
        !rows.is_empty() && walk.position(key).is_some_and(|at| walk.is_parent(at))
    });
    // Where no key refers to any of the rows, they are all there is to it, unless one of the
    // tables refers to another: then a row may be there twice.
    if !followed {
        for (key, rows) in seeds {
            if rows.is_empty() {
                continue;
            }
            let of_table: &mut Vec<KeyedRow> = plan.deletes.entry(key).or_default();
            let mut seen: HashSet<Vec<u8>> = of_table.iter().map(|(k, _)| k.clone()).collect();
            of_table.extend(rows.into_iter().filter(|(k, _)| seen.insert(k.clone())));
        }
        return Ok(plan);
    }
    if let Order::Joined(reading) = order {
        let count: usize = seeds.iter().map(|(_, rows)| rows.len()).sum();
        plan.cascaded_matches = count as u64 - reading.walk(&mut walk, &seeds)?;
        walk.finish(&mut plan)?;
        return Ok(plan);
    }
    let mut seen: HashSet<(usize, Vec<u8>)> = HashSet::new();
    let mut left = match order {
        Order::Limited(limit) => limit,
        _ => usize::MAX,
    };
    for (key, rows) in seeds {
        let Some(table) = walk.position(&key) else {
            plan.deletes.entry(key).or_default().extend(rows);
            continue;
        };
        for (row_key, row) in rows {
            if !seen.insert((table, row_key.clone())) {
                continue;
            }
            let moved = match (order, walk.change(table, &row_key)) {
                (Order::Replaced(with), Some(Change { new: Some(new), .. })) => {
                    !shares_a_unique_key(walk.tables[table].schema, new, with)?
                }
                _ => false,
            };
            if left > 0 && !moved && walk.delete(table, &row_key, &row)? {
                left -= 1;
            } else {
                plan.cascaded_matches += 1;
            }
        }
    }
    walk.finish(&mut plan)?;
    Ok(plan)
}

pub(super) enum Stop {
    Error(SqlError),
    /// See [`FkRows::waits_for`].
    Wait,
}

impl Stop {
    /// For the sources that never wait.
    pub(super) fn into_error(self) -> SqlError {
        match self {
            Stop::Error(error) => error,
            Stop::Wait => unreachable!("these rows have no one to wait for"),
        }
    }
}

impl From<SqlError> for Stop {
    fn from(error: SqlError) -> Self {
        Stop::Error(error)
    }
}

fn shares_a_unique_key(schema: &TableSchema, a: &[Value], b: &[Value]) -> Result<bool, SqlError> {
    for index in schema.indexes.iter().filter(|index| index.unique) {
        let (of_a, null) = encode_index_prefix_for_def(schema, index, a).map_err(SqlError::from)?;
        let (of_b, _) = encode_index_prefix_for_def(schema, index, b).map_err(SqlError::from)?;
        if !null && of_a == of_b {
            return Ok(true);
        }
    }
    // The primary key stays as it is.
    let key = |row| encode_raw_pk(schema, row).map_err(SqlError::from);
    Ok(schema.has_pk() && key(a)? == key(b)?)
}

/// What has become of a row.
pub(super) struct Change {
    pub(super) old: Vec<Value>,
    /// `None` once it is deleted.
    pub(super) new: Option<Vec<Value>>,
}

struct Edge<'a> {
    parent: usize,
    child: usize,
    fk: &'a ForeignKeyDef,
    parent_cols: Vec<usize>,
    /// The index of the child that InnoDB reads for the key, if it has more columns than the key:
    /// then the children of a row are in its order, and in that of their primary key otherwise.
    child_order: Option<usize>,
}

/// The children of a foreign key by what they refer to, as `(place in the index, row key)`.
type Children = BTreeMap<Key, BTreeSet<(Vec<u8>, Vec<u8>)>>;

pub(super) struct FkWalk<'a, 's> {
    tables: Vec<FkTable<'a>>,
    source: &'s mut dyn FkRows,
    /// In the order in which InnoDB follows the keys of one parent.
    edges: Vec<Edge<'a>>,
    of_parent: Vec<Vec<usize>>,
    of_child: Vec<Vec<usize>>,
    changes: Vec<BTreeMap<Vec<u8>, Change>>,
    /// Rows of the tables that are children, once they are needed.
    stored: Vec<Option<BTreeMap<Vec<u8>, Vec<Value>>>>,
    children: Vec<Option<Children>>,
    /// The edges whose children have been looked for.
    looked: Vec<bool>,
    ctx: EvalCtx<'a>,
}

/// The place of an index among the indexes of its table as InnoDB has them: the primary key, then
/// the unique ones without `NULL`, the other unique ones and the rest, each as they were made.
fn index_rank(schema: &TableSchema, position: usize) -> (bool, bool, usize) {
    let index = &schema.indexes[position];
    let nullable = (index.columns.iter()).any(|&column| !schema.columns[column].not_null);
    (!index.unique, nullable, position)
}

/// The index that InnoDB takes for the columns `columns`: `None` for the primary key, which is also
/// the answer if there is none.
fn index_for(schema: &TableSchema, columns: &[usize]) -> Option<usize> {
    if schema.pk_cols().starts_with(columns) {
        return None;
    }
    (0..schema.indexes.len())
        .filter(|&at| schema.indexes[at].columns.starts_with(columns))
        .min_by_key(|&at| index_rank(schema, at))
}

impl<'a, 's> FkWalk<'a, 's> {
    /// `refers(child, fk, parent)` tells whether `fk` of the table `child` is on the table
    /// `parent`, both as positions in `tables`. Without `foreign_keys` nothing follows.
    pub(super) fn new(
        tables: Vec<FkTable<'a>>,
        refers: impl Fn(usize, &ForeignKeyDef, usize) -> bool,
        source: &'s mut dyn FkRows,
        ctx: EvalCtx<'a>,
    ) -> Self {
        let mut edges: Vec<Edge<'a>> = Vec::new();
        if ctx.config.foreign_key_checks {
            for (child, table) in tables.iter().enumerate() {
                let schema: &'a TableSchema = table.schema;
                for fk in &schema.foreign_keys {
                    for (parent, above) in tables.iter().enumerate() {
                        if !above.schema.name.eq_ignore_ascii_case(&fk.ref_table)
                            || !refers(child, fk, parent)
                        {
                            continue;
                        }
                        let Some(parent_cols) =
                            resolve_fk_ref_indices(above.schema, &fk.ref_columns)
                        else {
                            continue;
                        };
                        let child_order = index_for(schema, &fk.columns)
                            .filter(|&at| schema.indexes[at].columns.len() > fk.columns.len());
                        edges.push(Edge {
                            parent,
                            child,
                            fk,
                            parent_cols,
                            child_order,
                        });
                    }
                }
            }
        }
        // By the index of the parent that the key refers to, then by the name of the constraint.
        edges.sort_by_cached_key(|edge| {
            let parent = tables[edge.parent].schema;
            let index = index_for(parent, &edge.parent_cols).map(|at| index_rank(parent, at));
            let name = format!("{}/{}", tables[edge.child].db, edge.fk.name);
            (edge.parent, index, name)
        });
        let mut of_parent = vec![Vec::new(); tables.len()];
        let mut of_child = vec![Vec::new(); tables.len()];
        for (at, edge) in edges.iter().enumerate() {
            of_parent[edge.parent].push(at);
            of_child[edge.child].push(at);
        }
        let changes = tables.iter().map(|_| BTreeMap::new()).collect();
        let stored = tables.iter().map(|_| None).collect();
        let children = edges.iter().map(|_| None).collect();
        let looked = vec![false; edges.len()];
        Self {
            tables,
            source,
            edges,
            of_parent,
            of_child,
            changes,
            stored,
            children,
            looked,
            ctx,
        }
    }

    pub(super) fn position(&self, key: &str) -> Option<usize> {
        self.tables.iter().position(|table| table.key == key)
    }

    /// Whether a foreign key refers to the table.
    pub(super) fn is_parent(&self, table: usize) -> bool {
        !self.of_parent[table].is_empty()
    }

    /// What has become of the row, if anything.
    pub(super) fn change(&self, table: usize, key: &[u8]) -> Option<&Change> {
        self.changes[table].get(key)
    }

    /// The statement deletes the row. `false` if it is gone already. `row` is the row as it was
    /// before the statement.
    pub(super) fn delete(&mut self, table: usize, key: &[u8], row: &[Value]) -> Result<bool, Stop> {
        self.delete_at(table, key, row, 0)
    }

    fn delete_at(
        &mut self,
        table: usize,
        key: &[u8],
        row: &[Value],
        level: usize,
    ) -> Result<bool, Stop> {
        let current = match self.changes[table].get_mut(key) {
            Some(change) => match change.new.take() {
                Some(current) => current,
                None => return Ok(false),
            },
            None => {
                let old = row.to_vec();
                self.changes[table].insert(key.to_vec(), Change { old, new: None });
                row.to_vec()
            }
        };
        for at in 0..self.of_parent[table].len() {
            let edge = self.of_parent[table][at];
            let Edge { child, fk, .. } = self.edges[edge];
            let Some(value) = self.referred(edge, &current) else {
                continue;
            };
            let mut found = self.children_of(edge, &value)?;
            match fk.on_delete {
                OnDeleteAction::Restrict
                | OnDeleteAction::NoAction
                | OnDeleteAction::SetDefault => {
                    // A row that refers to itself is in its own way.
                    if child == table && self.reference(edge, &current).as_ref() == Some(&value) {
                        found.push(key.to_vec());
                    }
                    self.refuse(child, fk, &found)?;
                }
                OnDeleteAction::Cascade => {
                    for child_key in found {
                        // A row before may have taken this one with it, or changed it.
                        let Some(row) = self.current_child(edge, &child_key, &value) else {
                            continue;
                        };
                        if level + 1 >= TOO_DEEP {
                            return Err(SqlError::fk_depth_exceeded().into());
                        }
                        self.delete_at(child, &child_key, &row, level + 1)?;
                    }
                }
                OnDeleteAction::SetNull => {
                    for child_key in found {
                        let Some(row) = self.current_child(edge, &child_key, &value) else {
                            continue;
                        };
                        if level + 1 >= TOO_DEEP {
                            return Err(SqlError::fk_depth_exceeded().into());
                        }
                        let next = self.with_nulls(child, fk, &row)?;
                        self.update_at(child, &child_key, row, next, level + 1, &mut Vec::new())?;
                    }
                }
            }
        }
        Ok(true)
    }

    fn with_nulls(
        &self,
        table: usize,
        fk: &ForeignKeyDef,
        row: &[Value],
    ) -> Result<Vec<Value>, SqlError> {
        let mut next = row.to_vec();
        for &column in &fk.columns {
            let definition = &self.tables[table].schema.columns[column];
            if definition.not_null {
                return Err(SqlError::cannot_be_null(&definition.name));
            }
            next[column] = Value::Null;
        }
        Ok(next)
    }

    /// Changes the row from `old` to `next` and follows the keys that refer to what changes.
    /// `updated` are the tables whose rows are being updated above this one.
    fn update_at(
        &mut self,
        table: usize,
        key: &[u8],
        old: Vec<Value>,
        mut next: Vec<Value>,
        level: usize,
        updated: &mut Vec<usize>,
    ) -> Result<(), Stop> {
        if next == old {
            return Ok(());
        }
        let schema = self.tables[table].schema;
        if schema.has_generated_column() {
            compute_generated_columns(schema, &old, &mut next, self.ctx.config)?;
        }
        (self.changes[table].entry(key.to_vec()))
            .or_insert_with(|| Change {
                old: old.clone(),
                new: None,
            })
            .new = Some(next.clone());
        self.index_row(table, key, &next)?;
        updated.push(table);
        for at in 0..self.of_parent[table].len() {
            let edge = self.of_parent[table][at];
            let Edge {
                child,
                fk,
                ref parent_cols,
                ..
            } = self.edges[edge];
            if parent_cols
                .iter()
                .all(|&column| old[column] == next[column])
            {
                continue;
            }
            let Some(value) = self.referred(edge, &old) else {
                continue;
            };
            // What a child holds that refers to the new values.
            let new_values = fk_values::child_terms(
                parent_cols.iter().map(|&c| next[c].clone()).collect(),
                (&schema.columns, parent_cols),
                (&self.tables[child].schema.columns, &fk.columns),
            );
            let found = self.children_of(edge, &value)?;
            // An update does not cascade to a table that it changes already.
            let action = match updated.contains(&child) {
                true => OnDeleteAction::Restrict,
                false => fk.on_update,
            };
            match action {
                OnDeleteAction::Restrict
                | OnDeleteAction::NoAction
                | OnDeleteAction::SetDefault => self.refuse(child, fk, &found)?,
                OnDeleteAction::Cascade | OnDeleteAction::SetNull => {
                    for child_key in found {
                        let Some(row) = self.current_child(edge, &child_key, &value) else {
                            continue;
                        };
                        if level + 1 >= TOO_DEEP {
                            return Err(SqlError::fk_depth_exceeded().into());
                        }
                        let child_row = if action == OnDeleteAction::SetNull {
                            self.with_nulls(child, fk, &row)?
                        } else {
                            let mut child_row = row.clone();
                            let columns = &self.tables[child].schema.columns;
                            for (&column, value) in fk.columns.iter().zip(&new_values) {
                                child_row[column] = coerce_fk_cascade_value(
                                    value,
                                    &columns[column],
                                    self.ctx.config.strict_mode,
                                )?;
                            }
                            child_row
                        };
                        self.update_at(child, &child_key, row, child_row, level + 1, updated)?;
                    }
                }
            }
        }
        updated.pop();
        Ok(())
    }

    fn refuse(&mut self, child: usize, fk: &ForeignKeyDef, found: &[Vec<u8>]) -> Result<(), Stop> {
        if found.is_empty() {
            return Ok(());
        }
        if self.source.waits_for(self.tables[child].key, found) {
            return Err(Stop::Wait);
        }
        let table = &self.tables[child];
        Err(fk.has_children_error(table.db, table.schema).into())
    }

    /// The key by which the children of the parent row are found: what they hold if their bytes
    /// are those of the row.
    fn referred(&self, edge: usize, row: &[Value]) -> Option<Key> {
        let Edge {
            parent,
            child,
            fk,
            ref parent_cols,
            ..
        } = self.edges[edge];
        let parents = (
            &self.tables[parent].schema.columns[..],
            parent_cols.as_slice(),
        );
        let children = (&self.tables[child].schema.columns[..], &fk.columns[..]);
        let tuple = fk_values::child_terms(extract_fk_tuple(row, parent_cols)?, parents, children);
        Some(fk_values::key_of(&tuple, parents))
    }

    /// The same key of a child row.
    fn reference(&self, edge: usize, row: &[Value]) -> Option<Key> {
        let Edge {
            parent,
            fk,
            ref parent_cols,
            ..
        } = self.edges[edge];
        let tuple = extract_fk_tuple(row, &fk.columns)?;
        let parents = &self.tables[parent].schema.columns;
        Some(fk_values::key_of(&tuple, (parents, parent_cols)))
    }

    /// The row as it is now, if it is still there and refers to `value` through `edge`.
    fn current_child(&self, edge: usize, key: &[u8], value: &Key) -> Option<Vec<Value>> {
        let child = self.edges[edge].child;
        let row = match self.changes[child].get(key) {
            Some(change) => change.new.as_ref()?,
            None => self.stored[child].as_ref()?.get(key)?,
        };
        (self.reference(edge, row).as_ref() == Some(value)).then(|| row.clone())
    }

    /// The rows that refer to `value` through `edge`, in the order in which InnoDB reads them.
    fn children_of(&mut self, edge: usize, value: &Key) -> Result<Vec<Vec<u8>>, SqlError> {
        if self.children[edge].is_none() {
            let child = self.edges[edge].child;
            if self.stored[child].is_none() {
                let rows = self.source.rows(self.tables[child].key)?;
                self.stored[child] = Some(rows.into_iter().collect());
            }
            // One look for the children of one row is not worth an index of them all.
            let is_first = !std::mem::replace(&mut self.looked[edge], true);
            let changed = &self.changes[child];
            let mut children = Children::new();
            for (key, row) in self.stored[child].iter().flatten() {
                let row = match changed.get(key) {
                    Some(change) => change.new.as_ref(),
                    None => Some(row),
                };
                if let Some(row) = row
                    && let Some((of, place)) =
                        self.place_of_child(edge, row, is_first.then_some(value))?
                {
                    children.entry(of).or_default().insert((place, key.clone()));
                }
            }
            if is_first {
                let found = children.into_values().flatten();
                return Ok(found.map(|(_, key)| key).collect());
            }
            self.children[edge] = Some(children);
        }
        let found = self.children[edge].as_ref().and_then(|of| of.get(value));
        Ok((found.into_iter().flatten())
            .filter(|(_, key)| self.current_child(edge, key, value).is_some())
            .map(|(_, key)| key.clone())
            .collect())
    }

    fn index_row(&mut self, table: usize, key: &[u8], row: &[Value]) -> Result<(), SqlError> {
        for at in 0..self.of_child[table].len() {
            let edge = self.of_child[table][at];
            if self.children[edge].is_some() {
                self.index_child(edge, key, row)?;
            }
        }
        Ok(())
    }

    fn index_child(&mut self, edge: usize, key: &[u8], row: &[Value]) -> Result<(), SqlError> {
        if let Some((value, place)) = self.place_of_child(edge, row, None)?
            && let Some(children) = &mut self.children[edge]
        {
            children
                .entry(value)
                .or_default()
                .insert((place, key.to_vec()));
        }
        Ok(())
    }

    /// What the row refers to through `edge` and its place among those that do so. `None` for a
    /// row that refers to nothing, or not to `only`.
    fn place_of_child(
        &self,
        edge: usize,
        row: &[Value],
        only: Option<&Key>,
    ) -> Result<Option<(Key, Vec<u8>)>, SqlError> {
        let Edge {
            child, child_order, ..
        } = self.edges[edge];
        let schema = self.tables[child].schema;
        let Some(value) = self.reference(edge, row) else {
            return Ok(None);
        };
        if only.is_some_and(|only| *only != value) {
            return Ok(None);
        }
        let mut place = match child_order {
            Some(at) => {
                encode_index_prefix_for_def(schema, &schema.indexes[at], row)
                    .map_err(SqlError::from)?
                    .0
            }
            None => Vec::new(),
        };
        // Such a table keeps its rows by row id, InnoDB by the primary key.
        if self.tables[child].layout == TableLayoutMode::RowId && schema.has_pk() {
            place.extend(
                encode_raw_pk(schema, row)
                    .map_err(SqlError::from)?
                    .unwrap_or_default(),
            );
        }
        Ok(Some((value, place)))
    }

    /// Adds to `plan` the rows that are deleted and those that are changed. The changed ones have
    /// passed the checks of their table.
    fn finish(mut self, plan: &mut DeleteFkPlan) -> Result<(), SqlError> {
        for (table, changes) in std::mem::take(&mut self.changes).into_iter().enumerate() {
            let &FkTable {
                key: table_key,
                schema,
                layout,
                ..
            } = &self.tables[table];
            let mut deleted = Vec::new();
            let mut updates = Vec::new();
            let mut gone = HashSet::new();
            let mut changed = HashSet::new();
            let mut new_rows = Vec::new();
            for (key, change) in changes {
                let Some(new_row) = change.new else {
                    gone.insert(key.clone());
                    deleted.push((key, change.old));
                    continue;
                };
                if new_row == change.old {
                    continue;
                }
                eval_check_constraints(schema, &new_row, self.ctx, None)?;
                let old_raw_pk = encode_raw_pk(schema, &change.old).map_err(SqlError::from)?;
                let new_raw_pk = encode_raw_pk(schema, &new_row).map_err(SqlError::from)?;
                if old_raw_pk != new_raw_pk {
                    return Err(SqlError::generated_col_unsupported(
                        "FOREIGN KEY ON DELETE SET NULL modifying PRIMARY KEY",
                        None,
                    ));
                }
                changed.insert(key.clone());
                new_rows.push(new_row.clone());
                updates.push(PreparedUpdate {
                    old_primary_key: key,
                    old_raw_pk,
                    new_raw_pk,
                    old_row: change.old,
                    new_row,
                    changed: true,
                });
            }
            if !updates.is_empty() {
                let existing: Vec<KeyedRow> = match self.stored[table].take() {
                    Some(rows) => rows.into_iter().collect(),
                    None => self.source.rows(table_key)?,
                };
                validate_set_null_unique_and_keys(
                    layout,
                    schema,
                    &existing,
                    Some(&gone),
                    &changed,
                    &new_rows,
                )?;
                plan.set_null_updates.insert(table_key.to_owned(), updates);
            }
            if !deleted.is_empty() {
                plan.deletes
                    .entry(table_key.to_owned())
                    .or_default()
                    .extend(deleted);
            }
        }
        Ok(())
    }
}
