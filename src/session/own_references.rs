//! Foreign keys of a table on itself. MySQL changes row by row and checks each row against the
//! table as it is at that moment, so the order of the rows decides.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

pub(super) type Key = Vec<FkTupleKey>;

struct OwnKey<'a> {
    fk: &'a ForeignKeyDef,
    parent_cols: Vec<usize>,
}

impl OwnKey<'_> {
    fn child(&self, schema: &TableSchema, row: &[Value]) -> Option<Key> {
        let child = (&schema.columns[..], &self.fk.columns[..]);
        fk_values::child_key(row, child, (&schema.columns, &self.parent_cols))
    }

    fn parent(&self, schema: &TableSchema, row: &[Value]) -> Option<Key> {
        extract_fk_tuple_key(row, &self.parent_cols, &schema.columns)
    }

    /// Whether the row changes as a parent. Another spelling of the same key counts.
    fn changes_parent(&self, old: &[Value], new: &[Value]) -> bool {
        extract_fk_tuple(old, &self.parent_cols) != extract_fk_tuple(new, &self.parent_cols)
    }
}

/// The foreign keys of `schema` for which `is_own` says that they refer to the table itself.
fn own_keys<'a>(
    schema: &'a TableSchema,
    is_own: impl Fn(&ForeignKeyDef) -> bool,
) -> Vec<OwnKey<'a>> {
    (schema.foreign_keys.iter())
        .filter(|fk| is_own(fk))
        .filter_map(|fk| {
            let parent_cols = resolve_fk_ref_indices(schema, &fk.ref_columns)?;
            Some(OwnKey { fk, parent_cols })
        })
        .collect()
}

/// Checks that every new row has its parents, of which some may be new rows before it.
/// `has_parent` looks into the tables as they were before the statement.
pub(super) fn check_new_references(
    schema: &TableSchema,
    db: &str,
    rows: &[StagedInsertRow],
    is_own: impl Fn(&ForeignKeyDef) -> bool,
    mut has_parent: impl FnMut(&str, &ForeignKeyDef, &[Value]) -> Result<bool, SqlError>,
) -> Result<(), SqlError> {
    let own_cols: Vec<Option<Vec<usize>>> = (schema.foreign_keys.iter())
        .map(|fk| {
            is_own(fk)
                .then(|| resolve_fk_ref_indices(schema, &fk.ref_columns))
                .flatten()
        })
        .collect();
    let mut new_parents = vec![BTreeSet::new(); own_cols.len()];
    for (_, row) in rows {
        for ((fk, own_cols), new_parents) in
            (schema.foreign_keys.iter().zip(&own_cols)).zip(&mut new_parents)
        {
            // A key checked with the primary key is checked before the row itself is there.
            let is_checked_first = schema.pk_cols().starts_with(&fk.columns);
            let add_row = |new_parents: &mut BTreeSet<Key>| {
                let own = own_cols.as_ref();
                new_parents
                    .extend(own.and_then(|cols| extract_fk_tuple_key(row, cols, &schema.columns)));
            };
            if !is_checked_first {
                add_row(new_parents);
            }
            if let Some(tuple) = extract_fk_tuple(row, &fk.columns) {
                let is_new = own_cols.as_ref().is_some_and(|parents| {
                    let child = (&schema.columns[..], &fk.columns[..]);
                    fk_values::child_key(row, child, (&schema.columns, parents))
                        .is_some_and(|key| new_parents.contains(&key))
                });
                let parent_db = fk.ref_db.as_deref().unwrap_or(db);
                if !is_new && !has_parent(parent_db, fk, &tuple)? {
                    return Err(fk.no_parent_error(db, schema));
                }
            }
            if is_checked_first {
                add_row(new_parents);
            }
        }
    }
    Ok(())
}

/// Checks the changed `(old, new)` rows of a table among each other. An update never cascades to
/// the table it changes, so every key on itself restricts.
pub(super) fn check_own_updates<'r>(
    schema: &TableSchema,
    db: &str,
    is_own: impl Fn(&ForeignKeyDef) -> bool,
    changes: impl Iterator<Item = (&'r [Value], &'r [Value])> + Clone,
) -> Result<(), SqlError> {
    struct State<'a> {
        key: OwnKey<'a>,
        /// How many of the rows refer to a parent, and have it as their own key, at the moment.
        references: BTreeMap<Key, usize>,
        present: BTreeMap<Key, usize>,
        /// The parents that the statement makes.
        made: BTreeSet<Key>,
    }
    fn swap(counts: &mut BTreeMap<Key, usize>, old: Option<Key>, new: Option<Key>) {
        if let Some(count) = old.and_then(|key| counts.get_mut(&key)) {
            *count = count.saturating_sub(1);
        }
        if let Some(key) = new {
            *counts.entry(key).or_default() += 1;
        }
    }

    let mut states = Vec::new();
    for key in own_keys(schema, is_own) {
        if !(changes.clone()).any(|(old, new)| key.changes_parent(old, new)) {
            continue;
        }
        let mut state = State {
            key,
            references: BTreeMap::new(),
            present: BTreeMap::new(),
            made: BTreeSet::new(),
        };
        for (old, new) in changes.clone() {
            swap(&mut state.references, None, state.key.child(schema, old));
            swap(&mut state.present, None, state.key.parent(schema, old));
            state.made.extend(state.key.parent(schema, new));
        }
        states.push(state);
    }
    if states.is_empty() {
        return Ok(());
    }
    for (old, new) in changes {
        for state in &mut states {
            let key = &state.key;
            let (old_parent, new_parent) = (key.parent(schema, old), key.parent(schema, new));
            if key.changes_parent(old, new) {
                let is_referenced = (old_parent.as_ref())
                    .is_some_and(|key| state.references.get(key).is_some_and(|count| *count > 0));
                if is_referenced {
                    return Err(key.fk.has_children_error(db, schema));
                }
                swap(&mut state.present, old_parent, new_parent);
            }
            let (old_child, new_child) = (key.child(schema, old), key.child(schema, new));
            if old_child != new_child {
                let comes_later = new_child.as_ref().is_some_and(|key| {
                    state.made.contains(key)
                        && state.present.get(key).is_none_or(|count| *count == 0)
                });
                if comes_later {
                    return Err(key.fk.no_parent_error(db, schema));
                }
                swap(&mut state.references, old_child, new_child);
            }
        }
    }
    Ok(())
}

/// Checks that none of the `rows` that a `DELETE` matched goes before one that refers to it. A row
/// that refers to itself cannot be deleted at all.
pub(super) fn check_own_deletes(
    schema: &TableSchema,
    db: &str,
    is_own: impl Fn(&ForeignKeyDef) -> bool,
    rows: &[KeyedRow],
) -> Result<(), SqlError> {
    let mut restricting = own_keys(schema, is_own);
    restricting.retain(|key| {
        !matches!(
            key.fk.on_delete,
            OnDeleteAction::SetNull | OnDeleteAction::Cascade
        )
    });
    let last_references: Vec<BTreeMap<Key, usize>> = (restricting.iter())
        .map(|key| {
            (rows.iter().enumerate())
                .filter_map(|(at, (_, row))| Some((key.child(schema, row)?, at)))
                .collect()
        })
        .collect();
    for (at, (_, row)) in rows.iter().enumerate() {
        for (key, last_reference) in restricting.iter().zip(&last_references) {
            let last = (key.parent(schema, row)).and_then(|parent| last_reference.get(&parent));
            if last.is_some_and(|last| *last >= at) {
                return Err(key.fk.has_children_error(db, schema));
            }
        }
    }
    Ok(())
}
