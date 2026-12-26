//! The columns that a referential action must not change: those that a `CHECK` reads, and those
//! that a stored generated column is computed from. A database of an older version can have such
//! keys; they stay as they are.

use super::*;
use crate::exec::{check_constraint_references_column, expr_references_column};

/// Whether an action can give a column of the key a new value. `ON DELETE CASCADE` takes the
/// whole row.
fn changes_values(on_delete: OnDeleteAction, on_update: OnDeleteAction) -> bool {
    use OnDeleteAction::{Cascade, SetDefault, SetNull};
    matches!(on_update, Cascade | SetNull | SetDefault) || matches!(on_delete, SetNull | SetDefault)
}

/// Error 3823 if an action of `key` gives a new value to a column that `check` reads.
fn check_is_free(
    schema: &TableSchema,
    key: &ForeignKeyDef,
    check: &CheckConstraintDef,
    span: Option<Span>,
) -> Result<(), SqlError> {
    if !changes_values(key.on_delete, key.on_update) {
        return Ok(());
    }
    for &column in &key.columns {
        let name = &schema.columns[column].name;
        if check_constraint_references_column(&check.expr_sql, name) {
            return Err(SqlError::foreign_key_column_in_check(
                name,
                &check.name,
                &key.name,
                span,
            ));
        }
    }
    Ok(())
}

/// Refuses `key`, a new one of `schema`, if it changes a column that a check reads.
pub(super) fn new_key_over_checks(
    schema: &TableSchema,
    key: &ForeignKeyDef,
    span: Option<Span>,
) -> Result<(), SqlError> {
    let mut checks = schema.check_constraints.iter();
    checks.try_for_each(|check| check_is_free(schema, key, check, span))
}

/// Refuses `check`, a new one of `schema`, if a foreign key changes a column that it reads.
pub(crate) fn new_check_over_keys(
    schema: &TableSchema,
    check: &CheckConstraintDef,
) -> Result<(), SqlError> {
    let mut keys = schema.foreign_keys.iter();
    keys.try_for_each(|key| check_is_free(schema, key, check, None))
}

/// Error 3823 for a check and a foreign key that the same statement adds, before any row is read.
pub(super) fn added_together(actions: &[AlterTableAction<'_>]) -> Result<(), SqlError> {
    let keys = actions.iter().filter_map(|action| match action {
        AlterTableAction::AddForeignKey(key) if changes_values(key.on_delete, key.on_update) => {
            Some(key)
        }
        _ => None,
    });
    for key in keys {
        for column in &key.columns {
            for action in actions {
                if let AlterTableAction::AddCheck(check) = action
                    && expr_references_column(&check.expr, &column.name)
                    && let (Some(check), Some(name)) = (&check.name, &key.name)
                {
                    return Err(SqlError::foreign_key_column_in_check(
                        &column.name,
                        &check.name,
                        &name.name,
                        None,
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Whether an action of `key` changes a column that a stored generated column of `schema` is
/// computed from, directly or through other generated columns.
fn changes_stored_base(schema: &TableSchema, key: &ForeignKeyDef) -> bool {
    use OnDeleteAction::{Cascade, SetNull};
    if !matches!(key.on_update, Cascade | SetNull) && !matches!(key.on_delete, Cascade | SetNull) {
        return false;
    }
    let columns = &schema.columns;
    let mut unread: Vec<usize> = (0..columns.len())
        .filter(|&column| columns[column].is_stored())
        .collect();
    let mut seen = vec![false; columns.len()];
    while let Some(reader) = unread.pop() {
        let Some(generated) = &columns[reader].generated else {
            continue;
        };
        for (read, column) in columns.iter().enumerate() {
            if seen[read] || !check_constraint_references_column(&generated.expr_sql, &column.name)
            {
                continue;
            }
            if key.columns.contains(&read) {
                return true;
            }
            seen[read] = true;
            unread.push(read);
        }
    }
    false
}

/// MySQL has one error for a new table or a copy, and another for a key that it adds in place.
fn refused(copies: bool) -> SqlError {
    let (code, message) = match copies {
        true => (1215, "Cannot add foreign key constraint"),
        false => (
            3192,
            "Cannot add foreign key on the base column of stored column. ",
        ),
    };
    SqlError::new(ErrorCategory::Constraint, code, "HY000", message, None)
}

/// Refuses a new table, or `key` as a new one of `schema`, that changes the base of a stored
/// generated column.
pub(super) fn new_key_over_stored_bases<'k>(
    schema: &TableSchema,
    mut keys: impl Iterator<Item = &'k ForeignKeyDef>,
    copies: bool,
) -> Result<(), SqlError> {
    match keys.any(|key| changes_stored_base(schema, key)) {
        true => Err(refused(copies)),
        false => Ok(()),
    }
}

/// Refuses an `ALTER TABLE` that makes a column the base of a stored generated column although a
/// foreign key changes it.
pub(super) fn altered_stored_bases(
    before: &TableSchema,
    after: &TableSchema,
    copies: bool,
) -> Result<(), SqlError> {
    let same = |old: &ForeignKeyDef, new: &ForeignKeyDef| {
        old.name.eq_ignore_ascii_case(&new.name)
            || old.columns.len() == new.columns.len()
                && old.ref_table == new.ref_table
                && old.ref_columns == new.ref_columns
                && std::iter::zip(&old.columns, &new.columns).all(|(&was, &is)| {
                    before.columns[was]
                        .name
                        .eq_ignore_ascii_case(&after.columns[is].name)
                })
    };
    let is_new = |new: &&ForeignKeyDef| {
        let mut old = before.foreign_keys.iter();
        !old.any(|old| same(old, new) && changes_stored_base(before, old))
    };
    let new = after.foreign_keys.iter().filter(is_new);
    new_key_over_stored_bases(after, new, copies)
}
