//! The names of foreign keys and checks, each unique in a database as in MySQL. A database of an
//! older version can hold the same name twice; only new names are looked at.

use std::borrow::Borrow;

use super::*;

fn foreign_keys(table: &TableSchema) -> impl Iterator<Item = &str> {
    table.foreign_keys.iter().map(|key| key.name.as_str())
}

fn checks(table: &TableSchema) -> impl Iterator<Item = &str> {
    table
        .check_constraints
        .iter()
        .map(|check| check.name.as_str())
}

/// The foreign keys of a `CREATE TABLE`, those without a name numbered from 1 as they are written.
pub(super) fn name_foreign_keys<'a>(
    table: &str,
    keys: &[ForeignKeyAst<'a>],
) -> Result<Vec<ForeignKeyAst<'a>>, SqlError> {
    let mut number = 0;
    let mut named = keys.to_vec();
    for key in named.iter_mut().filter(|key| key.name.is_none()) {
        number += 1;
        let name = format!("{table}_ibfk_{number}");
        let mut given = keys.iter().filter_map(|key| key.name.as_ref());
        if given.any(|other| other.name.eq_ignore_ascii_case(&name)) {
            return Err(SqlError::duplicate_foreign_key_name(&name));
        }
        key.name = Some(Ident {
            name: name.into(),
            quoted: true,
            span: key.span,
        });
    }
    Ok(named)
}

/// The first of the `new` names that `old` does not contain and `other` does.
fn taken<'n>(
    mut new: impl Iterator<Item = &'n str>,
    old: &[&str],
    other: &[&str],
) -> Option<&'n str> {
    let has = |names: &[&str], name: &str| names.iter().any(|n| n.eq_ignore_ascii_case(name));
    new.find(|name| has(other, name) && !has(old, name))
}

/// Refuses `table` when a constraint that it did not have `before` has the name of one of another
/// table in its database.
pub(super) fn check_constraint_names<K: AsRef<str>, S: Borrow<TableSchema>>(
    key: &str,
    table: &TableSchema,
    before: Option<&TableSchema>,
    tables: impl Iterator<Item = (K, S)>,
    eff_default: &str,
) -> Result<(), SqlError> {
    if table.foreign_keys.is_empty() && table.check_constraints.is_empty() {
        return Ok(());
    }
    let (database, _) = split_storage_table_key(key, eff_default);
    let old_keys: Vec<&str> = before.into_iter().flat_map(foreign_keys).collect();
    let old_checks: Vec<&str> = before.into_iter().flat_map(checks).collect();
    for (other_key, other) in tables {
        let (other_database, _) = split_storage_table_key(other_key.as_ref(), eff_default);
        if other_key.as_ref() == key || !other_database.eq_ignore_ascii_case(database) {
            continue;
        }
        let other: &TableSchema = other.borrow();
        let used: Vec<&str> = foreign_keys(other).collect();
        if let Some(name) = taken(foreign_keys(table), &old_keys, &used) {
            return Err(SqlError::duplicate_foreign_key_name(name));
        }
        let used: Vec<&str> = checks(other).collect();
        if let Some(name) = taken(checks(table), &old_checks, &used) {
            return Err(SqlError::duplicate_check_constraint(name, None));
        }
    }
    Ok(())
}

/// The same for the names that constraints get from new names of their tables.
pub(super) fn check_renamed_constraints(
    catalog: &Catalog,
    renames: &[(String, String)],
) -> Result<(), SqlError> {
    let eff_default = catalog.effective_default_db();
    let has_constraints = |key: &String| {
        catalog.get_schema(key).is_ok_and(|table| {
            !table.foreign_keys.is_empty() || !table.check_constraints.is_empty()
        })
    };
    if !renames.iter().any(|(old, _)| has_constraints(old)) {
        return Ok(());
    }
    let mut tables: BTreeMap<String, TableSchema> = catalog
        .table_names()
        .filter_map(|key| Some((key.to_owned(), catalog.get_schema(key).ok()?.clone())))
        .collect();
    for (old, new) in renames {
        let Some(before) = tables.remove(old) else {
            continue;
        };
        let mut table = before.clone();
        let (old_database, _) = split_storage_table_key(old, eff_default);
        let (database, name) = split_storage_table_key(new, eff_default);
        rename_table(&mut table, name);
        let stays = database.eq_ignore_ascii_case(old_database);
        let before = stays.then_some(&before);
        check_constraint_names(new, &table, before, tables.iter(), eff_default)?;
        tables.insert(new.clone(), table);
    }
    Ok(())
}
