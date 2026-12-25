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

/// Refuses a foreign key that does not say as many columns of the other table as it has.
pub(super) fn check_foreign_key_columns(key: &ForeignKeyAst<'_>) -> Result<(), SqlError> {
    if key.columns.len() == key.ref_columns.len() {
        return Ok(());
    }
    let name = key.name.as_ref().map(|name| name.name.as_ref());
    Err(SqlError::foreign_key_columns_mismatch(name, key.span))
}

/// The foreign keys of a `CREATE TABLE`, those without a name numbered from 1 as they are written.
pub(super) fn name_foreign_keys<'a>(
    table: &str,
    keys: &[ForeignKeyAst<'a>],
) -> Result<Vec<ForeignKeyAst<'a>>, SqlError> {
    for key in keys {
        check_foreign_key_columns(key)?;
    }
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

/// Checks the names of the constraints of a new table, and that it has what the foreign keys that
/// were made without it refer to.
pub(super) fn check_new_table<K: AsRef<str>, S: Borrow<TableSchema>, I: Iterator<Item = (K, S)>>(
    key: &str,
    table: &TableSchema,
    tables: impl Fn() -> I,
    eff_default: &str,
    config: &SessionConfig,
) -> Result<(), SqlError> {
    check_constraint_names(key, table, None, tables(), eff_default)?;
    let name = split_storage_table_key(key, eff_default);
    check_waiting(&waiting_for(name, tables(), eff_default), table, config)
}

/// The same for tables that get new names, and the names that constraints get from those.
pub(super) fn check_renamed_constraints(
    catalog: &Catalog,
    renames: &[(String, String)],
    config: &SessionConfig,
) -> Result<(), SqlError> {
    let eff_default = catalog.effective_default_db();
    let schemas = || {
        let names = catalog.table_names();
        names.filter_map(|key| Some((key, catalog.get_schema(key).ok()?)))
    };
    let is_concerned = |(key, table): (&str, &TableSchema)| {
        !table.foreign_keys.is_empty()
            || !table.check_constraints.is_empty() && renames.iter().any(|(old, _)| old == key)
    };
    if !schemas().any(is_concerned) {
        return Ok(());
    }
    let mut tables: BTreeMap<String, TableSchema> = schemas()
        .map(|(key, table)| (key.to_owned(), table.clone()))
        .collect();
    for (old, new) in renames {
        let Some(before) = tables.remove(old) else {
            continue;
        };
        let mut table = before.clone();
        let (old_database, old_name) = split_storage_table_key(old, eff_default);
        let (database, name) = split_storage_table_key(new, eff_default);
        rename_table(&mut table, name);
        let waiting = waiting_for((database, name), tables.iter(), eff_default);
        check_waiting(&waiting, &table, config)?;
        let stays = database.eq_ignore_ascii_case(old_database);
        let before = stays.then_some(&before);
        check_constraint_names(new, &table, before, tables.iter(), eff_default)?;
        for (child_key, child) in &mut tables {
            let (child_database, _) = split_storage_table_key(child_key, eff_default);
            for key in &mut child.foreign_keys {
                let parent = key.ref_db.as_deref().unwrap_or(child_database);
                if parent.eq_ignore_ascii_case(old_database)
                    && key.ref_table.eq_ignore_ascii_case(old_name)
                {
                    key.ref_db = Some(database.to_owned());
                    name.clone_into(&mut key.ref_table);
                }
            }
        }
        tables.insert(new.clone(), table);
    }
    Ok(())
}
