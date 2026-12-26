//! What a foreign key asks of the tables at its two ends: a unique key of the columns that it
//! refers to, and an index that starts with its own columns.

use std::borrow::Borrow;

use super::*;

/// The name of the unique key of exactly `columns`.
fn unique_key<'s>(schema: &'s TableSchema, columns: &[usize]) -> Option<&'s str> {
    if schema.pk_cols() == columns {
        return Some("PRIMARY");
    }
    let is_it =
        |index: &&IndexDef| index.unique && index.is_plain_col_index() && index.columns == columns;
    let mut indexes = schema.indexes_as_listed().into_iter();
    indexes.find(is_it).map(|index| index.name.as_str())
}

/// The name of a key that starts with the whole `columns`.
fn leading_key<'s>(schema: &'s TableSchema, columns: &[usize]) -> Option<&'s str> {
    if schema.pk_cols().starts_with(columns) {
        return Some("PRIMARY");
    }
    let starts = |index: &&IndexDef| {
        let is_whole = |(part, column): (&IndexKeyPart, &usize)| matches!(part, IndexKeyPart::Column { col_idx, prefix_len: None } if col_idx == column);
        let descending = schema.index_extra(&index.name).map_or(0, |e| e.descending);
        !index.is_fulltext()
            && index.key_parts.len() >= columns.len()
            && index.key_parts.iter().zip(columns).all(is_whole)
            && descending.trailing_zeros() as usize >= columns.len()
    };
    let mut indexes = schema.indexes_as_listed().into_iter();
    indexes.find(starts).map(|index| index.name.as_str())
}

fn warn_of_non_unique_key(key: &str) {
    let message = format!(
        "Foreign key '{key}' refers to non-unique key or partial key. This is deprecated and will be removed in a future release."
    );
    crate::stmt_env::warn(6124, message);
}

fn positions<'c>(
    schema: &TableSchema,
    columns: impl IntoIterator<Item = &'c str>,
) -> Option<Vec<usize>> {
    let position = |name: &str| schema.find_column(name).map(|(position, _)| position);
    columns.into_iter().map(position).collect()
}

/// Refuses the foreign key `key` of a table with `columns` if `parent` does not have what it refers
/// to. Returns the referenced columns with the names that the parent gives them.
pub(super) fn check_parent(
    columns: &[ColumnDef],
    key: &ForeignKeyDef,
    parent: &TableSchema,
    config: &SessionConfig,
    span: Option<Span>,
) -> Result<Vec<String>, SqlError> {
    let mut referenced = Vec::with_capacity(key.columns.len());
    for name in &key.ref_columns {
        let Some((position, column)) = parent.find_column(name) else {
            return Err(SqlError::foreign_key_ref_column_missing(
                name,
                &key.name,
                &key.ref_table,
                span,
            ));
        };
        if column.is_virtual() {
            return Err(SqlError::foreign_key_on_virtual_column(
                &key.name,
                &column.name,
                span,
            ));
        }
        referenced.push(position);
    }
    for (&own, &other) in key.columns.iter().zip(&referenced) {
        let (own, other) = (&columns[own], &parent.columns[other]);
        if !fk_values::compatible(own, other) {
            return Err(SqlError::foreign_key_incompatible_types(
                &own.name,
                &other.name,
                &key.name,
                span,
            ));
        }
    }
    if unique_key(parent, &referenced).is_none() {
        if config.var_bool("restrict_fk_on_non_standard_key") {
            return Err(SqlError::foreign_key_without_unique_key(
                &key.name,
                &key.ref_table,
                span,
            ));
        }
        if leading_key(parent, &referenced).is_none() {
            return Err(SqlError::foreign_key_without_key(
                &key.name,
                &key.ref_table,
                span,
            ));
        }
        warn_of_non_unique_key(&key.name);
    }
    let name = |&position: &usize| parent.columns[position].name.clone();
    Ok(referenced.iter().map(name).collect())
}

/// Whether `key` of a table in `database` refers to `table`, a database and a name.
fn refers_to(key: &ForeignKeyDef, database: &str, table: (&str, &str)) -> bool {
    let parent = key.ref_db.as_deref().unwrap_or(database);
    parent.eq_ignore_ascii_case(table.0) && key.ref_table.eq_ignore_ascii_case(table.1)
}

/// A foreign key of another table that refers to a table that is not there yet.
pub(super) struct Waiting {
    columns: Vec<ColumnDef>,
    key: ForeignKeyDef,
}

/// The foreign keys among `tables` that refer to `table`, a database and a name.
pub(super) fn waiting_for<K: AsRef<str>, S: Borrow<TableSchema>>(
    table: (&str, &str),
    tables: impl Iterator<Item = (K, S)>,
    eff_default: &str,
) -> Vec<Waiting> {
    let mut waiting = Vec::new();
    for (storage_key, schema) in tables {
        let (database, _) = split_storage_table_key(storage_key.as_ref(), eff_default);
        let schema: &TableSchema = schema.borrow();
        for key in &schema.foreign_keys {
            if refers_to(key, database, table) {
                waiting.push(Waiting {
                    columns: schema.columns.clone(),
                    key: key.clone(),
                });
            }
        }
    }
    waiting
}

/// The foreign keys that refer to the name that `actions` give the table `storage_key`.
pub(super) fn waiting_for_new_name<K: AsRef<str>, S: Borrow<TableSchema>>(
    storage_key: &str,
    actions: &[AlterTableAction<'_>],
    tables: impl Iterator<Item = (K, S)>,
    eff_default: &str,
    ctx: EvalCtx<'_>,
) -> Vec<Waiting> {
    let new = actions.iter().rev().find_map(|action| match action {
        AlterTableAction::RenameTable(to) => Some(to),
        _ => None,
    });
    let Some((new, database)) = new.and_then(|new| Some((new, database_of(new, ctx).ok()?))) else {
        return Vec::new();
    };
    let (old_database, old_name) = split_storage_table_key(storage_key, eff_default);
    let name = new.table_name();
    if old_database.eq_ignore_ascii_case(database) && old_name.eq_ignore_ascii_case(name) {
        return Vec::new();
    }
    waiting_for((database, name), tables, eff_default)
}

/// Checks the foreign keys that `waiting` holds against `table`, which now has the name that they
/// refer to.
pub(super) fn check_waiting(
    waiting: &[Waiting],
    table: &TableSchema,
    config: &SessionConfig,
) -> Result<(), SqlError> {
    for Waiting { columns, key } in waiting {
        check_parent(columns, key, table, config, None)?;
    }
    Ok(())
}

fn is_unkeyable(column: &ColumnDef) -> bool {
    matches!(
        column.col_type,
        ColumnType::Text | ColumnType::Blob | ColumnType::Json
    )
}

/// A column that `MODIFY`, `CHANGE` or `RENAME COLUMN` changes.
struct ChangedColumn {
    position: usize,
    /// As far as a foreign key looks at it.
    after: ColumnDef,
    is_renamed: bool,
    /// MySQL takes the values for other ones.
    has_other_values: bool,
}

pub(super) struct ChangedColumns<'s> {
    schema: &'s TableSchema,
    columns: Vec<ChangedColumn>,
    dropped_keys: Vec<String>,
    copies: bool,
}

/// What `actions` change of the columns of `schema`, which MySQL `copies` for that or not.
pub(super) fn changed_columns<'s>(
    schema: &'s TableSchema,
    actions: &[AlterTableAction<'_>],
    copies: bool,
) -> ChangedColumns<'s> {
    let mut columns = Vec::new();
    let mut dropped_keys = Vec::new();
    for action in actions {
        let (old, name, new) = match action {
            AlterTableAction::ModifyColumn(new) => (&new.name, &new.name, Some(new)),
            AlterTableAction::ChangeColumn { old_name, new_col } => {
                (old_name, &new_col.name, Some(new_col))
            }
            AlterTableAction::RenameColumn { old_name, new_name } => (old_name, new_name, None),
            AlterTableAction::DropForeignKey(name) => {
                dropped_keys.push(name.name.to_string());
                continue;
            }
            _ => continue,
        };
        let Some((position, column)) = schema.find_column(&old.name) else {
            continue;
        };
        let mut after = column.clone();
        after.name = name.name.to_string();
        if let Some(new) = new {
            alter_copy::store_as(&mut after, new, schema);
        }
        columns.push(ChangedColumn {
            position,
            after,
            is_renamed: !name.name.eq_ignore_ascii_case(&column.name),
            // A `TEXT` has no length for its key, which is another error.
            has_other_values: new.is_some_and(|new| {
                !matches!(
                    new.col_type,
                    ColumnType::Text | ColumnType::Blob | ColumnType::Json
                ) && (alter_copy::changes_values(column, new, schema)
                    || (new.not_null || new.primary_key) && !column.not_null)
            }),
        });
    }
    ChangedColumns {
        schema,
        columns,
        dropped_keys,
        copies,
    }
}

impl ChangedColumns<'_> {
    fn at(&self, position: usize) -> Option<&ChangedColumn> {
        let mut columns = self.columns.iter();
        columns.find(|column| column.position == position)
    }

    fn is_dropped(&self, key: &ForeignKeyDef) -> bool {
        let mut dropped = self.dropped_keys.iter();
        dropped.any(|name| name.eq_ignore_ascii_case(&key.name))
    }

    fn after(&self, position: usize) -> &ColumnDef {
        match self.at(position) {
            Some(column) => &column.after,
            None => &self.schema.columns[position],
        }
    }

    /// Refuses what the foreign keys of the table `storage_key` and those to it do not allow.
    pub(super) fn check<K: AsRef<str>, S: Borrow<TableSchema>>(
        &self,
        storage_key: &str,
        tables: impl Iterator<Item = (K, S)> + Clone,
        eff_default: &str,
        config: &SessionConfig,
    ) -> Result<(), SqlError> {
        if self.columns.is_empty() {
            return Ok(());
        }
        let (database, name) = split_storage_table_key(storage_key, eff_default);
        let own_keys = || {
            let is_kept = |key: &&ForeignKeyDef| !self.is_dropped(key);
            self.schema.foreign_keys.iter().filter(is_kept)
        };
        for key in own_keys() {
            if !key.columns.iter().any(|&column| self.at(column).is_some()) {
                continue;
            }
            let is_self = refers_to(key, database, (database, name));
            let mut parents = tables.clone().filter(|(other, _)| {
                let (other_database, other) = split_storage_table_key(other.as_ref(), eff_default);
                refers_to(key, database, (other_database, other))
            });
            let parent = parents.next();
            for (&column, referenced) in key.columns.iter().zip(&key.ref_columns) {
                let own = self.after(column);
                let other = match &parent {
                    _ if is_self => {
                        let position = self.schema.find_column(referenced);
                        position.map(|(position, _)| self.after(position))
                    }
                    Some((_, parent)) => {
                        let parent: &TableSchema = parent.borrow();
                        parent.find_column(referenced).map(|(_, column)| column)
                    }
                    None => None,
                };
                Self::check_types(own, other, key, config)?;
            }
        }
        // The keys of other tables, and those of this one to itself.
        for (child_key, child) in tables {
            let (child_database, child_name) =
                split_storage_table_key(child_key.as_ref(), eff_default);
            let is_self = child_key.as_ref() == storage_key;
            let child: &TableSchema = child.borrow();
            for key in &child.foreign_keys {
                if !refers_to(key, child_database, (database, name))
                    || is_self && self.is_dropped(key)
                {
                    continue;
                }
                for (&column, referenced) in key.columns.iter().zip(&key.ref_columns) {
                    let position = self.schema.find_column(referenced);
                    let Some(changed) = position.and_then(|(position, _)| self.at(position)) else {
                        continue;
                    };
                    let own = match is_self {
                        true => self.after(column),
                        false => &child.columns[column],
                    };
                    Self::check_types(own, Some(&changed.after), key, config)?;
                    let child_name = format!("{child_database}.{child_name}");
                    self.check_values(changed, key, Some(&child_name), config)?;
                }
            }
        }
        for key in own_keys() {
            for changed in key.columns.iter().filter_map(|&column| self.at(column)) {
                self.check_values(changed, key, None, config)?;
            }
        }
        Ok(())
    }

    fn check_types(
        child: &ColumnDef,
        parent: Option<&ColumnDef>,
        key: &ForeignKeyDef,
        config: &SessionConfig,
    ) -> Result<(), SqlError> {
        match parent {
            // One that no key holds without a length is refused for that.
            Some(parent) if is_unkeyable(child) || is_unkeyable(parent) => Ok(()),
            // Without the checks MySQL lets a column take another collation.
            Some(parent) if !config.foreign_key_checks && fk_values::are_strings(child, parent) => {
                Ok(())
            }
            Some(parent) if !fk_values::compatible(child, parent) => {
                Err(SqlError::foreign_key_incompatible_types(
                    &child.name,
                    &parent.name,
                    &key.name,
                    None,
                ))
            }
            _ => Ok(()),
        }
    }

    /// Refuses a copy of the table that changes a column that a foreign key uses.
    fn check_values(
        &self,
        changed: &ChangedColumn,
        key: &ForeignKeyDef,
        child: Option<&str>,
        config: &SessionConfig,
    ) -> Result<(), SqlError> {
        if self.copies && changed.is_renamed {
            return Err(alter_copy::renames_foreign_key_column());
        }
        if self.copies && changed.has_other_values && config.foreign_key_checks {
            let column = &self.schema.columns[changed.position].name;
            return Err(SqlError::cannot_change_foreign_key_column(
                column, &key.name, child,
            ));
        }
        Ok(())
    }
}

/// The table that an `ALTER TABLE` changes, before and after it.
pub(super) struct Altered<'t> {
    pub storage_key: &'t str,
    pub before: &'t TableSchema,
    pub after: &'t TableSchema,
    pub actions: &'t [AlterTableAction<'t>],
}

impl Altered<'_> {
    /// Error 1553 for the index `was` if the foreign key needs one like it and none `is` left.
    fn check(was: Option<&str>, is: Option<&str>) -> Result<bool, SqlError> {
        match (was, is) {
            (Some(index), None) => Err(SqlError::cannot_drop_index_needed_by_fk(index, None)),
            (was, _) => Ok(was.is_some()),
        }
    }

    /// The name that a column had before.
    fn old_name<'n>(&'n self, new: &'n str) -> &'n str {
        let renamed = self.actions.iter().find_map(|action| {
            let (old, name) = match action {
                AlterTableAction::ChangeColumn { old_name, new_col } => (old_name, &new_col.name),
                AlterTableAction::RenameColumn { old_name, new_name } => (old_name, new_name),
                _ => return None,
            };
            name.name
                .eq_ignore_ascii_case(new)
                .then_some(old.name.as_ref())
        });
        renamed.unwrap_or(new)
    }

    /// Refuses a table without the keys that it needs once all actions have run.
    pub(super) fn check_keys<K: AsRef<str>, S: Borrow<TableSchema>>(
        &self,
        tables: impl Iterator<Item = (K, S)>,
        eff_default: &str,
        config: &SessionConfig,
    ) -> Result<(), SqlError> {
        if let Some(counter) = self.after.auto_increment_index()
            && !starts_key(self.after, counter)
        {
            return Err(alter_plan::wrong_auto_key(Span::new(0, 0, 1, 1)));
        }
        check_invisible_primary(self.after)?;
        self.check_needed_indexes(tables, eff_default, config)
    }

    /// Refuses to drop an index that a foreign key of this table or to it needs. A database of an
    /// older version can have foreign keys without such an index; those stay as they are.
    fn check_needed_indexes<K: AsRef<str>, S: Borrow<TableSchema>>(
        &self,
        tables: impl Iterator<Item = (K, S)>,
        eff_default: &str,
        config: &SessionConfig,
    ) -> Result<(), SqlError> {
        let (before, after) = (self.before, self.after);
        for key in &after.foreign_keys {
            if let Some((_, old)) = before.find_foreign_key(&key.name) {
                let was = leading_key(before, &old.columns);
                Self::check(was, leading_key(after, &key.columns))?;
            }
        }
        let (database, name) = split_storage_table_key(self.storage_key, eff_default);
        for (storage_key, child) in tables {
            let (child_database, _) = split_storage_table_key(storage_key.as_ref(), eff_default);
            let child: &TableSchema = child.borrow();
            for key in &child.foreign_keys {
                if !refers_to(key, child_database, (database, name)) {
                    continue;
                }
                let new = key.ref_columns.iter().map(String::as_str);
                let old = new.clone().map(|name| self.old_name(name));
                let (Some(old), Some(new)) = (positions(before, old), positions(after, new)) else {
                    continue;
                };
                let (was, is) = (unique_key(before, &old), unique_key(after, &new));
                if config.var_bool("restrict_fk_on_non_standard_key") {
                    if Self::check(was, is)? {
                        continue;
                    }
                } else if was.is_some() && is.is_none() && leading_key(after, &new).is_some() {
                    warn_of_non_unique_key(&key.name);
                }
                Self::check(leading_key(before, &old), leading_key(after, &new))?;
            }
        }
        Ok(())
    }
}
