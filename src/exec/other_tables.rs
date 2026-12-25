//! Tables that a statement reads from a second store: the temporary tables of the session beside
//! those of the server or, for a statement that changes a temporary table, the other way round.
//!
//! The session names the second store with [`enter`] while a statement runs. A bound table of that
//! store has a storage key that starts with [`ELSEWHERE`]. The methods of [`QueryStore`] pass a
//! call about such a table on; code that works on a store's own trees asks [`key_elsewhere`]
//! first.

use std::cell::RefCell;
use std::rc::Rc;

use super::*;
use crate::storage::KeyedRow;

/// No key of a table starts like this, because the name of a database is not empty.
const ELSEWHERE: &str = "\0\u{1}";

/// The second store of a statement.
pub(crate) trait OtherTables {
    /// Calls `f` once with the store.
    fn read(
        &self,
        f: &mut dyn FnMut(&mut QueryStore<'_>) -> Result<(), SqlError>,
    ) -> Result<(), SqlError>;

    /// The temporary tables, if that is what they are. They hide tables and views of the first
    /// store that have the same name, and views do not see them.
    fn temporary(&self) -> Option<&dyn TemporaryTables>;

    /// `INFORMATION_SCHEMA`, if the statement reads it and the first store does not know it.
    fn info_schema(&self) -> Option<BTreeMap<String, Table>>;
}

pub(crate) trait TemporaryTables {
    /// Changes rows of the table `key`: all of them, or none if `f` fails.
    fn change(
        &self,
        key: &str,
        f: &mut dyn FnMut(&mut Table) -> Result<(), SqlError>,
    ) -> Result<(), SqlError>;
}

thread_local! {
    static OTHER: RefCell<Option<Rc<dyn OtherTables>>> = const { RefCell::new(None) };
}

/// Restores the previous second store of the thread when dropped.
pub(crate) struct OtherGuard(Option<Rc<dyn OtherTables>>);

impl Drop for OtherGuard {
    fn drop(&mut self) {
        let before = self.0.take();
        OTHER.with_borrow_mut(|other| *other = before);
    }
}

/// Lets the statements of this thread read `other` until the guard is dropped.
#[must_use]
pub(crate) fn enter(other: Option<Rc<dyn OtherTables>>) -> OtherGuard {
    OtherGuard(OTHER.with_borrow_mut(|current| std::mem::replace(current, other)))
}

fn other_tables() -> Option<Rc<dyn OtherTables>> {
    OTHER.with_borrow(Clone::clone)
}

pub(crate) fn info_schema_elsewhere() -> Option<BTreeMap<String, Table>> {
    other_tables()?.info_schema()
}

/// The key of a table in the second store, if that is where it is.
#[inline]
pub(crate) fn key_elsewhere(name: &str) -> Option<&str> {
    name.strip_prefix(ELSEWHERE)
}

/// Whether `table` is a temporary table for a statement outside a view.
pub(crate) fn is_temporary(table: &TableRef<'_>, session_db: Option<&str>) -> bool {
    let TableSource::Named { schema, name } = &table.source else {
        return false;
    };
    let schema = schema.as_ref().map(|s| s.name.as_ref()).or(session_db);
    schema.is_some_and(|db| names_temporary(db, &name.name))
}

pub(crate) fn names_temporary(db: &str, table: &str) -> bool {
    let Some(other) = other_tables().filter(|other| other.temporary().is_some()) else {
        return false;
    };
    let mut found = false;
    let read = other.read(&mut |store| {
        found = store.own_table(db, table).is_some();
        Ok(())
    });
    read.is_ok() && found
}

/// The columns of a table that is in the second store.
pub(crate) fn columns_elsewhere(db: &str, table: &str) -> Option<Vec<String>> {
    let mut columns = None;
    let _paused = read_log::pause();
    let read = other_tables()?.read(&mut |store| {
        let found = store.own_table(db, table);
        columns = found.map(|table| {
            let columns = table.info.schema.columns.iter();
            columns.map(|column| column.name.clone()).collect()
        });
        Ok(())
    });
    read.ok()?;
    columns
}

/// Changes the temporary table with the bound name `name`.
pub(crate) fn change_temporary(
    name: &str,
    f: &mut dyn FnMut(&mut Table) -> Result<(), SqlError>,
) -> Result<(), SqlError> {
    let other = other_tables();
    let temporary = other.as_ref().and_then(|other| other.temporary());
    match (temporary, key_elsewhere(name)) {
        (Some(tables), Some(key)) => tables.change(key, f),
        _ => Err(SqlError::unknown_table(name, None)),
    }
}

/// A table that a statement names.
pub(super) struct FoundTable {
    pub(super) db: String,
    pub(super) key: String,
    pub(super) info: TablePlanInfo,
}

impl QueryStore<'_> {
    /// Runs `f` on the store that has the table `name`, or returns `None` if this one does.
    #[inline]
    pub(super) fn elsewhere<T>(
        &self,
        name: &str,
        f: impl FnMut(&mut QueryStore<'_>, &str) -> Result<T, SqlError>,
    ) -> Option<Result<T, SqlError>> {
        let key = key_elsewhere(name)?;
        Some(read_elsewhere(key, f))
    }

    fn own_table(&self, db: &str, table: &str) -> Option<FoundTable> {
        let db = self.resolve_database_name(db)?;
        let key = self.resolve_table_key(&db, table)?;
        let info = self.get_table_info(&key)?;
        Some(FoundTable { db, key, info })
    }

    /// The columns and keys of a table of this store, unless tables elsewhere come into question.
    pub(super) fn own_schema(&self, db: &str, table: &str) -> Option<&TableSchema> {
        if other_tables().is_some() {
            return None;
        }
        let key = self.resolve_table_key(&self.resolve_database_name(db)?, table)?;
        match self {
            Self::Persistent { store, overlay, .. } => {
                Some(&store.get_entry_in_tx(*overlay, &key)?.schema)
            }
            Self::InMemory { tables, .. } => Some(&tables.get(&key)?.schema),
        }
    }

    fn has_own_table(&self, db: &str, table: &str) -> bool {
        self.resolve_database_name(db)
            .is_some_and(|db| self.resolve_table_key(&db, table).is_some())
    }

    /// Whether [`find_table`](Self::find_table) finds something, without copying its columns.
    pub(super) fn has_table(&self, db: &str, table: &str, in_view: bool) -> bool {
        if other_tables().is_none() {
            self.has_own_table(db, table)
        } else {
            self.find_table(db, table, in_view).is_some()
        }
    }

    /// Finds the table `db.table`. The body of a view does not see temporary tables.
    pub(super) fn find_table(&self, db: &str, table: &str, in_view: bool) -> Option<FoundTable> {
        let Some(other) = other_tables() else {
            return self.own_table(db, table);
        };
        let in_other = || {
            let mut found = None;
            other
                .read(&mut |store| {
                    found = store.own_table(db, table);
                    Ok(())
                })
                .ok()?;
            let mut found = found?;
            found.key.insert_str(0, ELSEWHERE);
            Some(found)
        };
        match (other.temporary().is_some(), in_view) {
            (true, true) => self.own_table(db, table),
            (true, false) => in_other().or_else(|| self.own_table(db, table)),
            (false, true) => in_other(),
            (false, false) => self.own_table(db, table).or_else(in_other),
        }
    }

    fn own_view(&self, db: &str, name: &str) -> Option<(String, ViewDef)> {
        let db = self.resolve_database_name(db)?;
        let view = self.get_view_in_db(&db, name)?;
        Some((db, view))
    }

    /// The view `db.name` and the database that it is in.
    pub(super) fn find_view(&self, db: &str, name: &str) -> Option<(String, ViewDef)> {
        match other_tables() {
            Some(other) if other.temporary().is_none() => {
                let mut found = None;
                other
                    .read(&mut |store| {
                        found = store.own_view(db, name);
                        Ok(())
                    })
                    .ok()?;
                found
            }
            _ => self.own_view(db, name),
        }
    }

    /// Whether rows of the table differ from what its trees hold, for the statement that reads it.
    pub(super) fn has_changes(&self, name: &str) -> Result<bool, SqlError> {
        if let Some(changed) = self.elsewhere(name, |store, key| store.has_changes(key)) {
            return changed;
        }
        Ok(self
            .snapshot_change_flags(name)?
            .is_some_and(|(_, has_local, has_history, _)| has_local || has_history))
    }

    /// The rows of a temporary table with the keys that [`change_temporary`] knows them by, or
    /// `None` for any other table.
    pub(super) fn temporary_rows(&self, name: &str) -> Option<Vec<KeyedRow>> {
        self.elsewhere(name, |store, key| match store {
            QueryStore::InMemory { tables, .. } => tables
                .get(key)
                .map(Table::scan_all_keyed)
                .ok_or_else(|| SqlError::unknown_table(key, None)),
            QueryStore::Persistent { .. } => Err(SqlError::unknown_table(key, None)),
        })?
        .ok()
    }
}

fn read_elsewhere<T>(
    key: &str,
    mut f: impl FnMut(&mut QueryStore<'_>, &str) -> Result<T, SqlError>,
) -> Result<T, SqlError> {
    let mut result = Err(SqlError::unknown_table(key, None));
    if let Some(other) = other_tables() {
        // Nobody else sees the rows of a temporary table: they need no locks.
        let _paused = read_log::pause();
        other.read(&mut |store| {
            result = f(store, key);
            Ok(())
        })?;
    }
    result
}
