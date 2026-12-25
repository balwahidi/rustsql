//! Which error a statement gives that breaks more than one rule. MySQL changes row by row, and
//! each row key by key, together with the foreign keys of that key.

use std::ops::RangeTo;

use super::*;

/// Why the unique keys refuse a change.
pub(super) enum KeyFault {
    Duplicate {
        /// Position among the rows of the statement.
        row: usize,
        /// Position in `TableSchema::indexes`, or `None` for the primary key.
        key: Option<usize>,
        error: SqlError,
    },
    Other(SqlError),
}

impl From<SqlError> for KeyFault {
    fn from(err: SqlError) -> Self {
        Self::Other(err)
    }
}

impl From<KeyFault> for SqlError {
    fn from(fault: KeyFault) -> Self {
        match fault {
            KeyFault::Duplicate { error, .. } | KeyFault::Other(error) => error,
        }
    }
}

impl KeyFault {
    /// The error that MySQL finds before this one, or else this one. `check` checks the foreign
    /// keys of a schema for the first rows.
    pub(super) fn or_earlier(
        self,
        schema: &TableSchema,
        mut check: impl FnMut(&TableSchema, RangeTo<usize>) -> Result<(), SqlError>,
    ) -> SqlError {
        let Self::Duplicate { row, key, error } = self else {
            return self.into();
        };
        if row > 0
            && let Err(earlier) = check(schema, ..row)
        {
            return earlier;
        }
        let mut checked_before = schema.clone();
        checked_before
            .foreign_keys
            .retain(|fk| key_of(schema, fk).is_some_and(|fk_key| fk_key <= key));
        check(&checked_before, ..row + 1).err().unwrap_or(error)
    }
}

/// The key that InnoDB checks a foreign key with, as in `KeyFault`. MySQL adds one at the end if
/// there is none.
pub(super) fn key_of(schema: &TableSchema, fk: &ForeignKeyDef) -> Option<Option<usize>> {
    if schema.pk_cols().starts_with(&fk.columns) {
        return Some(None);
    }
    (schema.indexes.iter())
        .position(|key| key.is_plain_col_index() && key.columns.starts_with(&fk.columns))
        .map(Some)
}
