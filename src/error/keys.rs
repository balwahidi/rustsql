//! Errors about indexes and foreign keys.

use super::{ErrorCategory, Span, SqlError};

fn constraint(code: u16, state: &'static str, message: String, span: Option<Span>) -> SqlError {
    SqlError::new(ErrorCategory::Constraint, code, state, message, span)
}

impl SqlError {
    pub fn functional_primary_key(span: Span) -> Self {
        let message = "The primary key cannot be a functional index".to_owned();
        constraint(3756, "HY000", message, Some(span))
    }

    /// Also for the unique key that stands in for a primary key.
    pub fn invisible_primary_key() -> Self {
        let message = "A primary key index cannot be invisible".to_owned();
        constraint(3522, "HY000", message, None)
    }

    pub fn empty_key_part(column: &str, span: Span) -> Self {
        let message = format!("Key part '{column}' length cannot be 0");
        constraint(1391, "HY000", message, Some(span))
    }

    pub fn missing_key_column(column: &str, span: Span) -> Self {
        let message = format!("Key column '{column}' doesn't exist in table");
        constraint(1072, "42000", message, Some(span))
    }

    /// A key called `PRIMARY` that is not the primary key.
    pub fn wrong_index_name(name: &str, span: Span) -> Self {
        let message = format!("Incorrect index name '{name}'");
        constraint(1280, "42000", message, Some(span))
    }

    /// `ALTER INDEX` and `RENAME INDEX` of an index that is not there.
    pub fn no_such_key(index: &str, table: &str, span: Span) -> Self {
        let message = format!("Key '{index}' doesn't exist in table '{table}'");
        constraint(1176, "42000", message, Some(span))
    }

    /// A foreign key with more or fewer columns than it refers to.
    pub fn foreign_key_columns_mismatch(name: Option<&str>, span: Span) -> Self {
        let name = name.unwrap_or("foreign key without name");
        let message = format!(
            "Incorrect foreign key definition for '{name}': Key reference and table reference don't match"
        );
        constraint(1239, "42000", message, Some(span))
    }

    /// A column that a foreign key of this table, or of the other `table`, uses.
    pub fn cannot_drop_foreign_key_column(
        column: &str,
        key: &str,
        table: Option<&str>,
        span: Option<Span>,
    ) -> Self {
        let message =
            format!("Cannot drop column '{column}': needed in a foreign key constraint '{key}'");
        match table {
            None => constraint(1828, "HY000", message, span),
            Some(table) => constraint(1829, "HY000", format!("{message} of table '{table}'"), span),
        }
    }

    /// Other values in a column that a foreign key of this table, or of the other `table`, uses.
    pub fn cannot_change_foreign_key_column(column: &str, key: &str, table: Option<&str>) -> Self {
        let message =
            format!("Cannot change column '{column}': used in a foreign key constraint '{key}'");
        match table {
            None => constraint(1832, "HY000", message, None),
            Some(table) => constraint(1833, "HY000", format!("{message} of table '{table}'"), None),
        }
    }

    /// The referenced table lacks the column `column`.
    pub fn foreign_key_ref_column_missing(
        column: &str,
        key: &str,
        parent: &str,
        span: Option<Span>,
    ) -> Self {
        let message = format!(
            "Failed to add the foreign key constraint. Missing column '{column}' for constraint '{key}' in the referenced table '{parent}'"
        );
        constraint(3734, "HY000", message, span)
    }

    pub fn foreign_key_incompatible_types(
        child_column: &str,
        parent_column: &str,
        key: &str,
        span: Option<Span>,
    ) -> Self {
        let message = format!(
            "Referencing column '{child_column}' and referenced column '{parent_column}' in foreign key constraint '{key}' are incompatible."
        );
        constraint(3780, "HY000", message, span)
    }

    /// The referenced columns are no unique key.
    pub fn foreign_key_without_unique_key(key: &str, parent: &str, span: Option<Span>) -> Self {
        let message = format!(
            "Failed to add the foreign key constraint. Missing unique key for constraint '{key}' in the referenced table '{parent}'"
        );
        constraint(6125, "HY000", message, span)
    }

    /// The referenced columns start no key, where they may do that without being unique.
    pub fn foreign_key_without_key(key: &str, parent: &str, span: Option<Span>) -> Self {
        let message = format!(
            "Failed to add the foreign key constraint. Missing index for constraint '{key}' in the referenced table '{parent}'"
        );
        constraint(1822, "HY000", message, span)
    }

    /// `clause` would change a generated column.
    pub fn foreign_key_clause_on_generated_column(clause: &str, span: Option<Span>) -> Self {
        let message =
            format!("Cannot define foreign key with {clause} clause on a generated column.");
        constraint(3104, "HY000", message, span)
    }

    /// A referential action of `key` would change a column that the check `check` reads.
    pub fn foreign_key_column_in_check(
        column: &str,
        check: &str,
        key: &str,
        span: Option<Span>,
    ) -> Self {
        let message = format!(
            "Column '{column}' cannot be used in a check constraint '{check}': needed in a foreign key constraint '{key}' referential action."
        );
        constraint(3823, "HY000", message, span)
    }

    pub fn foreign_key_on_virtual_column(key: &str, column: &str, span: Option<Span>) -> Self {
        let message =
            format!("Foreign key '{key}' uses virtual column '{column}' which is not supported.");
        constraint(3733, "HY000", message, span)
    }
}
