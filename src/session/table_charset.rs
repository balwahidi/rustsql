//! The character set that a new table takes from its database, and a new column from its table.

use std::borrow::Cow;

use crate::ast::{ColumnDefAst, CreateTableStmt};
use crate::catalog::{ColumnDef, NamedCollation, TableSchema};
use crate::collation::Collation;

/// The statement with the character set of the database `utf8mb3`, `ascii` or `latin1`, unless it
/// names one itself.
pub(super) fn with_database_charset<'s, 'a>(
    stmt: &'s CreateTableStmt<'a>,
    database: NamedCollation,
) -> Cow<'s, CreateTableStmt<'a>> {
    let named_by_database = stmt.default_collation.is_none() && database.legacy.is_some();
    let is_legacy = match named_by_database {
        true => !stmt.is_utf8mb4,
        false => stmt.legacy_collation.is_some(),
    };
    let differs = |column: &ColumnDefAst<'_>| {
        is_legacy && column.is_utf8mb4 && column.col_type.is_text_like()
    };
    if !named_by_database && !stmt.columns.iter().any(differs) {
        return Cow::Borrowed(stmt);
    }
    let mut stmt = stmt.clone();
    for column in stmt.columns.iter_mut().filter(|column| differs(column)) {
        column.collation = Some(Collation::Utf8mb4Bin);
    }
    if named_by_database && is_legacy {
        stmt.default_collation = Some(database.compares);
        stmt.legacy_collation = database.legacy;
    } else if named_by_database {
        stmt.default_collation = Some(Collation::Utf8mb4Bin);
    }
    Cow::Owned(stmt)
}

/// A text column that names no character set of its own takes the table's.
pub(super) fn inherit_charset(column: &mut ColumnDef, ast: &ColumnDefAst<'_>, table: &TableSchema) {
    if ast.collation.is_none()
        && column.col_type.is_text_like()
        && let Some(legacy) = table.extra.as_ref().and_then(|e| e.charset)
    {
        if ast.is_utf8mb4 {
            column.collation = Collation::Utf8mb4Bin;
        } else {
            column.set_legacy_collation(Some(legacy));
        }
    }
}
