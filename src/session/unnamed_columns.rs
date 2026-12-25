//! The `INVISIBLE` columns of an `INSERT ... VALUES` that names no columns.

use super::alter_plan::implicit_default;
use super::*;

/// The table with the defaults that such a statement uses. MySQL does not compute a
/// `DEFAULT (expr)` or `CURRENT_TIMESTAMP` for it, but leaves `NULL` in the column, or the zero
/// value of a `NOT NULL` column. There is no zero date and no zero JSON value here, so columns of
/// these types keep the default that is computed.
pub(super) fn with_defaults_of<'a>(
    schema: &'a TableSchema,
    stmt: &InsertStmt<'_>,
) -> Cow<'a, TableSchema> {
    let is_computed = |column: &ColumnDef| {
        column.is_invisible()
            && (column.default_expr().is_some() || column.default_current_timestamp)
    };
    let names_none = stmt.columns.is_empty()
        && matches!(&stmt.source, InsertSource::Values(rows) if rows.iter().any(|row| !row.is_empty()));
    if !names_none || !schema.columns.iter().any(is_computed) {
        return Cow::Borrowed(schema);
    }
    let mut schema = schema.clone();
    schema.column_defaults.resize(schema.columns.len(), None);
    for (column, default) in schema.columns.iter_mut().zip(&mut schema.column_defaults) {
        if !is_computed(column) {
            continue;
        }
        if column.not_null {
            match implicit_default(column) {
                Ok(zero) if column.col_type != ColumnType::Json => *default = Some(zero),
                _ => continue,
            }
        }
        column.default_current_timestamp = false;
        column.set_default_expr(None);
    }
    Cow::Owned(schema)
}
