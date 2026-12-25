//! The columns that a full-text index can have.

use super::*;

/// Fails if `column` can be in no full-text index.
pub(super) fn check_column(column: &ColumnDef, span: Span) -> Result<(), SqlError> {
    if column.is_virtual() {
        return Err(SqlError::generated_col_unsupported(
            "Fulltext index on virtual generated column",
            Some(span),
        ));
    }
    match column.col_type {
        ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text => Ok(()),
        ColumnType::Json => Err(SqlError::json_column_in_key(&column.name, Some(span))),
        _ => Err(SqlError::fulltext_bad_column(&column.name, Some(span))),
    }
}

/// The error for an expression of the type `inferred` in place of a column.
pub(super) fn no_expression(inferred: ColumnType, span: Span) -> SqlError {
    if inferred == ColumnType::Text {
        return SqlError::functional_index_on_blob(Some(span));
    }
    SqlError::new(
        ErrorCategory::Unsupported,
        3759,
        "HY000",
        "Fulltext functional index is not supported.",
        Some(span),
    )
}

/// Fails if `columns` do not all have the collation of the first one.
pub(super) fn check_collations<'c>(
    columns: impl IntoIterator<Item = &'c ColumnDef>,
) -> Result<(), SqlError> {
    let mut of_index = None;
    for column in columns {
        let (_, collation) = column.charset_and_collation();
        if *of_index.get_or_insert(collation) != collation {
            return Err(SqlError::fulltext_bad_column(&column.name, None));
        }
    }
    Ok(())
}

/// [`check_collations`] for the columns of `index`, which other kinds of index always pass.
pub(crate) fn check_index(schema: &TableSchema, index: &IndexDef) -> Result<(), SqlError> {
    if !index.is_fulltext() {
        return Ok(());
    }
    check_collations(index.columns.iter().map(|&column| &schema.columns[column]))
}
