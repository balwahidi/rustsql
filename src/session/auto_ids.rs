//! What happens when a table runs out of `AUTO_INCREMENT` values. MySQL's counter stops at the
//! last value of the column: the next statement gets that one again, which mostly is a duplicate.

use super::*;

/// The value that `wanted` stands for. Only the first one that a statement makes, or any with
/// `IGNORE`, may be the last value of the column again.
pub(super) fn usable_id(
    col: &ColumnDef,
    wanted: Option<u64>,
    repeats_last: bool,
) -> Result<u64, SqlError> {
    let last = max_auto_inc_for_col(col);
    match wanted.filter(|id| *id <= last) {
        Some(id) => Ok(id),
        None if repeats_last && col.col_type != ColumnType::BigIntUnsigned => Ok(last),
        None => Err(SqlError::auto_inc_read_failed(None)),
    }
}

/// The error of `REPLACE` for a row whose value for the key `index`, or the primary key, was made
/// by the server and exists already. Such a row replaces nothing.
pub(super) fn made_id_exists(
    schema: &TableSchema,
    index: Option<&IndexDef>,
    row: &[Value],
) -> SqlError {
    if schema.auto_increment_index().is_some_and(|column| {
        let col = &schema.columns[column];
        col.col_type == ColumnType::BigIntUnsigned
    }) {
        return SqlError::auto_inc_read_failed(None);
    }
    match index {
        None => SqlError::duplicate_primary_key(&schema.name, &primary_key_text(schema, row)),
        Some(index) => {
            let text = index_key_text(schema, index, row);
            SqlError::duplicate_key(&schema.name, &index.name, &text)
        }
    }
}
