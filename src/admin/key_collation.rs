//! The text of an expression in an index has the collation of the connection that made the index,
//! and `CREATE TABLE` does not show it. A dump sets the connection to it.

use crate::catalog::{IndexKeyPart, TableSchema};
use crate::collation::Collation;
use crate::error::SqlError;
use crate::exec::index_expr_type;

/// The collation that a connection must have for the indexes of a table to come out as they are, if
/// one of them depends on it. A table whose indexes need several gets the first.
pub(super) fn of_connection(schema: &TableSchema) -> Result<Option<Collation>, SqlError> {
    for part in schema.indexes.iter().flat_map(|index| &index.key_parts) {
        let IndexKeyPart::Expr {
            expr_sql,
            inferred_type,
            collation,
        } = part
        else {
            continue;
        };
        if !inferred_type.is_text_like() || *collation == Collation::Binary {
            continue;
        }
        let on = |connection| index_expr_type(schema, expr_sql, connection).map(|(_, found)| found);
        if on(Collation::Utf8mb4Bin)? != on(Collation::Utf8mb40900AiCi)? {
            return Ok(Some(*collation));
        }
    }
    Ok(None)
}
