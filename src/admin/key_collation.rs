//! The text of an expression in an index has the collation of the connection that made the index,
//! and `CREATE TABLE` does not show it. A dump sets the connection to it.

use std::fmt::Write;

use super::quote_ident;
use crate::catalog::{IndexDef, IndexKeyPart, TableSchema};
use crate::collation::Collation;
use crate::error::SqlError;
use crate::exec::index_expr_type;

/// The statements that make the table with its indexes. `CREATE TABLE` runs with the collation of
/// the first index that depends on it; indexes with other ones are added after it.
pub(super) fn create_table(
    schema: &TableSchema,
    next_auto_inc: Option<u64>,
) -> Result<String, SqlError> {
    let mut created = schema.clone();
    created.indexes.clear();
    let mut collation = None;
    let mut others = Vec::new();
    for index in &schema.indexes {
        match of_connection(schema, index)? {
            Some(needed) if *collation.get_or_insert(needed) != needed => {
                others.push((needed, index));
            }
            _ => created.indexes.push(index.clone()),
        }
    }
    let mut out = String::new();
    let create = created.render_create_table_ddl_with_auto_inc(next_auto_inc);
    put(&mut out, collation, &create);
    for (collation, index) in others {
        let (table, index) = (quote_ident(&schema.name), schema.index_ddl(index));
        put(
            &mut out,
            Some(collation),
            &format!("ALTER TABLE {table} ADD {index}"),
        );
    }
    Ok(out)
}

fn put(out: &mut String, collation: Option<Collation>, statement: &str) {
    let Some(collation) = collation else {
        let _ = writeln!(out, "{statement};");
        return;
    };
    let _ = writeln!(
        out,
        "SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION;\n\
         SET COLLATION_CONNECTION={};\n\
         {statement};\n\
         SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION;",
        collation.name()
    );
}

/// The collation that a connection must have for the index to come out as it is, if it depends on
/// it.
fn of_connection(schema: &TableSchema, index: &IndexDef) -> Result<Option<Collation>, SqlError> {
    for part in &index.key_parts {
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
