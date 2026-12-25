//! What a dump has that an import refuses. Older versions told some texts apart that are equal, and
//! allowed longer keys and full-text indexes of several collations; the rows are still there, and only
//! a copy of them has to be put right by hand.

use std::collections::HashMap;

use super::quote_ident;
use crate::catalog::{ColumnDef, IndexDef, IndexKeyPart, TableSchema, format_sql_literal};
use crate::error::SqlError;
use crate::session::{check_fulltext_index, is_key_too_long};
use crate::storage::format::StorageError;
use crate::storage::{TableLayoutMode, build_secondary_index_key_for_def, encode_raw_pk};
use crate::types::Value;

/// So many rows of a key are named, and the others counted.
const MOST_NAMED: usize = 100;
/// So many characters of a value are shown.
const MOST_CHARS: usize = 200;

/// Warnings about the primary key and the indexes of the table `name`, whose `rows` are in the order
/// of the dump.
pub(super) fn warnings(
    name: &str,
    schema: &TableSchema,
    rows: &[Vec<Value>],
) -> Result<Vec<String>, SqlError> {
    let mut found = Vec::new();
    // Without the marks that give equal rows keys of their own.
    let mut plain = schema.clone();
    plain.set_repeated_rows(Vec::new());
    let compares_text = |col: &ColumnDef| col.col_type.is_text_like() && !col.collation.is_binary();

    if !schema.pk_cols().is_empty() {
        if is_key_too_long(schema, None) {
            found.push(too_long(name, "the primary key", rows.len()));
        }
        // No other keys were ever taken for different ones.
        if (schema.pk_cols().iter()).any(|&c| compares_text(&schema.columns[c])) {
            let key = |row: &[Value]| encode_raw_pk(&plain, row);
            let shown = |row: &[Value]| values(schema, schema.pk_cols(), row);
            refused(name, "the primary key", rows, key, shown, &mut found)?;
        }
    }
    for index in &schema.indexes {
        if check_fulltext_index(schema, index).is_err() {
            found.push(format!(
                "table {name}: the columns of index {} have several collations, so an import refuses \
                 it with error 1283",
                quote_ident(&index.name)
            ));
        }
    }
    for index in schema.indexes.iter().filter(|index| !index.is_fulltext()) {
        let what = format!("index {}", quote_ident(&index.name));
        if is_key_too_long(schema, Some(index)) {
            found.push(too_long(name, &what, rows.len()));
        }
        let may_repeat = index.has_expr_part()
            || (index.columns.iter()).any(|&c| compares_text(&schema.columns[c]));
        if index.unique && may_repeat {
            let key = |row: &[Value]| {
                let layout = TableLayoutMode::RowId;
                let (_, key, has_null) =
                    build_secondary_index_key_for_def(layout, &plain, index, row, Some(0))?;
                Ok((!has_null).then_some(key))
            };
            let shown = |row: &[Value]| values(schema, &shown_columns(schema, index), row);
            refused(name, &what, rows, key, shown, &mut found)?;
        }
    }
    Ok(found)
}

fn too_long(name: &str, what: &str, rows: usize) -> String {
    format!(
        "table {name}: {what} can be longer than 3072 bytes, so an import refuses it with error 1071 \
         ({rows} rows)"
    )
}

/// Finds the rows whose key is like that of a row before, or too long.
fn refused(
    name: &str,
    what: &str,
    rows: &[Vec<Value>],
    key: impl Fn(&[Value]) -> Result<Option<Vec<u8>>, StorageError>,
    shown: impl Fn(&[Value]) -> String,
    found: &mut Vec<String>,
) -> Result<(), SqlError> {
    let mut seen: HashMap<Vec<u8>, usize> = HashMap::with_capacity(rows.len());
    let mut count = 0;
    for (at, row) in rows.iter().enumerate() {
        let problem = match key(row) {
            Ok(None) => continue,
            Ok(Some(key)) => match seen.get(&key) {
                Some(&first) => format!(
                    "the row with {} is equal in {what} to the one with {}, so an import refuses it \
                     with error 1062",
                    shown(row),
                    shown(&rows[first])
                ),
                None => {
                    seen.insert(key, at);
                    continue;
                }
            },
            Err(StorageError::KeyTooLarge { .. }) => format!(
                "the row with {} is too long for {what}, so an import refuses it",
                shown(row)
            ),
            Err(err) => return Err(err.into()),
        };
        count += 1;
        if count <= MOST_NAMED {
            found.push(format!("table {name}: {problem}"));
        }
    }
    if count > MOST_NAMED {
        let more = count - MOST_NAMED;
        found.push(format!(
            "table {name}: {more} more rows that an import refuses because of {what}"
        ));
    }
    Ok(())
}

/// The primary key, to find the row by, and the columns of the index.
fn shown_columns(schema: &TableSchema, index: &IndexDef) -> Vec<usize> {
    let mut columns = schema.pk_cols().to_vec();
    if index.has_expr_part() && columns.is_empty() {
        columns.extend(0..schema.columns.len());
    }
    for part in &index.key_parts {
        if let IndexKeyPart::Column { col_idx, .. } = part
            && !columns.contains(col_idx)
        {
            columns.push(*col_idx);
        }
    }
    columns
}

fn values(schema: &TableSchema, columns: &[usize], row: &[Value]) -> String {
    let shown: Vec<String> = columns
        .iter()
        .map(|&col| {
            let mut value = format_sql_literal(&row[col]);
            if let Some((end, _)) = value.char_indices().nth(MOST_CHARS) {
                value.truncate(end);
                value.push_str("...");
            }
            format!("{} = {value}", quote_ident(&schema.columns[col].name))
        })
        .collect();
    shown.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Session;

    fn table(ddl: &str) -> TableSchema {
        let mut session = Session::new();
        session.execute_one(ddl).expect(ddl);
        session.catalog().get_schema("t").expect("t").clone()
    }

    fn row(id: i32, text: &str) -> Vec<Value> {
        vec![Value::Int(id), Value::Text(text.into())]
    }

    #[test]
    fn rows_that_an_import_refuses_are_named() {
        let schema = table(
            "CREATE TABLE t (id INT, w VARCHAR(9) COLLATE utf8mb4_0900_ai_ci, PRIMARY KEY (w), \
             UNIQUE KEY u (id, w))",
        );
        let rows = [row(1, "a"), row(1, "Á"), row(2, "b"), row(3, "A")];
        let found = warnings("`t`", &schema, &rows).unwrap();
        assert_eq!(
            found,
            [
                "table `t`: the row with `w` = 'Á' is equal in the primary key to the one with \
                 `w` = 'a', so an import refuses it with error 1062",
                "table `t`: the row with `w` = 'A' is equal in the primary key to the one with \
                 `w` = 'a', so an import refuses it with error 1062",
                "table `t`: the row with `w` = 'Á', `id` = 1 is equal in index `u` to the one with \
                 `w` = 'a', `id` = 1, so an import refuses it with error 1062",
            ]
        );
        let many: Vec<_> = (0..150).map(|id| row(id, "x")).collect();
        let found = warnings("`t`", &schema, &many).unwrap();
        assert_eq!(found.len(), MOST_NAMED + 1);
        assert!(found[MOST_NAMED].contains("49 more rows"), "{found:?}");
    }

    #[test]
    fn usual_tables_and_rows_have_no_warnings() {
        let schema = table(
            "CREATE TABLE t (id INT PRIMARY KEY, w VARCHAR(768) COLLATE utf8mb4_0900_ai_ci, \
             UNIQUE KEY u (w), KEY l ((LOWER(LEFT(w, 9)))))",
        );
        let mut rows = vec![row(1, "a"), row(2, "b"), row(3, &"\u{3300}".repeat(700))];
        rows.extend([
            vec![Value::Int(4), Value::Null],
            vec![Value::Int(5), Value::Null],
        ]);
        assert_eq!(
            warnings("`t`", &schema, &rows).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_full_text_index_of_several_collations_is_named() {
        let mut schema = table(
            "CREATE TABLE t (id INT, w VARCHAR(9) COLLATE utf8mb4_bin, \
             v VARCHAR(9) COLLATE utf8mb4_bin, FULLTEXT KEY f (w, v), KEY k (w, v))",
        );
        assert!(warnings("`t`", &schema, &[]).unwrap().is_empty());
        schema.columns[2].collation = crate::collation::Collation::Utf8mb4GeneralCi;
        assert_eq!(
            warnings("`t`", &schema, &[]).unwrap(),
            [
                "table `t`: the columns of index `f` have several collations, so an import refuses it \
              with error 1283"
            ]
        );
    }

    #[test]
    fn keys_that_are_declared_too_long_are_named() {
        let mut schema = table(
            "CREATE TABLE t (id INT, w VARCHAR(700) COLLATE utf8mb4_bin, PRIMARY KEY (w), KEY k (w))",
        );
        schema.columns[1].col_type = crate::types::ColumnType::Varchar(1000);
        let found = warnings("`t`", &schema, &[row(1, "a")]).unwrap();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].contains("the primary key can be longer than 3072 bytes"));
        assert!(found[1].contains("index `k` can be longer than 3072 bytes"));
    }
}
