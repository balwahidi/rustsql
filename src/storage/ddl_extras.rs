//! The catalog TLV section for `INVISIBLE` columns, defaults of `TIMESTAMP` columns, defaults that
//! read other columns, long index keys and `NOT ENFORCED` checks. An older build has to refuse it: it
//! would insert into other columns, store another default or none, could not read the keys and would
//! refuse rows that the table can hold.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::table_extras::{Reader, put_text};
use super::{CatalogEntry, StorageError};
use crate::catalog::{ColumnDef, IndexKeyPart, TableSchema};
use crate::collation::Collation;
use crate::exec::default_reads_columns;
use crate::types::ColumnType;

const INVISIBLE: u8 = 1;
/// Written for older builds only: the expression itself says what it reads.
const DEFAULT_READS_COLUMNS: u8 = 2;
const DEFAULT_IS_MOMENT: u8 = 4;
const NO_DEFAULT: u8 = 8;
/// Also for older builds only, on the first column: a key of the table can be longer than the
/// [`OLD_MAX_KEY_BYTES`] that they read.
const LONG_KEYS: u8 = 16;
const KNOWN: u8 = INVISIBLE | DEFAULT_READS_COLUMNS | DEFAULT_IS_MOMENT | NO_DEFAULT | LONG_KEYS;
const OLD_MAX_KEY_BYTES: usize = 1536;

fn column_flags(column: &ColumnDef) -> u8 {
    let mut flags = 0;
    if column.is_invisible() {
        flags |= INVISIBLE;
    }
    if default_reads_columns(column) {
        flags |= DEFAULT_READS_COLUMNS;
    }
    if column.default_is_moment() {
        flags |= DEFAULT_IS_MOMENT;
    }
    if column.has_no_default() {
        flags |= NO_DEFAULT;
    }
    flags
}

/// The most bytes that a value takes in a stored key.
fn longest_part(col_type: ColumnType, collation: Collation, prefix_len: Option<u32>) -> usize {
    let length = |declared: u32| prefix_len.unwrap_or(declared) as usize;
    let bytes = match col_type {
        ColumnType::Char(n) | ColumnType::Varchar(n) => length(n),
        ColumnType::Text => length(u32::MAX),
        // A zero byte is written as two.
        ColumnType::Binary(n) | ColumnType::VarBinary(n) => return 3 + 2 * length(n),
        ColumnType::Blob => return 3 + 2 * length(u32::MAX),
        _ => return 17,
    };
    // A sort key of three levels.
    3 + bytes
        * if collation == Collation::Utf8mb40900AsCs {
            9
        } else {
            5
        }
}

fn has_long_keys(schema: &TableSchema) -> bool {
    // An entry of an index ends with the primary key, or a row number, of at most 40 bytes.
    let is_long = |bytes: usize| bytes + 40 > OLD_MAX_KEY_BYTES;
    let of_column = |column: usize, prefix_len| {
        let column = &schema.columns[column];
        longest_part(column.col_type, column.collation, prefix_len)
    };
    is_long(schema.pk_cols().iter().map(|&c| of_column(c, None)).sum())
        || schema.indexes.iter().any(|index| {
            let parts = index.key_parts.iter().map(|part| match part {
                IndexKeyPart::Column {
                    col_idx,
                    prefix_len,
                } => of_column(*col_idx, *prefix_len),
                IndexKeyPart::Expr {
                    inferred_type,
                    collation,
                    ..
                } => longest_part(*inferred_type, *collation, None),
            });
            !index.is_fulltext() && is_long(parts.sum())
        })
}

/// The columns with flags, by position.
fn columns(schema: &TableSchema) -> impl Iterator<Item = (usize, u8)> + '_ {
    let mut of_table = if has_long_keys(schema) { LONG_KEYS } else { 0 };
    schema
        .columns
        .iter()
        .map(move |column| column_flags(column) | std::mem::take(&mut of_table))
        .enumerate()
        .filter(|&(_, flags)| flags != 0)
}

/// The names of the checks that are `NOT ENFORCED`.
fn unenforced(schema: &TableSchema) -> impl Iterator<Item = &str> {
    let checks = schema.check_constraints.iter();
    checks
        .filter(|check| !check.enforced)
        .map(|check| check.name.as_str())
}

pub(super) fn any(entries: &BTreeMap<String, Arc<CatalogEntry>>) -> bool {
    entries.values().any(|entry| {
        columns(&entry.schema).next().is_some() || unenforced(&entry.schema).next().is_some()
    })
}

pub(super) fn encode(out: &mut Vec<u8>, entries: &BTreeMap<String, Arc<CatalogEntry>>) {
    let flagged: Vec<(&String, usize, u8)> = entries
        .iter()
        .flat_map(|(key, entry)| columns(&entry.schema).map(move |(i, flags)| (key, i, flags)))
        .collect();
    out.extend_from_slice(&(flagged.len() as u32).to_le_bytes());
    for (key, index, flags) in flagged {
        put_text(out, key);
        out.extend_from_slice(&(index as u16).to_le_bytes());
        out.push(flags);
    }
    let checks: Vec<(&String, &str)> = entries
        .iter()
        .flat_map(|(key, entry)| unenforced(&entry.schema).map(move |name| (key, name)))
        .collect();
    out.extend_from_slice(&(checks.len() as u32).to_le_bytes());
    for (key, name) in checks {
        put_text(out, key);
        put_text(out, name);
    }
}

/// Reads the section at `pos` into `entries`.
pub(super) fn decode(
    bytes: &[u8],
    pos: &mut usize,
    entries: &mut BTreeMap<String, Arc<CatalogEntry>>,
    page_id: u32,
) -> Result<(), StorageError> {
    let mut reader = Reader {
        bytes,
        pos,
        page_id,
        section: "column flag and check",
    };
    for _ in 0..reader.number(4)? {
        let key = reader.text()?;
        let index = reader.number(2)? as usize;
        let flags = reader.number(1)? as u8;
        let column = entries
            .get_mut(&key)
            .map(Arc::make_mut)
            .and_then(|entry| Arc::make_mut(&mut entry.schema).columns.get_mut(index))
            .filter(|_| flags & !KNOWN == 0)
            .ok_or_else(|| reader.corrupt())?;
        column.set_invisible(flags & INVISIBLE != 0);
        column.set_default_is_moment(flags & DEFAULT_IS_MOMENT != 0);
        column.set_no_default(flags & NO_DEFAULT != 0);
    }
    for _ in 0..reader.number(4)? {
        let key = reader.text()?;
        let name = reader.text()?;
        let check = entries
            .get_mut(&key)
            .map(Arc::make_mut)
            .and_then(|entry| {
                let mut checks = Arc::make_mut(&mut entry.schema)
                    .check_constraints
                    .iter_mut();
                checks.find(|check| check.name == name)
            })
            .ok_or_else(|| reader.corrupt())?;
        check.enforced = false;
    }
    Ok(())
}
