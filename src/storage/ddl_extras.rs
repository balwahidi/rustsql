//! The catalog TLV section for `INVISIBLE` columns and `NOT ENFORCED` checks. An older build has to
//! refuse it: it would insert into other columns and refuse rows that the table can hold.

use std::collections::BTreeMap;

use super::table_extras::{Reader, put_text};
use super::{CatalogEntry, StorageError};
use crate::catalog::{ColumnDef, TableSchema};

const INVISIBLE: u8 = 1;

fn column_flags(column: &ColumnDef) -> u8 {
    if column.is_invisible() { INVISIBLE } else { 0 }
}

/// The columns with flags, by position.
fn columns(schema: &TableSchema) -> impl Iterator<Item = (usize, u8)> + '_ {
    schema
        .columns
        .iter()
        .map(column_flags)
        .enumerate()
        .filter(|&(_, flags)| flags != 0)
}

pub(super) fn any(entries: &BTreeMap<String, CatalogEntry>) -> bool {
    entries
        .values()
        .any(|entry| columns(&entry.schema).next().is_some())
}

pub(super) fn encode(out: &mut Vec<u8>, entries: &BTreeMap<String, CatalogEntry>) {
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
}

/// Reads the section at `pos` into `entries`.
pub(super) fn decode(
    bytes: &[u8],
    pos: &mut usize,
    entries: &mut BTreeMap<String, CatalogEntry>,
    page_id: u32,
) -> Result<(), StorageError> {
    let mut reader = Reader {
        bytes,
        pos,
        page_id,
        section: "column flag",
    };
    for _ in 0..reader.number(4)? {
        let key = reader.text()?;
        let index = reader.number(2)? as usize;
        let flags = reader.number(1)? as u8;
        let column = entries
            .get_mut(&key)
            .and_then(|entry| entry.schema.columns.get_mut(index))
            .filter(|_| flags & !INVISIBLE == 0)
            .ok_or_else(|| reader.corrupt())?;
        column.set_invisible(flags & INVISIBLE != 0);
    }
    Ok(())
}
