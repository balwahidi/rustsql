//! The catalog TLV section for `INVISIBLE` columns, defaults that read other columns and
//! `NOT ENFORCED` checks. An older build has to refuse it: it would insert into other columns,
//! could not compute the default and would refuse rows that the table can hold.

use std::collections::BTreeMap;

use super::table_extras::{Reader, put_text};
use super::{CatalogEntry, StorageError};
use crate::catalog::{ColumnDef, TableSchema};
use crate::exec::default_reads_columns;

const INVISIBLE: u8 = 1;
/// Written for older builds only: the expression itself says what it reads.
const DEFAULT_READS_COLUMNS: u8 = 2;

fn column_flags(column: &ColumnDef) -> u8 {
    let mut flags = 0;
    if column.is_invisible() {
        flags |= INVISIBLE;
    }
    if default_reads_columns(column) {
        flags |= DEFAULT_READS_COLUMNS;
    }
    flags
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

/// The names of the checks that are `NOT ENFORCED`.
fn unenforced(schema: &TableSchema) -> impl Iterator<Item = &str> {
    let checks = schema.check_constraints.iter();
    checks
        .filter(|check| !check.enforced)
        .map(|check| check.name.as_str())
}

pub(super) fn any(entries: &BTreeMap<String, CatalogEntry>) -> bool {
    entries.values().any(|entry| {
        columns(&entry.schema).next().is_some() || unenforced(&entry.schema).next().is_some()
    })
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
    entries: &mut BTreeMap<String, CatalogEntry>,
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
            .and_then(|entry| entry.schema.columns.get_mut(index))
            .filter(|_| flags & !(INVISIBLE | DEFAULT_READS_COLUMNS) == 0)
            .ok_or_else(|| reader.corrupt())?;
        column.set_invisible(flags & INVISIBLE != 0);
    }
    for _ in 0..reader.number(4)? {
        let key = reader.text()?;
        let name = reader.text()?;
        let check = entries
            .get_mut(&key)
            .and_then(|entry| {
                let mut checks = entry.schema.check_constraints.iter_mut();
                checks.find(|check| check.name == name)
            })
            .ok_or_else(|| reader.corrupt())?;
        check.enforced = false;
    }
    Ok(())
}
