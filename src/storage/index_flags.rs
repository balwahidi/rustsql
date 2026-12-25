//! The catalog TLV section for what is special about an index: `INVISIBLE`, made for a foreign key,
//! or a primary key with a prefix of a column. An older build has to refuse it: it would take such a
//! primary key for another unique index and use invisible indexes.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::table_extras::{Reader, put_text};
use super::{CatalogEntry, StorageError};
use crate::catalog::{IndexDef, TableSchema};

const INVISIBLE: u8 = 1;
const GENERATED: u8 = 2;
/// Written for older builds only: the index has the name `PRIMARY`.
const PRIMARY: u8 = 4;
const KNOWN: u8 = INVISIBLE | GENERATED | PRIMARY;

fn flags_of(schema: &TableSchema, index: &IndexDef) -> u8 {
    let mut flags = if index.is_primary() { PRIMARY } else { 0 };
    if let Some(extra) = schema.index_extra(&index.name) {
        flags |= if extra.invisible { INVISIBLE } else { 0 };
        flags |= if extra.generated { GENERATED } else { 0 };
    }
    flags
}

fn flagged(schema: &TableSchema) -> impl Iterator<Item = (&str, u8)> {
    let indexes = schema.indexes.iter();
    indexes
        .map(|index| (index.name.as_str(), flags_of(schema, index)))
        .filter(|&(_, flags)| flags != 0)
}

pub(super) fn any(entries: &BTreeMap<String, Arc<CatalogEntry>>) -> bool {
    let mut schemas = entries.values().map(|entry| &entry.schema);
    schemas.any(|schema| flagged(schema).next().is_some())
}

pub(super) fn encode(out: &mut Vec<u8>, entries: &BTreeMap<String, Arc<CatalogEntry>>) {
    let indexes: Vec<(&String, &str, u8)> = entries
        .iter()
        .flat_map(|(key, entry)| {
            flagged(&entry.schema).map(move |(name, flags)| (key, name, flags))
        })
        .collect();
    out.extend_from_slice(&(indexes.len() as u32).to_le_bytes());
    for (key, name, flags) in indexes {
        put_text(out, key);
        put_text(out, name);
        out.push(flags);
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
        section: "index flag",
    };
    for _ in 0..reader.number(4)? {
        let key = reader.text()?;
        let name = reader.text()?;
        let flags = reader.number(1)? as u8;
        let schema = entries
            .get_mut(&key)
            .map(|entry| Arc::make_mut(&mut Arc::make_mut(entry).schema))
            .filter(|schema| flags & !KNOWN == 0 && schema.find_index(&name).is_some())
            .ok_or_else(|| reader.corrupt())?;
        let mut extra = schema.index_extra(&name).cloned().unwrap_or_default();
        extra.invisible = flags & INVISIBLE != 0;
        extra.generated = flags & GENERATED != 0;
        schema.set_index_extra(&name, extra);
    }
    Ok(())
}
