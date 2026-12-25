//! The catalog TLV section for databases whose default character set is `latin1`, `ascii` or
//! `utf8mb3`. An older build has to refuse it: the tables that it creates there would have another
//! character set.

use std::collections::{BTreeMap, BTreeSet};

use super::StorageError;
use super::table_extras::{Reader, put_text};
use crate::catalog::NamedCollation;

type Collations = BTreeMap<String, NamedCollation>;

pub(super) fn any(databases: &Collations) -> bool {
    databases.values().any(|c| c.legacy.is_some())
}

pub(super) fn encode(out: &mut Vec<u8>, databases: &Collations) {
    let named: Vec<(&String, &str)> = databases
        .iter()
        .filter_map(|(db, c)| Some((db, c.legacy?)))
        .collect();
    out.extend_from_slice(&(named.len() as u32).to_le_bytes());
    for (db, legacy) in named {
        put_text(out, db);
        put_text(out, legacy);
    }
}

pub(super) fn decode(
    bytes: &[u8],
    pos: &mut usize,
    page_id: u32,
) -> Result<Collations, StorageError> {
    let mut reader = Reader {
        bytes,
        pos,
        page_id,
        section: "database character set",
    };
    let mut databases = Collations::new();
    for _ in 0..reader.number(4)? {
        let db = reader.text()?;
        let name = reader.text()?;
        let collation = NamedCollation::from_name(&name)
            .filter(|c| c.legacy.is_some())
            .ok_or_else(|| reader.corrupt())?;
        if databases.insert(db, collation).is_some() {
            return Err(reader.corrupt());
        }
    }
    Ok(databases)
}

/// Adds the databases of the section to those with a `utf8mb4` collation.
pub(super) fn merge(
    all: &mut Collations,
    named: Collations,
    databases: &BTreeSet<String>,
    page_id: u32,
) -> Result<(), StorageError> {
    if let Some(unknown) = named.keys().find(|db| !databases.contains(*db)) {
        return Err(StorageError::CorruptPage {
            page_id,
            reason: format!("character set of the unknown database '{unknown}'"),
        });
    }
    all.extend(named);
    Ok(())
}
