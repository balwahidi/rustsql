//! The catalog TLV section for `ON UPDATE CURRENT_TIMESTAMP` and `DEFAULT (expr)`. Column
//! comments are in their own section.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{CatalogEntry, StorageError};
use crate::catalog::ColumnExtra;

const ON_UPDATE_NOW: u8 = 1;
const HAS_DEFAULT_EXPR: u8 = 2;

fn has_attrs(extra: &ColumnExtra) -> bool {
    extra.on_update_now || extra.default_expr.is_some()
}

pub(super) fn any(entries: &BTreeMap<String, Arc<CatalogEntry>>) -> bool {
    entries.values().any(|e| {
        e.schema
            .columns
            .iter()
            .any(|c| c.extra.as_deref().is_some_and(has_attrs))
    })
}

fn put_text(out: &mut Vec<u8>, text: &str) -> Result<(), StorageError> {
    let length = u32::try_from(text.len()).map_err(|_| StorageError::CorruptPage {
        page_id: 0,
        reason: "column attribute exceeds u32::MAX bytes".to_owned(),
    })?;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

pub(super) fn encode(
    out: &mut Vec<u8>,
    entries: &BTreeMap<String, Arc<CatalogEntry>>,
) -> Result<(), StorageError> {
    let columns: Vec<(&String, usize, &ColumnExtra)> = entries
        .iter()
        .flat_map(|(key, entry)| {
            entry
                .schema
                .columns
                .iter()
                .enumerate()
                .filter_map(move |(i, c)| c.extra.as_deref().map(|extra| (key, i, extra)))
                .filter(|(_, _, extra)| has_attrs(extra))
        })
        .collect();
    out.extend_from_slice(&(columns.len() as u32).to_le_bytes());
    for (key, index, extra) in columns {
        put_text(out, key)?;
        out.extend_from_slice(&(index as u16).to_le_bytes());
        let mut flags = 0;
        if extra.on_update_now {
            flags |= ON_UPDATE_NOW;
        }
        if extra.default_expr.is_some() {
            flags |= HAS_DEFAULT_EXPR;
        }
        out.push(flags);
        if let Some(expr) = &extra.default_expr {
            put_text(out, expr)?;
        }
    }
    Ok(())
}

/// Reads the section at `pos` into `entries`.
pub(super) fn decode(
    bytes: &[u8],
    pos: &mut usize,
    entries: &mut BTreeMap<String, Arc<CatalogEntry>>,
    page_id: u32,
) -> Result<(), StorageError> {
    let corrupt = || StorageError::CorruptPage {
        page_id,
        reason: "invalid column attribute section in catalog".to_owned(),
    };
    let mut take = |n: usize| -> Result<&[u8], StorageError> {
        let end = pos.checked_add(n).ok_or_else(corrupt)?;
        let slice = bytes.get(*pos..end).ok_or_else(corrupt)?;
        *pos = end;
        Ok(slice)
    };
    let number = |slice: &[u8]| {
        slice
            .iter()
            .rev()
            .fold(0u32, |n, &byte| (n << 8) | u32::from(byte))
    };
    let count = number(take(4)?);
    for _ in 0..count {
        let mut text = || -> Result<String, StorageError> {
            let length = number(take(4)?) as usize;
            String::from_utf8(take(length)?.to_vec()).map_err(|_| corrupt())
        };
        let key = text()?;
        let index = number(take(2)?) as usize;
        let flags = take(1)?[0];
        if flags & !(ON_UPDATE_NOW | HAS_DEFAULT_EXPR) != 0 {
            return Err(corrupt());
        }
        let mut text = || -> Result<String, StorageError> {
            let length = number(take(4)?) as usize;
            String::from_utf8(take(length)?.to_vec()).map_err(|_| corrupt())
        };
        let default_expr = if flags & HAS_DEFAULT_EXPR != 0 {
            Some(text()?)
        } else {
            None
        };
        let column = entries
            .get_mut(&key)
            .map(Arc::make_mut)
            .and_then(|e| Arc::make_mut(&mut e.schema).columns.get_mut(index))
            .ok_or_else(corrupt)?;
        let extra = column.extra.get_or_insert_with(Default::default);
        extra.on_update_now = flags & ON_UPDATE_NOW != 0;
        extra.default_expr = default_expr;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::{PersistentStore, decode_catalog, read_catalog_pages};
    use crate::Session;

    /// The version number of the catalog in the data directory `dir`, and whether it reads back.
    fn version_and_comment(tag: &str, create: &str) -> (u32, String) {
        let dir = std::env::temp_dir().join(format!(
            "rustsql_column_extras_{tag}_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Session::open(&dir).unwrap().execute_one(create).unwrap();
        let mut store = PersistentStore::open(&dir).unwrap();
        let root = store.pager.superblock().catalog_root_page;
        let (bytes, _) = read_catalog_pages(&mut store.pager, root).unwrap();
        let decoded = decode_catalog(&bytes, u32::MAX, 1).unwrap();
        let comment = decoded.entries.values().next().unwrap().schema.columns[0]
            .comment()
            .to_owned();
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        (u32::from_le_bytes(bytes[..4].try_into().unwrap()), comment)
    }

    #[test]
    fn extras_are_read_back() {
        assert_eq!(
            version_and_comment("plain", "CREATE TABLE t (a INT)"),
            (12, String::new())
        );
        assert_eq!(
            version_and_comment("comment", "CREATE TABLE t (a INT COMMENT 'x')"),
            (12, "x".to_owned())
        );
    }

    #[test]
    fn a_newer_catalog_version_is_refused_by_name() {
        let error = decode_catalog(&13u32.to_le_bytes(), 8, 1)
            .err()
            .expect("refused");
        assert!(
            error
                .to_string()
                .contains("unsupported catalog payload version 13"),
            "{error}"
        );
    }
}
