//! The catalog TLV section for table comments, legacy character sets, index attributes and
//! `DOUBLE(M,D)`.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{CatalogEntry, StorageError};
use crate::catalog::{ColumnExtra, IndexAlgorithm, IndexExtra, TableExtra, legacy_collation};

fn column_is_extended(extra: &ColumnExtra) -> bool {
    extra.float_scale.is_some() || extra.legacy_collation.is_some() || extra.unsigned
}

pub(super) fn any(entries: &BTreeMap<String, Arc<CatalogEntry>>) -> bool {
    entries.values().any(|e| {
        e.schema.extra.is_some()
            || e.schema
                .columns
                .iter()
                .any(|c| c.extra.as_deref().is_some_and(column_is_extended))
    })
}

pub(super) fn put_text(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u32).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

pub(super) fn encode(out: &mut Vec<u8>, entries: &BTreeMap<String, Arc<CatalogEntry>>) {
    let tables: Vec<(&String, &TableExtra)> = entries
        .iter()
        .filter_map(|(key, entry)| entry.schema.extra.as_deref().map(|extra| (key, extra)))
        .collect();
    out.extend_from_slice(&(tables.len() as u32).to_le_bytes());
    for (key, extra) in tables {
        put_text(out, key);
        put_text(out, &extra.comment);
        put_text(out, extra.charset.unwrap_or(""));
        // The other attributes have a section of their own.
        let is_extended = |(_, index): &&(String, IndexExtra)| {
            !index.comment.is_empty() || index.descending != 0 || index.using.is_some()
        };
        let indexes: Vec<_> = extra.indexes.iter().filter(is_extended).collect();
        out.extend_from_slice(&(indexes.len() as u32).to_le_bytes());
        for (name, index) in indexes {
            put_text(out, name);
            put_text(out, &index.comment);
            out.extend_from_slice(&index.descending.to_le_bytes());
            out.push(match index.using {
                None => 0,
                Some(IndexAlgorithm::BTree) => 1,
                Some(IndexAlgorithm::Hash) => 2,
            });
        }
    }
    let columns: Vec<(&String, usize, &ColumnExtra)> = entries
        .iter()
        .flat_map(|(key, entry)| {
            entry
                .schema
                .columns
                .iter()
                .enumerate()
                .filter_map(move |(i, c)| {
                    c.extra
                        .as_deref()
                        .filter(|e| column_is_extended(e))
                        .map(|e| (key, i, e))
                })
        })
        .collect();
    out.extend_from_slice(&(columns.len() as u32).to_le_bytes());
    for (key, index, extra) in columns {
        put_text(out, key);
        out.extend_from_slice(&(index as u16).to_le_bytes());
        let (m, d) = extra.float_scale.unwrap_or((0, 0));
        out.extend_from_slice(&[m, d, u8::from(extra.unsigned)]);
        put_text(out, extra.legacy_collation.unwrap_or(""));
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
        section: "table attribute",
    };
    for _ in 0..reader.number(4)? {
        let key = reader.text()?;
        let mut extra = TableExtra {
            comment: reader.text()?,
            charset: reader.collation()?,
            indexes: Vec::new(),
            ..TableExtra::default()
        };
        for _ in 0..reader.number(4)? {
            let name = reader.text()?;
            let comment = reader.text()?;
            let descending = reader.number(8)?;
            let using = match reader.number(1)? {
                0 => None,
                1 => Some(IndexAlgorithm::BTree),
                2 => Some(IndexAlgorithm::Hash),
                _ => return Err(reader.corrupt()),
            };
            let index = IndexExtra {
                comment,
                descending,
                using,
                ..IndexExtra::default()
            };
            extra.indexes.push((name, index));
        }
        let entry = entries
            .get_mut(&key)
            .map(Arc::make_mut)
            .ok_or_else(|| reader.corrupt())?;
        Arc::make_mut(&mut entry.schema).extra = Some(Box::new(extra));
    }
    for _ in 0..reader.number(4)? {
        let key = reader.text()?;
        let index = reader.number(2)? as usize;
        let m = reader.number(1)? as u8;
        let d = reader.number(1)? as u8;
        let unsigned = reader.number(1)? != 0;
        let collation = reader.collation()?;
        let column = entries
            .get_mut(&key)
            .map(Arc::make_mut)
            .and_then(|e| Arc::make_mut(&mut e.schema).columns.get_mut(index))
            .ok_or_else(|| reader.corrupt())?;
        let extra = column.extra.get_or_insert_default();
        extra.float_scale = (m != 0).then_some((m, d));
        extra.legacy_collation = collation;
        extra.unsigned = unsigned;
    }
    Ok(())
}

pub(super) struct Reader<'a, 'p> {
    pub bytes: &'a [u8],
    pub pos: &'p mut usize,
    pub page_id: u32,
    pub section: &'static str,
}

impl<'a> Reader<'a, '_> {
    pub fn corrupt(&self) -> StorageError {
        StorageError::CorruptPage {
            page_id: self.page_id,
            reason: format!("invalid {} section in catalog", self.section),
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], StorageError> {
        let slice = self
            .pos
            .checked_add(n)
            .and_then(|end| self.bytes.get(*self.pos..end))
            .ok_or_else(|| self.corrupt())?;
        *self.pos += n;
        Ok(slice)
    }

    /// A little-endian number of `n <= 8` bytes.
    pub fn number(&mut self, n: usize) -> Result<u64, StorageError> {
        Ok(self
            .take(n)?
            .iter()
            .rev()
            .fold(0, |v, &byte| (v << 8) | u64::from(byte)))
    }

    pub fn text(&mut self) -> Result<String, StorageError> {
        let length = self.number(4)? as usize;
        String::from_utf8(self.take(length)?.to_vec()).map_err(|_| self.corrupt())
    }

    fn collation(&mut self) -> Result<Option<&'static str>, StorageError> {
        let name = self.text()?;
        if name.is_empty() {
            return Ok(None);
        }
        legacy_collation(&name)
            .map(|(collation, _, _)| Some(collation))
            .ok_or_else(|| self.corrupt())
    }
}
