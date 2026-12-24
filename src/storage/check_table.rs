//! `CHECK TABLE`: every row can be read, and every index holds exactly the entries of the rows.

use super::*;

impl PersistentStore {
    /// Returns what is wrong with the table, if anything is.
    pub fn check_table(&mut self, table_name: &str) -> Result<Option<String>, StorageError> {
        let overlay = self.begin_overlay()?;
        let entry = self
            .get_entry_in_tx(Some(&overlay), table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .clone();
        let mut pager = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, &overlay);
        let mut roots = vec![entry.root_page_id];
        roots.extend(
            (entry.pk_index_root_page != INVALID_PAGE_ID).then_some(entry.pk_index_root_page),
        );
        roots.extend(entry.schema.indexes.iter().map(|index| index.root_page_id));
        for root in roots {
            BTree::verify_integrity(&mut pager, root)?;
        }
        let rows = scan_rows_with_pager(&mut pager, &entry)?;
        let row_id = |primary_key: &[u8]| -> Result<Option<u64>, StorageError> {
            (entry.layout_mode == TableLayoutMode::RowId)
                .then(|| decode_u64_key(primary_key))
                .transpose()
        };
        if entry.pk_index_root_page != INVALID_PAGE_ID {
            if BTree::scan_all(&mut pager, entry.pk_index_root_page)?.len() != rows.len() {
                return Ok(Some("The primary key does not match the rows".to_owned()));
            }
            for (primary_key, row) in &rows {
                let found = match encode_raw_pk(&entry.schema, row)? {
                    Some(raw) => BTree::get(&mut pager, entry.pk_index_root_page, &raw)?,
                    None => None,
                };
                if found.as_ref() != Some(primary_key) {
                    return Ok(Some("The primary key does not match the rows".to_owned()));
                }
            }
        }
        // A full-text index holds words, not one entry for each row; its tree was read above.
        for index in entry.schema.indexes.iter().filter(|x| !x.is_fulltext()) {
            let mut expected = Vec::with_capacity(rows.len());
            for (primary_key, row) in &rows {
                let (key, _, _) = build_secondary_index_key_for_def(
                    entry.layout_mode,
                    &entry.schema,
                    index,
                    row,
                    row_id(primary_key)?,
                )?;
                expected.push(key);
            }
            expected.sort_unstable();
            let found = BTree::scan_all(&mut pager, index.root_page_id)?;
            if !found.iter().map(|(key, _)| key).eq(expected.iter()) {
                return Ok(Some(format!(
                    "Index '{}' does not match the rows",
                    index.name
                )));
            }
        }
        Ok(None)
    }
}
