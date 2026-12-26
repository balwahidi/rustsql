//! `CHECK TABLE` and `rustsql check`: every row can be read and is stored under its primary key,
//! and every index holds exactly the entries of the rows.

use ring::digest::{Context, SHA256};

use super::*;
use crate::catalog::OLD_PRIMARY;
use crate::fulltext::FtKvWriter;

/// The entries of an index in any order: their number and the sum of their hashes. Two indexes
/// with the same sum have the same entries, and nothing has to be kept or sorted to compare them.
#[derive(Default, PartialEq, Eq)]
struct Entries {
    count: u64,
    sum: [u64; 4],
}

impl Entries {
    fn add(&mut self, key: &[u8], value: &[u8]) {
        let mut hash = Context::new(&SHA256);
        hash.update(&(key.len() as u64).to_le_bytes());
        hash.update(key);
        hash.update(value);
        self.count += 1;
        let hash = hash.finish();
        for (sum, word) in self.sum.iter_mut().zip(hash.as_ref().as_chunks().0) {
            *sum = sum.wrapping_add(u64::from_le_bytes(*word));
        }
    }

    fn of_tree<P: PageAccess + ?Sized>(
        pager: &mut P,
        root: u32,
        visited: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Result<Self, StorageError> {
        let mut entries = Self::default();
        BTree::visit_range(pager, root, None, true, None, true, |key, value| {
            visited()?;
            entries.add(key, value);
            Ok(true)
        })?;
        Ok(entries)
    }
}

/// Collects what a full-text index holds for the rows.
#[derive(Default)]
struct Words {
    header: Option<Vec<u8>>,
    entries: Entries,
}

impl FtKvReader for Words {
    fn get(&mut self, _header: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.header.clone())
    }

    fn visit_range<F>(
        &mut self,
        _start: Option<&[u8]>,
        _start_inc: bool,
        _end: Option<&[u8]>,
        _end_inc: bool,
        _visitor: F,
    ) -> Result<(), StorageError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<bool, StorageError>,
    {
        Ok(())
    }
}

impl FtKvWriter for Words {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        // Every document changes the header.
        if key == fulltext::header_key() {
            self.header = Some(value.to_vec());
        } else {
            self.entries.add(key, value);
        }
        Ok(())
    }

    fn delete(&mut self, _header: &[u8]) -> Result<(), StorageError> {
        self.header = None;
        Ok(())
    }
}

/// Returns the index that does not hold what the rows ask for, if there is one. The `skipped`
/// indexes, by position or [`OLD_PRIMARY`], are not looked at.
fn compare_indexes<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
    skipped: &[usize],
    visited: &mut dyn FnMut() -> Result<(), StorageError>,
) -> Result<Option<String>, StorageError> {
    let schema = &entry.schema;
    let has_row_ids = entry.layout_mode == TableLayoutMode::RowId;
    let has_pk_map = entry.pk_index_root_page != INVALID_PAGE_ID && !skipped.contains(&OLD_PRIMARY);
    let mut pk_map = Entries::default();
    // In a clustered table the rows are stored under their primary keys.
    // Keys that an older version made of a time in the zone of a session may be right, so they are
    // looked at even before they are built again.
    let keys_rows = entry.layout_mode == TableLayoutMode::Clustered
        && (!skipped.contains(&OLD_PRIMARY) || utc_keys::has_timestamp_key(schema));
    let mut wrong_key = false;
    let mut indexes: Vec<(&IndexDef, Words)> = (schema.indexes.iter())
        .enumerate()
        .filter(|(position, _)| !skipped.contains(position))
        .map(|(_, index)| (index, Words::default()))
        .collect();
    let visit = |primary_key: &[u8], bytes: &[u8]| {
        visited()?;
        let row = decode_row_for_schema(bytes, schema)?;
        let row_id = has_row_ids
            .then(|| decode_u64_key(primary_key))
            .transpose()?;
        if keys_rows && encode_raw_pk(schema, &row)?.as_deref() != Some(primary_key) {
            wrong_key = true;
        }
        if has_pk_map {
            pk_map.add(
                &encode_raw_pk(schema, &row)?.unwrap_or_default(),
                primary_key,
            );
        }
        for (index, words) in &mut indexes {
            if index.is_fulltext() {
                let collation = fulltext::word_collation(schema, index);
                fulltext::insert_doc(words, index, collation, primary_key, &row)?;
            } else {
                let (key, _, _) = build_secondary_index_key_for_def(
                    entry.layout_mode,
                    schema,
                    index,
                    &row,
                    row_id,
                )?;
                words.entries.add(&key, &[]);
            }
        }
        Ok(true)
    };
    BTree::visit_range(pager, entry.root_page_id, None, true, None, true, visit)?;
    if wrong_key
        || has_pk_map && Entries::of_tree(pager, entry.pk_index_root_page, visited)? != pk_map
    {
        return Ok(Some("The primary key does not match the rows".to_owned()));
    }
    for (index, words) in indexes {
        let mut expected = words.entries;
        if let Some(header) = words.header {
            expected.add(&fulltext::header_key(), &header);
        }
        if Entries::of_tree(pager, index.root_page_id, visited)? != expected {
            let name = &index.name;
            return Ok(Some(format!("Index '{name}' does not match the rows")));
        }
    }
    Ok(None)
}

impl PersistentStore {
    /// Returns what is wrong with the table, if anything is.
    pub fn check_table(&mut self, table_name: &str) -> Result<Option<String>, StorageError> {
        self.check_table_until(table_name, &|| false)
    }

    /// The same, but fails soon after `is_stopped`.
    pub(crate) fn check_table_until(
        &mut self,
        table_name: &str,
        is_stopped: &dyn Fn() -> bool,
    ) -> Result<Option<String>, StorageError> {
        let overlay = self.begin_overlay()?;
        let entry = self
            .get_entry_in_tx(Some(&overlay), table_name)
            .ok_or_else(|| missing_entry(table_name))?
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
        let mut visits = 0u32;
        let mut visited = || {
            visits = visits.wrapping_add(1);
            if visits.is_multiple_of(1024) && is_stopped() {
                return Err(StorageError::Io(std::io::Error::other(
                    "the check was stopped",
                )));
            }
            Ok(())
        };
        compare_indexes(&mut pager, &entry, &[], &mut visited)
    }

    /// Compares the indexes of every table with its rows, after [`Self::verify_integrity`]. Keys
    /// that an older build computed are left out: they are made again at the next start.
    pub(crate) fn compare_all_indexes(&mut self) -> Result<(), StorageError> {
        for (key, entry) in self.entries.iter() {
            let skipped = entry.schema.old_keys();
            if let Some(problem) = compare_indexes(&mut self.pager, entry, skipped, &mut || Ok(()))?
            {
                let table = format_storage_key_for_stats(key);
                return Err(StorageError::CorruptPage {
                    page_id: entry.root_page_id,
                    reason: format!("table '{table}': {problem}"),
                });
            }
        }
        Ok(())
    }
}

fn missing_entry(table: &str) -> StorageError {
    StorageError::CorruptPage {
        page_id: 0,
        reason: format!("missing catalog entry for table '{table}'"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Session;

    /// Changes the entries of an index of the table, or those of the primary key.
    fn spoil(
        dir: &Path,
        table: &str,
        index: Option<&str>,
        change: &dyn Fn(&mut Vec<u8>, &mut Vec<u8>),
    ) {
        let mut store = PersistentStore::open(dir).unwrap();
        let mut overlay = store.begin_overlay().unwrap();
        let entry = store.entries[table].clone();
        let position = |name: &str| {
            (entry
                .schema
                .indexes
                .iter()
                .position(|index| index.name == name))
            .unwrap()
        };
        let position = index.map(position);
        let mut pager = OverlayPager::new(&mut store.pager, &store.staged_pages, &mut overlay);
        // A clustered table has no tree of its own for the primary key: the rows are in it.
        let clustered = entry.pk_index_root_page == INVALID_PAGE_ID;
        let old_root = match position {
            None if clustered => entry.root_page_id,
            None => entry.pk_index_root_page,
            Some(n) => entry.schema.indexes[n].root_page_id,
        };
        let mut root = BTree::create(&mut pager).unwrap();
        for (mut key, mut value) in BTree::scan_all(&mut pager, old_root).unwrap() {
            change(&mut key, &mut value);
            root = BTree::insert(&mut pager, root, &key, &value, false)
                .unwrap()
                .0;
        }
        BTree::drop_tree(&mut pager, old_root).unwrap();
        let entries = Arc::make_mut(&mut overlay.staged_entries);
        let entry = Arc::make_mut(entries.get_mut(table).unwrap());
        match position {
            None if clustered => entry.root_page_id = root,
            None => entry.pk_index_root_page = root,
            Some(n) => Arc::make_mut(&mut entry.schema).indexes[n].root_page_id = root,
        }
        overlay.catalog_dirty = true;
        store.persist_catalog_in_tx(&mut overlay).unwrap();
        store.commit_overlay_owned(overlay).unwrap();
    }

    #[test]
    fn both_checks_find_an_entry_that_no_row_has() {
        let name = format!("rustsql_check_table_{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        let statements = [
            "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(20), x TEXT, w INT AS (LENGTH(v)) VIRTUAL,
             KEY v (v), KEY p (x(2)), KEY e ((UPPER(v))), UNIQUE KEY w (w, id), FULLTEXT KEY f (x))",
            "CREATE TABLE r (a VARCHAR(20) PRIMARY KEY, b INT, KEY b (b))",
            "INSERT INTO t (id, v, x) VALUES (1, 'abc', 'some words'), (2, NULL, NULL), (3, '', 'words')",
            "INSERT INTO r VALUES ('first name', 1), ('next name', 2), ('last name', 2)",
            "CREATE TABLE c (at TIMESTAMP PRIMARY KEY, b INT, KEY b (b))",
            "INSERT INTO c VALUES ('2024-01-01', 1), ('2024-01-02', 2)",
        ];
        let create = || {
            let mut session = Session::open(&dir).unwrap();
            for sql in statements {
                session.execute_one(sql).unwrap();
            }
        };
        let bend = |key: &mut Vec<u8>, _: &mut Vec<u8>| {
            if key.len() > 6 {
                key[2] ^= 0x15;
            }
        };
        for (table, index) in [
            ("t", Some("v")),
            ("t", Some("p")),
            ("t", Some("e")),
            ("t", Some("w")),
            ("t", Some("f")),
            ("r", None),
            ("r", Some("b")),
            ("c", None),
            ("c", Some("b")),
        ] {
            create();
            assert!(crate::admin::integrity_check(&dir).unwrap().ok);
            let mut store = PersistentStore::open(&dir).unwrap();
            assert_eq!(store.check_table(table).unwrap(), None);
            drop(store);
            spoil(&dir, table, index, &bend);
            let mut store = PersistentStore::open(&dir).unwrap();
            let what = index.map_or("The primary key".to_owned(), |name| {
                format!("Index '{name}'")
            });
            let problem = format!("{what} does not match the rows");
            assert_eq!(store.check_table(table).unwrap(), Some(problem.clone()));
            drop(store);
            let err = crate::admin::integrity_check(&dir).unwrap_err().to_string();
            assert!(err.contains(&problem), "{err}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
        let mut session = Session::open(&dir).unwrap();
        for sql in [
            "CREATE TABLE many (id INT PRIMARY KEY)",
            "SET cte_max_recursion_depth = 2000",
            "INSERT INTO many WITH RECURSIVE n AS (SELECT 1 a UNION ALL SELECT a + 1 FROM n
             WHERE a < 2000) SELECT a FROM n",
        ] {
            session.execute_one(sql).unwrap();
        }
        drop(session);
        let mut store = PersistentStore::open(&dir).unwrap();
        assert_eq!(store.check_table("many").unwrap(), None);
        assert!(store.check_table_until("many", &|| true).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
