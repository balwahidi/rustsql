//! Builds the indexes again whose keys an older build computed with other expression results.

use super::*;
use crate::log::{self, LogLevel};

/// The results that the keys of indexes on expressions and `VIRTUAL` columns are made with. It goes
/// up when an expression gets another result that such a key can hold: `PersistentStore` then
/// builds these indexes again the first time it opens a database of an older build.
pub(super) const INDEX_KEY_REVISION: u32 = 2;

/// Whether an index of the tables is [computed](is_computed).
pub(super) fn any_computed(entries: &BTreeMap<String, CatalogEntry>) -> bool {
    entries.values().any(|entry| {
        entry
            .schema
            .indexes
            .iter()
            .any(|index| is_computed(&entry.schema, index))
    })
}

/// Whether the keys of the index are results of expressions, so that they depend on the build.
pub(crate) fn is_computed(schema: &TableSchema, index: &IndexDef) -> bool {
    !index.is_fulltext()
        && index.key_parts.iter().any(|part| match part {
            IndexKeyPart::Column { col_idx, .. } => schema.columns[*col_idx].is_virtual(),
            IndexKeyPart::Expr { .. } => true,
        })
}

impl PersistentStore {
    /// Whether computed indexes still have the keys of an older build.
    pub(crate) fn has_old_index_keys(&self) -> bool {
        self.index_key_revision < INDEX_KEY_REVISION
    }

    /// Builds the computed indexes again if an older build made them. Each table is one
    /// transaction; after a crash in between, the next start does all of them again. Nobody else
    /// may use the store meanwhile.
    pub(crate) fn rebuild_old_indexes(&mut self) -> Result<(), StorageError> {
        if !self.has_old_index_keys() {
            return Ok(());
        }
        let tables: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                let schema = &entry.schema;
                schema
                    .indexes
                    .iter()
                    .any(|index| is_computed(schema, index))
            })
            .map(|(name, _)| name.clone())
            .collect();
        log::write(
            LogLevel::Info,
            &format!(
                "building the indexes on expressions and virtual columns of {} tables again, once, because an older version computed their keys differently",
                tables.len()
            ),
        );
        for table in &tables {
            self.rebuild_computed_indexes(table)?;
        }
        self.index_key_revision = INDEX_KEY_REVISION;
        let saved = self.begin_overlay().and_then(|mut overlay| {
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(&mut overlay)?;
            self.commit_overlay_owned(overlay)
        });
        if saved.is_err() {
            self.index_key_revision = 0;
        }
        saved
    }

    fn rebuild_computed_indexes(&mut self, table: &str) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        overlay.max_dirty_pages = usize::MAX;
        let entry = find_entry(&overlay.staged_entries, table)?.clone();
        let stored = {
            let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, &overlay);
            BTree::scan_all(&mut reader, entry.root_page_id)?
        };
        let name = table.replace(TABLE_KEY_SEP, ".");
        let mut changed = false;
        for (position, index) in entry.schema.indexes.iter().enumerate() {
            if !is_computed(&entry.schema, index) {
                continue;
            }
            let (keys, duplicates) = match computed_keys(&entry, index, &stored) {
                Ok(keys) => keys,
                // The server has to start: the table is as usable as before.
                Err(err) => {
                    log::write(
                        LogLevel::Error,
                        &format!(
                            "index '{}' of table '{name}' keeps its old keys, because a new one cannot be computed: {err}; drop the index and create it again",
                            index.name
                        ),
                    );
                    continue;
                }
            };
            if duplicates > 0 {
                log::write(
                    LogLevel::Warn,
                    &format!(
                        "unique index '{}' of table '{name}' has {duplicates} rows with the key of another row, which an older version told apart; they were kept",
                        index.name
                    ),
                );
            }
            let mut pager = OverlayPager::new(&mut self.pager, &self.staged_pages, &mut overlay);
            BTree::drop_tree(&mut pager, index.root_page_id)?;
            let mut root = BTree::create(&mut pager)?;
            for key in &keys {
                root = BTree::insert(&mut pager, root, key, &[], false)?.0;
            }
            if let Some(entry) = Arc::make_mut(&mut overlay.staged_entries).get_mut(table) {
                entry.schema.indexes[position].root_page_id = root;
            }
            changed = true;
        }
        if changed {
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(&mut overlay)?;
            self.commit_overlay_owned(overlay)?;
        }
        Ok(())
    }
}

/// The keys of the index in order, and for a unique index how many rows repeat a key.
fn computed_keys(
    entry: &CatalogEntry,
    index: &IndexDef,
    stored: &[(Vec<u8>, Vec<u8>)],
) -> Result<(Vec<Vec<u8>>, usize), StorageError> {
    let mut keys = Vec::with_capacity(stored.len());
    for (primary_key, bytes) in stored {
        let row = decode_row_for_schema(bytes, &entry.schema)?;
        let row_id = (entry.layout_mode == TableLayoutMode::RowId)
            .then(|| decode_u64_key(primary_key))
            .transpose()?;
        let (key, prefix, has_null) = build_secondary_index_key_for_def(
            entry.layout_mode,
            &entry.schema,
            index,
            &row,
            row_id,
        )?;
        keys.push((key, prefix.len(), has_null));
    }
    keys.sort_unstable();
    let duplicates = keys
        .windows(2)
        .filter(|pair| {
            index.unique && !pair[0].2 && pair[0].0[..pair[0].1] == pair[1].0[..pair[1].1]
        })
        .count();
    Ok((keys.into_iter().map(|(key, ..)| key).collect(), duplicates))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::QueryOutput;
    use crate::session::Session;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let name = format!("rustsql_index_rebuild_{tag}_{}", std::process::id());
            let dir = Self(std::env::temp_dir().join(name));
            let _ = std::fs::remove_dir_all(&dir.0);
            dir
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn run(session: &mut Session, sql: &str) -> Vec<String> {
        match session.execute_one(sql) {
            Ok(QueryOutput::Rows { rows, .. }) => {
                rows.iter().map(|row| format!("{:?}", row[0])).collect()
            }
            Ok(_) => Vec::new(),
            Err(err) => panic!("{sql}: {err}"),
        }
    }

    /// Gives every entry of the table's indexes another key, as an older build could have, and
    /// saves the catalog as before the rebuild.
    fn spoil(dir: &Path, table: &str) {
        let mut store = PersistentStore::open(dir).unwrap();
        assert!(!store.has_old_index_keys());
        store.index_key_revision = 0;
        let mut overlay = store.begin_overlay().unwrap();
        let entry = store.entries[table].clone();
        for (position, index) in entry.schema.indexes.iter().enumerate() {
            let mut pager = OverlayPager::new(&mut store.pager, &store.staged_pages, &mut overlay);
            let mut root = BTree::create(&mut pager).unwrap();
            for (mut key, _) in BTree::scan_all(&mut pager, index.root_page_id).unwrap() {
                key[1] ^= 0x55;
                root = BTree::insert(&mut pager, root, &key, &[], false).unwrap().0;
            }
            let entries = Arc::make_mut(&mut overlay.staged_entries);
            entries.get_mut(table).unwrap().schema.indexes[position].root_page_id = root;
        }
        overlay.catalog_dirty = true;
        store.persist_catalog_in_tx(&mut overlay).unwrap();
        store.commit_overlay_owned(overlay).unwrap();
        assert!(store.check_table(table).unwrap().is_some());
    }

    #[test]
    fn computed_indexes_of_an_older_build_are_built_again_once() {
        let dir = TempDir::new("once");
        let mut session = Session::open(&dir.0).unwrap();
        run(
            &mut session,
            "CREATE TABLE t (id INT PRIMARY KEY, s VARCHAR(20), v INT AS (LOCATE('b', s)) VIRTUAL,
             KEY f ((CONCAT(s, 'x'))), KEY v (v))",
        );
        run(
            &mut session,
            "CREATE TABLE r (s VARCHAR(20), UNIQUE KEY f ((UPPER(s))))",
        );
        run(
            &mut session,
            "INSERT INTO t (id, s) VALUES (1, 'ab'), (2, 'b'), (3, NULL), (4, 'xyb')",
        );
        run(
            &mut session,
            "INSERT INTO r VALUES ('a'), (NULL), (NULL), ('c')",
        );
        drop(session);
        spoil(&dir.0, "t");
        // A replica cannot build them again itself. It does without them until its primary has.
        let (replica, _) = crate::admin::open_readonly_catalog(&dir.0).unwrap();
        let mut session = Session::with_owned_catalog(crate::SessionConfig::default(), replica);
        for (sql, expected) in [
            ("SELECT id FROM t WHERE v = 3", &["Int(4)"][..]),
            (
                "SELECT id FROM t FORCE INDEX (f) WHERE CONCAT(s, 'x') = 'bx'",
                &["Int(2)"],
            ),
            ("SELECT s FROM r WHERE UPPER(s) = 'C'", &["Text(\"c\")"]),
            ("SELECT COUNT(*) FROM t WHERE v > 0", &["BigInt(3)"]),
            (
                "SELECT v FROM t FORCE INDEX FOR ORDER BY (v) WHERE v > 0 ORDER BY v",
                &["Int(1)", "Int(2)", "Int(3)"],
            ),
        ] {
            assert_eq!(run(&mut session, sql), expected, "{sql}");
        }
        drop(session);

        let mut store = PersistentStore::open(&dir.0).unwrap();
        for table in ["t", "r"] {
            assert_eq!(store.check_table(table).unwrap(), None);
        }
        assert!(!store.has_old_index_keys());
        drop(store);

        let mut session = Session::open(&dir.0).unwrap();
        assert_eq!(
            run(&mut session, "SELECT id FROM t WHERE v = 3"),
            ["Int(4)"]
        );
        run(&mut session, "DELETE FROM t WHERE id = 4");
        assert!(run(&mut session, "SELECT s FROM t FORCE INDEX (v) WHERE v = 3").is_empty());
        assert_eq!(
            run(
                &mut session,
                "SELECT id FROM t FORCE INDEX (f) WHERE CONCAT(s, 'x') = 'bx'"
            ),
            ["Int(2)"]
        );
    }

    #[test]
    fn only_catalogs_with_computed_indexes_record_the_revision() {
        let dir = TempDir::new("section");
        let mut session = Session::open(&dir.0).unwrap();
        run(
            &mut session,
            "CREATE TABLE p (id INT PRIMARY KEY, s VARCHAR(20), v INT AS (id + 1) VIRTUAL, KEY s (s))",
        );
        drop(session);
        let encode = |store: &PersistentStore, revision| {
            let mut out = Vec::new();
            encode_catalog_ext_tlvs(&mut out, &store.entries, &store.triggers, revision).unwrap();
            out
        };
        let decode = |store: &PersistentStore, bytes: &[u8]| {
            let mut entries = (*store.entries).clone();
            for entry in entries.values_mut() {
                for column in &mut entry.schema.columns {
                    column.generated = None;
                }
            }
            let version = CATALOG_FORMAT_VERSION;
            decode_catalog_ext_tlvs(
                bytes,
                &mut 0,
                &mut entries,
                &mut BTreeMap::new(),
                version,
                None,
                1,
            )
        };
        // An index on columns that are stored does not stop an older build from opening the file.
        let store = PersistentStore::open(&dir.0).unwrap();
        let plain = encode(&store, INDEX_KEY_REVISION);
        assert_eq!(decode(&store, &plain).unwrap(), None);
        drop(store);

        let mut session = Session::open(&dir.0).unwrap();
        run(&mut session, "CREATE INDEX v ON p (v)");
        drop(session);
        let store = PersistentStore::open(&dir.0).unwrap();
        let bytes = encode(&store, INDEX_KEY_REVISION);
        assert_eq!(decode(&store, &bytes).unwrap(), Some(INDEX_KEY_REVISION));
        // A newer build may have other keys still.
        let err = decode(&store, &encode(&store, INDEX_KEY_REVISION + 1)).unwrap_err();
        assert!(err.to_string().contains("newer version"), "{err}");
    }
}
