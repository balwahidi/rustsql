//! Builds the keys again that an older build made differently: those of indexes on expressions, and
//! those of texts.

use super::*;
use crate::catalog::{NamedCollation, OLD_PRIMARY, RowMark};
use crate::log::{self, LogLevel};

/// The results that the keys of indexes on expressions and `VIRTUAL` columns are made with. It goes
/// up when an expression gets another result that such a key can hold: `PersistentStore` then
/// builds these indexes again the first time it opens a database of an older build.
pub(super) const INDEX_KEY_REVISION: u32 = 10;

/// The same for the keys of texts with a collation that does not compare bytes, in all indexes and
/// primary keys: [`Collation::sort_key`], [`text_key`] and the words of full-text indexes.
/// A primary key with a prefix is a unique index here, and no database with one has keys below
/// revision 1. Whoever raises this has to keep one whose keys became too long, as
/// [`repeated_keys`] does for other primary keys: `rebuild_tree` would drop it.
pub(super) const TEXT_KEY_REVISION: u32 = 1;

/// Rows that are read or written at a time.
const BATCH: usize = 1024;

/// What the keys of a database were made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KeyRevisions {
    pub(super) computed: u32,
    pub(super) text: u32,
}

impl KeyRevisions {
    pub(super) const CURRENT: Self = Self {
        computed: INDEX_KEY_REVISION,
        text: TEXT_KEY_REVISION,
    };

    fn is_old(self) -> bool {
        self != Self::CURRENT
    }

    fn is_index_old(self, schema: &TableSchema, index: &IndexDef) -> bool {
        self.computed < INDEX_KEY_REVISION && is_computed(schema, index)
            || self.text < TEXT_KEY_REVISION && has_text(schema, index)
    }

    fn is_primary_old(self, schema: &TableSchema) -> bool {
        self.text < TEXT_KEY_REVISION && has_text_pk(schema)
    }
}

/// The revisions that a catalog has a section for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SavedRevisions {
    pub(super) computed: Option<u32>,
    pub(super) text: Option<u32>,
    /// Not a revision: the default character sets of databases, which go elsewhere.
    pub(super) database_charsets: BTreeMap<String, NamedCollation>,
}

impl SavedRevisions {
    /// Without a section, the first builds made the keys, if there are any.
    pub(super) fn or_first(self, entries: &BTreeMap<String, Arc<CatalogEntry>>) -> KeyRevisions {
        let first = |any: bool, current: u32| if any { 0 } else { current };
        KeyRevisions {
            computed: self
                .computed
                .unwrap_or_else(|| first(any_computed(entries), INDEX_KEY_REVISION)),
            text: self
                .text
                .unwrap_or_else(|| first(any_text(entries), TEXT_KEY_REVISION)),
        }
    }
}

/// Whether an index of the tables is [computed](is_computed).
pub(super) fn any_computed(entries: &BTreeMap<String, Arc<CatalogEntry>>) -> bool {
    any_index(entries, is_computed)
}

/// Whether the tables have keys of [`TEXT_KEY_REVISION`].
pub(super) fn any_text(entries: &BTreeMap<String, Arc<CatalogEntry>>) -> bool {
    any_index(entries, has_text) || entries.values().any(|entry| has_text_pk(&entry.schema))
}

fn any_index(
    entries: &BTreeMap<String, Arc<CatalogEntry>>,
    is_one: impl Fn(&TableSchema, &IndexDef) -> bool,
) -> bool {
    entries.values().any(|entry| {
        entry
            .schema
            .indexes
            .iter()
            .any(|index| is_one(&entry.schema, index))
    })
}

/// Whether the keys of the index are results of expressions, so that they depend on the build.
fn is_computed(schema: &TableSchema, index: &IndexDef) -> bool {
    !index.is_fulltext()
        && index.key_parts.iter().any(|part| match part {
            IndexKeyPart::Column { col_idx, .. } => schema.columns[*col_idx].is_virtual(),
            IndexKeyPart::Expr { .. } => true,
        })
}

fn is_weighed(col_type: ColumnType, collation: Collation) -> bool {
    matches!(
        col_type,
        ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text
    ) && !collation.is_binary()
}

fn has_text(schema: &TableSchema, index: &IndexDef) -> bool {
    if index.is_fulltext() {
        return fulltext::word_collation(schema, index).is_some();
    }
    index.key_parts.iter().any(|part| match part {
        IndexKeyPart::Column { col_idx, .. } => {
            let column = &schema.columns[*col_idx];
            is_weighed(column.col_type, column.collation)
        }
        IndexKeyPart::Expr {
            inferred_type,
            collation,
            ..
        } => is_weighed(*inferred_type, *collation),
    })
}

fn has_text_pk(schema: &TableSchema) -> bool {
    schema.pk_cols().iter().any(|&col| {
        let column = &schema.columns[col];
        is_weighed(column.col_type, column.collation)
    })
}

pub(super) fn encode_text_keys(
    revision: u32,
    entries: &BTreeMap<String, Arc<CatalogEntry>>,
) -> Vec<u8> {
    let mut out = revision.to_le_bytes().to_vec();
    let repeated: Vec<(&String, &[RowMark])> = entries
        .iter()
        .map(|(name, entry)| (name, entry.schema.repeated_rows()))
        .filter(|(_, rows)| !rows.is_empty())
        .collect();
    let mut put = |n: usize| out.extend_from_slice(&(n as u32).to_le_bytes());
    put(repeated.len());
    for (name, rows) in &repeated {
        put(name.len());
        put(rows.len());
    }
    for (name, rows) in repeated {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(rows.as_flattened());
    }
    out
}

pub(super) fn decode_text_keys(
    bytes: &[u8],
    pos: &mut usize,
    entries: &mut BTreeMap<String, Arc<CatalogEntry>>,
    page_id: u32,
) -> Result<u32, StorageError> {
    let revision = decode_revision(bytes, pos, TEXT_KEY_REVISION, page_id)?;
    let mut tables = Vec::new();
    for _ in 0..number(bytes, pos, page_id)? {
        let name = number(bytes, pos, page_id)? as usize;
        let rows = number(bytes, pos, page_id)? as usize;
        tables.push((name, rows.saturating_mul(size_of::<RowMark>())));
    }
    let mut take = |len: usize| {
        let part = bytes.get(*pos..pos.saturating_add(len));
        *pos = pos.saturating_add(len);
        part.ok_or_else(|| corrupt(page_id, "catalog section of index keys is cut off"))
    };
    for (name, rows) in tables {
        let entry = std::str::from_utf8(take(name)?)
            .ok()
            .and_then(|name| entries.get_mut(name).map(Arc::make_mut))
            .ok_or_else(|| corrupt(page_id, "index keys of a table that is not in the catalog"))?;
        let (rows, _) = take(rows)?.as_chunks();
        Arc::make_mut(&mut entry.schema).set_repeated_rows(rows.to_vec());
    }
    Ok(revision)
}

/// Reads the revision of keys, of which this build knows those up to `known`.
pub(super) fn decode_revision(
    bytes: &[u8],
    pos: &mut usize,
    known: u32,
    page_id: u32,
) -> Result<u32, StorageError> {
    let revision = number(bytes, pos, page_id)?;
    if revision > known {
        return Err(corrupt(
            page_id,
            &format!("index keys of revision {revision} are from a newer version of RustSQL"),
        ));
    }
    Ok(revision)
}

fn number(bytes: &[u8], pos: &mut usize, page_id: u32) -> Result<u32, StorageError> {
    let number = bytes
        .get(*pos..)
        .and_then(|rest| rest.first_chunk())
        .ok_or_else(|| corrupt(page_id, "catalog section of index keys is cut off"))?;
    *pos += 4;
    Ok(u32::from_le_bytes(*number))
}

fn corrupt(page_id: u32, reason: &str) -> StorageError {
    StorageError::CorruptPage {
        page_id,
        reason: reason.to_owned(),
    }
}

/// Notes in the schemas which keys are old, so that no statement uses them. A replica has them until
/// its primary is updated or it is promoted.
pub(super) fn mark_old_keys(
    entries: &mut BTreeMap<String, Arc<CatalogEntry>>,
    revisions: KeyRevisions,
) {
    if !revisions.is_old() {
        return;
    }
    for entry in entries.values_mut().map(Arc::make_mut) {
        let schema = &entry.schema;
        let old = schema
            .indexes
            .iter()
            .enumerate()
            .filter(|(_, index)| revisions.is_index_old(schema, index))
            .map(|(position, _)| position)
            .chain(revisions.is_primary_old(schema).then_some(OLD_PRIMARY))
            .collect();
        Arc::make_mut(&mut entry.schema).set_old_keys(old);
    }
}

/// A tree of keys of a table.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tree {
    /// From the primary keys to the row ids.
    Primary,
    /// By the position of the index.
    Index(usize),
}

/// Gives the indexes on expressions the types that this build finds: older ones cut digits off, as
/// of `a * b` for two `DECIMAL(10,2)`.
fn infer_key_types(schema: &mut TableSchema) {
    let mut indexes = std::mem::take(&mut schema.indexes);
    for part in indexes.iter_mut().flat_map(|index| &mut index.key_parts) {
        if let IndexKeyPart::Expr {
            expr_sql,
            inferred_type,
            collation,
        } = part
            && let Ok(found) = crate::exec::index_expr_type(schema, expr_sql, *collation)
        {
            (*inferred_type, *collation) = found;
        }
    }
    schema.indexes = indexes;
}

impl PersistentStore {
    /// Whether indexes still have the keys of an older build.
    pub(crate) fn has_old_index_keys(&self) -> bool {
        self.key_revisions.is_old()
    }

    /// Builds the indexes again whose keys an older build made. Each tree is one transaction; after
    /// a crash in between, the next start does all of them again. Nobody else may use the store
    /// meanwhile.
    pub(crate) fn rebuild_old_indexes(&mut self) -> Result<(), StorageError> {
        let old = self.key_revisions;
        let mut trees = Vec::new();
        for (name, entry) in &*self.entries {
            let schema = &entry.schema;
            // Rows with equal primary keys may have been changed since.
            let repeated = !schema.repeated_rows().is_empty();
            if entry.pk_index_root_page != INVALID_PAGE_ID
                && (old.is_primary_old(schema) || repeated)
            {
                trees.push((name.clone(), Tree::Primary));
            }
            // The last one first, so that one that is dropped does not move the others.
            for (position, index) in schema.indexes.iter().enumerate().rev() {
                // Check the entire catalog before rebuilding any tree. A fixed day
                // could silently turn previously distinct values into duplicates.
                if let Err(error) = crate::exec::check_unique_day_key(schema, index) {
                    let name = name.replace('\0', ".");
                    let message = format!(
                        "{} on table '{name}'; use the previous build on a backup to replace or drop this index before upgrading (see RECOVERY.md)",
                        error.message
                    );
                    return Err(StorageError::IndexExpression(Box::new(
                        SqlError::unsupported(message, None),
                    )));
                }
                if old.is_index_old(schema, index) {
                    trees.push((name.clone(), Tree::Index(position)));
                }
            }
        }
        if old.is_old() {
            log::write(
                LogLevel::Info,
                &format!(
                    "building {} indexes on texts, expressions and virtual columns again, once, because an older version made their keys differently",
                    trees.len()
                ),
            );
        }
        if old.computed < INDEX_KEY_REVISION {
            for entry in Arc::make_mut(&mut self.entries)
                .values_mut()
                .map(Arc::make_mut)
            {
                infer_key_types(Arc::make_mut(&mut entry.schema));
            }
        }
        for (table, tree) in &trees {
            self.rebuild_tree(table, *tree)?;
        }
        if !old.is_old() {
            return Ok(());
        }
        for entry in Arc::make_mut(&mut self.entries)
            .values_mut()
            .map(Arc::make_mut)
        {
            Arc::make_mut(&mut entry.schema).set_old_keys(Vec::new());
        }
        self.key_revisions = KeyRevisions::CURRENT;
        let saved = self.begin_overlay().and_then(|mut overlay| {
            let entries = Arc::make_mut(&mut overlay.staged_entries);
            for (name, stats) in Arc::make_mut(&mut overlay.staged_table_stats) {
                if let Some(entry) = entries.get(name) {
                    stats.sort_bounds(&entry.schema);
                }
            }
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(&mut overlay)?;
            self.commit_overlay_owned(overlay)
        });
        if saved.is_err() {
            self.key_revisions = old;
        }
        saved
    }

    fn rebuild_tree(&mut self, table: &str, tree: Tree) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        overlay.max_dirty_pages = usize::MAX;
        let mut entry = find_entry(&overlay.staged_entries, table)?.clone();
        // For the new keys nothing is old.
        Arc::make_mut(&mut entry.schema).set_old_keys(Vec::new());
        let had_repeated = !entry.schema.repeated_rows().is_empty();
        Arc::make_mut(&mut entry.schema).set_repeated_rows(Vec::new());
        let name = table.replace(TABLE_KEY_SEP, ".");
        let root = match tree {
            Tree::Primary => {
                let (root, repeated) = self.build_pk_map(&mut overlay, &entry)?;
                if !repeated.is_empty() {
                    log::write(
                        LogLevel::Warn,
                        &format!(
                            "table '{name}' has {} rows with the primary key of another row, which an older version told apart, or with one that is too long; they were kept, but the primary key is not used to find rows until these keys are changed and the server is started again",
                            repeated.len()
                        ),
                    );
                }
                if (had_repeated || !repeated.is_empty())
                    && let Some(entry) = Arc::make_mut(&mut overlay.staged_entries)
                        .get_mut(table)
                        .map(Arc::make_mut)
                {
                    Arc::make_mut(&mut entry.schema).set_repeated_rows(repeated);
                }
                root
            }
            Tree::Index(position) => {
                let index = &entry.schema.indexes[position];
                let built = if index.is_fulltext() {
                    self.build_fulltext(&mut overlay, &entry, index)
                        .map(|root| (root, 0))
                } else {
                    self.build_index(&mut overlay, &entry, index)
                };
                match built {
                    Ok((root, repeated)) => {
                        if repeated > 0 {
                            log::write(
                                LogLevel::Warn,
                                &format!(
                                    "unique index '{}' of table '{name}' has {repeated} rows with the key of another row, which an older version told apart; they were kept",
                                    index.name
                                ),
                            );
                        }
                        root
                    }
                    // The server has to start. With old keys the index would hide rows.
                    Err(err) => {
                        log::write(
                            LogLevel::Error,
                            &format!(
                                "index '{}' of table '{name}' was dropped, because its new keys cannot be made: {err}",
                                index.name
                            ),
                        );
                        let mut overlay = self.begin_overlay()?;
                        self.drop_index_in_tx(&mut overlay, table, position)?;
                        return self.commit_overlay_owned(overlay);
                    }
                }
            }
        };
        let mut old_root = root;
        if let Some(entry) = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table)
            .map(Arc::make_mut)
        {
            let place = match tree {
                Tree::Primary => &mut entry.pk_index_root_page,
                Tree::Index(position) => {
                    &mut Arc::make_mut(&mut entry.schema).indexes[position].root_page_id
                }
            };
            old_root = std::mem::replace(place, root);
        }
        let mut pager = OverlayPager::new(&mut self.pager, &self.staged_pages, &mut overlay);
        BTree::drop_tree(&mut pager, old_root)?;
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(&mut overlay)?;
        self.commit_overlay_owned(overlay)
    }

    /// Calls `each` with the rows of the table, in batches, and the pages to write to.
    fn each_batch(
        &mut self,
        overlay: &mut TxOverlay,
        entry: &CatalogEntry,
        mut each: impl FnMut(
            &mut OverlayPager<'_>,
            Vec<(Vec<u8>, Vec<Value>)>,
        ) -> Result<(), StorageError>,
    ) -> Result<(), StorageError> {
        let mut last: Option<Vec<u8>> = None;
        loop {
            let mut pager = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let stored = BTree::scan_range_limit(
                &mut pager,
                entry.root_page_id,
                last.as_deref(),
                false,
                None,
                true,
                Some(BATCH),
            )?;
            let done = stored.len() < BATCH;
            last = stored.last().map(|(key, _)| key.clone());
            let rows = stored
                .into_iter()
                .map(|(key, bytes)| Ok((key, decode_row_for_schema(&bytes, &entry.schema)?)))
                .collect::<Result<_, StorageError>>()?;
            each(&mut pager, rows)?;
            if done {
                return Ok(());
            }
        }
    }

    /// Returns the root of the new tree, and the rows that repeat a key.
    fn build_pk_map(
        &mut self,
        overlay: &mut TxOverlay,
        entry: &CatalogEntry,
    ) -> Result<(u32, Vec<RowMark>), StorageError> {
        let mut keys = Vec::new();
        let mut too_long = Vec::new();
        self.each_batch(overlay, entry, |_, rows| {
            for (row_id, row) in rows {
                match encode_raw_pk(&entry.schema, &row) {
                    Ok(key) => {
                        let key = key.ok_or_else(|| corrupt(0, "a row has no primary key"))?;
                        keys.push((key, row_id));
                    }
                    // The server has to start, see `repeated_keys`.
                    Err(StorageError::KeyTooLarge { .. }) => {
                        let mark = repeated_keys::mark(&entry.schema, &row)?;
                        too_long.push((mark, row_id));
                    }
                    Err(err) => return Err(err),
                }
            }
            Ok(())
        })?;
        let mut pager = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
        let (mut keys, mut repeated) = repeated_keys::separate(entry, keys, |row_id| {
            let bytes = BTree::get(&mut pager, entry.root_page_id, row_id)?
                .ok_or_else(|| corrupt(entry.root_page_id, "a row is gone"))?;
            decode_row_for_schema(&bytes, &entry.schema)
        })?;
        for (mark, row_id) in too_long {
            keys.push((repeated_keys::marked(Vec::new(), &mark), row_id));
            repeated.push(mark);
        }
        keys.sort_unstable();
        let mut root = BTree::create(&mut pager)?;
        let mut hint = None;
        for (key, row_id) in &keys {
            root = BTree::insert_with_leaf_hint(&mut pager, root, key, row_id, false, &mut hint)?.0;
        }
        Ok((root, repeated))
    }

    /// Returns the root of the new tree, and for a unique index how many rows repeat a key.
    fn build_index(
        &mut self,
        overlay: &mut TxOverlay,
        entry: &CatalogEntry,
        index: &IndexDef,
    ) -> Result<(u32, usize), StorageError> {
        let mut keys = Vec::new();
        self.each_batch(overlay, entry, |_, rows| {
            for (primary_key, row) in rows {
                let row_id = (entry.layout_mode == TableLayoutMode::RowId)
                    .then(|| decode_u64_key(&primary_key))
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
            Ok(())
        })?;
        keys.sort_unstable();
        let repeated = keys
            .windows(2)
            .filter(|pair| {
                index.unique && !pair[0].2 && pair[0].0[..pair[0].1] == pair[1].0[..pair[1].1]
            })
            .count();
        let mut pager = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
        let mut root = BTree::create(&mut pager)?;
        let mut hint = None;
        for (key, ..) in &keys {
            root = BTree::insert_with_leaf_hint(&mut pager, root, key, &[], false, &mut hint)?.0;
        }
        Ok((root, repeated))
    }

    fn build_fulltext(
        &mut self,
        overlay: &mut TxOverlay,
        entry: &CatalogEntry,
        index: &IndexDef,
    ) -> Result<u32, StorageError> {
        let collation = fulltext::word_collation(&entry.schema, index);
        let mut root = {
            let mut pager = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            BTree::create(&mut pager)?
        };
        self.each_batch(overlay, entry, |pager, rows| {
            let mut words = PersistentFtKv { pager, root };
            for (primary_key, row) in &rows {
                fulltext::insert_doc(&mut words, index, collation, primary_key, row)?;
            }
            root = words.root;
            Ok(())
        })?;
        Ok(root)
    }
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
        store.key_revisions.computed = 0;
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
            Arc::make_mut(&mut Arc::make_mut(entries.get_mut(table).unwrap()).schema).indexes
                [position]
                .root_page_id = root;
        }
        overlay.catalog_dirty = true;
        store.persist_catalog_in_tx(&mut overlay).unwrap();
        store.commit_overlay_owned(overlay).unwrap();
        assert!(store.check_table(table).unwrap().is_some());
    }

    #[test]
    fn an_unsafe_unique_key_stops_the_upgrade_before_rebuilding() {
        for (revision, columns) in [
            (
                8,
                "g DATETIME AS (LEAST(CAST(TIME(dt) AS DATETIME),d)) VIRTUAL",
            ),
            (
                9,
                "v DATETIME AS (CAST(TIME(dt) AS DATETIME)) VIRTUAL, g DATETIME AS (LEAST(v,d)) VIRTUAL",
            ),
        ] {
            unsafe_upgrade(revision, columns);
        }
    }

    fn unsafe_upgrade(revision: u32, columns: &str) {
        let dir = TempDir::new("day_key");
        let mut session = Session::open(&dir.0).unwrap();
        run(
            &mut session,
            &format!(
                "CREATE TABLE t (id INT PRIMARY KEY, dt DATETIME, d DATETIME, {columns}, KEY k(g))"
            ),
        );
        run(
            &mut session,
            "INSERT INTO t(id,dt,d) VALUES (1,'2023-01-01 10:00','2023-01-01'),(2,'2023-01-01 11:00','2023-01-01')",
        );
        drop(session);
        // Simulate the unique flag accepted by an earlier build.
        let mut store = PersistentStore::open(&dir.0).unwrap();
        store.key_revisions.computed = revision;
        let mut overlay = store.begin_overlay().unwrap();
        let entries = Arc::make_mut(&mut overlay.staged_entries);
        let entry = Arc::make_mut(entries.get_mut("t").unwrap());
        Arc::make_mut(&mut entry.schema).indexes[0].unique = true;
        overlay.catalog_dirty = true;
        store.persist_catalog_in_tx(&mut overlay).unwrap();
        store.commit_overlay_owned(overlay).unwrap();
        drop(store);
        for _ in 0..2 {
            let Err(StorageError::IndexExpression(error)) = PersistentStore::open(&dir.0) else {
                panic!("unsafe upgrade was not refused");
            };
            assert_eq!(error.errno, 1235);
            assert!(error.message.contains("table 't'"));
            assert!(error.message.contains("index 'k'"));
        }
        let (catalog, _) = crate::admin::open_readonly_catalog(&dir.0).unwrap();
        let mut session = Session::with_owned_catalog(crate::SessionConfig::default(), catalog);
        assert_eq!(
            run(&mut session, "SELECT id FROM t ORDER BY id"),
            ["Int(1)", "Int(2)"]
        );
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
    fn indexes_on_decimal_expressions_get_all_digits() {
        let dir = TempDir::new("decimal");
        let mut session = Session::open(&dir.0).unwrap();
        run(
            &mut session,
            "CREATE TABLE t (id INT PRIMARY KEY, a DECIMAL(10,2), b DECIMAL(10,2),
             UNIQUE KEY p ((a * b)), KEY q ((a / 7)))",
        );
        run(
            &mut session,
            "INSERT INTO t VALUES (1, 1.11, 1.11), (2, 1.23, 1), (3, 1.11, 1.12), (4, 2, 2)",
        );
        drop(session);
        // An older build took `DECIMAL(10,2)` for the type of both.
        let mut store = PersistentStore::open(&dir.0).unwrap();
        store.key_revisions.computed = 0;
        let mut overlay = store.begin_overlay().unwrap();
        let entries = Arc::make_mut(&mut overlay.staged_entries);
        let mut found = Vec::new();
        for index in
            &mut Arc::make_mut(&mut Arc::make_mut(entries.get_mut("t").unwrap()).schema).indexes
        {
            for part in &mut index.key_parts {
                let IndexKeyPart::Expr { inferred_type, .. } = part else {
                    panic!("no expression");
                };
                found.push(std::mem::replace(
                    inferred_type,
                    ColumnType::Decimal {
                        precision: 10,
                        scale: 2,
                    },
                ));
            }
        }
        let decimal = |precision, scale| ColumnType::Decimal { precision, scale };
        assert_eq!(found, [decimal(20, 4), decimal(38, 30)]);
        overlay.catalog_dirty = true;
        store.persist_catalog_in_tx(&mut overlay).unwrap();
        store.commit_overlay_owned(overlay).unwrap();
        drop(store);

        let mut session = Session::open(&dir.0).unwrap();
        for (condition, ids) in [
            ("p) WHERE a * b > 1.23 ORDER BY id", &[1, 3, 4][..]),
            ("p) WHERE a * b = 1.2432", &[3]),
            ("q) WHERE a / 7 > 0.1585 ORDER BY id", &[1, 2, 3, 4]),
            ("q) WHERE a / 7 > 0.1586 ORDER BY id", &[2, 4]),
        ] {
            let sql = format!("SELECT id FROM t FORCE INDEX ({condition}");
            let ids: Vec<String> = ids.iter().map(|id| format!("Int({id})")).collect();
            assert_eq!(run(&mut session, &sql), ids, "{sql}");
        }
        drop(session);
        let mut store = PersistentStore::open(&dir.0).unwrap();
        assert_eq!(store.check_table("t").unwrap(), None);
    }

    /// Makes the texts of a table equal whose keys tell them apart, as the weights of an older build
    /// did, and rebuilds the first `rebuilt` trees, as if the server was killed after that.
    fn make_equal(dir: &Path, table: &str, rebuilt: &[Tree]) {
        let mut store = PersistentStore::open(dir).unwrap();
        store.key_revisions.text = 0;
        let mut overlay = store.begin_overlay().unwrap();
        let entries = Arc::make_mut(&mut overlay.staged_entries);
        for column in
            &mut Arc::make_mut(&mut Arc::make_mut(entries.get_mut(table).unwrap()).schema).columns
        {
            assert_eq!(column.collation, Collation::Utf8mb40900AsCs);
            column.collation = Collation::Utf8mb40900AiCi;
        }
        mark_old_keys(entries, store.key_revisions);
        let schema = &entries[table].schema;
        assert!(!schema.has_usable_pk());
        assert_eq!(schema.old_keys(), [0, 1, 2, OLD_PRIMARY]);
        fulltext::check_words(schema, 2, "caf\u{E9} plain").unwrap();
        fulltext::check_words(schema, 2, "\u{43C}\u{438}\u{440}").unwrap_err();
        overlay.catalog_dirty = true;
        store.persist_catalog_in_tx(&mut overlay).unwrap();
        store.commit_overlay_owned(overlay).unwrap();
        assert!(store.check_table(table).unwrap().is_some());
        for &tree in rebuilt {
            store.rebuild_tree(table, tree).unwrap();
            assert!(store.has_old_index_keys());
        }
    }

    #[test]
    fn rows_whose_texts_became_equal_are_kept() {
        let trees = [Tree::Primary, Tree::Index(2), Tree::Index(1)];
        for rebuilt in 0..=trees.len() {
            let dir = TempDir::new(&format!("equal_{rebuilt}"));
            let mut session = Session::open(&dir.0).unwrap();
            run(
                &mut session,
                "CREATE TABLE t (k VARCHAR(20), u VARCHAR(20), d TEXT, PRIMARY KEY (k), UNIQUE KEY u (u),
                 KEY p (d(3)), FULLTEXT KEY f (d)) COLLATE utf8mb4_0900_as_cs",
            );
            run(
                &mut session,
                "INSERT INTO t VALUES ('b', 'z', 'мир труд'), ('a', 'x', 'МИР'), ('A', 'X', 'Café'),
                 ('á', 'y', 'cafe'), ('c', NULL, NULL)",
            );
            drop(session);
            make_equal(&dir.0, "t", &trees[..rebuilt]);

            let mut session = Session::open(&dir.0).unwrap();
            let mut one = |sql: &str| run(&mut session, sql).concat();
            let checked = "SELECT GROUP_CONCAT(HEX(k) ORDER BY k, HEX(k)) FROM t";
            assert_eq!(one(checked), "Text(\"41,61,C3A1,62,63\")");
            for (condition, rows) in [
                ("k = 'a'", 3),
                ("k = 'B'", 1),
                ("k > 'a'", 2),
                ("k LIKE 'a%'", 3),
                ("u = 'x'", 2),
                ("d LIKE 'CAF%'", 2),
                ("MATCH (d) AGAINST ('мир')", 2),
                ("MATCH (d) AGAINST ('CAFÉ')", 2),
            ] {
                let sql = format!("SELECT COUNT(*) FROM t WHERE {condition}");
                assert_eq!(one(&sql), format!("BigInt({rows})"), "{condition}");
            }
            let joined = "SELECT COUNT(*) FROM t a JOIN t b ON a.k = b.k";
            assert_eq!(one(joined), "BigInt(11)");
            drop(session);
            assert_eq!(check(&dir.0), (None, 2));

            let mut session = Session::open(&dir.0).unwrap();
            for key in ["Á", "B", "C"] {
                let sql = format!("INSERT INTO t VALUES ('{key}', 'new', NULL)");
                let err = session.execute_one(&sql).unwrap_err();
                assert_eq!(err.errno, 1062, "{key}");
            }
            // The one that has the key of its own, and then the others.
            run(&mut session, "DELETE FROM t WHERE HEX(k) = '61'");
            run(&mut session, "UPDATE t SET d = 'other' WHERE HEX(k) = '41'");
            run(&mut session, "UPDATE t SET k = 'e' WHERE HEX(k) = 'C3A1'");
            let left = "SELECT CONCAT(k, d) FROM t WHERE k <> 'b' AND d > '' ORDER BY k";
            let expected = ["Text(\"Aother\")", "Text(\"ecafe\")"];
            assert_eq!(run(&mut session, left), expected);
            drop(session);
            assert_eq!(check(&dir.0), (None, 0));

            let mut session = Session::open(&dir.0).unwrap();
            assert_eq!(run(&mut session, left), expected);
            let found = run(&mut session, "SELECT d FROM t WHERE k = 'a'");
            assert_eq!(found, ["Text(\"other\")"]);
        }
    }

    /// An older version allowed longer columns in a key, and made shorter keys of some characters.
    #[test]
    fn rows_whose_primary_key_became_too_long_are_kept() {
        let dir = TempDir::new("too_long");
        let mut session = Session::open(&dir.0).unwrap();
        run(
            &mut session,
            "CREATE TABLE t (a VARCHAR(200), b VARCHAR(200), c VARCHAR(200), n INT, PRIMARY KEY (a, b, c),
             KEY n (n)) COLLATE utf8mb4_bin",
        );
        let long = "\u{FDFA}".repeat(170);
        let rows = [
            format!("('{long}', '{long}', '{long}', 1)"),
            format!("('{long}', '{long}', '{long}x', 2)"),
            "('a', 'b', 'c', 3)".to_owned(),
        ];
        for row in &rows {
            run(&mut session, &format!("INSERT INTO t VALUES {row}"));
        }
        drop(session);
        let mut store = PersistentStore::open(&dir.0).unwrap();
        store.key_revisions.text = 0;
        let mut overlay = store.begin_overlay().unwrap();
        let entries = Arc::make_mut(&mut overlay.staged_entries);
        for column in &mut Arc::make_mut(&mut Arc::make_mut(entries.get_mut("t").unwrap()).schema)
            .columns[..3]
        {
            column.col_type = ColumnType::Varchar(1000);
            column.collation = Collation::Utf8mb40900AiCi;
        }
        mark_old_keys(entries, store.key_revisions);
        overlay.catalog_dirty = true;
        store.persist_catalog_in_tx(&mut overlay).unwrap();
        store.commit_overlay_owned(overlay).unwrap();
        drop(store);

        let key = Collation::Utf8mb40900AiCi.sort_key(&long).len();
        assert!(3 * key > MAX_KEY_BYTES, "{key}");
        // They stay the same with every start.
        for _ in 0..2 {
            assert_eq!(check(&dir.0), (None, 2));
        }
        let mut session = Session::open(&dir.0).unwrap();
        let found = format!("SELECT n FROM t WHERE a = '{long}' AND b = '{long}' AND c = '{long}'");
        assert_eq!(run(&mut session, &found), ["Int(1)"]);
        assert_eq!(
            run(&mut session, "SELECT n FROM t WHERE a = 'A'"),
            ["Int(3)"]
        );
        let again = format!("INSERT INTO t VALUES {}", rows[0]);
        assert_eq!(session.execute_one(&again).unwrap_err().errno, 1062);
        run(&mut session, "UPDATE t SET n = 5 WHERE n = 1");
        assert_eq!(run(&mut session, &found), ["Int(5)"]);
        run(
            &mut session,
            "UPDATE t SET c = 'short', b = 'b' WHERE n = 5",
        );
        run(&mut session, "DELETE FROM t WHERE n = 2");
        drop(session);
        assert_eq!(check(&dir.0), (None, 0));
        let mut session = Session::open(&dir.0).unwrap();
        let found = "SELECT n FROM t WHERE c = 'SHORT' OR n = 3 ORDER BY n";
        assert_eq!(run(&mut session, found), ["Int(3)", "Int(5)"]);
    }

    /// What `CHECK TABLE` says, and how many rows still repeat a primary key after a start.
    fn check(dir: &Path) -> (Option<String>, usize) {
        let mut store = PersistentStore::open(dir).unwrap();
        assert!(!store.has_old_index_keys());
        let schema = &store.entries["t"].schema;
        let repeated = schema.repeated_rows().len();
        assert_eq!(schema.has_usable_pk(), repeated == 0);
        (store.check_table("t").unwrap(), repeated)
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
            let revisions = KeyRevisions {
                computed: revision,
                ..KeyRevisions::CURRENT
            };
            encode_catalog_ext_tlvs(
                &mut out,
                &store.entries,
                &store.triggers,
                &store.database_collations,
                revisions,
            )
            .unwrap();
            out
        };
        let decode = |store: &PersistentStore, bytes: &[u8]| {
            let mut entries = (*store.entries).clone();
            for entry in entries.values_mut().map(Arc::make_mut) {
                for column in &mut Arc::make_mut(&mut entry.schema).columns {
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
            .map(|saved| saved.computed)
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
