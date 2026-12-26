//! Moves the rows of tables with a `TIMESTAMP` as the primary key to their right keys. Older builds
//! made the key of such a table of the time in the zone of the session, not of the stored time in
//! UTC: an update from another zone added a row, and the same key could be stored twice. The rows
//! are the truth. [`super::index_rebuild`] does this when the store is opened, and then builds the
//! indexes of these tables again, which lead to their rows by the right keys.
//!
//! Rows that turn out to have the same primary key cannot stay in one table: nothing but their keys
//! could tell them apart. One stays, the others go to a table of their own without keys.

use super::*;
use crate::log::{self, LogLevel};

/// What the clustered keys of `TIMESTAMP` primary keys are made of. 1: the stored time in UTC.
/// Catalog section `0x0800` has it, only in databases with such a key.
pub(super) const UTC_KEY_REVISION: u32 = 1;

/// Longest name of a table.
const MAX_NAME_CHARS: usize = 64;

/// Whether the primary key is one `TIMESTAMP` column.
pub(super) fn has_timestamp_key(schema: &TableSchema) -> bool {
    matches!(schema.pk_cols(), &[col] if schema.columns[col].col_type == ColumnType::Timestamp)
}

/// Whether an older build cannot write one of the tables without harm.
pub(super) fn any_timestamp_key(entries: &BTreeMap<String, Arc<CatalogEntry>>) -> bool {
    entries
        .values()
        .any(|entry| has_timestamp_key(&entry.schema))
}

/// Whether the rows of the table are stored under such keys, which may be wrong.
pub(super) fn is_keyed_by_time(entry: &CatalogEntry) -> bool {
    entry.layout_mode == TableLayoutMode::Clustered && has_timestamp_key(&entry.schema)
}

pub(super) fn any_keyed_by_time(entries: &BTreeMap<String, Arc<CatalogEntry>>) -> bool {
    entries.values().any(|entry| is_keyed_by_time(entry))
}

/// The table for the rows of `schema` that repeat a primary key: its columns, without any key.
fn keyless(schema: &TableSchema, name: String) -> TableSchema {
    let mut copy = schema.clone();
    copy.name = name;
    copy.pk_index = None;
    copy.pk_columns.clear();
    copy.indexes.clear();
    copy.foreign_keys.clear();
    // Their names are unique in a database.
    copy.check_constraints.clear();
    for column in &mut copy.columns {
        column.primary_key = false;
        column.auto_increment = false;
    }
    if let Some(extra) = &mut copy.extra {
        extra.indexes.clear();
    }
    copy
}

impl PersistentStore {
    /// A name for the rows of `table` that repeat a key, which no table or view of its database has:
    /// the storage key and the name.
    fn free_name(&self, overlay: &TxOverlay, table: &str, name: &str) -> (String, String) {
        let database = &table[..table.len() - name.len()];
        let is_taken = |key: &str| {
            let mut all = overlay
                .staged_entries
                .keys()
                .chain(overlay.staged_views.keys());
            all.any(|other| other.to_lowercase() == key.to_lowercase())
        };
        let mut number = 1usize;
        loop {
            let mut suffix = "_same_key".to_owned();
            if number > 1 {
                suffix += &format!("_{number}");
            }
            let room = MAX_NAME_CHARS - suffix.len();
            let new_name: String = name.chars().take(room).chain(suffix.chars()).collect();
            let key = format!("{database}{new_name}");
            if !is_taken(&key) {
                return (key, new_name);
            }
            number += 1;
        }
    }

    /// Moves every row of `table` that is not under its primary key there, in one transaction.
    pub(super) fn rekey_rows(&mut self, table: &str) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        overlay.max_dirty_pages = usize::MAX;
        let entry = overlay
            .staged_entries
            .get(table)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table}'"),
            })?
            .clone();
        // The old keys of the rows that are elsewhere now, and the new ones.
        let mut wrong: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        self.each_batch(&mut overlay, &entry, |_, rows| {
            for (old, row) in rows {
                if let Some(new) = encode_raw_pk(&entry.schema, &row)?
                    && new != old
                {
                    wrong.push((old, new));
                }
            }
            Ok(())
        })?;
        if wrong.is_empty() {
            return Ok(());
        }

        let mut pager = OverlayPager::new(&mut self.pager, &self.staged_pages, &mut overlay);
        let mut root = entry.root_page_id;
        // All are taken out first, as one may have the key that another one belongs to.
        let mut moved = Vec::with_capacity(wrong.len());
        for (old, new) in wrong {
            let row =
                BTree::get(&mut pager, root, &old)?.ok_or_else(|| StorageError::CorruptPage {
                    page_id: root,
                    reason: "a row is gone".to_owned(),
                })?;
            root = BTree::delete(&mut pager, root, &old)?.0;
            moved.push((new, row));
        }
        let count = moved.len();
        // Stable: of the rows with one key the first in the old order stays, after one that was
        // under that key already.
        moved.sort_by(|a, b| a.0.cmp(&b.0));
        let mut repeated = Vec::new();
        for (key, row) in moved {
            let (new_root, existed) = BTree::insert(&mut pager, root, &key, &row, false)?;
            root = new_root;
            if existed {
                repeated.push(row);
            }
        }

        if let Some(entry) = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table)
            .map(Arc::make_mut)
        {
            entry.root_page_id = root;
        }
        overlay.catalog_dirty = true;
        let shown = table.replace(TABLE_KEY_SEP, ".");
        log::write(
            LogLevel::Info,
            &format!(
                "moved {count} rows of table '{shown}' to the keys of their primary key, which an \
                 older version had made of the time in the zone of the session"
            ),
        );
        if !repeated.is_empty() {
            let (key, name) = self.free_name(&overlay, table, &entry.schema.name);
            let schema = keyless(&entry.schema, name.clone());
            let rows = repeated
                .iter()
                .map(|bytes| Ok((None, decode_row_for_schema(bytes, &entry.schema)?)))
                .collect::<Result<Vec<_>, StorageError>>()?;
            let count = rows.len();
            self.create_table_keyed_with_auto_inc_in_tx(&mut overlay, key.clone(), schema, 1)?;
            self.insert_rows_in_tx(&mut overlay, &key, rows)?;
            log::write(
                LogLevel::Warn,
                &format!(
                    "table '{shown}' had {count} rows with the primary key of another row, which an \
                     older version let in; they were kept, in table '{}{name}'",
                    &shown[..shown.len() - entry.schema.name.len()]
                ),
            );
        }
        self.persist_catalog_in_tx(&mut overlay)?;
        self.commit_overlay_owned(overlay)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Session;
    use crate::{QueryOutput, SessionConfig};

    const HOUR: i64 = 3_600_000_000;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let name = format!("rustsql_utc_keys_{tag}_{}", std::process::id());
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
            Ok(QueryOutput::Rows { rows, .. }) => rows
                .iter()
                .map(|row| {
                    let values: Vec<String> = row.iter().map(ToString::to_string).collect();
                    values.join(",")
                })
                .collect(),
            Ok(_) => Vec::new(),
            Err(err) => panic!("{sql}: {err}"),
        }
    }

    /// Puts the rows of the table where an older build did, those with an `a` in `hours` so many
    /// hours from their keys, and saves the catalog without the section of the keys. A row whose
    /// `a` is above 100 then gets the time of the row with `a % 100`.
    fn damage(dir: &Path, table: &str, hours: &[(i64, i64)]) -> PersistentStore {
        let mut store = PersistentStore::open(dir).unwrap();
        store.key_revisions.utc = 0;
        let mut overlay = store.begin_overlay().unwrap();
        let entry = store.entries[table].clone();
        let mut pager = OverlayPager::new(&mut store.pager, &store.staged_pages, &mut overlay);
        let rows = BTree::scan_all(&mut pager, entry.root_page_id).unwrap();
        let mut rows: Vec<Vec<Value>> = rows
            .iter()
            .map(|(_, bytes)| decode_row_for_schema(bytes, &entry.schema).unwrap())
            .collect();
        let a = |row: &[Value]| {
            row[1]
                .as_u64()
                .unwrap_or(row[1].to_string().parse().unwrap())
        };
        let times: Vec<(u64, Value)> = rows.iter().map(|r| (a(r), r[0].clone())).collect();
        let mut root = BTree::create(&mut pager).unwrap();
        let mut index_roots: Vec<u32> = (entry.schema.indexes.iter())
            .map(|_| BTree::create(&mut pager).unwrap())
            .collect();
        for row in &mut rows {
            let number = a(row) as i64;
            let shift = hours.iter().find(|(n, _)| *n == number).map_or(0, |h| h.1);
            let mut at_key = row.clone();
            if let Value::DateTime(us) = &mut at_key[0] {
                *us += shift * HOUR;
            }
            if number > 100 {
                row[0] = times
                    .iter()
                    .find(|(n, _)| *n as i64 == number % 100)
                    .unwrap()
                    .1
                    .clone();
            }
            let key = encode_raw_pk(&entry.schema, &at_key).unwrap().unwrap();
            let bytes = encode_row_bytes_for_schema(&entry.schema, row);
            let (new_root, existed) = BTree::insert(&mut pager, root, &key, &bytes, false).unwrap();
            assert!(!existed, "two rows at one key");
            root = new_root;
            for (index, at) in entry.schema.indexes.iter().zip(&mut index_roots) {
                if index.is_fulltext() {
                    // It knows a row by its key.
                    let collation = fulltext::word_collation(&entry.schema, index);
                    let mut words = PersistentFtKv {
                        pager: &mut pager,
                        root: *at,
                    };
                    fulltext::insert_doc(&mut words, index, collation, &key, row).unwrap();
                    *at = words.root;
                    continue;
                }
                let (key, ..) = build_secondary_index_key_for_def(
                    entry.layout_mode,
                    &entry.schema,
                    index,
                    row,
                    None,
                )
                .unwrap();
                *at = BTree::insert(&mut pager, *at, &key, &[], false).unwrap().0;
            }
        }
        BTree::drop_tree(&mut pager, entry.root_page_id).unwrap();
        for index in &entry.schema.indexes {
            BTree::drop_tree(&mut pager, index.root_page_id).unwrap();
        }
        let entries = Arc::make_mut(&mut overlay.staged_entries);
        let changed = Arc::make_mut(entries.get_mut(table).unwrap());
        changed.root_page_id = root;
        let indexes = &mut Arc::make_mut(&mut changed.schema).indexes;
        for (index, at) in indexes.iter_mut().zip(index_roots) {
            index.root_page_id = at;
        }

        overlay.catalog_dirty = true;
        store.persist_catalog_in_tx(&mut overlay).unwrap();
        store.commit_overlay_owned(overlay).unwrap();
        store
    }

    /// Rows 1 and 2 are in place. 3 is an hour late, under the key of 4, which is elsewhere too. 101
    /// and 201 have the time of 1.
    fn create(dir: &Path, table: &str) -> PersistentStore {
        let mut session = Session::open(dir).unwrap();
        for sql in [
            &format!(
                "CREATE TABLE {table} (at TIMESTAMP PRIMARY KEY, a INT, v INT AS (a * 2) VIRTUAL,
                 s VARCHAR(20), x TEXT, UNIQUE KEY s (s), KEY a (a), KEY v (v), KEY e ((a + 1)),
                 FULLTEXT KEY x (x), CHECK (a > 0))"
            ),
            &format!(
                "INSERT INTO {table} (at, a, s, x) VALUES
                 ('2024-01-01 00:00:00', 1, 'one', 'first'), ('2024-01-02 00:00:00', 2, 'two', 'second'),
                 ('2024-01-03 00:00:00', 3, 'three', 'third'), ('2024-01-03 01:00:00', 4, 'four', 'fourth'),
                 ('2024-01-04 00:00:00', 101, 'again', 'more'), ('2024-01-05 00:00:00', 201, 'once', 'most')"
            ),
        ] {
            run(&mut session, sql);
        }
        drop(session);
        damage(dir, table, &[(3, 1), (4, 5)])
    }

    fn checked(dir: &Path, table: &str) {
        let kept = [
            "2024-01-01 00:00:00,1",
            "2024-01-02 00:00:00,2",
            "2024-01-03 00:00:00,3",
            "2024-01-03 01:00:00,4",
        ];
        let other = format!("{table}_same_key");
        let mut store = PersistentStore::open(dir).unwrap();
        assert!(!store.has_old_index_keys());
        assert_eq!(store.check_table(table).unwrap(), None);
        assert_eq!(store.check_table(&other).unwrap(), None);
        assert_eq!(store.entries.len(), 2);
        drop(store);
        crate::admin::integrity_check(dir).unwrap();
        let mut session = Session::open(dir).unwrap();
        let s = &mut session;
        assert_eq!(run(s, &format!("SELECT at, a FROM {table}")), kept);
        for index in ["a", "s", "v", "e"] {
            let sql = format!("SELECT at, a FROM {table} FORCE INDEX ({index}) ORDER BY a");
            assert_eq!(run(s, &sql), kept, "{index}");
        }
        let sql = format!("SELECT a, v, s FROM {table} WHERE at = '2024-01-03 01:00:00'");
        assert_eq!(run(s, &sql), ["4,8,four"]);
        let sql = format!("SELECT a FROM {table} WHERE MATCH (x) AGAINST ('fourth')");
        assert_eq!(run(s, &sql), ["4"]);
        let sql = format!("SELECT at, a, v, s, x FROM {other} ORDER BY a");
        assert_eq!(
            run(s, &sql),
            [
                "2024-01-01 00:00:00,101,202,again,more",
                "2024-01-01 00:00:00,201,402,once,most"
            ]
        );
        let sql = format!("INSERT INTO {table} (at, a) VALUES ('2024-01-03 01:00:00', 9)");
        assert_eq!(s.execute_one(&sql).unwrap_err().errno, 1062);
    }

    #[test]
    fn rows_go_to_their_keys_and_none_is_lost() {
        let dir = TempDir::new("moved");
        drop(create(&dir.0, "t"));
        // A check before that says so.
        let problem = crate::admin::integrity_check(&dir.0)
            .unwrap_err()
            .to_string();
        assert!(
            problem.contains("primary key does not match the rows"),
            "{problem}"
        );
        // A replica cannot move them. It reads the rows without their keys.
        let (replica, _) = crate::admin::open_readonly_catalog(&dir.0).unwrap();
        let mut session = Session::with_owned_catalog(SessionConfig::default(), replica);
        for (sql, expected) in [
            (
                "SELECT a FROM t WHERE at = '2024-01-01 00:00:00' ORDER BY a",
                &["1", "101", "201"][..],
            ),
            ("SELECT a FROM t WHERE at = '2024-01-03 01:00:00'", &["4"]),
            (
                "SELECT a FROM t ORDER BY at, a",
                &["1", "101", "201", "2", "3", "4"],
            ),
            (
                "SELECT COUNT(*) FROM t WHERE at >= '2024-01-03 01:00:00'",
                &["1"],
            ),
            ("SELECT MAX(at) FROM t", &["2024-01-03 01:00:00"]),
            ("SELECT at FROM t WHERE a = 4", &["2024-01-03 01:00:00"]),
            ("SELECT a FROM t FORCE INDEX (s) WHERE s = 'three'", &["3"]),
            ("SELECT a FROM t WHERE MATCH (x) AGAINST ('third')", &["3"]),
            (
                "SELECT x.a FROM t x JOIN t y ON y.at = x.at WHERE x.a = 3",
                &["3"],
            ),
        ] {
            assert_eq!(run(&mut session, sql), expected, "{sql}");
        }
        drop(session);

        let store = PersistentStore::open(&dir.0).unwrap();
        drop(store);
        checked(&dir.0, "t");
        // The next start has nothing to do.
        checked(&dir.0, "t");
    }

    /// The same when the server is killed after the rows have moved, before the indexes are built.
    #[test]
    fn a_stopped_repair_goes_on_at_the_next_start() {
        let dir = TempDir::new("stopped");
        let mut store = create(&dir.0, "t");
        assert!(store.check_table("t").unwrap().is_some());
        store.rekey_rows("t").unwrap();
        assert!(store.has_old_index_keys());
        drop(store);
        checked(&dir.0, "t");
    }

    #[test]
    fn a_table_for_repeated_rows_gets_a_name_that_is_free() {
        let dir = TempDir::new("name");
        let long = "x".repeat(60);
        let mut session = Session::open(&dir.0).unwrap();
        run(&mut session, "CREATE TABLE T_SAME_KEY (a INT)");
        run(&mut session, "CREATE VIEW t_same_key_2 AS SELECT 1");
        drop(session);
        drop(create(&dir.0, "t"));
        let mut session = Session::open(&dir.0).unwrap();
        assert_eq!(
            run(&mut session, "SELECT COUNT(*) FROM t_same_key_3"),
            ["2"]
        );
        run(&mut session, "DROP TABLE t, T_SAME_KEY, t_same_key_3");
        drop(session);
        drop(create(&dir.0, &long));
        let mut session = Session::open(&dir.0).unwrap();
        let sql = format!("SELECT COUNT(*) FROM {}_same_key", &long[..55]);
        assert_eq!(run(&mut session, &sql), ["2"]);
    }

    /// Older builds must not write such keys, but other databases stay readable for them.
    #[test]
    fn only_a_timestamp_primary_key_needs_the_catalog_section() {
        for (columns, needs) in [
            ("at TIMESTAMP PRIMARY KEY", true),
            ("at DATETIME PRIMARY KEY, t TIMESTAMP, KEY (t)", false),
            ("at TIMESTAMP, n INT, PRIMARY KEY (at, n)", false),
        ] {
            let dir = TempDir::new("section");
            let mut session = Session::open(&dir.0).unwrap();
            run(&mut session, &format!("CREATE TABLE t ({columns})"));
            drop(session);
            let store = PersistentStore::open(&dir.0).unwrap();
            let payload = |utc| {
                let mut revisions = index_rebuild::KeyRevisions::CURRENT;
                revisions.utc = utc;
                encode_catalog_with_revision(
                    &store.entries,
                    &[],
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    None,
                    &BTreeSet::new(),
                    &BTreeMap::new(),
                    false,
                    &BTreeMap::new(),
                    revisions,
                    &mut FastMap::default(),
                )
                .unwrap()
            };
            assert_eq!(payload(0) != payload(UTC_KEY_REVISION), needs, "{columns}");
        }
    }
}
