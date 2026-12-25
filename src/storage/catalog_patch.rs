//! Changes the counters and roots of one table in the stored catalog without encoding all of it.
//!
//! Each insert into a table with `AUTO_INCREMENT` moves a counter that the catalog holds, under
//! the lock that all sessions share. The pages are the same ones, and have the same bytes, as if
//! the catalog had been encoded again.

use super::pager::PageAccess;
use super::{
    CATALOG_PAGE_CAPACITY, CatalogEntry, INVALID_PAGE_ID, KeyRevisions, OverlayPager,
    PAGE_HEADER_SIZE, PageHeader, PageType, PersistentStore, StorageError, TableStats, TriggerDef,
    TxOverlay, ViewDef,
};
use crate::catalog::NamedCollation;
use crate::fast_hash::FastMap;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// The parts of a catalog that was encoded, and where the record of each table starts in it.
///
/// It holds on to the parts, so that the same address means the same content.
#[derive(Debug)]
pub(super) struct EncodedCatalog {
    entries: Arc<BTreeMap<String, Arc<CatalogEntry>>>,
    views: Arc<BTreeMap<String, ViewDef>>,
    triggers: Arc<BTreeMap<String, TriggerDef>>,
    databases: Arc<BTreeSet<String>>,
    database_collations: Arc<BTreeMap<String, NamedCollation>>,
    table_stats: Arc<BTreeMap<String, TableStats>>,
    default_db: Option<String>,
    databases_explicit: bool,
    pending_drops: Vec<u32>,
    key_revisions: KeyRevisions,
    places: FastMap<u32, usize>,
}

impl EncodedCatalog {
    pub(super) fn new(
        overlay: &TxOverlay,
        key_revisions: KeyRevisions,
        places: FastMap<u32, usize>,
    ) -> Self {
        Self {
            entries: Arc::clone(&overlay.staged_entries),
            views: Arc::clone(&overlay.staged_views),
            triggers: Arc::clone(&overlay.staged_triggers),
            databases: Arc::clone(&overlay.staged_databases),
            database_collations: Arc::clone(&overlay.staged_database_collations),
            table_stats: Arc::clone(&overlay.staged_table_stats),
            default_db: overlay.staged_default_db.clone(),
            databases_explicit: overlay.staged_databases_explicit,
            pending_drops: overlay.staged_pending_drops.clone(),
            key_revisions,
            places,
        }
    }

    /// Whether `overlay` has this catalog, but for its tables, which were `entries` before.
    fn is_of(
        &self,
        overlay: &TxOverlay,
        entries: &Arc<BTreeMap<String, Arc<CatalogEntry>>>,
        key_revisions: KeyRevisions,
    ) -> bool {
        Arc::ptr_eq(&self.entries, entries)
            && Arc::ptr_eq(&self.views, &overlay.staged_views)
            && Arc::ptr_eq(&self.triggers, &overlay.staged_triggers)
            && Arc::ptr_eq(&self.databases, &overlay.staged_databases)
            && Arc::ptr_eq(
                &self.database_collations,
                &overlay.staged_database_collations,
            )
            && Arc::ptr_eq(&self.table_stats, &overlay.staged_table_stats)
            && self.default_db == overlay.staged_default_db
            && self.databases_explicit == overlay.staged_databases_explicit
            && self.pending_drops == overlay.staged_pending_drops
            && self.key_revisions == key_revisions
    }
}

/// The bytes that the record of a table starts with: what an insert changes, and the name.
pub(super) fn record_start(name: &str, entry: &CatalogEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(31 + name.len());
    out.extend_from_slice(&entry.table_id.to_le_bytes());
    out.push(entry.layout_mode as u8);
    out.extend_from_slice(&entry.root_page_id.to_le_bytes());
    out.extend_from_slice(&entry.pk_index_root_page.to_le_bytes());
    out.extend_from_slice(&entry.next_row_id.to_le_bytes());
    out.extend_from_slice(&entry.next_auto_inc.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out
}

impl PersistentStore {
    /// Writes what [`record_start`] has of `table`, the only table that differs from
    /// `old_entries`, and only in that. Returns `false`, with nothing written, if the stored
    /// catalog is not the one that was encoded last.
    pub(super) fn patch_catalog(
        &mut self,
        overlay: &mut TxOverlay,
        old_entries: &Arc<BTreeMap<String, Arc<CatalogEntry>>>,
        table: &str,
    ) -> Result<bool, StorageError> {
        let (Some(old), Some(new)) = (old_entries.get(table), overlay.staged_entries.get(table))
        else {
            return Ok(false);
        };
        let place = (self.encoded_catalog.as_ref())
            .filter(|encoded| encoded.is_of(overlay, old_entries, self.key_revisions))
            .and_then(|encoded| encoded.places.get(&old.table_id));
        let Some(&place) = place else {
            return Ok(false);
        };
        let (old, new) = (record_start(table, old), record_start(table, new));
        let head = overlay.staged_superblock.catalog_root_page;
        let mut pager = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
        if !replace_in_chain(&mut pager, head, place, &old, &new)? {
            return Ok(false);
        }
        overlay.has_writes = true;
        if let Some(encoded) = &mut self.encoded_catalog {
            encoded.entries = Arc::clone(&overlay.staged_entries);
        }
        Ok(true)
    }
}

/// Replaces `old` at `place` of the catalog that starts at page `head` with `new`, which is as
/// long. Returns `false`, with nothing written, if something else is there.
fn replace_in_chain<P: PageAccess + ?Sized>(
    pager: &mut P,
    head: u32,
    place: usize,
    old: &[u8],
    new: &[u8],
) -> Result<bool, StorageError> {
    let end = place + old.len();
    // The page and the bytes of it, for each page that has a part.
    let mut parts = Vec::with_capacity(2);
    let (mut pid, mut start) = (head, 0);
    while start < end {
        if pid == INVALID_PAGE_ID {
            return Ok(false);
        }
        let page = pager.read_page(pid)?;
        let header = PageHeader::decode(page, pid)?;
        let len = header.aux0 as usize;
        // All pages but the last are full, so this also ends in a chain that is a circle.
        if header.page_type != PageType::CatalogPage || len == 0 || len > CATALOG_PAGE_CAPACITY {
            return Ok(false);
        }
        let (from, to) = (place.max(start), end.min(start + len));
        if from < to {
            let in_page = PAGE_HEADER_SIZE + from - start..PAGE_HEADER_SIZE + to - start;
            if page[in_page.clone()] != old[from - place..to - place] {
                return Ok(false);
            }
            parts.push((pid, in_page, from - place..to - place));
        }
        start += len;
        pid = header.aux1;
    }
    for (pid, in_page, in_record) in parts {
        if old[in_record.clone()] == new[in_record.clone()] {
            continue;
        }
        let mut page = Box::new(*pager.read_page(pid)?);
        page[in_page].copy_from_slice(&new[in_record]);
        pager.write_page(pid, page)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::replace_in_chain;
    use crate::catalog::ColumnDef;

    /// The bytes of the stored catalog, and what they must be for what the store has in memory.
    fn stored_and_expected(store: &mut PersistentStore) -> (Vec<u8>, Vec<u8>) {
        let head = store.pager.superblock().catalog_root_page;
        let (stored, _) = read_catalog_pages(&mut store.pager, head).unwrap();
        let expected = encode_catalog(
            &store.entries,
            &store.pending_drop_roots,
            &store.views,
            &store.triggers,
            store.default_db.as_deref(),
            &store.databases,
            &store.database_collations,
            store.databases_explicit,
            &store.table_stats,
        )
        .unwrap();
        (stored, expected)
    }

    fn schema(name: &str) -> TableSchema {
        TableSchema {
            name: name.to_owned(),
            columns: vec![ColumnDef {
                name: "id".to_owned(),
                col_type: ColumnType::BigInt,
                temporal_fsp: 0,
                not_null: true,
                primary_key: true,
                auto_increment: true,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: Collation::Binary,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            }],
            pk_index: Some(0),
            pk_columns: vec![0],
            indexes: Vec::new(),
            column_defaults: vec![None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        }
    }

    fn insert(store: &mut PersistentStore, table: &str, id: i64) -> TxOverlay {
        let mut overlay = store.begin_overlay().unwrap();
        let key = crate::storage::format::encode_i64_key(id).to_vec();
        store
            .insert_rows_in_tx(
                &mut overlay,
                table,
                vec![(Some(key), vec![Value::BigInt(id)])],
            )
            .unwrap();
        overlay
    }

    #[test]
    fn a_patched_catalog_has_the_bytes_of_an_encoded_one() {
        let (mut store, _) = PersistentStore::open_with_stores(
            Box::new(crate::storage::pager::MemPageStore::new()),
            Box::new(crate::storage::wal::MemWalStore::new()),
            PersistentStoreConfig::default(),
        )
        .unwrap();
        // The records lie across the ends of pages, too.
        let name = |i: usize| format!("t{i}_{}", "x".repeat(20 + i % 13));
        const TABLES: usize = 200;
        for i in 0..TABLES {
            store.create_table(schema(&name(i))).unwrap();
        }
        let pages = |store: &mut PersistentStore| {
            let head = store.pager.superblock().catalog_root_page;
            read_catalog_pages(&mut store.pager, head).unwrap().1.len()
        };
        assert!(pages(&mut store) > 2);
        const MARK: u32 = u32::MAX;
        let mut patched = 0;
        for round in 1..=3 {
            for i in 0..TABLES {
                if let Some(encoded) = &mut store.encoded_catalog {
                    encoded.places.insert(MARK, 0);
                }
                let mut overlay = insert(&mut store, &name(i), round);
                let kept = (store.encoded_catalog.as_ref())
                    .is_some_and(|encoded| encoded.places.contains_key(&MARK));
                patched += usize::from(kept);
                if i % 7 == 3 {
                    // Given up: the next insert must not build on it.
                    overlay = insert(&mut store, &name(i), round);
                }
                store.commit_overlay_owned(overlay).unwrap();
            }
            let (stored, expected) = stored_and_expected(&mut store);
            assert!(stored == expected, "round {round}");
        }
        assert!(patched > TABLES * 2, "only {patched} were patched");
        for i in 0..TABLES {
            assert_eq!(store.get_entry(&name(i)).unwrap().next_auto_inc, 4);
        }
    }

    #[test]
    fn a_patch_wants_the_old_bytes_in_their_place() {
        let mut pager =
            Pager::open(Box::new(crate::storage::pager::MemPageStore::new()), 64).unwrap();
        let payload: Vec<u8> = (0..CATALOG_PAGE_CAPACITY * 2 + 100)
            .map(|i| (i % 251) as u8)
            .collect();
        let head = write_catalog_pages(&mut pager, &payload, Vec::new()).unwrap();
        for place in [
            0,
            CATALOG_PAGE_CAPACITY - 7,
            CATALOG_PAGE_CAPACITY * 2 - 1,
            payload.len() - 40,
        ] {
            let old = payload[place..place + 40].to_vec();
            let new: Vec<u8> = old.iter().map(|b| b ^ 0x55).collect();
            assert!(!replace_in_chain(&mut pager, head, place, &new, &old).unwrap());
            assert!(read_catalog_pages(&mut pager, head).unwrap().0 == payload);
            assert!(replace_in_chain(&mut pager, head, place, &old, &new).unwrap());
            let mut expected = payload.clone();
            expected[place..place + 40].copy_from_slice(&new);
            assert!(read_catalog_pages(&mut pager, head).unwrap().0 == expected);
            assert!(replace_in_chain(&mut pager, head, place, &new, &old).unwrap());
        }
        // Past the end.
        let old = payload[payload.len() - 40..].to_vec();
        assert!(!replace_in_chain(&mut pager, head, payload.len() - 39, &old, &old).unwrap());
    }
}
