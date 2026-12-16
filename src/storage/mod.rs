pub mod btree;
pub mod format;
pub mod pager;
pub mod tx;
pub mod wal;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use crate::catalog::{ColumnDef, TableSchema};
use crate::storage::btree::{BTree, BTreeStats};
use crate::storage::format::{
    INVALID_PAGE_ID, PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, PageType, StorageError, Superblock,
    decode_row, encode_row, encode_u64_key,
};
use crate::storage::pager::{
    DEFAULT_MAX_CACHED_PAGES, FilePageStore, PageAccess, PageStore, Pager,
};
use crate::storage::tx::{
    DEFAULT_CHECKPOINT_WAL_BYTES, DEFAULT_MAX_TX_DIRTY_PAGES, OverlayPager, ReadOverlayPager,
    StagedCommitTicket, TxOverlay, WalCoordinator, WalMetrics, WalPublishAction, WriteGate,
};
use crate::storage::wal::{
    FileWalStore, MemWalStore, RecoveryReport, WAL_HEADER_SIZE, WalHeader, WalStore,
};
use crate::types::{ColumnType, Value};

const CATALOG_FORMAT_VERSION: u32 = 1;
const CATALOG_PAGE_CAPACITY: usize = PAGE_SIZE - PAGE_HEADER_SIZE;
const COL_TYPE_INT: u8 = 1;
const COL_TYPE_BIGINT: u8 = 2;
const COL_TYPE_VARCHAR: u8 = 3;
const COL_FLAG_NOT_NULL: u8 = 0x01;
const COL_FLAG_PRIMARY_KEY: u8 = 0x02;

/// Encoded primary/RowID key paired with a decoded typed row.
pub type KeyedRow = (Vec<u8>, Vec<Value>);

/// Configuration parameters for opening a persistent Stage 4 store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistentStoreConfig {
    pub max_cached_pages: usize,
    pub max_tx_dirty_pages: usize,
    pub checkpoint_wal_bytes: u64,
}

impl Default for PersistentStoreConfig {
    fn default() -> Self {
        Self {
            max_cached_pages: DEFAULT_MAX_CACHED_PAGES,
            max_tx_dirty_pages: DEFAULT_MAX_TX_DIRTY_PAGES,
            checkpoint_wal_bytes: DEFAULT_CHECKPOINT_WAL_BYTES,
        }
    }
}

/// Primary table storage layout mode (selected in Gate B E05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TableLayoutMode {
    /// Clustered B+ tree keyed directly by primary key bytes (Gate B E05 default for compact PKs).
    Clustered = 1,
    /// Monotonic 64-bit RowID B+ tree (heap tables in Stage 3; reserved for wide-PK RowID mode in Stage 5).
    RowId = 2,
}

impl TableLayoutMode {
    fn from_u8(raw: u8, page_id: u32) -> Result<Self, StorageError> {
        match raw {
            1 => Ok(Self::Clustered),
            2 => Ok(Self::RowId),
            other => Err(StorageError::CorruptPage {
                page_id,
                reason: format!("unknown table layout mode {other}"),
            }),
        }
    }
}

/// Persistent catalog metadata for a single table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub table_id: u32,
    pub schema: TableSchema,
    pub layout_mode: TableLayoutMode,
    pub root_page_id: u32,
    pub next_row_id: u64,
}

/// Whole-database integrity and storage statistics returned by `PersistentStore::verify_integrity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreStats {
    pub total_pages: u32,
    pub catalog_pages: u32,
    pub free_pages: u32,
    pub tables: BTreeMap<String, BTreeStats>,
}

#[derive(Debug)]
struct StagedTx {
    commit_lsn: u64,
    dirty_pages: Vec<(u32, Box<[u8; PAGE_SIZE]>)>,
    superblock: Option<Superblock>,
    entries: Option<BTreeMap<String, CatalogEntry>>,
}

/// Persistent table and catalog storage engine backed by checksummed 8 KiB B+ tree pages,
/// a binary Redo WAL with `0.25 ms` adaptive bounded group commit, and private `TxOverlay` buffers.
#[derive(Debug)]
pub struct PersistentStore {
    pager: Pager,
    entries: BTreeMap<String, CatalogEntry>,
    staged: VecDeque<StagedTx>,
    staged_pages: HashMap<u32, Box<[u8; PAGE_SIZE]>>,
    staged_epoch: u64,
    wal: Arc<WalCoordinator>,
    write_gate: Arc<WriteGate>,
    halted_error: Option<String>,
    max_tx_dirty_pages: usize,
    needs_page0_in_wal: bool,
}

impl PersistentStore {
    /// Opens or creates a persistent database inside `data_dir` with default cache and WAL bounds,
    /// running crash recovery BEFORE `Pager::open()`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_config(data_dir, PersistentStoreConfig::default())
    }

    /// Opens or creates a persistent database inside `data_dir` with an explicit page cache bound.
    pub fn open_with_cache(
        data_dir: impl AsRef<Path>,
        max_cached_pages: usize,
    ) -> Result<Self, StorageError> {
        Self::open_with_config(
            data_dir,
            PersistentStoreConfig {
                max_cached_pages,
                ..PersistentStoreConfig::default()
            },
        )
    }

    /// Opens or creates a persistent database inside `data_dir` with explicit cache, tx, and WAL config.
    pub fn open_with_config(
        data_dir: impl AsRef<Path>,
        config: PersistentStoreConfig,
    ) -> Result<Self, StorageError> {
        let dir = data_dir.as_ref();
        let page_store = FilePageStore::open(dir)?;
        let wal_store = FileWalStore::open(dir)?;
        let (store, _report) =
            Self::open_with_stores(Box::new(page_store), Box::new(wal_store), config)?;
        Ok(store)
    }

    /// Runs Redo WAL recovery on raw `(page_store, wal_store)` BEFORE `Pager::open()`, then opens
    /// the verified database and returns `(PersistentStore, RecoveryReport)`.
    pub fn open_with_stores(
        mut page_store: Box<dyn PageStore>,
        mut wal_store: Box<dyn WalStore>,
        config: PersistentStoreConfig,
    ) -> Result<(Self, RecoveryReport), StorageError> {
        // 1. Crash recovery runs on raw stores BEFORE Pager::open() validates Page 0!
        let report = wal::recover(page_store.as_mut(), wal_store.as_mut())?;

        // 2. Open Pager and verify Page 0 Superblock & catalog chain.
        let mut pager = Pager::open(page_store, config.max_cached_pages)?;
        pager.set_flush_on_drop(false);

        let catalog_root = pager.superblock().catalog_root_page;
        let total_pages = pager.superblock().total_pages;
        let entries = if catalog_root == INVALID_PAGE_ID {
            BTreeMap::new()
        } else {
            let (payload, _) = read_catalog_pages(&mut pager, catalog_root)?;
            decode_catalog(&payload, total_pages, catalog_root)?
        };

        // 3. Initialize a fresh 32-byte WAL header if the WAL file was newly created or 0 bytes.
        if report.needs_wal_init {
            let hdr = WalHeader::new(report.wal_generation).encode();
            wal_store.reset(&hdr)?;
        }

        let wal_len = wal_store.len()?;
        let synced_lsn = report.last_lsn.max(pager.superblock().checkpoint_lsn);
        let next_lsn = synced_lsn.saturating_add(1);
        let next_tx_id = report.last_tx_id.saturating_add(1);
        let write_gate = Arc::new(WriteGate::new());
        let wal = Arc::new(WalCoordinator::new(
            wal_store,
            Arc::clone(&write_gate),
            report.wal_generation,
            next_lsn,
            next_tx_id,
            synced_lsn,
            wal_len,
            config.checkpoint_wal_bytes,
        ));

        let store = Self {
            pager,
            entries,
            staged: VecDeque::new(),
            staged_pages: HashMap::new(),
            staged_epoch: 0,
            wal,
            write_gate,
            halted_error: None,
            max_tx_dirty_pages: config.max_tx_dirty_pages.max(1),
            needs_page0_in_wal: wal_len <= WAL_HEADER_SIZE as u64,
        };
        Ok((store, report))
    }

    /// Wraps an already-opened `Pager` paired with an in-memory WAL (backward-compatible helper).
    pub fn open_with_pager(mut pager: Pager) -> Result<Self, StorageError> {
        pager.set_flush_on_drop(false);
        let catalog_root = pager.superblock().catalog_root_page;
        let total_pages = pager.superblock().total_pages;
        let entries = if catalog_root == INVALID_PAGE_ID {
            BTreeMap::new()
        } else {
            let (payload, _) = read_catalog_pages(&mut pager, catalog_root)?;
            decode_catalog(&payload, total_pages, catalog_root)?
        };

        let mut wal_store = MemWalStore::new();
        let hdr = WalHeader::new(1).encode();
        wal_store.reset(&hdr)?;

        let synced_lsn = pager.superblock().checkpoint_lsn;
        let write_gate = Arc::new(WriteGate::new());
        let wal = Arc::new(WalCoordinator::new(
            Box::new(wal_store),
            Arc::clone(&write_gate),
            1,
            synced_lsn.saturating_add(1),
            1,
            synced_lsn,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        ));

        Ok(Self {
            pager,
            entries,
            staged: VecDeque::new(),
            staged_pages: HashMap::new(),
            staged_epoch: 0,
            wal,
            write_gate,
            halted_error: None,
            max_tx_dirty_pages: DEFAULT_MAX_TX_DIRTY_PAGES,
            needs_page0_in_wal: true,
        })
    }

    pub fn pager(&self) -> &Pager {
        &self.pager
    }

    pub fn pager_mut(&mut self) -> &mut Pager {
        &mut self.pager
    }

    pub fn wal_coordinator(&self) -> Arc<WalCoordinator> {
        Arc::clone(&self.wal)
    }

    pub fn write_gate(&self) -> Arc<WriteGate> {
        Arc::clone(&self.write_gate)
    }

    pub fn wal_metrics(&self) -> WalMetrics {
        self.wal.metrics()
    }

    pub fn is_halted(&self) -> bool {
        self.halted_error.is_some() || self.wal.is_halted()
    }

    pub fn set_checkpoint_wal_bytes(&self, bytes: u64) {
        self.wal.set_checkpoint_wal_bytes(bytes);
    }

    pub fn set_max_tx_dirty_pages(&mut self, max_pages: usize) {
        self.max_tx_dirty_pages = max_pages.max(1);
    }

    pub fn table_count(&self) -> usize {
        self.entries.len()
    }

    pub fn table_names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    pub fn get_entry(&self, name: &str) -> Option<&CatalogEntry> {
        self.entries.get(name)
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let catalog_bytes: usize = self
            .entries
            .values()
            .map(|e| {
                std::mem::size_of::<CatalogEntry>()
                    + e.schema.name.capacity()
                    + e.schema.columns.len() * std::mem::size_of::<ColumnDef>()
            })
            .sum();
        self.pager.estimated_memory_bytes() + catalog_bytes
    }

    fn latest_superblock_for_writer(&self) -> Superblock {
        for tx in self.staged.iter().rev() {
            if let Some(sb) = tx.superblock {
                return sb;
            }
        }
        *self.pager.superblock()
    }

    fn latest_entries_for_writer(&self) -> &BTreeMap<String, CatalogEntry> {
        for tx in self.staged.iter().rev() {
            if let Some(ref entries) = tx.entries {
                return entries;
            }
        }
        &self.entries
    }

    /// Creates a new private `TxOverlay` snapshotting the latest committed/staged state.
    pub fn begin_overlay(&self) -> Result<TxOverlay, StorageError> {
        if let Some(ref halted) = self.halted_error {
            return Err(StorageError::WalHalted(halted.clone()));
        }
        if self.wal.is_halted() {
            return Err(StorageError::WalHalted(
                "WAL halted after uncertain sync failure".to_owned(),
            ));
        }
        Ok(TxOverlay::new(
            self.latest_superblock_for_writer(),
            self.latest_entries_for_writer().clone(),
            self.staged_epoch,
            self.max_tx_dirty_pages,
        ))
    }

    /// Looks up one row by its encoded B+ tree key, optionally reading through `overlay`.
    pub fn get_row_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        key: &[u8],
    ) -> Result<Option<Vec<Value>>, StorageError> {
        match overlay {
            Some(ov) => {
                let (root_page_id, columns) = {
                    let entry = ov.staged_entries.get(table_name).ok_or_else(|| {
                        StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        }
                    })?;
                    (entry.root_page_id, entry.schema.columns.clone())
                };
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                let Some(raw) = BTree::get(&mut reader, root_page_id, key)? else {
                    return Ok(None);
                };
                Ok(Some(decode_row(&raw, &columns)?))
            }
            None => self.get_row(table_name, key),
        }
    }

    /// Checks whether `key` exists in `table_name`, optionally reading through `overlay`.
    pub fn contains_key_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        key: &[u8],
    ) -> Result<bool, StorageError> {
        match overlay {
            Some(ov) => {
                let root_page_id = ov
                    .staged_entries
                    .get(table_name)
                    .ok_or_else(|| StorageError::CorruptPage {
                        page_id: 0,
                        reason: format!("missing catalog entry for table '{table_name}'"),
                    })?
                    .root_page_id;
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::contains_key(&mut reader, root_page_id, key)
            }
            None => self.contains_key(table_name, key),
        }
    }

    /// Scans all `(encoded_key, decoded_row)` entries, optionally reading through `overlay`.
    pub fn scan_rows_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
    ) -> Result<Vec<KeyedRow>, StorageError> {
        match overlay {
            Some(ov) => {
                let (root_page_id, columns) = {
                    let entry = ov.staged_entries.get(table_name).ok_or_else(|| {
                        StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        }
                    })?;
                    (entry.root_page_id, entry.schema.columns.clone())
                };
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                let raw_entries = BTree::scan_all(&mut reader, root_page_id)?;
                let mut out = Vec::with_capacity(raw_entries.len());
                for (key, val_bytes) in raw_entries {
                    let row = decode_row(&val_bytes, &columns)?;
                    out.push((key, row));
                }
                Ok(out)
            }
            None => self.scan_rows(table_name),
        }
    }

    /// Creates a new table exclusively inside `overlay` (no writes to `Pager::cache` or `rustsql.db`).
    pub fn create_table_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        schema: TableSchema,
    ) -> Result<(), StorageError> {
        let layout_mode = if schema.pk_index.is_some() {
            TableLayoutMode::Clustered
        } else {
            TableLayoutMode::RowId
        };
        let root_page_id = {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            BTree::create(&mut op)?
        };
        let table_id = overlay.staged_superblock.next_table_id;
        overlay.staged_superblock.next_table_id =
            table_id
                .checked_add(1)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: "next_table_id overflow".to_owned(),
                })?;
        overlay.superblock_dirty = true;
        overlay.has_writes = true;

        let name = schema.name.clone();
        overlay.staged_entries.insert(
            name,
            CatalogEntry {
                table_id,
                schema,
                layout_mode,
                root_page_id,
                next_row_id: 1,
            },
        );
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Inserts rows exclusively inside `overlay`.
    pub fn insert_rows_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        rows: Vec<(Option<Vec<u8>>, Vec<Value>)>,
    ) -> Result<(), StorageError> {
        let (old_root, old_next_row_id, layout_mode) = {
            let entry = overlay.staged_entries.get(table_name).ok_or_else(|| {
                StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                }
            })?;
            (entry.root_page_id, entry.next_row_id, entry.layout_mode)
        };

        let mut root = old_root;
        let mut next_row_id = old_next_row_id;

        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for (maybe_key, row) in rows {
                let key = match (layout_mode, maybe_key) {
                    (TableLayoutMode::Clustered, Some(k)) => k,
                    (TableLayoutMode::RowId, None) => {
                        let rid = next_row_id;
                        next_row_id = next_row_id.checked_add(1).ok_or_else(|| {
                            StorageError::CorruptPage {
                                page_id: 0,
                                reason: "table RowID counter overflow".to_owned(),
                            }
                        })?;
                        encode_u64_key(rid).to_vec()
                    }
                    (TableLayoutMode::RowId, Some(k)) => k,
                    (TableLayoutMode::Clustered, None) => {
                        return Err(StorageError::CorruptPage {
                            page_id: 0,
                            reason: "missing primary key for clustered table insert".to_owned(),
                        });
                    }
                };
                let encoded = encode_row(&row);
                let (new_root, existed) = BTree::insert(&mut op, root, &key, &encoded, false)?;
                if existed {
                    return Err(StorageError::CorruptPage {
                        page_id: new_root,
                        reason: "unexpected duplicate key during pre-validated insert".to_owned(),
                    });
                }
                root = new_root;
            }
        }

        let catalog_changed = root != old_root || next_row_id != old_next_row_id;
        if let Some(entry) = overlay.staged_entries.get_mut(table_name) {
            entry.root_page_id = root;
            entry.next_row_id = next_row_id;
        }
        if catalog_changed {
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(overlay)?;
        }
        Ok(())
    }

    /// Applies pre-validated updates exclusively inside `overlay`.
    pub fn apply_updates_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        delete_keys: &[Vec<u8>],
        upserts: &[(Vec<u8>, Vec<Value>)],
    ) -> Result<(), StorageError> {
        let old_root = overlay
            .staged_entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;

        let mut root = old_root;
        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for old_key in delete_keys {
                let (new_root, _) = BTree::delete(&mut op, root, old_key)?;
                root = new_root;
            }
            for (key, new_row) in upserts {
                let encoded = encode_row(new_row);
                let (new_root, _) = BTree::insert(&mut op, root, key, &encoded, true)?;
                root = new_root;
            }
        }

        if root != old_root {
            if let Some(entry) = overlay.staged_entries.get_mut(table_name) {
                entry.root_page_id = root;
            }
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(overlay)?;
        }
        Ok(())
    }

    /// Deletes `keys` from `table_name` exclusively inside `overlay`.
    pub fn delete_keys_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        keys: &[Vec<u8>],
    ) -> Result<(), StorageError> {
        if keys.is_empty() {
            return Ok(());
        }
        let old_root = overlay
            .staged_entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;

        let mut root = old_root;
        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for key in keys {
                let (new_root, _) = BTree::delete(&mut op, root, key)?;
                root = new_root;
            }
        }

        if root != old_root {
            if let Some(entry) = overlay.staged_entries.get_mut(table_name) {
                entry.root_page_id = root;
            }
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(overlay)?;
        }
        Ok(())
    }

    /// Drops every table inside `overlay`, reclaiming all B+ tree and catalog pages.
    pub fn clear_all_tables_in_tx(&mut self, overlay: &mut TxOverlay) -> Result<(), StorageError> {
        let roots: Vec<u32> = overlay
            .staged_entries
            .values()
            .map(|e| e.root_page_id)
            .collect();
        if roots.is_empty() {
            return Ok(());
        }
        overlay.staged_entries.clear();
        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for root in roots {
                BTree::drop_tree(&mut op, root)?;
            }
        }
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    fn persist_catalog_in_tx(&mut self, overlay: &mut TxOverlay) -> Result<(), StorageError> {
        let old_head = overlay.staged_superblock.catalog_root_page;
        let old_pages = if old_head == INVALID_PAGE_ID {
            Vec::new()
        } else {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let (_, pids) = read_catalog_pages(&mut op, old_head)?;
            pids
        };

        let new_head = if overlay.staged_entries.is_empty() {
            INVALID_PAGE_ID
        } else {
            let payload = encode_catalog(&overlay.staged_entries);
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            write_catalog_pages(&mut op, &payload)?
        };

        overlay.staged_superblock.catalog_root_page = new_head;
        overlay.superblock_dirty = true;
        overlay.has_writes = true;

        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for old_pid in old_pages {
                op.free_page(old_pid)?;
            }
        }
        Ok(())
    }

    /// Stages `overlay` into the WAL group-commit queue and in-flight staged overlay WITHOUT
    /// touching `Pager::cache` or doing disk I/O!
    ///
    /// Caller should release `StoreState` lock (L2) and `WriteGate` (L1) immediately after this
    /// returns `Ok(Some(ticket))`, then wait on `WalCoordinator::wait_or_lead`.
    pub fn stage_commit(
        &mut self,
        mut overlay: TxOverlay,
    ) -> Result<Option<StagedCommitTicket>, StorageError> {
        if overlay.is_clean() {
            return Ok(None);
        }
        if let Some(ref halted) = self.halted_error {
            return Err(StorageError::WalHalted(halted.clone()));
        }
        if overlay.base_epoch != self.staged_epoch {
            return Err(StorageError::DiskFull(
                "transaction aborted because an earlier staged WAL batch failed".to_owned(),
            ));
        }

        let superblock_to_log = if overlay.superblock_dirty {
            overlay.staged_superblock.generation =
                overlay.staged_superblock.generation.saturating_add(1);
            Some(overlay.staged_superblock)
        } else if self.needs_page0_in_wal {
            Some(overlay.staged_superblock)
        } else {
            None
        };

        let dirty_pages: Vec<(u32, Box<[u8; PAGE_SIZE]>)> =
            overlay.dirty_pages.into_iter().collect();
        let enq = self.wal.enqueue_commit(dirty_pages, superblock_to_log)?;
        if superblock_to_log.is_some() {
            self.needs_page0_in_wal = false;
        }

        for (pid, img) in &enq.stamped_pages {
            self.staged_pages.insert(*pid, img.clone());
        }
        self.staged.push_back(StagedTx {
            commit_lsn: enq.commit_lsn,
            dirty_pages: enq.stamped_pages,
            superblock: overlay
                .superblock_dirty
                .then_some(overlay.staged_superblock),
            entries: overlay.catalog_dirty.then_some(overlay.staged_entries),
        });

        Ok(Some(enq.ticket))
    }

    /// Applies the post-WAL-I/O publish/abort/halt transition under `StoreState` (L2).
    /// Returns `Ok(true)` if `Pager::cache` dirty pressure exceeds 75% (checkpoint hint).
    pub fn apply_wal_action(&mut self, action: WalPublishAction) -> Result<bool, StorageError> {
        match action {
            WalPublishAction::Publish { commit_lsns } => {
                for expected_lsn in commit_lsns {
                    let Some(tx) = self.staged.pop_front() else {
                        return Err(StorageError::CorruptWal(format!(
                            "missing staged transaction for commit_lsn {expected_lsn}"
                        )));
                    };
                    if tx.commit_lsn != expected_lsn {
                        return Err(StorageError::CorruptWal(format!(
                            "staged commit_lsn {} != published commit_lsn {expected_lsn}",
                            tx.commit_lsn
                        )));
                    }
                    self.pager
                        .apply_committed_batch(tx.dirty_pages, tx.superblock)?;
                    if let Some(new_entries) = tx.entries {
                        self.entries = new_entries;
                    }
                }
                if self.staged.is_empty() {
                    self.staged_pages.clear();
                } else {
                    self.staged_pages.clear();
                    for tx in &self.staged {
                        for (pid, img) in &tx.dirty_pages {
                            self.staged_pages.insert(*pid, img.clone());
                        }
                    }
                }
                Ok(self.pager.dirty_page_count() * 4 >= self.pager.max_cached_pages() * 3)
            }
            WalPublishAction::AbortDiskFull { ticket_ids, reason } => {
                self.staged.clear();
                self.staged_pages.clear();
                self.staged_epoch = self.staged_epoch.wrapping_add(1);
                if self.wal.wal_len() <= WAL_HEADER_SIZE as u64 {
                    self.needs_page0_in_wal = true;
                }
                // L2 -> L3 atomic reset of GroupState!
                self.wal.complete_disk_full_abort(ticket_ids, reason);
                Ok(false)
            }
            WalPublishAction::Halt { ticket_ids, reason } => {
                self.halted_error = Some(reason.clone());
                self.staged.clear();
                self.staged_pages.clear();
                self.staged_epoch = self.staged_epoch.wrapping_add(1);
                // L2 -> L3 atomic halt of GroupState!
                self.wal.complete_halt(ticket_ids, reason);
                Ok(false)
            }
        }
    }

    /// Commits `overlay` durably via WAL on a single-owner `&mut PersistentStore`.
    pub fn commit_overlay_owned(&mut self, overlay: TxOverlay) -> Result<(), StorageError> {
        let Some(ticket) = self.stage_commit(overlay)? else {
            return Ok(());
        };
        let wal = Arc::clone(&self.wal);
        let res = wal.wait_or_lead(ticket, |action| self.apply_wal_action(action))?;
        if res.needs_checkpoint {
            self.checkpoint()?;
        }
        Ok(())
    }

    /// Flushes committed dirty pages + Superblock to `rustsql.db` (`PageStore::sync_all()` — Sync #1).
    /// Returns `Ok(true)` if a checkpoint occurred and the caller should record the WAL `Checkpoint`
    /// frame + recycle WAL (Sync #2), or `Ok(false)` if the store was already clean.
    pub fn checkpoint_flush_only(&mut self, checkpoint_lsn: u64) -> Result<bool, StorageError> {
        if let Some(ref halted) = self.halted_error {
            return Err(StorageError::WalHalted(halted.clone()));
        }
        let needs_work =
            self.pager.has_dirty_pages() || self.wal.wal_len() > WAL_HEADER_SIZE as u64;
        if !needs_work {
            return Ok(false);
        }
        self.pager.checkpoint_flush(checkpoint_lsn)?;
        Ok(true)
    }

    /// Marks that the next commit in the newly recycled WAL generation should include Page 0.
    pub fn mark_wal_recycled(&mut self) {
        self.needs_page0_in_wal = true;
    }

    /// Performs a complete 2-sync checkpoint (`rustsql.db` flush + sync -> WAL `Checkpoint` frame +
    /// recycle) on a single-owner `&mut PersistentStore`.
    pub fn checkpoint(&mut self) -> Result<(), StorageError> {
        if let Some(ref halted) = self.halted_error {
            return Err(StorageError::WalHalted(halted.clone()));
        }
        let synced_lsn = self.wal.synced_lsn();
        if !self.checkpoint_flush_only(synced_lsn)? {
            return Ok(());
        }
        self.wal.record_checkpoint_and_recycle(synced_lsn)?;
        self.needs_page0_in_wal = true;
        Ok(())
    }

    /// Creates a new persistent table with its own B+ tree root page and commits it durably via WAL.
    pub fn create_table(&mut self, schema: TableSchema) -> Result<&CatalogEntry, StorageError> {
        let name = schema.name.clone();
        let mut overlay = self.begin_overlay()?;
        self.create_table_in_tx(&mut overlay, schema)?;
        self.commit_overlay_owned(overlay)?;
        Ok(self.entries.get(&name).expect("just committed"))
    }

    /// Looks up one committed row by its encoded B+ tree key.
    pub fn get_row(
        &mut self,
        table_name: &str,
        key: &[u8],
    ) -> Result<Option<Vec<Value>>, StorageError> {
        let (root_page_id, columns) = {
            let entry = self
                .entries
                .get(table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
            (entry.root_page_id, entry.schema.columns.clone())
        };

        let Some(raw) = BTree::get(&mut self.pager, root_page_id, key)? else {
            return Ok(None);
        };
        let row = decode_row(&raw, &columns)?;
        Ok(Some(row))
    }

    /// Checks whether `key` exists in committed `table_name` without loading overflow pages.
    pub fn contains_key(&mut self, table_name: &str, key: &[u8]) -> Result<bool, StorageError> {
        let root_page_id = self
            .entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;
        BTree::contains_key(&mut self.pager, root_page_id, key)
    }

    /// Scans all committed `(encoded_key, decoded_row)` entries in ascending B+ tree key order.
    pub fn scan_rows(&mut self, table_name: &str) -> Result<Vec<KeyedRow>, StorageError> {
        let (root_page_id, columns) = {
            let entry = self
                .entries
                .get(table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
            (entry.root_page_id, entry.schema.columns.clone())
        };

        let raw_entries = BTree::scan_all(&mut self.pager, root_page_id)?;
        let mut out = Vec::with_capacity(raw_entries.len());
        for (key, val_bytes) in raw_entries {
            let row = decode_row(&val_bytes, &columns)?;
            out.push((key, row));
        }
        Ok(out)
    }

    /// Inserts pre-validated rows into `table_name` as one atomic WAL-committed transaction.
    pub fn insert_rows(
        &mut self,
        table_name: &str,
        rows: Vec<(Option<Vec<u8>>, Vec<Value>)>,
    ) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        self.insert_rows_in_tx(&mut overlay, table_name, rows)?;
        self.commit_overlay_owned(overlay)
    }

    /// Applies pre-validated updates as one atomic WAL-committed transaction.
    pub fn apply_updates(
        &mut self,
        table_name: &str,
        delete_keys: &[Vec<u8>],
        upserts: &[(Vec<u8>, Vec<Value>)],
    ) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        self.apply_updates_in_tx(&mut overlay, table_name, delete_keys, upserts)?;
        self.commit_overlay_owned(overlay)
    }

    /// Deletes all `keys` from `table_name` as one atomic WAL-committed transaction.
    pub fn delete_keys(&mut self, table_name: &str, keys: &[Vec<u8>]) -> Result<(), StorageError> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut overlay = self.begin_overlay()?;
        self.delete_keys_in_tx(&mut overlay, table_name, keys)?;
        self.commit_overlay_owned(overlay)
    }

    /// Drops every table in the store as one atomic WAL-committed transaction.
    pub fn clear_all_tables(&mut self) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        self.clear_all_tables_in_tx(&mut overlay)?;
        self.commit_overlay_owned(overlay)
    }

    pub fn flush_dirty_pages(&mut self) -> Result<(), StorageError> {
        self.checkpoint()
    }

    pub fn flush_and_sync(&mut self) -> Result<(), StorageError> {
        self.checkpoint()
    }

    pub fn table_stats(&mut self, table_name: &str) -> Result<BTreeStats, StorageError> {
        let root_page_id = self
            .entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;
        BTree::stats(&mut self.pager, root_page_id)
    }

    /// Verifies the entire database: superblock, catalog chain, free-list chain, every table's
    /// B+ tree + overflow chains, and complete page accounting (zero leaked or shared pages).
    pub fn verify_integrity(&mut self) -> Result<StoreStats, StorageError> {
        let total_pages = self.pager.superblock().total_pages;
        let catalog_root = self.pager.superblock().catalog_root_page;

        let mut accounted: HashSet<u32> = HashSet::with_capacity(total_pages as usize);

        // 1. Verify catalog page chain.
        let catalog_page_ids = if catalog_root == INVALID_PAGE_ID {
            Vec::new()
        } else {
            let (_, pids) = read_catalog_pages(&mut self.pager, catalog_root)?;
            pids
        };
        for &pid in &catalog_page_ids {
            if !accounted.insert(pid) {
                return Err(StorageError::CorruptPage {
                    page_id: pid,
                    reason: "duplicate page in catalog chain".to_owned(),
                });
            }
        }

        // 2. Verify free-list chain.
        let free_ids = self.pager.verify_free_list()?;
        for &pid in &free_ids {
            if !accounted.insert(pid) {
                return Err(StorageError::CorruptPage {
                    page_id: pid,
                    reason: format!("page {pid} appears in both catalog and free-list"),
                });
            }
        }

        // 3. Verify every table's B+ tree and overflow chains.
        let table_roots: Vec<(String, u32)> = self
            .entries
            .iter()
            .map(|(name, e)| (name.clone(), e.root_page_id))
            .collect();
        let mut table_stats = BTreeMap::new();
        for (name, root_pid) in table_roots {
            let (stats, owned) = BTree::verify_integrity(&mut self.pager, root_pid)?;
            for pid in owned {
                if !accounted.insert(pid) {
                    return Err(StorageError::CorruptPage {
                        page_id: pid,
                        reason: format!(
                            "page {pid} double-owned (conflict while verifying table '{name}')"
                        ),
                    });
                }
            }
            table_stats.insert(name, stats);
        }

        // 4. Verify zero leaked pages across 1..total_pages.
        let expected_data_pages = (total_pages - 1) as usize;
        if accounted.len() != expected_data_pages {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "page accounting mismatch: accounted {} pages, expected {expected_data_pages} (leaked pages detected)",
                    accounted.len()
                ),
            });
        }

        Ok(StoreStats {
            total_pages,
            catalog_pages: catalog_page_ids.len() as u32,
            free_pages: free_ids.len() as u32,
            tables: table_stats,
        })
    }
}

fn encode_catalog(entries: &BTreeMap<String, CatalogEntry>) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&CATALOG_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());

    for entry in entries.values() {
        out.extend_from_slice(&entry.table_id.to_le_bytes());
        out.push(entry.layout_mode as u8);
        out.extend_from_slice(&entry.root_page_id.to_le_bytes());
        out.extend_from_slice(&entry.next_row_id.to_le_bytes());

        let name_bytes = entry.schema.name.as_bytes();
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);

        match entry.schema.pk_index {
            Some(pk_idx) => {
                out.push(1);
                out.extend_from_slice(&(pk_idx as u16).to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u16.to_le_bytes());
            }
        }

        out.extend_from_slice(&(entry.schema.columns.len() as u16).to_le_bytes());
        for col in &entry.schema.columns {
            let col_name = col.name.as_bytes();
            out.extend_from_slice(&(col_name.len() as u16).to_le_bytes());
            out.extend_from_slice(col_name);

            let (type_tag, type_arg) = match col.col_type {
                ColumnType::Int => (COL_TYPE_INT, 0u32),
                ColumnType::BigInt => (COL_TYPE_BIGINT, 0u32),
                ColumnType::Varchar(n) => (COL_TYPE_VARCHAR, n),
            };
            out.push(type_tag);
            out.extend_from_slice(&type_arg.to_le_bytes());

            let mut flags = 0u8;
            if col.not_null {
                flags |= COL_FLAG_NOT_NULL;
            }
            if col.primary_key {
                flags |= COL_FLAG_PRIMARY_KEY;
            }
            out.push(flags);
        }
    }

    out
}

fn decode_catalog(
    bytes: &[u8],
    total_pages: u32,
    catalog_root: u32,
) -> Result<BTreeMap<String, CatalogEntry>, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage {
        page_id: catalog_root,
        reason,
    };

    let read_exact_slice = |pos: &mut usize, n: usize| -> Result<&[u8], StorageError> {
        let end = pos
            .checked_add(n)
            .ok_or_else(|| corrupt("catalog offset overflow".to_owned()))?;
        let slice = bytes
            .get(*pos..end)
            .ok_or_else(|| corrupt(format!("catalog truncated at offset {}", *pos)))?;
        *pos = end;
        Ok(slice)
    };

    let mut pos = 0usize;
    let ver_bytes = read_exact_slice(&mut pos, 4)?;
    let ver = u32::from_le_bytes([ver_bytes[0], ver_bytes[1], ver_bytes[2], ver_bytes[3]]);
    if ver != CATALOG_FORMAT_VERSION {
        return Err(corrupt(format!(
            "unsupported catalog payload version {ver}"
        )));
    }

    let tc_bytes = read_exact_slice(&mut pos, 4)?;
    let table_count =
        u32::from_le_bytes([tc_bytes[0], tc_bytes[1], tc_bytes[2], tc_bytes[3]]) as usize;
    let mut entries = BTreeMap::new();

    for _ in 0..table_count {
        let tid_b = read_exact_slice(&mut pos, 4)?;
        let table_id = u32::from_le_bytes([tid_b[0], tid_b[1], tid_b[2], tid_b[3]]);

        let mode_b = read_exact_slice(&mut pos, 1)?[0];
        let layout_mode = TableLayoutMode::from_u8(mode_b, catalog_root)?;

        let root_b = read_exact_slice(&mut pos, 4)?;
        let root_page_id = u32::from_le_bytes([root_b[0], root_b[1], root_b[2], root_b[3]]);
        if root_page_id == INVALID_PAGE_ID || root_page_id >= total_pages {
            return Err(corrupt(format!(
                "catalog table root_page_id {root_page_id} out of bounds (total_pages={total_pages})"
            )));
        }

        let nrid_b = read_exact_slice(&mut pos, 8)?;
        let next_row_id = u64::from_le_bytes([
            nrid_b[0], nrid_b[1], nrid_b[2], nrid_b[3], nrid_b[4], nrid_b[5], nrid_b[6], nrid_b[7],
        ]);

        let name_len_b = read_exact_slice(&mut pos, 2)?;
        let name_len = u16::from_le_bytes([name_len_b[0], name_len_b[1]]) as usize;
        let name_bytes = read_exact_slice(&mut pos, name_len)?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|err| corrupt(format!("invalid UTF-8 table name in catalog: {err}")))?
            .to_owned();

        let has_pk = read_exact_slice(&mut pos, 1)?[0];
        let pk_idx_b = read_exact_slice(&mut pos, 2)?;
        let pk_idx_raw = u16::from_le_bytes([pk_idx_b[0], pk_idx_b[1]]) as usize;

        let col_count_b = read_exact_slice(&mut pos, 2)?;
        let col_count = u16::from_le_bytes([col_count_b[0], col_count_b[1]]) as usize;
        if col_count == 0 {
            return Err(corrupt(format!("catalog table '{name}' has 0 columns")));
        }

        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            let cname_len_b = read_exact_slice(&mut pos, 2)?;
            let cname_len = u16::from_le_bytes([cname_len_b[0], cname_len_b[1]]) as usize;
            let cname_bytes = read_exact_slice(&mut pos, cname_len)?;
            let cname = std::str::from_utf8(cname_bytes)
                .map_err(|err| corrupt(format!("invalid UTF-8 column name in catalog: {err}")))?
                .to_owned();

            let type_tag = read_exact_slice(&mut pos, 1)?[0];
            let type_arg_b = read_exact_slice(&mut pos, 4)?;
            let type_arg =
                u32::from_le_bytes([type_arg_b[0], type_arg_b[1], type_arg_b[2], type_arg_b[3]]);
            let col_type = match type_tag {
                COL_TYPE_INT => ColumnType::Int,
                COL_TYPE_BIGINT => ColumnType::BigInt,
                COL_TYPE_VARCHAR => {
                    if type_arg == 0 || type_arg > 65_535 {
                        return Err(corrupt(format!(
                            "invalid catalog VARCHAR length {type_arg} for column '{cname}'"
                        )));
                    }
                    ColumnType::Varchar(type_arg)
                }
                other => {
                    return Err(corrupt(format!(
                        "unknown column type tag {other} for column '{cname}'"
                    )));
                }
            };

            let flags = read_exact_slice(&mut pos, 1)?[0];
            columns.push(ColumnDef {
                name: cname,
                col_type,
                not_null: (flags & COL_FLAG_NOT_NULL) != 0,
                primary_key: (flags & COL_FLAG_PRIMARY_KEY) != 0,
            });
        }

        let pk_index = match has_pk {
            0 => None,
            1 => {
                if pk_idx_raw >= columns.len() {
                    return Err(corrupt(format!(
                        "catalog pk_index {pk_idx_raw} out of bounds for table '{name}'"
                    )));
                }
                Some(pk_idx_raw)
            }
            other => {
                return Err(corrupt(format!(
                    "invalid catalog has_pk flag {other} for table '{name}'"
                )));
            }
        };

        let schema = TableSchema {
            name: name.clone(),
            columns,
            pk_index,
        };
        if entries
            .insert(
                name.clone(),
                CatalogEntry {
                    table_id,
                    schema,
                    layout_mode,
                    root_page_id,
                    next_row_id,
                },
            )
            .is_some()
        {
            return Err(corrupt(format!(
                "duplicate table '{name}' in catalog payload"
            )));
        }
    }

    if pos != bytes.len() {
        return Err(corrupt(format!(
            "trailing {} bytes in catalog payload",
            bytes.len() - pos
        )));
    }
    Ok(entries)
}

fn write_catalog_pages<P: PageAccess + ?Sized>(
    pager: &mut P,
    payload: &[u8],
) -> Result<u32, StorageError> {
    debug_assert!(!payload.is_empty());
    let num_pages = payload.len().div_ceil(CATALOG_PAGE_CAPACITY);
    let mut pids = Vec::with_capacity(num_pages);
    for _ in 0..num_pages {
        pids.push(pager.alloc_page()?);
    }

    let total_len = u32::try_from(payload.len()).map_err(|_| StorageError::CorruptPage {
        page_id: 0,
        reason: "catalog payload exceeds u32::MAX".to_owned(),
    })?;

    for (i, chunk) in payload.chunks(CATALOG_PAGE_CAPACITY).enumerate() {
        let pid = pids[i];
        let next_pid = pids.get(i + 1).copied().unwrap_or(INVALID_PAGE_ID);
        let mut page = Box::new([0u8; PAGE_SIZE]);
        let mut header = PageHeader::new(PageType::CatalogPage, pid);
        header.aux0 = chunk.len() as u32;
        header.aux1 = next_pid;
        header.aux2 = if i == 0 { total_len } else { 0 };
        header.encode(page.as_mut());
        page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + chunk.len()].copy_from_slice(chunk);
        pager.write_page(pid, page)?;
    }

    Ok(pids[0])
}

fn read_catalog_pages<P: PageAccess + ?Sized>(
    pager: &mut P,
    head: u32,
) -> Result<(Vec<u8>, Vec<u32>), StorageError> {
    let mut payload = Vec::new();
    let mut pids = Vec::new();
    let mut seen = HashSet::new();
    let max_hops = pager.superblock().total_pages;
    let mut cur = head;
    let mut declared_total: Option<usize> = None;

    while cur != INVALID_PAGE_ID {
        if pids.len() as u32 >= max_hops || !seen.insert(cur) {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: "cycle detected in catalog page chain".to_owned(),
            });
        }
        let page = pager.read_page_box(cur)?;
        let header = PageHeader::decode(page.as_ref(), cur)?;
        if header.page_type != PageType::CatalogPage {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: format!("expected CatalogPage, got {:?}", header.page_type),
            });
        }
        let chunk_len = header.aux0 as usize;
        if chunk_len == 0 || chunk_len > CATALOG_PAGE_CAPACITY {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: format!("invalid catalog page chunk_len {chunk_len}"),
            });
        }
        if declared_total.is_none() {
            declared_total = Some(header.aux2 as usize);
        }
        payload.extend_from_slice(&page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + chunk_len]);
        pids.push(cur);
        cur = header.aux1;
    }

    if let Some(expected) = declared_total
        && payload.len() != expected
    {
        return Err(StorageError::CorruptPage {
            page_id: head,
            reason: format!(
                "catalog chain length {} does not match declared {expected}",
                payload.len()
            ),
        });
    }

    Ok((payload, pids))
}
