use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::{Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use crate::catalog::{NamedCollation, TriggerDef, ViewDef};
use crate::stats::TableStats;
use crate::storage::CatalogEntry;
use crate::storage::disk::{self, OpenOptions};
use crate::storage::format::{
    INVALID_PAGE_ID, PAGE_SIZE, PageHeader, PageType, StorageError, Superblock,
    stamp_page_lsn_and_checksum,
};
use crate::storage::pager::{PageAccess, PageMap, PageRef, Pager, is_disk_full};
use crate::storage::replwal;
use crate::storage::wal::{
    Batch, WAL_FRAME_OVERHEAD, WAL_HEADER_SIZE, WalFrameKind, WalFrameScan, WalHeader, WalStore,
    encode_batch_marker_frame, encode_checkpoint_with_timeline_frame,
    encode_commit_timed_with_timeline_frame, encode_fpi_frame, encode_page_delta,
    encode_page_delta_frame, inspect_wal_bytes, parse_commit_timed_payload, scan_wal_frame,
    seal_batch_marker,
};

/// Default per-transaction dirty page limit (`1024 * 8 KiB = 8 MiB`).
pub const DEFAULT_MAX_TX_DIRTY_PAGES: usize = DEFAULT_MAX_TRANSACTION_BYTES / PAGE_SIZE;

/// How much one transaction may change (`1 GiB`, `--max-transaction-bytes`): this much in pages,
/// and half of it in buffered rows. All of it is held in memory until the commit is in the
/// log, but not a second time while it is written.
pub const DEFAULT_MAX_TRANSACTION_BYTES: usize = 1 << 30;

/// The largest value `--max-transaction-bytes` takes. A replica and a point-in-time restore read
/// a whole transaction into memory, and their own limits are above this one.
pub const MAX_TRANSACTION_BYTES: u64 = 4 << 30;

/// Default WAL byte threshold triggering automatic checkpoint + WAL recycle (`64 MiB`).
pub const DEFAULT_CHECKPOINT_WAL_BYTES: u64 = 64 * 1024 * 1024;

/// Default completed-segment retention cap when replication is enabled (`1 GiB`): several
/// checkpoints' worth, so a replica that is behind or restarting can catch up.
pub const DEFAULT_WAL_KEEP_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum bytes returned per `WalCoordinator::read_synced_wal_chunk` call (`256 KiB`).
pub const MAX_REPL_CHUNK_BYTES: usize = 256 * 1024;

/// Maximum adaptive group-commit wait window (`250 µs` ceiling; actual coalesce window adapts to
/// measured `fdatasync()` latency, avoiding Windows 64 Hz `Condvar::wait_timeout` quantization).
pub const GROUP_COMMIT_WAIT_CAP: Duration = Duration::from_micros(250);

/// Arrival-quiescence exit window (`15 µs`): once pending count stops growing for this long and
/// no additional writers are in `WriteGate` or outside the pending queue, flush immediately
/// instead of spinning the rest of the adaptive wait cap.
pub const GROUP_COMMIT_IDLE_GAP: Duration = Duration::from_micros(15);

/// Maximum number of transactions coalesced into a single WAL group-commit batch.
pub const MAX_GROUP_BATCH_TXS: usize = 64;

/// Maximum serialized WAL byte size of a single group-commit batch (`4 MiB`).
pub const MAX_GROUP_BATCH_BYTES: usize = 4 * 1024 * 1024;

// ============================================================================
// Level 1 Lock: Fair FIFO WriteGate (serialized writers, released BEFORE WAL sync!)
// ============================================================================

#[derive(Debug)]
struct GateWaiter {
    granted: Mutex<bool>,
    cvar: Condvar,
}

impl GateWaiter {
    fn new() -> Self {
        Self {
            granted: Mutex::new(false),
            cvar: Condvar::new(),
        }
    }
}

#[derive(Debug, Default)]
struct WriteGateState {
    locked: bool,
    waiters: VecDeque<Arc<GateWaiter>>,
}

/// Fair FIFO writer serialization gate with targeted per-waiter `Condvar::notify_one()` handoff
/// (zero thundering herd). Used to serialize checkpoints and legacy single-writer paths.
#[derive(Debug, Default)]
pub struct WriteGate {
    state: Mutex<WriteGateState>,
    queued_or_active: AtomicUsize,
}

impl WriteGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquires exclusive access in strict FIFO order with direct lock handoff.
    pub fn acquire(self: &Arc<Self>) -> WriteLockGuard {
        self.queued_or_active.fetch_add(1, Ordering::AcqRel);
        let waiter = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if !st.locked {
                st.locked = true;
                None
            } else {
                let w = Arc::new(GateWaiter::new());
                st.waiters.push_back(Arc::clone(&w));
                Some(w)
            }
        };
        if let Some(w) = waiter {
            let mut granted = w.granted.lock().unwrap_or_else(PoisonError::into_inner);
            while !*granted {
                granted = w.cvar.wait(granted).unwrap_or_else(PoisonError::into_inner);
            }
        }
        WriteLockGuard {
            gate: Arc::clone(self),
        }
    }

    /// Returns the number of callers currently holding or queued on the gate.
    pub fn queued_or_active(&self) -> usize {
        self.queued_or_active.load(Ordering::Acquire)
    }
}

/// Owned RAII guard holding `WriteGate`. Automatically hands off to the next FIFO waiter on drop.
#[derive(Debug)]
pub struct WriteLockGuard {
    gate: Arc<WriteGate>,
}

impl Drop for WriteLockGuard {
    fn drop(&mut self) {
        let next = {
            let mut st = self
                .gate
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let next_waiter = st.waiters.pop_front();
            if let Some(ref w) = next_waiter {
                // Direct FIFO handoff: keep `st.locked = true` so no new arrival can barge in!
                let mut g = w.granted.lock().unwrap_or_else(PoisonError::into_inner);
                *g = true;
            } else {
                st.locked = false;
            }
            next_waiter
        };
        self.gate.queued_or_active.fetch_sub(1, Ordering::AcqRel);
        if let Some(w) = next {
            w.cvar.notify_one();
        }
    }
}

// ============================================================================
// Private Per-Transaction Dirty Page Buffer (`TxOverlay`) & Statement Savepoints
// ============================================================================

#[derive(Debug)]
struct StatementSavepoint {
    prev_superblock: Superblock,
    prev_superblock_dirty: bool,
    prev_entries: Arc<BTreeMap<String, Arc<CatalogEntry>>>,
    prev_views: Arc<BTreeMap<String, ViewDef>>,
    prev_triggers: Arc<BTreeMap<String, TriggerDef>>,
    prev_databases: Arc<BTreeSet<String>>,
    prev_database_collations: Arc<BTreeMap<String, NamedCollation>>,
    prev_table_stats: Arc<BTreeMap<String, TableStats>>,
    prev_default_db: Option<String>,
    prev_databases_explicit: bool,
    prev_pending_drops: Vec<u32>,
    prev_catalog_dirty: bool,
    prev_has_writes: bool,
    /// Previous value in `TxOverlay::dirty_pages` for each `page_id` first touched by this stmt.
    prev_pages: PageMap<Option<PageRef>>,
}

/// Reusable snapshot of a `TxOverlay`'s uncommitted state captured by a SQL `SAVEPOINT`.
///
/// Kept independent from `active_savepoint` (single-statement rollback) so multi-level named
/// savepoints and repeated `ROLLBACK TO SAVEPOINT` work cleanly.
#[derive(Debug, Clone)]
pub struct OverlaySavepoint {
    dirty_pages: PageMap<PageRef>,
    staged_superblock: Superblock,
    superblock_dirty: bool,
    staged_entries: Arc<BTreeMap<String, Arc<CatalogEntry>>>,
    staged_views: Arc<BTreeMap<String, ViewDef>>,
    staged_triggers: Arc<BTreeMap<String, TriggerDef>>,
    staged_databases: Arc<BTreeSet<String>>,
    staged_database_collations: Arc<BTreeMap<String, NamedCollation>>,
    staged_table_stats: Arc<BTreeMap<String, TableStats>>,
    staged_default_db: Option<String>,
    staged_databases_explicit: bool,
    staged_pending_drops: Vec<u32>,
    catalog_dirty: bool,
    has_writes: bool,
}

/// Private per-transaction dirty page buffer and staged catalog metadata.
///
/// Uncommitted pages live EXCLUSIVELY here and NEVER enter `Pager::cache` or touch `rustsql.db`.
/// Their checksums are stale: [`WalCoordinator::enqueue_commit`] stamps each page once, with the LSN
/// of the commit.
#[derive(Debug)]
pub struct TxOverlay {
    pub dirty_pages: PageMap<PageRef>,
    pub staged_superblock: Superblock,
    pub superblock_dirty: bool,
    pub staged_entries: Arc<BTreeMap<String, Arc<CatalogEntry>>>,
    pub staged_views: Arc<BTreeMap<String, ViewDef>>,
    pub staged_triggers: Arc<BTreeMap<String, TriggerDef>>,
    pub staged_databases: Arc<BTreeSet<String>>,
    pub staged_database_collations: Arc<BTreeMap<String, NamedCollation>>,
    pub staged_table_stats: Arc<BTreeMap<String, TableStats>>,
    pub staged_default_db: Option<String>,
    pub staged_databases_explicit: bool,
    pub staged_pending_drops: Vec<u32>,
    pub catalog_dirty: bool,
    pub max_dirty_pages: usize,
    pub base_epoch: u64,
    pub has_writes: bool,
    active_savepoint: Option<StatementSavepoint>,
}

impl TxOverlay {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        base_superblock: Superblock,
        base_entries: Arc<BTreeMap<String, Arc<CatalogEntry>>>,
        base_views: Arc<BTreeMap<String, ViewDef>>,
        base_triggers: Arc<BTreeMap<String, TriggerDef>>,
        base_databases: Arc<BTreeSet<String>>,
        base_database_collations: Arc<BTreeMap<String, NamedCollation>>,
        base_table_stats: Arc<BTreeMap<String, TableStats>>,
        base_default_db: Option<String>,
        base_databases_explicit: bool,
        base_pending_drops: Vec<u32>,
        base_epoch: u64,
        max_dirty_pages: usize,
    ) -> Self {
        Self {
            dirty_pages: PageMap::default(),
            staged_superblock: base_superblock,
            superblock_dirty: false,
            staged_entries: base_entries,
            staged_views: base_views,
            staged_triggers: base_triggers,
            staged_databases: base_databases,
            staged_database_collations: base_database_collations,
            staged_table_stats: base_table_stats,
            staged_default_db: base_default_db,
            staged_databases_explicit: base_databases_explicit,
            staged_pending_drops: base_pending_drops,
            catalog_dirty: false,
            max_dirty_pages: max_dirty_pages.max(1),
            base_epoch,
            has_writes: false,
            active_savepoint: None,
        }
    }

    pub fn is_clean(&self) -> bool {
        !self.has_writes
            && self.dirty_pages.is_empty()
            && !self.superblock_dirty
            && !self.catalog_dirty
    }

    /// Captures a lightweight O(touched-pages) savepoint before executing a mutating statement.
    pub fn begin_statement(&mut self) {
        self.active_savepoint = Some(StatementSavepoint {
            prev_superblock: self.staged_superblock,
            prev_superblock_dirty: self.superblock_dirty,
            prev_entries: Arc::clone(&self.staged_entries),
            prev_views: Arc::clone(&self.staged_views),
            prev_triggers: Arc::clone(&self.staged_triggers),
            prev_databases: Arc::clone(&self.staged_databases),
            prev_database_collations: Arc::clone(&self.staged_database_collations),
            prev_table_stats: Arc::clone(&self.staged_table_stats),
            prev_default_db: self.staged_default_db.clone(),
            prev_databases_explicit: self.staged_databases_explicit,
            prev_pending_drops: self.staged_pending_drops.clone(),
            prev_catalog_dirty: self.catalog_dirty,
            prev_has_writes: self.has_writes,
            prev_pages: PageMap::default(),
        });
    }

    /// Discards the active statement savepoint after a statement succeeds.
    pub fn commit_statement(&mut self) {
        self.active_savepoint = None;
    }

    /// Rolls back ONLY the changes made by the current failing statement, keeping earlier
    /// statements in the same transaction completely intact.
    pub fn rollback_statement(&mut self) {
        let Some(sp) = self.active_savepoint.take() else {
            return;
        };
        for (pid, prev) in sp.prev_pages {
            match prev {
                Some(old_page) => {
                    self.dirty_pages.insert(pid, old_page);
                }
                None => {
                    self.dirty_pages.remove(&pid);
                }
            }
        }
        self.staged_superblock = sp.prev_superblock;
        self.superblock_dirty = sp.prev_superblock_dirty;
        self.staged_entries = sp.prev_entries;
        self.staged_views = sp.prev_views;
        self.staged_triggers = sp.prev_triggers;
        self.staged_databases = sp.prev_databases;
        self.staged_database_collations = sp.prev_database_collations;
        self.staged_table_stats = sp.prev_table_stats;
        self.staged_default_db = sp.prev_default_db;
        self.staged_databases_explicit = sp.prev_databases_explicit;
        self.staged_pending_drops = sp.prev_pending_drops;
        self.catalog_dirty = sp.prev_catalog_dirty;
        self.has_writes = sp.prev_has_writes;
    }

    fn record_savepoint_before_page_write(&mut self, page_id: u32) {
        if let Some(sp) = &mut self.active_savepoint
            && !sp.prev_pages.contains_key(&page_id)
        {
            let prev = self.dirty_pages.get(&page_id).cloned();
            sp.prev_pages.insert(page_id, prev);
        }
    }

    /// Captures a reusable snapshot of the transaction overlay for SQL `SAVEPOINT`.
    pub fn capture_savepoint(&self) -> OverlaySavepoint {
        OverlaySavepoint {
            dirty_pages: self.dirty_pages.clone(),
            staged_superblock: self.staged_superblock,
            superblock_dirty: self.superblock_dirty,
            staged_entries: Arc::clone(&self.staged_entries),
            staged_views: Arc::clone(&self.staged_views),
            staged_triggers: Arc::clone(&self.staged_triggers),
            staged_databases: Arc::clone(&self.staged_databases),
            staged_database_collations: Arc::clone(&self.staged_database_collations),
            staged_table_stats: Arc::clone(&self.staged_table_stats),
            staged_default_db: self.staged_default_db.clone(),
            staged_databases_explicit: self.staged_databases_explicit,
            staged_pending_drops: self.staged_pending_drops.clone(),
            catalog_dirty: self.catalog_dirty,
            has_writes: self.has_writes,
        }
    }

    /// Restores the transaction overlay back to a previously captured SQL `SAVEPOINT`.
    /// Does not consume `sp`, so subsequent `ROLLBACK TO SAVEPOINT` calls can restore it again.
    pub fn restore_savepoint(&mut self, sp: &OverlaySavepoint) {
        self.dirty_pages = sp.dirty_pages.clone();
        self.staged_superblock = sp.staged_superblock;
        self.superblock_dirty = sp.superblock_dirty;
        self.staged_entries = Arc::clone(&sp.staged_entries);
        self.staged_views = Arc::clone(&sp.staged_views);
        self.staged_triggers = Arc::clone(&sp.staged_triggers);
        self.staged_databases = Arc::clone(&sp.staged_databases);
        self.staged_database_collations = Arc::clone(&sp.staged_database_collations);
        self.staged_table_stats = Arc::clone(&sp.staged_table_stats);
        self.staged_default_db = sp.staged_default_db.clone();
        self.staged_databases_explicit = sp.staged_databases_explicit;
        self.staged_pending_drops = sp.staged_pending_drops.clone();
        self.catalog_dirty = sp.catalog_dirty;
        self.has_writes = sp.has_writes;
        self.active_savepoint = None;
    }
}

/// Mutable `PageAccess` adapter routing all reads through `TxOverlay -> Staged -> Pager` and
/// all writes/allocs/frees EXCLUSIVELY into `TxOverlay::dirty_pages`.
pub struct OverlayPager<'a> {
    pager: &'a mut Pager,
    staged_pages: &'a PageMap<PageRef>,
    overlay: &'a mut TxOverlay,
}

impl<'a> OverlayPager<'a> {
    pub fn new(
        pager: &'a mut Pager,
        staged_pages: &'a PageMap<PageRef>,
        overlay: &'a mut TxOverlay,
    ) -> Self {
        Self {
            pager,
            staged_pages,
            overlay,
        }
    }

    /// Fails when `page_id` would be one changed page more than the transaction may have.
    fn check_dirty_limit(&self, page_id: u32) -> Result<(), StorageError> {
        let pages = &self.overlay.dirty_pages;
        if pages.len() >= self.overlay.max_dirty_pages && !pages.contains_key(&page_id) {
            return Err(StorageError::TransactionTooLarge {
                dirty_pages: pages.len() + 1,
                max_pages: self.overlay.max_dirty_pages,
            });
        }
        Ok(())
    }
}

impl PageAccess for OverlayPager<'_> {
    fn superblock(&self) -> &Superblock {
        &self.overlay.staged_superblock
    }

    fn read_page(&mut self, page_id: u32) -> Result<&[u8; PAGE_SIZE], StorageError> {
        if page_id == INVALID_PAGE_ID || page_id >= self.overlay.staged_superblock.total_pages {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "page_id {page_id} out of valid range 1..{}",
                    self.overlay.staged_superblock.total_pages
                ),
            });
        }
        if let Some(p) = self.overlay.dirty_pages.get(&page_id) {
            return Ok(p.as_ref());
        }
        if let Some(p) = self.staged_pages.get(&page_id) {
            return Ok(p.as_ref());
        }
        self.pager.read_page(page_id)
    }

    fn read_page_box(&mut self, page_id: u32) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
        let slice = self.read_page(page_id)?;
        let mut boxed = Box::new([0u8; PAGE_SIZE]);
        boxed.copy_from_slice(slice);
        Ok(boxed)
    }

    fn write_page(&mut self, page_id: u32, data: Box<[u8; PAGE_SIZE]>) -> Result<(), StorageError> {
        if page_id == INVALID_PAGE_ID || page_id >= self.overlay.staged_superblock.total_pages {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "write page_id {page_id} out of valid range 1..{}",
                    self.overlay.staged_superblock.total_pages
                ),
            });
        }
        let header = PageHeader::decode(data.as_ref(), page_id)?;
        if header.page_id != page_id {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "write page header page_id {} does not match target {page_id}",
                    header.page_id
                ),
            });
        }
        self.check_dirty_limit(page_id)?;
        self.overlay.record_savepoint_before_page_write(page_id);
        self.overlay.dirty_pages.insert(page_id, data.into());
        self.overlay.has_writes = true;
        Ok(())
    }

    fn page_mut(&mut self, page_id: u32) -> Result<Option<&mut [u8; PAGE_SIZE]>, StorageError> {
        if !self.overlay.dirty_pages.contains_key(&page_id) {
            self.check_dirty_limit(page_id)?;
            let page = match self.staged_pages.get(&page_id) {
                Some(page) => Arc::clone(page),
                None => self.pager.read_page_at(page_id, self.pager.epoch())?,
            };
            self.overlay.record_savepoint_before_page_write(page_id);
            self.overlay.dirty_pages.insert(page_id, page);
        } else {
            self.overlay.record_savepoint_before_page_write(page_id);
        }
        self.overlay.has_writes = true;
        // Copies the page if others hold it: the page cache at first, or a savepoint.
        Ok(self
            .overlay
            .dirty_pages
            .get_mut(&page_id)
            .map(Arc::make_mut))
    }

    fn alloc_page(&mut self) -> Result<u32, StorageError> {
        if self.overlay.staged_superblock.free_list_head != INVALID_PAGE_ID {
            let head = self.overlay.staged_superblock.free_list_head;
            if self.overlay.staged_superblock.free_page_count == 0 {
                return Err(StorageError::CorruptPage {
                    page_id: head,
                    reason: "free_list_head is non-zero while free_page_count is 0".to_owned(),
                });
            }
            let page_copy = self.read_page_box(head)?;
            let header = PageHeader::decode(page_copy.as_ref(), head)?;
            if header.page_type != PageType::FreeList {
                return Err(StorageError::CorruptPage {
                    page_id: head,
                    reason: format!(
                        "expected FreeList page at head {head}, found {:?}",
                        header.page_type
                    ),
                });
            }
            let next = header.aux0;
            if next >= self.overlay.staged_superblock.total_pages {
                return Err(StorageError::CorruptPage {
                    page_id: head,
                    reason: format!(
                        "free-list next pointer {next} out of bounds (total_pages={})",
                        self.overlay.staged_superblock.total_pages
                    ),
                });
            }
            if next == head {
                return Err(StorageError::CorruptPage {
                    page_id: head,
                    reason: "self-referential cycle in free-list".to_owned(),
                });
            }
            self.overlay.staged_superblock.free_list_head = next;
            self.overlay.staged_superblock.free_page_count -= 1;
            self.overlay.superblock_dirty = true;
            self.overlay.has_writes = true;
            return Ok(head);
        }

        let new_id = self.overlay.staged_superblock.total_pages;
        self.check_dirty_limit(new_id)?;
        let next_total = new_id
            .checked_add(1)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: new_id,
                reason: "database exceeded maximum page count (u32::MAX)".to_owned(),
            })?;
        self.overlay.staged_superblock.total_pages = next_total;
        self.overlay.superblock_dirty = true;

        let mut init = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::FreeList, new_id).encode(init.as_mut());
        self.write_page(new_id, init)?;
        Ok(new_id)
    }

    fn free_page(&mut self, page_id: u32) -> Result<(), StorageError> {
        if page_id == INVALID_PAGE_ID || page_id >= self.overlay.staged_superblock.total_pages {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "cannot free invalid page_id {page_id} (total_pages={})",
                    self.overlay.staged_superblock.total_pages
                ),
            });
        }
        let mut page = Box::new([0u8; PAGE_SIZE]);
        let mut header = PageHeader::new(PageType::FreeList, page_id);
        header.aux0 = self.overlay.staged_superblock.free_list_head;
        header.encode(page.as_mut());
        self.write_page(page_id, page)?;

        self.overlay.staged_superblock.free_list_head = page_id;
        self.overlay.staged_superblock.free_page_count = self
            .overlay
            .staged_superblock
            .free_page_count
            .checked_add(1)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id,
                reason: "free_page_count overflow".to_owned(),
            })?;
        self.overlay.superblock_dirty = true;
        Ok(())
    }
}

/// Read-only `PageAccess` view overlaying an active transaction's `TxOverlay` + in-flight `staged`
/// pages on top of `Pager` (used by `SELECT` inside an open transaction).
pub struct ReadOverlayPager<'a> {
    pager: &'a mut Pager,
    staged_pages: &'a PageMap<PageRef>,
    overlay: &'a TxOverlay,
}

impl<'a> ReadOverlayPager<'a> {
    pub fn new(
        pager: &'a mut Pager,
        staged_pages: &'a PageMap<PageRef>,
        overlay: &'a TxOverlay,
    ) -> Self {
        Self {
            pager,
            staged_pages,
            overlay,
        }
    }
}

impl PageAccess for ReadOverlayPager<'_> {
    fn superblock(&self) -> &Superblock {
        &self.overlay.staged_superblock
    }

    fn read_page(&mut self, page_id: u32) -> Result<&[u8; PAGE_SIZE], StorageError> {
        if page_id == INVALID_PAGE_ID || page_id >= self.overlay.staged_superblock.total_pages {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "page_id {page_id} out of valid range 1..{}",
                    self.overlay.staged_superblock.total_pages
                ),
            });
        }
        if let Some(p) = self.overlay.dirty_pages.get(&page_id) {
            return Ok(p.as_ref());
        }
        if let Some(p) = self.staged_pages.get(&page_id) {
            return Ok(p.as_ref());
        }
        self.pager.read_page(page_id)
    }

    fn read_page_box(&mut self, page_id: u32) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
        let slice = self.read_page(page_id)?;
        let mut boxed = Box::new([0u8; PAGE_SIZE]);
        boxed.copy_from_slice(slice);
        Ok(boxed)
    }

    fn write_page(
        &mut self,
        page_id: u32,
        _data: Box<[u8; PAGE_SIZE]>,
    ) -> Result<(), StorageError> {
        Err(StorageError::CorruptPage {
            page_id,
            reason: "attempted write on read-only overlay pager".to_owned(),
        })
    }

    fn alloc_page(&mut self) -> Result<u32, StorageError> {
        Err(StorageError::CorruptPage {
            page_id: 0,
            reason: "attempted alloc on read-only overlay pager".to_owned(),
        })
    }

    fn free_page(&mut self, page_id: u32) -> Result<(), StorageError> {
        Err(StorageError::CorruptPage {
            page_id,
            reason: "attempted free on read-only overlay pager".to_owned(),
        })
    }
}

/// Read-only `PageAccess` view overlaying in-flight ELR `staged_pages` on top of `Pager`
/// (used by Stage 6 locking current reads so dependent writers after Early Lock Release see the
/// exact latest staged row state without lost updates).
pub struct ReadStagedPager<'a> {
    pager: &'a mut Pager,
    staged_pages: &'a PageMap<PageRef>,
    superblock: Superblock,
}

impl<'a> ReadStagedPager<'a> {
    pub fn new(
        pager: &'a mut Pager,
        staged_pages: &'a PageMap<PageRef>,
        superblock: Superblock,
    ) -> Self {
        Self {
            pager,
            staged_pages,
            superblock,
        }
    }
}

impl PageAccess for ReadStagedPager<'_> {
    fn superblock(&self) -> &Superblock {
        &self.superblock
    }

    fn read_page(&mut self, page_id: u32) -> Result<&[u8; PAGE_SIZE], StorageError> {
        if page_id == INVALID_PAGE_ID || page_id >= self.superblock.total_pages {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "page_id {page_id} out of valid range 1..{}",
                    self.superblock.total_pages
                ),
            });
        }
        if let Some(p) = self.staged_pages.get(&page_id) {
            return Ok(p.as_ref());
        }
        self.pager.read_page(page_id)
    }

    fn read_page_box(&mut self, page_id: u32) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
        let slice = self.read_page(page_id)?;
        let mut boxed = Box::new([0u8; PAGE_SIZE]);
        boxed.copy_from_slice(slice);
        Ok(boxed)
    }

    fn write_page(
        &mut self,
        page_id: u32,
        _data: Box<[u8; PAGE_SIZE]>,
    ) -> Result<(), StorageError> {
        Err(StorageError::CorruptPage {
            page_id,
            reason: "attempted write on read-only staged pager".to_owned(),
        })
    }

    fn alloc_page(&mut self) -> Result<u32, StorageError> {
        Err(StorageError::CorruptPage {
            page_id: 0,
            reason: "attempted alloc on read-only staged pager".to_owned(),
        })
    }

    fn free_page(&mut self, page_id: u32) -> Result<(), StorageError> {
        Err(StorageError::CorruptPage {
            page_id,
            reason: "attempted free on read-only staged pager".to_owned(),
        })
    }
}

// ============================================================================
// Adaptive Bounded Group Commit Coordinator (`WalCoordinator`)
// ============================================================================

/// Live WAL durability and group-commit telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WalMetrics {
    pub commits: u64,
    pub sync_calls: u64,
    pub group_batches: u64,
    pub wal_bytes_written: u64,
    pub wal_fpi_frames: u64,
    pub wal_delta_frames: u64,
    pub checkpoints: u64,
    pub wal_generation: u64,
    pub wal_len: u64,
    pub synced_lsn: u64,
    // --- Block O additions ---
    /// Duration of the most recent WAL `sync_data()` in microseconds.
    pub last_sync_us: u64,
    /// Cumulative WAL sync duration in microseconds.
    pub total_sync_us: u64,
    pub checkpoint_threshold_bytes: u64,
    /// Uncheckpointed WAL bytes (`0` right after a checkpoint).
    pub checkpoint_age_bytes: u64,
    /// Wall-clock milliseconds since the oldest uncheckpointed WAL write (`0` when clean).
    pub checkpoint_age_ms: u64,
    pub uncheckpointed_page_frames: u64,
    pub pending_commits: u64,
    pub pending_bytes: u64,
    pub halted: bool,
}

impl WalMetrics {
    /// Average `wal.sync_data()` calls per committed transaction (`< 1.0` when group commit batches).
    pub fn syncs_per_commit(&self) -> f64 {
        if self.commits == 0 {
            0.0
        } else {
            self.sync_calls as f64 / self.commits as f64
        }
    }
}

/// Outcome returned when a staged commit finishes `WalCoordinator::wait_or_lead`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitResult {
    pub commit_lsn: u64,
    pub needs_checkpoint: bool,
}

/// What is left to note about a synced batch when it is published.
#[derive(Debug)]
pub struct SyncedBatch {
    /// The turn it publishes in.
    turn: u64,
    ticket_ids: Vec<u64>,
    commit_lsns: Vec<u64>,
    wal_len: u64,
    written_bytes: u64,
    io_us: u64,
    fpi_frames: u64,
    delta_frames: u64,
}

/// The threads to wake after the end of a batch.
#[must_use]
pub struct BatchWaiters {
    sleepers: Vec<Arc<Condvar>>,
    wal: Arc<WalCoordinator>,
}

impl BatchWaiters {
    pub fn wake(self) {
        for sleeper in self.sleepers {
            sleeper.notify_one();
        }
        self.wal.cvar.notify_all();
        self.wal.notify_repl_waiters();
    }
}

/// State transition emitted by `WalCoordinator` to `PersistentStore` after WAL I/O finishes.
pub enum WalPublishAction {
    /// WAL `sync_data()` succeeded for `commit_lsns`: publish their staged pages into `Pager`.
    /// Whoever does may call [`WalCoordinator::finish_batch`] for `batch` at once.
    Publish {
        commit_lsns: Vec<u64>,
        batch: Arc<SyncedBatch>,
    },
    /// WAL `append()` failed cleanly before `sync_data()` (e.g. `ENOSPC`): clear staged overlay
    /// and atomically abort batch + dependent pending commits inside `WalCoordinator`.
    AbortDiskFull {
        ticket_ids: Vec<u64>,
        reason: String,
    },
    /// The last checkpoint has to be finished before the next batch can be written: see
    /// [`WalCoordinator::unfinished_checkpoint`].
    FinishCheckpoint,
    /// WAL `sync_data()` had uncertain outcome: halt store permanently until reopen + recovery.
    Halt {
        ticket_ids: Vec<u64>,
        reason: String,
    },
}

/// A part of what a commit appends to the log.
enum LogPiece {
    Frames(Vec<u8>),
    /// A whole page, whose frame is made when it is written.
    Page {
        lsn: u64,
        page_id: u32,
        image: PageRef,
    },
}

/// More than this goes to the log in several writes.
const APPEND_BYTES: usize = 4 << 20;
const FPI_FRAME_BYTES: usize = WAL_FRAME_OVERHEAD + PAGE_SIZE;

/// Whether a write of the log failed for want of room.
fn is_full_disk(err: &StorageError) -> bool {
    match err {
        StorageError::DiskFull(_) => true,
        StorageError::Io(err) => is_disk_full(err),
        _ => false,
    }
}

/// Tells the batch markers where and when the batch ends, which is known only now.
fn seal_batch(batch: &mut [PendingCommit]) {
    let Some(end) = batch.last() else {
        return;
    };
    let (last, until_us) = (end.commit_lsn, end.commit_ts_us);
    for commit in batch {
        for &(piece, at) in &commit.markers {
            if let LogPiece::Frames(frames) = &mut commit.log[piece] {
                let marker = &mut frames[at..];
                seal_batch_marker(marker, commit.wal_generation, last, until_us);
            }
        }
    }
}

/// Appends the commits, which have `total` bytes, and returns the new length of the log.
fn append_commits(
    wal: &mut dyn WalStore,
    commits: &[PendingCommit],
    total: usize,
) -> Result<u64, StorageError> {
    if let [commit] = commits
        && let [LogPiece::Frames(frames)] = commit.log.as_slice()
    {
        return wal.append(frames);
    }
    let mut buffer = Vec::with_capacity(total.min(APPEND_BYTES + FPI_FRAME_BYTES));
    for commit in commits {
        for piece in &commit.log {
            match piece {
                LogPiece::Frames(frames) => buffer.extend_from_slice(frames),
                LogPiece::Page {
                    lsn,
                    page_id,
                    image,
                } => encode_fpi_frame(
                    &mut buffer,
                    commit.wal_generation,
                    *lsn,
                    commit.tx_id,
                    *page_id,
                    image,
                ),
            }
            if buffer.len() >= APPEND_BYTES {
                wal.append(&buffer)?;
                buffer.clear();
            }
        }
    }
    wal.append(&buffer)
}

struct PendingCommit {
    tx_id: u64,
    wal_generation: u64,
    ticket_id: u64,
    first_lsn: u64,
    commit_lsn: u64,
    commit_ts_us: i64,
    log: Vec<LogPiece>,
    /// Where the batch markers are in `log`: piece and offset.
    markers: Vec<(usize, usize)>,
    log_bytes: usize,
    fpi_frames: u64,
    delta_frames: u64,
}

struct GroupState {
    wal_generation: u64,
    timeline_id: [u8; 16],
    next_lsn: u64,
    next_tx_id: u64,
    next_ticket_id: u64,
    synced_lsn: u64,
    /// Incremented whenever `AbortDiskFull` rolls back `next_lsn` so waiting hot-backup fences
    /// fail closed instead of blocking forever or capturing a rolled-back LSN.
    abort_epoch: u64,
    /// Target `new_gen` while `record_checkpoint_and_recycle` is between L3 release and L3
    /// re-acquire so a concurrent `backup_end_fence()` reports the post-checkpoint generation.
    pending_checkpoint_new_gen: Option<u64>,
    /// A checkpoint whose frame ends the log, so that nothing more may be appended to it, and
    /// for whose Page 0 or next log there was no room. The next commit or checkpoint finishes it.
    unfinished: Option<PreparedCheckpointRecycle>,
    /// When that was tried last, and why it failed.
    finish_failed: Option<(Instant, String)>,
    wal_len: u64,
    uncheckpointed_page_frames: u64,
    /// A leader gathers, writes or syncs a batch.
    flushing: bool,
    /// Batches publish in the order of the log, each in its turn: how many turns were given out,
    /// and how many of them are over. The next batch is written while the last one publishes.
    turns_given: u64,
    turns_over: u64,
    halted_error: Option<String>,
    pending: Vec<PendingCommit>,
    pending_bytes: usize,
    last_multi_at: Option<Instant>,
    last_sync_us: u64,
    /// Monotonic UTC microsecond commit-timestamp floor (prevents NTP step-backs from breaking PITR).
    last_commit_ts_us: Option<i64>,
    /// Block O: wall-clock instant of the first uncheckpointed WAL write since last checkpoint.
    first_uncheckpointed_at: Option<Instant>,
    completed_tickets: HashMap<u64, Result<CommitResult, StorageError>>,
    /// Tickets of commits in progress that nobody waits for any more; their outcome is not kept.
    abandoned_tickets: HashSet<u64>,
    /// The threads that sleep until their commit is done or one of them has to lead.
    sleepers: HashMap<u64, Arc<Condvar>>,
    metrics: WalMetrics,
}

/// A leader does not start while this many batches are synced and not yet published.
const MAX_UNPUBLISHED_BATCHES: u64 = 2;

impl GroupState {
    fn is_publishing(&self) -> bool {
        self.turns_given != self.turns_over
    }

    fn can_lead(&self) -> bool {
        !self.flushing
            && !self.pending.is_empty()
            && self.turns_given - self.turns_over < MAX_UNPUBLISHED_BATCHES
    }

    /// The threads of the commits, and the one that leads the next batch.
    fn to_wake(&self, done: &[u64]) -> Vec<Arc<Condvar>> {
        let next = (self.pending.iter())
            .map(|commit| commit.ticket_id)
            .find(|ticket| self.sleepers.contains_key(ticket));
        // A thread that does not sleep yet looks at the state before it does.
        (done.iter().chain(&next))
            .filter_map(|ticket| self.sleepers.get(ticket).cloned())
            .collect()
    }

    /// Leaves the outcome of a commit for the thread that waits for it.
    fn settle(&mut self, ticket_id: u64, outcome: Result<CommitResult, StorageError>) {
        if !self.abandoned_tickets.remove(&ticket_id) {
            self.completed_tickets.insert(ticket_id, outcome);
        }
    }
}

/// What a panic said, for the log and for the sessions whose commits it stopped.
pub(crate) fn panic_text(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown reason")
}

/// Logical end-of-backup fence captured atomically under `L2 -> L3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupEndFence {
    /// Highest assigned LSN included in this hot backup (inclusive).
    pub end_lsn: u64,
    /// Active WAL generation corresponding to `end_lsn` (and `rustsql.wal` header in the backup).
    pub end_wal_gen: u64,
    /// `GroupState::abort_epoch` observed when `end_lsn` was fenced.
    pub abort_epoch: u64,
    /// Monotonic UTC microsecond timestamp strictly bounding commits `<= end_lsn` from above
    /// (`commit_ts_us <= backup_ts_us`) and future commits `> end_lsn` from below
    /// (`commit_ts_us > backup_ts_us`, saturating at `i64::MAX`).
    pub backup_ts_us: i64,
}

/// Spooled WAL segments captured by a registered [`BackupWalTapGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedBackupWal {
    /// Spooled segments sorted by ascending `wal_generation`.
    pub segments: Vec<(u64, PathBuf)>,
    /// Live active WAL generation observed when the tap was unregistered.
    pub active_wal_gen: u64,
}

#[derive(Debug, Default)]
struct BackupWalTapState {
    spooled_segments: Vec<(u64, PathBuf)>,
    error: Option<String>,
}

/// Live WAL capture tap registered during Block R2 online hot backups.
///
/// Lock order: `inner` is a leaf mutex ONLY ever locked while holding `L4` (`WalCoordinator::io`)
/// or after the tap has been removed from `WalIoState::backup_taps`.
struct BackupWalTap {
    id: u64,
    spool_dir: PathBuf,
    inner: Mutex<BackupWalTapState>,
}

/// RAII guard removing a registered [`BackupWalTap`] on error, cancel, or panic.
pub struct BackupWalTapGuard {
    wal: Option<Arc<WalCoordinator>>,
    tap: Arc<BackupWalTap>,
}

impl fmt::Debug for BackupWalTapGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupWalTapGuard")
            .field("id", &self.tap.id)
            .field("active", &self.wal.is_some())
            .finish()
    }
}

impl Drop for BackupWalTapGuard {
    fn drop(&mut self) {
        if let Some(wal) = self.wal.take() {
            let mut io = wal.io.lock().unwrap_or_else(PoisonError::into_inner);
            io.backup_taps.retain(|t| t.id != self.tap.id);
        }
    }
}

/// Metadata passed to `WalCoordinator::advance_replicated_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicatedCommitState {
    /// Transactions published together.
    pub commits: u64,
    pub commit_lsn: u64,
    pub next_tx_id_floor: u64,
    pub wal_len: u64,
    pub commit_ts_us: Option<i64>,
    pub timeline_id: [u8; 16],
    pub fpi_frames: u64,
    pub delta_frames: u64,
    pub bytes_written: u64,
}

/// Immutable completed WAL segment retained in memory for lock-free replica catch-up.
#[derive(Debug, Clone)]
pub struct RetainedWalSegment {
    pub wal_generation: u64,
    pub min_lsn: u64,
    pub max_lsn: u64,
    pub bytes: Vec<u8>,
}

/// Maximum archived WAL segment size loaded into memory for replica catch-up (16 GiB). One segment
/// holds whole transactions, so it must be above [`MAX_TRANSACTION_BYTES`].
pub const MAX_ARCHIVED_WAL_SEGMENT_BYTES: u64 = 16 << 30;

/// How long a commit leaves a checkpoint that found no room before it tries to finish it again.
const FINISH_CHECKPOINT_RETRY_AFTER: Duration = Duration::from_secs(1);

/// Token returned by [`WalCoordinator::append_checkpoint_frame_and_sync`] so callers can persist
/// `Superblock.checkpoint_lsn = cp_frame_lsn` onto Page 0 before recycling `rustsql.wal`.
#[derive(Debug, Clone, Copy)]
pub struct PreparedCheckpointRecycle {
    pub wal_gen: u64,
    pub new_gen: u64,
    pub cp_frame_lsn: u64,
    cp_bytes_len: u64,
    append_io_us: u64,
}

impl PreparedCheckpointRecycle {
    /// What is left of a checkpoint whose frame is the last one of log `wal_gen`, as a crash
    /// leaves it.
    pub(crate) fn found_in_log(wal_gen: u64, new_gen: u64, cp_frame_lsn: u64) -> Self {
        Self {
            wal_gen,
            new_gen,
            cp_frame_lsn,
            cp_bytes_len: 0,
            append_io_us: 0,
        }
    }
}

/// Outcome of reading active WAL bytes or a completed retained/archived segment for replication.
#[derive(Debug, Clone)]
pub enum WalReplicaRead {
    ActiveData {
        wal_generation: u64,
        offset: u64,
        bytes: Vec<u8>,
        synced_len: u64,
    },
    AtEnd {
        active_wal_gen: u64,
        synced_wal_len: u64,
    },
    CompletedSegment(Arc<RetainedWalSegment>),
    Gap {
        requested_gen: u64,
        earliest_available_gen: u64,
    },
}

/// RAII registration keeping a replication sender counted in `WalCoordinator::repl_waiters`
/// for the lifetime of its streaming loop (eliminates lost-wakeup races).
pub struct ReplWaiterRegistration<'a> {
    counter: &'a AtomicUsize,
}

impl Drop for ReplWaiterRegistration<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Outcome of reading a synced WAL chunk for streaming replication.
#[derive(Debug, Clone)]
pub enum WalChunkRead {
    /// Raw synced WAL bytes in `[offset .. offset + bytes.len())` for `wal_generation`.
    Data {
        wal_generation: u64,
        offset: u64,
        bytes: Vec<u8>,
        is_active: bool,
        segment_len: u64,
    },
    /// Reached the current synced tail of the active WAL generation.
    AtEnd {
        active_wal_gen: u64,
        synced_wal_len: u64,
    },
    /// Reached the end of a completed (retained or archived) WAL segment.
    SegmentComplete { wal_generation: u64, next_gen: u64 },
    /// Requested generation has been recycled past retention and is absent from archive.
    Gap {
        requested_gen: u64,
        earliest_available_gen: u64,
    },
}

struct WalIoState {
    store: Box<dyn WalStore>,
    /// Active WAL generation on disk (updated ONLY under L4 after `reset()` returns `Ok`).
    active_wal_gen: u64,
    /// Durable synced byte length of the active WAL (updated ONLY under L4 after `sync_data()` /
    /// `reset()` returns `Ok`), guaranteeing live replicas never read unsynced or torn tails.
    synced_wal_len: u64,
    /// Bounded completed-segment retention queue for replication catch-up (evicted FIFO).
    retained_segments: VecDeque<Arc<RetainedWalSegment>>,
    retained_bytes: usize,
    next_tap_id: u64,
    backup_taps: Vec<Arc<BackupWalTap>>,
}

/// The last `CommitTimed` frame at or before `lsn` in one WAL generation's bytes.
fn last_timed_commit(
    wal_bytes: &[u8],
    wal_gen: u64,
    lsn: u64,
) -> Result<Option<(u64, i64)>, StorageError> {
    let mut pos = WAL_HEADER_SIZE;
    let mut found = None;
    while pos < wal_bytes.len() {
        let WalFrameScan::Valid(frame) = scan_wal_frame(wal_bytes, pos, wal_gen) else {
            break;
        };
        if frame.lsn > lsn {
            break;
        }
        if frame.kind == WalFrameKind::CommitTimed {
            let payload = &wal_bytes[frame.payload_start..frame.payload_start + frame.payload_len];
            found = Some((frame.lsn, parse_commit_timed_payload(payload, pos)?.0));
        }
        pos += frame.total_len;
    }
    Ok(found)
}

/// Keeps a completed segment for replicas: on disk when a retention directory exists, else in
/// memory up to `keep_bytes`.
fn keep_completed_segment(
    disk: Option<&Path>,
    retained: &mut VecDeque<Arc<RetainedWalSegment>>,
    retained_bytes: &mut usize,
    wal_gen: u64,
    wal_bytes: &[u8],
    keep_bytes: u64,
) {
    match disk {
        Some(data_dir) => replwal::retain_segment(data_dir, wal_gen, wal_bytes),
        None if keep_bytes > 0 => {
            retain_completed_segment(retained, retained_bytes, wal_gen, wal_bytes, keep_bytes);
        }
        None => {}
    }
}

fn retain_completed_segment(
    retained: &mut VecDeque<Arc<RetainedWalSegment>>,
    retained_bytes: &mut usize,
    wal_gen: u64,
    wal_bytes: &[u8],
    keep_bytes: u64,
) {
    if keep_bytes == 0 || wal_bytes.len() <= WAL_HEADER_SIZE {
        return;
    }
    if (wal_bytes.len() as u64) > keep_bytes {
        // Drop older segments so total retained memory stays strictly bounded, and skip storing a
        // single oversized segment (replicas can still fall back to `wal_archive_dir`).
        retained.clear();
        *retained_bytes = 0;
        return;
    }
    if retained.back().is_some_and(|s| s.wal_generation == wal_gen) {
        return;
    }
    let (mut min_lsn, mut max_lsn) = (u64::MAX, 0u64);
    let mut pos = WAL_HEADER_SIZE;
    while pos < wal_bytes.len() {
        match scan_wal_frame(wal_bytes, pos, wal_gen) {
            WalFrameScan::Valid(f) => {
                min_lsn = min_lsn.min(f.lsn);
                max_lsn = max_lsn.max(f.lsn);
                pos += f.total_len;
            }
            WalFrameScan::EndOfWal | WalFrameScan::Truncated => break,
            WalFrameScan::Corrupt(_) => return,
        }
    }
    if max_lsn == 0 {
        return;
    }
    let needed = wal_bytes.len();
    while (*retained_bytes as u64).saturating_add(needed as u64) > keep_bytes {
        if let Some(old) = retained.pop_front() {
            *retained_bytes = retained_bytes.saturating_sub(old.bytes.len());
        } else {
            break;
        }
    }
    let seg = Arc::new(RetainedWalSegment {
        wal_generation: wal_gen,
        min_lsn,
        max_lsn,
        bytes: wal_bytes[..pos].to_vec(),
    });
    *retained_bytes = retained_bytes.saturating_add(seg.bytes.len());
    retained.push_back(seg);
}

/// Reads and strictly verifies an archived completed WAL segment (`wal-{G:020}.wal`) unlocked.
pub fn read_verified_archived_wal_segment(
    archive_dir: &Path,
    wal_gen: u64,
) -> Result<Option<Arc<RetainedWalSegment>>, StorageError> {
    let path = archive_dir.join(format!("wal-{wal_gen:020}.wal"));
    let file = match crate::runtime_config::open_regular_readonly_nofollow(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StorageError::Io(e)),
    };
    let meta_len = file.metadata()?.len();
    if meta_len > MAX_ARCHIVED_WAL_SEGMENT_BYTES {
        return Err(StorageError::CorruptWal(format!(
            "archived WAL segment '{}' exceeds max allowed size ({meta_len} > {MAX_ARCHIVED_WAL_SEGMENT_BYTES} bytes)",
            path.display()
        )));
    }
    let mut bytes = Vec::with_capacity(meta_len.min(64 * 1024 * 1024) as usize);
    file.take(MAX_ARCHIVED_WAL_SEGMENT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ARCHIVED_WAL_SEGMENT_BYTES {
        return Err(StorageError::CorruptWal(format!(
            "archived WAL segment '{}' grew beyond max allowed size ({MAX_ARCHIVED_WAL_SEGMENT_BYTES} bytes)",
            path.display()
        )));
    }
    if bytes.len() < WAL_HEADER_SIZE {
        return Err(StorageError::CorruptWal(format!(
            "archived WAL segment '{}' is truncated ({} bytes)",
            path.display(),
            bytes.len()
        )));
    }
    let hdr = WalHeader::decode_and_verify(&bytes)?;
    if hdr.wal_generation != wal_gen {
        return Err(StorageError::CorruptWal(format!(
            "archived WAL segment '{}' generation mismatch: header={}, expected={wal_gen}",
            path.display(),
            hdr.wal_generation
        )));
    }
    let summary = inspect_wal_bytes(&bytes)?;
    if summary.valid_bytes < WAL_HEADER_SIZE || summary.wal_generation != wal_gen {
        return Err(StorageError::CorruptWal(format!(
            "archived WAL segment '{}' failed CRC verification",
            path.display()
        )));
    }
    bytes.truncate(summary.valid_bytes);
    Ok(Some(Arc::new(RetainedWalSegment {
        wal_generation: wal_gen,
        min_lsn: summary.first_lsn,
        max_lsn: summary.last_lsn,
        bytes,
    })))
}

const WAL_SPOOL_CHUNK_BYTES: usize = 256 * 1024;

enum SpoolError {
    /// Read failure on the live WAL store itself (must fail and halt the checkpoint).
    LiveWal(StorageError),
    /// Write/sync failure on the backup spool destination (isolated per backup tap).
    SpoolTarget(String),
}

fn spool_wal_store_to_file(store: &mut dyn WalStore, dst_path: &Path) -> Result<u64, SpoolError> {
    let cur_len = store.len().map_err(SpoolError::LiveWal)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(dst_path).map_err(|e| {
        SpoolError::SpoolTarget(format!(
            "failed to create spool file '{}': {e}",
            dst_path.display()
        ))
    })?;
    let mut buf = vec![0u8; WAL_SPOOL_CHUNK_BYTES];
    let mut offset = 0u64;
    let res: Result<(), SpoolError> = (|| {
        while offset < cur_len {
            let chunk = (cur_len - offset).min(buf.len() as u64) as usize;
            store
                .read_at(offset, &mut buf[..chunk])
                .map_err(SpoolError::LiveWal)?;
            file.write_all(&buf[..chunk]).map_err(|e| {
                SpoolError::SpoolTarget(format!("spool write '{}' failed: {e}", dst_path.display()))
            })?;
            offset += chunk as u64;
        }
        file.sync_all().map_err(|e| {
            SpoolError::SpoolTarget(format!("spool sync '{}' failed: {e}", dst_path.display()))
        })?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = res {
        let _ = disk::remove_file(dst_path);
        return Err(err);
    }
    Ok(cur_len)
}

fn spool_bytes_to_file(wal_bytes: &[u8], dst_path: &Path) -> Result<u64, String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(dst_path)
        .map_err(|e| format!("failed to create spool file '{}': {e}", dst_path.display()))?;
    let res: Result<(), String> = (|| {
        file.write_all(wal_bytes)
            .map_err(|e| format!("spool write '{}' failed: {e}", dst_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("spool sync '{}' failed: {e}", dst_path.display()))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = res {
        let _ = disk::remove_file(dst_path);
        return Err(err);
    }
    Ok(wal_bytes.len() as u64)
}

fn spool_bytes_to_taps(
    backup_taps: &[Arc<BackupWalTap>],
    wal_gen: u64,
    seg_name: &str,
    wal_bytes: &[u8],
) {
    for tap in backup_taps {
        let mut tap_st = tap.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if tap_st.error.is_some() || tap_st.spooled_segments.iter().any(|(g, _)| *g == wal_gen) {
            continue;
        }
        let dst_path = tap.spool_dir.join(seg_name);
        match spool_bytes_to_file(wal_bytes, &dst_path) {
            Ok(_) => tap_st.spooled_segments.push((wal_gen, dst_path)),
            Err(err) => tap_st.error = Some(err),
        }
    }
}

fn spool_store_to_taps(
    store: &mut dyn WalStore,
    backup_taps: &[Arc<BackupWalTap>],
    wal_gen: u64,
    seg_name: &str,
) -> Result<(), StorageError> {
    for tap in backup_taps {
        let mut tap_st = tap.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if tap_st.error.is_some() || tap_st.spooled_segments.iter().any(|(g, _)| *g == wal_gen) {
            continue;
        }
        let dst_path = tap.spool_dir.join(seg_name);
        match spool_wal_store_to_file(store, &dst_path) {
            Ok(_) => tap_st.spooled_segments.push((wal_gen, dst_path)),
            Err(SpoolError::SpoolTarget(err)) => tap_st.error = Some(err),
            Err(SpoolError::LiveWal(err)) => return Err(err),
        }
    }
    Ok(())
}

fn read_wal_header_gen(store: &mut dyn WalStore) -> Result<u64, StorageError> {
    let len = store.len()?;
    if len < WAL_HEADER_SIZE as u64 {
        return Err(StorageError::TruncatedFile {
            actual_bytes: len,
            expected_min_bytes: WAL_HEADER_SIZE as u64,
        });
    }
    let mut hdr_buf = [0u8; WAL_HEADER_SIZE];
    store.read_at(0, &mut hdr_buf)?;
    Ok(WalHeader::decode_and_verify(&hdr_buf)?.wal_generation)
}

/// Handle returned by `PersistentStore::stage_commit`, carrying the RAII active-committer guard
/// so `WalCoordinator` knows exact concurrency even after `WriteGate` is released.
pub struct StagedCommitTicket {
    pub ticket_id: u64,
    pub commit_lsn: u64,
    pub wal: Arc<WalCoordinator>,
    /// The outcome was handed out, so nothing about this ticket is left in the coordinator.
    settled: bool,
}

impl Drop for StagedCommitTicket {
    fn drop(&mut self) {
        self.wal.in_flight_committers.fetch_sub(1, Ordering::AcqRel);
        if !self.settled {
            self.wal.abandon_ticket(self.ticket_id);
        }
    }
}

/// Result of encoding and enqueueing a transaction's WAL frames under `GroupState`.
pub struct EnqueuedCommit {
    pub ticket: StagedCommitTicket,
    pub tx_id: u64,
    pub commit_lsn: u64,
    pub stamped_pages: Vec<(u32, PageRef)>,
    pub logged_page0: Option<Box<[u8; PAGE_SIZE]>>,
}

/// RAII guard preventing overlapping concurrent auto-checkpoints.
pub struct CheckpointInProgressGuard {
    wal: Arc<WalCoordinator>,
}

impl Drop for CheckpointInProgressGuard {
    fn drop(&mut self) {
        self.wal
            .checkpoint_in_progress
            .store(false, Ordering::Release);
    }
}

enum WalIoOutcome {
    Synced {
        new_wal_len: u64,
        written_bytes: u64,
    },
    CleanAppendFailure(String),
    Uncertain(String),
}

/// The turn of a batch to publish; it is over when this is dropped, also by a panic.
struct PublishTurn<'a> {
    wal: &'a WalCoordinator,
    number: u64,
    committers: usize,
    over: bool,
}

impl PublishTurn<'_> {
    fn end(&mut self, st: &mut GroupState) {
        if !std::mem::replace(&mut self.over, true) {
            st.turns_over += 1;
            (self.wal.synced_committers).fetch_sub(self.committers, Ordering::AcqRel);
        }
    }
}

impl Drop for PublishTurn<'_> {
    fn drop(&mut self) {
        if self.over {
            return;
        }
        let mut st = (self.wal.state.lock()).unwrap_or_else(PoisonError::into_inner);
        if std::thread::panicking() {
            // The next batch must not publish on top of a part of this one.
            self.wal.halted.store(true, Ordering::Release);
            (st.halted_error).get_or_insert_with(|| "publishing a commit panicked".to_owned());
        }
        self.end(&mut st);
        self.wal.wake_all(&st);
    }
}

/// Coordinates binary Redo WAL appends, `0.25 ms` adaptive bounded group commit (`0 µs` solo
/// fast path), checkpoint frame emission, and WAL recycling.
pub struct WalCoordinator {
    state: Mutex<GroupState>,
    cvar: Condvar,
    /// Level 4 mutex protecting WAL I/O and active hot-backup spool taps (never nested with L3).
    io: Mutex<WalIoState>,
    write_gate: Arc<WriteGate>,
    in_flight_committers: AtomicUsize,
    active_tx_writers: AtomicUsize,
    /// Those of `in_flight_committers` whose commit is synced.
    synced_committers: AtomicUsize,
    pending_len: AtomicUsize,
    pending_bytes_atomic: AtomicUsize,
    checkpoint_wal_bytes: AtomicU64,
    checkpoint_in_progress: AtomicBool,
    /// Block O: lock-free mirror of `state.halted_error.is_some()` so `is_halted()` never takes L3.
    halted: AtomicBool,
    /// Block R3: bounded retention cap for completed WAL segments (`0` when replication disabled).
    wal_keep_bytes: AtomicU64,
    /// Block R3: optional archive directory for unlocked replica catch-up fallback.
    wal_archive_dir: OnceLock<PathBuf>,
    /// Block R3: pure leaf weak cache of verified archived segments keyed by `wal_gen` (never held
    /// across disk I/O or CRC verification) so concurrent replicas share one `Arc`.
    archived_cache: Mutex<HashMap<u64, Weak<RetainedWalSegment>>>,
    /// Set for file-backed stores: completed segments for replicas go to
    /// `replwal::segment_dir` there instead of staying in memory.
    data_dir: OnceLock<PathBuf>,
    /// Block R3: active replica waiter count; when `0`, primary writers pay one relaxed load.
    repl_waiters: AtomicUsize,
    /// Block R3: pure leaf `(seq, cvar)` notified when synced LSN, generation, or halt advances.
    repl_notify: Arc<(Mutex<u64>, Condvar)>,
}

impl fmt::Debug for WalCoordinator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.metrics();
        f.debug_struct("WalCoordinator")
            .field("metrics", &m)
            .field(
                "in_flight_committers",
                &self.in_flight_committers.load(Ordering::Acquire),
            )
            .finish()
    }
}

impl WalCoordinator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        wal_store: Box<dyn WalStore>,
        write_gate: Arc<WriteGate>,
        wal_generation: u64,
        next_lsn: u64,
        next_tx_id: u64,
        synced_lsn: u64,
        wal_len: u64,
        checkpoint_wal_bytes: u64,
    ) -> Self {
        let metrics = WalMetrics {
            wal_generation,
            wal_len,
            synced_lsn,
            ..WalMetrics::default()
        };
        Self {
            state: Mutex::new(GroupState {
                wal_generation,
                timeline_id: [0u8; 16],
                next_lsn,
                next_tx_id,
                next_ticket_id: 1,
                synced_lsn,
                abort_epoch: 0,
                pending_checkpoint_new_gen: None,
                unfinished: None,
                finish_failed: None,
                wal_len,
                uncheckpointed_page_frames: 0,
                flushing: false,
                turns_given: 0,
                turns_over: 0,
                first_uncheckpointed_at: if wal_len > WAL_HEADER_SIZE as u64 {
                    Some(Instant::now())
                } else {
                    None
                },
                halted_error: None,
                pending: Vec::new(),
                pending_bytes: 0,
                last_multi_at: None,
                last_sync_us: 150,
                last_commit_ts_us: None,
                completed_tickets: HashMap::new(),
                abandoned_tickets: HashSet::new(),
                sleepers: HashMap::new(),
                metrics,
            }),
            cvar: Condvar::new(),
            io: Mutex::new(WalIoState {
                store: wal_store,
                active_wal_gen: wal_generation,
                synced_wal_len: wal_len,
                retained_segments: VecDeque::new(),
                retained_bytes: 0,
                next_tap_id: 1,
                backup_taps: Vec::new(),
            }),
            write_gate,
            in_flight_committers: AtomicUsize::new(0),
            active_tx_writers: AtomicUsize::new(0),
            synced_committers: AtomicUsize::new(0),
            pending_len: AtomicUsize::new(0),
            pending_bytes_atomic: AtomicUsize::new(0),
            checkpoint_wal_bytes: AtomicU64::new(checkpoint_wal_bytes.max(1)),
            checkpoint_in_progress: AtomicBool::new(false),
            halted: AtomicBool::new(false),
            wal_keep_bytes: AtomicU64::new(0),
            wal_archive_dir: OnceLock::new(),
            archived_cache: Mutex::new(HashMap::new()),
            data_dir: OnceLock::new(),
            repl_waiters: AtomicUsize::new(0),
            repl_notify: Arc::new((Mutex::new(0), Condvar::new())),
        }
    }

    pub fn set_wal_keep_bytes(&self, bytes: u64) {
        self.wal_keep_bytes.store(bytes, Ordering::Release);
    }

    pub fn wal_keep_bytes(&self) -> u64 {
        self.wal_keep_bytes.load(Ordering::Acquire)
    }

    pub fn set_wal_archive_dir(&self, dir: Option<PathBuf>) {
        if let Some(d) = dir {
            let _ = self.wal_archive_dir.set(d);
        }
    }

    pub fn wal_archive_dir(&self) -> Option<&Path> {
        self.wal_archive_dir.get().map(PathBuf::as_path)
    }

    /// Zero-overhead wakeup for connected replication sender threads.
    /// MUST NOT be called while holding `L3` or `L4`.
    #[inline]
    fn notify_repl_waiters(&self) {
        if self.repl_waiters.load(Ordering::SeqCst) > 0 {
            let (lock, cvar) = &*self.repl_notify;
            let mut seq = lock.lock().unwrap_or_else(PoisonError::into_inner);
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        }
    }

    /// Registers a replication sender thread in `repl_waiters` for its streaming loop lifetime
    /// (`Ordering::SeqCst` pairs with `notify_repl_waiters` to eliminate lost wakeups).
    pub fn register_repl_waiter(&self) -> ReplWaiterRegistration<'_> {
        self.repl_waiters.fetch_add(1, Ordering::SeqCst);
        ReplWaiterRegistration {
            counter: &self.repl_waiters,
        }
    }

    /// Reads the current replication sequence token before checking `L3`/`L4` state.
    pub fn repl_notify_seq(&self) -> u64 {
        *self
            .repl_notify
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits up to `timeout` using a pre-registered [`ReplWaiterRegistration`] for `synced_lsn`,
    /// `wal_generation`, or halt state to advance past `observed_seq`.
    pub fn wait_for_wal_advance_registered(
        &self,
        _reg: &ReplWaiterRegistration<'_>,
        observed_seq: u64,
        timeout: Duration,
    ) {
        let (lock, cvar) = &*self.repl_notify;
        let guard = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if *guard == observed_seq {
            let _ = cvar
                .wait_timeout(guard, timeout)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Waits up to `timeout` for `synced_lsn`, `wal_generation`, or halt state to advance past
    /// `observed_seq`. Registers in `repl_waiters` using an RAII guard so idle writers skip locking.
    pub fn wait_for_wal_advance(&self, observed_seq: u64, timeout: Duration) {
        let reg = self.register_repl_waiter();
        self.wait_for_wal_advance_registered(&reg, observed_seq, timeout);
    }

    /// Returns `(wal_generation, synced_lsn, timeline_id, halted)` under `L3`.
    pub fn wal_generation_and_synced_lsn(&self) -> (u64, u64, [u8; 16], bool) {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (
            st.wal_generation,
            st.synced_lsn,
            st.timeline_id,
            st.halted_error.is_some(),
        )
    }

    /// `(wal_generation, lsn)` bounds on anything a replica can have received: the newest LSN
    /// handed out (it can be on the wire before it is published as synced) and the generation of
    /// a checkpoint whose recycle is still in flight.
    pub fn newest_wal_position(&self) -> (u64, u64) {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (
            st.pending_checkpoint_new_gen.unwrap_or(st.wal_generation),
            st.next_lsn.saturating_sub(1),
        )
    }

    /// Returns `(wal_generation, wal_len, synced_lsn, timeline_id)` under `L3`.
    pub fn wal_generation_and_len(&self) -> (u64, u64, u64, [u8; 16]) {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        (st.wal_generation, st.wal_len, st.synced_lsn, st.timeline_id)
    }

    fn read_cached_archived_segment(
        &self,
        arch_dir: &Path,
        wal_gen: u64,
    ) -> Result<Option<Arc<RetainedWalSegment>>, StorageError> {
        {
            let mut cache = self
                .archived_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.retain(|_, w| w.strong_count() > 0);
            if let Some(seg) = cache.get(&wal_gen).and_then(Weak::upgrade) {
                return Ok(Some(seg));
            }
        }
        let Some(seg) = read_verified_archived_wal_segment(arch_dir, wal_gen)? else {
            return Ok(None);
        };
        let mut cache = self
            .archived_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        cache.retain(|_, w| w.strong_count() > 0);
        if let Some(existing) = cache.get(&wal_gen).and_then(Weak::upgrade) {
            return Ok(Some(existing));
        }
        cache.insert(wal_gen, Arc::downgrade(&seg));
        Ok(Some(seg))
    }

    pub fn set_data_dir(&self, dir: PathBuf) {
        let _ = self.data_dir.set(dir);
    }

    fn replication_wal_dir(&self) -> Option<PathBuf> {
        replwal::segment_dir(self.data_dir.get()?)
    }

    /// A completed segment from the on-disk retention directory, else from the WAL archive.
    fn read_completed_segment_from_disk(
        &self,
        wal_gen: u64,
    ) -> Result<Option<Arc<RetainedWalSegment>>, StorageError> {
        if let Some(dir) = self.replication_wal_dir() {
            // Retained segments are not synced: skip one a crash tore. A complete segment
            // ends in its checkpoint frame.
            if let Ok(Some(seg)) = self.read_cached_archived_segment(&dir, wal_gen)
                && inspect_wal_bytes(&seg.bytes).is_ok_and(|s| s.ended_with_checkpoint)
            {
                return Ok(Some(seg));
            }
        }
        match self.wal_archive_dir() {
            Some(arch_dir) => self.read_cached_archived_segment(arch_dir, wal_gen),
            None => Ok(None),
        }
    }

    /// The oldest completed generation still readable from the retention directory.
    fn earliest_retained_on_disk(&self) -> Option<u64> {
        replwal::earliest_generation(self.data_dir.get()?)
    }

    /// The last timed commit at or before `lsn` in generation `wal_gen`; `None` overall when
    /// that generation is no longer the active one.
    #[allow(clippy::type_complexity)] // Outer: still active. Inner: a commit was found.
    fn active_commit_at_or_before(
        &self,
        wal_gen: u64,
        lsn: u64,
    ) -> Result<Option<Option<(u64, i64)>>, StorageError> {
        let bytes = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            if io.active_wal_gen != wal_gen {
                return Ok(None);
            }
            let mut bytes = vec![0u8; io.synced_wal_len as usize];
            io.store.read_at(0, &mut bytes)?;
            bytes
        };
        last_timed_commit(&bytes, wal_gen, lsn).map(Some)
    }

    /// `(lsn, commit_ts_us)` of the last commit held in the active WAL generation.
    pub fn last_active_commit(&self) -> Result<Option<(u64, i64)>, StorageError> {
        let active = self
            .io
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_wal_gen;
        Ok(self.active_commit_at_or_before(active, u64::MAX)?.flatten())
    }

    /// `(lsn, commit_ts_us)` of the last commit at or before `lsn`, looking back from generation
    /// `wal_gen`. `None` when the history that would say is gone (or holds no timed commit).
    /// Used to check that a replica's history is a prefix of this one.
    pub fn last_commit_at_or_before(
        &self,
        wal_gen: u64,
        lsn: u64,
    ) -> Result<Option<(u64, i64)>, StorageError> {
        let active = self
            .io
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active_wal_gen;
        for generation in (1..=wal_gen.min(active)).rev() {
            if let Some(found) = self.active_commit_at_or_before(generation, lsn)? {
                if found.is_some() {
                    return Ok(found);
                }
                continue;
            }
            let Some(segment) = self.load_completed_segment(generation)? else {
                // Only the history line survives. It speaks for `lsn` if the whole generation
                // is at or before it.
                return Ok(self
                    .data_dir
                    .get()
                    .and_then(|dir| replwal::last_commit(dir, generation))
                    .filter(|(commit_lsn, _)| *commit_lsn <= lsn));
            };
            let found = last_timed_commit(&segment.bytes, generation, lsn)?;
            if found.is_some() {
                return Ok(found);
            }
        }
        Ok(None)
    }

    /// Zero-copy lookup of a completed WAL segment (`wal_gen < active_wal_gen`) in
    /// `retained_segments` (returning cloned `Arc`), falling back to disk unlocked.
    /// Never swallows archive corruption errors.
    pub fn load_completed_segment(
        &self,
        wal_gen: u64,
    ) -> Result<Option<Arc<RetainedWalSegment>>, StorageError> {
        if self.is_halted() {
            return Err(StorageError::WalHalted(
                self.halted_reason()
                    .unwrap_or_else(|| "WAL halted".to_owned()),
            ));
        }
        let retained_opt = {
            let io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is_halted() {
                return Err(StorageError::WalHalted(
                    self.halted_reason()
                        .unwrap_or_else(|| "WAL halted".to_owned()),
                ));
            }
            if wal_gen >= io.active_wal_gen {
                return Ok(None);
            }
            io.retained_segments
                .iter()
                .find(|s| s.wal_generation == wal_gen)
                .cloned()
        };
        if retained_opt.is_some() {
            return Ok(retained_opt);
        }
        self.read_completed_segment_from_disk(wal_gen)
    }

    /// Reads either active WAL bytes for `wal_gen == active_wal_gen` OR returns a cached/archived
    /// completed segment `Arc<RetainedWalSegment>` zero-copy so senders never re-read/re-CRC an
    /// archive file on every 256 KiB chunk.
    pub fn read_replica_source(
        &self,
        wal_gen: u64,
        offset: u64,
        max_bytes: usize,
    ) -> Result<WalReplicaRead, StorageError> {
        if self.is_halted() {
            return Err(StorageError::WalHalted(
                self.halted_reason()
                    .unwrap_or_else(|| "WAL halted".to_owned()),
            ));
        }
        let capped = max_bytes.clamp(1, MAX_REPL_CHUNK_BYTES);
        let (retained_opt, earliest_gen, active_gen) = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is_halted() {
                return Err(StorageError::WalHalted(
                    self.halted_reason()
                        .unwrap_or_else(|| "WAL halted".to_owned()),
                ));
            }
            if io.active_wal_gen == wal_gen {
                let synced_len = io.synced_wal_len;
                if offset > synced_len {
                    return Err(StorageError::CorruptWal(format!(
                        "replication read offset {offset} exceeds synced WAL length {synced_len} for gen {wal_gen}"
                    )));
                }
                if offset == synced_len {
                    return Ok(WalReplicaRead::AtEnd {
                        active_wal_gen: wal_gen,
                        synced_wal_len: synced_len,
                    });
                }
                let want = (synced_len - offset).min(capped as u64) as usize;
                let mut buf = vec![0u8; want];
                io.store.read_at(offset, &mut buf)?;
                return Ok(WalReplicaRead::ActiveData {
                    wal_generation: wal_gen,
                    offset,
                    bytes: buf,
                    synced_len,
                });
            }
            if wal_gen > io.active_wal_gen {
                return Err(StorageError::CorruptWal(format!(
                    "requested future WAL generation {wal_gen} (active={})",
                    io.active_wal_gen
                )));
            }
            let seg = io
                .retained_segments
                .iter()
                .find(|s| s.wal_generation == wal_gen)
                .cloned();
            let earliest = io
                .retained_segments
                .front()
                .map_or(io.active_wal_gen, |s| s.wal_generation);
            (seg, earliest, io.active_wal_gen)
        };
        if let Some(seg) = retained_opt {
            return Ok(WalReplicaRead::CompletedSegment(seg));
        }
        if let Some(seg) = self.read_completed_segment_from_disk(wal_gen)? {
            return Ok(WalReplicaRead::CompletedSegment(seg));
        }
        Ok(WalReplicaRead::Gap {
            requested_gen: wal_gen,
            earliest_available_gen: self
                .earliest_retained_on_disk()
                .unwrap_or(earliest_gen)
                .min(active_gen),
        })
    }

    /// Reads up to `MAX_REPL_CHUNK_BYTES` of already-synced WAL bytes for `wal_gen` starting at
    /// `offset`. Lookup order: (1) active `io.store` clamped to `synced_wal_len`, (2) in-memory
    /// `retained_segments` (`Arc` cloned under `L4`, sliced unlocked), (3) `wal_archive_dir`
    /// (unlocked disk read verifying header gen & frame CRCs).
    pub fn read_synced_wal_chunk(
        &self,
        wal_gen: u64,
        offset: u64,
        max_bytes: usize,
    ) -> Result<WalChunkRead, StorageError> {
        if self.is_halted() {
            return Err(StorageError::WalHalted(
                self.halted_reason()
                    .unwrap_or_else(|| "WAL halted".to_owned()),
            ));
        }
        let capped = max_bytes.clamp(1, MAX_REPL_CHUNK_BYTES);
        let (retained_opt, earliest_gen, active_gen) = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is_halted() {
                return Err(StorageError::WalHalted(
                    self.halted_reason()
                        .unwrap_or_else(|| "WAL halted".to_owned()),
                ));
            }
            if io.active_wal_gen == wal_gen {
                let synced_len = io.synced_wal_len;
                if offset > synced_len {
                    return Err(StorageError::CorruptWal(format!(
                        "replication read offset {offset} exceeds synced WAL length {synced_len} for gen {wal_gen}"
                    )));
                }
                if offset == synced_len {
                    return Ok(WalChunkRead::AtEnd {
                        active_wal_gen: wal_gen,
                        synced_wal_len: synced_len,
                    });
                }
                let want = (synced_len - offset).min(capped as u64) as usize;
                let mut buf = vec![0u8; want];
                io.store.read_at(offset, &mut buf)?;
                return Ok(WalChunkRead::Data {
                    wal_generation: wal_gen,
                    offset,
                    bytes: buf,
                    is_active: true,
                    segment_len: synced_len,
                });
            }
            if wal_gen > io.active_wal_gen {
                return Err(StorageError::CorruptWal(format!(
                    "requested future WAL generation {wal_gen} (active={})",
                    io.active_wal_gen
                )));
            }
            let seg = io
                .retained_segments
                .iter()
                .find(|s| s.wal_generation == wal_gen)
                .cloned();
            let earliest = io
                .retained_segments
                .front()
                .map_or(io.active_wal_gen, |s| s.wal_generation);
            (seg, earliest, io.active_wal_gen)
        }; // L4 released!

        if let Some(seg) = retained_opt {
            let seg_len = seg.bytes.len() as u64;
            if offset >= seg_len {
                return Ok(WalChunkRead::SegmentComplete {
                    wal_generation: wal_gen,
                    next_gen: wal_gen.saturating_add(1),
                });
            }
            let start = offset as usize;
            let end = start.saturating_add(capped).min(seg.bytes.len());
            return Ok(WalChunkRead::Data {
                wal_generation: wal_gen,
                offset,
                bytes: seg.bytes[start..end].to_vec(),
                is_active: false,
                segment_len: seg_len,
            });
        }

        if let Some(seg) = self.read_completed_segment_from_disk(wal_gen)? {
            let seg_len = seg.bytes.len() as u64;
            if offset >= seg_len {
                return Ok(WalChunkRead::SegmentComplete {
                    wal_generation: wal_gen,
                    next_gen: wal_gen.saturating_add(1),
                });
            }
            let start = offset as usize;
            let end = start.saturating_add(capped).min(seg.bytes.len());
            return Ok(WalChunkRead::Data {
                wal_generation: wal_gen,
                offset,
                bytes: seg.bytes[start..end].to_vec(),
                is_active: false,
                segment_len: seg_len,
            });
        }

        Ok(WalChunkRead::Gap {
            requested_gen: wal_gen,
            earliest_available_gen: earliest_gen.min(active_gen),
        })
    }

    /// Standby-only: appends re-encoded WAL frames and `sync_data()` under `L4` ONLY (zero
    /// `L0`/`L2`/`L3` held during fsync!). Updates `synced_wal_len` only after `sync_data()` succeeds.
    /// Halts the coordinator fail-closed on uncertain `sync_data()` or failed rollback.
    pub fn append_replicated_frames_and_sync(&self, bytes: &[u8]) -> Result<u64, StorageError> {
        if self.is_halted() {
            return Err(StorageError::WalHalted(
                self.halted_reason()
                    .unwrap_or_else(|| "WAL halted".to_owned()),
            ));
        }
        let halt_reason = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            if self.is_halted() {
                return Err(StorageError::WalHalted(
                    self.halted_reason()
                        .unwrap_or_else(|| "WAL halted".to_owned()),
                ));
            }
            let pre_len = match io.store.len() {
                Ok(l) => l,
                Err(err) => {
                    let reason = format!("replicated WAL len() failed: {err}");
                    self.halted.store(true, Ordering::Release);
                    drop(io);
                    self.complete_halt(Vec::new(), reason.clone());
                    return Err(StorageError::WalHalted(reason));
                }
            };
            let new_len = match io.store.append(bytes) {
                Ok(len) => len,
                Err(StorageError::WalHalted(reason)) => {
                    self.halted.store(true, Ordering::Release);
                    drop(io);
                    self.complete_halt(Vec::new(), reason.clone());
                    return Err(StorageError::WalHalted(reason));
                }
                Err(err) => {
                    let trunc_res = io.store.truncate(pre_len);
                    let sync_res = io.store.sync_data();
                    if let Err(rb_err) = trunc_res.and(sync_res) {
                        let reason = format!(
                            "replicated WAL append failed ({err}) and rollback failed ({rb_err})"
                        );
                        self.halted.store(true, Ordering::Release);
                        drop(io);
                        self.complete_halt(Vec::new(), reason.clone());
                        return Err(StorageError::WalHalted(reason));
                    }
                    return Err(err);
                }
            };
            if let Err(err) = io.store.sync_data() {
                let reason = format!("replicated WAL sync_data failed: {err}");
                self.halted.store(true, Ordering::Release);
                reason
            } else {
                io.synced_wal_len = new_len;
                return Ok(new_len);
            }
        };
        // L4 released before L3.
        self.complete_halt(Vec::new(), halt_reason.clone());
        Err(StorageError::WalHalted(halt_reason))
    }

    /// Standby-only: appends a replicated `Checkpoint(applied_lsn, timeline_id)` frame at
    /// `cp_frame_lsn` and issues `sync_data()` under `L4` ONLY.
    pub fn append_replicated_checkpoint_and_sync(
        &self,
        wal_gen: u64,
        cp_frame_lsn: u64,
        applied_lsn: u64,
        timeline_id: [u8; 16],
    ) -> Result<u64, StorageError> {
        let mut cp_bytes = Vec::with_capacity(60);
        encode_checkpoint_with_timeline_frame(
            &mut cp_bytes,
            wal_gen,
            cp_frame_lsn,
            applied_lsn,
            timeline_id,
        );
        self.append_replicated_frames_and_sync(&cp_bytes)
    }

    /// Standby-only: recycles local `rustsql.wal` to `new_gen` under `L4`, then sequentially
    /// updates `GroupState` under `L3` (never nested!).
    pub fn finish_replicated_wal_recycle(
        &self,
        new_gen: u64,
        cp_frame_lsn: u64,
        timeline_id: [u8; 16],
    ) -> Result<(), StorageError> {
        let new_header = WalHeader::new(new_gen).encode();
        let halt_err = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            let WalIoState {
                store,
                backup_taps,
                active_wal_gen,
                ..
            } = &mut *io;
            let seg_name = format!("wal-{:020}.wal", *active_wal_gen);
            let reset =
                spool_store_to_taps(store.as_mut(), backup_taps, *active_wal_gen, &seg_name)
                    .and_then(|()| store.reset(&new_header));
            match reset {
                Ok(()) => {
                    io.active_wal_gen = new_gen;
                    io.synced_wal_len = WAL_HEADER_SIZE as u64;
                    io.retained_segments.clear();
                    io.retained_bytes = 0;
                    None
                }
                Err(err) => {
                    self.halted.store(true, Ordering::Release);
                    Some(err)
                }
            }
        }; // L4 released BEFORE L3!
        if let Some(err) = halt_err {
            let reason = format!("replicated WAL recycle failed: {err}");
            self.complete_halt(Vec::new(), reason.clone());
            return Err(StorageError::WalHalted(reason));
        }
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.wal_generation = new_gen;
            st.timeline_id = timeline_id;
            st.synced_lsn = st.synced_lsn.max(cp_frame_lsn);
            st.next_lsn = st.synced_lsn.saturating_add(1);
            st.wal_len = WAL_HEADER_SIZE as u64;
            st.uncheckpointed_page_frames = 0;
            st.first_uncheckpointed_at = None;
            st.metrics.checkpoints += 1;
            self.wake_all(&st);
        }
        self.notify_repl_waiters();
        Ok(())
    }

    /// Standby-only: advances in-memory `GroupState` under `L3` after a replicated transaction is
    /// durably synced (`L4`) and published into `Pager` (`L2`).
    pub fn advance_replicated_state(&self, update: ReplicatedCommitState) {
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.timeline_id = update.timeline_id;
            st.synced_lsn = st.synced_lsn.max(update.commit_lsn);
            st.next_lsn = st.synced_lsn.saturating_add(1);
            st.next_tx_id = st.next_tx_id.max(update.next_tx_id_floor);
            st.wal_len = update.wal_len;
            if let Some(ts) = update.commit_ts_us {
                st.last_commit_ts_us = Some(st.last_commit_ts_us.map_or(ts, |prev| prev.max(ts)));
            }
            if update.wal_len > WAL_HEADER_SIZE as u64 {
                st.first_uncheckpointed_at.get_or_insert_with(Instant::now);
            }
            st.metrics.commits += update.commits;
            st.metrics.sync_calls += 1;
            st.metrics.wal_bytes_written = st
                .metrics
                .wal_bytes_written
                .saturating_add(update.bytes_written);
            st.metrics.wal_fpi_frames = st.metrics.wal_fpi_frames.saturating_add(update.fpi_frames);
            st.metrics.wal_delta_frames = st
                .metrics
                .wal_delta_frames
                .saturating_add(update.delta_frames);
            st.uncheckpointed_page_frames = st
                .uncheckpointed_page_frames
                .saturating_add(update.fpi_frames + update.delta_frames);
            self.wake_all(&st);
        }
        self.notify_repl_waiters();
    }

    /// Promotion-only: recycles local `rustsql.wal` to `wal_gen + 1` with `new_timeline_id`
    /// (`L3` read -> `L4` reset+sync_all -> `L3` update; `L3` and `L4` NEVER nested!).
    pub fn recycle_for_promotion(
        &self,
        new_timeline_id: [u8; 16],
        promoted_lsn: u64,
    ) -> Result<u64, StorageError> {
        let new_gen = {
            let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(ref halted) = st.halted_error {
                return Err(StorageError::WalHalted(halted.clone()));
            }
            st.wal_generation
                .checked_add(1)
                .ok_or_else(|| StorageError::CorruptWal("WAL generation overflow".to_owned()))?
        };
        let new_header = WalHeader::new(new_gen).encode();
        let halt_err = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            match io.store.reset(&new_header) {
                Ok(()) => {
                    io.active_wal_gen = new_gen;
                    io.synced_wal_len = WAL_HEADER_SIZE as u64;
                    io.retained_segments.clear();
                    io.retained_bytes = 0;
                    None
                }
                Err(err) => {
                    self.halted.store(true, Ordering::Release);
                    Some(err)
                }
            }
        };
        if let Some(err) = halt_err {
            let reason = format!("promotion WAL recycle failed: {err}");
            self.complete_halt(Vec::new(), reason.clone());
            return Err(StorageError::WalHalted(reason));
        }
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.wal_generation = new_gen;
            st.timeline_id = new_timeline_id;
            st.synced_lsn = st.synced_lsn.max(promoted_lsn);
            st.next_lsn = st.synced_lsn.saturating_add(1);
            st.wal_len = WAL_HEADER_SIZE as u64;
            st.uncheckpointed_page_frames = 0;
            st.first_uncheckpointed_at = None;
            st.metrics.checkpoints += 1;
            self.wake_all(&st);
        }
        self.notify_repl_waiters();
        Ok(new_gen)
    }

    pub fn set_checkpoint_wal_bytes(&self, bytes: u64) {
        self.checkpoint_wal_bytes
            .store(bytes.max(1), Ordering::Release);
    }

    pub fn checkpoint_wal_bytes(&self) -> u64 {
        self.checkpoint_wal_bytes.load(Ordering::Acquire)
    }

    pub fn synced_lsn(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .synced_lsn
    }

    pub fn wal_len(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .wal_len
    }

    /// Lock-free halt check (never acquires `L3` `GroupState` mutex).
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    /// Returns the halt reason if the WAL coordinator has fault-halted (acquires `L3`).
    pub fn halted_reason(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .halted_error
            .clone()
    }

    /// Seeds the monotonic UTC commit-timestamp floor (e.g. from crash recovery or WAL archive)
    /// so post-restart commits never emit timestamps earlier than already-committed history.
    pub fn seed_last_commit_ts_us(&self, ts_us: Option<i64>) {
        if let Some(ts) = ts_us {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.last_commit_ts_us = Some(st.last_commit_ts_us.map_or(ts, |prev| prev.max(ts)));
        }
    }

    /// Sets the 128-bit database timeline identifier stamped into `CommitTimed` and `Checkpoint`
    /// WAL frames (`[0; 16]` emits legacy untimelined frames).
    pub fn set_timeline_id(&self, timeline_id: [u8; 16]) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.timeline_id = timeline_id;
    }

    pub fn metrics(&self) -> WalMetrics {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let checkpoint_age_bytes = st.wal_len.saturating_sub(WAL_HEADER_SIZE as u64);
        let checkpoint_age_ms = st.first_uncheckpointed_at.map_or(0, |t| {
            t.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
        });
        WalMetrics {
            wal_generation: st.wal_generation,
            wal_len: st.wal_len,
            synced_lsn: st.synced_lsn,
            checkpoint_threshold_bytes: self.checkpoint_wal_bytes.load(Ordering::Acquire),
            checkpoint_age_bytes,
            checkpoint_age_ms,
            uncheckpointed_page_frames: st.uncheckpointed_page_frames,
            pending_commits: st.pending.len() as u64,
            pending_bytes: st.pending_bytes as u64,
            halted: st.halted_error.is_some(),
            ..st.metrics
        }
    }

    pub fn try_begin_checkpoint(self: &Arc<Self>) -> Option<CheckpointInProgressGuard> {
        if self
            .checkpoint_in_progress
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(CheckpointInProgressGuard {
                wal: Arc::clone(self),
            })
        } else {
            None
        }
    }

    pub fn inc_active_tx_writers(&self) {
        self.active_tx_writers.fetch_add(1, Ordering::AcqRel);
    }

    pub fn dec_active_tx_writers(&self) {
        self.active_tx_writers.fetch_sub(1, Ordering::AcqRel);
    }

    #[inline]
    fn unsynced_committers(&self) -> usize {
        (self.in_flight_committers.load(Ordering::Acquire))
            .saturating_sub(self.synced_committers.load(Ordering::Acquire))
    }

    #[inline]
    fn total_active_writers(&self) -> usize {
        self.unsynced_committers()
            + self.active_tx_writers.load(Ordering::Acquire)
            + self.write_gate.queued_or_active()
    }

    /// Assigns monotonic `tx_id` and LSNs, stamps every dirty page with `commit_lsn` + CRC32,
    /// encodes WAL `FpiPage`/`PageDelta` + `CommitTimed` frames salted with `wal_generation`, and
    /// enqueues the commit into the group-commit queue.
    ///
    /// First-touch pages (where `prev_image_for(pid)` returns `None`) ALWAYS emit a full 8 KiB
    /// `FpiPage` to guarantee torn-page healing. Subsequent touches in the same WAL generation
    /// diff `prev_img` against the LSN+CRC32-stamped `new_img` and emit `PageDelta` whenever
    /// `delta.len() < PAGE_SIZE / 2`, falling back to `FpiPage` otherwise.
    ///
    /// Called under `StoreState` lock (L2 -> L3). Does NO disk I/O!
    pub fn enqueue_commit<'a, F>(
        self: &Arc<Self>,
        mut dirty_pages: Vec<(u32, PageRef)>,
        superblock_to_log: Option<Superblock>,
        prev_page0: Option<&'a [u8; PAGE_SIZE]>,
        prev_image_for: F,
    ) -> Result<EnqueuedCommit, StorageError>
    where
        F: Fn(u32) -> Option<&'a [u8; PAGE_SIZE]>,
    {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(ref halted) = st.halted_error {
            return Err(StorageError::WalHalted(halted.clone()));
        }

        dirty_pages.sort_unstable_by_key(|(pid, _)| *pid);

        let ticket_id = st.next_ticket_id;
        st.next_ticket_id = st.next_ticket_id.wrapping_add(1);
        let tx_id = st.next_tx_id;
        st.next_tx_id += 1;

        let page_frame_count = dirty_pages.len() + usize::from(superblock_to_log.is_some());
        let first_lsn = st.next_lsn;
        // All that waits is written as one batch, with one sync. A commit that joins one says so
        // in the log, after its first changed page and before its commit record, so that
        // recovery can drop a batch that a power failure tore (see `wal::torn_tail`).
        let batch_first_lsn = st.pending.first().map(|commit| commit.first_lsn);
        let batch_first_lsn = match std::env::var_os("DBG_FIRST") {
            Some(_) => batch_first_lsn.or((st.flushing || st.is_publishing()).then_some(first_lsn)),
            None => batch_first_lsn,
        };
        let every = std::env::var_os("DBG_EVERY").is_some();
        let marker_count = batch_first_lsn.map_or(0, |_| if every { dirty_pages.len() } else { dirty_pages.len().min(2) });
        let commit_lsn = first_lsn + (page_frame_count + marker_count) as u64;
        st.next_lsn = commit_lsn + 1;
        // An unfinished checkpoint is finished before this is written.
        let wal_gen = st.unfinished.map_or(st.wal_generation, |cp| cp.new_gen);

        // The whole pages of a large commit are not copied before they are written.
        let copies_pages = page_frame_count * PAGE_SIZE <= APPEND_BYTES;
        let mut log = Vec::new();
        let mut log_bytes = 0;
        let whole_pages = if copies_pages {
            let is_new = |(pid, _): &&(u32, PageRef)| prev_image_for(*pid).is_none();
            dirty_pages.iter().filter(is_new).count() + usize::from(superblock_to_log.is_some())
        } else {
            0
        };
        let mut wal_bytes =
            Vec::with_capacity(page_frame_count.min(64) * 256 + 64 + whole_pages * FPI_FRAME_BYTES);
        let mut cur_lsn = first_lsn;
        let mut fpi_frames = 0u64;
        let mut delta_frames = 0u64;

        // Emit Page 0 first if superblock changed (or first commit of fresh WAL generation).
        // Always emit full 8 KiB `FpiPage` for Page 0 (never `PageDelta(0)`) so mid-generation
        // hot-backup replica seeds (whose `PitrReplayer::finish` restamps Page 0's checkpoint_lsn
        // and starts with an empty WAL) never hit a Page 0 delta CRC32 mismatch.
        let _ = prev_page0;
        let logged_page0 = if let Some(sb) = superblock_to_log {
            let page0 = Box::new(sb.encode_page_with_lsn(commit_lsn));
            encode_fpi_frame(&mut wal_bytes, wal_gen, cur_lsn, tx_id, 0, page0.as_ref());
            fpi_frames += 1;
            cur_lsn += 1;
            Some(page0)
        } else {
            None
        };

        let mut markers = Vec::new();
        let last_page = dirty_pages.len().saturating_sub(1);
        // Stamp commit_lsn + CRC32 FIRST on every dirty page, then diff against prior WAL image!
        for (number, (pid, page)) in dirty_pages.iter_mut().enumerate() {
            stamp_page_lsn_and_checksum(Arc::make_mut(page), commit_lsn);
            let delta = prev_image_for(*pid)
                .map(|prev| encode_page_delta(prev, page.as_ref()))
                .filter(|delta| delta.len() < PAGE_SIZE / 2);
            if let Some(delta) = delta {
                encode_page_delta_frame(&mut wal_bytes, wal_gen, cur_lsn, tx_id, *pid, &delta);
                delta_frames += 1;
            } else {
                fpi_frames += 1;
                if copies_pages {
                    encode_fpi_frame(&mut wal_bytes, wal_gen, cur_lsn, tx_id, *pid, page.as_ref());
                } else {
                    if !wal_bytes.is_empty() {
                        log_bytes += wal_bytes.len();
                        log.push(LogPiece::Frames(std::mem::take(&mut wal_bytes)));
                    }
                    log_bytes += FPI_FRAME_BYTES;
                    log.push(LogPiece::Page {
                        lsn: cur_lsn,
                        page_id: *pid,
                        image: Arc::clone(page),
                    });
                }
            }
            cur_lsn += 1;
            if let Some(first) = batch_first_lsn
                && (every || number == 0 || number == last_page)
            {
                markers.push((log.len(), wal_bytes.len()));
                // The leader of the batch says where and when it ends.
                let batch = Batch {
                    first,
                    last: commit_lsn,
                    until_us: 0,
                };
                encode_batch_marker_frame(&mut wal_bytes, wal_gen, cur_lsn, tx_id, *pid, batch);
                cur_lsn += 1;
            }
        }

        debug_assert_eq!(cur_lsn, commit_lsn);
        let commit_ts_us = crate::types::current_utc_datetime_us_precise()
            .max(st.last_commit_ts_us.unwrap_or(i64::MIN));
        st.last_commit_ts_us = Some(commit_ts_us);
        encode_commit_timed_with_timeline_frame(
            &mut wal_bytes,
            wal_gen,
            commit_lsn,
            tx_id,
            commit_ts_us,
            st.timeline_id,
        );

        log_bytes += wal_bytes.len();
        log.push(LogPiece::Frames(wal_bytes));
        st.pending_bytes += log_bytes;
        st.pending.push(PendingCommit {
            tx_id,
            wal_generation: wal_gen,
            ticket_id,
            first_lsn,
            commit_lsn,
            commit_ts_us,
            log,
            markers,
            log_bytes,
            fpi_frames,
            delta_frames,
        });
        self.pending_len.store(st.pending.len(), Ordering::Release);
        self.pending_bytes_atomic
            .store(st.pending_bytes, Ordering::Release);
        self.in_flight_committers.fetch_add(1, Ordering::AcqRel);

        Ok(EnqueuedCommit {
            ticket: StagedCommitTicket {
                ticket_id,
                commit_lsn,
                wal: Arc::clone(self),
                settled: false,
            },
            tx_id,
            commit_lsn,
            stamped_pages: dirty_pages,
            logged_page0,
        })
    }

    /// Atomically finishes a clean `ENOSPC` append failure while the caller holds `StoreState` (L2).
    /// Strict lock order: L2 -> L3.
    pub fn complete_disk_full_abort(&self, ticket_ids: Vec<u64>, reason: String) {
        crate::log::storage_error(&format!("commit failed, the disk is full: {reason}"));
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        st.next_lsn = st.synced_lsn + 1;
        st.abort_epoch = st.abort_epoch.wrapping_add(1);
        st.pending_checkpoint_new_gen = st.unfinished.map(|cp| cp.new_gen);
        for tid in ticket_ids {
            st.settle(tid, Err(StorageError::DiskFull(reason.clone())));
        }
        for dep in std::mem::take(&mut st.pending) {
            st.settle(dep.ticket_id, Err(StorageError::DiskFull(reason.clone())));
        }
        st.pending_bytes = 0;
        self.pending_len.store(0, Ordering::Release);
        self.pending_bytes_atomic.store(0, Ordering::Release);
        st.flushing = false;
        self.wake_all(&st);
    }

    /// Atomically halts the WAL after an uncertain sync/publish failure while caller holds L2.
    /// Strict lock order: L2 -> L3.
    pub fn complete_halt(&self, ticket_ids: Vec<u64>, reason: String) {
        crate::log::storage_halted(&reason);
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.halted_error = Some(reason.clone());
            st.pending_checkpoint_new_gen = None;
            self.halted.store(true, Ordering::Release);
            for tid in ticket_ids {
                st.settle(tid, Err(StorageError::WalHalted(reason.clone())));
            }
            for rem in std::mem::take(&mut st.pending) {
                st.settle(rem.ticket_id, Err(StorageError::WalHalted(reason.clone())));
            }
            st.pending_bytes = 0;
            self.pending_len.store(0, Ordering::Release);
            self.pending_bytes_atomic.store(0, Ordering::Release);
            st.flushing = false;
            self.wake_all(&st);
        }
        self.notify_repl_waiters();
    }

    /// Waits for `ticket` to become durably synced in `rustsql.wal` and published to `Pager`,
    /// electing self as the Group Leader whenever no leader is currently flushing.
    ///
    /// MUST be called with ZERO locks (`WriteGate`, `StoreState`, `GroupState`, `WalIo`) held!
    pub fn wait_or_lead<F>(
        self: &Arc<Self>,
        mut ticket: StagedCommitTicket,
        mut apply_action: F,
    ) -> Result<CommitResult, StorageError>
    where
        F: FnMut(WalPublishAction) -> Result<bool, StorageError>,
    {
        let mut sleeper: Option<Arc<Condvar>> = None;
        loop {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if let Some(outcome) = st.completed_tickets.remove(&ticket.ticket_id) {
                    drop(st);
                    ticket.settled = true;
                    return outcome;
                }
                if let Some(ref halted) = st.halted_error {
                    let err = StorageError::WalHalted(halted.clone());
                    drop(st);
                    return Err(err);
                }
                if st.can_lead() {
                    break;
                }
                // Follower: sleep until leader publishes our batch or promotes a new leader.
                let sleeper = Arc::clone(sleeper.get_or_insert_with(Arc::default));
                st.sleepers.insert(ticket.ticket_id, Arc::clone(&sleeper));
                st = sleeper.wait(st).unwrap_or_else(PoisonError::into_inner);
                st.sleepers.remove(&ticket.ticket_id);
            }
            self.lead_batch(st, &mut apply_action);
        }
    }

    /// Gives the leader of a written batch its turn to publish. Once the batch is synced, the next
    /// one may be written: a failure of that one waits for the turn of this one.
    fn take_turn(&self, committers: usize, synced: bool) -> PublishTurn<'_> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let number = st.turns_given;
        st.turns_given += 1;
        self.synced_committers
            .fetch_add(committers, Ordering::AcqRel);
        if synced {
            st.flushing = false;
            for sleeper in st.to_wake(&[]) {
                sleeper.notify_one();
            }
        }
        PublishTurn {
            wal: self,
            number,
            committers,
            over: false,
        }
    }

    /// Ends the turn of a batch that was just published, and leaves the outcome of its commits.
    /// Returns the threads to wake, or `None` if the batch was finished before. The catalog may
    /// be locked, but to wake others is slow and can wait until it is not.
    pub fn finish_batch(
        self: &Arc<Self>,
        batch: &SyncedBatch,
        dirty_pressure: bool,
    ) -> Option<BatchWaiters> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.turns_over != batch.turn {
            return None;
        }
        st.last_sync_us = (st.last_sync_us * 3 + batch.io_us.clamp(20, 5_000)) / 4;
        st.synced_lsn = *batch.commit_lsns.last().expect("a batch has a commit");
        st.wal_len = batch.wal_len;
        if st.wal_len > WAL_HEADER_SIZE as u64 {
            st.first_uncheckpointed_at.get_or_insert_with(Instant::now);
        }
        let commits = batch.ticket_ids.len();
        st.metrics.commits += commits as u64;
        st.metrics.sync_calls += 1;
        st.metrics.last_sync_us = batch.io_us;
        st.metrics.total_sync_us = st.metrics.total_sync_us.saturating_add(batch.io_us);
        st.metrics.group_batches += 1;
        st.metrics.wal_bytes_written += batch.written_bytes;
        st.metrics.wal_fpi_frames += batch.fpi_frames;
        st.metrics.wal_delta_frames += batch.delta_frames;
        st.uncheckpointed_page_frames = st
            .uncheckpointed_page_frames
            .saturating_add(batch.fpi_frames + batch.delta_frames);
        let cp_threshold = self.checkpoint_wal_bytes.load(Ordering::Acquire);
        let logical_recovery_bytes = st
            .uncheckpointed_page_frames
            .saturating_mul(PAGE_SIZE as u64);
        let needs_cp = batch.wal_len >= cp_threshold
            || logical_recovery_bytes >= cp_threshold
            || dirty_pressure;
        for (idx, (&tid, &commit_lsn)) in
            batch.ticket_ids.iter().zip(&batch.commit_lsns).enumerate()
        {
            st.settle(
                tid,
                Ok(CommitResult {
                    commit_lsn,
                    needs_checkpoint: needs_cp && idx == 0,
                }),
            );
        }
        st.turns_over += 1;
        self.synced_committers.fetch_sub(commits, Ordering::AcqRel);
        Some(BatchWaiters {
            sleepers: st.to_wake(&batch.ticket_ids),
            wal: Arc::clone(self),
        })
    }

    /// Waits until all batches before this one are published, or tells why one of them was not.
    fn await_turn(&self, turn: &PublishTurn<'_>) -> Result<(), String> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while st.turns_over != turn.number {
            st = self.cvar.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
        st.halted_error.clone().map_or(Ok(()), Err)
    }

    /// Wakes every thread that waits for a change of the state.
    fn wake_all(&self, st: &GroupState) {
        for sleeper in st.sleepers.values() {
            sleeper.notify_one();
        }
        self.cvar.notify_all();
    }

    /// Forgets a commit whose thread went away without asking for the outcome.
    fn abandon_ticket(&self, ticket_id: u64) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let in_progress = st.flushing
            || st.is_publishing()
            || st.pending.iter().any(|c| c.ticket_id == ticket_id);
        if st.completed_tickets.remove(&ticket_id).is_none() && in_progress {
            st.abandoned_tickets.insert(ticket_id);
        }
    }

    /// Writes, syncs and publishes the pending commits as their Group Leader. Every one of them has
    /// its outcome when this returns, also after a panic: the others wait for nothing else.
    fn lead_batch<'a, F>(
        self: &'a Arc<Self>,
        mut st: MutexGuard<'a, GroupState>,
        apply_action: &mut F,
    ) where
        F: FnMut(WalPublishAction) -> Result<bool, StorageError>,
    {
        st.flushing = true;
        let mut batch_tickets: Vec<u64> = Vec::new();
        let led = catch_unwind(AssertUnwindSafe(|| {
            self.flush_batch(st, &mut batch_tickets, &mut *apply_action);
        }));
        let Err(panic) = led else { return };
        // The commits may or may not be in the log, and may be published in part.
        let reason = format!(
            "the thread that wrote the log panicked: {}",
            panic_text(panic.as_ref())
        );
        self.halted.store(true, Ordering::Release);
        let halted = catch_unwind(AssertUnwindSafe(|| {
            apply_action(WalPublishAction::Halt {
                ticket_ids: batch_tickets.clone(),
                reason: reason.clone(),
            })
        }));
        if !matches!(halted, Ok(Ok(_))) {
            self.complete_halt(batch_tickets, reason);
        }
    }

    fn flush_batch<'a, F>(
        self: &'a Arc<Self>,
        mut st: MutexGuard<'a, GroupState>,
        batch_tickets: &mut Vec<u64>,
        apply_action: &mut F,
    ) where
        F: FnMut(WalPublishAction) -> Result<bool, StorageError>,
    {
        // Solo-writer fast path (0 µs wait when no other writers are active/recently active).
        let active_now = self.total_active_writers();
        let now = Instant::now();
        if active_now > 1 {
            st.last_multi_at = Some(now);
        }
        let should_coalesce = active_now > 1
            || st
                .last_multi_at
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_millis(5));
        if should_coalesce {
            let initial_pending = st.pending.len();
            let est_sync_us = st.last_sync_us;
            let wait_cap = if initial_pending >= 2 {
                // Commits already naturally piggybacked while the previous leader was
                // inside `sync_data()`: use a shorter coalesce cap proportional to sync
                // I/O, scaling slightly higher under heavy fan-in (>= 16 writers).
                let cap_us = if active_now >= 16 {
                    (est_sync_us / 3).clamp(30, 90)
                } else {
                    (est_sync_us / 4).clamp(15, 50)
                };
                Duration::from_micros(cap_us).min(GROUP_COMMIT_WAIT_CAP)
            } else {
                Duration::from_micros((est_sync_us / 2).clamp(25, 110)).min(GROUP_COMMIT_WAIT_CAP)
            };
            let deadline = now + wait_cap;
            // Release GroupState lock ONCE during the sub-ms coalesce window so incoming
            // writers can call `enqueue_commit` with zero lock contention against leader!
            // Exit early once arrivals go quiescent for `GROUP_COMMIT_IDLE_GAP` and no
            // additional writers are queued on `WriteGate` or outside `st.pending`.
            drop(st);
            let mut last_pending = initial_pending;
            let mut last_arrival = now;
            let mut spin_iters: u32 = 0;
            while last_pending < MAX_GROUP_BATCH_TXS
                && self.pending_bytes_atomic.load(Ordering::Acquire) < MAX_GROUP_BATCH_BYTES
            {
                let cur_pending = self.pending_len.load(Ordering::Acquire);
                // Instant flush: if at least 2 writers are already batched and every
                // active writer/committer is accounted for in `st.pending`, don't wait
                // even `GROUP_COMMIT_IDLE_GAP` — launch `sync_data()` immediately!
                if cur_pending >= 2
                    && self.write_gate.queued_or_active() == 0
                    && cur_pending >= self.total_active_writers()
                {
                    break;
                }
                let cur_now = Instant::now();
                if cur_now >= deadline {
                    break;
                }
                if cur_pending != last_pending {
                    last_pending = cur_pending;
                    last_arrival = cur_now;
                } else if cur_now.saturating_duration_since(last_arrival) >= GROUP_COMMIT_IDLE_GAP
                    && self.write_gate.queued_or_active() == 0
                    && cur_pending >= self.unsynced_committers()
                {
                    break;
                }
                for _ in 0..64 {
                    std::hint::spin_loop();
                }
                spin_iters = spin_iters.wrapping_add(1);
                // Avoid `sched_yield()` during short sub-50 µs coalesce windows so Linux
                // CFS does not deschedule the Group Leader for multi-ms slices right before
                // `fdatasync()`. Only yield infrequently on longer (> 50 µs) coalesce caps.
                if wait_cap > Duration::from_micros(50) && spin_iters.is_multiple_of(64) {
                    std::thread::yield_now();
                }
            }
            st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        }

        if st.pending.is_empty() {
            // A halt took the commits meanwhile.
            st.flushing = false;
            self.wake_all(&st);
            return;
        }
        let mut batch = std::mem::take(&mut st.pending);
        st.pending_bytes = 0;
        self.pending_len.store(0, Ordering::Release);
        self.pending_bytes_atomic.store(0, Ordering::Release);
        let batch_len = batch.len();
        let ticket_ids: Vec<u64> = batch.iter().map(|c| c.ticket_id).collect();
        batch_tickets.clone_from(&ticket_ids);
        let commit_lsns: Vec<u64> = batch.iter().map(|c| c.commit_lsn).collect();
        let batch_fpi_frames: u64 = batch.iter().map(|c| c.fpi_frames).sum();
        let batch_delta_frames: u64 = batch.iter().map(|c| c.delta_frames).sum();
        let total_wal_bytes: usize = batch.iter().map(|c| c.log_bytes).sum();
        let unfinished = st.unfinished.is_some();
        let failed_just_now = (st.finish_failed.as_ref())
            .filter(|(at, _)| at.elapsed() < FINISH_CHECKPOINT_RETRY_AFTER)
            .map(|(_, reason)| reason.clone());
        drop(st); // Release L3 BEFORE WAL I/O (L4).
        seal_batch(&mut batch);

        // The batch goes to the log after the unfinished one, if there is room for that now.
        let finished = match failed_just_now {
            _ if !unfinished => Ok(()),
            Some(reason) => Err(StorageError::DiskFull(reason)),
            None => apply_action(WalPublishAction::FinishCheckpoint).map(drop),
        };

        // WAL append + sync_data under L4 ONLY (zero catalog/writer locks held!).
        let io_start = Instant::now();
        let io_outcome = if let Err(err) = finished {
            match err {
                StorageError::DiskFull(reason) => WalIoOutcome::CleanAppendFailure(reason),
                err => WalIoOutcome::Uncertain(err.to_string()),
            }
        } else {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            let wal = io.store.as_mut();
            match wal.len() {
                Err(e) => WalIoOutcome::Uncertain(e.to_string()),
                Ok(pre_len) => match append_commits(wal, &batch, total_wal_bytes) {
                    // A sync failed: nothing may be written or synced after it.
                    Err(StorageError::WalHalted(reason)) => WalIoOutcome::Uncertain(reason),
                    Err(append_err) => {
                        let rollback_ok = wal.truncate(pre_len).is_ok() && wal.sync_data().is_ok();
                        if rollback_ok {
                            WalIoOutcome::CleanAppendFailure(append_err.to_string())
                        } else {
                            WalIoOutcome::Uncertain(format!(
                                "WAL append failed ({append_err}) and truncate rollback failed"
                            ))
                        }
                    }
                    Ok(new_len) => match wal.sync_data() {
                        Ok(()) => {
                            io.synced_wal_len = new_len;
                            WalIoOutcome::Synced {
                                new_wal_len: new_len,
                                written_bytes: total_wal_bytes as u64,
                            }
                        }
                        Err(sync_err) => WalIoOutcome::Uncertain(sync_err.to_string()),
                    },
                },
            }
        }; // Release L4 BEFORE acquiring L2 or L3!
        drop(batch);
        let raw_io_us = io_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

        let synced = matches!(io_outcome, WalIoOutcome::Synced { .. });
        let mut turn = self.take_turn(if synced { batch_len } else { 0 }, synced);
        let io_outcome = match self.await_turn(&turn) {
            Ok(()) => io_outcome,
            Err(reason) => WalIoOutcome::Uncertain(reason),
        };
        match io_outcome {
            WalIoOutcome::Synced {
                new_wal_len,
                written_bytes,
            } => {
                let batch = Arc::new(SyncedBatch {
                    turn: turn.number,
                    ticket_ids: ticket_ids.clone(),
                    commit_lsns: commit_lsns.clone(),
                    wal_len: new_wal_len,
                    written_bytes,
                    io_us: raw_io_us,
                    fpi_frames: batch_fpi_frames,
                    delta_frames: batch_delta_frames,
                });
                let publish = WalPublishAction::Publish {
                    commit_lsns,
                    batch: Arc::clone(&batch),
                };
                match apply_action(publish) {
                    Ok(dirty_pressure) => {
                        turn.over = true;
                        if let Some(waiters) = self.finish_batch(&batch, dirty_pressure) {
                            waiters.wake();
                        }
                    }
                    Err(pub_err) => {
                        let _ = apply_action(WalPublishAction::Halt {
                            ticket_ids,
                            reason: format!("post-sync publish failure: {pub_err}"),
                        });
                    }
                }
            }
            WalIoOutcome::CleanAppendFailure(reason) => {
                // Atomically clears StoreState::staged AND resets GroupState (L2 -> L3).
                let _ = apply_action(WalPublishAction::AbortDiskFull { ticket_ids, reason });
            }
            WalIoOutcome::Uncertain(reason) => {
                // Atomically halts StoreState AND GroupState (L2 -> L3).
                let _ = apply_action(WalPublishAction::Halt { ticket_ids, reason });
            }
        }
    }

    /// Waits until all previously staged commits have been synced and published (caller MUST hold
    /// `WriteGate` L1 so no new commits can stage concurrently). Writes them itself when no other
    /// thread does, so that a commit whose thread is gone cannot stop it.
    pub fn wait_until_quiescent<F>(
        self: &Arc<Self>,
        mut apply_action: F,
    ) -> Result<(), StorageError>
    where
        F: FnMut(WalPublishAction) -> Result<bool, StorageError>,
    {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(ref halted) = st.halted_error {
                return Err(StorageError::WalHalted(halted.clone()));
            }
            if st.flushing || st.is_publishing() {
                st = self.cvar.wait(st).unwrap_or_else(PoisonError::into_inner);
            } else if !st.pending.is_empty() {
                self.lead_batch(st, &mut apply_action);
                st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            } else {
                return Ok(());
            }
        }
    }

    /// Appends a `Checkpoint(checkpoint_lsn)` frame at `cp_frame_lsn` and calls `wal.sync_data()`
    /// (Sync #2) WITHOUT recycling `rustsql.wal` yet. Callers must persist
    /// `Superblock.checkpoint_lsn = prep.cp_frame_lsn` onto Page 0 + `sync_all()` before calling
    /// [`Self::finish_checkpoint_recycle`] so restarts while the new WAL generation is empty never
    /// reuse `cp_frame_lsn`.
    pub fn append_checkpoint_frame_and_sync(
        &self,
        checkpoint_lsn: u64,
    ) -> Result<PreparedCheckpointRecycle, StorageError> {
        let (wal_gen, new_gen, timeline_id) = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(ref halted) = st.halted_error {
                return Err(StorageError::WalHalted(halted.clone()));
            }
            debug_assert!(!st.flushing && !st.is_publishing() && st.pending.is_empty());
            if st.unfinished.is_some() {
                return Err(StorageError::DiskFull(
                    "the last checkpoint is not finished".to_owned(),
                ));
            }
            let new_gen = match st.wal_generation.checked_add(1) {
                Some(g) => g,
                None => {
                    let msg = "WAL generation overflow".to_owned();
                    st.halted_error = Some(msg.clone());
                    st.pending_checkpoint_new_gen = None;
                    self.halted.store(true, Ordering::Release);
                    drop(st);
                    self.complete_halt(Vec::new(), msg.clone());
                    return Err(StorageError::CorruptWal(msg));
                }
            };
            (st.wal_generation, new_gen, st.timeline_id)
        };

        // Room for the next log first: once this one ends in its checkpoint it takes no more
        // commits, and here they still go on.
        let new_header = WalHeader::new(new_gen).encode();
        let prepared = (self.io.lock().unwrap_or_else(PoisonError::into_inner))
            .store
            .prepare_reset(&new_header);
        match prepared {
            Ok(()) => {}
            Err(err @ StorageError::DiskFull(_)) => return Err(err),
            Err(err) => {
                self.halted.store(true, Ordering::Release);
                self.complete_halt(Vec::new(), err.to_string());
                return Err(err);
            }
        }

        let cp_frame_lsn = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let lsn = st.next_lsn;
            st.next_lsn += 1;
            st.pending_checkpoint_new_gen = Some(new_gen);
            lsn
        };

        let mut cp_bytes = Vec::with_capacity(60);
        encode_checkpoint_with_timeline_frame(
            &mut cp_bytes,
            wal_gen,
            cp_frame_lsn,
            checkpoint_lsn,
            timeline_id,
        );

        let io_start = Instant::now();
        // `Ok(Err(..))`: the append found no room, and the log is as it was before.
        let appended = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            let appended = io
                .store
                .len()
                .and_then(|pre_len| match io.store.append(&cp_bytes) {
                    Ok(new_len) => io.store.sync_data().map(|()| Ok(new_len)),
                    Err(err) if is_full_disk(&err) => {
                        io.store.truncate(pre_len)?;
                        io.store.sync_data().map(|()| Err(err.to_string()))
                    }
                    Err(err) => Err(err),
                });
            match &appended {
                Ok(Ok(cp_synced_len)) => io.synced_wal_len = *cp_synced_len,
                Ok(Err(_)) => {}
                Err(_) => self.halted.store(true, Ordering::Release),
            }
            appended
        };
        match appended {
            Ok(Ok(_)) => {}
            Ok(Err(reason)) => {
                let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                st.next_lsn = cp_frame_lsn;
                st.pending_checkpoint_new_gen = None;
                // A hot backup that waits for this LSN has to give up.
                st.abort_epoch = st.abort_epoch.wrapping_add(1);
                self.wake_all(&st);
                return Err(StorageError::DiskFull(reason));
            }
            Err(err) => {
                self.complete_halt(Vec::new(), err.to_string());
                return Err(err);
            }
        }
        let append_io_us = io_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        Ok(PreparedCheckpointRecycle {
            wal_gen,
            new_gen,
            cp_frame_lsn,
            cp_bytes_len: cp_bytes.len() as u64,
            append_io_us,
        })
    }

    /// The checkpoint that [`Self::defer_checkpoint`] left to be finished.
    pub fn unfinished_checkpoint(&self) -> Option<PreparedCheckpointRecycle> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unfinished
    }

    /// Keeps the log, which ends in the frame of `prep`, after there was no room for Page 0 or for
    /// the next log. Commits are staged for the next log from here on, and written only once that
    /// is there. Nothing was published since the pages were written and synced.
    pub fn defer_checkpoint(&self, prep: PreparedCheckpointRecycle, reason: &str) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if st.unfinished.is_none() {
            crate::log::storage_error(&format!(
                "the checkpoint cannot be finished, commits are refused until there is room: {reason}"
            ));
        }
        st.unfinished = Some(prep);
        st.finish_failed = Some((Instant::now(), reason.to_owned()));
        st.pending_checkpoint_new_gen = Some(prep.new_gen);
        st.synced_lsn = prep.cp_frame_lsn;
        st.next_lsn = st.next_lsn.max(prep.cp_frame_lsn.saturating_add(1));
        st.wal_len = WAL_HEADER_SIZE as u64;
        st.uncheckpointed_page_frames = 0;
        st.first_uncheckpointed_at = None;
        self.wake_all(&st);
    }

    /// Retains/spools the completed WAL segment and resets `rustsql.wal` to a fresh 32-byte header
    /// at `prep.new_gen` + `sync_all()`, then updates `GroupState` under `L3`. Without room for
    /// that, the log stays and the checkpoint is left to be finished ([`Self::defer_checkpoint`]).
    pub fn finish_checkpoint_recycle(
        &self,
        prep: PreparedCheckpointRecycle,
    ) -> Result<(), StorageError> {
        let PreparedCheckpointRecycle {
            wal_gen,
            new_gen,
            cp_frame_lsn,
            cp_bytes_len,
            append_io_us,
        } = prep;
        let new_header = WalHeader::new(new_gen).encode();
        let keep_bytes = self.wal_keep_bytes.load(Ordering::Acquire);
        let disk = self
            .data_dir
            .get()
            .filter(|dir| replwal::is_enabled(dir))
            .map(PathBuf::as_path);
        let retain = disk.is_some() || keep_bytes > 0;
        let io_start = Instant::now();
        let recycle = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            // Block R2 + R3: retain completed segment (bounded by `wal_keep_bytes`) and spool to
            // every registered hot backup tap BEFORE recycling, via a single pass whether
            // `wal_archive_dir` is enabled or disabled.
            let WalIoState {
                store,
                active_wal_gen,
                synced_wal_len,
                retained_segments,
                retained_bytes,
                backup_taps,
                ..
            } = &mut *io;
            // Nothing is retained or archived before the next log has its room.
            let reset_res = if let Err(err) = store.prepare_reset(&new_header) {
                Err(err)
            } else if backup_taps.is_empty() && !retain {
                store.reset(&new_header)
            } else {
                let seg_name = format!("wal-{wal_gen:020}.wal");
                if store.observes_wal_on_reset() {
                    store.reset_with_wal_observer(&new_header, &mut |wal_bytes| {
                        keep_completed_segment(
                            disk,
                            retained_segments,
                            retained_bytes,
                            wal_gen,
                            wal_bytes,
                            keep_bytes,
                        );
                        if !backup_taps.is_empty() {
                            spool_bytes_to_taps(backup_taps, wal_gen, &seg_name, wal_bytes);
                        }
                    })
                } else if retain {
                    if disk.is_none()
                        && backup_taps.is_empty()
                        && store.len().is_ok_and(|len| len > keep_bytes)
                    {
                        // Skip allocating an oversized completed segment only to drop it.
                        retained_segments.clear();
                        *retained_bytes = 0;
                        store.reset(&new_header)
                    } else {
                        store.read_all().and_then(|wal_bytes| {
                            keep_completed_segment(
                                disk,
                                retained_segments,
                                retained_bytes,
                                wal_gen,
                                &wal_bytes,
                                keep_bytes,
                            );
                            if !backup_taps.is_empty() {
                                spool_bytes_to_taps(backup_taps, wal_gen, &seg_name, &wal_bytes);
                            }
                            store.reset(&new_header)
                        })
                    }
                } else {
                    spool_store_to_taps(store.as_mut(), backup_taps, wal_gen, &seg_name)
                        .and_then(|()| store.reset(&new_header))
                }
            };
            if reset_res.is_ok() {
                *active_wal_gen = new_gen;
                *synced_wal_len = WAL_HEADER_SIZE as u64;
            } else if !matches!(reset_res, Err(StorageError::DiskFull(_))) {
                // Publish halt lock-free BEFORE releasing L4 so concurrent readers never observe a
                // partially-reset active WAL prior to `complete_halt`.
                self.halted.store(true, Ordering::Release);
            }
            reset_res
        };
        if let Err(err) = recycle {
            if let StorageError::DiskFull(reason) = &err {
                self.defer_checkpoint(prep, reason);
                return Err(err);
            }
            // Release L4 before halting. The checkpoint may be durable or partially archived.
            self.complete_halt(Vec::new(), err.to_string());
            return Err(err);
        }
        let raw_io_us = append_io_us
            .saturating_add(io_start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64);

        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.wal_generation = new_gen;
            st.pending_checkpoint_new_gen = None;
            st.unfinished = None;
            st.finish_failed = None;
            st.synced_lsn = cp_frame_lsn;
            st.wal_len = WAL_HEADER_SIZE as u64;
            st.uncheckpointed_page_frames = 0;
            st.first_uncheckpointed_at = None;
            st.metrics.sync_calls += 1;
            st.metrics.last_sync_us = raw_io_us;
            st.metrics.total_sync_us = st.metrics.total_sync_us.saturating_add(raw_io_us);
            st.metrics.wal_bytes_written += cp_bytes_len;
            st.metrics.checkpoints += 1;
            self.wake_all(&st);
        }
        self.notify_repl_waiters();
        Ok(())
    }

    /// Writes a `Checkpoint(checkpoint_lsn)` frame + `wal.sync_data()` (Sync #2), then recycles
    /// `rustsql.wal` to a fresh 32-byte header with `wal_generation + 1` + `wal.sync_all()`.
    ///
    /// Caller MUST hold `WriteGate` (L1) and have already completed `Pager::checkpoint_flush()`
    /// (Sync #1) and verified quiescence (`!flushing && pending.is_empty()`).
    pub fn record_checkpoint_and_recycle(&self, checkpoint_lsn: u64) -> Result<(), StorageError> {
        let prep = self.append_checkpoint_frame_and_sync(checkpoint_lsn)?;
        self.finish_checkpoint_recycle(prep)
    }

    /// Registers a live hot-backup WAL capture tap under `L4` (never nested with `L3`) and returns
    /// `(guard, start_wal_gen)`. Dropping `guard` automatically unregisters the tap.
    pub fn register_backup_tap(
        self: &Arc<Self>,
        spool_dir: PathBuf,
    ) -> Result<(BackupWalTapGuard, u64), StorageError> {
        if let Some(reason) = self.halted_reason() {
            return Err(StorageError::WalHalted(reason));
        }
        let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
        let start_wal_gen = read_wal_header_gen(io.store.as_mut())?;
        let tap_id = io.next_tap_id;
        io.next_tap_id = io.next_tap_id.wrapping_add(1);
        let tap = Arc::new(BackupWalTap {
            id: tap_id,
            spool_dir,
            inner: Mutex::new(BackupWalTapState::default()),
        });
        io.backup_taps.push(Arc::clone(&tap));
        Ok((
            BackupWalTapGuard {
                wal: Some(Arc::clone(self)),
                tap,
            },
            start_wal_gen,
        ))
    }

    /// Captures the end-of-backup LSN/generation/timestamp fence under `L3`.
    ///
    /// Called by `SharedCatalog::backup_end_fence()` while holding `L2` (strict `L2 -> L3` order)
    /// right after `PersistentStore::force_fpi_barrier()`.
    pub fn backup_end_fence(&self) -> Result<BackupEndFence, StorageError> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(ref halted) = st.halted_error {
            return Err(StorageError::WalHalted(halted.clone()));
        }
        let end_lsn = st.next_lsn.saturating_sub(1);
        // If `record_checkpoint_and_recycle` is between releasing L3 and updating wal_generation,
        // `end_lsn` is its in-flight checkpoint frame; wait_for_synced_lsn(end_lsn) will wait
        // until the recycle finishes and `wal_generation == new_gen`.
        let end_wal_gen = match st.unfinished {
            // With nothing staged, the log that could not be recycled has all up to `end_lsn`.
            Some(_) if end_lsn <= st.synced_lsn => st.wal_generation,
            _ => st.pending_checkpoint_new_gen.unwrap_or(st.wal_generation),
        };
        let backup_ts_us = crate::types::current_utc_datetime_us_precise()
            .max(st.last_commit_ts_us.unwrap_or(i64::MIN));
        // Advance monotonic floor by +1 us so every post-backup commit (`lsn > end_lsn`) has
        // `commit_ts_us > backup_ts_us`, making `TargetTimeUs(backup_ts_us, true)` exact.
        st.last_commit_ts_us = Some(backup_ts_us.saturating_add(1));
        Ok(BackupEndFence {
            end_lsn,
            end_wal_gen,
            abort_epoch: st.abort_epoch,
            backup_ts_us,
        })
    }

    /// Blocks until `synced_lsn >= target_lsn`, failing closed immediately on WAL halt,
    /// `AbortDiskFull` (`abort_epoch` change), or cancellation.
    pub fn wait_for_synced_lsn(
        &self,
        target_lsn: u64,
        expected_abort_epoch: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), StorageError> {
        self.wait_for_backup_fence(target_lsn, expected_abort_epoch, || {
            cancel.is_some_and(|f| f.load(Ordering::Acquire))
        })
    }

    pub(crate) fn wait_for_backup_fence(
        &self,
        target_lsn: u64,
        expected_abort_epoch: u64,
        interrupted: impl Fn() -> bool,
    ) -> Result<(), StorageError> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(ref halted) = st.halted_error {
                return Err(StorageError::WalHalted(halted.clone()));
            }
            if st.abort_epoch != expected_abort_epoch {
                return Err(StorageError::DiskFull(
                    "WAL batch aborted while hot backup waited for sync fence".to_owned(),
                ));
            }
            if interrupted() {
                return Err(StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "hot backup cancelled",
                )));
            }
            if st.synced_lsn >= target_lsn {
                return Ok(());
            }
            (st, _) = self
                .cvar
                .wait_timeout(st, Duration::from_millis(25))
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Atomically unregisters `guard` under `L4`, fails closed if any checkpoint spool failed,
    /// copies the active live WAL tail if non-empty and not yet spooled, and returns the sorted
    /// generation list.
    pub fn capture_active_wal_and_unregister(
        &self,
        mut guard: BackupWalTapGuard,
        spool_dir: &Path,
    ) -> Result<CapturedBackupWal, StorageError> {
        let (mut segments, active_wal_gen, tail) = {
            let mut io = self.io.lock().unwrap_or_else(PoisonError::into_inner);
            // Disarm RAII Drop and remove tap under L4.
            guard.wal = None;
            io.backup_taps.retain(|t| t.id != guard.tap.id);

            let (spooled, tap_err) = {
                let mut tap_st = guard
                    .tap
                    .inner
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                (
                    std::mem::take(&mut tap_st.spooled_segments),
                    tap_st.error.take(),
                )
            };
            if let Some(err) = tap_err {
                return Err(StorageError::Io(std::io::Error::other(format!(
                    "hot backup WAL spool failed: {err}"
                ))));
            }

            let active_wal_gen = read_wal_header_gen(io.store.as_mut())?;
            // Freeze the generation under L4. A checkpoint may recycle it as soon as we
            // release the mutex. Destination writes and syncs belong outside the live lock.
            let tail = if io.store.len()? > WAL_HEADER_SIZE as u64
                && !spooled.iter().any(|(g, _)| *g == active_wal_gen)
            {
                Some(io.store.read_all()?)
            } else {
                None
            };
            (spooled, active_wal_gen, tail)
        };
        if let Some(bytes) = tail {
            let live_path = spool_dir.join(format!("wal-{active_wal_gen:020}.live.wal"));
            spool_bytes_to_file(&bytes, &live_path)
                .map_err(|msg| StorageError::Io(std::io::Error::other(msg)))?;
            segments.push((active_wal_gen, live_path));
        }
        segments.sort_by_key(|(g, _)| *g);
        Ok(CapturedBackupWal {
            segments,
            active_wal_gen,
        })
    }

    /// Returns the number of currently registered live hot-backup WAL capture taps.
    #[doc(hidden)]
    pub fn active_backup_tap_count(&self) -> usize {
        self.io
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .backup_taps
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::btree::BTree;
    use crate::storage::format::encode_u64_key;
    use crate::storage::pager::MemPageStore;
    use crate::storage::wal::MemWalStore;
    use std::fs;

    struct SlowSyncWalStore {
        inner: MemWalStore,
        sync_delay: Duration,
    }

    impl WalStore for SlowSyncWalStore {
        fn len(&self) -> Result<u64, StorageError> {
            self.inner.len()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read_at(offset, buf)
        }
        fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
            self.inner.append(bytes)
        }
        fn sync_data(&mut self) -> Result<(), StorageError> {
            std::thread::sleep(self.sync_delay);
            self.inner.sync_data()
        }
        fn sync_all(&mut self) -> Result<(), StorageError> {
            self.inner.sync_all()
        }
        fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
            self.inner.truncate(new_len)
        }
        fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
            self.inner.reset(header)
        }
    }

    fn test_overlay(pager: &Pager) -> TxOverlay {
        TxOverlay::new(
            *pager.superblock(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            Arc::default(),
            None,
            false,
            Vec::new(),
            0,
            100_000,
        )
    }

    /// A commit whose thread does not ask for the outcome leaves nothing behind.
    #[test]
    fn dropped_tickets_leave_no_outcome_behind() {
        let mut mem = MemWalStore::new();
        mem.reset(&WalHeader::new(1).encode()).unwrap();
        let wal = WalCoordinator::new(
            Box::new(mem),
            Arc::new(WriteGate::new()),
            1,
            1,
            1,
            0,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        );
        let wal = Arc::new(wal);
        let enqueue = || {
            let mut page = Box::new([0u8; PAGE_SIZE]);
            PageHeader::new(PageType::BTreeLeaf, 1).encode(page.as_mut());
            wal.enqueue_commit(vec![(1, page.into())], None, None, |_| None)
                .unwrap()
                .ticket
        };
        let (dropped, waited, late) = (enqueue(), enqueue(), enqueue());
        drop(dropped);
        wal.wait_or_lead(waited, |_| Ok(false)).unwrap();
        // This one was synced with the others, and goes away afterwards.
        drop(late);
        let state = wal.state.lock().unwrap();
        assert!(state.pending.is_empty());
        assert!(state.completed_tickets.is_empty());
        assert!(state.abandoned_tickets.is_empty());
    }

    /// A log that counts its syncs, one of which may fail.
    struct CountingWalStore {
        inner: MemWalStore,
        syncs: Arc<AtomicUsize>,
        failing_sync: usize,
    }

    impl WalStore for CountingWalStore {
        fn len(&self) -> Result<u64, StorageError> {
            self.inner.len()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
            self.inner.read_at(offset, buf)
        }
        fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
            self.inner.append(bytes)
        }
        fn sync_data(&mut self) -> Result<(), StorageError> {
            if self.syncs.fetch_add(1, Ordering::AcqRel) + 1 == self.failing_sync {
                return Err(StorageError::Io(std::io::Error::other("the sync failed")));
            }
            Ok(())
        }
        fn sync_all(&mut self) -> Result<(), StorageError> {
            Ok(())
        }
        fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
            self.inner.truncate(new_len)
        }
        fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
            self.inner.reset(header)
        }
    }

    /// Whoever publishes a batch may finish it before the thread that wrote it goes on.
    #[test]
    fn a_batch_is_finished_once() {
        let mut store = MemWalStore::new();
        store.reset(&WalHeader::new(1).encode()).unwrap();
        let wal = Arc::new(WalCoordinator::new(
            Box::new(store),
            Arc::new(WriteGate::new()),
            1,
            1,
            1,
            0,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        ));
        for (commits, early) in [(1, true), (2, false), (3, true)] {
            let mut page = Box::new([0u8; PAGE_SIZE]);
            PageHeader::new(PageType::BTreeLeaf, 1).encode(page.as_mut());
            let commit = wal
                .enqueue_commit(vec![(1, page.into())], None, None, |_| None)
                .unwrap();
            let result = wal.wait_or_lead(commit.ticket, |action| {
                let WalPublishAction::Publish { batch, .. } = action else {
                    panic!("the batch is synced");
                };
                if early {
                    let waiters = wal.finish_batch(&batch, true).expect("not finished yet");
                    assert!(wal.finish_batch(&batch, true).is_none());
                    waiters.wake();
                }
                Ok(true)
            });
            let result = result.unwrap();
            assert_eq!(result.commit_lsn, commit.commit_lsn);
            assert!(result.needs_checkpoint);
            assert_eq!(wal.synced_lsn(), commit.commit_lsn);
            assert_eq!(wal.synced_committers.load(Ordering::Acquire), 0);
            let state = wal.state.lock().unwrap();
            assert_eq!(state.metrics.commits, commits);
            assert_eq!(state.turns_given, state.turns_over);
            assert!(!state.is_publishing() && !state.flushing);
            assert!(state.completed_tickets.is_empty() && state.sleepers.is_empty());
        }
    }

    /// The second batch is synced while the first one publishes. It is published after that one,
    /// and if its sync fails, the first one is committed all the same.
    #[test]
    fn a_batch_is_synced_while_the_last_one_publishes() {
        for failing_sync in [0, 2] {
            let syncs = Arc::new(AtomicUsize::new(0));
            let mut inner = MemWalStore::new();
            inner.reset(&WalHeader::new(1).encode()).unwrap();
            let store = CountingWalStore {
                inner,
                syncs: Arc::clone(&syncs),
                failing_sync,
            };
            let gate = Arc::new(WriteGate::new());
            let len = WAL_HEADER_SIZE as u64;
            let threshold = DEFAULT_CHECKPOINT_WAL_BYTES;
            let wal = Arc::new(WalCoordinator::new(
                Box::new(store),
                gate,
                1,
                1,
                1,
                0,
                len,
                threshold,
            ));
            let enqueue = |page_id| {
                let mut page = Box::new([0u8; PAGE_SIZE]);
                PageHeader::new(PageType::BTreeLeaf, page_id).encode(page.as_mut());
                wal.enqueue_commit(vec![(page_id, page.into())], None, None, |_| None)
                    .unwrap()
            };
            let actions = Mutex::new(Vec::new());
            let apply = |action| {
                let mut actions = actions.lock().unwrap();
                match action {
                    WalPublishAction::Publish { commit_lsns, .. } => actions.extend(commit_lsns),
                    WalPublishAction::Halt { ticket_ids, reason } => {
                        actions.push(0);
                        wal.complete_halt(ticket_ids, reason);
                    }
                    WalPublishAction::AbortDiskFull { .. } | WalPublishAction::FinishCheckpoint => {
                        unreachable!()
                    }
                }
                Ok(false)
            };
            let first = enqueue(1);
            let first_lsn = first.commit_lsn;
            let (publishing, start_second) = std::sync::mpsc::channel();
            let (results, second_lsn) = std::thread::scope(|scope| {
                let one = scope.spawn(|| {
                    wal.wait_or_lead(first.ticket, |action| {
                        publishing.send(()).unwrap();
                        let started = Instant::now();
                        while syncs.load(Ordering::Acquire) < 2 {
                            assert!(started.elapsed() < Duration::from_secs(20));
                            std::thread::yield_now();
                        }
                        // The second batch is written, and has to wait for this one.
                        std::thread::sleep(Duration::from_millis(20));
                        apply(action)
                    })
                });
                start_second.recv().unwrap();
                let second = enqueue(2);
                let second_lsn = second.commit_lsn;
                let two = wal.wait_or_lead(second.ticket, apply);
                ((one.join().unwrap(), two), second_lsn)
            });
            assert!(results.0.is_ok(), "{:?}", results.0);
            assert_eq!(results.1.is_ok(), failing_sync == 0, "{:?}", results.1);
            let last = if failing_sync == 0 { second_lsn } else { 0 };
            assert_eq!(*actions.lock().unwrap(), [first_lsn, last]);
            assert_eq!(wal.is_halted(), failing_sync != 0);
            let state = wal.state.lock().unwrap();
            assert!(!state.is_publishing() && !state.flushing);
            assert!(state.completed_tickets.is_empty() && state.sleepers.is_empty());
        }
    }

    /// Runs of sorted inserts, upserts and deletes, which share the leaf of the key before and change
    /// the pages of the overlay in place. A savepoint gets back all of its pages, and the committed
    /// pages never change.
    #[test]
    fn runs_of_keys_match_a_sorted_map_and_roll_back() {
        type Model = BTreeMap<Vec<u8>, Vec<u8>>;

        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 4096).unwrap();
        let committed_root = BTree::create(&mut pager).unwrap();
        let mut root = committed_root;
        let mut committed = Model::new();
        for i in 0..3000u64 {
            let (key, value) = (encode_u64_key(i * 7).to_vec(), vec![1; 40]);
            (root, _) = BTree::insert(&mut pager, root, &key, &value, false).unwrap();
            committed.insert(key, value);
        }
        let committed_root = root;
        let staged = PageMap::default();
        let mut overlay = test_overlay(&pager);
        let mut model = committed.clone();
        let mut sql_savepoint: Option<(OverlaySavepoint, u32, Model)> = None;

        for round in 0..400 {
            let before = (root, model.clone());
            overlay.begin_statement();
            let mut keys: Vec<u64> = match random(3) {
                // One stretch of the table, everything in it.
                0 => {
                    let start = random(24_000);
                    (start..start + random(3000)).collect()
                }
                1 => (0..random(300)).map(|_| random(24_000)).collect(),
                // Appended.
                _ => {
                    let start = 24_000 + round * 1000;
                    (start..start + random(300)).collect()
                }
            };
            if random(4) > 0 {
                keys.sort_unstable();
            }
            let kind = random(5);
            let mut hint = None;
            let mut op = OverlayPager::new(&mut pager, &staged, &mut overlay);
            for key in keys {
                let key = encode_u64_key(key).to_vec();
                let kind = if kind == 4 { random(3) } else { kind };
                if kind == 0 {
                    let (new_root, existed) =
                        BTree::delete_with_leaf_hint(&mut op, root, &key, &mut hint).unwrap();
                    root = new_root;
                    assert_eq!(existed, model.remove(&key).is_some());
                    continue;
                }
                let len = match random(200) {
                    0 => 5000,
                    n => n as usize,
                };
                let value = vec![round as u8; len];
                let (new_root, existed) =
                    BTree::insert_with_leaf_hint(&mut op, root, &key, &value, kind == 1, &mut hint)
                        .unwrap();
                root = new_root;
                assert_eq!(existed, model.contains_key(&key));
                if !existed || kind == 1 {
                    model.insert(key, value);
                }
            }
            match random(4) {
                0 => {
                    overlay.rollback_statement();
                    (root, model) = before;
                }
                _ => overlay.commit_statement(),
            }
            match random(20) {
                0 => sql_savepoint = Some((overlay.capture_savepoint(), root, model.clone())),
                1 => {
                    if let Some((savepoint, old_root, old_model)) = &sql_savepoint {
                        overlay.restore_savepoint(savepoint);
                        (root, model) = (*old_root, old_model.clone());
                    }
                }
                _ => {}
            }
            if round % 10 == 0 {
                let mut op = OverlayPager::new(&mut pager, &staged, &mut overlay);
                BTree::verify_integrity(&mut op, root).unwrap();
                let rows = BTree::scan_all(&mut op, root).unwrap();
                assert!(rows.into_iter().eq(model.clone()), "round {round}");
                let mut hint = None;
                for key in (0..24_000).step_by(5).map(|k| encode_u64_key(k).to_vec()) {
                    let found = BTree::get_with_leaf_hint(&mut op, root, &key, &mut hint, |v| {
                        Ok(v.to_vec())
                    });
                    assert_eq!(found.unwrap().as_ref(), model.get(&key));
                }
                let rows = BTree::scan_all(&mut pager, committed_root).unwrap();
                assert!(rows.into_iter().eq(committed.clone()), "round {round}");
            }
        }
    }

    #[test]
    fn wal_metrics_unclamped_sync_us_idle_checkpoint_age_and_lock_free_halted() {
        let mut mem = MemWalStore::new();
        let hdr = WalHeader::new(1).encode();
        mem.reset(&hdr).unwrap();
        let store = SlowSyncWalStore {
            inner: mem,
            sync_delay: Duration::from_millis(8),
        };
        let gate = Arc::new(WriteGate::new());
        let wal = Arc::new(WalCoordinator::new(
            Box::new(store),
            gate,
            1,
            1,
            1,
            0,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        ));

        // Idle period before any write must NOT accumulate checkpoint_age_ms.
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(wal.metrics().checkpoint_age_ms, 0);

        // Slow sync (> 5ms) must be recorded unclamped in metrics, while EWMA stays clamped.
        let mut page = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::BTreeLeaf, 1).encode(page.as_mut());
        let enq = wal
            .enqueue_commit(vec![(1, page.into())], None, None, |_| None)
            .unwrap();
        wal.wait_or_lead(enq.ticket, |_| Ok(false)).unwrap();

        let m1 = wal.metrics();
        assert!(
            m1.last_sync_us > 5_000,
            "expected unclamped last_sync_us > 5000, got {}",
            m1.last_sync_us
        );
        assert_eq!(m1.total_sync_us, m1.last_sync_us);
        // Checkpoint age starts at first write, NOT at coordinator construction (80ms earlier).
        assert!(
            m1.checkpoint_age_ms < 60,
            "checkpoint_age_ms spiked after idle: {}",
            m1.checkpoint_age_ms
        );

        // Checkpoint recycle times its sync_data/reset and resets checkpoint_age_ms back to 0.
        let prev_total = m1.total_sync_us;
        wal.record_checkpoint_and_recycle(enq.commit_lsn).unwrap();
        let m2 = wal.metrics();
        assert_eq!(m2.checkpoint_age_ms, 0);
        assert!(m2.last_sync_us > 5_000);
        assert!(m2.total_sync_us >= prev_total + m2.last_sync_us);

        // Lock-free is_halted() must NOT acquire L3 state lock.
        {
            let _hold_l3 = wal.state.lock().unwrap();
            assert!(!wal.is_halted());
        }
        wal.complete_halt(Vec::new(), "injected halt".to_owned());
        {
            let _hold_l3 = wal.state.lock().unwrap();
            assert!(wal.is_halted());
        }
        assert_eq!(wal.halted_reason().as_deref(), Some("injected halt"));
    }

    #[test]
    fn wal_coordinator_clamps_commit_timestamps_monotonically_and_rejects_gen_overflow() {
        let mut mem = MemWalStore::new();
        mem.reset(&WalHeader::new(u64::MAX).encode()).unwrap();
        let gate = Arc::new(WriteGate::new());
        let wal = Arc::new(WalCoordinator::new(
            Box::new(mem),
            gate,
            u64::MAX,
            1,
            1,
            0,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        ));

        // Seed far-future floor (year ~2286) so real wall clock is strictly behind it.
        let future_floor = 10_000_000_000_000_000i64;
        wal.seed_last_commit_ts_us(Some(future_floor));

        let mut page = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::BTreeLeaf, 1).encode(page.as_mut());
        let enq = wal
            .enqueue_commit(vec![(1, page.into())], None, None, |_| None)
            .unwrap();
        wal.wait_or_lead(enq.ticket, |_| Ok(false)).unwrap();

        let wal_bytes = {
            let mut io = wal.io.lock().unwrap();
            io.store.read_all().unwrap()
        };
        let summary = crate::storage::wal::inspect_wal_bytes(&wal_bytes).unwrap();
        assert_eq!(summary.first_commit_ts_us, Some(future_floor));
        assert_eq!(summary.last_commit_ts_us, Some(future_floor));

        // M2: generation u64::MAX must fail closed with overflow instead of saturating.
        let err = wal
            .record_checkpoint_and_recycle(enq.commit_lsn)
            .expect_err("u64::MAX generation recycle must fail");
        assert!(err.to_string().contains("WAL generation overflow"), "{err}");
    }

    struct FailReadWalStore {
        inner: MemWalStore,
        fail_read: Arc<AtomicBool>,
    }

    impl WalStore for FailReadWalStore {
        fn len(&self) -> Result<u64, StorageError> {
            self.inner.len()
        }
        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
            if self.fail_read.load(Ordering::Acquire) {
                return Err(StorageError::Io(std::io::Error::other(
                    "injected live WAL read fault",
                )));
            }
            self.inner.read_at(offset, buf)
        }
        fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
            self.inner.append(bytes)
        }
        fn sync_data(&mut self) -> Result<(), StorageError> {
            self.inner.sync_data()
        }
        fn sync_all(&mut self) -> Result<(), StorageError> {
            self.inner.sync_all()
        }
        fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
            self.inner.truncate(new_len)
        }
        fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
            self.inner.reset(header)
        }
    }

    #[test]
    fn spool_error_distinguishes_live_wal_fault_from_target_error_and_cleans_taps() {
        let base = std::env::temp_dir().join(format!(
            "rustsql_tx_spool_unit_{}_{}",
            std::process::id(),
            crate::types::current_utc_datetime_us_precise()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let bad_spool = base.join("file_not_dir");
        fs::write(&bad_spool, b"x").unwrap();
        let good_spool = base.join("good_spool");
        fs::create_dir_all(&good_spool).unwrap();

        let mut mem = MemWalStore::new();
        mem.reset(&WalHeader::new(1).encode()).unwrap();
        let fail_read = Arc::new(AtomicBool::new(false));
        let store = FailReadWalStore {
            inner: mem,
            fail_read: Arc::clone(&fail_read),
        };
        let wal = Arc::new(WalCoordinator::new(
            Box::new(store),
            Arc::new(WriteGate::new()),
            1,
            1,
            1,
            0,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        ));

        // 1. SpoolTarget error isolates to failing tap; live WAL is NOT halted; healthy tap succeeds.
        let mut p = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::BTreeLeaf, 1).encode(p.as_mut());
        let enq = wal
            .enqueue_commit(vec![(1, p.into())], None, None, |_| None)
            .unwrap();
        wal.wait_or_lead(enq.ticket, |_| Ok(false)).unwrap();

        let (bad_guard, _) = wal.register_backup_tap(bad_spool.clone()).unwrap();
        let (good_guard, _) = wal.register_backup_tap(good_spool.clone()).unwrap();
        assert_eq!(wal.active_backup_tap_count(), 2);

        wal.record_checkpoint_and_recycle(enq.commit_lsn).unwrap();
        assert!(!wal.is_halted());
        let good_cap = wal
            .capture_active_wal_and_unregister(good_guard, &good_spool)
            .expect("healthy tap must succeed");
        assert_eq!(good_cap.segments.len(), 1);
        let bad_err = wal
            .capture_active_wal_and_unregister(bad_guard, &bad_spool)
            .expect_err("failing tap must fail closed");
        assert!(bad_err.to_string().contains("spool failed"), "{bad_err}");
        assert_eq!(wal.active_backup_tap_count(), 0);

        // 2. Dropping a BackupWalTapGuard unregisters immediately.
        let (drop_guard, _) = wal.register_backup_tap(good_spool.clone()).unwrap();
        assert_eq!(wal.active_backup_tap_count(), 1);
        drop(drop_guard);
        assert_eq!(wal.active_backup_tap_count(), 0);

        // 3. LiveWal read fault during checkpoint spool MUST propagate and halt the WAL!
        let mut p2 = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::BTreeLeaf, 1).encode(p2.as_mut());
        let enq2 = wal
            .enqueue_commit(vec![(1, p2.into())], None, None, |_| None)
            .unwrap();
        wal.wait_or_lead(enq2.ticket, |_| Ok(false)).unwrap();

        let (live_fault_guard, _) = wal.register_backup_tap(good_spool.clone()).unwrap();
        fail_read.store(true, Ordering::Release);
        let err = wal
            .record_checkpoint_and_recycle(enq2.commit_lsn)
            .expect_err("live WAL read fault must fail checkpoint");
        assert!(
            err.to_string().contains("injected live WAL read fault"),
            "{err}"
        );
        assert!(wal.is_halted());
        drop(live_fault_guard);
        assert_eq!(wal.active_backup_tap_count(), 0);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn backup_end_fence_strict_ts_pending_checkpoint_gen_and_abort_epoch() {
        let mut mem = MemWalStore::new();
        mem.reset(&WalHeader::new(4).encode()).unwrap();
        let wal = Arc::new(WalCoordinator::new(
            Box::new(mem),
            Arc::new(WriteGate::new()),
            4,
            10,
            1,
            9,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        ));

        // Simulate mid-checkpoint state where L3 was released with `pending_checkpoint_new_gen`.
        {
            let mut st = wal.state.lock().unwrap();
            st.pending_checkpoint_new_gen = Some(5);
        }
        let fence = wal.backup_end_fence().unwrap();
        assert_eq!(fence.end_wal_gen, 5);
        assert_eq!(fence.end_lsn, 9);
        assert_eq!(fence.abort_epoch, 0);

        // Next commit timestamp MUST be strictly > fence.backup_ts_us (even in the same microsecond).
        let mut p = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::BTreeLeaf, 1).encode(p.as_mut());
        let enq = wal
            .enqueue_commit(vec![(1, p.into())], None, None, |_| None)
            .unwrap();
        wal.wait_or_lead(enq.ticket, |_| Ok(false)).unwrap();
        let wal_bytes = {
            let mut io = wal.io.lock().unwrap();
            io.store.read_all().unwrap()
        };
        let summary = crate::storage::wal::inspect_wal_bytes(&wal_bytes).unwrap();
        assert!(
            summary.first_commit_ts_us.unwrap() > fence.backup_ts_us,
            "expected post-fence commit ts > {}, got {:?}",
            fence.backup_ts_us,
            summary.first_commit_ts_us
        );

        // AbortDiskFull increments abort_epoch and clears pending_checkpoint_new_gen; waiters fail closed.
        let waiter_wal = Arc::clone(&wal);
        let waiter = std::thread::spawn(move || {
            waiter_wal.wait_for_synced_lsn(fence.end_lsn + 50, fence.abort_epoch, None)
        });
        std::thread::sleep(Duration::from_millis(15));
        wal.complete_disk_full_abort(Vec::new(), "enospc".to_owned());
        let wait_err = waiter.join().unwrap().expect_err("abort must wake waiter");
        assert!(matches!(wait_err, StorageError::DiskFull(_)), "{wait_err}");
        let st = wal.state.lock().unwrap();
        assert_eq!(st.abort_epoch, 1);
        assert_eq!(st.pending_checkpoint_new_gen, None);
    }

    #[test]
    fn shared_weak_archived_segment_cache_deduplicates_and_prunes() {
        let dir = std::env::temp_dir().join(format!(
            "rustsql_tx_weak_cache_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut seg_bytes = WalHeader::new(1).encode().to_vec();
        let tid = [0x42u8; 16];
        encode_commit_timed_with_timeline_frame(&mut seg_bytes, 1, 1, 1, 1000, tid);
        fs::write(dir.join("wal-00000000000000000001.wal"), &seg_bytes).unwrap();

        let mut mem_wal = MemWalStore::new();
        mem_wal.reset(&WalHeader::new(2).encode()).unwrap();
        let wal = WalCoordinator::new(
            Box::new(mem_wal),
            Arc::new(WriteGate::new()),
            2,
            2,
            2,
            1,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        );
        wal.set_wal_archive_dir(Some(dir.clone()));

        let s1 = wal
            .load_completed_segment(1)
            .unwrap()
            .expect("archived gen 1");
        let s2 = wal
            .load_completed_segment(1)
            .unwrap()
            .expect("cached archived gen 1");
        assert!(
            Arc::ptr_eq(&s1, &s2),
            "concurrent callers for the same archived gen must share one Arc allocation"
        );
        assert_eq!(wal.archived_cache.lock().unwrap().len(), 1);

        drop(s1);
        drop(s2);
        assert!(wal.load_completed_segment(0).unwrap().is_none());
        assert!(
            wal.archived_cache.lock().unwrap().is_empty(),
            "dead Weak entries must be pruned on lookup"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
