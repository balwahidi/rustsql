use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Lock-free pager telemetry counters, shared outside the pager mutex hierarchy so metrics
/// scrapes never need storage locks.
#[derive(Debug, Default)]
pub struct PagerStats {
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub evictions: AtomicU64,
    pub dirty_evictions: AtomicU64,
    pub disk_reads: AtomicU64,
    pub disk_writes: AtomicU64,
    pub cached_pages: AtomicU64,
    pub max_cached_pages: AtomicU64,
    pub dirty_pages: AtomicU64,
    pub total_pages: AtomicU64,
    pub estimated_memory_bytes: AtomicU64,
}

/// Point-in-time copy of [`PagerStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PagerMetrics {
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub evictions: u64,
    pub dirty_evictions: u64,
    pub disk_reads: u64,
    pub disk_writes: u64,
    pub cached_pages: u64,
    pub max_cached_pages: u64,
    pub dirty_pages: u64,
    pub total_pages: u64,
    pub estimated_memory_bytes: u64,
}

impl PagerStats {
    pub fn metrics(&self) -> PagerMetrics {
        PagerMetrics {
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            dirty_evictions: self.dirty_evictions.load(Ordering::Relaxed),
            disk_reads: self.disk_reads.load(Ordering::Relaxed),
            disk_writes: self.disk_writes.load(Ordering::Relaxed),
            cached_pages: self.cached_pages.load(Ordering::Relaxed),
            max_cached_pages: self.max_cached_pages.load(Ordering::Relaxed),
            dirty_pages: self.dirty_pages.load(Ordering::Relaxed),
            total_pages: self.total_pages.load(Ordering::Relaxed),
            estimated_memory_bytes: self.estimated_memory_bytes.load(Ordering::Relaxed),
        }
    }
}

use crate::storage::format::{
    INVALID_PAGE_ID, PAGE_SIZE, PageHeader, PageType, StorageError, Superblock,
    generate_timeline_id, stamp_page_checksum, verify_page,
};
use crate::storage::mvcc::DEFAULT_MAX_UNDO_BYTES;

/// Default bounded page cache size (`4096 * 8 KiB = 32 MiB`, allocated lazily on touch).
pub const DEFAULT_MAX_CACHED_PAGES: usize = 4096;

/// Minimum allowed page cache capacity so multi-level B+ tree splits never thrash.
pub const MIN_CACHED_PAGES: usize = 8;

/// Database data file name inside a RustSQL data directory.
pub const DB_FILE_NAME: &str = "rustsql.db";

/// Exclusive directory lock file name inside a RustSQL data directory.
pub const LOCK_FILE_NAME: &str = "rustsql.lock";

/// Durable marker placed inside a pre-existing restore target directory while restored files
/// (such as `rustsql.auth`, `rustsql.wal`, and `rustsql.db`) are being published into place.
///
/// The marker starts with [`RESTORE_MARKER_IN_PROGRESS`] (synced via `File::sync_all`) before any
/// file is moved, and is durably overwritten with [`RESTORE_MARKER_COMPLETE`] + `File::sync_all`
/// AFTER every restored file is moved and synced (providing a real `FlushFileBuffers`/`fsync`
/// completion barrier on both Windows and Unix before the best-effort unlink). Any storage open
/// that observes a marker without [`RESTORE_MARKER_COMPLETE`] fails closed; a surviving
/// [`RESTORE_MARKER_COMPLETE`] marker after a post-commit power loss is safely accepted and
/// cleaned up under the exclusive directory lock.
pub const RESTORE_IN_PROGRESS_MARKER: &str = ".rustsql-restore-in-progress";

/// Contents of [`RESTORE_IN_PROGRESS_MARKER`] while restored files are still being published.
pub const RESTORE_MARKER_IN_PROGRESS: &[u8] = b"in-progress\n";

/// Contents of [`RESTORE_IN_PROGRESS_MARKER`] durably synced once all restored files are in place.
pub const RESTORE_MARKER_COMPLETE: &[u8] = b"complete\n";

/// Validates [`RESTORE_IN_PROGRESS_MARKER`] under a directory lock.
///
/// - Absent marker -> `Ok(())`.
/// - Marker equal to [`RESTORE_MARKER_COMPLETE`] -> when `clean_complete` is `true` (writable
///   open under exclusive lock), durably syncs the marker via `File::sync_all()`, removes it, and
///   calls `sync_dir_best_effort(dir)` before returning `Ok(())`, propagating any I/O error so no
///   writer is admitted before completion is durable. When `clean_complete` is `false`, returns
///   `Ok(())` without mutating the directory.
/// - Any other contents (including [`RESTORE_MARKER_IN_PROGRESS`], empty, or unreadable) -> fails
///   closed with `StorageError::CorruptWal`.
pub(crate) fn check_restore_marker(dir: &Path, clean_complete: bool) -> Result<(), StorageError> {
    check_restore_marker_with_sync(dir, clean_complete, File::sync_all)
}

fn check_restore_marker_with_sync(
    dir: &Path,
    clean_complete: bool,
    sync_marker: impl FnOnce(&File) -> std::io::Result<()>,
) -> Result<(), StorageError> {
    let marker_path = dir.join(RESTORE_IN_PROGRESS_MARKER);
    if clean_complete {
        let mut marker_file = match OpenOptions::new().read(true).write(true).open(&marker_path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(StorageError::CorruptWal(format!(
                    "data directory '{}' has an unreadable restore marker ({RESTORE_IN_PROGRESS_MARKER}): {e}",
                    dir.display()
                )));
            }
        };
        let mut bytes = Vec::new();
        marker_file.read_to_end(&mut bytes).map_err(|e| {
            StorageError::CorruptWal(format!(
                "data directory '{}' has an unreadable restore marker ({RESTORE_IN_PROGRESS_MARKER}): {e}",
                dir.display()
            ))
        })?;
        if bytes != RESTORE_MARKER_COMPLETE {
            return Err(StorageError::CorruptWal(format!(
                "data directory '{}' has an incomplete restore ({RESTORE_IN_PROGRESS_MARKER}); discard it and restore into a fresh directory",
                dir.display()
            )));
        }
        // Durably commit `RESTORE_MARKER_COMPLETE` on disk (`FlushFileBuffers` / `fsync`)
        // BEFORE unlinking the marker or admitting any writes, so a subsequent power loss
        // cannot revert the marker back to `in-progress`.
        sync_marker(&marker_file)?;
        drop(marker_file);
        match fs::remove_file(&marker_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StorageError::Io(e)),
        }
        crate::storage::wal::sync_dir_best_effort(dir)?;
        return Ok(());
    }

    let bytes = match fs::read(&marker_path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(StorageError::CorruptWal(format!(
                "data directory '{}' has an unreadable restore marker ({RESTORE_IN_PROGRESS_MARKER}): {e}",
                dir.display()
            )));
        }
    };
    if bytes == RESTORE_MARKER_COMPLETE {
        return Ok(());
    }
    Err(StorageError::CorruptWal(format!(
        "data directory '{}' has an incomplete restore ({RESTORE_IN_PROGRESS_MARKER}); discard it and restore into a fresh directory",
        dir.display()
    )))
}

/// Clean page-level I/O abstraction so Stage 4's Redo WAL and deterministic `FaultDisk`
/// slot cleanly underneath `Pager` without changing storage engine logic.
pub trait PageStore: Send {
    /// Returns the total number of full 8 KiB pages currently stored.
    /// Fails with `StorageError::TruncatedFile` if the byte size is not aligned to `PAGE_SIZE`.
    fn page_count(&self) -> Result<u32, StorageError>;

    /// Returns the raw byte length of the backing data file (even if currently unaligned).
    fn raw_len(&self) -> Result<u64, StorageError> {
        Ok(u64::from(self.page_count()?) * PAGE_SIZE as u64)
    }

    /// Reads the raw 8 KiB page at `page_id` into `buf`.
    fn read_page(&mut self, page_id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError>;

    /// Writes the raw 8 KiB page at `page_id` from `buf`, extending the store if needed.
    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError>;

    /// Flushes all written data and metadata durably to stable storage.
    fn sync_all(&mut self) -> Result<(), StorageError>;

    /// Truncates the backing store to exactly `page_count` pages.
    fn truncate_pages(&mut self, page_count: u32) -> Result<(), StorageError>;

    /// Returns an already verified, shared image of `page_id` if this store keeps pages in memory.
    /// `None` makes the `Pager` fall back to `read_page` plus checksum verification.
    fn read_page_shared(&mut self, _page_id: u32) -> Option<Result<PageRef, StorageError>> {
        None
    }

    /// Opens a second way to write the same pages, for use while others use this store. `None`
    /// when the store has only one, as those for tests.
    fn page_writer(&self) -> Result<Option<Box<dyn PageWriter>>, StorageError> {
        Ok(None)
    }
}

/// Writes pages of a [`PageStore`] next to it.
pub trait PageWriter: Send {
    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError>;
    fn sync(&mut self) -> Result<(), StorageError>;
}

struct FilePageWriter {
    db_file: File,
}

impl PageWriter for FilePageWriter {
    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let offset = u64::from(page_id) * PAGE_SIZE as u64;
        self.db_file.seek(SeekFrom::Start(offset))?;
        self.db_file.write_all(buf)?;
        Ok(())
    }

    fn sync(&mut self) -> Result<(), StorageError> {
        self.db_file.sync_all()?;
        Ok(())
    }
}

/// Dirty pages on their way to the store without the lock on the [`Pager`]: see
/// [`Pager::start_flush`].
pub struct PageFlush {
    pages: Vec<(u32, PageRef)>,
    page0: Option<Box<[u8; PAGE_SIZE]>>,
    writer: Box<dyn PageWriter>,
    /// What Page 0 was before `page0` was made, and whether it had to be written.
    before: Option<(Superblock, bool)>,
}

impl PageFlush {
    /// Writes the pages in ascending order, then Page 0, and syncs them.
    ///
    /// [`StorageError::DiskFull`]: there was no room for one of the pages. Page 0 is as before and the
    /// log still has all of them, so this can be tried again after [`Pager::cancel_flush`].
    pub fn write(&mut self) -> Result<(), StorageError> {
        for (page_id, page) in &self.pages {
            self.writer
                .write_page(*page_id, page)
                .map_err(|err| match err {
                    StorageError::Io(err) if is_disk_full(&err) => {
                        StorageError::DiskFull(err.to_string())
                    }
                    err => err,
                })?;
        }
        if let Some(page0) = &self.page0 {
            self.writer.write_page(0, page0)?;
        }
        self.writer.sync()
    }
}

fn is_disk_full(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

/// Immutable reference-counted page image shared between the page cache and read views.
/// A cached page is never modified in place: publishing a commit installs a new image.
pub type PageRef = Arc<[u8; PAGE_SIZE]>;

/// Page image replaced by a commit but still needed by a running read view.
#[derive(Debug)]
struct RetainedPage {
    /// The image was current for epochs `since..until`.
    since: u64,
    until: u64,
    /// `None` when the old image could not be read back (the read view then gets an error).
    data: Option<PageRef>,
}

#[derive(Debug)]
struct PageVersionState {
    /// Reference-counted epochs of the open read views.
    active: BTreeMap<u64, usize>,
    /// Replaced images per page, ascending by `until`.
    retained: HashMap<u32, Vec<RetainedPage>>,
    /// How many images `retained` holds, and how many it may hold.
    images: usize,
    max_images: usize,
    /// Read views of this epoch and of older ones have lost their images.
    given_up: u64,
}

impl Default for PageVersionState {
    fn default() -> Self {
        Self {
            active: BTreeMap::new(),
            retained: HashMap::new(),
            images: 0,
            max_images: DEFAULT_MAX_UNDO_BYTES / PAGE_SIZE,
            given_up: 0,
        }
    }
}

impl PageVersionState {
    /// The oldest and the newest epoch of a view that still needs images.
    fn needed(&self) -> Option<(u64, u64)> {
        let mut epochs = self
            .active
            .range(self.given_up + 1..)
            .map(|(&epoch, _)| epoch);
        let oldest = epochs.next()?;
        Some((oldest, epochs.next_back().unwrap_or(oldest)))
    }

    /// Frees the images that only views before `oldest` needed.
    fn drop_before(&mut self, oldest: u64, freed: &mut Vec<RetainedPage>) {
        let before = freed.len();
        self.retained.retain(|_, versions| {
            let keep_from = versions.partition_point(|v| v.until <= oldest);
            freed.extend(versions.drain(..keep_from));
            !versions.is_empty()
        });
        self.images -= freed.len() - before;
    }

    /// Gives up the oldest views until the images fit, so that it is a reader that fails and
    /// never a writer.
    fn fit(&mut self) {
        while self.images > self.max_images {
            let Some((oldest, _)) = self.needed() else {
                break;
            };
            self.given_up = oldest;
            match self.needed() {
                Some((next, _)) => self.drop_before(next, &mut Vec::new()),
                None => {
                    self.retained = HashMap::new();
                    self.images = 0;
                }
            }
        }
    }
}

/// Old page images kept alive for open read views.
///
/// Leaf lock: never acquire another lock while holding it. Views are registered under `L2`, the
/// same lock under which pages are published, so the set of open views can only shrink while a
/// commit is being published.
#[derive(Debug, Default)]
pub struct PageVersions {
    state: Mutex<PageVersionState>,
}

impl PageVersions {
    fn lock(&self) -> MutexGuard<'_, PageVersionState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn register(&self, epoch: u64) {
        *self.lock().active.entry(epoch).or_insert(0) += 1;
    }

    /// Closes one read view opened at `epoch` and frees the images only it needed.
    pub fn release(&self, epoch: u64) {
        // Freed images are dropped after the lock is released.
        let mut freed: Vec<RetainedPage> = Vec::new();
        let mut freed_map = HashMap::new();
        let mut st = self.lock();
        let was_oldest = st.needed().is_some_and(|(oldest, _)| oldest == epoch);
        let Some(count) = st.active.get_mut(&epoch) else {
            return;
        };
        *count -= 1;
        if *count > 0 {
            return;
        }
        st.active.remove(&epoch);
        match st.needed() {
            None => {
                freed_map = std::mem::take(&mut st.retained);
                st.images = 0;
            }
            Some((oldest, _)) if was_oldest && !st.retained.is_empty() => {
                st.drop_before(oldest, &mut freed);
            }
            Some(_) => {}
        }
        drop(st);
        drop(freed);
        drop(freed_map);
    }

    /// Lowest epoch with an open read view that was not given up.
    fn oldest_active(&self) -> Option<u64> {
        self.lock().needed().map(|(oldest, _)| oldest)
    }

    /// Highest epoch with an open read view that was not given up.
    fn newest_active(&self) -> Option<u64> {
        self.lock().needed().map(|(_, newest)| newest)
    }

    /// Changes how many bytes of replaced images are kept.
    fn set_max_bytes(&self, bytes: usize) {
        let mut st = self.lock();
        st.max_images = bytes / PAGE_SIZE;
        st.fit();
    }

    fn retain(&self, page_id: u32, page: RetainedPage) {
        let mut st = self.lock();
        if st.needed().is_none() {
            return;
        }
        let PageVersionState {
            active,
            retained,
            images,
            given_up,
            ..
        } = &mut *st;
        let versions = retained.entry(page_id).or_default();
        // Keeps the list of a frequently updated page as short as the number of open views.
        let before = versions.len();
        versions.retain(|v| {
            let from = v.since.max(*given_up + 1);
            from < v.until && active.range(from..v.until).next().is_some()
        });
        *images -= before - versions.len();
        versions.push(page);
        *images += 1;
        st.fit();
    }

    /// Image of `page_id` at `epoch`, or `None` when the current image is still the right one.
    /// Fails for a view whose images were given up.
    fn image_at(&self, page_id: u32, epoch: u64) -> Result<Option<Option<PageRef>>, StorageError> {
        let st = self.lock();
        if epoch <= st.given_up {
            return Err(StorageError::SnapshotTooOld);
        }
        let Some(versions) = st.retained.get(&page_id) else {
            return Ok(None);
        };
        let idx = versions.partition_point(|v| v.until <= epoch);
        Ok(versions.get(idx).map(|v| v.data.clone()))
    }

    /// `(open read views, retained old page images)`.
    pub fn metrics(&self) -> (usize, usize) {
        let st = self.lock();
        (
            st.active.values().sum(),
            st.retained.values().map(Vec::len).sum(),
        )
    }
}

/// Hashes a page id (one multiply instead of SipHash).
#[derive(Default)]
pub struct PageIdHasher(u64);

pub type PageMap<T> = HashMap<u32, T, BuildHasherDefault<PageIdHasher>>;
pub type PageSet = HashSet<u32, BuildHasherDefault<PageIdHasher>>;

impl Hasher for PageIdHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u32(u32::from(b));
        }
    }

    fn write_u32(&mut self, v: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(v)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

/// `page_id -> frame_index + 1` lookup (`0` = not cached).
enum PageSlots {
    /// Direct-indexed table for the main cache; bounded by `total_pages`.
    Dense(Vec<u32>),
    /// Read views touch few pages, so opening one must not cost memory per database page.
    Sparse(PageMap<u32>),
}

impl PageSlots {
    #[inline]
    fn get(&self, page_id: u32) -> u32 {
        match self {
            Self::Dense(slots) => slots.get(page_id as usize).copied().unwrap_or(0),
            Self::Sparse(slots) => slots.get(&page_id).copied().unwrap_or(0),
        }
    }

    #[inline]
    fn set(&mut self, page_id: u32, raw: u32) {
        match self {
            Self::Dense(slots) => {
                let pid = page_id as usize;
                if pid >= slots.len() {
                    slots.resize(pid + 1, 0);
                }
                slots[pid] = raw;
            }
            Self::Sparse(slots) => {
                slots.insert(page_id, raw);
            }
        }
    }

    fn clear_slot(&mut self, page_id: u32) {
        match self {
            Self::Dense(slots) => {
                if let Some(slot) = slots.get_mut(page_id as usize) {
                    *slot = 0;
                }
            }
            Self::Sparse(slots) => {
                slots.remove(&page_id);
            }
        }
    }

    fn memory_bytes(&self) -> usize {
        match self {
            Self::Dense(slots) => slots.len() * std::mem::size_of::<u32>(),
            Self::Sparse(slots) => slots.capacity() * std::mem::size_of::<(u32, u32)>(),
        }
    }
}

/// Page cache bound of a single read view (`1024 * 8 KiB = 8 MiB`; images are shared with the main
/// cache, so this only limits how many pages one statement can keep alive).
const READ_VIEW_CACHED_PAGES: usize = 1024;

/// Page-level read/write/alloc/free interface shared by committed `Pager` and transaction
/// `OverlayPager` so `BTree` and catalog codecs operate identically inside and outside transactions
/// without ever leaking uncommitted dirty pages into `Pager::cache` or `rustsql.db`.
pub trait PageAccess {
    fn superblock(&self) -> &Superblock;
    fn read_page(&mut self, page_id: u32) -> Result<&[u8; PAGE_SIZE], StorageError>;
    fn read_page_box(&mut self, page_id: u32) -> Result<Box<[u8; PAGE_SIZE]>, StorageError>;
    fn write_page(&mut self, page_id: u32, data: Box<[u8; PAGE_SIZE]>) -> Result<(), StorageError>;
    /// The page to change in place, as if it had been written back. `None` where pages are only
    /// replaced as a whole, with [`PageAccess::write_page`].
    fn page_mut(&mut self, _page_id: u32) -> Result<Option<&mut [u8; PAGE_SIZE]>, StorageError> {
        Ok(None)
    }
    fn alloc_page(&mut self) -> Result<u32, StorageError>;
    fn free_page(&mut self, page_id: u32) -> Result<(), StorageError>;
}

/// Creates `dir` and what is missing above it, for the server's own account only.
fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Opens or creates a file that holds table data. Only the server's account may open a new one,
/// and one from before that rule loses the rights of all other accounts.
pub(super) fn open_private_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = options.mode(0o600).open(path)?;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o007 != 0 {
            // Fails if the file belongs to someone else, who then decides about its mode.
            let _ = file.set_permissions(fs::Permissions::from_mode(mode & 0o770));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    options.open(path)
}

/// Real file-backed `PageStore` owning `<data_dir>/rustsql.db` and an OS-enforced exclusive lock
/// on `<data_dir>/rustsql.lock`.
pub struct FilePageStore {
    data_dir: PathBuf,
    db_file: File,
    _lock_file: File,
}

impl fmt::Debug for FilePageStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FilePageStore")
            .field("data_dir", &self.data_dir)
            .finish()
    }
}

impl FilePageStore {
    /// Opens or creates `<data_dir>/rustsql.db` after acquiring an exclusive OS lock on
    /// `<data_dir>/rustsql.lock`. Fails with `StorageError::DirectoryLocked` if another handle
    /// already holds the lock.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        let dir = data_dir.as_ref().to_path_buf();
        create_private_dir_all(&dir)?;

        let lock_path = dir.join(LOCK_FILE_NAME);
        let mut lock_file = open_private_file(&lock_path)?;

        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(StorageError::DirectoryLocked(dir));
            }
            Err(TryLockError::Error(err)) => {
                return Err(StorageError::Io(err));
            }
        }

        if let Err(err) = check_restore_marker(&dir, true) {
            let _ = lock_file.unlock();
            return Err(err);
        }

        // Write diagnostic PID into the lock file (best-effort; OS lock enforces exclusivity).
        let _ = lock_file.set_len(0);
        let _ = lock_file.seek(SeekFrom::Start(0));
        let _ = writeln!(lock_file, "{}", std::process::id());
        let _ = lock_file.flush();

        let db_path = dir.join(DB_FILE_NAME);
        let db_existed = db_path.exists();
        let db_file = open_private_file(&db_path)?;
        #[cfg(unix)]
        if !db_existed {
            File::open(&dir)?.sync_all()?;
        }
        #[cfg(not(unix))]
        let _ = db_existed;

        Ok(Self {
            data_dir: dir,
            db_file,
            _lock_file: lock_file,
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

impl Drop for FilePageStore {
    fn drop(&mut self) {
        // Explicitly release the OS lock before closing the FD so a concurrent `fork()` in
        // another thread on Unix cannot keep `flock()` held until child `exec()`.
        let _ = self._lock_file.unlock();
    }
}

/// Fills `buf` from the bytes at `offset`, with one system call where the system has it.
fn read_exact_at(file: &mut File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::read_exact_at(file, buf, offset);
    #[cfg(not(unix))]
    {
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(buf)
    }
}

impl PageStore for FilePageStore {
    fn page_count(&self) -> Result<u32, StorageError> {
        let len = self.db_file.metadata()?.len();
        let page_size_u64 = PAGE_SIZE as u64;
        if len % page_size_u64 != 0 {
            let expected_min_bytes = ((len / page_size_u64) + 1) * page_size_u64;
            return Err(StorageError::TruncatedFile {
                actual_bytes: len,
                expected_min_bytes,
            });
        }
        let pages = len / page_size_u64;
        u32::try_from(pages).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: format!("database file page count {pages} exceeds u32::MAX"),
        })
    }

    fn raw_len(&self) -> Result<u64, StorageError> {
        Ok(self.db_file.metadata()?.len())
    }

    fn read_page(&mut self, page_id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let offset = u64::from(page_id) * PAGE_SIZE as u64;
        match read_exact_at(&mut self.db_file, buf, offset) {
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                Err(StorageError::TruncatedFile {
                    actual_bytes: self.db_file.metadata()?.len(),
                    expected_min_bytes: offset + PAGE_SIZE as u64,
                })
            }
            read => Ok(read?),
        }
    }

    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let offset = u64::from(page_id) * PAGE_SIZE as u64;
        self.db_file.seek(SeekFrom::Start(offset))?;
        self.db_file.write_all(buf)?;
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.db_file.sync_all()?;
        Ok(())
    }

    fn truncate_pages(&mut self, page_count: u32) -> Result<(), StorageError> {
        let target = u64::from(page_count) * PAGE_SIZE as u64;
        self.db_file.set_len(target)?;
        Ok(())
    }

    fn page_writer(&self) -> Result<Option<Box<dyn PageWriter>>, StorageError> {
        // Not a duplicate of the handle, which would share its position in the file.
        let db_file = File::options()
            .write(true)
            .open(self.data_dir.join(DB_FILE_NAME))?;
        Ok(Some(Box::new(FilePageWriter { db_file })))
    }
}

/// Deterministic in-memory `PageStore` for unit tests and Stage 4 `FaultDisk` wrappers.
#[derive(Debug, Default, Clone)]
pub struct MemPageStore {
    pages: Vec<[u8; PAGE_SIZE]>,
    sync_count: u64,
}

impl MemPageStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sync_count(&self) -> u64 {
        self.sync_count
    }

    pub fn raw_pages(&self) -> &[[u8; PAGE_SIZE]] {
        &self.pages
    }

    pub fn raw_pages_mut(&mut self) -> &mut Vec<[u8; PAGE_SIZE]> {
        &mut self.pages
    }
}

impl PageStore for MemPageStore {
    fn page_count(&self) -> Result<u32, StorageError> {
        u32::try_from(self.pages.len()).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: "in-memory page count exceeds u32::MAX".to_owned(),
        })
    }

    fn read_page(&mut self, page_id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let idx = page_id as usize;
        let page = self
            .pages
            .get(idx)
            .ok_or_else(|| StorageError::TruncatedFile {
                actual_bytes: (self.pages.len() as u64) * PAGE_SIZE as u64,
                expected_min_bytes: (u64::from(page_id) + 1) * PAGE_SIZE as u64,
            })?;
        buf.copy_from_slice(page);
        Ok(())
    }

    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let idx = page_id as usize;
        if idx >= self.pages.len() {
            self.pages.resize(idx + 1, [0u8; PAGE_SIZE]);
        }
        self.pages[idx].copy_from_slice(buf);
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.sync_count = self.sync_count.saturating_add(1);
        Ok(())
    }

    fn truncate_pages(&mut self, page_count: u32) -> Result<(), StorageError> {
        self.pages.truncate(page_count as usize);
        Ok(())
    }
}

struct CachedFrame {
    page_id: u32,
    data: PageRef,
    /// Publish epoch that installed this image (`0` = unknown, loaded from the store).
    since_epoch: u64,
    dirty: bool,
    ref_bit: bool,
}

/// Checksummed 8 KiB page manager with bounded CLOCK cache, free-list recycling, and WAL dirty-page hooks.
pub struct Pager {
    store: Box<dyn PageStore>,
    superblock: Superblock,
    superblock_dirty: bool,
    frames: Vec<CachedFrame>,
    page_slots: PageSlots,
    clock_hand: usize,
    max_cached_pages: usize,
    flush_on_drop: bool,
    /// Exact count of dirty data frames (mirrored into `stats.dirty_pages` on transitions).
    dirty_count: usize,
    /// A [`PageFlush`] is being written, so no dirty page may be written past it.
    flushing: bool,
    /// Lock-free telemetry shared with observability scrapes (no `L2` needed).
    stats: Arc<PagerStats>,
    /// Incremented by every publish; a read view opened now sees exactly this epoch.
    epoch: u64,
    versions: Arc<PageVersions>,
}

impl fmt::Debug for Pager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pager")
            .field("superblock", &self.superblock)
            .field("superblock_dirty", &self.superblock_dirty)
            .field("cached_pages", &self.frames.len())
            .field("max_cached_pages", &self.max_cached_pages)
            .finish()
    }
}

impl Pager {
    /// Opens an existing database or initializes a fresh Superblock on Page 0 if empty.
    pub fn open(
        mut store: Box<dyn PageStore>,
        max_cached_pages: usize,
    ) -> Result<Self, StorageError> {
        let capacity = max_cached_pages.max(MIN_CACHED_PAGES);
        let page_count = store.page_count()?;

        let superblock = if page_count == 0 {
            let mut sb = Superblock::new_empty();
            sb.timeline_id = generate_timeline_id();
            let page0 = sb.encode_page();
            store.write_page(0, &page0)?;
            store.sync_all()?;
            sb
        } else {
            let mut page0 = [0u8; PAGE_SIZE];
            store.read_page(0, &mut page0)?;
            Superblock::decode_and_verify(&page0, page_count)?
        };

        let init_slots = (superblock.total_pages as usize).min(capacity.saturating_mul(2).max(64));
        let stats = Arc::new(PagerStats::default());
        stats
            .max_cached_pages
            .store(capacity as u64, Ordering::Relaxed);
        stats
            .total_pages
            .store(u64::from(superblock.total_pages), Ordering::Relaxed);
        let pager = Self {
            store,
            superblock,
            superblock_dirty: false,
            frames: Vec::with_capacity(capacity.min(64)),
            page_slots: PageSlots::Dense(vec![0u32; init_slots]),
            clock_hand: 0,
            max_cached_pages: capacity,
            flush_on_drop: true,
            dirty_count: 0,
            flushing: false,
            stats,
            epoch: 1,
            versions: Arc::new(PageVersions::default()),
        };
        pager.publish_cache_gauges();
        Ok(pager)
    }

    /// Epoch of the last publish.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Epoch of the oldest open read view.
    pub fn oldest_read_view(&self) -> Option<u64> {
        self.versions.oldest_active()
    }

    /// Opens a read view of the pages as they are now. The caller must hold `L2` and must arrange
    /// for [`PageVersions::release`] to be called with the returned epoch.
    pub fn register_read_view(&self) -> (u64, Arc<PageVersions>) {
        self.versions.register(self.epoch);
        (self.epoch, Arc::clone(&self.versions))
    }

    /// Builds the private read-only pager of a read view. `store` must serve every page as of the
    /// epoch at which `superblock` was captured.
    pub fn for_read_view(store: Box<dyn PageStore>, superblock: Superblock) -> Self {
        Self {
            store,
            superblock,
            superblock_dirty: false,
            frames: Vec::new(),
            page_slots: PageSlots::Sparse(HashMap::default()),
            clock_hand: 0,
            max_cached_pages: READ_VIEW_CACHED_PAGES,
            flush_on_drop: false,
            dirty_count: 0,
            flushing: false,
            stats: Arc::new(PagerStats::default()),
            epoch: 0,
            versions: Arc::new(PageVersions::default()),
        }
    }

    /// Returns the image of `page_id` as of `epoch` for an open read view (caller holds `L2`).
    pub fn read_page_at(&mut self, page_id: u32, epoch: u64) -> Result<PageRef, StorageError> {
        if epoch < self.epoch
            && let Some(old) = self.versions.image_at(page_id, epoch)?
        {
            return old.ok_or_else(|| StorageError::CorruptPage {
                page_id,
                reason: "previous page image could not be read for an open read view".to_owned(),
            });
        }
        self.read_page(page_id)?;
        let idx = self
            .slot_index(page_id)
            .expect("read_page caches the page it returns");
        Ok(Arc::clone(&self.frames[idx].data))
    }

    /// Keeps the image of `page_id` that a publish is about to replace if a read view needs it.
    /// `newest_view` is the newest open view; every open view is at or before the current epoch.
    fn retain_replaced_page(&mut self, page_id: u32, newest_view: u64) {
        let (since, data) = match self.slot_index(page_id) {
            Some(idx) => {
                let frame = &self.frames[idx];
                if newest_view < frame.since_epoch {
                    return;
                }
                (frame.since_epoch, Some(Arc::clone(&frame.data)))
            }
            None => {
                // Evicted pages are clean, so the store still holds the old image.
                let mut buf = Box::new([0u8; PAGE_SIZE]);
                let read = self
                    .store
                    .read_page(page_id, &mut buf)
                    .and_then(|()| verify_page(&buf, page_id));
                (0, read.ok().map(|_| PageRef::from(buf)))
            }
        };
        self.versions.retain(
            page_id,
            RetainedPage {
                since,
                until: self.epoch + 1,
                data,
            },
        );
    }

    /// Changes how many bytes of replaced pages are kept for read views.
    pub fn set_max_page_history_bytes(&mut self, bytes: usize) {
        self.versions.set_max_bytes(bytes);
    }

    /// Lock-free telemetry handle (read without any storage lock).
    pub fn stats_handle(&self) -> Arc<PagerStats> {
        Arc::clone(&self.stats)
    }

    /// Point-in-time copy of pager telemetry counters.
    pub fn metrics(&self) -> PagerMetrics {
        self.stats.metrics()
    }

    #[inline]
    fn publish_cache_gauges(&self) {
        self.stats
            .cached_pages
            .store(self.frames.len() as u64, Ordering::Relaxed);
        self.stats
            .dirty_pages
            .store(self.dirty_count as u64, Ordering::Relaxed);
        self.stats
            .estimated_memory_bytes
            .store(self.estimated_memory_bytes() as u64, Ordering::Relaxed);
    }

    #[inline]
    fn slot_index(&self, page_id: u32) -> Option<usize> {
        let raw = self.page_slots.get(page_id);
        if raw == 0 {
            None
        } else {
            Some((raw - 1) as usize)
        }
    }

    #[inline]
    fn set_slot(&mut self, page_id: u32, frame_idx: usize) {
        self.page_slots.set(page_id, (frame_idx + 1) as u32);
    }

    /// Controls whether `Drop` automatically flushes dirty pages to `PageStore`.
    /// Disabled by Stage 4's WAL-managed `PersistentStore` so explicit `checkpoint()` / `flush()`
    /// controls checkpointing and simulated crash drops leave uncheckpointed state in WAL only.
    pub fn set_flush_on_drop(&mut self, enabled: bool) {
        self.flush_on_drop = enabled;
    }

    pub fn max_cached_pages(&self) -> usize {
        self.max_cached_pages
    }

    pub fn dirty_page_count(&self) -> usize {
        self.dirty_count
    }

    pub fn has_dirty_pages(&self) -> bool {
        self.superblock_dirty || self.dirty_count > 0
    }

    pub fn superblock(&self) -> &Superblock {
        &self.superblock
    }

    pub fn superblock_mut(&mut self) -> &mut Superblock {
        self.superblock_dirty = true;
        &mut self.superblock
    }

    pub fn cached_page_count(&self) -> usize {
        self.frames.len()
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        self.frames.len() * (PAGE_SIZE + std::mem::size_of::<CachedFrame>())
            + self.page_slots.memory_bytes()
    }

    fn push_frame(&mut self, page_id: u32, data: PageRef, since_epoch: u64, dirty: bool) -> usize {
        let idx = self.frames.len();
        self.frames.push(CachedFrame {
            page_id,
            data,
            since_epoch,
            dirty,
            ref_bit: true,
        });
        if dirty {
            self.dirty_count += 1;
        }
        self.set_slot(page_id, idx);
        self.publish_cache_gauges();
        idx
    }

    /// Inserts a newly loaded or written page into a free frame or evicts a CLOCK victim in-place.
    fn insert_frame(
        &mut self,
        page_id: u32,
        data: PageRef,
        since_epoch: u64,
        dirty: bool,
    ) -> Result<usize, StorageError> {
        if self.frames.len() < self.max_cached_pages {
            return Ok(self.push_frame(page_id, data, since_epoch, dirty));
        }

        debug_assert!(!self.frames.is_empty());
        let mut is_full = false;
        let mut spared = 0;
        loop {
            if self.clock_hand >= self.frames.len() {
                self.clock_hand = 0;
            }
            let h = self.clock_hand;
            if self.frames[h].ref_bit {
                self.frames[h].ref_bit = false;
                self.clock_hand = (h + 1) % self.frames.len();
                continue;
            }

            let old_pid = self.frames[h].page_id;
            if self.frames[h].dirty && !self.flushing && !is_full {
                match self.store.write_page(old_pid, &self.frames[h].data) {
                    Ok(()) => {
                        self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
                        self.stats.dirty_evictions.fetch_add(1, Ordering::Relaxed);
                        self.frames[h].dirty = false;
                        self.dirty_count -= 1;
                    }
                    Err(StorageError::Io(err)) if is_disk_full(&err) => is_full = true,
                    Err(err) => return Err(err),
                }
            }
            if self.frames[h].dirty {
                spared += 1;
                self.clock_hand = (h + 1) % self.frames.len();
                if spared > self.frames.len() {
                    // Nothing else is left: keep more pages than usual until the flush is over, or
                    // until there is room on the disk.
                    return Ok(self.push_frame(page_id, data, since_epoch, dirty));
                }
                continue;
            }
            self.stats.evictions.fetch_add(1, Ordering::Relaxed);
            self.page_slots.clear_slot(old_pid);
            self.frames[h] = CachedFrame {
                page_id,
                data,
                since_epoch,
                dirty,
                ref_bit: true,
            };
            if dirty {
                self.dirty_count += 1;
            }
            self.set_slot(page_id, h);
            self.clock_hand = (h + 1) % self.frames.len();
            self.publish_cache_gauges();
            return Ok(h);
        }
    }

    /// Reads and verifies an 8 KiB data page (`page_id >= 1`), populating the bounded cache.
    pub fn read_page(&mut self, page_id: u32) -> Result<&[u8; PAGE_SIZE], StorageError> {
        if page_id == INVALID_PAGE_ID || page_id >= self.superblock.total_pages {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "page_id {page_id} out of valid range 1..{}",
                    self.superblock.total_pages
                ),
            });
        }

        if let Some(idx) = self.slot_index(page_id) {
            self.stats.cache_hits.fetch_add(1, Ordering::Relaxed);
            let entry = &mut self.frames[idx];
            entry.ref_bit = true;
            return Ok(&entry.data);
        }

        self.stats.cache_misses.fetch_add(1, Ordering::Relaxed);
        let page = if let Some(shared) = self.store.read_page_shared(page_id) {
            shared?
        } else {
            let mut page = PageRef::new([0u8; PAGE_SIZE]);
            let buf = Arc::get_mut(&mut page).expect("nobody else has it yet");
            self.store
                .read_page(page_id, buf)
                .inspect_err(|err| crate::log::storage_error(&err.to_string()))?;
            self.stats.disk_reads.fetch_add(1, Ordering::Relaxed);
            verify_page(buf, page_id)
                .inspect_err(|err| crate::log::storage_error(&err.to_string()))?;
            page
        };

        let idx = self.insert_frame(page_id, page, 0, false)?;
        Ok(&self.frames[idx].data)
    }

    /// Borrows a cached page image by `page_id` without performing disk I/O or mutating CLOCK state.
    pub fn peek_cached_page(&self, page_id: u32) -> Option<&[u8; PAGE_SIZE]> {
        self.slot_index(page_id)
            .map(|idx| self.frames[idx].data.as_ref())
    }

    /// Reads a verified heap-allocated copy of an 8 KiB data page (avoids 8 KiB stack frames).
    pub fn read_page_box(&mut self, page_id: u32) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
        let slice = self.read_page(page_id)?;
        let mut boxed = Box::new([0u8; PAGE_SIZE]);
        boxed.copy_from_slice(slice);
        Ok(boxed)
    }

    /// Stamps the CRC32 checksum on `data` and writes it into the dirty cache for `page_id`.
    pub fn write_page(
        &mut self,
        page_id: u32,
        mut data: Box<[u8; PAGE_SIZE]>,
    ) -> Result<(), StorageError> {
        if page_id == INVALID_PAGE_ID || page_id >= self.superblock.total_pages {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "write page_id {page_id} out of valid range 1..{}",
                    self.superblock.total_pages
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
        stamp_page_checksum(&mut data);
        if let Some(newest_view) = self.versions.newest_active() {
            self.retain_replaced_page(page_id, newest_view);
        }
        self.epoch += 1;

        if let Some(idx) = self.slot_index(page_id) {
            let entry = &mut self.frames[idx];
            entry.data = PageRef::from(data);
            entry.since_epoch = self.epoch;
            if !entry.dirty {
                self.dirty_count += 1;
                self.stats
                    .dirty_pages
                    .store(self.dirty_count as u64, Ordering::Relaxed);
            }
            entry.dirty = true;
            entry.ref_bit = true;
            return Ok(());
        }

        let _ = self.insert_frame(page_id, PageRef::from(data), self.epoch, true)?;
        Ok(())
    }

    /// Allocates a page ID, popping from the on-disk free-list chain before extending the file.
    pub fn alloc_page(&mut self) -> Result<u32, StorageError> {
        if self.superblock.free_list_head != INVALID_PAGE_ID {
            let head = self.superblock.free_list_head;
            if self.superblock.free_page_count == 0 {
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
            if next >= self.superblock.total_pages {
                return Err(StorageError::CorruptPage {
                    page_id: head,
                    reason: format!(
                        "free-list next pointer {next} out of bounds (total_pages={})",
                        self.superblock.total_pages
                    ),
                });
            }
            if next == head {
                return Err(StorageError::CorruptPage {
                    page_id: head,
                    reason: "self-referential cycle in free-list".to_owned(),
                });
            }
            self.superblock.free_list_head = next;
            self.superblock.free_page_count -= 1;
            self.superblock_dirty = true;
            return Ok(head);
        }

        let new_id = self.superblock.total_pages;
        self.superblock.total_pages =
            new_id
                .checked_add(1)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: new_id,
                    reason: "database exceeded maximum page count (u32::MAX)".to_owned(),
                })?;
        self.stats
            .total_pages
            .store(u64::from(self.superblock.total_pages), Ordering::Relaxed);
        self.superblock_dirty = true;

        // Seed cache with a valid checksummed placeholder page until caller writes actual content.
        let mut init = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::FreeList, new_id).encode(init.as_mut());
        self.write_page(new_id, init)?;
        Ok(new_id)
    }

    /// Reclaims `page_id` by formatting it as a checksummed `FreeList` page and pushing it onto
    /// the superblock free-list chain.
    pub fn free_page(&mut self, page_id: u32) -> Result<(), StorageError> {
        if page_id == INVALID_PAGE_ID || page_id >= self.superblock.total_pages {
            return Err(StorageError::CorruptPage {
                page_id,
                reason: format!(
                    "cannot free invalid page_id {page_id} (total_pages={})",
                    self.superblock.total_pages
                ),
            });
        }
        let mut page = Box::new([0u8; PAGE_SIZE]);
        let mut header = PageHeader::new(PageType::FreeList, page_id);
        header.aux0 = self.superblock.free_list_head;
        header.encode(page.as_mut());
        self.write_page(page_id, page)?;

        self.superblock.free_list_head = page_id;
        self.superblock.free_page_count = self
            .superblock
            .free_page_count
            .checked_add(1)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id,
                reason: "free_page_count overflow".to_owned(),
            })?;
        self.superblock_dirty = true;
        Ok(())
    }

    /// Snapshots all currently dirty page images (including Page 0 if dirty) without clearing
    /// dirty flags. Designed as the Stage 4 Redo WAL full-page-image hook.
    pub fn dirty_pages(&self) -> Vec<(u32, [u8; PAGE_SIZE])> {
        let mut out = Vec::new();
        for entry in &self.frames {
            if entry.dirty {
                out.push((entry.page_id, *entry.data));
            }
        }
        if self.superblock_dirty {
            out.push((0, self.superblock.encode_page()));
        }
        out.sort_unstable_by_key(|(pid, _)| *pid);
        out
    }

    /// Snapshots all dirty page images and clears dirty flags (for Stage 4 WAL capture).
    pub fn take_dirty_pages(&mut self) -> Vec<(u32, [u8; PAGE_SIZE])> {
        let mut out = Vec::new();
        for entry in &mut self.frames {
            if entry.dirty {
                out.push((entry.page_id, *entry.data));
                entry.dirty = false;
            }
        }
        self.dirty_count = 0;
        self.stats.dirty_pages.store(0, Ordering::Relaxed);
        if self.superblock_dirty {
            self.superblock.generation = self.superblock.generation.saturating_add(1);
            out.push((0, self.superblock.encode_page()));
            self.superblock_dirty = false;
        }
        out.sort_unstable_by_key(|(pid, _)| *pid);
        out
    }

    /// Writes all dirty data pages (in ascending page-ID order) and the Superblock to the store.
    pub fn flush_dirty_pages(&mut self) -> Result<(), StorageError> {
        let mut dirty_slots: Vec<(u32, usize)> = self
            .frames
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| entry.dirty.then_some((entry.page_id, idx)))
            .collect();
        dirty_slots.sort_unstable_by_key(|(pid, _)| *pid);

        for (pid, idx) in dirty_slots {
            let entry = &mut self.frames[idx];
            self.store.write_page(pid, &entry.data)?;
            self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
            entry.dirty = false;
            self.dirty_count -= 1;
            self.stats
                .dirty_pages
                .store(self.dirty_count as u64, Ordering::Relaxed);
        }

        if self.superblock_dirty {
            self.superblock.generation = self.superblock.generation.saturating_add(1);
            let page0 = self.superblock.encode_page();
            self.store.write_page(0, &page0)?;
            self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
            self.superblock_dirty = false;
        }
        Ok(())
    }

    /// Writes dirty data pages (`page_id >= 1`) without modifying Page 0 or bumping
    /// `superblock.generation`. Used by standbys relieving mid-generation dirty pressure
    /// without disturbing the exact Page 0 base image for incoming `PageDelta(0)` frames.
    pub fn flush_dirty_data_pages_only(&mut self) -> Result<(), StorageError> {
        let mut dirty_slots: Vec<(u32, usize)> = self
            .frames
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| {
                (entry.dirty && entry.page_id != 0).then_some((entry.page_id, idx))
            })
            .collect();
        dirty_slots.sort_unstable_by_key(|(pid, _)| *pid);

        for (pid, idx) in dirty_slots {
            let entry = &mut self.frames[idx];
            self.store.write_page(pid, &entry.data)?;
            self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
            entry.dirty = false;
            self.dirty_count -= 1;
            self.stats
                .dirty_pages
                .store(self.dirty_count as u64, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Flushes all dirty pages, forks a distinct 128-bit `timeline_id` onto Page 0 with
    /// `generation += 1` and `checkpoint_lsn = checkpoint_lsn`, and issues `sync_all()`.
    /// Returns `(old_timeline_id, new_timeline_id)`.
    pub fn fork_timeline_and_checkpoint(
        &mut self,
        checkpoint_lsn: u64,
    ) -> Result<([u8; 16], [u8; 16]), StorageError> {
        let mut dirty_slots: Vec<(u32, usize)> = self
            .frames
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| entry.dirty.then_some((entry.page_id, idx)))
            .collect();
        dirty_slots.sort_unstable_by_key(|(pid, _)| *pid);

        for (pid, idx) in dirty_slots {
            let entry = &mut self.frames[idx];
            self.store.write_page(pid, &entry.data)?;
            self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
            entry.dirty = false;
            self.dirty_count -= 1;
            self.stats
                .dirty_pages
                .store(self.dirty_count as u64, Ordering::Relaxed);
        }

        let old_tid = self.superblock.timeline_id;
        let prev_opt = (old_tid != [0u8; 16]).then_some(old_tid);
        let new_tid = crate::storage::format::generate_distinct_timeline_id(prev_opt);
        self.superblock.timeline_id = new_tid;
        if checkpoint_lsn > self.superblock.checkpoint_lsn {
            self.superblock.checkpoint_lsn = checkpoint_lsn;
        }
        self.superblock.generation = self.superblock.generation.saturating_add(1);
        let page0 = self.superblock.encode_page();
        self.store.write_page(0, &page0)?;
        self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
        self.superblock_dirty = false;
        self.store.sync_all()?;
        Ok((old_tid, new_tid))
    }

    /// Writes a pre-selected `new_timeline_id` onto Page 0 (with `generation += 1` and
    /// `checkpoint_lsn = max(cur, checkpoint_lsn)`) and issues `sync_all()`.
    /// Used by promotion after `rustsql.wal` has already been checkpointed and reset.
    pub fn commit_timeline_fork(
        &mut self,
        new_timeline_id: [u8; 16],
        checkpoint_lsn: u64,
    ) -> Result<(), StorageError> {
        self.superblock.timeline_id = new_timeline_id;
        if checkpoint_lsn > self.superblock.checkpoint_lsn {
            self.superblock.checkpoint_lsn = checkpoint_lsn;
        }
        self.superblock.generation = self.superblock.generation.saturating_add(1);
        let page0 = self.superblock.encode_page();
        self.store.write_page(0, &page0)?;
        self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
        self.superblock_dirty = false;
        self.store.sync_all()?;
        Ok(())
    }

    /// Marks in the database file that its accounts are in a file next to it. Page 0 stays as the
    /// last checkpoint left it otherwise, and only its first sector changes, so that a crash cannot
    /// tear it.
    pub(crate) fn note_accounts(&mut self) -> Result<(), StorageError> {
        if self.superblock.has_accounts {
            return Ok(());
        }
        self.superblock.has_accounts = true;
        if self.flushing {
            // Page 0 is being written. The next checkpoint writes the mark.
            self.superblock_dirty = true;
            return Ok(());
        }
        let mut page0 = Box::new([0u8; PAGE_SIZE]);
        self.store.read_page(0, &mut page0)?;
        Superblock::decode_without_size_check(&page0)?;
        Superblock::mark_accounts(&mut page0);
        self.store.write_page(0, &page0)?;
        self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
        self.store.sync_all()
    }

    /// Publishes an already WAL-synced transaction's dirty pages and updated Superblock into
    /// `Pager` frames. Every page image must already be stamped with `commit_lsn` and CRC32.
    pub fn apply_committed_batch(
        &mut self,
        dirty_pages: Vec<(u32, impl Into<PageRef>)>,
        superblock: Option<Superblock>,
    ) -> Result<(), StorageError> {
        let old_total_pages = self.superblock.total_pages;
        let newest_view = self.versions.newest_active();
        if let Some(sb) = superblock {
            // The mark can be younger than the transaction.
            let has_accounts = self.superblock.has_accounts || sb.has_accounts;
            self.superblock = Superblock { has_accounts, ..sb };
            self.superblock_dirty = true;
            self.stats
                .total_pages
                .store(u64::from(self.superblock.total_pages), Ordering::Relaxed);
        }

        for (page_id, data) in dirty_pages {
            if page_id == INVALID_PAGE_ID {
                continue;
            }
            if page_id >= self.superblock.total_pages {
                return Err(StorageError::CorruptPage {
                    page_id,
                    reason: format!(
                        "committed page_id {page_id} exceeds superblock total_pages {}",
                        self.superblock.total_pages
                    ),
                });
            }
            if let Some(newest_view) = newest_view
                && page_id < old_total_pages
            {
                self.retain_replaced_page(page_id, newest_view);
            }
            let data = data.into();
            let since_epoch = self.epoch + 1;
            if let Some(idx) = self.slot_index(page_id) {
                let entry = &mut self.frames[idx];
                entry.data = data;
                entry.since_epoch = since_epoch;
                if !entry.dirty {
                    self.dirty_count += 1;
                }
                entry.dirty = true;
                entry.ref_bit = true;
                self.stats
                    .dirty_pages
                    .store(self.dirty_count as u64, Ordering::Relaxed);
            } else {
                let _ = self.insert_frame(page_id, data, since_epoch, true)?;
            }
        }
        self.epoch += 1;
        Ok(())
    }

    /// Hands out the dirty pages to be written without the lock on this pager, which then has to
    /// learn of the outcome through [`Self::finish_flush`]. With `checkpoint_lsn`, Page 0 follows
    /// them as in [`Self::checkpoint_flush`]; nothing may be published meanwhile. `None` when the
    /// store cannot do this.
    pub fn start_flush(
        &mut self,
        checkpoint_lsn: Option<u64>,
    ) -> Result<Option<PageFlush>, StorageError> {
        debug_assert!(!self.flushing, "two flushes at a time");
        // For want of a file handle too, the pages can still be written through the store.
        let Ok(Some(writer)) = self.store.page_writer() else {
            return Ok(None);
        };
        let mut pages: Vec<(u32, PageRef)> = self
            .frames
            .iter()
            .filter(|frame| frame.dirty)
            .map(|frame| (frame.page_id, Arc::clone(&frame.data)))
            .collect();
        pages.sort_unstable_by_key(|(pid, _)| *pid);
        let before = checkpoint_lsn.map(|_| (self.superblock, self.superblock_dirty));
        let page0 = checkpoint_lsn.and_then(|lsn| self.next_page0(lsn, !pages.is_empty()));
        self.flushing = true;
        Ok(Some(PageFlush {
            pages,
            page0,
            writer,
            before,
        }))
    }

    /// Ends what [`Self::start_flush`] began. Pages that changed meanwhile stay dirty.
    pub fn finish_flush(&mut self, flush: &PageFlush) {
        self.flushing = false;
        for (page_id, written) in &flush.pages {
            if let Some(idx) = self.slot_index(*page_id)
                && self.frames[idx].dirty
                && Arc::ptr_eq(&self.frames[idx].data, written)
            {
                self.frames[idx].dirty = false;
                self.dirty_count -= 1;
            }
        }
        while self.frames.len() > self.max_cached_pages
            && let Some(last) = self.frames.pop_if(|frame| !frame.dirty)
        {
            self.page_slots.clear_slot(last.page_id);
        }
        self.clock_hand %= self.frames.len().max(1);
        let written = flush.pages.len() as u64 + u64::from(flush.page0.is_some());
        self.stats.disk_writes.fetch_add(written, Ordering::Relaxed);
        self.publish_cache_gauges();
    }

    /// Takes back what [`Self::start_flush`] began, after a [`StorageError::DiskFull`]. All pages stay
    /// dirty. Nothing may have been published since then if Page 0 was to follow them.
    pub fn cancel_flush(&mut self, flush: &PageFlush) {
        self.flushing = false;
        if let Some((superblock, dirty)) = flush.before {
            self.superblock = superblock;
            self.superblock_dirty = dirty;
        }
    }

    /// Page 0 as a checkpoint at `checkpoint_lsn` writes it, or `None` when it stays as it is.
    fn next_page0(
        &mut self,
        checkpoint_lsn: u64,
        had_dirty_pages: bool,
    ) -> Option<Box<[u8; PAGE_SIZE]>> {
        let cp_advanced = checkpoint_lsn > self.superblock.checkpoint_lsn;
        if cp_advanced {
            self.superblock.checkpoint_lsn = checkpoint_lsn;
        }
        if !(self.superblock_dirty || had_dirty_pages || cp_advanced) {
            return None;
        }
        self.superblock.generation = self.superblock.generation.saturating_add(1);
        self.superblock_dirty = false;
        Some(Box::new(self.superblock.encode_page()))
    }

    /// Flushes all committed dirty pages and updates Page 0 (`checkpoint_lsn`, `generation += 1`),
    /// then issues `PageStore::sync_all()` (Checkpoint Sync #1).
    pub fn checkpoint_flush(&mut self, checkpoint_lsn: u64) -> Result<(), StorageError> {
        let mut dirty_slots: Vec<(u32, usize)> = self
            .frames
            .iter()
            .enumerate()
            .filter_map(|(idx, entry)| entry.dirty.then_some((entry.page_id, idx)))
            .collect();
        dirty_slots.sort_unstable_by_key(|(pid, _)| *pid);

        let had_dirty_pages = !dirty_slots.is_empty();
        for (pid, idx) in dirty_slots {
            let entry = &mut self.frames[idx];
            self.store.write_page(pid, &entry.data)?;
            self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
            entry.dirty = false;
            self.dirty_count -= 1;
            self.stats
                .dirty_pages
                .store(self.dirty_count as u64, Ordering::Relaxed);
        }

        if let Some(page0) = self.next_page0(checkpoint_lsn, had_dirty_pages) {
            self.store.write_page(0, &page0)?;
            self.stats.disk_writes.fetch_add(1, Ordering::Relaxed);
        }

        self.store.sync_all()?;
        Ok(())
    }

    /// Verifies CRC32 checksums on every allocated page `1..total_pages` in the store.
    pub fn verify_all_pages(&mut self) -> Result<(), StorageError> {
        let total = self.superblock.total_pages;
        for pid in 1..total {
            let _ = self.read_page(pid)?;
        }
        Ok(())
    }

    /// Flushes all dirty pages and issues `sync_all()` on the underlying `PageStore`.
    pub fn flush_and_sync(&mut self) -> Result<(), StorageError> {
        self.flush_dirty_pages()?;
        self.store.sync_all()?;
        Ok(())
    }

    /// Walks and validates the entire on-disk free-list chain, returning all free page IDs.
    pub fn verify_free_list(&mut self) -> Result<Vec<u32>, StorageError> {
        let mut free_ids = Vec::with_capacity(self.superblock.free_page_count as usize);
        let mut seen = HashSet::with_capacity(self.superblock.free_page_count as usize);
        let mut cur = self.superblock.free_list_head;
        let max_steps = self.superblock.total_pages;

        while cur != INVALID_PAGE_ID {
            if free_ids.len() as u32 >= max_steps || !seen.insert(cur) {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: "cycle detected in free-list chain".to_owned(),
                });
            }
            let page = self.read_page_box(cur)?;
            let header = PageHeader::decode(page.as_ref(), cur)?;
            if header.page_type != PageType::FreeList {
                return Err(StorageError::CorruptPage {
                    page_id: cur,
                    reason: format!(
                        "non-FreeList page {:?} found inside free-list chain",
                        header.page_type
                    ),
                });
            }
            free_ids.push(cur);
            cur = header.aux0;
        }

        if free_ids.len() as u32 != self.superblock.free_page_count {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "free-list length {} does not match superblock free_page_count {}",
                    free_ids.len(),
                    self.superblock.free_page_count
                ),
            });
        }

        Ok(free_ids)
    }
}

impl PageAccess for Pager {
    fn superblock(&self) -> &Superblock {
        self.superblock()
    }

    fn read_page(&mut self, page_id: u32) -> Result<&[u8; PAGE_SIZE], StorageError> {
        self.read_page(page_id)
    }

    fn read_page_box(&mut self, page_id: u32) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
        self.read_page_box(page_id)
    }

    fn write_page(&mut self, page_id: u32, data: Box<[u8; PAGE_SIZE]>) -> Result<(), StorageError> {
        self.write_page(page_id, data)
    }

    fn alloc_page(&mut self) -> Result<u32, StorageError> {
        self.alloc_page()
    }

    fn free_page(&mut self, page_id: u32) -> Result<(), StorageError> {
        self.free_page(page_id)
    }
}

impl Drop for Pager {
    fn drop(&mut self) {
        if self.flush_on_drop && self.has_dirty_pages() {
            let _ = self.flush_and_sync();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_history_has_a_budget_and_the_oldest_view_goes_first() {
        let mut pager = Pager::open(Box::new(MemPageStore::new()), 8).unwrap();
        let page = |pid: u32, mark: u8| {
            let mut page = Box::new([0u8; PAGE_SIZE]);
            PageHeader::new(PageType::BTreeLeaf, pid).encode(page.as_mut());
            page[PAGE_SIZE - 1] = mark;
            page
        };
        let pids: Vec<u32> = (0..10).map(|_| pager.alloc_page().unwrap()).collect();
        for &pid in &pids {
            pager.write_page(pid, page(pid, 1)).unwrap();
        }
        pager.set_max_page_history_bytes(5 * PAGE_SIZE);
        let mark = |pager: &mut Pager, pid, epoch| {
            pager
                .read_page_at(pid, epoch)
                .map(|page| page[PAGE_SIZE - 1])
        };

        let (first, versions) = pager.register_read_view();
        for &pid in &pids[..3] {
            pager.write_page(pid, page(pid, 2)).unwrap();
        }
        let (second, _) = pager.register_read_view();
        assert_eq!(versions.metrics(), (2, 3));
        assert_eq!(mark(&mut pager, pids[0], first).unwrap(), 1);
        // Three more images do not fit: the older view loses its three, and nothing else.
        for &pid in &pids[..3] {
            pager.write_page(pid, page(pid, 3)).unwrap();
        }
        assert_eq!(versions.metrics(), (2, 3));
        assert_eq!(pager.oldest_read_view(), Some(second));
        for &pid in &pids[..4] {
            // Also pages that did not change: nobody knows that any more.
            assert!(matches!(
                mark(&mut pager, pid, first),
                Err(StorageError::SnapshotTooOld)
            ));
        }
        assert_eq!(mark(&mut pager, pids[0], second).unwrap(), 2);
        assert_eq!(mark(&mut pager, pids[9], second).unwrap(), 1);
        // The last view goes too, and nothing is kept for it any more.
        for &pid in &pids {
            pager.write_page(pid, page(pid, 4)).unwrap();
        }
        assert_eq!(versions.metrics(), (2, 0));
        assert_eq!(pager.oldest_read_view(), None);
        assert!(mark(&mut pager, pids[9], second).is_err());
        // A view from now on reads what it should.
        let (third, _) = pager.register_read_view();
        pager.write_page(pids[0], page(pids[0], 5)).unwrap();
        assert_eq!(mark(&mut pager, pids[0], third).unwrap(), 4);
        for epoch in [first, second, third] {
            versions.release(epoch);
        }
        assert_eq!(versions.metrics(), (0, 0));
    }

    #[test]
    fn mem_pager_alloc_free_reuse_and_eviction() {
        let store = MemPageStore::new();
        let mut pager = Pager::open(Box::new(store), 8).unwrap();
        assert_eq!(pager.superblock().total_pages, 1);

        let mut allocated = Vec::new();
        for _ in 0..20 {
            let pid = pager.alloc_page().unwrap();
            let mut page = Box::new([0u8; PAGE_SIZE]);
            PageHeader::new(PageType::BTreeLeaf, pid).encode(page.as_mut());
            pager.write_page(pid, page).unwrap();
            allocated.push(pid);
        }
        assert_eq!(pager.superblock().total_pages, 21);
        assert!(pager.cached_page_count() <= 8);

        // Free 10 pages and verify free-list integrity.
        for &pid in &allocated[5..15] {
            pager.free_page(pid).unwrap();
        }
        assert_eq!(pager.superblock().free_page_count, 10);
        assert_eq!(pager.verify_free_list().unwrap().len(), 10);

        // Next 10 allocations reuse freed pages without growing total_pages!
        for _ in 0..10 {
            let reused = pager.alloc_page().unwrap();
            assert!(allocated[5..15].contains(&reused));
        }
        assert_eq!(pager.superblock().total_pages, 21);
        assert_eq!(pager.superblock().free_page_count, 0);

        pager.flush_and_sync().unwrap();
    }

    #[test]
    fn pager_stats_reflect_open_gauges_committed_batch_and_partial_flush() {
        struct FailAfterNStore {
            inner: MemPageStore,
            fail_on_write_idx: Option<usize>,
            writes: usize,
        }
        impl PageStore for FailAfterNStore {
            fn page_count(&self) -> Result<u32, StorageError> {
                self.inner.page_count()
            }
            fn read_page(
                &mut self,
                page_id: u32,
                buf: &mut [u8; PAGE_SIZE],
            ) -> Result<(), StorageError> {
                self.inner.read_page(page_id, buf)
            }
            fn write_page(
                &mut self,
                page_id: u32,
                buf: &[u8; PAGE_SIZE],
            ) -> Result<(), StorageError> {
                if self.fail_on_write_idx == Some(self.writes) {
                    return Err(StorageError::DiskFull(
                        "injected partial write error".to_owned(),
                    ));
                }
                self.writes += 1;
                self.inner.write_page(page_id, buf)
            }
            fn sync_all(&mut self) -> Result<(), StorageError> {
                self.inner.sync_all()
            }
            fn truncate_pages(&mut self, page_count: u32) -> Result<(), StorageError> {
                self.inner.truncate_pages(page_count)
            }
        }

        // Open publishes initial estimated_memory_bytes for page_slots.
        let store = FailAfterNStore {
            inner: MemPageStore::new(),
            fail_on_write_idx: Some(2), // allow Page 0 init (0) + first dirty page (1), fail on second (2)
            writes: 0,
        };
        let mut pager = Pager::open(Box::new(store), 8).unwrap();
        pager.set_flush_on_drop(false);
        assert_eq!(
            pager.metrics().estimated_memory_bytes,
            pager.estimated_memory_bytes() as u64
        );
        assert!(pager.metrics().estimated_memory_bytes > 0);

        // apply_committed_batch updates stats.total_pages when superblock advances.
        let mut sb = *pager.superblock();
        sb.total_pages = 3;
        let mut p1 = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::BTreeLeaf, 1).encode(p1.as_mut());
        stamp_page_checksum(&mut p1);
        let mut p2 = Box::new([0u8; PAGE_SIZE]);
        PageHeader::new(PageType::BTreeLeaf, 2).encode(p2.as_mut());
        stamp_page_checksum(&mut p2);
        pager
            .apply_committed_batch(vec![(1, p1), (2, p2)], Some(sb))
            .unwrap();
        assert_eq!(pager.metrics().total_pages, 3);
        assert_eq!(pager.metrics().dirty_pages, 2);

        // Partial flush failure after writing 1 of 2 dirty pages must keep stats.dirty_pages in sync.
        assert!(pager.flush_dirty_pages().is_err());
        assert_eq!(pager.dirty_page_count(), 1);
        assert_eq!(pager.metrics().dirty_pages, 1);
    }

    #[test]
    fn check_restore_marker_syncs_complete_marker_before_unlink_and_propagates_errors() {
        let dir = std::env::temp_dir().join(format!(
            "rustsql_pager_restore_marker_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let marker_path = dir.join(RESTORE_IN_PROGRESS_MARKER);

        // 1. Injected sync failure on `RESTORE_MARKER_COMPLETE` propagates `Err(Io)` and does
        //    NOT unlink the marker.
        fs::write(&marker_path, RESTORE_MARKER_COMPLETE).unwrap();
        let err = check_restore_marker_with_sync(&dir, true, |_| {
            Err(std::io::Error::other("injected sync failure"))
        })
        .expect_err("marker sync failure must propagate");
        assert!(matches!(err, StorageError::Io(_)), "unexpected err: {err}");
        assert!(
            marker_path.exists(),
            "marker must remain on disk when sync fails"
        );

        // 2. Successful sync runs while the marker still exists, then unlinks it cleanly.
        let synced = std::cell::Cell::new(false);
        check_restore_marker_with_sync(&dir, true, |f| {
            assert!(
                marker_path.exists(),
                "sync must run before marker is unlinked"
            );
            synced.set(true);
            f.sync_all()
        })
        .expect("complete marker check succeeds after durable sync");
        assert!(synced.get());
        assert!(!marker_path.exists());

        // 3. `RESTORE_MARKER_IN_PROGRESS` fails closed for both writable and read-only checks.
        fs::write(&marker_path, RESTORE_MARKER_IN_PROGRESS).unwrap();
        for clean in [true, false] {
            let err = check_restore_marker_with_sync(&dir, clean, File::sync_all)
                .expect_err("in-progress marker must fail closed");
            assert!(
                matches!(err, StorageError::CorruptWal(_)),
                "unexpected err: {err}"
            );
            assert!(marker_path.exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
