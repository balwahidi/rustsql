//! Bounded spill-to-disk execution primitives for external merge sort,
//! disk-backed `GROUP BY` / `DISTINCT`, and Grace partitioned hash join.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`), zero external dependencies beyond
//! existing `crc32fast` and `getrandom`, with Windows-safe RAII cleanup that
//! closes every file handle before removing its backing path.

use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock};

use crate::decimal::WIDE_BYTES;
use crate::error::{ErrorCategory, SqlError};
use crate::hash_join::{HashJoinKey, HashJoinKeyPart};
use crate::storage::format::MAX_VALUE_BYTES;
use crate::types::{DecimalVal, MAX_DECIMAL_VALUE_SCALE, Value, normalize_f32, normalize_f64};

/// Default per-query spill byte cap (`4 GiB`). It bounds temporary files; MySQL has only the disk.
pub const DEFAULT_MAX_SPILL_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Default `sort_buffer_size` (`256 KiB`).
pub const DEFAULT_SORT_BUFFER_SIZE: usize = 262_144;
pub const MIN_SORT_BUFFER_SIZE: usize = 32_768;
pub const MAX_SORT_BUFFER_SIZE: usize = 1_073_741_824;

/// Default `tmp_table_size` and `max_heap_table_size` (`16 MiB`).
pub const DEFAULT_TMP_TABLE_SIZE: usize = 16 * 1024 * 1024;
pub const MIN_TMP_TABLE_SIZE: usize = 1_024;
pub const MAX_TMP_TABLE_SIZE: usize = 1_073_741_824;

/// Maximum number of sorted runs merged in a single k-way merge pass.
pub const MAX_MERGE_FAN_IN: usize = 64;

/// Default number of partitions for Grace hash join.
pub const DEFAULT_GRACE_PARTITIONS: usize = 16;

/// Maximum recursive re-partitioning depth for skewed Grace hash joins.
pub const MAX_GRACE_DEPTH: usize = 4;

/// Lowest per-query memory limit, whatever `max_spill_bytes` is.
const MIN_QUERY_MEMORY_BYTES: u64 = 16 * 1024 * 1024;

/// Buffered I/O wrapper size for spill files.
const SPILL_IO_BUF_BYTES: usize = 16 * 1024;

/// Pair of decoded row values and associated sort/group key values.
pub type RowKeyPair = (Vec<Value>, Vec<Value>);

/// Process-wide monotonic counter ensuring distinct spill directory names.
static NEXT_ARENA_ID: AtomicU64 = AtomicU64::new(1);

// Self-describing value tags covering ALL 19 `Value` variants.
const TV_NULL: u8 = 0;
const TV_TINYINT: u8 = 1;
const TV_SMALLINT: u8 = 2;
const TV_INT: u8 = 3;
const TV_BIGINT: u8 = 4;
const TV_UINT: u8 = 5;
const TV_FLOAT32: u8 = 6;
const TV_FLOAT: u8 = 7;
const TV_DECIMAL: u8 = 8;
const TV_DATE: u8 = 9;
const TV_DATETIME: u8 = 10;
const TV_TIME: u8 = 11;
const TV_YEAR: u8 = 12;
const TV_BIT: u8 = 13;
const TV_ENUM: u8 = 14;
const TV_SET: u8 = 15;
const TV_TEXT: u8 = 16;
const TV_JSON: u8 = 17;
const TV_BYTES: u8 = 18;
const TV_LONG_DECIMAL: u8 = 19;

fn out_of_sort_memory(msg: String) -> SqlError {
    SqlError::new(ErrorCategory::LimitExceeded, 1038, "HY001", msg, None)
}

fn spill_io_err(msg: String) -> SqlError {
    SqlError::new(ErrorCategory::Storage, 1030, "HY000", msg, None)
}

/// Estimates the in-memory footprint (bytes) of a single decoded row.
#[inline]
pub fn estimate_row_bytes(row: &[Value]) -> usize {
    let mut bytes = size_of::<Vec<Value>>() + row.len().saturating_mul(size_of::<Value>());
    for v in row {
        bytes = bytes.saturating_add(match v {
            Value::Text(s) => s.len(),
            Value::Json(s) => s.len(),
            Value::Bytes(b) => b.len(),
            Value::Enum { label, .. } => label.len(),
            Value::Set { label, .. } => label.len(),
            _ => 0,
        });
    }
    bytes
}

/// Per-query byte budget and telemetry counters for disk spilling.
#[derive(Debug)]
pub struct SpillBudget {
    max_bytes: u64,
    live_bytes: AtomicU64,
    peak_bytes: AtomicU64,
    total_written_bytes: AtomicU64,
    spill_runs: AtomicU64,
    merge_passes: AtomicU64,
    tmp_disk_tables: AtomicU64,
    spill_ops: AtomicU64,
    /// Bytes of rows the statement is holding in memory.
    memory_bytes: AtomicU64,
}

impl SpillBudget {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            live_bytes: AtomicU64::new(0),
            peak_bytes: AtomicU64::new(0),
            total_written_bytes: AtomicU64::new(0),
            spill_runs: AtomicU64::new(0),
            merge_passes: AtomicU64::new(0),
            tmp_disk_tables: AtomicU64::new(0),
            spill_ops: AtomicU64::new(0),
            memory_bytes: AtomicU64::new(0),
        }
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Per-query limit on rows buffered in memory: four times `max_spill_bytes`
    /// (1 GiB with the default), never under 16 MiB.
    pub fn memory_limit(&self) -> u64 {
        self.max_bytes.saturating_mul(4).max(MIN_QUERY_MEMORY_BYTES)
    }

    /// Accounts for `bytes` about to be buffered in memory. Fails with error 1038 when the
    /// statement would hold more than [`Self::memory_limit`].
    pub fn charge_memory(&self, bytes: u64) -> Result<(), SqlError> {
        let held = self
            .memory_bytes
            .fetch_add(bytes, AtomicOrdering::Relaxed)
            .saturating_add(bytes);
        if held > self.memory_limit() {
            self.release_memory(bytes);
            return Err(out_of_sort_memory(format!(
                "Out of sort memory; the query needs more than its memory limit of {} bytes",
                self.memory_limit()
            )));
        }
        Ok(())
    }

    pub fn release_memory(&self, bytes: u64) {
        self.memory_bytes.fetch_sub(bytes, AtomicOrdering::Relaxed);
    }

    pub fn live_bytes(&self) -> u64 {
        self.live_bytes.load(AtomicOrdering::Acquire)
    }

    pub fn peak_bytes(&self) -> u64 {
        self.peak_bytes.load(AtomicOrdering::Acquire)
    }

    pub fn total_written_bytes(&self) -> u64 {
        self.total_written_bytes.load(AtomicOrdering::Acquire)
    }

    pub fn spill_runs(&self) -> u64 {
        self.spill_runs.load(AtomicOrdering::Acquire)
    }

    pub fn merge_passes(&self) -> u64 {
        self.merge_passes.load(AtomicOrdering::Acquire)
    }

    pub fn tmp_disk_tables(&self) -> u64 {
        self.tmp_disk_tables.load(AtomicOrdering::Acquire)
    }

    pub fn spill_ops(&self) -> u64 {
        self.spill_ops.load(AtomicOrdering::Acquire)
    }

    pub fn record_run(&self) {
        self.spill_runs.fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub fn record_merge_pass(&self) {
        self.merge_passes.fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub fn record_tmp_disk_table(&self) {
        self.tmp_disk_tables.fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub fn record_spill_op(&self) {
        self.spill_ops.fetch_add(1, AtomicOrdering::Relaxed);
    }

    pub fn reserve(&self, add: u64) -> Result<(), SqlError> {
        let mut cur = self.live_bytes.load(AtomicOrdering::Acquire);
        loop {
            let next = cur.checked_add(add).ok_or_else(|| {
                out_of_sort_memory(format!(
                    "Out of sort memory; spill budget of {} bytes exceeded",
                    self.max_bytes
                ))
            })?;
            if next > self.max_bytes {
                return Err(out_of_sort_memory(format!(
                    "Out of sort memory; spill budget of {} bytes exceeded (requested {next})",
                    self.max_bytes
                )));
            }
            match self.live_bytes.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => {
                    let mut peak = self.peak_bytes.load(AtomicOrdering::Acquire);
                    while next > peak {
                        match self.peak_bytes.compare_exchange_weak(
                            peak,
                            next,
                            AtomicOrdering::AcqRel,
                            AtomicOrdering::Acquire,
                        ) {
                            Ok(_) => break,
                            Err(actual) => peak = actual,
                        }
                    }
                    self.total_written_bytes
                        .fetch_add(add, AtomicOrdering::Relaxed);
                    return Ok(());
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub fn release(&self, sub: u64) {
        let mut cur = self.live_bytes.load(AtomicOrdering::Acquire);
        loop {
            let next = cur.saturating_sub(sub);
            match self.live_bytes.compare_exchange_weak(
                cur,
                next,
                AtomicOrdering::AcqRel,
                AtomicOrdering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Memory that a statement is using, counted in its budget until this is dropped.
#[derive(Debug)]
pub struct Charge {
    budget: Arc<SpillBudget>,
    bytes: u64,
}

/// What [`Charge::grow_to`] adds at once, so that not every row costs an update.
const CHARGE_STEP_BYTES: u64 = 64 * 1024;

impl Charge {
    pub fn new(budget: Arc<SpillBudget>) -> Self {
        Self { budget, bytes: 0 }
    }

    pub fn add(&mut self, bytes: usize) -> Result<(), SqlError> {
        self.budget.charge_memory(bytes as u64)?;
        self.bytes += bytes as u64;
        Ok(())
    }

    pub fn sub(&mut self, bytes: usize) {
        let bytes = (bytes as u64).min(self.bytes);
        self.budget.release_memory(bytes);
        self.bytes -= bytes;
    }

    pub fn rows(&mut self, rows: &[Vec<Value>]) -> Result<(), SqlError> {
        self.add(rows.iter().map(|row| estimate_row_bytes(row)).sum())
    }

    /// Counts at least `bytes` in all.
    pub fn grow_to(&mut self, bytes: usize) -> Result<(), SqlError> {
        let more = (bytes as u64).saturating_sub(self.bytes);
        if more == 0 {
            return Ok(());
        }
        let more = more.max(CHARGE_STEP_BYTES);
        self.budget.charge_memory(more)?;
        self.bytes += more;
        Ok(())
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.release_memory(self.bytes);
    }
}

/// Snapshot of spill metrics produced by a query execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpillStatsSnapshot {
    pub total_written_bytes: u64,
    pub spill_runs: u64,
    pub merge_passes: u64,
    pub tmp_disk_tables: u64,
    pub spill_ops: u64,
}

/// Private per-query spill directory created lazily on first disk spill and removed on drop.
#[derive(Debug)]
pub struct SpillArena {
    budget: Arc<SpillBudget>,
    dir: OnceLock<PathBuf>,
    /// Locked for as long as `dir` is in use; see [`remove_abandoned_spill_dirs`].
    owner: OnceLock<File>,
    next_file_id: AtomicU64,
}

impl SpillArena {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            budget: Arc::new(SpillBudget::new(max_bytes)),
            dir: OnceLock::new(),
            owner: OnceLock::new(),
            next_file_id: AtomicU64::new(1),
        }
    }

    pub fn budget(&self) -> &Arc<SpillBudget> {
        &self.budget
    }

    pub fn stats_snapshot(&self) -> SpillStatsSnapshot {
        SpillStatsSnapshot {
            total_written_bytes: self.budget.total_written_bytes(),
            spill_runs: self.budget.spill_runs(),
            merge_passes: self.budget.merge_passes(),
            tmp_disk_tables: self.budget.tmp_disk_tables(),
            spill_ops: self.budget.spill_ops(),
        }
    }

    /// Returns the lazily created temp directory path if any file was spilled.
    pub fn temp_dir_path(&self) -> Option<&Path> {
        self.dir.get().map(PathBuf::as_path)
    }

    fn ensure_dir(&self) -> Result<&Path, SqlError> {
        if let Some(p) = self.dir.get() {
            return Ok(p.as_path());
        }
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..8 {
            let id = NEXT_ARENA_ID.fetch_add(1, AtomicOrdering::Relaxed);
            let mut nonce = [0u8; 8];
            getrandom::getrandom(&mut nonce).map_err(|e| {
                spill_io_err(format!("failed to generate spill directory nonce: {e}"))
            })?;
            let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
            let candidate = base.join(format!("{SPILL_DIR_PREFIX}{pid}_{id}_{hex}"));
            match create_private_dir(&candidate) {
                Ok(()) => {
                    let owner = lock_owner_file(&candidate).map_err(|e| {
                        let _ = fs::remove_dir_all(&candidate);
                        spill_io_err(format!("failed to lock spill directory: {e}"))
                    })?;
                    if let Err(unused) = self.dir.set(candidate) {
                        drop(owner);
                        fs::remove_dir_all(unused).map_err(|e| {
                            spill_io_err(format!("failed to remove unused spill directory: {e}"))
                        })?;
                    } else {
                        let _ = self.owner.set(owner);
                    }
                    return Ok(self.dir.get().expect("dir just set").as_path());
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(spill_io_err(format!(
                        "failed to create spill directory '{}': {err}",
                        candidate.display()
                    )));
                }
            }
        }
        Err(spill_io_err(
            "exhausted retries creating unique spill directory".to_owned(),
        ))
    }

    /// Creates a new exclusive private spill file inside this arena.
    pub fn create_file(&self, prefix: &str) -> Result<SpillFile<'_>, SqlError> {
        if prefix.is_empty()
            || prefix.contains("..")
            || prefix.contains('/')
            || prefix.contains('\\')
            || prefix.contains('\0')
            || !prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(spill_io_err(format!(
                "invalid spill file prefix '{prefix}'"
            )));
        }
        let dir = self.ensure_dir()?;
        let id = self.next_file_id.fetch_add(1, AtomicOrdering::Relaxed);
        let path = dir.join(format!("{prefix}_{id}.run"));
        let file = create_private_file(&path).map_err(|err| {
            spill_io_err(format!(
                "failed to create spill file '{}': {err}",
                path.display()
            ))
        })?;
        Ok(SpillFile {
            path,
            file: Some(BufWriter::with_capacity(SPILL_IO_BUF_BYTES, file)),
            bytes_written: 0,
            removed: false,
            arena: self,
        })
    }
}

// Keep accounting for an undeletable run until the arena is dropped.
fn remove_run(arena: &SpillArena, path: &Path, bytes: u64) {
    match fs::remove_file(path) {
        Ok(()) => arena.budget.release(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => arena.budget.release(bytes),
        Err(_) => {}
    }
}

impl Drop for SpillArena {
    fn drop(&mut self) {
        // Windows cannot remove a file that is still open.
        drop(self.owner.take());
        if let Some(dir) = self.dir.get() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

const SPILL_DIR_PREFIX: &str = "rustsql_spill_";
const OWNER_LOCK_FILE: &str = "owner.lock";

/// Creates the file whose lock says that the directory is in use. It gets its name only once it
/// is locked, so that a later server never finds it unlocked while its process lives.
fn lock_owner_file(dir: &Path) -> std::io::Result<File> {
    let unnamed = dir.join("owner.new");
    let file = create_private_file(&unnamed)?;
    // On a file system without locks, spill anyway: a later server cannot lock the file either, so
    // it leaves the directory alone.
    let _ = file.lock();
    fs::rename(unnamed, dir.join(OWNER_LOCK_FILE))?;
    Ok(file)
}

/// Removes the spill directories under `base` that dead processes left behind: those whose owner
/// file can be locked. The operating system releases the lock of a process that ends in any way.
/// Returns how many were removed.
pub(crate) fn remove_abandoned_spill_dirs(base: &Path) -> usize {
    let Ok(entries) = fs::read_dir(base) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(SPILL_DIR_PREFIX)
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let path = entry.path();
        let Ok(owner) = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.join(OWNER_LOCK_FILE))
        else {
            continue;
        };
        if owner.try_lock().is_err() {
            continue;
        }
        drop(owner);
        if fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Windows-safe RAII spill file writer: closes handle explicitly before `fs::remove_file`.
pub struct SpillFile<'a> {
    path: PathBuf,
    file: Option<BufWriter<File>>,
    bytes_written: u64,
    removed: bool,
    arena: &'a SpillArena,
}

impl<'a> SpillFile<'a> {
    /// Writes a CRC32-framed payload record, charging `arena.budget()`.
    pub fn write_record(&mut self, payload: &[u8]) -> Result<(), SqlError> {
        let len = u32::try_from(payload.len())
            .map_err(|_| out_of_sort_memory("spill record exceeds u32::MAX bytes".to_owned()))?;
        let frame_bytes = 8u64.saturating_add(u64::from(len));
        self.arena.budget.reserve(frame_bytes)?;
        let crc = crc32fast::hash(payload);
        let res = (|| -> std::io::Result<()> {
            let w = self.file.as_mut().expect("spill file open");
            w.write_all(&len.to_le_bytes())?;
            w.write_all(&crc.to_le_bytes())?;
            w.write_all(payload)?;
            Ok(())
        })();
        if let Err(err) = res {
            self.arena.budget.release(frame_bytes);
            return Err(spill_io_err(format!("spill write failed: {err}")));
        }
        self.bytes_written = self.bytes_written.saturating_add(frame_bytes);
        Ok(())
    }

    pub fn write_row(&mut self, row: &[Value]) -> Result<(), SqlError> {
        let mut buf = Vec::with_capacity(estimate_row_bytes(row).min(4096));
        encode_spill_row(&mut buf, row)?;
        self.write_record(&buf)
    }

    pub fn write_row_pair(&mut self, row: &[Value], keys: &[Value]) -> Result<(), SqlError> {
        let mut buf = Vec::with_capacity(
            estimate_row_bytes(row)
                .saturating_add(estimate_row_bytes(keys))
                .min(4096),
        );
        encode_spill_row(&mut buf, row)?;
        encode_spill_row(&mut buf, keys)?;
        self.write_record(&buf)
    }

    /// Flushes and closes the writer, returning a closed RAII [`SpillRunRef`] holding
    /// no open OS file handle (preventing `EMFILE` across many runs or partitions).
    pub fn finish_closed(mut self) -> Result<SpillRunRef<'a>, SqlError> {
        let mut writer = self.file.take().expect("spill file open");
        if let Err(err) = writer.flush() {
            drop(writer);
            // `self.removed` remains `false` and `self.bytes_written` stays intact so
            // `SpillFile::drop` deletes `self.path` and releases `SpillBudget`.
            return Err(spill_io_err(format!("spill flush failed: {err}")));
        }
        drop(writer);
        // Transfer ownership of `path` and `bytes_written` to `SpillRunRef`.
        self.removed = true;
        let bytes_charged = self.bytes_written;
        self.bytes_written = 0;
        let path = std::mem::take(&mut self.path);
        Ok(SpillRunRef {
            path,
            bytes_charged,
            removed: false,
            arena: self.arena,
        })
    }

    /// Where the next record will start. See [`SpillReader::seek_record`].
    pub fn position(&self) -> u64 {
        self.bytes_written
    }

    /// Flushes the writer and reads the file from its start through the same handle.
    pub fn finish_for_read(mut self) -> Result<SpillReader<'a>, SqlError> {
        let writer = self.file.take().expect("spill file open");
        // On an error, `SpillFile::drop` deletes the file and releases its charge.
        let file = writer
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)
            .and_then(|mut file| file.seek(SeekFrom::Start(0)).map(|_| file))
            .map_err(|err| spill_io_err(format!("spill flush failed: {err}")))?;
        self.removed = true;
        Ok(SpillReader {
            path: std::mem::take(&mut self.path),
            reader: Some(BufReader::with_capacity(SPILL_IO_BUF_BYTES, file)),
            bytes_charged: self.bytes_written,
            file_len: self.bytes_written,
            bytes_read: 0,
            removed: false,
            arena: self.arena,
        })
    }
}

impl Drop for SpillFile<'_> {
    fn drop(&mut self) {
        if let Some(writer) = self.file.take() {
            drop(writer);
        }
        if !self.removed {
            remove_run(self.arena, &self.path, self.bytes_written);
        }
    }
}

/// Closed RAII handle to a flushed spill file on disk.
///
/// Holds no open OS file descriptor until reopened via [`SpillRunRef::open`],
/// and removes the backing file + releases its [`SpillBudget`] charge on drop.
pub struct SpillRunRef<'a> {
    path: PathBuf,
    bytes_charged: u64,
    removed: bool,
    arena: &'a SpillArena,
}

impl<'a> SpillRunRef<'a> {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn bytes_charged(&self) -> u64 {
        self.bytes_charged
    }

    /// Reopens this closed run file as an RAII [`SpillReader`].
    /// On open or metadata error, `Drop` deletes the file and releases `bytes_charged`.
    pub fn open(mut self) -> Result<SpillReader<'a>, SqlError> {
        let file = File::open(&self.path)
            .map_err(|err| spill_io_err(format!("spill reopen failed: {err}")))?;
        let file_len = file
            .metadata()
            .map_err(|err| spill_io_err(format!("spill metadata failed: {err}")))?
            .len();
        if file_len != self.bytes_charged {
            return Err(spill_io_err(format!(
                "spill length changed: expected {} bytes, found {file_len}",
                self.bytes_charged
            )));
        }
        // Transfer ownership of `path` and `bytes_charged` to `SpillReader`.
        self.removed = true;
        let bytes_charged = self.bytes_charged;
        self.bytes_charged = 0;
        let path = std::mem::take(&mut self.path);
        Ok(SpillReader {
            path,
            reader: Some(BufReader::with_capacity(SPILL_IO_BUF_BYTES, file)),
            bytes_charged,
            file_len,
            bytes_read: 0,
            removed: false,
            arena: self.arena,
        })
    }
}

impl Drop for SpillRunRef<'_> {
    fn drop(&mut self) {
        if !self.removed {
            remove_run(self.arena, &self.path, self.bytes_charged);
        }
    }
}

/// Windows-safe RAII spill file reader: closes handle explicitly before `fs::remove_file`.
pub struct SpillReader<'a> {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    bytes_charged: u64,
    file_len: u64,
    bytes_read: u64,
    removed: bool,
    arena: &'a SpillArena,
}

impl SpillReader<'_> {
    /// Makes the record that starts at `position` the next one to read.
    pub fn seek_record(&mut self, position: u64) -> Result<(), SqlError> {
        if position == self.bytes_read {
            return Ok(());
        }
        let r = self.reader.as_mut().expect("spill reader open");
        r.seek(SeekFrom::Start(position))
            .map_err(|err| spill_io_err(format!("spill seek failed: {err}")))?;
        self.bytes_read = position;
        Ok(())
    }

    /// Where the next record starts.
    pub fn position(&self) -> u64 {
        self.bytes_read
    }

    /// Reads and CRC32-verifies the next framed record, returning `Ok(None)` at clean EOF.
    pub fn read_record(&mut self) -> Result<Option<Vec<u8>>, SqlError> {
        let remaining = self.file_len.saturating_sub(self.bytes_read);
        if remaining == 0 {
            return Ok(None);
        }
        let r = self.reader.as_mut().expect("spill reader open");
        let mut hdr = [0u8; 8];
        r.read_exact(&mut hdr)
            .map_err(|err| spill_io_err(format!("spill truncated header: {err}")))?;
        self.bytes_read = self.bytes_read.saturating_add(8);
        let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let expected_crc = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let rem_after_hdr = self.file_len.saturating_sub(self.bytes_read);
        if (len as u64) > rem_after_hdr {
            return Err(spill_io_err(format!(
                "corrupt spill frame length {len} exceeds remaining {rem_after_hdr} bytes"
            )));
        }
        // Guard against corrupt frame length inflating memory beyond configured spill budget.
        if (len as u64) > self.arena.budget.max_bytes.saturating_add(64) {
            return Err(spill_io_err(format!(
                "corrupt spill frame length {len} exceeds budget"
            )));
        }
        let mut payload = vec![0u8; len];
        r.read_exact(&mut payload)
            .map_err(|err| spill_io_err(format!("spill truncated payload: {err}")))?;
        self.bytes_read = self.bytes_read.saturating_add(len as u64);
        let actual_crc = crc32fast::hash(&payload);
        if actual_crc != expected_crc {
            return Err(spill_io_err(format!(
                "spill CRC32 mismatch (expected {expected_crc:#x}, got {actual_crc:#x})"
            )));
        }
        Ok(Some(payload))
    }

    pub fn read_row(&mut self) -> Result<Option<Vec<Value>>, SqlError> {
        let Some(payload) = self.read_record()? else {
            return Ok(None);
        };
        let mut pos = 0usize;
        let row = decode_spill_row(&payload, &mut pos)?;
        if pos != payload.len() {
            return Err(spill_io_err(
                "trailing bytes in spill row record".to_owned(),
            ));
        }
        Ok(Some(row))
    }

    pub fn read_row_pair(&mut self) -> Result<Option<RowKeyPair>, SqlError> {
        let Some(payload) = self.read_record()? else {
            return Ok(None);
        };
        let mut pos = 0usize;
        let row = decode_spill_row(&payload, &mut pos)?;
        let keys = decode_spill_row(&payload, &mut pos)?;
        if pos != payload.len() {
            return Err(spill_io_err(
                "trailing bytes in spill row-pair record".to_owned(),
            ));
        }
        Ok(Some((row, keys)))
    }
}

impl Drop for SpillReader<'_> {
    fn drop(&mut self) {
        if let Some(reader) = self.reader.take() {
            drop(reader);
        }
        if !self.removed {
            remove_run(self.arena, &self.path, self.bytes_charged);
        }
    }
}

// ============================================================================
// Self-describing Schema-free Row Codec (ALL 19 Value variants)
// ============================================================================

/// Encodes a row into `out` with explicit tags for all 19 `Value` variants
/// (preserving `Enum { idx, label }` and `Set { bits, label }`).
pub fn encode_spill_row(out: &mut Vec<u8>, row: &[Value]) -> Result<(), SqlError> {
    let col_cnt = u32::try_from(row.len())
        .map_err(|_| spill_io_err("spill row column count exceeds u32::MAX".to_owned()))?;
    out.extend_from_slice(&col_cnt.to_le_bytes());
    for v in row {
        match v {
            Value::Null => out.push(TV_NULL),
            Value::TinyInt(n) => {
                out.push(TV_TINYINT);
                out.push(*n as u8);
            }
            Value::SmallInt(n) => {
                out.push(TV_SMALLINT);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Value::Int(n) => {
                out.push(TV_INT);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Value::BigInt(n) => {
                out.push(TV_BIGINT);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Value::UInt(n) => {
                out.push(TV_UINT);
                out.extend_from_slice(&n.to_le_bytes());
            }
            Value::Float32(f) => {
                out.push(TV_FLOAT32);
                out.extend_from_slice(&normalize_f32(*f).to_bits().to_le_bytes());
            }
            Value::Float(f) => {
                out.push(TV_FLOAT);
                out.extend_from_slice(&normalize_f64(*f).to_bits().to_le_bytes());
            }
            Value::Decimal(d) => {
                let scale = d.scale();
                if scale > MAX_DECIMAL_VALUE_SCALE {
                    return Err(spill_io_err(format!(
                        "invalid decimal scale {scale} in spill row"
                    )));
                }
                match d.small() {
                    Some(n) => {
                        out.extend_from_slice(&[TV_DECIMAL, scale, d.shown_scale()]);
                        out.extend_from_slice(&n.to_le_bytes());
                    }
                    None => {
                        out.extend_from_slice(&[TV_LONG_DECIMAL, scale, d.shown_scale()]);
                        out.extend_from_slice(&d.to_wide_bytes());
                    }
                }
            }
            Value::Date(d) => {
                out.push(TV_DATE);
                out.extend_from_slice(&d.to_le_bytes());
            }
            Value::DateTime(us) => {
                out.push(TV_DATETIME);
                out.extend_from_slice(&us.to_le_bytes());
            }
            Value::Time(us) => {
                out.push(TV_TIME);
                out.extend_from_slice(&us.to_le_bytes());
            }
            Value::Year(y) => {
                out.push(TV_YEAR);
                out.extend_from_slice(&y.to_le_bytes());
            }
            Value::Bit { value, width } => {
                if !(1..=64).contains(width) {
                    return Err(spill_io_err(format!(
                        "invalid BIT width {width} in spill row"
                    )));
                }
                if *width < 64 && (*value >> *width) != 0 {
                    return Err(spill_io_err(format!(
                        "BIT value {value} exceeds width {width} in spill row"
                    )));
                }
                out.push(TV_BIT);
                out.push(*width);
                out.extend_from_slice(&value.to_le_bytes());
            }
            Value::Enum { idx, label } => {
                if label.len() > MAX_VALUE_BYTES {
                    return Err(spill_io_err(
                        "ENUM label exceeds MAX_VALUE_BYTES".to_owned(),
                    ));
                }
                out.push(TV_ENUM);
                out.extend_from_slice(&idx.to_le_bytes());
                out.extend_from_slice(&(label.len() as u32).to_le_bytes());
                out.extend_from_slice(label.as_bytes());
            }
            Value::Set { bits, label } => {
                if label.len() > MAX_VALUE_BYTES {
                    return Err(spill_io_err("SET label exceeds MAX_VALUE_BYTES".to_owned()));
                }
                out.push(TV_SET);
                out.extend_from_slice(&bits.to_le_bytes());
                out.extend_from_slice(&(label.len() as u32).to_le_bytes());
                out.extend_from_slice(label.as_bytes());
            }
            Value::Text(s) => {
                if s.len() > MAX_VALUE_BYTES {
                    return Err(spill_io_err(
                        "TEXT value exceeds MAX_VALUE_BYTES".to_owned(),
                    ));
                }
                out.push(TV_TEXT);
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            Value::Json(s) => {
                if s.len() > MAX_VALUE_BYTES {
                    return Err(spill_io_err(
                        "JSON value exceeds MAX_VALUE_BYTES".to_owned(),
                    ));
                }
                out.push(TV_JSON);
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            Value::Bytes(b) => {
                if b.len() > MAX_VALUE_BYTES {
                    return Err(spill_io_err(
                        "BYTES value exceeds MAX_VALUE_BYTES".to_owned(),
                    ));
                }
                out.push(TV_BYTES);
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
        }
    }
    Ok(())
}

fn s_read<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], SqlError> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| spill_io_err("spill payload offset overflow".to_owned()))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| spill_io_err("spill payload truncated".to_owned()))?;
    *pos = end;
    Ok(slice)
}

fn s_read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, SqlError> {
    let b = s_read(bytes, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn s_read_utf8(bytes: &[u8], pos: &mut usize) -> Result<String, SqlError> {
    let len = s_read_u32(bytes, pos)? as usize;
    if len > MAX_VALUE_BYTES {
        return Err(spill_io_err(format!(
            "spill string length {len} exceeds MAX_VALUE_BYTES"
        )));
    }
    let raw = s_read(bytes, pos, len)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|err| spill_io_err(format!("invalid UTF-8 in spill payload: {err}")))
}

/// Decodes a row encoded by [`encode_spill_row`], rejecting invalid tags, scales, widths,
/// UTF-8 sequences, and lengths exceeding `MAX_VALUE_BYTES` or remaining payload bytes.
pub fn decode_spill_row(bytes: &[u8], pos: &mut usize) -> Result<Vec<Value>, SqlError> {
    let col_cnt = s_read_u32(bytes, pos)? as usize;
    let remaining = bytes.len().saturating_sub(*pos);
    if col_cnt > remaining {
        return Err(spill_io_err(format!(
            "spill row column count {col_cnt} exceeds remaining {remaining} bytes"
        )));
    }
    let mut row = Vec::with_capacity(col_cnt.min(4096));
    for _ in 0..col_cnt {
        let tag = s_read(bytes, pos, 1)?[0];
        let val = match tag {
            TV_NULL => Value::Null,
            TV_TINYINT => Value::TinyInt(s_read(bytes, pos, 1)?[0] as i8),
            TV_SMALLINT => {
                let b = s_read(bytes, pos, 2)?;
                Value::SmallInt(i16::from_le_bytes([b[0], b[1]]))
            }
            TV_INT => Value::Int(s_read_u32(bytes, pos)? as i32),
            TV_BIGINT => {
                let b: [u8; 8] = s_read(bytes, pos, 8)?.try_into().expect("len 8");
                Value::BigInt(i64::from_le_bytes(b))
            }
            TV_UINT => {
                let b: [u8; 8] = s_read(bytes, pos, 8)?.try_into().expect("len 8");
                Value::UInt(u64::from_le_bytes(b))
            }
            TV_FLOAT32 => Value::Float32(normalize_f32(f32::from_bits(s_read_u32(bytes, pos)?))),
            TV_FLOAT => {
                let b: [u8; 8] = s_read(bytes, pos, 8)?.try_into().expect("len 8");
                Value::Float(normalize_f64(f64::from_le_bytes(b)))
            }
            TV_DECIMAL | TV_LONG_DECIMAL => {
                let scale = s_read(bytes, pos, 1)?[0];
                let shown = s_read(bytes, pos, 1)?[0];
                if scale > MAX_DECIMAL_VALUE_SCALE || shown > scale {
                    return Err(spill_io_err(format!(
                        "invalid decimal scale {scale} in spill payload"
                    )));
                }
                Value::Decimal(if tag == TV_DECIMAL {
                    let b: [u8; 16] = s_read(bytes, pos, 16)?.try_into().expect("len 16");
                    DecimalVal::with_shown(i128::from_le_bytes(b), scale, shown)
                } else {
                    let b = s_read(bytes, pos, WIDE_BYTES)?
                        .try_into()
                        .expect("its length");
                    DecimalVal::from_wide_bytes(b, scale, shown).ok_or_else(|| {
                        spill_io_err("invalid decimal in spill payload".to_owned())
                    })?
                })
            }
            TV_DATE => Value::Date(s_read_u32(bytes, pos)? as i32),
            TV_DATETIME => {
                let b: [u8; 8] = s_read(bytes, pos, 8)?.try_into().expect("len 8");
                Value::DateTime(i64::from_le_bytes(b))
            }
            TV_TIME => {
                let b: [u8; 8] = s_read(bytes, pos, 8)?.try_into().expect("len 8");
                Value::Time(i64::from_le_bytes(b))
            }
            TV_YEAR => {
                let b = s_read(bytes, pos, 2)?;
                Value::Year(u16::from_le_bytes([b[0], b[1]]))
            }
            TV_BIT => {
                let width = s_read(bytes, pos, 1)?[0];
                if !(1..=64).contains(&width) {
                    return Err(spill_io_err(format!(
                        "invalid BIT width {width} in spill payload"
                    )));
                }
                let b: [u8; 8] = s_read(bytes, pos, 8)?.try_into().expect("len 8");
                let value = u64::from_le_bytes(b);
                if width < 64 && (value >> width) != 0 {
                    return Err(spill_io_err(format!(
                        "BIT value {value} exceeds width {width} in spill payload"
                    )));
                }
                Value::Bit { value, width }
            }
            TV_ENUM => {
                let b = s_read(bytes, pos, 2)?;
                let idx = u16::from_le_bytes([b[0], b[1]]);
                let label = s_read_utf8(bytes, pos)?.into_boxed_str();
                Value::Enum { idx, label }
            }
            TV_SET => {
                let b: [u8; 8] = s_read(bytes, pos, 8)?.try_into().expect("len 8");
                let bits = u64::from_le_bytes(b);
                let label = s_read_utf8(bytes, pos)?.into_boxed_str();
                Value::Set { bits, label }
            }
            TV_TEXT => Value::Text(s_read_utf8(bytes, pos)?),
            TV_JSON => Value::Json(s_read_utf8(bytes, pos)?.into_boxed_str()),
            TV_BYTES => {
                let len = s_read_u32(bytes, pos)? as usize;
                if len > MAX_VALUE_BYTES {
                    return Err(spill_io_err(format!(
                        "spill bytes length {len} exceeds MAX_VALUE_BYTES"
                    )));
                }
                let raw = s_read(bytes, pos, len)?;
                Value::Bytes(raw.to_vec().into_boxed_slice())
            }
            other => {
                return Err(spill_io_err(format!(
                    "unknown value tag {other} in spill payload"
                )));
            }
        };
        row.push(val);
    }
    Ok(row)
}

// ============================================================================
// External Merge Sort (for `ORDER BY`, `UNION ORDER BY`, `GROUP BY`, `DISTINCT`)
// ============================================================================

/// Wrapper pairing an item with a comparator closure pointer-free via index into `ExternalSorter` merge.
struct MergeKey<'a, T, C: Fn(&T, &T) -> Ordering> {
    item: T,
    run_idx: usize,
    cmp: &'a C,
}

impl<T, C: Fn(&T, &T) -> Ordering> PartialEq for MergeKey<'_, T, C> {
    fn eq(&self, other: &Self) -> bool {
        (self.cmp)(&self.item, &other.item) == Ordering::Equal && self.run_idx == other.run_idx
    }
}

impl<T, C: Fn(&T, &T) -> Ordering> Eq for MergeKey<'_, T, C> {}

impl<T, C: Fn(&T, &T) -> Ordering> PartialOrd for MergeKey<'_, T, C> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<T, C: Fn(&T, &T) -> Ordering> Ord for MergeKey<'_, T, C> {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.cmp)(&self.item, &other.item).then_with(|| self.run_idx.cmp(&other.run_idx))
    }
}

/// External merge sorter operating on `(row, sort_keys)` pairs.
///
/// Keeps all items strictly in RAM when buffered bytes remain within `mem_limit_bytes`;
/// spills sorted CRC32-checksummed runs to `arena` otherwise and performs multi-pass
/// k-way min-heap merge (max fan-in 64).
pub struct ExternalPairSorter<'a, C> {
    arena: &'a SpillArena,
    mem_limit_bytes: usize,
    buf: Vec<(Vec<Value>, Vec<Value>)>,
    buf_bytes: usize,
    /// Closed run files (zero open OS FDs until merged `<= MAX_MERGE_FAN_IN` at a time).
    runs: Vec<SpillRunRef<'a>>,
    cmp: C,
}

impl<'a, C> ExternalPairSorter<'a, C>
where
    C: Fn(&(Vec<Value>, Vec<Value>), &(Vec<Value>, Vec<Value>)) -> Ordering,
{
    pub fn new(arena: &'a SpillArena, mem_limit_bytes: usize, cmp: C) -> Self {
        Self {
            arena,
            mem_limit_bytes: mem_limit_bytes.max(1),
            buf: Vec::new(),
            buf_bytes: 0,
            runs: Vec::new(),
            cmp,
        }
    }

    pub fn push(&mut self, row: Vec<Value>, keys: Vec<Value>) -> Result<(), SqlError> {
        self.push_with_cancel(row, keys, &mut || Ok(()))
    }

    pub fn push_with_cancel<F>(
        &mut self,
        row: Vec<Value>,
        keys: Vec<Value>,
        check_cancelled: &mut F,
    ) -> Result<(), SqlError>
    where
        F: FnMut() -> Result<(), SqlError>,
    {
        let sz = estimate_row_bytes(&row).saturating_add(estimate_row_bytes(&keys));
        if !self.buf.is_empty() && self.buf_bytes.saturating_add(sz) > self.mem_limit_bytes {
            self.flush_run(check_cancelled)?;
        }
        self.buf_bytes = self.buf_bytes.saturating_add(sz);
        self.buf.push((row, keys));
        Ok(())
    }

    pub fn has_spilled(&self) -> bool {
        !self.runs.is_empty()
    }

    fn flush_run<F>(&mut self, check_cancelled: &mut F) -> Result<(), SqlError>
    where
        F: FnMut() -> Result<(), SqlError>,
    {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.buf.sort_by(|a, b| (self.cmp)(a, b));
        let mut f = self.arena.create_file("sort")?;
        for (i, (row, keys)) in self.buf.drain(..).enumerate() {
            if (i & 0xFF) == 0 {
                check_cancelled()?;
            }
            f.write_row_pair(&row, &keys)?;
        }
        self.buf_bytes = 0;
        let run_ref = f.finish_closed()?;
        self.runs.push(run_ref);
        self.arena.budget.record_run();
        Ok(())
    }

    /// Merges up to `MAX_MERGE_FAN_IN` closed input runs into one closed output run.
    /// Peak disk usage transiently includes both remaining open input runs and the output run
    /// (headroom bounded by `SpillBudget::max_bytes`); each input run is dropped immediately on
    /// EOF to release both its file descriptor and budget charge early.
    fn merge_batch_to_run<F>(
        &self,
        batch_refs: Vec<SpillRunRef<'a>>,
        check_cancelled: &mut F,
    ) -> Result<SpillRunRef<'a>, SqlError>
    where
        F: FnMut() -> Result<(), SqlError>,
    {
        self.arena.budget.record_merge_pass();
        let mut batch: Vec<Option<SpillReader<'a>>> = Vec::with_capacity(batch_refs.len());
        for run_ref in batch_refs {
            batch.push(Some(run_ref.open()?));
        }
        let mut heap: BinaryHeap<Reverse<MergeKey<'_, RowKeyPair, C>>> =
            BinaryHeap::with_capacity(batch.len());
        for (run_idx, slot) in batch.iter_mut().enumerate() {
            if let Some(r) = slot.as_mut() {
                if let Some(pair) = r.read_row_pair()? {
                    heap.push(Reverse(MergeKey {
                        item: pair,
                        run_idx,
                        cmp: &self.cmp,
                    }));
                } else {
                    *slot = None;
                }
            }
        }
        let mut out = self.arena.create_file("merge")?;
        let mut emitted = 0usize;
        while let Some(Reverse(mk)) = heap.pop() {
            emitted = emitted.wrapping_add(1);
            if (emitted & 0xFF) == 0 {
                check_cancelled()?;
            }
            out.write_row_pair(&mk.item.0, &mk.item.1)?;
            if let Some(r) = batch[mk.run_idx].as_mut() {
                if let Some(next) = r.read_row_pair()? {
                    heap.push(Reverse(MergeKey {
                        item: next,
                        run_idx: mk.run_idx,
                        cmp: &self.cmp,
                    }));
                } else {
                    batch[mk.run_idx] = None;
                }
            }
        }
        drop(batch);
        let run_ref = out.finish_closed()?;
        self.arena.budget.record_run();
        Ok(run_ref)
    }

    /// Consumes the sorter, invoking `emit` for every `(row, keys)` pair in sorted order.
    /// Returns `Ok(true)` if disk spilling occurred, `Ok(false)` if completed purely in RAM.
    pub fn finish_streaming<E, F>(
        mut self,
        mut emit: E,
        mut check_cancelled: F,
    ) -> Result<bool, SqlError>
    where
        E: FnMut(Vec<Value>, Vec<Value>) -> Result<(), SqlError>,
        F: FnMut() -> Result<(), SqlError>,
    {
        if self.runs.is_empty() {
            self.buf.sort_by(|a, b| (self.cmp)(a, b));
            for (i, (row, keys)) in self.buf.into_iter().enumerate() {
                if (i & 0xFF) == 0 {
                    check_cancelled()?;
                }
                emit(row, keys)?;
            }
            return Ok(false);
        }
        if !self.buf.is_empty() {
            self.flush_run(&mut check_cancelled)?;
        }
        self.arena.budget.record_spill_op();

        // Heap ties use run position. Merge adjacent runs one level at a time
        // so earlier input always wins a tie, including an incomplete final batch.
        while self.runs.len() > MAX_MERGE_FAN_IN {
            let mut runs = std::mem::take(&mut self.runs).into_iter();
            while runs.len() > 1 {
                let batch = runs.by_ref().take(MAX_MERGE_FAN_IN).collect();
                let merged = self.merge_batch_to_run(batch, &mut check_cancelled)?;
                self.runs.push(merged);
            }
            self.runs.extend(runs);
        }

        self.arena.budget.record_merge_pass();
        let mut runs: Vec<Option<SpillReader<'a>>> = Vec::with_capacity(self.runs.len());
        for run_ref in self.runs.drain(..) {
            runs.push(Some(run_ref.open()?));
        }
        let mut heap: BinaryHeap<Reverse<MergeKey<'_, RowKeyPair, C>>> =
            BinaryHeap::with_capacity(runs.len());
        for (run_idx, slot) in runs.iter_mut().enumerate() {
            if let Some(r) = slot.as_mut() {
                if let Some(pair) = r.read_row_pair()? {
                    heap.push(Reverse(MergeKey {
                        item: pair,
                        run_idx,
                        cmp: &self.cmp,
                    }));
                } else {
                    *slot = None;
                }
            }
        }
        let mut emitted = 0usize;
        while let Some(Reverse(mk)) = heap.pop() {
            emitted = emitted.wrapping_add(1);
            if (emitted & 0xFF) == 0 {
                check_cancelled()?;
            }
            let run_idx = mk.run_idx;
            emit(mk.item.0, mk.item.1)?;
            if let Some(r) = runs[run_idx].as_mut() {
                if let Some(next) = r.read_row_pair()? {
                    heap.push(Reverse(MergeKey {
                        item: next,
                        run_idx,
                        cmp: &self.cmp,
                    }));
                } else {
                    runs[run_idx] = None;
                }
            }
        }
        Ok(true)
    }

    /// Consumes the sorter and collects up to `limit` sorted items (after skipping `offset`),
    /// returning `(rows, spilled)`.
    pub fn finish_collected<F>(
        self,
        offset: usize,
        limit: Option<usize>,
        check_cancelled: F,
    ) -> Result<(Vec<RowKeyPair>, bool), SqlError>
    where
        F: FnMut() -> Result<(), SqlError>,
    {
        let mut out = Vec::new();
        let mut skipped = 0usize;
        let max_keep = limit.unwrap_or(usize::MAX);
        let spilled = self.finish_streaming(
            |row, keys| {
                if skipped < offset {
                    skipped += 1;
                    return Ok(());
                }
                if out.len() < max_keep {
                    out.push((row, keys));
                }
                Ok(())
            },
            check_cancelled,
        )?;
        Ok((out, spilled))
    }
}

/// Spilled `GROUP BY` helper: sorts `(row, group_key_values)` runs and invokes `emit_group`
/// for each contiguous run of equal keys.
pub fn run_spilled_group_by<I, C, E, F>(
    arena: &SpillArena,
    mem_limit_bytes: usize,
    rows_and_keys: I,
    key_cmp: C,
    mut emit_group: E,
    mut check_cancelled: F,
) -> Result<bool, SqlError>
where
    I: IntoIterator<Item = Result<(Vec<Value>, Vec<Value>), SqlError>>,
    C: Fn(&[Value], &[Value]) -> Ordering,
    E: FnMut(Vec<Vec<Value>>) -> Result<(), SqlError>,
    F: FnMut() -> Result<(), SqlError>,
{
    let mut sorter = ExternalPairSorter::new(arena, mem_limit_bytes, |a, b| key_cmp(&a.1, &b.1));
    let mut count = 0usize;
    for entry in rows_and_keys {
        count = count.wrapping_add(1);
        if (count & 0xFF) == 0 {
            check_cancelled()?;
        }
        let (row, key) = entry?;
        sorter.push_with_cancel(row, key, &mut check_cancelled)?;
    }
    if sorter.has_spilled() {
        arena.budget.record_tmp_disk_table();
    }
    let mut cur_key: Option<Vec<Value>> = None;
    let mut cur_group: Vec<Vec<Value>> = Vec::new();
    let spilled = sorter.finish_streaming(
        |row, key| {
            let same = cur_key
                .as_deref()
                .is_some_and(|prev| key_cmp(prev, &key) == Ordering::Equal);
            if !same {
                if let Some(_prev) = cur_key.take() {
                    let grp = std::mem::take(&mut cur_group);
                    emit_group(grp)?;
                }
                cur_key = Some(key);
            }
            cur_group.push(row);
            Ok(())
        },
        check_cancelled,
    )?;
    if cur_key.is_some() {
        emit_group(cur_group)?;
    }
    Ok(spilled)
}

/// Spilled `DISTINCT` helper: deduplicates `(row, key_values)` via external merge sort
/// without holding the full deduplicated set in RAM.
pub fn run_spilled_distinct<C, F>(
    arena: &SpillArena,
    mem_limit_bytes: usize,
    rows: Vec<Vec<Value>>,
    key_cmp: C,
    mut check_cancelled: F,
) -> Result<(Vec<Vec<Value>>, bool), SqlError>
where
    C: Fn(&[Value], &[Value]) -> Ordering,
    F: FnMut() -> Result<(), SqlError>,
{
    // Pass row as both payload and key slot avoided by storing empty keys and comparing `.0`.
    let mut sorter = ExternalPairSorter::new(arena, mem_limit_bytes, |a, b| key_cmp(&a.0, &b.0));
    for (idx, row) in rows.into_iter().enumerate() {
        if (idx & 0xFF) == 0 {
            check_cancelled()?;
        }
        sorter.push_with_cancel(row, Vec::new(), &mut check_cancelled)?;
    }
    if sorter.has_spilled() {
        arena.budget.record_tmp_disk_table();
    }
    let mut unique = Vec::new();
    let mut prev_row: Option<Vec<Value>> = None;
    let spilled = sorter.finish_streaming(
        |row, _| {
            let dup = prev_row
                .as_deref()
                .is_some_and(|p| key_cmp(p, &row) == Ordering::Equal);
            if !dup {
                prev_row = Some(row.clone());
                unique.push(row);
            }
            Ok(())
        },
        check_cancelled,
    )?;
    Ok((unique, spilled))
}

// ============================================================================
// Grace Partitioned Hash Join Helper
// ============================================================================

/// Deterministic 64-bit hash for a canonical [`HashJoinKey`] salted by recursion `depth`.
pub fn hash_join_key_u64(key: &HashJoinKey, depth: usize) -> u64 {
    let mut h: u64 =
        0xcbf2_9ce4_8422_2325u64 ^ ((depth as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut mix_bytes = |bs: &[u8]| {
        for &b in bs {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
    };
    let mut mix_part = |part: &HashJoinKeyPart| match part {
        HashJoinKeyPart::Int(v) => {
            mix_bytes(&[1]);
            mix_bytes(&v.to_le_bytes());
        }
        HashJoinKeyPart::Decimal(number) => {
            mix_bytes(&[2, number.scale()]);
            mix_bytes(&number.to_wide_bytes());
        }
        HashJoinKeyPart::Float(bits) => {
            mix_bytes(&[3]);
            mix_bytes(&bits.to_le_bytes());
        }
        HashJoinKeyPart::Text(sk) => {
            mix_bytes(&[4]);
            mix_bytes(&(sk.len() as u64).to_le_bytes());
            mix_bytes(sk);
        }
        HashJoinKeyPart::Bytes(b) => {
            mix_bytes(&[5]);
            mix_bytes(&(b.len() as u64).to_le_bytes());
            mix_bytes(b);
        }
        HashJoinKeyPart::Temporal(us) => {
            mix_bytes(&[6]);
            mix_bytes(&us.to_le_bytes());
        }
        HashJoinKeyPart::Time(us) => {
            mix_bytes(&[7]);
            mix_bytes(&us.to_le_bytes());
        }
    };
    match key {
        HashJoinKey::Single(p) => mix_part(p),
        HashJoinKey::Composite(ps) => {
            for p in ps {
                mix_part(p);
            }
        }
    }
    // SplitMix64 finalizer for strong bit avalanche across partitions.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    h
}

/// One level of Grace hash partitioning: the build rows are written first, then probe rows
/// one at a time, both split by key hash into `DEFAULT_GRACE_PARTITIONS` spill files.
pub struct GracePartitions<'a> {
    arena: &'a SpillArena,
    depth: usize,
    build: Vec<Option<SpillRunRef<'a>>>,
    build_bytes: Vec<usize>,
    multi_hash: Vec<bool>,
    probe: Vec<Option<SpillFile<'a>>>,
    next: usize,
}

/// A build partition loaded back into memory, with the probe rows that hash to it.
pub struct GracePartition<'a> {
    pub build_rows: Vec<Vec<Value>>,
    /// `None` when no probe row hashed to this partition.
    pub probe: Option<SpillReader<'a>>,
    /// The build side is over the memory budget and another level can split it.
    pub can_split: bool,
}

impl<'a> GracePartitions<'a> {
    /// Partitions `build_rows`. Rows without a key go to `no_key`.
    pub fn new(
        arena: &'a SpillArena,
        build_rows: impl IntoIterator<Item = Vec<Value>>,
        depth: usize,
        build_key: &dyn Fn(&[Value]) -> Option<HashJoinKey>,
        no_key: &mut dyn FnMut(Vec<Value>) -> Result<(), SqlError>,
        check_cancelled: &mut dyn FnMut() -> Result<(), SqlError>,
    ) -> Result<Self, SqlError> {
        if depth == 0 {
            arena.budget.record_tmp_disk_table();
            arena.budget.record_spill_op();
        }
        let k = DEFAULT_GRACE_PARTITIONS;
        let mut parts: Vec<Option<SpillFile<'a>>> = (0..k).map(|_| None).collect();
        let mut build_bytes = vec![0usize; k];
        let mut hashes: Vec<Option<u64>> = vec![None; k];
        let mut multi_hash = vec![false; k];

        for (idx, row) in build_rows.into_iter().enumerate() {
            if (idx & 0xFF) == 0 {
                check_cancelled()?;
            }
            if let Some(key) = build_key(&row) {
                let h = hash_join_key_u64(&key, depth);
                let p = (h as usize) % k;
                if parts[p].is_none() {
                    parts[p] = Some(arena.create_file("ghj_b")?);
                    arena.budget.record_run();
                }
                if let Some(prev_h) = hashes[p] {
                    if prev_h != h {
                        multi_hash[p] = true;
                    }
                } else {
                    hashes[p] = Some(h);
                }
                build_bytes[p] = build_bytes[p].saturating_add(estimate_row_bytes(&row));
                parts[p].as_mut().expect("created").write_row(&row)?;
            } else {
                no_key(row)?;
            }
        }

        // Close all build partition writers immediately before opening probe writers or
        // recursing, keeping peak open FDs strictly `<= DEFAULT_GRACE_PARTITIONS` per level.
        let mut build = Vec::with_capacity(k);
        for bf in parts {
            build.push(match bf {
                Some(f) => Some(f.finish_closed()?),
                None => None,
            });
        }
        Ok(Self {
            arena,
            depth,
            build,
            build_bytes,
            multi_hash,
            probe: (0..k).map(|_| None).collect(),
            next: 0,
        })
    }

    /// Stores one probe row. Returns `false` when no build row can match it (no key, or an
    /// empty build partition); the row is then not stored.
    pub fn push_probe(
        &mut self,
        row: &[Value],
        key: Option<HashJoinKey>,
    ) -> Result<bool, SqlError> {
        let Some(key) = key else {
            return Ok(false);
        };
        let p = (hash_join_key_u64(&key, self.depth) as usize) % DEFAULT_GRACE_PARTITIONS;
        if self.build[p].is_none() {
            return Ok(false);
        }
        if self.probe[p].is_none() {
            self.probe[p] = Some(self.arena.create_file("ghj_p")?);
        }
        self.probe[p].as_mut().expect("created").write_row(row)?;
        Ok(true)
    }

    /// Loads the next non-empty build partition. Call after the last `push_probe`.
    pub fn next_partition(
        &mut self,
        mem_budget_bytes: usize,
        check_cancelled: &mut dyn FnMut() -> Result<(), SqlError>,
    ) -> Result<Option<GracePartition<'a>>, SqlError> {
        while self.next < DEFAULT_GRACE_PARTITIONS {
            let p = self.next;
            self.next += 1;
            check_cancelled()?;
            let probe_file = self.probe[p].take();
            let Some(b_ref) = self.build[p].take() else {
                continue;
            };
            let probe_ref = match probe_file {
                Some(f) => Some(f.finish_closed()?),
                None => None,
            };
            let build_disk_bytes = b_ref.bytes_charged();
            let can_split = self.build_bytes[p] > mem_budget_bytes
                && self.multi_hash[p]
                && self.depth < MAX_GRACE_DEPTH;
            // Check on-disk partition byte cap before loading the build rows into RAM.
            // Single-hash skewed partitions cannot split further by re-hashing; allow them to
            // proceed when their actual encoded size fits within `arena.budget.max_bytes()`.
            if !can_split && build_disk_bytes > self.arena.budget.max_bytes() {
                return Err(out_of_sort_memory(format!(
                    "Out of sort memory; skewed Grace hash partition ({build_disk_bytes} bytes) exceeds spill budget ({} bytes)",
                    self.arena.budget.max_bytes()
                )));
            }
            let mut br = b_ref.open()?;
            let mut build_rows = Vec::new();
            while let Some(r) = br.read_row()? {
                if (build_rows.len() & 0xFF) == 0 {
                    check_cancelled()?;
                }
                build_rows.push(r);
            }
            drop(br);
            let probe = match probe_ref {
                Some(r) => Some(r.open()?),
                None => None,
            };
            return Ok(Some(GracePartition {
                build_rows,
                probe,
                can_split,
            }));
        }
        Ok(None)
    }
}

/// Partitioned Grace hash join driver.
///
/// Splits `build_rows` and `probe_rows` with [`GracePartitions`], preserving `NULL`/unmatched
/// rows so `INNER`, `LEFT`, `LEFT ANTI`, and `RIGHT` semantics match in-memory execution
/// exactly. Re-partitions recursively up to `MAX_GRACE_DEPTH` when a build partition exceeds
/// `mem_budget_bytes`.
#[allow(clippy::too_many_arguments)]
pub fn run_grace_hash_join<KB, KP, JP, UP, UB, FC>(
    arena: &SpillArena,
    mem_budget_bytes: usize,
    build_rows: Vec<Vec<Value>>,
    probe_rows: Vec<Vec<Value>>,
    keep_unmatched_probe: bool,
    keep_unmatched_build: bool,
    depth: usize,
    build_key: &KB,
    probe_key: &KP,
    join_partition: &mut JP,
    emit_unmatched_probe: &mut UP,
    emit_unmatched_build: &mut UB,
    check_cancelled: &mut FC,
) -> Result<(), SqlError>
where
    KB: Fn(&[Value]) -> Option<HashJoinKey>,
    KP: Fn(&[Value]) -> Option<HashJoinKey>,
    JP: FnMut(Vec<Vec<Value>>, Vec<Vec<Value>>) -> Result<(), SqlError>,
    UP: FnMut(Vec<Value>) -> Result<(), SqlError>,
    UB: FnMut(Vec<Value>) -> Result<(), SqlError>,
    FC: FnMut() -> Result<(), SqlError>,
{
    let mut parts = GracePartitions::new(
        arena,
        build_rows,
        depth,
        build_key,
        &mut |row| {
            if keep_unmatched_build {
                emit_unmatched_build(row)?;
            }
            Ok(())
        },
        check_cancelled,
    )?;
    for (idx, row) in probe_rows.into_iter().enumerate() {
        if (idx & 0xFF) == 0 {
            check_cancelled()?;
        }
        if !parts.push_probe(&row, probe_key(&row))? && keep_unmatched_probe {
            emit_unmatched_probe(row)?;
        }
    }
    while let Some(part) = parts.next_partition(mem_budget_bytes, check_cancelled)? {
        let Some(mut reader) = part.probe else {
            if keep_unmatched_build {
                for (i, r) in part.build_rows.into_iter().enumerate() {
                    if (i & 0xFF) == 0 {
                        check_cancelled()?;
                    }
                    emit_unmatched_build(r)?;
                }
            }
            continue;
        };
        let mut p_rows = Vec::new();
        while let Some(r) = reader.read_row()? {
            if (p_rows.len() & 0xFF) == 0 {
                check_cancelled()?;
            }
            p_rows.push(r);
        }
        drop(reader);

        if part.can_split {
            run_grace_hash_join(
                arena,
                mem_budget_bytes,
                part.build_rows,
                p_rows,
                keep_unmatched_probe,
                keep_unmatched_build,
                depth + 1,
                build_key,
                probe_key,
                join_partition,
                emit_unmatched_probe,
                emit_unmatched_build,
                check_cancelled,
            )?;
        } else {
            join_partition(part.build_rows, p_rows)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_in_use_is_not_taken_for_an_abandoned_one() {
        let arena = SpillArena::new(1 << 20);
        let dir = arena.ensure_dir().unwrap().to_path_buf();
        let owner = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join(OWNER_LOCK_FILE))
            .unwrap();
        assert!(owner.try_lock().is_err(), "the arena holds the lock");
        drop(owner);
        drop(arena);
        assert!(!dir.exists(), "dropping the arena removes its directory");
    }

    #[test]
    fn spill_codec_round_trips_all_value_variants() {
        let row = vec![
            Value::Null,
            Value::TinyInt(-12),
            Value::SmallInt(3000),
            Value::Int(-100),
            Value::BigInt(i64::MIN),
            Value::UInt(u64::MAX),
            Value::Float32(3.25),
            Value::Float(-0.0),
            Value::Decimal(DecimalVal::new(-123456, 3)),
            Value::Decimal(DecimalVal::most(65, 30, true)),
            Value::Date(19500),
            Value::DateTime(1_700_000_000_000_123),
            Value::Time(-3_600_000_000),
            Value::Year(2025),
            Value::Bit {
                value: 11,
                width: 5,
            },
            Value::Enum {
                idx: 2,
                label: "medium".into(),
            },
            Value::Set {
                bits: 5,
                label: "a,c".into(),
            },
            Value::Text("héllo world".to_owned()),
            Value::Json("{\"ok\":true}".into()),
            Value::Bytes(vec![0, 1, 255, 42].into_boxed_slice()),
        ];

        let mut buf = Vec::new();
        encode_spill_row(&mut buf, &row).unwrap();
        let mut pos = 0;
        let decoded = decode_spill_row(&buf, &mut pos).unwrap();
        assert_eq!(pos, buf.len());
        assert_eq!(decoded.len(), 20);
        assert_eq!(decoded, row);
        // Verify Enum/Set labels preserved explicitly!
        assert!(
            matches!(&decoded[15], Value::Enum { idx: 2, label } if label.as_ref() == "medium")
        );
        assert!(matches!(&decoded[16], Value::Set { bits: 5, label } if label.as_ref() == "a,c"));
    }

    #[test]
    fn external_sorter_spills_merges_and_cleans_up_temp_dir() {
        let dir_path;
        {
            let arena = SpillArena::new(4 * 1024 * 1024);
            let mut sorter = ExternalPairSorter::new(&arena, 2048, |a, b| a.1[0].cmp(&b.1[0]));
            for i in (0..500).rev() {
                sorter
                    .push(
                        vec![Value::Int(i), Value::Text(format!("row_{i:04}"))],
                        vec![Value::Int(i)],
                    )
                    .unwrap();
            }
            assert!(sorter.has_spilled());
            let (out, spilled) = sorter.finish_collected(0, None, || Ok(())).unwrap();
            assert!(spilled);
            assert_eq!(out.len(), 500);
            for (idx, (row, _)) in out.iter().enumerate() {
                assert_eq!(row[0], Value::Int(idx as i32));
            }
            assert!(arena.budget().merge_passes() > 0);
            assert!(arena.budget().total_written_bytes() > 0);
            dir_path = arena.temp_dir_path().unwrap().to_path_buf();
            assert!(dir_path.exists());
        }
        assert!(
            !dir_path.exists(),
            "spill temp dir must be cleaned up on drop"
        );
    }

    #[test]
    fn sweep_removes_only_abandoned_spill_dirs() {
        let base = std::env::temp_dir().join(format!("rustsql_sweep_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let make = |name: &str| {
            let p = base.join(name);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("sort_1.run"), b"rows").unwrap();
            p
        };
        let abandoned = make("rustsql_spill_1_1_aa");
        fs::write(abandoned.join(OWNER_LOCK_FILE), b"").unwrap();
        let live = make("rustsql_spill_2_1_bb");
        let owner = lock_owner_file(&live).unwrap();
        let unmarked = make("rustsql_spill_3_1_cc");
        let unrelated = make("other");
        fs::write(unrelated.join(OWNER_LOCK_FILE), b"").unwrap();

        assert_eq!(remove_abandoned_spill_dirs(&base), 1);
        assert!(!abandoned.exists());
        assert!(live.join("sort_1.run").exists() && unmarked.exists() && unrelated.exists());
        drop(owner);
        assert_eq!(remove_abandoned_spill_dirs(&base), 1);
        assert!(!live.exists(), "abandoned once its owner is gone");
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn spill_budget_breach_fails_cleanly_and_cleans_up() {
        let dir_path;
        {
            let arena = SpillArena::new(256);
            let mut f = arena.create_file("tiny").unwrap();
            let err = f.write_row(&[Value::Text("x".repeat(512))]).unwrap_err();
            assert_eq!(err.errno, 1038);
            assert_eq!(err.sqlstate, "HY001");
            dir_path = arena.temp_dir_path().unwrap().to_path_buf();
            drop(f);
        }
        assert!(!dir_path.exists());
    }

    #[test]
    fn spill_rejects_whole_frame_loss_and_keeps_equal_keys_stable_across_passes() {
        let arena = SpillArena::new(1024 * 1024);
        for after_open in [false, true] {
            let mut writer = arena.create_file("truncate").unwrap();
            writer.write_record(b"abc").unwrap();
            let run = writer.finish_closed().unwrap();
            let path = run.path().to_path_buf();
            if after_open {
                let mut reader = run.open().unwrap();
                fs::write(path, []).unwrap();
                assert_eq!(reader.read_record().unwrap_err().errno, 1030);
            } else {
                fs::write(path, []).unwrap();
                assert!(run.open().is_err());
            }
        }
        let mut sorter = ExternalPairSorter::new(&arena, 1, |_, _| Ordering::Equal);
        for i in 0..=MAX_MERGE_FAN_IN {
            sorter.push(vec![Value::Int(i as i32)], Vec::new()).unwrap();
        }
        let (rows, spilled) = sorter.finish_collected(0, None, || Ok(())).unwrap();
        assert!(spilled);
        assert_eq!(rows.len(), MAX_MERGE_FAN_IN + 1);
        for (i, (row, _)) in rows.iter().enumerate() {
            assert_eq!(row[0], Value::Int(i as i32));
        }
        assert_eq!(arena.budget().live_bytes(), 0);
    }

    #[test]
    fn external_sorter_handles_320_runs_multi_pass_without_emfile() {
        let dir_path;
        {
            let arena = SpillArena::new(32 * 1024 * 1024);
            // Tiny memory limit forces >300 flushed runs, exercising multi-pass <=64 fan-in merge.
            let mut sorter = ExternalPairSorter::new(&arena, 1, |a, b| a.1[0].cmp(&b.1[0]));
            let n = 320i32;
            for i in (0..n).rev() {
                sorter
                    .push(
                        vec![Value::Int(i), Value::Text(format!("v{i:04}"))],
                        vec![Value::Int(i)],
                    )
                    .unwrap();
            }
            assert!(
                sorter.runs.len() >= 300,
                "expected >=300 runs, got {}",
                sorter.runs.len()
            );
            let (out, spilled) = sorter.finish_collected(0, None, || Ok(())).unwrap();
            assert!(spilled);
            assert_eq!(out.len(), n as usize);
            for (idx, (row, _)) in out.iter().enumerate() {
                assert_eq!(row[0], Value::Int(idx as i32));
            }
            assert!(arena.budget().merge_passes() >= 2);
            assert_eq!(arena.budget().live_bytes(), 0);
            dir_path = arena.temp_dir_path().unwrap().to_path_buf();
        }
        assert!(!dir_path.exists());
    }

    #[test]
    fn spill_run_ref_open_error_releases_budget_and_cleans_file() {
        let arena = SpillArena::new(64 * 1024);
        let mut f = arena.create_file("errclean").unwrap();
        f.write_row(&[Value::Text("abc".repeat(20))]).unwrap();
        let charged = f.bytes_written;
        assert_eq!(arena.budget().live_bytes(), charged);
        let run_ref = f.finish_closed().unwrap();
        let path = run_ref.path().to_path_buf();
        assert!(path.exists());
        // Simulate external unlink before reopen so `File::open` fails.
        fs::remove_file(&path).unwrap();
        let err = run_ref.open();
        assert!(err.is_err());
        assert_eq!(
            arena.budget().live_bytes(),
            0,
            "SpillBudget::live_bytes must be released on reopen failure"
        );
    }

    #[test]
    fn spill_codec_reader_and_prefix_reject_corruption_and_traversal() {
        let arena = SpillArena::new(64 * 1024);

        // Prefix traversal / separators rejected.
        for bad_prefix in ["", "../escape", "a/b", "a\\b", "x..y"] {
            assert!(
                arena.create_file(bad_prefix).is_err(),
                "expected reject for prefix {bad_prefix:?}"
            );
        }

        // Invalid Bit / Decimal rejected in encode_spill_row.
        let mut buf = Vec::new();
        assert!(encode_spill_row(&mut buf, &[Value::Bit { value: 1, width: 0 }]).is_err());
        buf.clear();
        assert!(
            encode_spill_row(
                &mut buf,
                &[Value::Bit {
                    value: 1,
                    width: 65
                }]
            )
            .is_err()
        );
        buf.clear();
        assert!(
            encode_spill_row(
                &mut buf,
                &[Value::Bit {
                    value: 16,
                    width: 4
                }]
            )
            .is_err()
        );
        buf.clear();
        assert!(
            encode_spill_row(
                &mut buf,
                &[Value::Decimal(DecimalVal::new(
                    1,
                    MAX_DECIMAL_VALUE_SCALE + 1
                ))]
            )
            .is_err()
        );

        // Corrupt decode_spill_row inputs.
        let bad_tag = [1, 0, 0, 0, 99];
        assert!(decode_spill_row(&bad_tag, &mut 0).is_err());
        let bad_scale = [
            1,
            0,
            0,
            0,
            TV_DECIMAL,
            MAX_DECIMAL_VALUE_SCALE + 1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        assert!(decode_spill_row(&bad_scale, &mut 0).is_err());
        let bad_bit_w = [1, 0, 0, 0, TV_BIT, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(decode_spill_row(&bad_bit_w, &mut 0).is_err());
        let bad_bit_hi = [1, 0, 0, 0, TV_BIT, 4, 16, 0, 0, 0, 0, 0, 0, 0];
        assert!(decode_spill_row(&bad_bit_hi, &mut 0).is_err());
        let bad_utf8 = [1, 0, 0, 0, TV_TEXT, 2, 0, 0, 0, 0xFF, 0xFE];
        assert!(decode_spill_row(&bad_utf8, &mut 0).is_err());

        // Oversized header length rejected before allocating.
        let f_over = arena.create_file("overhdr").unwrap();
        let over_path = f_over.path.clone();
        drop(f_over);
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&1_000_000u32.to_le_bytes());
        hdr.extend_from_slice(&0u32.to_le_bytes());
        hdr.extend_from_slice(&[1, 2]);
        fs::write(&over_path, &hdr).unwrap();
        arena.budget.reserve(hdr.len() as u64).unwrap();
        let rr = SpillRunRef {
            path: over_path,
            bytes_charged: hdr.len() as u64,
            removed: false,
            arena: &arena,
        };
        let mut reader = rr.open().unwrap();
        let err = reader.read_record().unwrap_err();
        assert!(
            err.message.contains("exceeds remaining"),
            "unexpected err: {}",
            err.message
        );
        drop(reader);

        // Bad CRC32 rejected.
        let mut f_crc = arena.create_file("badcrc").unwrap();
        f_crc.write_record(b"hello").unwrap();
        let crc_ref = f_crc.finish_closed().unwrap();
        let mut raw = fs::read(crc_ref.path()).unwrap();
        raw[10] ^= 0xFF;
        fs::write(crc_ref.path(), &raw).unwrap();
        let mut crc_reader = crc_ref.open().unwrap();
        assert!(
            crc_reader
                .read_record()
                .unwrap_err()
                .message
                .contains("CRC32")
        );
        drop(crc_reader);

        // Truncated header & truncated payload rejected.
        let f_tr = arena.create_file("trunc").unwrap();
        let tr_path = f_tr.path.clone();
        drop(f_tr);
        fs::write(&tr_path, [1, 2, 3]).unwrap();
        arena.budget.reserve(3).unwrap();
        let mut tr_reader = SpillRunRef {
            path: tr_path,
            bytes_charged: 3,
            removed: false,
            arena: &arena,
        }
        .open()
        .unwrap();
        assert!(tr_reader.read_record().is_err());
        drop(tr_reader);

        assert_eq!(arena.budget().live_bytes(), 0);
    }

    #[test]
    fn grace_hash_join_single_hash_skew_and_group_by_error_abort() {
        let arena = SpillArena::new(1024 * 1024);
        let build: Vec<Vec<Value>> = (0..120)
            .map(|i| vec![Value::Int(7), Value::Int(i)])
            .collect();
        let probe: Vec<Vec<Value>> = (0..10)
            .map(|i| vec![Value::Int(7), Value::Int(i)])
            .collect();
        let mut matched = 0usize;
        run_grace_hash_join(
            &arena,
            64,
            build,
            probe,
            false,
            false,
            0,
            &|r| {
                Some(HashJoinKey::Single(HashJoinKeyPart::Int(match r[0] {
                    Value::Int(v) => v as i128,
                    _ => 0,
                })))
            },
            &|r| {
                Some(HashJoinKey::Single(HashJoinKeyPart::Int(match r[0] {
                    Value::Int(v) => v as i128,
                    _ => 0,
                })))
            },
            &mut |b, p| {
                matched += b.len() * p.len();
                Ok(())
            },
            &mut |_| Ok(()),
            &mut |_| Ok(()),
            &mut || Ok(()),
        )
        .unwrap();
        assert_eq!(matched, 1200);
        assert_eq!(arena.budget().live_bytes(), 0);

        // Callback error in run_spilled_group_by must abort immediately (not emit subsequent groups).
        let mut calls = 0usize;
        let err = run_spilled_group_by(
            &arena,
            64,
            (0..50).map(|i| Ok((vec![Value::Int(i)], vec![Value::Int(i)]))),
            |a, b| a[0].cmp(&b[0]),
            |_grp| {
                calls += 1;
                Err(SqlError::new(
                    ErrorCategory::TypeError,
                    1242,
                    "21000",
                    "boom".to_owned(),
                    None,
                ))
            },
            || Ok(()),
        )
        .unwrap_err();
        assert_eq!(err.errno, 1242);
        assert_eq!(calls, 1, "emit_group error must abort immediately");
        assert_eq!(arena.budget().live_bytes(), 0);
    }
}
