use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::storage::format::{PAGE_SIZE, StorageError, Superblock, verify_page};
use crate::storage::pager::PageStore;

/// WAL file name inside a RustSQL data directory.
pub const WAL_FILE_NAME: &str = "rustsql.wal";

/// Fixed 8-byte WAL file header magic (`RSQLWAL1`).
pub const WAL_MAGIC: [u8; 8] = *b"RSQLWAL1";

/// Current binary WAL format version.
pub const WAL_VERSION: u32 = 1;

/// Fixed byte size of the WAL file header (`0..32`).
pub const WAL_HEADER_SIZE: usize = 32;

/// 4-byte little-endian frame magic (`"WALF"`).
pub const WAL_FRAME_MAGIC: u32 = 0x5741_4C46;

/// Fixed 32-byte header at the start of every WAL frame.
pub const WAL_FRAME_HEADER_SIZE: usize = 32;

/// Fixed 4-byte trailing CRC32 at the end of every WAL frame.
pub const WAL_FRAME_TRAILER_SIZE: usize = 4;

/// Total non-payload overhead per WAL frame (`32 + 4 = 36 bytes`).
pub const WAL_FRAME_OVERHEAD: usize = WAL_FRAME_HEADER_SIZE + WAL_FRAME_TRAILER_SIZE;

/// Discriminant byte for compact page-delta WAL frames (backwards-compatible with `RSQLWAL1` v1).
pub const WAL_KIND_PAGE_DELTA: u8 = 5;

/// Maximum accepted `PageDelta` payload length (prevents OOM on corrupt frame headers).
pub const MAX_PAGE_DELTA_PAYLOAD_LEN: usize = PAGE_SIZE * 2;

/// Unchanged-byte gap threshold bridged inside `encode_page_delta` to avoid 4-byte run headers.
const DELTA_COALESCE_GAP: usize = 4;

/// Discriminant stored at byte 20 of every WAL frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WalFrameKind {
    FpiPage = 1,
    Commit = 2,
    Rollback = 3,
    Checkpoint = 4,
    PageDelta = WAL_KIND_PAGE_DELTA,
}

impl WalFrameKind {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FpiPage),
            2 => Some(Self::Commit),
            3 => Some(Self::Rollback),
            4 => Some(Self::Checkpoint),
            WAL_KIND_PAGE_DELTA => Some(Self::PageDelta),
            _ => None,
        }
    }

    pub const fn expected_payload_len(self) -> Option<usize> {
        match self {
            Self::FpiPage => Some(PAGE_SIZE),
            Self::Commit | Self::Rollback => Some(0),
            Self::Checkpoint => Some(8),
            Self::PageDelta => None,
        }
    }

    pub const fn is_valid_payload_len(self, len: usize) -> bool {
        match self.expected_payload_len() {
            Some(expected) => len == expected,
            None => len >= 2 && len <= MAX_PAGE_DELTA_PAYLOAD_LEN,
        }
    }
}

/// Encodes contiguous byte differences from `prev` to `next` as:
/// `[run_count: u16 LE]` followed by `run_count` entries of `[offset: u16 LE, len: u16 LE, bytes[len]]`.
///
/// Adjacent differing runs separated by `<= 4` unchanged bytes are coalesced into a single run to
/// avoid paying an extra 4-byte run header.
pub fn encode_page_delta(prev: &[u8; PAGE_SIZE], next: &[u8; PAGE_SIZE]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&0u16.to_le_bytes()); // placeholder for run_count
    let mut run_count: u16 = 0;

    let mut i = 0usize;
    while i < PAGE_SIZE {
        // Fast-skip identical 64-byte and 8-byte blocks across unchanged page regions.
        while i + 64 <= PAGE_SIZE && prev[i..i + 64] == next[i..i + 64] {
            i += 64;
        }
        while i + 8 <= PAGE_SIZE && prev[i..i + 8] == next[i..i + 8] {
            i += 8;
        }
        while i < PAGE_SIZE && prev[i] == next[i] {
            i += 1;
        }
        if i >= PAGE_SIZE {
            break;
        }

        let run_start = i;
        let mut run_end = i + 1;
        i += 1;

        // Extend run, coalescing unchanged gaps of <= DELTA_COALESCE_GAP (4) bytes.
        while i < PAGE_SIZE {
            if prev[i] != next[i] {
                run_end = i + 1;
                i += 1;
            } else {
                let gap_start = i;
                while i < PAGE_SIZE && prev[i] == next[i] && (i - gap_start) <= DELTA_COALESCE_GAP {
                    i += 1;
                }
                if i < PAGE_SIZE && prev[i] != next[i] && (i - gap_start) <= DELTA_COALESCE_GAP {
                    run_end = i + 1;
                    i += 1;
                } else {
                    break;
                }
            }
        }

        let run_len = run_end - run_start;
        out.extend_from_slice(&(run_start as u16).to_le_bytes());
        out.extend_from_slice(&(run_len as u16).to_le_bytes());
        out.extend_from_slice(&next[run_start..run_end]);
        run_count += 1;
    }

    out[0..2].copy_from_slice(&run_count.to_le_bytes());
    out
}

/// Applies a compact byte-run `PageDelta` payload onto `base` in place, bounds-checking every run
/// against `PAGE_SIZE`, and verifies the resulting page's `page_id` and CRC32 checksum.
pub fn apply_page_delta(
    base: &mut [u8; PAGE_SIZE],
    payload: &[u8],
    page_id: u32,
) -> Result<(), StorageError> {
    if payload.len() < 2 {
        return Err(StorageError::CorruptWal(format!(
            "PageDelta payload for page {page_id} truncated ({} bytes)",
            payload.len()
        )));
    }
    let run_count = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let mut pos = 2usize;

    for run_idx in 0..run_count {
        let hdr_end = pos.checked_add(4).ok_or_else(|| {
            StorageError::CorruptWal(format!(
                "PageDelta header offset overflow for page {page_id} at run {run_idx}"
            ))
        })?;
        if hdr_end > payload.len() {
            return Err(StorageError::CorruptWal(format!(
                "PageDelta truncated in run {run_idx} header for page {page_id}"
            )));
        }
        let offset = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
        let len = u16::from_le_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos = hdr_end;

        let data_end = pos.checked_add(len).ok_or_else(|| {
            StorageError::CorruptWal(format!(
                "PageDelta data offset overflow for page {page_id} at run {run_idx}"
            ))
        })?;
        if data_end > payload.len() {
            return Err(StorageError::CorruptWal(format!(
                "PageDelta truncated in run {run_idx} bytes (need {len}) for page {page_id}"
            )));
        }
        let page_end = offset.checked_add(len).ok_or_else(|| {
            StorageError::CorruptWal(format!(
                "PageDelta target offset overflow for page {page_id} at run {run_idx}"
            ))
        })?;
        if page_end > PAGE_SIZE {
            return Err(StorageError::CorruptWal(format!(
                "PageDelta run {run_idx} [{offset}..{page_end}) exceeds PAGE_SIZE ({PAGE_SIZE}) for page {page_id}"
            )));
        }

        base[offset..page_end].copy_from_slice(&payload[pos..data_end]);
        pos = data_end;
    }

    if pos != payload.len() {
        return Err(StorageError::CorruptWal(format!(
            "PageDelta for page {page_id} has {} trailing bytes",
            payload.len() - pos
        )));
    }

    if page_id == 0 {
        Superblock::decode_without_size_check(base)?;
    } else {
        verify_page(base, page_id)?;
    }
    Ok(())
}

/// Fixed 32-byte WAL file header stored at offset `0..32` of `rustsql.wal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub page_size: u32,
    pub wal_generation: u64,
    pub flags: u32,
    pub header_crc32: u32,
}

impl WalHeader {
    pub fn new(wal_generation: u64) -> Self {
        let mut h = Self {
            magic: WAL_MAGIC,
            version: WAL_VERSION,
            page_size: PAGE_SIZE as u32,
            wal_generation,
            flags: 0,
            header_crc32: 0,
        };
        let encoded = h.encode();
        h.header_crc32 = u32::from_le_bytes([encoded[28], encoded[29], encoded[30], encoded[31]]);
        h
    }

    pub fn encode(&self) -> [u8; WAL_HEADER_SIZE] {
        let mut buf = [0u8; WAL_HEADER_SIZE];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..16].copy_from_slice(&self.page_size.to_le_bytes());
        buf[16..24].copy_from_slice(&self.wal_generation.to_le_bytes());
        buf[24..28].copy_from_slice(&self.flags.to_le_bytes());
        let crc = crc32fast::hash(&buf[0..28]);
        buf[28..32].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() < WAL_HEADER_SIZE {
            return Err(StorageError::CorruptWal(format!(
                "WAL header truncated ({} bytes, expected {WAL_HEADER_SIZE})",
                bytes.len()
            )));
        }

        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != WAL_MAGIC {
            return Err(StorageError::CorruptWal(format!(
                "invalid WAL magic {magic:?} (expected {WAL_MAGIC:?})"
            )));
        }

        let version = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != WAL_VERSION {
            return Err(StorageError::UnsupportedWalVersion(version));
        }

        let page_size = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if page_size != PAGE_SIZE as u32 {
            return Err(StorageError::UnsupportedPageSize(page_size));
        }

        let wal_generation = u64::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let flags = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let stored_crc = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let actual_crc = crc32fast::hash(&bytes[0..28]);
        if stored_crc != actual_crc {
            return Err(StorageError::CorruptChecksum {
                page_id: 0,
                expected: stored_crc,
                actual: actual_crc,
            });
        }
        if flags != 0 {
            return Err(StorageError::CorruptWal(format!(
                "unsupported non-zero WAL header flags 0x{flags:08x}"
            )));
        }
        if wal_generation == 0 {
            return Err(StorageError::CorruptWal(
                "WAL generation must be >= 1".to_owned(),
            ));
        }

        Ok(Self {
            magic,
            version,
            page_size,
            wal_generation,
            flags,
            header_crc32: stored_crc,
        })
    }
}

/// Computes the generation-salted IEEE CRC32 over `wal_generation (8 B LE) || frame[0..32+N]`.
pub fn compute_frame_crc32(wal_generation: u64, frame_without_crc: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&wal_generation.to_le_bytes());
    hasher.update(frame_without_crc);
    hasher.finalize()
}

fn encode_frame(
    out: &mut Vec<u8>,
    wal_generation: u64,
    lsn: u64,
    tx_id: u64,
    kind: WalFrameKind,
    page_id: u32,
    payload: &[u8],
) {
    debug_assert!(kind.is_valid_payload_len(payload.len()));
    let start = out.len();
    out.reserve(WAL_FRAME_OVERHEAD + payload.len());
    out.extend_from_slice(&WAL_FRAME_MAGIC.to_le_bytes());
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(&tx_id.to_le_bytes());
    out.push(kind as u8);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&page_id.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    let crc = compute_frame_crc32(wal_generation, &out[start..]);
    out.extend_from_slice(&crc.to_le_bytes());
}

/// Appends one `FpiPage` WAL frame (`36 + 8192 = 8228` bytes) into `out`.
pub fn encode_fpi_frame(
    out: &mut Vec<u8>,
    wal_generation: u64,
    lsn: u64,
    tx_id: u64,
    page_id: u32,
    page: &[u8; PAGE_SIZE],
) {
    encode_frame(
        out,
        wal_generation,
        lsn,
        tx_id,
        WalFrameKind::FpiPage,
        page_id,
        page,
    );
}

/// Appends one `PageDelta` WAL frame (`36 + delta_payload.len()` bytes) into `out`.
pub fn encode_page_delta_frame(
    out: &mut Vec<u8>,
    wal_generation: u64,
    lsn: u64,
    tx_id: u64,
    page_id: u32,
    delta_payload: &[u8],
) {
    encode_frame(
        out,
        wal_generation,
        lsn,
        tx_id,
        WalFrameKind::PageDelta,
        page_id,
        delta_payload,
    );
}

/// Appends one `Commit` WAL frame (`36` bytes) into `out`.
pub fn encode_commit_frame(out: &mut Vec<u8>, wal_generation: u64, lsn: u64, tx_id: u64) {
    encode_frame(
        out,
        wal_generation,
        lsn,
        tx_id,
        WalFrameKind::Commit,
        0,
        &[],
    );
}

/// Appends one `Rollback` WAL frame (`36` bytes) into `out`.
pub fn encode_rollback_frame(out: &mut Vec<u8>, wal_generation: u64, lsn: u64, tx_id: u64) {
    encode_frame(
        out,
        wal_generation,
        lsn,
        tx_id,
        WalFrameKind::Rollback,
        0,
        &[],
    );
}

/// Appends one `Checkpoint` WAL frame (`44` bytes) into `out`.
pub fn encode_checkpoint_frame(
    out: &mut Vec<u8>,
    wal_generation: u64,
    lsn: u64,
    checkpoint_lsn: u64,
) {
    encode_frame(
        out,
        wal_generation,
        lsn,
        0,
        WalFrameKind::Checkpoint,
        0,
        &checkpoint_lsn.to_le_bytes(),
    );
}

/// Backing I/O abstraction for the binary Redo WAL (`FileWalStore`, `MemWalStore`, `FaultWalStore`).
pub trait WalStore: Send {
    fn len(&self) -> Result<u64, StorageError>;

    fn is_empty(&self) -> Result<bool, StorageError> {
        Ok(self.len()? == 0)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError>;

    fn read_all(&mut self) -> Result<Vec<u8>, StorageError> {
        let len = self.len()? as usize;
        let mut buf = vec![0u8; len];
        if len > 0 {
            self.read_at(0, &mut buf)?;
        }
        Ok(buf)
    }

    /// Appends `bytes` at the end of the WAL and returns the new byte length.
    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError>;

    /// Durably flushes appended WAL data (`sync_data`).
    fn sync_data(&mut self) -> Result<(), StorageError>;

    /// Durably flushes WAL data and file metadata (`sync_all`, used on header creation/recycle).
    fn sync_all(&mut self) -> Result<(), StorageError>;

    /// Truncates the WAL to exactly `new_len` bytes.
    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError>;

    /// Recycles the WAL to a fresh 32-byte header and syncs metadata durably.
    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError>;
}

#[cfg(any(test, not(target_os = "macos")))]
const WAL_PREALLOC_INITIAL_BYTES: u64 = 64 * 1024;
#[cfg(not(target_os = "macos"))]
const WAL_PREALLOC_MAX_STEP: u64 = 4 * 1024 * 1024;
#[cfg(not(target_os = "macos"))]
const WAL_ZERO_BUF_LEN: usize = 64 * 1024;

/// OS file-backed `WalStore` managing `<data_dir>/rustsql.wal`.
///
/// On in-place filesystems (Linux `ext4`, Windows `NTFS`), pre-allocates zero-filled extents in
/// geometric chunks (`64 KiB -> 128 KiB -> ... -> +4 MiB`) and syncs file metadata once per chunk
/// so hot commits overwrite already-allocated blocks via `fdatasync()` without forcing a metadata
/// journal flush on every commit. On macOS APFS (Copy-on-Write), zero-filling extents is skipped
/// because writes allocate new extents anyway.
pub struct FileWalStore {
    path: PathBuf,
    file: File,
    write_pos: u64,
    allocated_len: u64,
    cursor_at_write_pos: bool,
}

impl fmt::Debug for FileWalStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileWalStore")
            .field("path", &self.path)
            .field("write_pos", &self.write_pos)
            .field("allocated_len", &self.allocated_len)
            .finish()
    }
}

impl FileWalStore {
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = data_dir.as_ref().join(WAL_FILE_NAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        let file_len = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            write_pos: file_len,
            allocated_len: file_len,
            cursor_at_write_pos: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn sync_parent_dir(&self) -> Result<(), StorageError> {
        #[cfg(unix)]
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    }

    /// Progressively zero-fills and metadata-syncs `rustsql.wal` in geometric chunks so hot
    /// commits never extend `i_size` or allocate blocks during `sync_data()`.
    ///
    /// Disabled on macOS APFS (Copy-on-Write), where zero-filling extents adds extra
    /// `F_FULLFSYNC`s and zero-writes without avoiding block allocation.
    #[cfg(not(target_os = "macos"))]
    fn preallocate_for(&mut self, needed_end: u64) -> Result<(), StorageError> {
        let mut target = WAL_PREALLOC_INITIAL_BYTES;
        while target < needed_end {
            if target < WAL_PREALLOC_MAX_STEP {
                target = target.saturating_mul(2);
            } else {
                target = target.saturating_add(WAL_PREALLOC_MAX_STEP);
            }
        }
        if target <= self.allocated_len {
            return Ok(());
        }

        static ZERO_BUF: [u8; WAL_ZERO_BUF_LEN] = [0u8; WAL_ZERO_BUF_LEN];
        self.cursor_at_write_pos = false;
        self.file.seek(SeekFrom::Start(self.allocated_len))?;

        let mut remaining = target - self.allocated_len;
        while remaining > 0 {
            let chunk = (remaining as usize).min(ZERO_BUF.len());
            if let Err(err) = self.file.write_all(&ZERO_BUF[..chunk]) {
                let _ = self.file.set_len(self.allocated_len);
                return Err(StorageError::Io(err));
            }
            remaining -= chunk as u64;
        }
        if let Err(err) = self.file.sync_all() {
            let _ = self.file.set_len(self.allocated_len);
            return Err(StorageError::Io(err));
        }
        self.allocated_len = target;
        Ok(())
    }
}

impl WalStore for FileWalStore {
    fn len(&self) -> Result<u64, StorageError> {
        Ok(self.write_pos)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        self.cursor_at_write_pos = false;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)?;
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        let needed_end = self
            .write_pos
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| StorageError::Io(io::Error::other("WAL append offset overflow")))?;
        // Pre-allocate zeroed extents once per geometric chunk after the 32-byte header exists
        // on Linux ext4 and Windows NTFS. Skip on macOS APFS (Copy-on-Write), where zero-filling
        // extents adds extra `F_FULLFSYNC`s and zero-writes without avoiding block allocation.
        // If speculative preallocation hits ENOSPC, fall back cleanly to writing just `bytes`.
        #[cfg(not(target_os = "macos"))]
        if self.write_pos >= WAL_HEADER_SIZE as u64 && needed_end > self.allocated_len {
            let _ = self.preallocate_for(needed_end);
        }
        if !self.cursor_at_write_pos {
            self.file.seek(SeekFrom::Start(self.write_pos))?;
        }
        if let Err(err) = self.file.write_all(bytes) {
            self.cursor_at_write_pos = false;
            return Err(StorageError::Io(err));
        }
        self.write_pos = needed_end;
        self.allocated_len = self.allocated_len.max(needed_end);
        self.cursor_at_write_pos = true;
        Ok(self.write_pos)
    }

    fn sync_data(&mut self) -> Result<(), StorageError> {
        self.file.sync_data()?;
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.file.sync_all()?;
        self.sync_parent_dir()?;
        Ok(())
    }

    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
        self.file.set_len(new_len)?;
        self.file.seek(SeekFrom::Start(new_len))?;
        self.write_pos = new_len;
        self.allocated_len = new_len;
        self.cursor_at_write_pos = true;
        Ok(())
    }

    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(header)?;
        self.write_pos = WAL_HEADER_SIZE as u64;
        self.allocated_len = WAL_HEADER_SIZE as u64;
        self.cursor_at_write_pos = true;
        self.sync_all()?;
        Ok(())
    }
}

/// Deterministic in-memory `WalStore` for unit tests and in-memory `Pager` harnesses.
#[derive(Debug, Default, Clone)]
pub struct MemWalStore {
    bytes: Vec<u8>,
    sync_data_count: u64,
    sync_all_count: u64,
}

impl MemWalStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sync_data_count(&self) -> u64 {
        self.sync_data_count
    }

    pub fn sync_all_count(&self) -> u64 {
        self.sync_all_count
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn raw_bytes_mut(&mut self) -> &mut Vec<u8> {
        &mut self.bytes
    }
}

impl WalStore for MemWalStore {
    fn len(&self) -> Result<u64, StorageError> {
        Ok(self.bytes.len() as u64)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let start = offset as usize;
        let end = start.checked_add(buf.len()).ok_or_else(|| {
            StorageError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WAL read offset overflow",
            ))
        })?;
        let slice = self.bytes.get(start..end).ok_or_else(|| {
            StorageError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WAL read past EOF",
            ))
        })?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        self.bytes.extend_from_slice(bytes);
        Ok(self.bytes.len() as u64)
    }

    fn sync_data(&mut self) -> Result<(), StorageError> {
        self.sync_data_count = self.sync_data_count.saturating_add(1);
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.sync_all_count = self.sync_all_count.saturating_add(1);
        Ok(())
    }

    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
        self.bytes.truncate(new_len as usize);
        Ok(())
    }

    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.bytes.clear();
        self.bytes.extend_from_slice(header);
        self.sync_all()
    }
}

/// Summary produced by `recover()` before `Pager::open()` loads the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub wal_generation: u64,
    pub last_lsn: u64,
    pub last_tx_id: u64,
    pub checkpoint_lsn: u64,
    pub replayed_txs: u64,
    pub replayed_pages: u64,
    pub discarded_uncommitted_txs: u64,
    pub truncated_tail_bytes: u64,
    pub needs_wal_init: bool,
}

struct ParsedFrame {
    lsn: u64,
    tx_id: u64,
    kind: WalFrameKind,
    page_id: u32,
    payload_start: usize,
    payload_len: usize,
    total_len: usize,
}

enum FrameParse {
    Valid(ParsedFrame),
    ZeroTail,
    Truncated,
    CrcMismatch {
        page_id: u32,
        expected: u32,
        actual: u32,
        kind: WalFrameKind,
        tx_id: u64,
        frame_len: usize,
    },
    InvalidHeader(String),
}

fn try_parse_frame(wal: &[u8], pos: usize, wal_generation: u64) -> FrameParse {
    let rem = wal.len().saturating_sub(pos);
    if rem == 0 {
        return FrameParse::ZeroTail;
    }
    if wal[pos] == 0 && wal[pos..].iter().all(|&b| b == 0) {
        return FrameParse::ZeroTail;
    }
    if rem < WAL_FRAME_OVERHEAD {
        return FrameParse::Truncated;
    }

    let magic = u32::from_le_bytes([wal[pos], wal[pos + 1], wal[pos + 2], wal[pos + 3]]);
    if magic != WAL_FRAME_MAGIC {
        // Distinguish a torn magic write into pre-allocated trailing zero bytes from corruption.
        let magic_bytes = WAL_FRAME_MAGIC.to_le_bytes();
        for prefix_len in 1..4usize {
            if wal[pos..pos + prefix_len] == magic_bytes[..prefix_len]
                && wal[pos + prefix_len..].iter().all(|&b| b == 0)
            {
                return FrameParse::Truncated;
            }
        }
        return FrameParse::InvalidHeader(format!(
            "invalid WAL frame magic 0x{magic:08x} at offset {pos}"
        ));
    }

    let lsn = u64::from_le_bytes([
        wal[pos + 4],
        wal[pos + 5],
        wal[pos + 6],
        wal[pos + 7],
        wal[pos + 8],
        wal[pos + 9],
        wal[pos + 10],
        wal[pos + 11],
    ]);
    let tx_id = u64::from_le_bytes([
        wal[pos + 12],
        wal[pos + 13],
        wal[pos + 14],
        wal[pos + 15],
        wal[pos + 16],
        wal[pos + 17],
        wal[pos + 18],
        wal[pos + 19],
    ]);
    let Some(kind) = WalFrameKind::from_u8(wal[pos + 20]) else {
        if wal[pos + 20] == 0 && wal[pos + 20..].iter().all(|&b| b == 0) {
            return FrameParse::Truncated;
        }
        return FrameParse::InvalidHeader(format!(
            "unknown WAL frame kind {} at offset {pos}",
            wal[pos + 20]
        ));
    };
    let reserved = [wal[pos + 21], wal[pos + 22], wal[pos + 23]];
    if reserved != [0, 0, 0] {
        return FrameParse::InvalidHeader(format!(
            "non-zero WAL frame reserved bytes {reserved:?} at offset {pos}"
        ));
    }
    let page_id = u32::from_le_bytes([wal[pos + 24], wal[pos + 25], wal[pos + 26], wal[pos + 27]]);
    let payload_len =
        u32::from_le_bytes([wal[pos + 28], wal[pos + 29], wal[pos + 30], wal[pos + 31]]) as usize;
    if !kind.is_valid_payload_len(payload_len) {
        if wal[pos + WAL_FRAME_HEADER_SIZE..].iter().all(|&b| b == 0) {
            return FrameParse::Truncated;
        }
        return FrameParse::InvalidHeader(format!(
            "WAL frame {:?} invalid payload_len {payload_len} at offset {pos}",
            kind
        ));
    }

    let total_len = WAL_FRAME_OVERHEAD + payload_len;
    if rem < total_len {
        return FrameParse::Truncated;
    }

    let crc_offset = pos + WAL_FRAME_HEADER_SIZE + payload_len;
    let stored_crc = u32::from_le_bytes([
        wal[crc_offset],
        wal[crc_offset + 1],
        wal[crc_offset + 2],
        wal[crc_offset + 3],
    ]);
    let actual_crc = compute_frame_crc32(wal_generation, &wal[pos..crc_offset]);
    if stored_crc != actual_crc {
        return FrameParse::CrcMismatch {
            page_id,
            expected: stored_crc,
            actual: actual_crc,
            kind,
            tx_id,
            frame_len: total_len,
        };
    }

    FrameParse::Valid(ParsedFrame {
        lsn,
        tx_id,
        kind,
        page_id,
        payload_start: pos + WAL_FRAME_HEADER_SIZE,
        payload_len,
        total_len,
    })
}

/// Lookahead scan for any valid subsequent WAL frame (proving damage at `pos` is interior).
fn has_valid_frame_after(wal: &[u8], after_pos: usize, wal_generation: u64, min_lsn: u64) -> bool {
    if wal.len() < WAL_FRAME_OVERHEAD {
        return false;
    }
    let magic_bytes = WAL_FRAME_MAGIC.to_le_bytes();
    let max_start = wal.len() - WAL_FRAME_OVERHEAD;
    let mut scan = after_pos.saturating_add(1);
    while scan <= max_start {
        if wal[scan..scan + 4] == magic_bytes
            && let FrameParse::Valid(cand) = try_parse_frame(wal, scan, wal_generation)
            && cand.lsn > min_lsn
        {
            return true;
        }
        scan += 1;
    }
    false
}

/// Checks if `page_store` already contains a valid page at `page_id` with `header.lsn >= target_lsn`.
fn existing_page_is_up_to_date(
    page_store: &mut dyn PageStore,
    page_id: u32,
    target_lsn: u64,
) -> bool {
    let Ok(raw_len) = page_store.raw_len() else {
        return false;
    };
    let end = (u64::from(page_id) + 1) * PAGE_SIZE as u64;
    if raw_len < end {
        return false;
    }
    let mut buf = Box::new([0u8; PAGE_SIZE]);
    if page_store.read_page(page_id, &mut buf).is_err() {
        return false;
    }
    if page_id == 0 {
        match Superblock::decode_without_size_check(&buf) {
            Ok((sb, hdr)) => hdr.lsn >= target_lsn || sb.checkpoint_lsn >= target_lsn,
            Err(_) => false,
        }
    } else {
        match verify_page(&buf, page_id) {
            Ok(hdr) => hdr.lsn >= target_lsn,
            Err(_) => false,
        }
    }
}

/// Executes double-crash-safe Redo WAL recovery directly on raw `PageStore` + `WalStore`
/// BEFORE `Pager::open()` validates Page 0.
///
/// Invariants enforced:
/// - Only complete committed transactions (`FpiPage*` + `Commit`) are replayed in strict LSN order.
/// - `page_store.sync_all()` ALWAYS completes before truncating any torn WAL tail (100% idempotent
///   across repeated crashes during recovery!).
/// - Interior WAL corruption fails closed with `StorageError::CorruptChecksum` / `CorruptWal`.
/// - Uncommitted frames (no `Commit` marker) are discarded cleanly.
pub fn recover(
    page_store: &mut dyn PageStore,
    wal_store: &mut dyn WalStore,
) -> Result<RecoveryReport, StorageError> {
    let wal_len = wal_store.len()?;
    if wal_len == 0 {
        return Ok(RecoveryReport {
            wal_generation: 1,
            last_lsn: 0,
            last_tx_id: 0,
            checkpoint_lsn: 0,
            replayed_txs: 0,
            replayed_pages: 0,
            discarded_uncommitted_txs: 0,
            truncated_tail_bytes: 0,
            needs_wal_init: true,
        });
    }

    let wal_bytes = wal_store.read_all()?;
    let header = WalHeader::decode_and_verify(&wal_bytes)?;
    let wal_gen = header.wal_generation;

    // Best-effort probe of rustsql.db's current Page 0 checkpoint_lsn (Page 0 itself may be
    // uninitialized or torn mid-checkpoint and about to be healed by WAL FPI replay).
    let db_checkpoint_lsn: Option<u64> = {
        let raw_len = page_store.raw_len()?;
        if raw_len >= PAGE_SIZE as u64 {
            let mut page0 = Box::new([0u8; PAGE_SIZE]);
            if page_store.read_page(0, &mut page0).is_ok() {
                Superblock::decode_without_size_check(&page0)
                    .ok()
                    .map(|(sb, _)| sb.checkpoint_lsn)
            } else {
                None
            }
        } else {
            None
        }
    };

    let mut pos = WAL_HEADER_SIZE;
    let mut prev_lsn = 0u64;
    let mut last_committed_lsn = 0u64;
    let mut first_frame_lsn: Option<u64> = None;
    let mut max_tx_id = 0u64;
    let mut max_wal_cp_lsn = 0u64;
    let mut last_valid_commit_end = WAL_HEADER_SIZE;

    enum CommittedPageOp {
        Fpi {
            lsn: u64,
            page_id: u32,
            page: Box<[u8; PAGE_SIZE]>,
        },
        Delta {
            lsn: u64,
            page_id: u32,
            payload: Vec<u8>,
        },
    }
    let mut pending_ops: BTreeMap<u64, Vec<CommittedPageOp>> = BTreeMap::new();
    let mut committed_ops: Vec<CommittedPageOp> = Vec::new();
    let mut replayed_txs = 0u64;

    while pos < wal_bytes.len() {
        match try_parse_frame(&wal_bytes, pos, wal_gen) {
            FrameParse::Valid(frame) => {
                if frame.lsn == 0 || (prev_lsn > 0 && frame.lsn != prev_lsn + 1) {
                    return Err(StorageError::CorruptWal(format!(
                        "non-monotonic WAL LSN {} after {} at offset {pos}",
                        frame.lsn, prev_lsn
                    )));
                }
                first_frame_lsn.get_or_insert(frame.lsn);
                prev_lsn = frame.lsn;

                match frame.kind {
                    WalFrameKind::FpiPage => {
                        if frame.tx_id == 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "FpiPage frame has tx_id=0 at offset {pos}"
                            )));
                        }
                        let mut page = Box::new([0u8; PAGE_SIZE]);
                        page.copy_from_slice(
                            &wal_bytes[frame.payload_start..frame.payload_start + PAGE_SIZE],
                        );
                        // Verify internal page checksum inside the WAL FPI (fail closed!).
                        if frame.page_id == 0 {
                            Superblock::decode_without_size_check(&page)?;
                        } else {
                            verify_page(&page, frame.page_id)?;
                        }
                        max_tx_id = max_tx_id.max(frame.tx_id);
                        pending_ops
                            .entry(frame.tx_id)
                            .or_default()
                            .push(CommittedPageOp::Fpi {
                                lsn: frame.lsn,
                                page_id: frame.page_id,
                                page,
                            });
                    }
                    WalFrameKind::PageDelta => {
                        if frame.tx_id == 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "PageDelta frame has tx_id=0 at offset {pos}"
                            )));
                        }
                        let payload = wal_bytes
                            [frame.payload_start..frame.payload_start + frame.payload_len]
                            .to_vec();
                        max_tx_id = max_tx_id.max(frame.tx_id);
                        pending_ops
                            .entry(frame.tx_id)
                            .or_default()
                            .push(CommittedPageOp::Delta {
                                lsn: frame.lsn,
                                page_id: frame.page_id,
                                payload,
                            });
                    }
                    WalFrameKind::Commit => {
                        if frame.tx_id == 0 || frame.page_id != 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "invalid Commit frame header (tx_id={}, page_id={}) at offset {pos}",
                                frame.tx_id, frame.page_id
                            )));
                        }
                        max_tx_id = max_tx_id.max(frame.tx_id);
                        if let Some(ops) = pending_ops.remove(&frame.tx_id) {
                            committed_ops.extend(ops);
                            replayed_txs += 1;
                        }
                        last_committed_lsn = frame.lsn;
                        last_valid_commit_end = pos + frame.total_len;
                    }
                    WalFrameKind::Rollback => {
                        if frame.tx_id == 0 || frame.page_id != 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "invalid Rollback frame header at offset {pos}"
                            )));
                        }
                        max_tx_id = max_tx_id.max(frame.tx_id);
                        pending_ops.remove(&frame.tx_id);
                        last_committed_lsn = frame.lsn;
                        last_valid_commit_end = pos + frame.total_len;
                    }
                    WalFrameKind::Checkpoint => {
                        if frame.tx_id != 0 || frame.page_id != 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "invalid Checkpoint frame header at offset {pos}"
                            )));
                        }
                        let p = &wal_bytes
                            [frame.payload_start..frame.payload_start + frame.payload_len];
                        let cp_lsn =
                            u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]]);
                        max_wal_cp_lsn = max_wal_cp_lsn.max(cp_lsn);
                        last_committed_lsn = frame.lsn;
                        last_valid_commit_end = pos + frame.total_len;
                    }
                }
                pos += frame.total_len;
            }
            failure => {
                // Check A: Lookahead for any subsequent valid frame -> INTERIOR corruption!
                // Skip the scan when the entire remainder is already verified all-zero prealloc tail.
                if !matches!(failure, FrameParse::ZeroTail)
                    && has_valid_frame_after(&wal_bytes, pos, wal_gen, prev_lsn)
                {
                    return match failure {
                        FrameParse::CrcMismatch {
                            page_id,
                            expected,
                            actual,
                            ..
                        } => Err(StorageError::CorruptChecksum {
                            page_id,
                            expected,
                            actual,
                        }),
                        FrameParse::InvalidHeader(reason) => Err(StorageError::CorruptWal(
                            format!("interior WAL corruption: {reason}"),
                        )),
                        FrameParse::Truncated | FrameParse::ZeroTail => {
                            Err(StorageError::CorruptWal(format!(
                                "interior WAL corruption at offset {pos}"
                            )))
                        }
                        FrameParse::Valid(_) => unreachable!(),
                    };
                }

                // Check B: Cross-check against rustsql.db Superblock.checkpoint_lsn.
                if let Some(db_cp) = db_checkpoint_lsn
                    && db_cp > 0
                    && first_frame_lsn.is_some_and(|first| first <= db_cp)
                    && prev_lsn < db_cp
                {
                    return match failure {
                        FrameParse::CrcMismatch {
                            page_id,
                            expected,
                            actual,
                            ..
                        } => Err(StorageError::CorruptChecksum {
                            page_id,
                            expected,
                            actual,
                        }),
                        _ => Err(StorageError::CorruptWal(format!(
                            "WAL truncated/corrupted at LSN {prev_lsn} before database checkpoint_lsn {db_cp}"
                        ))),
                    };
                }

                // Check C: Distinguish clean torn tail from unexpected corrupt full frame.
                match failure {
                    FrameParse::ZeroTail | FrameParse::Truncated => {
                        // Incomplete tail frame or zero-filled prealloc tail -> clean tail truncation.
                        break;
                    }
                    FrameParse::CrcMismatch {
                        page_id,
                        expected,
                        actual,
                        kind,
                        tx_id,
                        frame_len,
                    } => {
                        let is_final_bytes = pos + frame_len == wal_bytes.len()
                            || wal_bytes[pos + frame_len..].iter().all(|&b| b == 0);
                        let is_uncommitted_tail = match kind {
                            WalFrameKind::FpiPage | WalFrameKind::PageDelta => is_final_bytes,
                            WalFrameKind::Commit => {
                                is_final_bytes && pending_ops.contains_key(&tx_id)
                            }
                            WalFrameKind::Checkpoint => {
                                // A Checkpoint frame is only appended at the end of a WAL cycle
                                // after `rustsql.db` has already synced `checkpoint_lsn`. If a
                                // crash tore it into preallocated trailing zeros (or `rustsql.db`
                                // already synced through `prev_lsn`), truncating it is safe.
                                is_final_bytes
                                    && (pos + frame_len < wal_bytes.len()
                                        || db_checkpoint_lsn
                                            .is_some_and(|db_cp| db_cp > 0 && prev_lsn >= db_cp))
                            }
                            WalFrameKind::Rollback => false,
                        };
                        if is_uncommitted_tail {
                            break;
                        }
                        return Err(StorageError::CorruptChecksum {
                            page_id,
                            expected,
                            actual,
                        });
                    }
                    FrameParse::InvalidHeader(reason) => {
                        return Err(StorageError::CorruptWal(reason));
                    }
                    FrameParse::Valid(_) => unreachable!(),
                }
            }
        }
    }

    let discarded_uncommitted_txs = pending_ops.len() as u64;
    let effective_cp_lsn = db_checkpoint_lsn.unwrap_or(0).max(max_wal_cp_lsn);

    // Step 3.1: Replay committed FpiPage and PageDelta ops in strict monotonic LSN order.
    // `in_flight_pages` tracks the exact reconstructed 8 KiB page image across FPI -> Delta chains
    // so repeated crashes mid-replay ALWAYS restart cleanly from the first-touch FPI base!
    let mut in_flight_pages: HashMap<u32, Box<[u8; PAGE_SIZE]>> = HashMap::new();
    let mut replayed_pages = 0u64;
    for op in committed_ops {
        match op {
            CommittedPageOp::Fpi { lsn, page_id, page } => {
                let can_skip = db_checkpoint_lsn.is_some_and(|db_cp| lsn <= db_cp)
                    && existing_page_is_up_to_date(page_store, page_id, lsn);
                if !can_skip {
                    page_store.write_page(page_id, &page)?;
                    replayed_pages += 1;
                }
                in_flight_pages.insert(page_id, page);
            }
            CommittedPageOp::Delta {
                lsn,
                page_id,
                payload,
            } => {
                let can_skip = db_checkpoint_lsn.is_some_and(|db_cp| lsn <= db_cp)
                    && existing_page_is_up_to_date(page_store, page_id, lsn);
                if let Some(base) = in_flight_pages.get_mut(&page_id) {
                    apply_page_delta(base, &payload, page_id)?;
                    if !can_skip {
                        page_store.write_page(page_id, base)?;
                        replayed_pages += 1;
                    }
                } else if !can_skip {
                    let mut base = Box::new([0u8; PAGE_SIZE]);
                    page_store.read_page(page_id, &mut base)?;
                    apply_page_delta(&mut base, &payload, page_id)?;
                    page_store.write_page(page_id, &base)?;
                    in_flight_pages.insert(page_id, base);
                    replayed_pages += 1;
                }
            }
        }
    }

    // Step 3.2: Align rustsql.db if an interrupted checkpoint extended it beyond Superblock.total_pages.
    let mut truncated_db = false;
    if replayed_pages > 0 {
        let raw_len = page_store.raw_len()?;
        if raw_len >= PAGE_SIZE as u64 {
            let mut page0 = Box::new([0u8; PAGE_SIZE]);
            if page_store.read_page(0, &mut page0).is_ok()
                && let Ok((sb, _)) = Superblock::decode_without_size_check(&page0)
            {
                let expected_bytes = u64::from(sb.total_pages) * PAGE_SIZE as u64;
                if raw_len > expected_bytes {
                    page_store.truncate_pages(sb.total_pages)?;
                    truncated_db = true;
                }
            }
        }
    }

    // Step 3.3: Sync rustsql.db BEFORE modifying rustsql.wal (double-crash idempotency!).
    if replayed_pages > 0 || truncated_db {
        page_store.sync_all()?;
    }

    // Step 3.4: ONLY AFTER page_store.sync_all() succeeds, truncate any uncommitted/torn tail.
    let truncated_tail_bytes = (wal_bytes.len().saturating_sub(last_valid_commit_end)) as u64;
    if truncated_tail_bytes > 0 {
        wal_store.truncate(last_valid_commit_end as u64)?;
        wal_store.sync_data()?;
    }

    Ok(RecoveryReport {
        wal_generation: wal_gen,
        last_lsn: last_committed_lsn.max(effective_cp_lsn),
        last_tx_id: max_tx_id,
        checkpoint_lsn: effective_cp_lsn,
        replayed_txs,
        replayed_pages,
        discarded_uncommitted_txs,
        truncated_tail_bytes,
        needs_wal_init: false,
    })
}

// ============================================================================
// Deterministic Fault-Injectable Storage (`FaultDiskBackend`, `FaultPageStore`, `FaultWalStore`)
// ============================================================================

/// Diagnostic counters collected by `FaultDiskBackend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FaultDiskStats {
    pub db_writes: u64,
    pub db_syncs: u64,
    pub wal_appends: u64,
    pub wal_sync_data: u64,
    pub wal_sync_all: u64,
    pub wal_truncates: u64,
    pub wal_resets: u64,
}

#[derive(Debug, Default)]
struct FaultDiskInner {
    db_pending: Vec<u8>,
    db_durable: Vec<u8>,
    wal_pending: Vec<u8>,
    wal_durable: Vec<u8>,
    stats: FaultDiskStats,

    // Armed fault injectors (one-shot / countdown triggers).
    fail_wal_append: Option<(usize, io::ErrorKind)>,
    short_wal_append: Option<(usize, usize, io::ErrorKind)>,
    fail_wal_sync: Option<(usize, io::ErrorKind, bool)>,
    fail_db_write_after: Option<usize>,
    fail_db_sync: Option<(usize, io::ErrorKind)>,
    torn_db_write: Option<(u32, usize)>,
}

/// Shared simulated disk with separate volatile OS page cache (`pending`) and stable media
/// (`durable`) buffers for both `rustsql.db` and `rustsql.wal`.
#[derive(Debug, Clone, Default)]
pub struct FaultDiskBackend {
    inner: Arc<Mutex<FaultDiskInner>>,
}

impl FaultDiskBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an independent deep copy of this disk's current `pending` and `durable` buffers
    /// (with cleared transient faults) for branching crash-matrix scenarios from one baseline.
    pub fn clone_snapshot(&self) -> Self {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self {
            inner: Arc::new(Mutex::new(FaultDiskInner {
                db_pending: g.db_pending.clone(),
                db_durable: g.db_durable.clone(),
                wal_pending: g.wal_pending.clone(),
                wal_durable: g.wal_durable.clone(),
                stats: g.stats,
                fail_wal_append: None,
                short_wal_append: None,
                fail_wal_sync: None,
                fail_db_write_after: None,
                fail_db_sync: None,
                torn_db_write: None,
            })),
        }
    }

    /// Creates a fresh `(FaultPageStore, FaultWalStore)` pair backed by this simulated disk.
    pub fn new_handles(&self) -> (FaultPageStore, FaultWalStore) {
        (
            FaultPageStore {
                backend: self.clone(),
            },
            FaultWalStore {
                backend: self.clone(),
            },
        )
    }

    /// Simulates abrupt power loss: discards all unsynced OS page-cache writes (`pending`) and
    /// restores both files from durable media (`durable`), clearing armed transient faults.
    pub fn simulate_power_loss(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.db_pending = g.db_durable.clone();
        g.wal_pending = g.wal_durable.clone();
        g.fail_wal_append = None;
        g.short_wal_append = None;
        g.fail_wal_sync = None;
        g.fail_db_write_after = None;
        g.fail_db_sync = None;
        g.torn_db_write = None;
    }

    pub fn clear_faults(&self) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.fail_wal_append = None;
        g.short_wal_append = None;
        g.fail_wal_sync = None;
        g.fail_db_write_after = None;
        g.fail_db_sync = None;
        g.torn_db_write = None;
    }

    /// Fails `wal.append()` with `kind` after `after_ok` successful appends.
    pub fn arm_fail_wal_append(&self, after_ok: usize, kind: io::ErrorKind) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.fail_wal_append = Some((after_ok, kind));
    }

    /// Performs a partial `wal.append()` of `partial_bytes` into `wal_pending` and then returns
    /// `Err(kind)` after `after_ok` successful appends.
    pub fn arm_short_wal_append(&self, after_ok: usize, partial_bytes: usize, kind: io::ErrorKind) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.short_wal_append = Some((after_ok, partial_bytes, kind));
    }

    /// Fails `wal.sync_data()` with `kind` after `after_ok` successful syncs.
    /// If `persist_before_err` is `false`, `wal_pending` is NOT copied to `wal_durable`.
    pub fn arm_fail_wal_sync(
        &self,
        after_ok: usize,
        kind: io::ErrorKind,
        persist_before_err: bool,
    ) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.fail_wal_sync = Some((after_ok, kind, persist_before_err));
    }

    /// Fails `PageStore::write_page` after `after_ok_writes` successful writes (for double-crash
    /// during recovery replay).
    pub fn arm_fail_db_write_after(&self, after_ok_writes: usize) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.fail_db_write_after = Some(after_ok_writes);
    }

    /// Fails `PageStore::sync_all` after `after_ok` successful syncs.
    pub fn arm_fail_db_sync(&self, after_ok: usize, kind: io::ErrorKind) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.fail_db_sync = Some((after_ok, kind));
    }

    /// Arms a torn 4 KiB page write directly onto durable media when `target_page_id` is written,
    /// leaving trailing bytes stale and failing the subsequent `db.sync_all()`.
    pub fn arm_torn_db_write(&self, target_page_id: u32, partial_bytes: usize) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.torn_db_write = Some((target_page_id, partial_bytes.min(PAGE_SIZE)));
    }

    /// Appends raw bytes directly to durable WAL media (and pending view).
    pub fn append_durable_wal(&self, bytes: &[u8]) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.wal_durable.extend_from_slice(bytes);
        g.wal_pending = g.wal_durable.clone();
    }

    /// Flips bits at `offset` in durable WAL media (and pending view).
    pub fn flip_durable_wal_bit(&self, offset: usize, mask: u8) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.wal_durable[offset] ^= mask;
        g.wal_pending = g.wal_durable.clone();
    }

    /// Flips bits at `offset` in durable DB media (and pending view).
    pub fn flip_durable_db_bit(&self, offset: usize, mask: u8) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.db_durable[offset] ^= mask;
        g.db_pending = g.db_durable.clone();
    }

    /// Mutates durable DB media directly and syncs pending view.
    pub fn mutate_durable_db(&self, f: impl FnOnce(&mut Vec<u8>)) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g.db_durable);
        g.db_pending = g.db_durable.clone();
    }

    /// Mutates durable WAL media directly and syncs pending view.
    pub fn mutate_durable_wal(&self, f: impl FnOnce(&mut Vec<u8>)) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut g.wal_durable);
        g.wal_pending = g.wal_durable.clone();
    }

    pub fn durable_wal_bytes(&self) -> Vec<u8> {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.wal_durable.clone()
    }

    pub fn durable_db_bytes(&self) -> Vec<u8> {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.db_durable.clone()
    }

    pub fn stats(&self) -> FaultDiskStats {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.stats
    }
}

/// Fault-injectable `PageStore` backed by `FaultDiskBackend`.
#[derive(Debug, Clone)]
pub struct FaultPageStore {
    backend: FaultDiskBackend,
}

impl PageStore for FaultPageStore {
    fn page_count(&self) -> Result<u32, StorageError> {
        let g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let len = g.db_pending.len() as u64;
        let ps = PAGE_SIZE as u64;
        if !len.is_multiple_of(ps) {
            let expected_min_bytes = ((len / ps) + 1) * ps;
            return Err(StorageError::TruncatedFile {
                actual_bytes: len,
                expected_min_bytes,
            });
        }
        Ok((len / ps) as u32)
    }

    fn raw_len(&self) -> Result<u64, StorageError> {
        let g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(g.db_pending.len() as u64)
    }

    fn read_page(&mut self, page_id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let start = (page_id as usize) * PAGE_SIZE;
        let end = start + PAGE_SIZE;
        if end > g.db_pending.len() {
            return Err(StorageError::TruncatedFile {
                actual_bytes: g.db_pending.len() as u64,
                expected_min_bytes: end as u64,
            });
        }
        buf.copy_from_slice(&g.db_pending[start..end]);
        Ok(())
    }

    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let mut g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(remaining) = g.fail_db_write_after {
            if remaining == 0 {
                g.fail_db_write_after = None;
                return Err(StorageError::Io(io::Error::other(
                    "injected crash during DB write_page",
                )));
            }
            g.fail_db_write_after = Some(remaining - 1);
        }

        let start = (page_id as usize) * PAGE_SIZE;
        let end = start + PAGE_SIZE;
        if g.db_pending.len() < end {
            g.db_pending.resize(end, 0);
        }

        if let Some((target_pid, partial)) = g.torn_db_write
            && target_pid == page_id
        {
            g.torn_db_write = None;
            if g.db_durable.len() < end {
                g.db_durable.resize(end, 0);
            }
            // Write ONLY the first `partial` bytes onto durable media, leaving the rest stale!
            g.db_durable[start..start + partial].copy_from_slice(&buf[..partial]);
            g.db_pending[start..start + partial].copy_from_slice(&buf[..partial]);
            g.stats.db_writes += 1;
            // Arm sync_all failure so the checkpoint crashes before Sync #1 completes.
            g.fail_db_sync = Some((0, io::ErrorKind::Interrupted));
            return Ok(());
        }

        g.db_pending[start..end].copy_from_slice(buf);
        g.stats.db_writes += 1;
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        let mut g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((remaining, kind)) = g.fail_db_sync {
            if remaining == 0 {
                g.fail_db_sync = None;
                return Err(StorageError::Io(io::Error::new(
                    kind,
                    "injected DB sync_all failure",
                )));
            }
            g.fail_db_sync = Some((remaining - 1, kind));
        }
        g.db_durable = g.db_pending.clone();
        g.stats.db_syncs += 1;
        Ok(())
    }

    fn truncate_pages(&mut self, page_count: u32) -> Result<(), StorageError> {
        let mut g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.db_pending.truncate((page_count as usize) * PAGE_SIZE);
        Ok(())
    }
}

/// Fault-injectable `WalStore` backed by `FaultDiskBackend`.
#[derive(Debug, Clone)]
pub struct FaultWalStore {
    backend: FaultDiskBackend,
}

impl WalStore for FaultWalStore {
    fn len(&self) -> Result<u64, StorageError> {
        let g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(g.wal_pending.len() as u64)
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let start = offset as usize;
        let end = start.checked_add(buf.len()).ok_or_else(|| {
            StorageError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WAL read offset overflow",
            ))
        })?;
        let slice = g.wal_pending.get(start..end).ok_or_else(|| {
            StorageError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WAL read past EOF",
            ))
        })?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> Result<u64, StorageError> {
        let mut g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some((remaining, kind)) = g.fail_wal_append {
            if remaining == 0 {
                g.fail_wal_append = None;
                return Err(StorageError::Io(io::Error::new(
                    kind,
                    "injected WAL append failure",
                )));
            }
            g.fail_wal_append = Some((remaining - 1, kind));
        }

        if let Some((remaining, partial, kind)) = g.short_wal_append {
            if remaining == 0 {
                g.short_wal_append = None;
                let cut = partial.min(bytes.len());
                g.wal_pending.extend_from_slice(&bytes[..cut]);
                return Err(StorageError::Io(io::Error::new(
                    kind,
                    "injected WAL short write failure",
                )));
            }
            g.short_wal_append = Some((remaining - 1, partial, kind));
        }

        g.wal_pending.extend_from_slice(bytes);
        g.stats.wal_appends += 1;
        Ok(g.wal_pending.len() as u64)
    }

    fn sync_data(&mut self) -> Result<(), StorageError> {
        let mut g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((remaining, kind, persist_before_err)) = g.fail_wal_sync {
            if remaining == 0 {
                g.fail_wal_sync = None;
                if persist_before_err {
                    g.wal_durable = g.wal_pending.clone();
                }
                return Err(StorageError::Io(io::Error::new(
                    kind,
                    "injected WAL sync_data failure",
                )));
            }
            g.fail_wal_sync = Some((remaining - 1, kind, persist_before_err));
        }
        g.wal_durable = g.wal_pending.clone();
        g.stats.wal_sync_data += 1;
        Ok(())
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        let mut g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.wal_durable = g.wal_pending.clone();
        g.stats.wal_sync_all += 1;
        Ok(())
    }

    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
        let mut g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.wal_pending.truncate(new_len as usize);
        g.stats.wal_truncates += 1;
        Ok(())
    }

    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        let mut g = self
            .backend
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.wal_pending.clear();
        g.wal_pending.extend_from_slice(header);
        g.wal_durable = g.wal_pending.clone();
        g.stats.wal_resets += 1;
        g.stats.wal_sync_all += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::format::{PageHeader, PageType, stamp_page_lsn_and_checksum};
    use crate::storage::pager::MemPageStore;

    fn make_valid_leaf(page_id: u32, lsn: u64, fill: u8) -> [u8; PAGE_SIZE] {
        let mut page = [fill; PAGE_SIZE];
        let mut hdr = PageHeader::new(PageType::BTreeLeaf, page_id);
        hdr.lsn = lsn;
        hdr.encode(&mut page);
        stamp_page_lsn_and_checksum(&mut page, lsn);
        page
    }

    #[test]
    fn wal_header_and_generation_salted_frames_round_trip() {
        let hdr = WalHeader::new(7);
        let enc = hdr.encode();
        assert_eq!(WalHeader::decode_and_verify(&enc).unwrap(), hdr);

        // Flip bit in header -> CorruptChecksum
        let mut bad_hdr = enc;
        bad_hdr[20] ^= 0x01;
        assert!(matches!(
            WalHeader::decode_and_verify(&bad_hdr),
            Err(StorageError::CorruptChecksum { .. })
        ));

        // Bad version -> UnsupportedWalVersion
        let mut bad_ver = enc;
        bad_ver[8..12].copy_from_slice(&9u32.to_le_bytes());
        assert!(matches!(
            WalHeader::decode_and_verify(&bad_ver),
            Err(StorageError::UnsupportedWalVersion(9))
        ));

        // Generation salt prevents stale generation frames from validating!
        let mut buf = Vec::new();
        encode_commit_frame(&mut buf, 7, 1, 1);
        assert!(matches!(try_parse_frame(&buf, 0, 7), FrameParse::Valid(_)));
        assert!(matches!(
            try_parse_frame(&buf, 0, 8),
            FrameParse::CrcMismatch { .. }
        ));
    }

    #[test]
    fn recover_replays_committed_discards_uncommitted_and_rejects_interior_bitflip() {
        let mut sb = Superblock::new_empty();
        sb.total_pages = 3;
        sb.generation = 2;
        let p0 = sb.encode_page_with_lsn(3);
        let p1 = make_valid_leaf(1, 3, 0xAA);
        let p2 = make_valid_leaf(2, 3, 0xBB);
        let p1_uncommitted = make_valid_leaf(1, 5, 0xCC);

        let mut wal_bytes = Vec::new();
        wal_bytes.extend_from_slice(&WalHeader::new(1).encode());
        // Tx 1 (committed): pages 0, 1, 2
        let fpi1_off = wal_bytes.len();
        encode_fpi_frame(&mut wal_bytes, 1, 1, 1, 0, &p0);
        encode_fpi_frame(&mut wal_bytes, 1, 2, 1, 1, &p1);
        encode_fpi_frame(&mut wal_bytes, 1, 3, 1, 2, &p2);
        encode_commit_frame(&mut wal_bytes, 1, 4, 1);
        let committed_end = wal_bytes.len();
        // Tx 2 (uncommitted): FPI without Commit + partial tail
        encode_fpi_frame(&mut wal_bytes, 1, 5, 2, 1, &p1_uncommitted);
        wal_bytes.extend_from_slice(&[0x46, 0x4C, 0x41, 0x57, 0x06, 0x00]); // torn tail

        let mut page_store = MemPageStore::new();
        let mut wal_store = MemWalStore::new();
        wal_store.append(&wal_bytes).unwrap();

        let report = recover(&mut page_store, &mut wal_store).unwrap();
        assert_eq!(report.replayed_txs, 1);
        assert_eq!(report.replayed_pages, 3);
        assert_eq!(report.discarded_uncommitted_txs, 1);
        assert_eq!(wal_store.len().unwrap(), committed_end as u64);

        let mut got_p1 = [0u8; PAGE_SIZE];
        page_store.read_page(1, &mut got_p1).unwrap();
        assert_eq!(got_p1, p1);

        // Now flip 1 bit inside committed interior FPI frame -> MUST FAIL CLOSED with CorruptChecksum!
        let mut corrupt_wal = MemWalStore::new();
        let mut flipped = wal_bytes[..committed_end].to_vec();
        flipped[fpi1_off + 100] ^= 0x01;
        corrupt_wal.append(&flipped).unwrap();
        let mut ps2 = MemPageStore::new();
        let err = recover(&mut ps2, &mut corrupt_wal).unwrap_err();
        assert!(matches!(err, StorageError::CorruptChecksum { .. }));
    }

    #[test]
    fn page_delta_codec_coalesces_small_gaps_and_rejects_corruption() {
        let p1 = make_valid_leaf(3, 10, 0x11);
        let mut p2 = p1;
        // Two single-byte edits separated by 4 unchanged bytes -> coalesced into 1 run!
        p2[500] = 0xAA;
        p2[505] = 0xBB;
        // Another edit separated by 5 unchanged bytes -> separate run!
        p2[511] = 0xCC;
        // Final byte edit at PAGE_SIZE - 1
        p2[PAGE_SIZE - 1] = 0xDD;
        stamp_page_lsn_and_checksum(&mut p2, 11);

        let delta = encode_page_delta(&p1, &p2);
        // Header run [8..20], coalesced run [500..506], separate run [511..512], tail run [8191..8192] = 4 runs
        let run_count = u16::from_le_bytes([delta[0], delta[1]]);
        assert_eq!(run_count, 4);
        assert!(
            delta.len() < 80,
            "expected tiny delta, got {} bytes",
            delta.len()
        );

        let mut patched = p1;
        apply_page_delta(&mut patched, &delta, 3).unwrap();
        assert_eq!(patched, p2);

        // Wrong page_id fails closed
        let mut patched_wrong_pid = p1;
        assert!(matches!(
            apply_page_delta(&mut patched_wrong_pid, &delta, 4),
            Err(StorageError::CorruptPage { page_id: 4, .. })
        ));

        // Corrupt delta byte fails CRC32 verification
        let mut bad_delta = delta.clone();
        let last = bad_delta.len() - 1;
        bad_delta[last] ^= 0x01;
        let mut patched_bad = p1;
        assert!(matches!(
            apply_page_delta(&mut patched_bad, &bad_delta, 3),
            Err(StorageError::CorruptChecksum { page_id: 3, .. })
        ));

        // Out-of-bounds offset fails closed without panicking
        let mut oob = Vec::new();
        oob.extend_from_slice(&1u16.to_le_bytes());
        oob.extend_from_slice(&(PAGE_SIZE as u16 - 2).to_le_bytes());
        oob.extend_from_slice(&4u16.to_le_bytes());
        oob.extend_from_slice(&[1, 2, 3, 4]);
        let mut patched_oob = p1;
        assert!(matches!(
            apply_page_delta(&mut patched_oob, &oob, 3),
            Err(StorageError::CorruptWal(_))
        ));

        // Truncated payload fails closed
        for cut in 0..delta.len() {
            let mut tmp = p1;
            assert!(apply_page_delta(&mut tmp, &delta[..cut], 3).is_err());
        }
    }

    #[test]
    fn file_wal_store_preallocation_recovers_zero_tail_and_every_torn_cut() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rustsql_wal_prealloc_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut sb = Superblock::new_empty();
        sb.total_pages = 3;
        sb.generation = 2;
        let p0 = sb.encode_page_with_lsn(3);
        let p1 = make_valid_leaf(1, 3, 0x33);
        let p2 = make_valid_leaf(2, 3, 0x77);
        let hdr = WalHeader::new(1).encode();

        let mut tx1 = Vec::new();
        encode_fpi_frame(&mut tx1, 1, 1, 1, 0, &p0);
        encode_fpi_frame(&mut tx1, 1, 2, 1, 1, &p1);
        encode_commit_frame(&mut tx1, 1, 3, 1);

        let committed_len: u64;
        {
            let mut wal = FileWalStore::open(&dir).unwrap();
            wal.reset(&hdr).unwrap();
            assert_eq!(wal.len().unwrap(), WAL_HEADER_SIZE as u64);
            assert_eq!(
                std::fs::metadata(wal.path()).unwrap().len(),
                WAL_HEADER_SIZE as u64
            );

            committed_len = wal.append(&tx1).unwrap();
            wal.sync_data().unwrap();
            assert_eq!(committed_len, (WAL_HEADER_SIZE + tx1.len()) as u64);
            assert_eq!(wal.len().unwrap(), committed_len);
            // Physical file preallocated to 64 KiB on ext4/NTFS, exact length on macOS APFS (CoW).
            #[cfg(not(target_os = "macos"))]
            assert_eq!(
                std::fs::metadata(wal.path()).unwrap().len(),
                WAL_PREALLOC_INITIAL_BYTES
            );
            #[cfg(target_os = "macos")]
            assert_eq!(std::fs::metadata(wal.path()).unwrap().len(), committed_len);
        }

        // 1. Clean zero-tail recovery after SIGKILL replays tx1 and truncates preallocated zeros.
        {
            let mut ps = MemPageStore::new();
            let mut wal = FileWalStore::open(&dir).unwrap();
            let report = recover(&mut ps, &mut wal).unwrap();
            assert_eq!(report.replayed_txs, 1);
            assert_eq!(report.replayed_pages, 2);
            assert_eq!(report.last_lsn, 3);
            #[cfg(not(target_os = "macos"))]
            assert_eq!(
                report.truncated_tail_bytes,
                WAL_PREALLOC_INITIAL_BYTES - committed_len
            );
            #[cfg(target_os = "macos")]
            assert_eq!(report.truncated_tail_bytes, 0);
            assert_eq!(wal.len().unwrap(), committed_len);
            assert_eq!(std::fs::metadata(wal.path()).unwrap().len(), committed_len);
        }

        // 2. Every single torn byte cut of a subsequent uncommitted tx written into a 64 KiB
        //    preallocated zero tail must recover cleanly without false CorruptWal/CorruptChecksum!
        let mut tx2 = Vec::new();
        encode_fpi_frame(&mut tx2, 1, 4, 2, 2, &p2);
        encode_commit_frame(&mut tx2, 1, 5, 2);

        let mut base_prealloc = vec![0u8; WAL_PREALLOC_INITIAL_BYTES as usize];
        base_prealloc[..WAL_HEADER_SIZE].copy_from_slice(&hdr);
        base_prealloc[WAL_HEADER_SIZE..WAL_HEADER_SIZE + tx1.len()].copy_from_slice(&tx1);

        // Test every header/magic/boundary cut + sampled payload cuts + full FPI + partial Commit!
        let mut cuts: Vec<usize> = (1..=40).collect();
        cuts.extend([
            512,
            4096,
            WAL_FRAME_HEADER_SIZE + PAGE_SIZE,
            WAL_FRAME_HEADER_SIZE + PAGE_SIZE + 2,
            WAL_FRAME_OVERHEAD + PAGE_SIZE,
            WAL_FRAME_OVERHEAD + PAGE_SIZE + 1,
            WAL_FRAME_OVERHEAD + PAGE_SIZE + 2,
            WAL_FRAME_OVERHEAD + PAGE_SIZE + 12,
            WAL_FRAME_OVERHEAD + PAGE_SIZE + 20,
            WAL_FRAME_OVERHEAD + PAGE_SIZE + 31,
            tx2.len() - 1,
        ]);
        for cut in cuts {
            let mut ps = MemPageStore::new();
            let mut wal = MemWalStore::new();
            let mut img = base_prealloc.clone();
            let start = WAL_HEADER_SIZE + tx1.len();
            img[start..start + cut].copy_from_slice(&tx2[..cut]);
            wal.raw_bytes_mut().extend_from_slice(&img);
            let report = recover(&mut ps, &mut wal)
                .unwrap_or_else(|e| panic!("torn cut {cut} into prealloc zeros failed: {e:?}"));
            assert_eq!(report.replayed_txs, 1, "cut={cut}");
            assert_eq!(report.last_lsn, 3, "cut={cut}");
            assert_eq!(wal.len().unwrap(), committed_len, "cut={cut}");
        }

        // 3. Torn terminal Checkpoint frame written into a preallocated zero tail MUST also
        //    recover cleanly at every cut 1..cp_frame.len() (including header-only / payload / CRC).
        let mut cp_frame = Vec::new();
        encode_checkpoint_frame(&mut cp_frame, 1, 4, 3);
        for cut in 1..cp_frame.len() {
            let mut ps = MemPageStore::new();
            let mut wal = MemWalStore::new();
            let mut img = base_prealloc.clone();
            let start = WAL_HEADER_SIZE + tx1.len();
            img[start..start + cut].copy_from_slice(&cp_frame[..cut]);
            wal.raw_bytes_mut().extend_from_slice(&img);
            let report = recover(&mut ps, &mut wal).unwrap_or_else(|e| {
                panic!("torn checkpoint cut {cut} into prealloc zeros failed: {e:?}")
            });
            assert_eq!(report.replayed_txs, 1, "cp_cut={cut}");
            assert_eq!(report.last_lsn, 3, "cp_cut={cut}");
            assert_eq!(wal.len().unwrap(), committed_len, "cp_cut={cut}");
        }

        // 4. Interior bitflip inside committed tx1 in a preallocated zero-tailed file MUST still
        //    fail closed with CorruptChecksum!
        {
            let mut ps = MemPageStore::new();
            let mut wal = MemWalStore::new();
            let mut img = base_prealloc.clone();
            img[WAL_HEADER_SIZE + WAL_FRAME_HEADER_SIZE + 100] ^= 0x01;
            wal.raw_bytes_mut().extend_from_slice(&img);
            let err = recover(&mut ps, &mut wal).unwrap_err();
            assert!(
                matches!(err, StorageError::CorruptChecksum { .. }),
                "expected CorruptChecksum on interior bitflip in prealloc WAL, got {err:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
