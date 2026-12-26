use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::storage::disk::{self, File, OpenOptions};
use crate::storage::format::{
    PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, PageType, StorageError, Superblock,
    format_timeline_id_hex, parse_timeline_id_hex, verify_page,
};
use crate::storage::pager::{PageStore, PageWriter, is_disk_full, open_private_file};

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

/// Discriminant byte for UTC-timestamped commit WAL frames (`8`-byte LE `i64` UTC microseconds;
/// backwards-compatible with `RSQLWAL1` v1 alongside legacy 0-byte `Commit = 2`).
pub const WAL_KIND_COMMIT_TIMED: u8 = 6;

/// Metadata sidecar JSON format version written for each archived WAL segment.
pub const WAL_ARCHIVE_META_VERSION: u32 = 1;

/// Durable per-data-directory WAL archive binding filename (`<data_dir>/rustsql.archive.json`).
pub const WAL_ARCHIVE_CONFIG_FILE: &str = "rustsql.archive.json";

/// Format version written inside `rustsql.archive.json`.
const WAL_ARCHIVE_CONFIG_VERSION: u32 = 1;

/// Filename suffix for live WAL snapshots (`wal-{gen:020}.live.wal`) that never collide with
/// completed archived WAL segments (`wal-{gen:020}.wal`).
pub const WAL_LIVE_SNAPSHOT_SUFFIX: &str = ".live.wal";

/// Crash-safe prune marker written atomically before unlinking pruned archive segments.
const PRUNE_MARKER_FILE: &str = ".prune-in-progress";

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
    CommitTimed = WAL_KIND_COMMIT_TIMED,
}

impl WalFrameKind {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FpiPage),
            2 => Some(Self::Commit),
            3 => Some(Self::Rollback),
            4 => Some(Self::Checkpoint),
            WAL_KIND_PAGE_DELTA => Some(Self::PageDelta),
            WAL_KIND_COMMIT_TIMED => Some(Self::CommitTimed),
            _ => None,
        }
    }

    pub const fn expected_payload_len(self) -> Option<usize> {
        match self {
            Self::FpiPage => Some(PAGE_SIZE),
            Self::Commit | Self::Rollback => Some(0),
            Self::Checkpoint | Self::CommitTimed => Some(8),
            Self::PageDelta => None,
        }
    }

    pub const fn is_valid_payload_len(self, len: usize) -> bool {
        match self {
            Self::FpiPage => len == PAGE_SIZE,
            Self::Commit | Self::Rollback => len == 0,
            Self::Checkpoint | Self::CommitTimed => len == 8 || len == 24,
            Self::PageDelta => len >= 2 && len <= MAX_PAGE_DELTA_PAYLOAD_LEN,
        }
    }
}

/// Encodes contiguous byte differences from `prev` to `next` as:
/// `[run_count: u16 LE]` followed by `run_count` entries of `[offset: u16 LE, len: u16 LE, bytes[len]]`.
///
/// Adjacent differing runs separated by `<= 4` unchanged bytes are coalesced into a single run to
/// avoid paying an extra 4-byte run header.
pub fn encode_page_delta(prev: &[u8; PAGE_SIZE], next: &[u8; PAGE_SIZE]) -> Vec<u8> {
    const WORD: usize = 8;
    const BLOCK: usize = 64;
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&0u16.to_le_bytes()); // placeholder for run_count
    let mut run_count: u16 = 0;
    let mut run: Option<(usize, usize)> = None;
    let mut close = |(start, end): (usize, usize)| {
        out.extend_from_slice(&(start as u16).to_le_bytes());
        out.extend_from_slice(&((end - start) as u16).to_le_bytes());
        out.extend_from_slice(&next[start..end]);
        run_count += 1;
    };

    let (prev_blocks, next_blocks) = (prev.as_chunks::<BLOCK>().0, next.as_chunks::<BLOCK>().0);
    for (number, (before, after)) in prev_blocks.iter().zip(next_blocks).enumerate() {
        // Without a call or a branch for each part of the block: most blocks are equal.
        let words = before
            .as_chunks::<WORD>()
            .0
            .iter()
            .zip(after.as_chunks::<WORD>().0);
        if words.fold(0, |all, (a, b)| {
            all | (u64::from_ne_bytes(*a) ^ u64::from_ne_bytes(*b))
        }) == 0
        {
            continue;
        }
        let block = number * BLOCK;
        for at in (block..block + BLOCK).step_by(WORD) {
            let word = |page: &[u8; PAGE_SIZE]| {
                u64::from_le_bytes(page[at..at + WORD].try_into().expect("eight bytes"))
            };
            let mut changed = word(prev) ^ word(next);
            if changed == 0 {
                continue;
            }
            // The changed bytes of most words are one run, which needs no look at each of them: a
            // longer gap between two of them has all of the four bytes in the middle.
            const { assert!(DELTA_COALESCE_GAP == 4) };
            let first = at + changed.trailing_zeros() as usize / 8;
            let end = at + WORD - changed.leading_zeros() as usize / 8;
            if changed & 0x0000_FFFF_FFFF_0000 != 0 || end - first <= DELTA_COALESCE_GAP + 2 {
                run = match run {
                    Some((start, before)) if first - before <= DELTA_COALESCE_GAP => {
                        Some((start, end))
                    }
                    open => {
                        open.into_iter().for_each(&mut close);
                        Some((first, end))
                    }
                };
                continue;
            }
            while changed != 0 {
                let byte = changed.trailing_zeros() as usize / 8;
                changed &= !(0xFF << (byte * 8));
                let byte = at + byte;
                run = match run {
                    Some((start, end)) if byte - end <= DELTA_COALESCE_GAP => {
                        Some((start, byte + 1))
                    }
                    open => {
                        open.into_iter().for_each(&mut close);
                        Some((byte, byte + 1))
                    }
                };
            }
        }
    }
    run.into_iter().for_each(&mut close);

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

/// Appends one UTC-timestamped `CommitTimed` WAL frame (`44` bytes) into `out`.
///
/// `commit_ts_us` is UTC microseconds since Unix epoch (`crate::types::current_utc_datetime_us_precise`).
pub fn encode_commit_timed_frame(
    out: &mut Vec<u8>,
    wal_generation: u64,
    lsn: u64,
    tx_id: u64,
    commit_ts_us: i64,
) {
    encode_frame(
        out,
        wal_generation,
        lsn,
        tx_id,
        WalFrameKind::CommitTimed,
        0,
        &commit_ts_us.to_le_bytes(),
    );
}

/// Appends one UTC-timestamped `CommitTimed` WAL frame carrying an optional non-zero 128-bit
/// database `timeline_id` (`60` bytes with timeline, or `44` bytes legacy format when `timeline_id`
/// is all-zero).
pub fn encode_commit_timed_with_timeline_frame(
    out: &mut Vec<u8>,
    wal_generation: u64,
    lsn: u64,
    tx_id: u64,
    commit_ts_us: i64,
    timeline_id: [u8; 16],
) {
    if timeline_id == [0u8; 16] {
        encode_commit_timed_frame(out, wal_generation, lsn, tx_id, commit_ts_us);
    } else {
        let mut payload = [0u8; 24];
        payload[0..8].copy_from_slice(&commit_ts_us.to_le_bytes());
        payload[8..24].copy_from_slice(&timeline_id);
        encode_frame(
            out,
            wal_generation,
            lsn,
            tx_id,
            WalFrameKind::CommitTimed,
            0,
            &payload,
        );
    }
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

/// The log from `first` to `last` (LSNs) was written with one sync, a group commit, and no commit
/// record in it is newer than `until_us`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Batch {
    pub(crate) first: u64,
    pub(crate) last: u64,
    pub(crate) until_us: i64,
}

/// A commit that joins others that wait to be written holds one or two batch markers. A marker is
/// a `PageDelta` of a page that the commit changed, and it changes nothing: its runs are empty,
/// which [`encode_page_delta`] never writes, and where they start are digits of three numbers,
/// how many LSNs the batch goes back and ahead from the marker, and `until_us`. So every reader
/// of the log, also of an older build, applies it without effect.
const BATCH_MARKER_RUNS: usize = 8;
const BATCH_MARKER_PAYLOAD_LEN: usize = 2 + BATCH_MARKER_RUNS * 4;
/// The bits that the start of a run can carry: it is at most `PAGE_SIZE`.
const BATCH_DIGIT_BITS: u32 = PAGE_SIZE.trailing_zeros();
/// Digits of the two distances, and of the time.
const BATCH_NUMBER_DIGITS: [usize; 3] = [2, 2, 4];

fn batch_marker_payload(lsn: u64, batch: Batch) -> [u8; BATCH_MARKER_PAYLOAD_LEN] {
    let numbers = [
        lsn.saturating_sub(batch.first),
        batch.last.saturating_sub(lsn),
        u64::try_from(batch.until_us).unwrap_or(0),
    ];
    let mut payload = [0u8; BATCH_MARKER_PAYLOAD_LEN];
    payload[0..2].copy_from_slice(&(BATCH_MARKER_RUNS as u16).to_le_bytes());
    let mut runs = payload[2..].as_chunks_mut::<4>().0.iter_mut();
    for (number, digits) in numbers.into_iter().zip(BATCH_NUMBER_DIGITS) {
        // A number that does not fit would say less, which only makes recovery refuse.
        let number = number.min((1 << (digits as u32 * BATCH_DIGIT_BITS)) - 1);
        for (at, run) in (0..digits).zip(&mut runs) {
            let digit = (number >> (at as u32 * BATCH_DIGIT_BITS)) as u16 % PAGE_SIZE as u16;
            run[0..2].copy_from_slice(&digit.to_le_bytes());
        }
    }
    payload
}

/// What the `PageDelta` payload of a frame at `lsn` says, if it is a batch marker.
pub(crate) fn batch_of_marker(payload: &[u8], lsn: u64) -> Option<Batch> {
    if payload.len() != BATCH_MARKER_PAYLOAD_LEN
        || payload[0..2] != (BATCH_MARKER_RUNS as u16).to_le_bytes()
    {
        return None;
    }
    let mut runs = payload[2..].as_chunks::<4>().0.iter();
    let mut numbers = [0u64; 3];
    for (number, digits) in numbers.iter_mut().zip(BATCH_NUMBER_DIGITS) {
        for (at, run) in (0..digits).zip(&mut runs) {
            let digit = u16::from_le_bytes([run[0], run[1]]);
            if run[2..4] != [0, 0] || usize::from(digit) >= PAGE_SIZE {
                return None;
            }
            *number |= u64::from(digit) << (at as u32 * BATCH_DIGIT_BITS);
        }
    }
    let [back, ahead, until_us] = numbers;
    Some(Batch {
        first: lsn.checked_sub(back)?,
        last: lsn.checked_add(ahead)?,
        until_us: until_us as i64,
    })
}

/// Appends one batch marker into `out`, on a page that the transaction has a frame of before it.
pub(crate) fn encode_batch_marker_frame(
    out: &mut Vec<u8>,
    wal_generation: u64,
    lsn: u64,
    tx_id: u64,
    page_id: u32,
    batch: Batch,
) {
    let payload = batch_marker_payload(lsn, batch);
    encode_page_delta_frame(out, wal_generation, lsn, tx_id, page_id, &payload);
}

/// Sets where and when the batch ends in the marker at the start of `frame`, which was encoded
/// before that was known.
pub(crate) fn seal_batch_marker(frame: &mut [u8], wal_generation: u64, last: u64, until_us: i64) {
    let lsn = u64::from_le_bytes(frame[4..12].try_into().expect("eight bytes"));
    let payload = WAL_FRAME_HEADER_SIZE..WAL_FRAME_HEADER_SIZE + BATCH_MARKER_PAYLOAD_LEN;
    let Some(batch) = batch_of_marker(&frame[payload.clone()], lsn) else {
        debug_assert!(false, "not a batch marker");
        return;
    };
    let batch = Batch {
        last,
        until_us,
        ..batch
    };
    let crc_at = payload.end;
    frame[payload].copy_from_slice(&batch_marker_payload(lsn, batch));
    let crc = compute_frame_crc32(wal_generation, &frame[..crc_at]);
    frame[crc_at..crc_at + WAL_FRAME_TRAILER_SIZE].copy_from_slice(&crc.to_le_bytes());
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

/// Appends one `Checkpoint` WAL frame carrying an optional non-zero 128-bit database
/// `timeline_id` (`60` bytes with timeline, or `44` bytes legacy format when `timeline_id` is
/// all-zero).
pub fn encode_checkpoint_with_timeline_frame(
    out: &mut Vec<u8>,
    wal_generation: u64,
    lsn: u64,
    checkpoint_lsn: u64,
    timeline_id: [u8; 16],
) {
    if timeline_id == [0u8; 16] {
        encode_checkpoint_frame(out, wal_generation, lsn, checkpoint_lsn);
    } else {
        let mut payload = [0u8; 24];
        payload[0..8].copy_from_slice(&checkpoint_lsn.to_le_bytes());
        payload[8..24].copy_from_slice(&timeline_id);
        encode_frame(
            out,
            wal_generation,
            lsn,
            0,
            WalFrameKind::Checkpoint,
            0,
            &payload,
        );
    }
}

pub(crate) fn parse_commit_timed_payload(
    payload: &[u8],
    offset: usize,
) -> Result<(i64, Option<[u8; 16]>), StorageError> {
    let ts = i64::from_le_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]);
    if payload.len() == 8 {
        return Ok((ts, None));
    }
    debug_assert_eq!(payload.len(), 24);
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&payload[8..24]);
    if tid == [0u8; 16] {
        return Err(StorageError::CorruptWal(format!(
            "CommitTimed frame has all-zero timeline_id in 24-byte payload at offset {offset}"
        )));
    }
    Ok((ts, Some(tid)))
}

pub(crate) fn parse_checkpoint_payload(
    payload: &[u8],
    offset: usize,
) -> Result<(u64, Option<[u8; 16]>), StorageError> {
    let cp_lsn = u64::from_le_bytes([
        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
        payload[7],
    ]);
    if payload.len() == 8 {
        return Ok((cp_lsn, None));
    }
    debug_assert_eq!(payload.len(), 24);
    let mut tid = [0u8; 16];
    tid.copy_from_slice(&payload[8..24]);
    if tid == [0u8; 16] {
        return Err(StorageError::CorruptWal(format!(
            "Checkpoint frame has all-zero timeline_id in 24-byte payload at offset {offset}"
        )));
    }
    Ok((cp_lsn, Some(tid)))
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

    /// Takes the room that [`Self::reset`] to `header` needs, so that a full disk is found before
    /// anything depends on it. After [`StorageError::DiskFull`] the log is as it was.
    fn prepare_reset(&mut self, _header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        Ok(())
    }

    /// Recycles the WAL to a fresh 32-byte header and syncs metadata durably.
    /// [`StorageError::DiskFull`]: the log is as it was, and this can be tried again. After any
    /// other error nobody knows what the log holds.
    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError>;

    /// Returns `true` if `reset_with_wal_observer` buffers the completed WAL once and invokes
    /// its observer callback before truncating (single-pass optimization for `ArchivingWalStore`).
    fn observes_wal_on_reset(&self) -> bool {
        false
    }

    /// Recycles the WAL to a fresh 32-byte header, optionally passing the validated completed WAL
    /// bytes once to `on_complete_wal` after any internal archiving succeeds and before truncation.
    fn reset_with_wal_observer(
        &mut self,
        header: &[u8; WAL_HEADER_SIZE],
        _on_complete_wal: &mut dyn FnMut(&[u8]),
    ) -> Result<(), StorageError> {
        self.reset(header)
    }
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
    /// The next log, made and synced but not yet under the log's name.
    next: Option<NextLog>,
}

/// `rustsql.wal.new` with `header`, and the name it is to take.
struct NextLog {
    header: [u8; WAL_HEADER_SIZE],
    file: File,
    new_path: PathBuf,
    path: PathBuf,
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
        let file = open_private_file(&path)?;
        let file_len = file.metadata()?.len();
        Ok(Self {
            path,
            file,
            write_pos: file_len,
            allocated_len: file_len,
            cursor_at_write_pos: false,
            next: None,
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
            disk::sync_dir(parent)?;
        }
        Ok(())
    }

    /// Makes the file that is to take the log's place. `None` when no second file can be made
    /// here, in a directory that takes none, say.
    fn make_next_log(
        &self,
        header: &[u8; WAL_HEADER_SIZE],
    ) -> Result<Option<NextLog>, StorageError> {
        // The log itself, where the name in the data directory is a link to it.
        let path = fs::canonicalize(&self.path)?;
        let new_path = path.with_extension("wal.new");
        let made = open_private_file(&new_path).and_then(|mut file| {
            file.set_len(0)?;
            file.set_permissions(self.file.metadata()?.permissions())?;
            file.write_all(header)?;
            Ok(file)
        });
        let failed = |err: io::Error| {
            let _ = disk::remove_file(&new_path);
            match is_disk_full(&err) {
                true => StorageError::DiskFull(err.to_string()),
                false => StorageError::Io(err),
            }
        };
        let file = match made {
            Ok(file) => file,
            Err(err) => {
                return match failed(err) {
                    err @ StorageError::DiskFull(_) => Err(err),
                    _ => Ok(None),
                };
            }
        };
        // A failed sync of a file that is thrown away does no harm.
        file.sync_all().map_err(failed)?;
        Ok(Some(NextLog {
            header: *header,
            file,
            new_path,
            path,
        }))
    }

    /// Puts a new file holding only `header` in place of the log, so that a crash leaves either the
    /// completed log or the new one. Cutting the log in place can leave an empty file, and that has
    /// lost its generation number. `false`: no second file could be made, and the log is as it was.
    /// With a file from [`WalStore::prepare_reset`], a full disk is an error instead.
    fn replace_file(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<bool, StorageError> {
        let prepared = self.next.take().filter(|next| next.header == *header);
        let was_prepared = prepared.is_some();
        let next = match prepared {
            Some(next) => next,
            None => match self.make_next_log(header) {
                Ok(Some(next)) => next,
                Ok(None) | Err(StorageError::DiskFull(_)) => return Ok(false),
                Err(err) => return Err(err),
            },
        };
        if let Err(err) = disk::rename(&next.new_path, &next.path) {
            let _ = disk::remove_file(&next.new_path);
            return match was_prepared && is_disk_full(&err) {
                true => Err(StorageError::DiskFull(err.to_string())),
                false => Ok(false),
            };
        }
        self.file = next.file;
        self.set_only_header();
        #[cfg(unix)]
        if let Some(parent) = next.path.parent() {
            disk::sync_dir(parent)?;
        }
        Ok(true)
    }

    fn set_only_header(&mut self) {
        self.write_pos = WAL_HEADER_SIZE as u64;
        self.allocated_len = WAL_HEADER_SIZE as u64;
        self.cursor_at_write_pos = true;
    }

    /// Progressively zero-fills and metadata-syncs `rustsql.wal` in geometric chunks so hot
    /// commits never extend `i_size` or allocate blocks during `sync_data()`.
    ///
    /// Disabled on macOS APFS (Copy-on-Write), where zero-filling extents adds extra
    /// `F_FULLFSYNC`s and zero-writes without avoiding block allocation.
    ///
    /// Fails only if a sync failed. Without room for the zeros the log just grows as it is written.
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
            if self.file.write_all(&ZERO_BUF[..chunk]).is_err() {
                let _ = self.file.set_len(self.allocated_len);
                return Ok(());
            }
            remaining -= chunk as u64;
        }
        // The system reports a failed write-back only once: the next sync would succeed without
        // what was lost.
        if let Err(err) = self.file.sync_all() {
            let _ = self.file.set_len(self.allocated_len);
            return Err(StorageError::WalHalted(format!(
                "{WAL_FILE_NAME} could not be synced: {err}"
            )));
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
            self.preallocate_for(needed_end)?;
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

    fn prepare_reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        if self.next.as_ref().is_none_or(|next| next.header != *header) {
            self.next = None;
            self.next = self.make_next_log(header)?;
        }
        Ok(())
    }

    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        if self.replace_file(header)? {
            return Ok(());
        }
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(header)?;
        self.set_only_header();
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
    /// If the recovered WAL ends in a checkpoint, the LSN stored in that frame.
    pub trailing_checkpoint_lsn: Option<u64>,
    /// Maximum UTC microsecond commit timestamp seen in `CommitTimed` frames (`None` if none).
    pub last_commit_ts_us: Option<i64>,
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

/// Refuses a data directory whose database was in use but whose log is gone: the commits since the
/// last checkpoint were only there. A WAL archive does not replace it: it gets a log when that is
/// complete, and nothing else says whether the lost one had commits, not even after a clean stop. An
/// empty log is how the operator gives them up.
///
/// A crash while the directory was being created can leave a new database without its log. The
/// settings of an archive and the accounts are written after the log.
///
/// Refuses the remains of a restore, too, that was cut before it moved the first file into `dir`:
/// a start would make a new, empty database there.
pub(crate) fn check_log_present(dir: &Path) -> Result<(), StorageError> {
    let db = dir.join(crate::storage::pager::DB_FILE_NAME);
    if std::fs::metadata(&db).map_or(0, |meta| meta.len()) == 0
        && let Ok(entries) = std::fs::read_dir(dir)
        && let Some(stage) = entries
            .filter_map(|entry| Some(entry.ok()?.file_name()))
            .find(|name| {
                name.to_string_lossy()
                    .starts_with(".rustsql-restore-stage-")
            })
    {
        return Err(StorageError::CorruptWal(format!(
            "'{}' holds an interrupted restore ({}); discard it and restore into a fresh directory",
            dir.display(),
            stage.to_string_lossy()
        )));
    }
    if dir.join(WAL_FILE_NAME).exists() {
        return Ok(());
    }
    let is_archived = dir.join(WAL_ARCHIVE_CONFIG_FILE).exists();
    let mut page0 = [0u8; PAGE_SIZE];
    let superblock = File::open(&db)
        .and_then(|mut file| file.read_exact(&mut page0))
        .ok()
        .and_then(|()| Superblock::decode_without_size_check(&page0).ok());
    let Some((superblock, _)) = superblock else {
        return Ok(()); // no database yet, or a damaged one, which its own checks report
    };
    // `log_generation` says that the log was there, from the time the database was created.
    let may_have_had_none = superblock.checkpoint_lsn == 0 && superblock.log_generation == 0;
    if may_have_had_none && !is_archived && !dir.join("rustsql.auth").exists() {
        return Ok(());
    }
    let remedy = if super::standby::read_standby_marker(dir).is_ok_and(|marker| marker.is_some()) {
        "set the replica up again with `rustsql replica-init` from a backup of its primary"
    } else if is_archived {
        "restore a backup and replay the WAL archive into a new directory (`rustsql restore --backup-dir <DIR> --target-dir <DIR> --wal-archive <DIR>`), which brings back every commit that the archive has"
    } else {
        "restore the directory from a backup"
    };
    Err(StorageError::CorruptWal(format!(
        "{WAL_FILE_NAME} is missing in '{}': it held the commits since the last checkpoint. Put it back, or {remedy}. To give those commits up and open the database as of its last checkpoint, create an empty {WAL_FILE_NAME}",
        dir.display()
    )))
}

/// `true` if `wal` is a never-recycled first generation starting at LSN 1, so replaying it onto an
/// empty database file rebuilds everything ever committed.
pub(crate) fn holds_complete_history(wal: &[u8]) -> bool {
    WalHeader::decode_and_verify(wal).is_ok_and(|header| {
        header.wal_generation == 1
            && matches!(
                try_parse_frame(wal, WAL_HEADER_SIZE, 1),
                FrameParse::Valid(frame) if frame.lsn == 1
            )
    })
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

/// Public metadata for one verified WAL frame scanned by replication seek/receive logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalFrameRef {
    pub lsn: u64,
    pub tx_id: u64,
    pub kind: WalFrameKind,
    pub page_id: u32,
    pub payload_start: usize,
    pub payload_len: usize,
    pub total_len: usize,
}

/// Outcome of scanning one frame at `pos` inside a generation-salted WAL byte slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalFrameScan {
    Valid(WalFrameRef),
    EndOfWal,
    Truncated,
    Corrupt(String),
}

/// Scans and verifies one WAL frame at byte offset `pos` using `try_parse_frame`.
pub fn scan_wal_frame(wal: &[u8], pos: usize, wal_generation: u64) -> WalFrameScan {
    match try_parse_frame(wal, pos, wal_generation) {
        FrameParse::Valid(f) => WalFrameScan::Valid(WalFrameRef {
            lsn: f.lsn,
            tx_id: f.tx_id,
            kind: f.kind,
            page_id: f.page_id,
            payload_start: f.payload_start,
            payload_len: f.payload_len,
            total_len: f.total_len,
        }),
        FrameParse::ZeroTail => WalFrameScan::EndOfWal,
        FrameParse::Truncated => WalFrameScan::Truncated,
        FrameParse::CrcMismatch {
            page_id,
            expected,
            actual,
            kind,
            tx_id,
            ..
        } => WalFrameScan::Corrupt(format!(
            "WAL frame CRC mismatch for {:?} tx={tx_id} page={page_id}: expected 0x{expected:08x}, got 0x{actual:08x}",
            kind
        )),
        FrameParse::InvalidHeader(msg) => WalFrameScan::Corrupt(msg),
    }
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

/// What the damage in a log is the end of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TornTail {
    /// The last transaction.
    Commit,
    /// The last transaction and those that were written with it in one group commit.
    Batch,
}

/// What is intact before a damaged frame.
struct BeforeDamage {
    prev_lsn: u64,
    /// The first LSN of the first damaged transaction, if the log or the database tells.
    first_damaged: Option<u64>,
    /// The transaction with frames but no commit.
    open_tx: Option<u64>,
    last_tx_id: u64,
    /// What the last batch marker says.
    batch: Option<Batch>,
}

/// Whether the damage at `pos` is in the last write of the log, cut by a power failure. One
/// commit, or one batch of commits, is written with one sync, and until the sync its sectors
/// reach the disk in any order, so frames of it (commits too) can follow a sector that still
/// holds the zeros of an unwritten log. Nothing in it was acknowledged. Anything else after the
/// damage may be from a later write, which was only made once everything before it was durable.
///
/// Frames after the damage are of the same write if they are all of the first damaged
/// transaction. Or else a batch marker says what was written together: it has to take in the
/// first damaged transaction, and every frame and commit after the damage. The time of the commits
/// counts as well as their LSNs: after a recovery that cut a batch short, new commits get the
/// LSNs that the markers before them claim, but a later time.
fn torn_tail(
    wal: &[u8],
    pos: usize,
    wal_generation: u64,
    before: BeforeDamage,
) -> Option<TornTail> {
    // Any damaged frame of the write can show the unwritten sector: what one lost may say too
    // little.
    let mut unwritten = holds_unwritten_sector(wal, pos, wal_generation);
    let magic = WAL_FRAME_MAGIC.to_le_bytes();
    let damaged_tx = before
        .open_tx
        .or((before.last_tx_id > 0).then_some(before.last_tx_id + 1));
    let mut lsn = before.prev_lsn;
    // The one transaction, if only one is found.
    let mut tx = damaged_tx;
    let mut committed = false;
    let mut one_transaction = true;
    let takes_in = |batch: &Batch| {
        (before.first_damaged).is_some_and(|first| batch.first <= first && first <= batch.last)
    };
    // The newest marker whose batch has the first damaged transaction.
    let mut batch = before.batch.filter(takes_in);
    // The time of the newest commit after the damage, the newest there is if it says none.
    let mut until_us = 0;
    let mut at = pos + 1;
    while at < wal.len() {
        let starts = wal[at..].starts_with(&magic);
        let frame = match starts {
            true => try_parse_frame(wal, at, wal_generation),
            false => FrameParse::Truncated,
        };
        let FrameParse::Valid(frame) = frame else {
            unwritten = unwritten
                || (starts
                    && is_header_of(wal, at, damaged_tx, lsn, batch.is_some())
                    && holds_unwritten_sector(wal, at, wal_generation));
            at += 1;
            continue;
        };
        let payload = &wal[frame.payload_start..frame.payload_start + frame.payload_len];
        let is_commit = match frame.kind {
            WalFrameKind::Commit | WalFrameKind::CommitTimed => true,
            WalFrameKind::FpiPage => false,
            WalFrameKind::PageDelta => {
                if let Some(found) = batch_of_marker(payload, frame.lsn) {
                    if takes_in(&found) {
                        batch = Some(found);
                    } else if (before.first_damaged).is_none_or(|first| found.first > first) {
                        return None; // of a later batch
                    }
                }
                false
            }
            WalFrameKind::Checkpoint | WalFrameKind::Rollback => return None,
        };
        if frame.lsn <= lsn {
            return None;
        }
        one_transaction &= !committed && *tx.get_or_insert(frame.tx_id) == frame.tx_id;
        lsn = frame.lsn;
        committed = is_commit;
        if is_commit {
            let time = parse_commit_timed_payload(payload, at).map_or(i64::MAX, |(time, _)| time);
            until_us = time.max(until_us);
        }
        at += frame.total_len;
    }
    if std::env::var_os("DBG_TORN").is_some() {
        let ok = unwritten && (one_transaction || batch.is_some_and(|batch| lsn <= batch.last && until_us <= batch.until_us));
        if !ok && lsn > before.prev_lsn {
            static DUMPS: AtomicU64 = AtomicU64::new(0); let n = DUMPS.fetch_add(1, Ordering::Relaxed); if let Ok(dir) = std::env::var("DBG_DUMP") { if !unwritten && n < 400 { let _ = std::fs::write(format!("{dir}/dbg_{pos}_{n}.wal"), wal); } } eprintln!("DBG pos={pos} unwritten={unwritten} one={one_transaction} batch={} lsnok={} timeok={} marker_before={}", batch.is_some(), batch.is_some_and(|b| lsn <= b.last), batch.is_some_and(|b| until_us <= b.until_us), before.batch.is_some());
        }
    }
    if !unwritten {
        return None;
    }
    if one_transaction {
        return Some(TornTail::Commit);
    }
    batch
        .is_some_and(|batch| lsn <= batch.last && until_us <= batch.until_us)
        .then_some(TornTail::Batch)
}

/// Whether the header at `at`, of a frame that does not check out, comes after `lsn` and names
/// transaction `tx`, or a later one of its batch. Data of a row can look like the start of a
/// frame.
fn is_header_of(wal: &[u8], at: usize, tx: Option<u64>, lsn: u64, in_batch: bool) -> bool {
    let number = |from: usize| {
        wal.get(at + from..at + from + 8)
            .map(|bytes| u64::from_le_bytes(bytes.try_into().expect("eight bytes")))
    };
    let of_tx = |tx| number(12).is_some_and(|found| found == tx || in_batch && found > tx);
    number(4).is_some_and(|found| found > lsn) && tx.is_some_and(of_tx)
}

/// Whether a disk sector of the damaged frame at `pos` was never written: it is all zero, and the
/// frame needs other bytes there. The free space of a page is zero anyway and shows nothing.
fn holds_unwritten_sector(wal: &[u8], pos: usize, wal_generation: u64) -> bool {
    const SECTOR: usize = 512;
    // Bytes a sector must take from what is in use: a few zeros at its edge can be data.
    const ENOUGH: usize = 16;
    let is_zero = |from: usize| {
        wal.get(from..(from / SECTOR + 1) * SECTOR)
            .is_some_and(|sector| sector.iter().all(|&b| b == 0))
    };
    let next_sector = (pos / SECTOR + 1) * SECTOR;
    let payload = pos + WAL_FRAME_HEADER_SIZE;
    if is_zero(pos) || (next_sector < payload && is_zero(next_sector)) {
        return true;
    }
    let FrameParse::CrcMismatch {
        kind, frame_len, ..
    } = try_parse_frame(wal, pos, wal_generation)
    else {
        return false;
    };
    let crc = pos + frame_len - WAL_FRAME_TRAILER_SIZE;
    let in_use = match kind {
        WalFrameKind::FpiPage => page_bytes_in_use(&wal[payload..crc]),
        _ => [0..crc - payload, 0..0],
    };
    (next_sector..crc + WAL_FRAME_TRAILER_SIZE)
        .step_by(SECTOR)
        .filter(|&sector| is_zero(sector))
        .any(|sector| {
            sector + SECTOR >= crc + WAL_FRAME_TRAILER_SIZE
                || in_use.iter().any(|part| {
                    let start = sector.max(payload + part.start);
                    (sector + SECTOR).min(payload + part.end) >= start + ENOUGH
                })
        })
}

/// The parts of a page image that its header says are in use.
fn page_bytes_in_use(page: &[u8]) -> [std::ops::Range<usize>; 2] {
    let Ok(header) = PageHeader::decode(page, 0) else {
        return [0..PAGE_HEADER_SIZE, 0..0]; // the header is missing itself
    };
    let (low, high) = match header.page_type {
        PageType::Superblock => (100, PAGE_SIZE),
        PageType::FreeList => (PAGE_HEADER_SIZE, PAGE_SIZE),
        PageType::Overflow | PageType::CatalogPage => {
            (PAGE_HEADER_SIZE + header.aux0 as usize, PAGE_SIZE)
        }
        // Slots grow up from the header, cells down from the end.
        PageType::BTreeLeaf | PageType::BTreeInternal => (
            PAGE_HEADER_SIZE + (header.aux0 & 0xFFFF) as usize * 4,
            (header.aux0 >> 16) as usize,
        ),
    };
    [0..low.min(PAGE_SIZE), high.min(PAGE_SIZE)..PAGE_SIZE]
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

fn check_recovery_wal_timeline(
    effective_expected_tid: Option<[u8; 16]>,
    wal_seen_timeline: &mut Option<[u8; 16]>,
    wal_tid: [u8; 16],
    offset: usize,
    context: &str,
) -> Result<(), StorageError> {
    if let Some(exp_tid) = effective_expected_tid
        && exp_tid != wal_tid
    {
        return Err(StorageError::CorruptWal(format!(
            "WAL timeline mismatch {context} during recovery at offset {offset}: expected '{}', got '{}'",
            format_timeline_id_hex(exp_tid).unwrap_or_default(),
            format_timeline_id_hex(wal_tid).unwrap_or_default(),
        )));
    }
    if let Some(seen_tid) = *wal_seen_timeline
        && seen_tid != wal_tid
    {
        return Err(StorageError::CorruptWal(format!(
            "WAL timeline mismatch {context} during recovery at offset {offset}: conflicting timeline_id values in WAL"
        )));
    }
    *wal_seen_timeline = Some(wal_tid);
    Ok(())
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
    recover_with_expected_timeline(page_store, wal_store, None)
}

fn older_log(generation: u64, last_lsn: u64, checkpoint_lsn: u64) -> StorageError {
    StorageError::CorruptWal(format!(
        "{WAL_FILE_NAME} is older than rustsql.db: it is of generation {generation} and ends at LSN {last_lsn}, but the database was checkpointed at LSN {checkpoint_lsn}. The commits since then are not in it. Put the log back that belongs to this database, or restore a backup. To give those commits up, replace {WAL_FILE_NAME} by an empty file"
    ))
}

/// Page 0 and its LSN, `None` when there is none yet or a crash has torn it.
fn read_superblock(
    page_store: &mut dyn PageStore,
) -> Result<Option<(Superblock, u64)>, StorageError> {
    if page_store.raw_len()? < PAGE_SIZE as u64 {
        return Ok(None);
    }
    let mut page0 = Box::new([0u8; PAGE_SIZE]);
    Ok((page_store.read_page(0, &mut page0).ok())
        .and_then(|()| Superblock::decode_without_size_check(&page0).ok())
        .map(|(superblock, header)| (superblock, header.lsn)))
}

/// Executes double-crash-safe Redo WAL recovery directly on raw `PageStore` + `WalStore`
/// BEFORE `Pager::open()` validates Page 0, optionally enforcing an `expected_timeline_id`
/// (such as from a persisted `rustsql.archive.json` binding) before mutating `page_store` or
/// `wal_store`.
///
/// If Page 0 is torn or unreadable on disk, recovery can still heal it from a committed Page 0
/// `FpiPage` in the synced WAL provided its `Superblock.timeline_id` matches
/// `expected_timeline_id`.
pub fn recover_with_expected_timeline(
    page_store: &mut dyn PageStore,
    wal_store: &mut dyn WalStore,
    expected_timeline_id: Option<[u8; 16]>,
) -> Result<RecoveryReport, StorageError> {
    if expected_timeline_id == Some([0u8; 16]) {
        return Err(StorageError::CorruptWal(
            "expected_timeline_id must be non-zero".to_owned(),
        ));
    }

    let wal_len = wal_store.len()?;
    if wal_len == 0 {
        return Ok(RecoveryReport {
            wal_generation: read_superblock(page_store)?
                .map_or(1, |(sb, _)| sb.log_generation.max(1)),
            last_lsn: 0,
            last_tx_id: 0,
            checkpoint_lsn: 0,
            replayed_txs: 0,
            replayed_pages: 0,
            discarded_uncommitted_txs: 0,
            truncated_tail_bytes: 0,
            needs_wal_init: true,
            trailing_checkpoint_lsn: None,
            last_commit_ts_us: None,
        });
    }

    let wal_bytes = wal_store.read_all()?;
    let header = WalHeader::decode_and_verify(&wal_bytes)?;
    let wal_gen = header.wal_generation;

    // Best-effort probe of rustsql.db's current Page 0 checkpoint_lsn and timeline_id (Page 0
    // itself may be uninitialized or torn mid-checkpoint and about to be healed by WAL FPI replay).
    let superblock = read_superblock(page_store)?;
    let db_lsn = superblock.map(|(sb, page_lsn)| sb.checkpoint_lsn.max(page_lsn));
    let db_checkpoint_lsn = superblock.map(|(sb, _)| sb.checkpoint_lsn);
    let db_timeline_id = superblock
        .map(|(sb, _)| sb.timeline_id)
        .filter(|tid| *tid != [0u8; 16]);

    if let Some(exp_tid) = expected_timeline_id
        && db_checkpoint_lsn.is_some()
        && db_timeline_id != Some(exp_tid)
    {
        return Err(StorageError::CorruptWal(format!(
            "WAL timeline mismatch during recovery: database Page 0 has '{}', expected '{}'",
            db_timeline_id
                .and_then(format_timeline_id_hex)
                .unwrap_or_else(|| "none".to_owned()),
            format_timeline_id_hex(exp_tid).unwrap_or_default(),
        )));
    }
    let effective_expected_tid = db_timeline_id.or(expected_timeline_id);

    let mut pos = WAL_HEADER_SIZE;
    let mut prev_lsn = 0u64;
    let mut last_committed_lsn = 0u64;
    let mut first_frame_lsn: Option<u64> = None;
    let mut max_tx_id = 0u64;
    let mut max_wal_cp_lsn = 0u64;
    let mut last_valid_commit_end = WAL_HEADER_SIZE;
    let mut trailing_checkpoint_lsn = None;
    let mut last_commit_ts_us: Option<i64> = None;
    let mut healed_page0_timeline: Option<[u8; 16]> = None;
    let mut wal_seen_timeline: Option<[u8; 16]> = None;

    enum CommittedPageOp {
        Fpi {
            lsn: u64,
            page_id: u32,
            page: Box<[u8; PAGE_SIZE]>,
            page0_timeline: Option<[u8; 16]>,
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
    let mut last_batch = None;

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
                        let page0_timeline = if frame.page_id == 0 {
                            let (sb, _) = Superblock::decode_without_size_check(&page)?;
                            (sb.timeline_id != [0u8; 16]).then_some(sb.timeline_id)
                        } else {
                            verify_page(&page, frame.page_id)?;
                            None
                        };
                        max_tx_id = max_tx_id.max(frame.tx_id);
                        pending_ops
                            .entry(frame.tx_id)
                            .or_default()
                            .push(CommittedPageOp::Fpi {
                                lsn: frame.lsn,
                                page_id: frame.page_id,
                                page,
                                page0_timeline,
                            });
                    }
                    WalFrameKind::PageDelta => {
                        if frame.tx_id == 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "PageDelta frame has tx_id=0 at offset {pos}"
                            )));
                        }
                        let payload = &wal_bytes
                            [frame.payload_start..frame.payload_start + frame.payload_len];
                        max_tx_id = max_tx_id.max(frame.tx_id);
                        if let Some(batch) = batch_of_marker(payload, frame.lsn) {
                            last_batch = Some(batch);
                        } else {
                            pending_ops.entry(frame.tx_id).or_default().push(
                                CommittedPageOp::Delta {
                                    lsn: frame.lsn,
                                    page_id: frame.page_id,
                                    payload: payload.to_vec(),
                                },
                            );
                        }
                    }
                    WalFrameKind::Commit | WalFrameKind::CommitTimed => {
                        if frame.tx_id == 0 || frame.page_id != 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "invalid {:?} frame header (tx_id={}, page_id={}) at offset {pos}",
                                frame.kind, frame.tx_id, frame.page_id
                            )));
                        }
                        if frame.kind == WalFrameKind::CommitTimed {
                            let p = &wal_bytes
                                [frame.payload_start..frame.payload_start + frame.payload_len];
                            let (ts, commit_tid) = parse_commit_timed_payload(p, pos)?;
                            if let Some(wal_tid) = commit_tid {
                                check_recovery_wal_timeline(
                                    effective_expected_tid,
                                    &mut wal_seen_timeline,
                                    wal_tid,
                                    pos,
                                    "in CommitTimed frame",
                                )?;
                            }
                            last_commit_ts_us =
                                Some(last_commit_ts_us.map_or(ts, |prev| prev.max(ts)));
                        }
                        max_tx_id = max_tx_id.max(frame.tx_id);
                        if let Some(ops) = pending_ops.remove(&frame.tx_id) {
                            for op in &ops {
                                if let CommittedPageOp::Fpi {
                                    page_id: 0,
                                    page0_timeline,
                                    ..
                                } = op
                                {
                                    if let Some(wal_tid) = *page0_timeline {
                                        check_recovery_wal_timeline(
                                            effective_expected_tid,
                                            &mut wal_seen_timeline,
                                            wal_tid,
                                            pos,
                                            "in committed Page 0 FPI frame",
                                        )?;
                                    } else if let Some(exp_tid) = expected_timeline_id {
                                        return Err(StorageError::CorruptWal(format!(
                                            "WAL timeline mismatch in committed Page 0 FPI frame during recovery at offset {pos}: Page 0 image is untimelined, expected '{}'",
                                            format_timeline_id_hex(exp_tid).unwrap_or_default(),
                                        )));
                                    }
                                    healed_page0_timeline = *page0_timeline;
                                }
                            }
                            committed_ops.extend(ops);
                            replayed_txs += 1;
                        }
                        last_committed_lsn = frame.lsn;
                        trailing_checkpoint_lsn = None;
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
                        trailing_checkpoint_lsn = None;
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
                        let (cp_lsn, cp_tid) = parse_checkpoint_payload(p, pos)?;
                        if let Some(wal_tid) = cp_tid {
                            check_recovery_wal_timeline(
                                effective_expected_tid,
                                &mut wal_seen_timeline,
                                wal_tid,
                                pos,
                                "in Checkpoint frame",
                            )?;
                        }
                        max_wal_cp_lsn = max_wal_cp_lsn.max(cp_lsn);
                        last_committed_lsn = frame.lsn;
                        trailing_checkpoint_lsn = Some(cp_lsn);
                        last_valid_commit_end = pos + frame.total_len;
                    }
                }
                pos += frame.total_len;
            }
            failure => {
                let torn = (!matches!(failure, FrameParse::ZeroTail))
                    .then(|| {
                        let before = BeforeDamage {
                            prev_lsn,
                            // A new log starts behind the checkpoint of the database.
                            first_damaged: match last_committed_lsn {
                                0 => first_frame_lsn
                                    .or(db_checkpoint_lsn.map(|lsn| lsn.saturating_add(1))),
                                lsn => Some(lsn + 1),
                            },
                            open_tx: pending_ops.keys().next().copied(),
                            last_tx_id: max_tx_id,
                            batch: last_batch,
                        };
                        torn_tail(&wal_bytes, pos, wal_gen, before)
                    })
                    .flatten();
                // Check A: Lookahead for any subsequent valid frame -> INTERIOR corruption!
                // Skip the scan when the entire remainder is already verified all-zero prealloc tail.
                if torn.is_none()
                    && !matches!(failure, FrameParse::ZeroTail)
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
                        _ if superblock.is_some_and(|(sb, _)| wal_gen < sb.log_generation) => {
                            Err(older_log(wal_gen, prev_lsn, db_cp))
                        }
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
                if let Some(torn) = torn {
                    crate::log::write(
                        crate::log::LogLevel::Warn,
                        match torn {
                            TornTail::Commit => {
                                "recovery: the last commit in the log is incomplete, as a power failure leaves it, and is dropped"
                            }
                            TornTail::Batch => {
                                "recovery: the last group commit in the log is incomplete, as a power failure leaves it; its commits from the damage on are dropped"
                            }
                        },
                    );
                    break;
                }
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
                            WalFrameKind::Commit | WalFrameKind::CommitTimed => {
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

    // Enforce expected timeline invariants BEFORE mutating `page_store` or truncating `wal_store`.
    if let Some(exp_tid) = expected_timeline_id {
        if db_checkpoint_lsn.is_none() && healed_page0_timeline != Some(exp_tid) {
            return Err(StorageError::CorruptWal(
                "torn Page 0 cannot be recovered: WAL does not contain a matching timeline Page 0 image"
                    .to_owned(),
            ));
        }
        if replayed_txs > 0 && wal_seen_timeline.is_none() {
            return Err(StorageError::CorruptWal(format!(
                "WAL timeline mismatch during recovery: untimelined WAL commits cannot replay onto database expecting timeline '{}'",
                format_timeline_id_hex(exp_tid).unwrap_or_default(),
            )));
        }
    }

    // A log goes on where the database file was checkpointed. One LSN may be missing: a checkpoint
    // that was cut short before it recorded its own frame on Page 0. (On a standby Page 0 can be an
    // image from the primary, whose own checkpoint is older; its LSN then says how far it goes.)
    if let (Some(first), Some(db_lsn)) = (first_frame_lsn, db_lsn)
        && first > db_lsn.saturating_add(2)
    {
        return Err(StorageError::CorruptWal(format!(
            "commits are missing: rustsql.db holds everything up to LSN {db_lsn}, but {WAL_FILE_NAME} starts at LSN {first}. The two files are from different times; use a matching pair or restore a backup"
        )));
    }

    // The log reached every checkpoint before the database file did, so one that ends before the
    // checkpoint is an older copy, which lacks the commits after it.
    if let Some((sb, _)) = superblock
        && prev_lsn < sb.checkpoint_lsn
        && (first_frame_lsn.is_some() || wal_gen < sb.log_generation)
    {
        return Err(older_log(wal_gen, prev_lsn, sb.checkpoint_lsn));
    }

    // Step 3.1: Replay committed FpiPage and PageDelta ops in strict monotonic LSN order.
    // `in_flight_pages` tracks the exact reconstructed 8 KiB page image across FPI -> Delta chains
    // so repeated crashes mid-replay ALWAYS restart cleanly from the first-touch FPI base!
    let mut in_flight_pages: HashMap<u32, Box<[u8; PAGE_SIZE]>> = HashMap::new();
    let mut replayed_pages = 0u64;
    let has_accounts = superblock.is_some_and(|(sb, _)| sb.has_accounts);
    for op in committed_ops {
        match op {
            CommittedPageOp::Fpi {
                lsn, page_id, page, ..
            } => {
                let can_skip = db_checkpoint_lsn.is_some_and(|db_cp| lsn <= db_cp)
                    && existing_page_is_up_to_date(page_store, page_id, lsn);
                if !can_skip {
                    if page_id == 0 && has_accounts {
                        // The mark is not part of a transaction, so an image can be without it.
                        let mut page0 = page.clone();
                        Superblock::mark_accounts(&mut page0);
                        page_store.write_page(0, &page0)?;
                    } else {
                        page_store.write_page(page_id, &page)?;
                    }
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
        trailing_checkpoint_lsn,
        last_commit_ts_us,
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

    fn page_writer(&self) -> Result<Option<Box<dyn PageWriter>>, StorageError> {
        Ok(Some(Box::new(self.clone())))
    }
}

impl PageWriter for FaultPageStore {
    fn write_page(&mut self, page_id: u32, buf: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        PageStore::write_page(self, page_id, buf)
    }

    fn sync(&mut self) -> Result<(), StorageError> {
        self.sync_all()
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

// ============================================================================
// Block R1: Point-in-Time Recovery (PITR) & Continuous Atomic WAL Archiving
// ============================================================================

static ARCHIVE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Target stopping condition for multi-segment Point-in-Time Recovery (`recover_to_target`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PitrTarget {
    /// Replay every valid committed transaction across all supplied WAL segments.
    Latest,
    /// Stop at the last committed transaction whose commit LSN satisfies `<= lsn` (inclusive)
    /// or `< lsn` (exclusive).
    TargetLsn { lsn: u64, inclusive: bool },
    /// Stop at the last committed transaction whose UTC microsecond commit timestamp satisfies
    /// `<= ts_us` (inclusive) or `< ts_us` (exclusive). Fails closed on legacy untimestamped commits.
    TargetTimeUs { ts_us: i64, inclusive: bool },
    /// Stop at the last committed transaction whose `tx_id` satisfies `<= tx_id` (inclusive)
    /// or `< tx_id` (exclusive).
    TargetTxId { tx_id: u64, inclusive: bool },
}

/// Verified structural summary of a single WAL segment (`inspect_wal_bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalSegmentSummary {
    pub wal_generation: u64,
    pub timeline_id: Option<[u8; 16]>,
    pub first_lsn: u64,
    pub last_lsn: u64,
    pub first_commit_lsn: u64,
    pub last_commit_lsn: u64,
    pub first_commit_ts_us: Option<i64>,
    pub last_commit_ts_us: Option<i64>,
    pub committed_txs: u64,
    pub uncommitted_txs: u64,
    pub checkpoint_lsn: u64,
    pub ended_with_checkpoint: bool,
    pub valid_bytes: usize,
    pub truncated_tail_bytes: u64,
    pub has_untimestamped_commits: bool,
}

/// Summary produced by multi-segment Point-in-Time Recovery (`recover_to_target`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PitrRecoveryReport {
    pub base_checkpoint_lsn: u64,
    pub segments_scanned: usize,
    pub segments_replayed: usize,
    pub replayed_txs: u64,
    pub replayed_pages: u64,
    pub skipped_txs_after_target: u64,
    pub discarded_uncommitted_txs: u64,
    pub stopped_at_lsn: u64,
    pub stopped_at_tx_id: u64,
    pub stopped_at_ts_us: Option<i64>,
    pub target_reached: bool,
    pub next_wal_generation: u64,
}

/// Configuration for `ArchivingWalStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalArchiveConfig {
    pub archive_dir: PathBuf,
}

impl WalArchiveConfig {
    pub fn new(archive_dir: impl Into<PathBuf>) -> Self {
        Self {
            archive_dir: archive_dir.into(),
        }
    }
}

/// Durable per-data-directory WAL archive binding stored in `<data_dir>/rustsql.archive.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedWalArchiveConfig {
    pub archive_dir: PathBuf,
    pub timeline_id: Option<String>,
}

/// Verified metadata sidecar (`wal-{gen:020}.meta.json`) stored for each archived WAL segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedSegmentMeta {
    pub format_version: u32,
    pub wal_generation: u64,
    pub timeline_id: Option<String>,
    pub file_name: String,
    pub sha256: String,
    pub byte_len: u64,
    pub first_lsn: u64,
    pub last_lsn: u64,
    pub first_commit_lsn: u64,
    pub last_commit_lsn: u64,
    pub first_commit_ts_us: Option<i64>,
    pub last_commit_ts_us: Option<i64>,
    pub committed_txs: u64,
    pub checkpoint_lsn: u64,
    pub ended_with_checkpoint: bool,
    pub has_untimestamped_commits: bool,
}

impl ArchivedSegmentMeta {
    fn from_summary(summary: &WalSegmentSummary, sha256: &str, byte_len: u64) -> Self {
        Self {
            format_version: WAL_ARCHIVE_META_VERSION,
            wal_generation: summary.wal_generation,
            timeline_id: summary.timeline_id.and_then(format_timeline_id_hex),
            file_name: wal_archive_file_name(summary.wal_generation),
            sha256: sha256.to_owned(),
            byte_len,
            first_lsn: summary.first_lsn,
            last_lsn: summary.last_lsn,
            first_commit_lsn: summary.first_commit_lsn,
            last_commit_lsn: summary.last_commit_lsn,
            first_commit_ts_us: summary.first_commit_ts_us,
            last_commit_ts_us: summary.last_commit_ts_us,
            committed_txs: summary.committed_txs,
            checkpoint_lsn: summary.checkpoint_lsn,
            ended_with_checkpoint: summary.ended_with_checkpoint,
            has_untimestamped_commits: summary.has_untimestamped_commits,
        }
    }
}

/// Full verification report returned by `verify_wal_archive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalArchiveReport {
    pub archive_dir: PathBuf,
    pub segments: Vec<ArchivedSegmentMeta>,
    pub total_bytes: u64,
    pub min_lsn: Option<u64>,
    pub max_lsn: Option<u64>,
    pub min_commit_ts_us: Option<i64>,
    pub max_commit_ts_us: Option<i64>,
    pub missing_generations: Vec<u64>,
    pub continuity_errors: Vec<String>,
    pub verified: bool,
}

/// Result returned by `prune_wal_archive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivePruneReport {
    pub archive_dir: PathBuf,
    pub retain_from_lsn: u64,
    pub removed_generations: Vec<u64>,
    pub retained_segments: usize,
    pub freed_bytes: u64,
}

/// Returns the canonical archive filename `wal-{generation:020}.wal`.
pub fn wal_archive_file_name(wal_generation: u64) -> String {
    format!("wal-{wal_generation:020}.wal")
}

/// Returns the canonical archive metadata filename `wal-{generation:020}.meta.json`.
pub fn wal_archive_meta_name(wal_generation: u64) -> String {
    format!("wal-{wal_generation:020}.meta.json")
}

/// Returns the canonical live WAL snapshot filename `wal-{generation:020}.live.wal`.
pub fn wal_live_snapshot_file_name(wal_generation: u64) -> String {
    format!("wal-{wal_generation:020}{WAL_LIVE_SNAPSHOT_SUFFIX}")
}

fn parse_archive_generation(name: &str, suffix: &str) -> Option<u64> {
    let inner = name.strip_prefix("wal-")?.strip_suffix(suffix)?;
    if inner.len() != 20 || !inner.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let wal_gen = inner.parse::<u64>().ok()?;
    if wal_gen == 0 { None } else { Some(wal_gen) }
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Synchronizes directory metadata to stable storage on Unix (`fsync` on the directory FD).
/// On Windows, directory handles cannot be synced via `File::open`, so this is a no-op.
pub fn sync_dir_best_effort(dir: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        let target = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        disk::sync_dir(target)?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Creates `dir` and all missing ancestor directories top-down, syncing each newly created
/// directory's parent via [`sync_dir_best_effort`] and ending with a sync of `dir` itself so
/// newly created directory entries survive abrupt power loss.
///
/// Fails with `io::ErrorKind::AlreadyExists` if `dir` (or an ancestor) exists as a non-directory.
pub fn create_dir_all_durable(dir: &Path) -> Result<(), StorageError> {
    if dir.as_os_str().is_empty() {
        return Err(StorageError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory path must not be empty",
        )));
    }
    let mut missing: Vec<&Path> = Vec::new();
    let mut cur: &Path = dir;
    loop {
        match fs::metadata(cur) {
            Ok(meta) => {
                if meta.is_dir() {
                    break;
                }
                return Err(StorageError::Io(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("path '{}' exists and is not a directory", cur.display()),
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(cur);
                match cur.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
                    _ => break,
                }
            }
            Err(e) => return Err(StorageError::Io(e)),
        }
    }

    for target in missing.into_iter().rev() {
        let mut builder = disk::DirBuilder::new();
        // They hold what all accounts wrote.
        #[cfg(unix)]
        builder.mode(0o700);
        match builder.create(target) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if !fs::metadata(target).is_ok_and(|m| m.is_dir()) {
                    return Err(StorageError::Io(e));
                }
            }
            Err(e) => return Err(StorageError::Io(e)),
        }
        let parent = match target.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        sync_dir_best_effort(parent)?;
    }

    sync_dir_best_effort(dir)?;
    Ok(())
}

/// Atomically writes `bytes` to `dir/final_name` via a unique temp file (`0o600` on Unix),
/// `sync_all`, atomic `rename`, and parent directory sync, replacing any existing destination.
pub fn write_file_atomic_replace(
    dir: &Path,
    final_name: &str,
    bytes: &[u8],
) -> Result<(), StorageError> {
    replace_file_before_dir_sync(dir, final_name, bytes)?;
    sync_dir_best_effort(dir)
}

/// Callers must sync the directory after publication. Splitting these steps
/// lets configuration writers restore the old file on a directory sync error.
pub(crate) fn replace_file_before_dir_sync(
    dir: &Path,
    final_name: &str,
    bytes: &[u8],
) -> Result<(), StorageError> {
    create_dir_all_durable(dir)?;
    let seq = ARCHIVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut rand_bytes = [0u8; 8];
    getrandom::getrandom(&mut rand_bytes).map_err(|e| {
        StorageError::Io(io::Error::other(format!(
            "failed to generate atomic temp file nonce: {e}"
        )))
    })?;
    let nonce = u64::from_le_bytes(rand_bytes);
    let tmp_name = format!(
        ".{final_name}.tmp.{}.{seq}.{nonce:016x}",
        std::process::id()
    );
    let tmp_path = dir.join(tmp_name);
    let final_path = dir.join(final_name);

    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);

    // Create the temp file before registering error cleanup so a failed `create_new`
    // can never delete an unrelated pre-existing file.
    let mut f = opts.open(&tmp_path)?;

    let write_res: Result<(), StorageError> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        disk::rename(&tmp_path, &final_path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = disk::remove_file(&tmp_path);
    }
    write_res
}

fn json_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlatJsonVal {
    Str(String),
    Int(String),
    Bool,
    Null,
}

fn parse_hex_u16(bytes: &[u8], start: usize, context: &str) -> Result<u16, StorageError> {
    let slice = start
        .checked_add(4)
        .and_then(|end| bytes.get(start..end))
        .ok_or_else(|| StorageError::CorruptWal(format!("{context}: truncated \\uXXXX escape")))?;
    let mut val = 0u16;
    for &b in slice {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => {
                return Err(StorageError::CorruptWal(format!(
                    "{context}: invalid hex digit in \\uXXXX escape"
                )));
            }
        };
        val = (val << 4) | digit;
    }
    Ok(val)
}

fn parse_json_string(src: &str, pos: &mut usize, context: &str) -> Result<String, StorageError> {
    let bytes = src.as_bytes();
    if bytes.get(*pos) != Some(&b'"') {
        return Err(StorageError::CorruptWal(format!(
            "{context}: expected opening '\"'"
        )));
    }
    *pos += 1;
    let mut out = String::new();
    while let Some(&b) = bytes.get(*pos) {
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if b < 0x20 {
            return Err(StorageError::CorruptWal(format!(
                "{context}: unescaped control character in JSON string"
            )));
        }
        if b == b'\\' {
            *pos += 1;
            let esc = *bytes.get(*pos).ok_or_else(|| {
                StorageError::CorruptWal(format!("{context}: truncated escape sequence"))
            })?;
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let code = parse_hex_u16(bytes, *pos, context)?;
                    *pos += 4;
                    if (0xD800..=0xDBFF).contains(&code) {
                        if pos.checked_add(2).and_then(|end| bytes.get(*pos..end)) != Some(b"\\u") {
                            return Err(StorageError::CorruptWal(format!(
                                "{context}: unpaired high surrogate in JSON string"
                            )));
                        }
                        *pos += 2;
                        let low = parse_hex_u16(bytes, *pos, context)?;
                        *pos += 4;
                        if !(0xDC00..=0xDFFF).contains(&low) {
                            return Err(StorageError::CorruptWal(format!(
                                "{context}: invalid low surrogate in JSON string"
                            )));
                        }
                        let combined =
                            0x10000 + ((u32::from(code - 0xD800)) << 10) + u32::from(low - 0xDC00);
                        let ch = char::from_u32(combined).ok_or_else(|| {
                            StorageError::CorruptWal(format!(
                                "{context}: invalid Unicode scalar value"
                            ))
                        })?;
                        out.push(ch);
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        return Err(StorageError::CorruptWal(format!(
                            "{context}: unexpected low surrogate in JSON string"
                        )));
                    } else {
                        let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                            StorageError::CorruptWal(format!(
                                "{context}: invalid Unicode scalar value"
                            ))
                        })?;
                        out.push(ch);
                    }
                }
                other => {
                    return Err(StorageError::CorruptWal(format!(
                        "{context}: unsupported JSON escape '\\{}'",
                        other as char
                    )));
                }
            }
        } else {
            let ch = src[*pos..].chars().next().ok_or_else(|| {
                StorageError::CorruptWal(format!("{context}: unexpected EOF in JSON string"))
            })?;
            out.push(ch);
            *pos += ch.len_utf8();
        }
    }
    Err(StorageError::CorruptWal(format!(
        "{context}: unterminated JSON string"
    )))
}

fn parse_flat_json_object(
    src: &str,
    context: &str,
) -> Result<HashMap<String, FlatJsonVal>, StorageError> {
    let bytes = src.as_bytes();
    let mut pos = 0usize;
    let skip_ws = |p: &mut usize| {
        while matches!(bytes.get(*p), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            *p += 1;
        }
    };
    let is_delim = |p: usize| {
        matches!(
            bytes.get(p),
            None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}')
        )
    };

    skip_ws(&mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return Err(StorageError::CorruptWal(format!(
            "{context}: expected JSON object"
        )));
    }
    pos += 1;
    skip_ws(&mut pos);
    if bytes.get(pos) == Some(&b'}') {
        return Err(StorageError::CorruptWal(format!(
            "{context}: empty JSON object"
        )));
    }

    let mut fields = HashMap::new();
    loop {
        let key = parse_json_string(src, &mut pos, context)?;
        skip_ws(&mut pos);
        if bytes.get(pos) != Some(&b':') {
            return Err(StorageError::CorruptWal(format!(
                "{context}: expected ':' after key '{key}'"
            )));
        }
        pos += 1;
        skip_ws(&mut pos);

        let val = match bytes.get(pos).copied() {
            Some(b'"') => FlatJsonVal::Str(parse_json_string(src, &mut pos, context)?),
            Some(b'n') if src[pos..].starts_with("null") && is_delim(pos + 4) => {
                pos += 4;
                FlatJsonVal::Null
            }
            Some(b't') if src[pos..].starts_with("true") && is_delim(pos + 4) => {
                pos += 4;
                FlatJsonVal::Bool
            }
            Some(b'f') if src[pos..].starts_with("false") && is_delim(pos + 5) => {
                pos += 5;
                FlatJsonVal::Bool
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = pos;
                while !is_delim(pos) {
                    pos += 1;
                }
                FlatJsonVal::Int(src[start..pos].to_owned())
            }
            _ => {
                return Err(StorageError::CorruptWal(format!(
                    "{context}: invalid JSON value for key '{key}'"
                )));
            }
        };

        if fields.insert(key.clone(), val).is_some() {
            return Err(StorageError::CorruptWal(format!(
                "{context}: duplicate JSON key '{key}'"
            )));
        }

        skip_ws(&mut pos);
        match bytes.get(pos) {
            Some(&b',') => {
                pos += 1;
                skip_ws(&mut pos);
                if bytes.get(pos) == Some(&b'}') {
                    return Err(StorageError::CorruptWal(format!(
                        "{context}: trailing comma in JSON object"
                    )));
                }
            }
            Some(&b'}') => {
                pos += 1;
                break;
            }
            _ => {
                return Err(StorageError::CorruptWal(format!(
                    "{context}: expected ',' or '}}' in JSON object"
                )));
            }
        }
    }

    skip_ws(&mut pos);
    if pos != bytes.len() {
        return Err(StorageError::CorruptWal(format!(
            "{context}: unexpected trailing content after JSON object"
        )));
    }
    Ok(fields)
}

/// Loads the persisted WAL archive binding from `<data_dir>/rustsql.archive.json`, returning
/// `Ok(None)` if the file does not exist and failing closed with `StorageError::CorruptWal` if
/// present but malformed.
pub fn load_persisted_wal_archive_config(
    data_dir: &Path,
) -> Result<Option<PersistedWalArchiveConfig>, StorageError> {
    let path = data_dir.join(WAL_ARCHIVE_CONFIG_FILE);
    let raw_bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StorageError::Io(e)),
    };
    let src = String::from_utf8(raw_bytes).map_err(|e| {
        StorageError::CorruptWal(format!(
            "corrupt {WAL_ARCHIVE_CONFIG_FILE}: invalid UTF-8: {e}"
        ))
    })?;
    let fields = parse_flat_json_object(&src, WAL_ARCHIVE_CONFIG_FILE)?;
    let has_timeline = fields.contains_key("timeline_id");
    let expected_fields = if has_timeline { 3 } else { 2 };
    if fields.len() != expected_fields {
        return Err(StorageError::CorruptWal(format!(
            "{WAL_ARCHIVE_CONFIG_FILE} contains unexpected fields (got {}, expected {expected_fields})",
            fields.len()
        )));
    }

    let version_raw = match fields.get("format_version") {
        Some(FlatJsonVal::Int(s)) => s,
        _ => {
            return Err(StorageError::CorruptWal(format!(
                "{WAL_ARCHIVE_CONFIG_FILE} missing or invalid 'format_version'"
            )));
        }
    };
    let version =
        u32::try_from(parse_strict_json_u64(version_raw, "format_version")?).map_err(|_| {
            StorageError::CorruptWal(format!("{WAL_ARCHIVE_CONFIG_FILE} format_version overflow"))
        })?;
    if version != WAL_ARCHIVE_CONFIG_VERSION {
        return Err(StorageError::CorruptWal(format!(
            "unsupported {WAL_ARCHIVE_CONFIG_FILE} format_version {version} (expected {WAL_ARCHIVE_CONFIG_VERSION})"
        )));
    }

    let archive_dir = match fields.get("archive_dir") {
        Some(FlatJsonVal::Str(s)) if !s.is_empty() => PathBuf::from(s),
        _ => {
            return Err(StorageError::CorruptWal(format!(
                "{WAL_ARCHIVE_CONFIG_FILE} missing or empty 'archive_dir'"
            )));
        }
    };

    let timeline_id = match fields.get("timeline_id") {
        None | Some(FlatJsonVal::Null) => None,
        Some(FlatJsonVal::Str(s)) => {
            if s.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(StorageError::CorruptWal(format!(
                    "{WAL_ARCHIVE_CONFIG_FILE} 'timeline_id' must be lowercase hex: '{s}'"
                )));
            }
            let parsed = parse_timeline_id_hex(s)?;
            format_timeline_id_hex(parsed)
        }
        Some(_) => {
            return Err(StorageError::CorruptWal(format!(
                "{WAL_ARCHIVE_CONFIG_FILE} 'timeline_id' must be a string or null"
            )));
        }
    };

    Ok(Some(PersistedWalArchiveConfig {
        archive_dir,
        timeline_id,
    }))
}

/// Atomically writes `<data_dir>/rustsql.archive.json` with proper JSON escaping, `0o600`
/// permissions on Unix, `sync_all`, atomic rename, and parent directory sync.
pub fn save_persisted_wal_archive_config(
    data_dir: &Path,
    cfg: &PersistedWalArchiveConfig,
) -> Result<(), StorageError> {
    let archive_str = cfg.archive_dir.to_str().ok_or_else(|| {
        StorageError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "wal_archive_dir path must be valid UTF-8",
        ))
    })?;
    if archive_str.is_empty() {
        return Err(StorageError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "wal_archive_dir path must not be empty",
        )));
    }
    let tid_json = match cfg.timeline_id.as_deref() {
        None => "null".to_owned(),
        Some(raw) => {
            let parsed = parse_timeline_id_hex(raw)?;
            let canonical = format_timeline_id_hex(parsed).unwrap_or_default();
            json_escape_str(&canonical)
        }
    };

    let mut out = String::with_capacity(archive_str.len() + 128);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"format_version\": {WAL_ARCHIVE_CONFIG_VERSION},");
    let _ = writeln!(out, "  \"archive_dir\": {},", json_escape_str(archive_str));
    let _ = writeln!(out, "  \"timeline_id\": {tid_json}");
    out.push_str("}\n");

    write_file_atomic_replace(data_dir, WAL_ARCHIVE_CONFIG_FILE, out.as_bytes())
}

/// Removes `<data_dir>/rustsql.archive.json` if present and syncs `data_dir`.
/// Returns `Ok(true)` if the file was removed, or `Ok(false)` if it did not exist.
pub fn remove_persisted_wal_archive_config(data_dir: &Path) -> Result<bool, StorageError> {
    let path = data_dir.join(WAL_ARCHIVE_CONFIG_FILE);
    match disk::remove_file(&path) {
        Ok(()) => {
            sync_dir_best_effort(data_dir)?;
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(StorageError::Io(e)),
    }
}

fn read_prune_marker_if_present(archive_dir: &Path) -> Result<Option<u64>, StorageError> {
    let path = archive_dir.join(PRUNE_MARKER_FILE);
    let raw_bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StorageError::Io(e)),
    };
    let src = String::from_utf8(raw_bytes).map_err(|e| {
        StorageError::CorruptWal(format!("corrupt {PRUNE_MARKER_FILE}: invalid UTF-8: {e}"))
    })?;
    let fields = parse_flat_json_object(&src, PRUNE_MARKER_FILE)?;
    if fields.len() != 2 {
        return Err(StorageError::CorruptWal(format!(
            "{PRUNE_MARKER_FILE} must contain exactly 2 fields (got {})",
            fields.len()
        )));
    }
    let version_raw = match fields.get("format_version") {
        Some(FlatJsonVal::Int(s)) => s,
        _ => {
            return Err(StorageError::CorruptWal(format!(
                "{PRUNE_MARKER_FILE} missing or invalid 'format_version'"
            )));
        }
    };
    let version = parse_strict_json_u64(version_raw, "format_version")?;
    if version != 1 {
        return Err(StorageError::CorruptWal(format!(
            "unsupported {PRUNE_MARKER_FILE} format_version {version} (expected 1)"
        )));
    }
    let max_gen_raw = match fields.get("max_pruned_gen") {
        Some(FlatJsonVal::Int(s)) => s,
        _ => {
            return Err(StorageError::CorruptWal(format!(
                "{PRUNE_MARKER_FILE} missing or invalid 'max_pruned_gen'"
            )));
        }
    };
    let max_pruned_gen = parse_strict_json_u64(max_gen_raw, "max_pruned_gen")?;
    if max_pruned_gen == 0 {
        return Err(StorageError::CorruptWal(format!(
            "{PRUNE_MARKER_FILE} 'max_pruned_gen' must be >= 1"
        )));
    }
    Ok(Some(max_pruned_gen))
}

fn finish_interrupted_prune(archive_dir: &Path) -> Result<(), StorageError> {
    let Some(max_pruned_gen) = read_prune_marker_if_present(archive_dir)? else {
        return Ok(());
    };
    for entry in fs::read_dir(archive_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let seg_gen = parse_archive_generation(&name, ".wal")
            .or_else(|| parse_archive_generation(&name, ".meta.json"));
        if let Some(wal_gen) = seg_gen
            && wal_gen <= max_pruned_gen
        {
            match disk::remove_file(entry.path()) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(StorageError::Io(e)),
            }
        }
    }
    sync_dir_best_effort(archive_dir)?;
    match disk::remove_file(archive_dir.join(PRUNE_MARKER_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(StorageError::Io(e)),
    }
    sync_dir_best_effort(archive_dir)?;
    Ok(())
}

fn serialize_segment_meta_json(meta: &ArchivedSegmentMeta) -> String {
    let fmt_opt_i64 = |v: Option<i64>| match v {
        Some(n) => n.to_string(),
        None => "null".to_owned(),
    };
    let fmt_opt_str = |v: Option<&str>| match v {
        Some(s) => format!("\"{s}\""),
        None => "null".to_owned(),
    };
    let mut out = String::with_capacity(576);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"format_version\": {},", meta.format_version);
    let _ = writeln!(out, "  \"wal_generation\": {},", meta.wal_generation);
    let _ = writeln!(
        out,
        "  \"timeline_id\": {},",
        fmt_opt_str(meta.timeline_id.as_deref())
    );
    let _ = writeln!(out, "  \"file_name\": \"{}\",", meta.file_name);
    let _ = writeln!(out, "  \"sha256\": \"{}\",", meta.sha256);
    let _ = writeln!(out, "  \"byte_len\": {},", meta.byte_len);
    let _ = writeln!(out, "  \"first_lsn\": {},", meta.first_lsn);
    let _ = writeln!(out, "  \"last_lsn\": {},", meta.last_lsn);
    let _ = writeln!(out, "  \"first_commit_lsn\": {},", meta.first_commit_lsn);
    let _ = writeln!(out, "  \"last_commit_lsn\": {},", meta.last_commit_lsn);
    let _ = writeln!(
        out,
        "  \"first_commit_ts_us\": {},",
        fmt_opt_i64(meta.first_commit_ts_us)
    );
    let _ = writeln!(
        out,
        "  \"last_commit_ts_us\": {},",
        fmt_opt_i64(meta.last_commit_ts_us)
    );
    let _ = writeln!(out, "  \"committed_txs\": {},", meta.committed_txs);
    let _ = writeln!(out, "  \"checkpoint_lsn\": {},", meta.checkpoint_lsn);
    let _ = writeln!(
        out,
        "  \"ended_with_checkpoint\": {},",
        meta.ended_with_checkpoint
    );
    let _ = writeln!(
        out,
        "  \"has_untimestamped_commits\": {}",
        meta.has_untimestamped_commits
    );
    out.push_str("}\n");
    out
}

fn parse_strict_json_u64(raw: &str, key: &str) -> Result<u64, StorageError> {
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(StorageError::CorruptWal(format!(
            "WAL archive metadata invalid JSON u64 '{key}': {raw}"
        )));
    }
    raw.parse::<u64>().map_err(|e| {
        StorageError::CorruptWal(format!("WAL archive metadata invalid u64 '{key}': {e}"))
    })
}

fn parse_strict_json_i64(raw: &str, key: &str) -> Result<i64, StorageError> {
    let digits = raw.strip_prefix('-').unwrap_or(raw);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err(StorageError::CorruptWal(format!(
            "WAL archive metadata invalid JSON i64 '{key}': {raw}"
        )));
    }
    raw.parse::<i64>().map_err(|e| {
        StorageError::CorruptWal(format!("WAL archive metadata invalid i64 '{key}': {e}"))
    })
}

fn parse_segment_meta_json(src: &str) -> Result<ArchivedSegmentMeta, StorageError> {
    let trimmed = src.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(StorageError::CorruptWal(
            "corrupt WAL archive metadata: expected JSON object".to_owned(),
        ));
    }
    let body = &trimmed[1..trimmed.len() - 1];
    let non_empty_lines: Vec<&str> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty_lines.is_empty() {
        return Err(StorageError::CorruptWal(
            "corrupt WAL archive metadata: empty JSON object".to_owned(),
        ));
    }
    let last_idx = non_empty_lines.len() - 1;
    let mut fields: HashMap<String, String> = HashMap::with_capacity(15);
    for (idx, raw_line) in non_empty_lines.iter().enumerate() {
        let has_comma = raw_line.ends_with(',');
        if idx < last_idx && !has_comma {
            return Err(StorageError::CorruptWal(format!(
                "corrupt WAL archive metadata: missing comma after line: {raw_line}"
            )));
        }
        if idx == last_idx && has_comma {
            return Err(StorageError::CorruptWal(format!(
                "corrupt WAL archive metadata: trailing comma on final line: {raw_line}"
            )));
        }
        let line = if has_comma {
            raw_line[..raw_line.len() - 1].trim_end()
        } else {
            *raw_line
        };
        if line.ends_with(',') {
            return Err(StorageError::CorruptWal(format!(
                "corrupt WAL archive metadata: duplicate comma on line: {raw_line}"
            )));
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            return Err(StorageError::CorruptWal(format!(
                "corrupt WAL archive metadata line: {line}"
            )));
        };
        let k = k_raw.trim();
        if !k.starts_with('"') || !k.ends_with('"') || k.len() < 2 {
            return Err(StorageError::CorruptWal(format!(
                "corrupt WAL archive metadata key: {k}"
            )));
        }
        let key = k[1..k.len() - 1].to_owned();
        if fields
            .insert(key.clone(), v_raw.trim().to_owned())
            .is_some()
        {
            return Err(StorageError::CorruptWal(format!(
                "duplicate WAL archive metadata key '{key}'"
            )));
        }
    }
    let has_timeline = fields.contains_key("timeline_id");
    let expected_fields = if has_timeline { 16 } else { 15 };
    if fields.len() != expected_fields {
        return Err(StorageError::CorruptWal(format!(
            "WAL archive metadata must contain exactly 15 or 16 known fields (got {})",
            fields.len()
        )));
    }

    let get_u64 = |key: &str| -> Result<u64, StorageError> {
        let raw = fields.get(key).ok_or_else(|| {
            StorageError::CorruptWal(format!("WAL archive metadata missing '{key}'"))
        })?;
        parse_strict_json_u64(raw, key)
    };
    let get_opt_i64 = |key: &str| -> Result<Option<i64>, StorageError> {
        let raw = fields.get(key).ok_or_else(|| {
            StorageError::CorruptWal(format!("WAL archive metadata missing '{key}'"))
        })?;
        if raw == "null" {
            Ok(None)
        } else {
            parse_strict_json_i64(raw, key).map(Some)
        }
    };
    let get_bool = |key: &str| -> Result<bool, StorageError> {
        let raw = fields.get(key).ok_or_else(|| {
            StorageError::CorruptWal(format!("WAL archive metadata missing '{key}'"))
        })?;
        match raw.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(StorageError::CorruptWal(format!(
                "WAL archive metadata invalid bool '{key}': {raw}"
            ))),
        }
    };
    let get_str = |key: &str| -> Result<String, StorageError> {
        let raw = fields.get(key).ok_or_else(|| {
            StorageError::CorruptWal(format!("WAL archive metadata missing '{key}'"))
        })?;
        if !raw.starts_with('"') || !raw.ends_with('"') || raw.len() < 2 {
            return Err(StorageError::CorruptWal(format!(
                "WAL archive metadata '{key}' must be a quoted string"
            )));
        }
        let s = &raw[1..raw.len() - 1];
        if s.contains('"') || s.contains('\\') || s.contains('/') || s.contains("..") {
            return Err(StorageError::CorruptWal(format!(
                "WAL archive metadata '{key}' contains unsafe characters"
            )));
        }
        Ok(s.to_owned())
    };

    let format_version = u32::try_from(get_u64("format_version")?).map_err(|_| {
        StorageError::CorruptWal("WAL archive metadata format_version overflow".to_owned())
    })?;
    if format_version != WAL_ARCHIVE_META_VERSION {
        return Err(StorageError::CorruptWal(format!(
            "unsupported WAL archive metadata format_version {format_version} (expected {WAL_ARCHIVE_META_VERSION})"
        )));
    }
    let wal_generation = get_u64("wal_generation")?;
    if wal_generation == 0 {
        return Err(StorageError::CorruptWal(
            "WAL archive metadata wal_generation must be >= 1".to_owned(),
        ));
    }
    let file_name = get_str("file_name")?;
    let expected_name = wal_archive_file_name(wal_generation);
    if file_name != expected_name {
        return Err(StorageError::CorruptWal(format!(
            "WAL archive metadata file_name '{file_name}' does not match generation {wal_generation}"
        )));
    }
    let sha256 = get_str("sha256")?;
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    {
        return Err(StorageError::CorruptWal(format!(
            "WAL archive metadata invalid sha256 '{sha256}'"
        )));
    }

    let timeline_id = match fields.get("timeline_id") {
        None => None,
        Some(raw) if raw == "null" => None,
        Some(raw) => {
            if !raw.starts_with('"') || !raw.ends_with('"') || raw.len() < 2 {
                return Err(StorageError::CorruptWal(
                    "WAL archive metadata 'timeline_id' must be a quoted string or null".to_owned(),
                ));
            }
            let s = &raw[1..raw.len() - 1];
            if s.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err(StorageError::CorruptWal(format!(
                    "WAL archive metadata 'timeline_id' must be lowercase hex: '{s}'"
                )));
            }
            let parsed = parse_timeline_id_hex(s)?;
            format_timeline_id_hex(parsed)
        }
    };

    Ok(ArchivedSegmentMeta {
        format_version,
        wal_generation,
        timeline_id,
        file_name,
        sha256,
        byte_len: get_u64("byte_len")?,
        first_lsn: get_u64("first_lsn")?,
        last_lsn: get_u64("last_lsn")?,
        first_commit_lsn: get_u64("first_commit_lsn")?,
        last_commit_lsn: get_u64("last_commit_lsn")?,
        first_commit_ts_us: get_opt_i64("first_commit_ts_us")?,
        last_commit_ts_us: get_opt_i64("last_commit_ts_us")?,
        committed_txs: get_u64("committed_txs")?,
        checkpoint_lsn: get_u64("checkpoint_lsn")?,
        ended_with_checkpoint: get_bool("ended_with_checkpoint")?,
        has_untimestamped_commits: get_bool("has_untimestamped_commits")?,
    })
}

/// Validates a single WAL byte buffer (`RSQLWAL1` header, frame CRCs, monotonic LSNs, FPI page
/// checksums, and interior corruption checks) and returns its structured `WalSegmentSummary`.
pub fn inspect_wal_bytes(wal_bytes: &[u8]) -> Result<WalSegmentSummary, StorageError> {
    let header = WalHeader::decode_and_verify(wal_bytes)?;
    let wal_gen = header.wal_generation;

    let mut pos = WAL_HEADER_SIZE;
    let mut first_lsn = 0u64;
    let mut prev_lsn = 0u64;
    let mut first_commit_lsn = 0u64;
    let mut last_commit_lsn = 0u64;
    let mut first_commit_ts_us: Option<i64> = None;
    let mut last_commit_ts_us: Option<i64> = None;
    let mut committed_txs = 0u64;
    let mut checkpoint_lsn = 0u64;
    let mut ended_with_checkpoint = false;
    let mut last_valid_end = WAL_HEADER_SIZE;
    let mut valid_last_lsn = 0u64;
    let mut has_untimestamped_commits = false;
    let mut segment_timeline_id: Option<[u8; 16]> = None;
    let mut pending_txs: BTreeMap<u64, (u64, Option<[u8; 16]>)> = BTreeMap::new();
    let mut last_tx_id = 0u64;

    let mut record_timeline_id = |tid: [u8; 16], offset: usize| -> Result<(), StorageError> {
        if tid == [0u8; 16] {
            return Ok(());
        }
        if let Some(existing) = segment_timeline_id {
            if existing != tid {
                return Err(StorageError::CorruptWal(format!(
                    "conflicting timeline_id values inside WAL segment generation {wal_gen} at offset {offset}"
                )));
            }
        } else {
            segment_timeline_id = Some(tid);
        }
        Ok(())
    };

    // Where the last intact transaction ends, and the last batch marker.
    let mut last_end_lsn = 0u64;
    let mut last_batch = None;

    while pos < wal_bytes.len() {
        match try_parse_frame(wal_bytes, pos, wal_gen) {
            FrameParse::Valid(frame) => {
                if frame.lsn == 0 || (prev_lsn > 0 && frame.lsn != prev_lsn + 1) {
                    return Err(StorageError::CorruptWal(format!(
                        "non-monotonic WAL LSN {} after {} in generation {wal_gen} at offset {pos}",
                        frame.lsn, prev_lsn
                    )));
                }
                if first_lsn == 0 {
                    first_lsn = frame.lsn;
                }
                prev_lsn = frame.lsn;
                last_tx_id = last_tx_id.max(frame.tx_id);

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
                        let page0_tid = if frame.page_id == 0 {
                            let (sb, _) = Superblock::decode_without_size_check(&page)?;
                            (sb.timeline_id != [0u8; 16]).then_some(sb.timeline_id)
                        } else {
                            verify_page(&page, frame.page_id)?;
                            None
                        };
                        let entry = pending_txs.entry(frame.tx_id).or_insert((0, None));
                        entry.0 += 1;
                        if let Some(tid) = page0_tid {
                            if let Some(existing) = entry.1
                                && existing != tid
                            {
                                return Err(StorageError::CorruptWal(format!(
                                    "conflicting timeline_id values inside WAL segment generation {wal_gen} at offset {pos}"
                                )));
                            }
                            entry.1 = Some(tid);
                        }
                    }
                    WalFrameKind::PageDelta => {
                        if frame.tx_id == 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "PageDelta frame has tx_id=0 at offset {pos}"
                            )));
                        }
                        let payload = &wal_bytes
                            [frame.payload_start..frame.payload_start + frame.payload_len];
                        last_batch = batch_of_marker(payload, frame.lsn).or(last_batch);
                        pending_txs.entry(frame.tx_id).or_insert((0, None)).0 += 1;
                    }
                    WalFrameKind::Commit | WalFrameKind::CommitTimed => {
                        if frame.tx_id == 0 || frame.page_id != 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "invalid {:?} frame header (tx_id={}, page_id={}) at offset {pos}",
                                frame.kind, frame.tx_id, frame.page_id
                            )));
                        }
                        let (commit_ts_us, commit_tid) = if frame.kind == WalFrameKind::CommitTimed
                        {
                            let p = &wal_bytes
                                [frame.payload_start..frame.payload_start + frame.payload_len];
                            let (ts, tid) = parse_commit_timed_payload(p, pos)?;
                            (Some(ts), tid)
                        } else {
                            (None, None)
                        };
                        if let Some((_, tx_tid)) = pending_txs.remove(&frame.tx_id) {
                            if let Some(tid) = tx_tid {
                                record_timeline_id(tid, pos)?;
                            }
                            committed_txs += 1;
                            if first_commit_lsn == 0 {
                                first_commit_lsn = frame.lsn;
                            }
                            last_commit_lsn = frame.lsn;
                            if let Some(ts) = commit_ts_us {
                                first_commit_ts_us =
                                    Some(first_commit_ts_us.map_or(ts, |cur| cur.min(ts)));
                                last_commit_ts_us =
                                    Some(last_commit_ts_us.map_or(ts, |cur| cur.max(ts)));
                            } else {
                                has_untimestamped_commits = true;
                            }
                        }
                        if let Some(tid) = commit_tid {
                            record_timeline_id(tid, pos)?;
                        }
                        ended_with_checkpoint = false;
                        last_valid_end = pos + frame.total_len;
                        valid_last_lsn = frame.lsn;
                        last_end_lsn = frame.lsn;
                    }
                    WalFrameKind::Rollback => {
                        if frame.tx_id == 0 || frame.page_id != 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "invalid Rollback frame header at offset {pos}"
                            )));
                        }
                        if let Some((_, Some(tid))) = pending_txs.remove(&frame.tx_id) {
                            record_timeline_id(tid, pos)?;
                        }
                        ended_with_checkpoint = false;
                        last_valid_end = pos + frame.total_len;
                        valid_last_lsn = frame.lsn;
                        last_end_lsn = frame.lsn;
                    }
                    WalFrameKind::Checkpoint => {
                        if frame.tx_id != 0 || frame.page_id != 0 {
                            return Err(StorageError::CorruptWal(format!(
                                "invalid Checkpoint frame header at offset {pos}"
                            )));
                        }
                        let p = &wal_bytes
                            [frame.payload_start..frame.payload_start + frame.payload_len];
                        let (cp_lsn, cp_tid) = parse_checkpoint_payload(p, pos)?;
                        if let Some(tid) = cp_tid {
                            record_timeline_id(tid, pos)?;
                        }
                        checkpoint_lsn = checkpoint_lsn.max(cp_lsn);
                        ended_with_checkpoint = true;
                        last_valid_end = pos + frame.total_len;
                        valid_last_lsn = frame.lsn;
                        last_end_lsn = frame.lsn;
                    }
                }
                pos += frame.total_len;
            }
            failure => {
                let before = BeforeDamage {
                    prev_lsn,
                    // Where the database was checkpointed is not known here.
                    first_damaged: match last_end_lsn {
                        0 => (first_lsn > 0).then_some(first_lsn),
                        lsn => Some(lsn + 1),
                    },
                    open_tx: pending_txs.keys().next().copied(),
                    last_tx_id,
                    batch: last_batch,
                };
                if !matches!(failure, FrameParse::ZeroTail)
                    && torn_tail(wal_bytes, pos, wal_gen, before).is_some()
                {
                    break;
                }
                if !matches!(failure, FrameParse::ZeroTail)
                    && has_valid_frame_after(wal_bytes, pos, wal_gen, prev_lsn)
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
                            format!("interior WAL corruption in generation {wal_gen}: {reason}"),
                        )),
                        FrameParse::Truncated | FrameParse::ZeroTail => {
                            Err(StorageError::CorruptWal(format!(
                                "interior WAL corruption in generation {wal_gen} at offset {pos}"
                            )))
                        }
                        FrameParse::Valid(_) => unreachable!(),
                    };
                }

                match failure {
                    FrameParse::ZeroTail | FrameParse::Truncated => break,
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
                            WalFrameKind::Commit | WalFrameKind::CommitTimed => {
                                is_final_bytes && pending_txs.contains_key(&tx_id)
                            }
                            WalFrameKind::Checkpoint => {
                                is_final_bytes && pos + frame_len < wal_bytes.len()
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

    Ok(WalSegmentSummary {
        wal_generation: wal_gen,
        timeline_id: segment_timeline_id,
        first_lsn: if valid_last_lsn == 0 { 0 } else { first_lsn },
        last_lsn: valid_last_lsn,
        first_commit_lsn,
        last_commit_lsn,
        first_commit_ts_us,
        last_commit_ts_us,
        committed_txs,
        uncommitted_txs: pending_txs.len() as u64,
        checkpoint_lsn,
        ended_with_checkpoint,
        valid_bytes: last_valid_end,
        truncated_tail_bytes: (wal_bytes.len().saturating_sub(last_valid_end)) as u64,
        has_untimestamped_commits,
    })
}

fn check_lsn_continuity(
    prev_gen: u64,
    prev_last_lsn: u64,
    prev_cp_lsn: u64,
    prev_ended_with_cp: bool,
    next_gen: u64,
    next_first_lsn: u64,
) -> Result<(), StorageError> {
    if prev_last_lsn == 0 || next_first_lsn == 0 {
        return Ok(());
    }
    let live_continuous = prev_last_lsn
        .checked_add(1)
        .is_some_and(|expected| next_first_lsn == expected);
    let restart_after_cp_continuous = prev_ended_with_cp
        && prev_cp_lsn > 0
        && prev_cp_lsn
            .checked_add(1)
            .is_some_and(|expected| next_first_lsn == expected);
    if !live_continuous && !restart_after_cp_continuous {
        return Err(StorageError::CorruptWal(format!(
            "WAL LSN discontinuity between generation {prev_gen} (last_lsn={prev_last_lsn}, cp_lsn={prev_cp_lsn}) and generation {next_gen} (first_lsn={next_first_lsn})"
        )));
    }
    Ok(())
}

fn check_cross_segment_continuity(
    prev_gen: u64,
    prev_last_lsn: u64,
    prev_cp_lsn: u64,
    prev_ended_with_cp: bool,
    next_gen: u64,
    next_first_lsn: u64,
) -> Result<(), StorageError> {
    if prev_gen.checked_add(1) != Some(next_gen) {
        return Err(StorageError::CorruptWal(format!(
            "missing WAL generation between {prev_gen} and {next_gen}"
        )));
    }
    check_lsn_continuity(
        prev_gen,
        prev_last_lsn,
        prev_cp_lsn,
        prev_ended_with_cp,
        next_gen,
        next_first_lsn,
    )
}

fn check_segment_timeline_match(
    expected_timeline_id: Option<[u8; 16]>,
    wal_gen: u64,
    actual_timeline_id: Option<[u8; 16]>,
    has_activity: bool,
) -> Result<(), StorageError> {
    match (expected_timeline_id, actual_timeline_id) {
        (Some(expected), Some(actual)) if expected != actual => {
            Err(StorageError::CorruptWal(format!(
                "WAL timeline mismatch: segment generation {wal_gen} has timeline_id '{}', expected '{}'",
                format_timeline_id_hex(actual).unwrap_or_default(),
                format_timeline_id_hex(expected).unwrap_or_default(),
            )))
        }
        (Some(expected), None) if has_activity => Err(StorageError::CorruptWal(format!(
            "WAL timeline mismatch: untimelined segment generation {wal_gen} cannot be replayed onto timeline-bound backup '{}'",
            format_timeline_id_hex(expected).unwrap_or_default(),
        ))),
        (None, Some(actual)) => Err(StorageError::CorruptWal(format!(
            "WAL timeline mismatch: timeline-bound WAL segment generation {wal_gen} ('{}') cannot be replayed onto legacy unbound backup",
            format_timeline_id_hex(actual).unwrap_or_default(),
        ))),
        _ => Ok(()),
    }
}

/// Incremental, bounded-memory Point-in-Time Recovery (PITR) replayer that streams one WAL
/// segment at a time directly onto `page_store` without buffering all segments or committed
/// pages in memory.
///
/// Designed for callers that stream segments into a disposable or staged output directory (such as
/// `restore_backup_pitr`), where [`Self::apply_segment`] mutates `page_store` incrementally as each
/// segment is processed. Callers that require full validation before mutating `page_store` can run
/// a zero-mutation preflight pass with [`Self::preflight_segment`] first, or use
/// [`recover_to_target`].
pub struct PitrReplayer {
    target: PitrTarget,
    expected_timeline_id: Option<[u8; 16]>,
    base_checkpoint_lsn: u64,
    segments_scanned: usize,
    segments_replayed: usize,
    replayed_txs: u64,
    replayed_pages: u64,
    skipped_txs_after_target: u64,
    discarded_uncommitted_txs: u64,
    stopped_at_lsn: u64,
    stopped_at_tx_id: u64,
    stopped_at_ts_us: Option<i64>,
    stopped_by_target: bool,
    target_reached: bool,
    previous_commit_ts: Option<i64>,
    prev_commit_tx_id: Option<u64>,
    max_seen_gen: u64,
    last_applied_gen: Option<u64>,
    prev_seg_info: Option<(u64, u64, u64, bool)>,
    checked_base_continuity: bool,
}

impl PitrReplayer {
    /// Validates the base backup's Page 0 Superblock against `target` and `expected_timeline_id`
    /// and initializes a streaming PITR replayer.
    pub fn new(
        page_store: &mut dyn PageStore,
        target: PitrTarget,
        expected_timeline_id: Option<[u8; 16]>,
    ) -> Result<Self, StorageError> {
        let raw_len = page_store.raw_len()?;
        if raw_len < PAGE_SIZE as u64 {
            return Err(StorageError::TruncatedFile {
                actual_bytes: raw_len,
                expected_min_bytes: PAGE_SIZE as u64,
            });
        }
        let mut base_page0 = Box::new([0u8; PAGE_SIZE]);
        page_store.read_page(0, &mut base_page0)?;
        let (base_sb, _base_hdr) = Superblock::decode_without_size_check(&base_page0)?;
        let base_checkpoint_lsn = base_sb.checkpoint_lsn;

        if let PitrTarget::TargetLsn { lsn, inclusive } = target
            && (lsn < base_checkpoint_lsn || (!inclusive && lsn == base_checkpoint_lsn))
        {
            return Err(StorageError::CorruptWal(format!(
                "PITR target LSN {lsn} (inclusive={inclusive}) precedes base backup checkpoint_lsn {base_checkpoint_lsn}"
            )));
        }

        let base_tid = (base_sb.timeline_id != [0u8; 16]).then_some(base_sb.timeline_id);
        if let Some(tid) = base_tid {
            if expected_timeline_id != Some(tid) {
                return Err(StorageError::CorruptWal(format!(
                    "PITR base backup timeline mismatch: Page 0 has '{}', expected '{}'",
                    format_timeline_id_hex(tid).unwrap_or_default(),
                    expected_timeline_id
                        .and_then(format_timeline_id_hex)
                        .unwrap_or_else(|| "none".to_owned()),
                )));
            }
        } else if let Some(exp) = expected_timeline_id {
            return Err(StorageError::CorruptWal(format!(
                "PITR base backup timeline mismatch: legacy Page 0 is untimelined, expected '{}'",
                format_timeline_id_hex(exp)
                    .unwrap_or_else(|| "00000000000000000000000000000000".to_owned()),
            )));
        }

        let target_reached = matches!(target, PitrTarget::Latest)
            || matches!(target, PitrTarget::TargetLsn { lsn, inclusive: true } if lsn == base_checkpoint_lsn);

        Ok(Self {
            target,
            expected_timeline_id,
            base_checkpoint_lsn,
            segments_scanned: 0,
            segments_replayed: 0,
            replayed_txs: 0,
            replayed_pages: 0,
            skipped_txs_after_target: 0,
            discarded_uncommitted_txs: 0,
            stopped_at_lsn: base_checkpoint_lsn,
            stopped_at_tx_id: 0,
            stopped_at_ts_us: None,
            stopped_by_target: false,
            target_reached,
            previous_commit_ts: None,
            prev_commit_tx_id: None,
            max_seen_gen: 1,
            last_applied_gen: None,
            prev_seg_info: None,
            checked_base_continuity: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_and_advance_segment_envelope(
        &mut self,
        wal_gen: u64,
        timeline_id: Option<[u8; 16]>,
        first_lsn: u64,
        last_lsn: u64,
        checkpoint_lsn: u64,
        ended_with_checkpoint: bool,
        committed_txs: u64,
    ) -> Result<(), StorageError> {
        if let Some(prev_g) = self.last_applied_gen {
            if wal_gen == prev_g {
                return Err(StorageError::CorruptWal(format!(
                    "duplicate WAL generation {wal_gen} supplied to PITR recovery"
                )));
            }
            if wal_gen < prev_g {
                return Err(StorageError::CorruptWal(format!(
                    "non-ascending WAL generation {wal_gen} after {prev_g} supplied to PITR recovery"
                )));
            }
            if prev_g.checked_add(1) != Some(wal_gen) {
                return Err(StorageError::CorruptWal(format!(
                    "missing WAL generation {} between {prev_g} and {wal_gen}",
                    prev_g + 1
                )));
            }
        }

        let has_activity = committed_txs > 0 || ended_with_checkpoint;
        check_segment_timeline_match(
            self.expected_timeline_id,
            wal_gen,
            timeline_id,
            has_activity,
        )?;

        if let Some((prev_gen, prev_last, prev_cp, prev_ended_cp)) = self.prev_seg_info {
            check_cross_segment_continuity(
                prev_gen,
                prev_last,
                prev_cp,
                prev_ended_cp,
                wal_gen,
                first_lsn,
            )?;
        }
        if !self.checked_base_continuity && first_lsn > 0 {
            self.checked_base_continuity = true;
            if self.base_checkpoint_lsn == 0 {
                if first_lsn != 1 {
                    return Err(StorageError::CorruptWal(format!(
                        "WAL segment generation {wal_gen} starts at LSN {first_lsn}, leaving a gap after base backup checkpoint_lsn 0"
                    )));
                }
            } else if first_lsn > self.base_checkpoint_lsn.saturating_add(2) {
                return Err(StorageError::CorruptWal(format!(
                    "WAL segment generation {wal_gen} starts at LSN {first_lsn}, leaving a gap after base backup checkpoint_lsn {}",
                    self.base_checkpoint_lsn
                )));
            }
        }

        if last_lsn > 0 {
            self.prev_seg_info = Some((wal_gen, last_lsn, checkpoint_lsn, ended_with_checkpoint));
        } else if let Some((_, prev_last, prev_cp, prev_ended_cp)) = self.prev_seg_info {
            // Empty header-only generation advances generation counter while preserving LSN anchor.
            self.prev_seg_info = Some((wal_gen, prev_last, prev_cp, prev_ended_cp));
        }
        self.last_applied_gen = Some(wal_gen);
        self.segments_scanned += 1;
        self.max_seen_gen = self.max_seen_gen.max(wal_gen);
        Ok(())
    }

    /// Validates one WAL segment in ascending `wal_generation` order without allocating page
    /// buffers or mutating any `PageStore`, enforcing identical envelope, timeline, continuity,
    /// `tx_id`, timestamp, and target checks as [`Self::apply_segment`].
    pub fn preflight_segment(&mut self, wal_bytes: &[u8]) -> Result<(), StorageError> {
        self.process_segment(None, wal_bytes)
    }

    /// Validates one WAL segment in ascending `wal_generation` order and streams qualifying
    /// committed transactions directly onto `page_store` with bounded per-transaction memory.
    pub fn apply_segment(
        &mut self,
        page_store: &mut dyn PageStore,
        wal_bytes: &[u8],
    ) -> Result<(), StorageError> {
        self.process_segment(Some(page_store), wal_bytes)
    }

    fn process_segment(
        &mut self,
        mut page_store: Option<&mut dyn PageStore>,
        wal_bytes: &[u8],
    ) -> Result<(), StorageError> {
        enum ReplayOp {
            Fpi {
                page_id: u32,
                page: Box<[u8; PAGE_SIZE]>,
            },
            Delta {
                page_id: u32,
                payload: Vec<u8>,
            },
        }

        let summary = inspect_wal_bytes(wal_bytes)?;
        let wal_gen = summary.wal_generation;
        self.validate_and_advance_segment_envelope(
            wal_gen,
            summary.timeline_id,
            summary.first_lsn,
            summary.last_lsn,
            summary.checkpoint_lsn,
            summary.ended_with_checkpoint,
            summary.committed_txs,
        )?;
        self.discarded_uncommitted_txs += summary.uncommitted_txs;

        let timed_target = matches!(self.target, PitrTarget::TargetTimeUs { .. });
        let tx_id_target = matches!(self.target, PitrTarget::TargetTxId { .. });
        if self.stopped_by_target && !timed_target && !tx_id_target {
            self.skipped_txs_after_target += summary.committed_txs;
            return Ok(());
        }

        // Parse validated prefix `WAL_HEADER_SIZE..summary.valid_bytes`. In apply mode
        // (`page_store.is_some()`), apply each qualifying committed transaction immediately using a
        // reusable 8 KiB buffer; in preflight mode (`page_store.is_none()`), skip all page/delta
        // allocations and `PageStore` writes while enforcing identical validation and state updates.
        let mut pos = WAL_HEADER_SIZE;
        let mut pending_ops: BTreeMap<u64, Vec<ReplayOp>> = BTreeMap::new();
        let mut pending_txs_with_ops: HashSet<u64> = HashSet::new();
        let mut delta_buf: Option<Box<[u8; PAGE_SIZE]>> = None;
        let mut seg_contributed = false;

        while pos < summary.valid_bytes {
            let FrameParse::Valid(frame) = try_parse_frame(wal_bytes, pos, wal_gen) else {
                return Err(StorageError::CorruptWal(format!(
                    "unexpected frame parse error inside validated WAL generation {wal_gen} at offset {pos}"
                )));
            };
            match frame.kind {
                WalFrameKind::FpiPage => {
                    if self.stopped_by_target || page_store.is_none() {
                        pending_txs_with_ops.insert(frame.tx_id);
                    } else {
                        let mut page = Box::new([0u8; PAGE_SIZE]);
                        page.copy_from_slice(
                            &wal_bytes[frame.payload_start..frame.payload_start + PAGE_SIZE],
                        );
                        pending_ops
                            .entry(frame.tx_id)
                            .or_default()
                            .push(ReplayOp::Fpi {
                                page_id: frame.page_id,
                                page,
                            });
                    }
                }
                WalFrameKind::PageDelta => {
                    let payload =
                        &wal_bytes[frame.payload_start..frame.payload_start + frame.payload_len];
                    if batch_of_marker(payload, frame.lsn).is_some() {
                        // Changes nothing.
                    } else if self.stopped_by_target || page_store.is_none() {
                        pending_txs_with_ops.insert(frame.tx_id);
                    } else {
                        pending_ops
                            .entry(frame.tx_id)
                            .or_default()
                            .push(ReplayOp::Delta {
                                page_id: frame.page_id,
                                payload: payload.to_vec(),
                            });
                    }
                }
                WalFrameKind::Commit | WalFrameKind::CommitTimed => {
                    let commit_ts_us = if frame.kind == WalFrameKind::CommitTimed {
                        let p = &wal_bytes
                            [frame.payload_start..frame.payload_start + frame.payload_len];
                        let (ts, _) = parse_commit_timed_payload(p, pos)?;
                        Some(ts)
                    } else {
                        None
                    };
                    let ops = pending_ops.remove(&frame.tx_id);
                    let had_ops = ops.is_some() || pending_txs_with_ops.remove(&frame.tx_id);

                    // Transactions at or before the base backup checkpoint are already durable
                    // in the base backup; drop their buffered ops without replaying or counting them.
                    if frame.lsn <= self.base_checkpoint_lsn {
                        pos += frame.total_len;
                        continue;
                    }

                    if tx_id_target {
                        if let Some(prev) = self.prev_commit_tx_id
                            && frame.tx_id <= prev
                        {
                            return Err(StorageError::CorruptWal(format!(
                                "transaction IDs reset or moved backward at LSN {} (tx_id={} after {}); use an LSN recovery target",
                                frame.lsn, frame.tx_id, prev
                            )));
                        }
                        self.prev_commit_tx_id = Some(frame.tx_id);
                    }

                    if let PitrTarget::TargetTimeUs { ts_us, inclusive } = self.target
                        && let Some(ts) = commit_ts_us
                    {
                        let ts_qualifies = if inclusive { ts <= ts_us } else { ts < ts_us };
                        if self.previous_commit_ts.is_some_and(|prev| ts < prev)
                            && (!self.stopped_by_target || ts_qualifies)
                        {
                            return Err(StorageError::CorruptWal(format!(
                                "commit timestamps move backward at LSN {}; use an LSN recovery target",
                                frame.lsn
                            )));
                        }
                        self.previous_commit_ts =
                            Some(self.previous_commit_ts.map_or(ts, |prev| prev.max(ts)));
                    }

                    if self.stopped_by_target {
                        if had_ops {
                            self.skipped_txs_after_target += 1;
                        }
                        pos += frame.total_len;
                        continue;
                    }

                    let (qualifies, exact_match) = match self.target {
                        PitrTarget::Latest => (true, false),
                        PitrTarget::TargetLsn { lsn, inclusive } => {
                            if inclusive {
                                (frame.lsn <= lsn, frame.lsn == lsn)
                            } else {
                                (frame.lsn < lsn, false)
                            }
                        }
                        PitrTarget::TargetTxId { tx_id, inclusive } => {
                            if inclusive {
                                (frame.tx_id <= tx_id, frame.tx_id == tx_id)
                            } else {
                                (frame.tx_id < tx_id, false)
                            }
                        }
                        PitrTarget::TargetTimeUs { ts_us, inclusive } => {
                            let Some(ts) = commit_ts_us else {
                                return Err(StorageError::CorruptWal(format!(
                                    "cannot apply TargetTimeUs PITR to untimestamped legacy Commit frame at LSN {} in generation {wal_gen}",
                                    frame.lsn
                                )));
                            };
                            if inclusive {
                                (ts <= ts_us, ts == ts_us)
                            } else {
                                (ts < ts_us, false)
                            }
                        }
                    };

                    if qualifies {
                        if let Some(ps) = page_store.as_deref_mut() {
                            if let Some(tx_ops) = ops {
                                for op in tx_ops {
                                    match op {
                                        ReplayOp::Fpi { page_id, page } => {
                                            ps.write_page(page_id, &page)?;
                                            self.replayed_pages += 1;
                                        }
                                        ReplayOp::Delta { page_id, payload } => {
                                            let buf: &mut [u8; PAGE_SIZE] = delta_buf
                                                .get_or_insert_with(|| Box::new([0u8; PAGE_SIZE]));
                                            ps.read_page(page_id, buf)?;
                                            apply_page_delta(buf, &payload, page_id)?;
                                            ps.write_page(page_id, buf)?;
                                            self.replayed_pages += 1;
                                        }
                                    }
                                }
                                self.replayed_txs += 1;
                                seg_contributed = true;
                            }
                        } else if had_ops {
                            self.replayed_txs += 1;
                            seg_contributed = true;
                        }
                        self.stopped_at_lsn = frame.lsn;
                        self.stopped_at_tx_id = frame.tx_id;
                        self.stopped_at_ts_us = commit_ts_us;
                        if exact_match {
                            self.target_reached = true;
                            if matches!(
                                self.target,
                                PitrTarget::TargetLsn { .. } | PitrTarget::TargetTxId { .. }
                            ) {
                                self.stopped_by_target = true;
                            }
                        }
                    } else {
                        self.stopped_by_target = true;
                        self.target_reached = true;
                        if had_ops {
                            self.skipped_txs_after_target += 1;
                        }
                    }
                }
                WalFrameKind::Rollback => {
                    pending_ops.remove(&frame.tx_id);
                    pending_txs_with_ops.remove(&frame.tx_id);
                }
                WalFrameKind::Checkpoint => {}
            }
            pos += frame.total_len;
        }

        if seg_contributed {
            self.segments_replayed += 1;
        }
        Ok(())
    }

    /// Returns `true` when remaining verified segments can be accounted for in O(1) via
    /// [`Self::record_skipped_verified_segment`] without reading their `.wal` files.
    pub fn can_skip_remaining_segments(&self) -> bool {
        self.stopped_by_target && matches!(self.target, PitrTarget::TargetLsn { .. })
    }

    /// Accounts for a verified post-target archived segment from its metadata sidecar in O(1)
    /// without reading the `.wal` file, while still enforcing ascending generation, timeline
    /// match, and cross-segment LSN continuity.
    pub fn record_skipped_verified_segment(
        &mut self,
        meta: &ArchivedSegmentMeta,
    ) -> Result<(), StorageError> {
        if !self.can_skip_remaining_segments() {
            return Err(StorageError::CorruptWal(
                "cannot skip WAL segment before TargetLsn recovery has stopped at target"
                    .to_owned(),
            ));
        }
        let meta_tid = match meta.timeline_id.as_deref() {
            Some(s) => Some(parse_timeline_id_hex(s)?),
            None => None,
        };
        self.validate_and_advance_segment_envelope(
            meta.wal_generation,
            meta_tid,
            meta.first_lsn,
            meta.last_lsn,
            meta.checkpoint_lsn,
            meta.ended_with_checkpoint,
            meta.committed_txs,
        )?;
        self.skipped_txs_after_target += meta.committed_txs;
        Ok(())
    }

    /// Finalizes PITR recovery: aligns file size to `Superblock::total_pages`, stamps
    /// `checkpoint_lsn` and optional `new_timeline_id` on Page 0, calls `page_store.sync_all()`,
    /// and returns the [`PitrRecoveryReport`].
    pub fn finish(
        self,
        page_store: &mut dyn PageStore,
        new_timeline_id: Option<[u8; 16]>,
    ) -> Result<PitrRecoveryReport, StorageError> {
        if new_timeline_id == Some([0u8; 16]) {
            return Err(StorageError::CorruptWal(
                "PITR finish new_timeline_id must be non-zero".to_owned(),
            ));
        }
        let mut page0 = Box::new([0u8; PAGE_SIZE]);
        page_store.read_page(0, &mut page0)?;
        let (mut final_sb, final_hdr) = Superblock::decode_without_size_check(&page0)?;
        let cur_raw_len = page_store.raw_len()?;
        let expected_bytes = u64::from(final_sb.total_pages) * PAGE_SIZE as u64;
        let mut truncated = false;
        if cur_raw_len > expected_bytes {
            page_store.truncate_pages(final_sb.total_pages)?;
            truncated = true;
        }

        let final_cp_lsn = final_sb.checkpoint_lsn.max(self.stopped_at_lsn);
        let timeline_changed = new_timeline_id.is_some_and(|tid| final_sb.timeline_id != tid);
        let updated_page0 =
            final_sb.checkpoint_lsn != final_cp_lsn || self.replayed_pages > 0 || timeline_changed;
        if updated_page0 {
            final_sb.checkpoint_lsn = final_cp_lsn;
            if let Some(new_tid) = new_timeline_id {
                final_sb.timeline_id = new_tid;
            }
            let stamped = final_sb.encode_page_with_lsn(final_hdr.lsn.max(final_cp_lsn));
            page_store.write_page(0, &stamped)?;
        }
        if updated_page0 || truncated {
            page_store.sync_all()?;
        }

        let next_wal_generation = self
            .max_seen_gen
            .checked_add(1)
            .ok_or_else(|| StorageError::CorruptWal("WAL generation overflow".to_owned()))?
            .max(2);

        Ok(PitrRecoveryReport {
            base_checkpoint_lsn: self.base_checkpoint_lsn,
            segments_scanned: self.segments_scanned,
            segments_replayed: self.segments_replayed,
            replayed_txs: self.replayed_txs,
            replayed_pages: self.replayed_pages,
            skipped_txs_after_target: self.skipped_txs_after_target,
            discarded_uncommitted_txs: self.discarded_uncommitted_txs,
            stopped_at_lsn: final_cp_lsn,
            stopped_at_tx_id: self.stopped_at_tx_id,
            stopped_at_ts_us: self.stopped_at_ts_us,
            target_reached: self.target_reached,
            next_wal_generation,
        })
    }
}

/// Convenience API that executes multi-segment Point-in-Time Redo WAL recovery directly onto
/// `page_store` starting from a verified base backup's `Page 0` Superblock and stopping cleanly
/// at `target`.
///
/// Runs a complete zero-mutation preflight pass ([`PitrReplayer::preflight_segment`]) across all
/// supplied segments BEFORE writing any page to `page_store`, so any validation failure leaves
/// `page_store` completely untouched. For single-pass incremental streaming into a disposable or
/// staged output directory, use [`PitrReplayer`] directly.
///
/// Safety invariants enforced:
/// - Rejects any target LSN earlier than the base backup's `checkpoint_lsn`.
/// - Rejects duplicate or missing WAL generations (zero silent gaps) and cross-segment LSN jumps.
/// - Rejects interior corruption, `tx_id`/timestamp monotonicity violations, timeline mismatches,
///   and untimestamped legacy `Commit` frames under `TargetTimeUs` before mutating `page_store`.
/// - Applies only complete transactions that qualify under `target` (zero partial transaction bleed).
/// - Updates `Page 0` `checkpoint_lsn` and calls `page_store.sync_all()` atomically at completion.
pub fn recover_to_target(
    page_store: &mut dyn PageStore,
    segments: &[&[u8]],
    target: PitrTarget,
) -> Result<PitrRecoveryReport, StorageError> {
    let raw_len = page_store.raw_len()?;
    if raw_len < PAGE_SIZE as u64 {
        return Err(StorageError::TruncatedFile {
            actual_bytes: raw_len,
            expected_min_bytes: PAGE_SIZE as u64,
        });
    }
    let mut base_page0 = Box::new([0u8; PAGE_SIZE]);
    page_store.read_page(0, &mut base_page0)?;
    let (base_sb, _base_hdr) = Superblock::decode_without_size_check(&base_page0)?;
    let expected_timeline_id = (base_sb.timeline_id != [0u8; 16]).then_some(base_sb.timeline_id);

    let mut preflight = PitrReplayer::new(page_store, target, expected_timeline_id)?;

    // Decode headers, sort strictly by wal_generation, and reject duplicates or gaps up front.
    let mut ordered: Vec<(u64, &[u8])> = Vec::with_capacity(segments.len());
    for seg in segments {
        let hdr = WalHeader::decode_and_verify(seg)?;
        ordered.push((hdr.wal_generation, *seg));
    }
    ordered.sort_by_key(|(wal_gen, _)| *wal_gen);
    for w in ordered.windows(2) {
        if w[0].0 == w[1].0 {
            return Err(StorageError::CorruptWal(format!(
                "duplicate WAL generation {} supplied to PITR recovery",
                w[0].0
            )));
        }
        if w[0].0.checked_add(1) != Some(w[1].0) {
            return Err(StorageError::CorruptWal(format!(
                "missing WAL generation {} between {} and {}",
                w[0].0 + 1,
                w[0].0,
                w[1].0
            )));
        }
    }

    // Preflight pass: validate every segment without mutating `page_store`.
    for &(_, wal_bytes) in &ordered {
        preflight.preflight_segment(wal_bytes)?;
    }
    preflight
        .max_seen_gen
        .checked_add(1)
        .ok_or_else(|| StorageError::CorruptWal("WAL generation overflow".to_owned()))?;

    // Apply pass: stream verified qualifying transactions onto `page_store` and finalize.
    let mut replayer = PitrReplayer::new(page_store, target, expected_timeline_id)?;
    for (_, wal_bytes) in ordered {
        replayer.apply_segment(page_store, wal_bytes)?;
    }
    replayer.finish(page_store, None)
}

/// Validates and atomically archives a completed WAL byte buffer into `archive_dir` as
/// `wal-{gen:020}.wal` + `wal-{gen:020}.meta.json`.
///
/// - Strips any trailing preallocated zeros or uncommitted tail bytes (`..summary.valid_bytes`).
/// - Idempotent when an identical segment already exists in `archive_dir`.
/// - Fails closed (`CorruptWal`) if the same `wal_generation` already exists with divergent bytes.
pub fn archive_wal_bytes(
    archive_dir: &Path,
    wal_bytes: &[u8],
) -> Result<ArchivedSegmentMeta, StorageError> {
    let summary = inspect_wal_bytes(wal_bytes)?;
    archive_wal_bytes_with_summary(archive_dir, wal_bytes, &summary)
}

/// Validates and atomically publishes a live (in-progress) WAL snapshot into `snapshot_dir` as
/// `wal-{gen:020}.live.wal` without creating `.wal` or `.meta.json` archive entries.
pub fn archive_live_wal_snapshot_bytes(
    snapshot_dir: &Path,
    wal_bytes: &[u8],
) -> Result<ArchivedSegmentMeta, StorageError> {
    let summary = inspect_wal_bytes(wal_bytes)?;
    let clean_bytes = &wal_bytes[..summary.valid_bytes];
    let sha256 = sha256_hex_bytes(clean_bytes);
    let file_name = wal_live_snapshot_file_name(summary.wal_generation);

    create_dir_all_durable(snapshot_dir)?;
    write_file_atomic_replace(snapshot_dir, &file_name, clean_bytes)?;

    let mut meta = ArchivedSegmentMeta::from_summary(&summary, &sha256, clean_bytes.len() as u64);
    meta.file_name = file_name;
    Ok(meta)
}

fn archive_wal_bytes_with_summary(
    archive_dir: &Path,
    wal_bytes: &[u8],
    summary: &WalSegmentSummary,
) -> Result<ArchivedSegmentMeta, StorageError> {
    let clean_bytes = &wal_bytes[..summary.valid_bytes];
    let sha256 = sha256_hex_bytes(clean_bytes);
    let file_name = wal_archive_file_name(summary.wal_generation);
    let meta_name = wal_archive_meta_name(summary.wal_generation);
    let meta = ArchivedSegmentMeta::from_summary(summary, &sha256, clean_bytes.len() as u64);

    create_dir_all_durable(archive_dir)?;
    let wal_path = archive_dir.join(&file_name);
    let meta_path = archive_dir.join(&meta_name);

    if wal_path.exists() {
        let existing_bytes = fs::read(&wal_path)?;
        let existing_sha = sha256_hex_bytes(&existing_bytes);
        if existing_sha != sha256 {
            return Err(StorageError::CorruptWal(format!(
                "refusing to overwrite archived WAL generation {} with divergent bytes (existing sha256={existing_sha}, new={sha256})",
                summary.wal_generation
            )));
        }
        if !meta_path.exists() {
            let meta_json = serialize_segment_meta_json(&meta);
            write_archive_file(archive_dir, &meta_name, meta_json.as_bytes())?;
        } else if parse_segment_meta_json(&fs::read_to_string(&meta_path)?)? != meta {
            return Err(StorageError::CorruptWal(format!(
                "archived WAL metadata differs for generation {}",
                summary.wal_generation
            )));
        }
        sync_dir_best_effort(archive_dir)?;
        return Ok(meta);
    }

    if meta_path.exists() {
        return Err(StorageError::CorruptWal(format!(
            "orphaned WAL archive metadata '{}' exists without '{}'",
            meta_name, file_name
        )));
    }

    write_archive_file(archive_dir, &file_name, clean_bytes)?;
    let meta_json = serialize_segment_meta_json(&meta);
    write_archive_file(archive_dir, &meta_name, meta_json.as_bytes())?;
    Ok(meta)
}

#[cfg(test)]
thread_local! {
    /// Stands for a full disk under the archive.
    static ARCHIVE_DISK_IS_FULL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// [`write_file_atomic_replace`], with [`StorageError::DiskFull`] when there was no room: nothing
/// is in the archive then, and the log can be kept and archived later.
fn write_archive_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), StorageError> {
    let written = replace_file_before_dir_sync(dir, name, bytes);
    #[cfg(test)]
    let written = match ARCHIVE_DISK_IS_FULL.get() {
        true => Err(io::Error::from(io::ErrorKind::StorageFull).into()),
        false => written,
    };
    written.map_err(|err| match err {
        StorageError::Io(err) if is_disk_full(&err) => StorageError::DiskFull(err.to_string()),
        err => err,
    })?;
    sync_dir_best_effort(dir)
}

/// Tells an archive that holds no segment yet from any empty directory. It names the timeline of
/// its database and the log generation that was current when it was written: that one and the
/// later ones belong in the archive. Written when a database that is already bound to the archive
/// is opened again, and by a backup.
const WAL_ARCHIVE_MARKER_FILE: &str = ".rustsql-wal-archive";

/// Creates `archive_dir` and its marker unless the marker is there.
pub fn mark_wal_archive(
    archive_dir: &Path,
    timeline: &str,
    generation: u64,
) -> Result<(), StorageError> {
    if archive_dir.join(WAL_ARCHIVE_MARKER_FILE).exists() {
        return Ok(());
    }
    create_dir_all_durable(archive_dir)?;
    let marker = format!("{timeline}\n{generation}\n");
    write_archive_file(archive_dir, WAL_ARCHIVE_MARKER_FILE, marker.as_bytes())
}

/// The `(timeline, generation)` of the marker, `None` if there is none that can be read.
pub(crate) fn read_wal_archive_marker(archive_dir: &Path) -> Option<(String, u64)> {
    let text = std::fs::read_to_string(archive_dir.join(WAL_ARCHIVE_MARKER_FILE)).ok()?;
    let (timeline, generation) = text.split_once('\n')?;
    Some((timeline.to_owned(), generation.trim().parse().ok()?))
}

/// Lists and parses all archived WAL segment metadata sidecars in `archive_dir`, sorted by
/// ascending `wal_generation`. Strictly read-only (ignores generations covered by an interrupted
/// `.prune-in-progress` marker).
pub fn list_archived_segments(
    archive_dir: &Path,
) -> Result<Vec<ArchivedSegmentMeta>, StorageError> {
    if !archive_dir.exists() {
        return Ok(Vec::new());
    }
    let pruned_through = read_prune_marker_if_present(archive_dir)?;
    let mut metas = Vec::new();
    for entry in fs::read_dir(archive_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(wal_gen) = parse_archive_generation(&name, ".meta.json") {
            if pruned_through.is_some_and(|max_p| wal_gen <= max_p) {
                continue;
            }
            let raw = fs::read_to_string(entry.path())?;
            let meta = parse_segment_meta_json(&raw)?;
            if meta.wal_generation != wal_gen {
                return Err(StorageError::CorruptWal(format!(
                    "archive metadata file '{name}' declares mismatched generation {}",
                    meta.wal_generation
                )));
            }
            metas.push(meta);
        }
    }
    metas.sort_by_key(|m| m.wal_generation);
    Ok(metas)
}

/// Comprehensively verifies every segment in `archive_dir`:
/// - Strictly read-only (ignores generations covered by an interrupted `.prune-in-progress` marker).
/// - Ensures every `.wal` has a matching `.meta.json` and vice versa.
/// - Recomputes SHA-256 of every archived `.wal` and checks exact match against `.meta.json`.
/// - Runs `inspect_wal_bytes` on every segment to verify header + frame CRCs + LSN monotonicity.
/// - Checks strict generation, cross-segment LSN, and cross-segment timeline consistency.
pub fn verify_wal_archive(archive_dir: &Path) -> Result<WalArchiveReport, StorageError> {
    if !archive_dir.exists() {
        return Err(StorageError::CorruptWal(format!(
            "WAL archive directory '{}' does not exist",
            archive_dir.display()
        )));
    }
    let pruned_through = read_prune_marker_if_present(archive_dir)?;

    let mut wal_gens: BTreeMap<u64, PathBuf> = BTreeMap::new();
    let mut meta_gens: BTreeMap<u64, PathBuf> = BTreeMap::new();

    for entry in fs::read_dir(archive_dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        if let Some(wal_gen) = parse_archive_generation(&name, ".wal") {
            if pruned_through.is_some_and(|max_p| wal_gen <= max_p) {
                continue;
            }
            wal_gens.insert(wal_gen, entry.path());
        } else if let Some(wal_gen) = parse_archive_generation(&name, ".meta.json") {
            if pruned_through.is_some_and(|max_p| wal_gen <= max_p) {
                continue;
            }
            meta_gens.insert(wal_gen, entry.path());
        }
    }

    for &wal_gen in wal_gens.keys() {
        if !meta_gens.contains_key(&wal_gen) {
            return Err(StorageError::CorruptWal(format!(
                "archived WAL generation {wal_gen} is missing its metadata sidecar '{}'",
                wal_archive_meta_name(wal_gen)
            )));
        }
    }
    for &wal_gen in meta_gens.keys() {
        if !wal_gens.contains_key(&wal_gen) {
            return Err(StorageError::CorruptWal(format!(
                "archived metadata sidecar for generation {wal_gen} is missing '{}'",
                wal_archive_file_name(wal_gen)
            )));
        }
    }

    let mut segments = Vec::with_capacity(wal_gens.len());
    let mut total_bytes = 0u64;
    let mut min_lsn: Option<u64> = None;
    let mut max_lsn: Option<u64> = None;
    let mut min_commit_ts_us: Option<i64> = None;
    let mut max_commit_ts_us: Option<i64> = None;

    for (wal_gen, wal_path) in &wal_gens {
        let meta_raw = fs::read_to_string(&meta_gens[wal_gen])?;
        let meta = parse_segment_meta_json(&meta_raw)?;
        if meta.wal_generation != *wal_gen {
            return Err(StorageError::CorruptWal(format!(
                "metadata generation mismatch for segment {wal_gen}: meta says {}",
                meta.wal_generation
            )));
        }

        let wal_bytes = fs::read(wal_path)?;
        if wal_bytes.len() as u64 != meta.byte_len {
            return Err(StorageError::CorruptWal(format!(
                "archived WAL generation {wal_gen} byte length {} != metadata {}",
                wal_bytes.len(),
                meta.byte_len
            )));
        }
        let actual_sha = sha256_hex_bytes(&wal_bytes);
        if actual_sha != meta.sha256 {
            return Err(StorageError::CorruptWal(format!(
                "archived WAL generation {wal_gen} SHA-256 mismatch: expected {}, got {actual_sha}",
                meta.sha256
            )));
        }

        let summary = inspect_wal_bytes(&wal_bytes)?;
        let expected_meta =
            ArchivedSegmentMeta::from_summary(&summary, &actual_sha, wal_bytes.len() as u64);
        if meta != expected_meta || summary.valid_bytes != wal_bytes.len() {
            return Err(StorageError::CorruptWal(format!(
                "archived WAL generation {wal_gen} content disagrees with metadata sidecar"
            )));
        }

        total_bytes = total_bytes.saturating_add(meta.byte_len);
        if meta.first_lsn > 0 {
            min_lsn = Some(min_lsn.map_or(meta.first_lsn, |c| c.min(meta.first_lsn)));
        }
        if meta.last_lsn > 0 {
            max_lsn = Some(max_lsn.map_or(meta.last_lsn, |c| c.max(meta.last_lsn)));
        }
        if let Some(ts) = meta.first_commit_ts_us {
            min_commit_ts_us = Some(min_commit_ts_us.map_or(ts, |c| c.min(ts)));
        }
        if let Some(ts) = meta.last_commit_ts_us {
            max_commit_ts_us = Some(max_commit_ts_us.map_or(ts, |c| c.max(ts)));
        }
        segments.push(meta);
    }

    const MAX_MISSING_GENERATIONS: usize = 1_024;
    let mut missing_generations = Vec::new();
    let mut continuity_errors = Vec::new();
    let mut last_non_empty: Option<&ArchivedSegmentMeta> = None;
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            let prev = &segments[idx - 1];
            let expected_next = prev.wal_generation.checked_add(1);
            if expected_next.is_none_or(|exp| seg.wal_generation > exp) {
                if let Some(start) = expected_next {
                    let gap_len = seg.wal_generation - start;
                    let remaining_cap =
                        MAX_MISSING_GENERATIONS.saturating_sub(missing_generations.len()) as u64;
                    let to_push = gap_len.min(remaining_cap);
                    for offset in 0..to_push {
                        missing_generations.push(start + offset);
                    }
                    if gap_len > to_push {
                        continuity_errors.push(format!(
                            "missing {gap_len} WAL generations between {} and {} (listing capped at {MAX_MISSING_GENERATIONS})",
                            prev.wal_generation, seg.wal_generation
                        ));
                    }
                }
                last_non_empty = None;
            } else if seg.first_lsn > 0
                && let Some(anchor) = last_non_empty
                && let Err(err) = check_lsn_continuity(
                    anchor.wal_generation,
                    anchor.last_lsn,
                    anchor.checkpoint_lsn,
                    anchor.ended_with_checkpoint,
                    seg.wal_generation,
                    seg.first_lsn,
                )
            {
                continuity_errors.push(err.to_string());
            }
        }
        if seg.last_lsn > 0 {
            last_non_empty = Some(seg);
        }
    }

    // Cross-segment timeline consistency check: every non-empty segment in one archive must
    // belong to the same 128-bit database timeline (or all be legacy untimelined).
    let mut anchor_timeline: Option<(u64, &str)> = None;
    let mut unbound_non_empty_gen: Option<u64> = None;
    for seg in &segments {
        let has_frames = seg.last_lsn > 0 || seg.committed_txs > 0 || seg.ended_with_checkpoint;
        match seg.timeline_id.as_deref() {
            Some(tid) => {
                if let Some((prev_gen, prev_tid)) = anchor_timeline {
                    if prev_tid != tid {
                        continuity_errors.push(format!(
                            "WAL archive timeline_id mismatch: generation {} has timeline_id '{tid}', expected '{prev_tid}' (from generation {prev_gen})",
                            seg.wal_generation
                        ));
                    }
                } else {
                    anchor_timeline = Some((seg.wal_generation, tid));
                    if let Some(unbound_gen) = unbound_non_empty_gen {
                        continuity_errors.push(format!(
                            "WAL archive timeline_id mismatch: generation {unbound_gen} is untimelined while generation {} has timeline_id '{tid}'",
                            seg.wal_generation
                        ));
                    }
                }
            }
            None if has_frames => {
                if let Some((anchor_gen, anchor_tid)) = anchor_timeline {
                    continuity_errors.push(format!(
                        "WAL archive timeline_id mismatch: generation {} is untimelined while generation {anchor_gen} has timeline_id '{anchor_tid}'",
                        seg.wal_generation
                    ));
                } else if unbound_non_empty_gen.is_none() {
                    unbound_non_empty_gen = Some(seg.wal_generation);
                }
            }
            None => {}
        }
    }

    let verified = missing_generations.is_empty() && continuity_errors.is_empty();
    Ok(WalArchiveReport {
        archive_dir: archive_dir.to_path_buf(),
        segments,
        total_bytes,
        min_lsn,
        max_lsn,
        min_commit_ts_us,
        max_commit_ts_us,
        missing_generations,
        continuity_errors,
        verified,
    })
}

/// Safely removes archived WAL segments whose entire LSN span is strictly older than
/// `retain_from_lsn` (`meta.last_lsn > 0 && meta.last_lsn < retain_from_lsn`).
///
/// Crash-safe via an atomic `.prune-in-progress` marker written before unlinking any segment and
/// cleared only after all pruned files are unlinked and synced. Refuses to prune if
/// `verify_wal_archive` detects corruption or archive gaps.
pub fn prune_wal_archive(
    archive_dir: &Path,
    retain_from_lsn: u64,
) -> Result<ArchivePruneReport, StorageError> {
    if archive_dir.exists() {
        finish_interrupted_prune(archive_dir)?;
    }
    let report = verify_wal_archive(archive_dir)?;
    if !report.verified {
        return Err(StorageError::CorruptWal(format!(
            "refusing to prune WAL archive '{}' with gaps ({:?}) or continuity errors ({:?})",
            archive_dir.display(),
            report.missing_generations,
            report.continuity_errors
        )));
    }

    // Prune strictly from the oldest contiguous prefix so pruning can NEVER introduce a
    // generation gap between retained segments.
    let mut prune_prefix_len = 0usize;
    for (idx, meta) in report.segments.iter().enumerate() {
        if meta.last_lsn > 0 && meta.last_lsn < retain_from_lsn {
            prune_prefix_len = idx + 1;
        } else if meta.last_lsn >= retain_from_lsn {
            break;
        }
    }

    if prune_prefix_len == 0 {
        return Ok(ArchivePruneReport {
            archive_dir: archive_dir.to_path_buf(),
            retain_from_lsn,
            removed_generations: Vec::new(),
            retained_segments: report.segments.len(),
            freed_bytes: 0,
        });
    }

    let max_pruned_gen = report.segments[prune_prefix_len - 1].wal_generation;
    let marker_json =
        format!("{{\n  \"format_version\": 1,\n  \"max_pruned_gen\": {max_pruned_gen}\n}}\n");
    write_file_atomic_replace(archive_dir, PRUNE_MARKER_FILE, marker_json.as_bytes())?;

    let mut removed_generations = Vec::with_capacity(prune_prefix_len);
    let mut freed_bytes = 0u64;
    for meta in &report.segments[..prune_prefix_len] {
        let wal_path = archive_dir.join(&meta.file_name);
        let meta_path = archive_dir.join(wal_archive_meta_name(meta.wal_generation));
        let meta_len = fs::metadata(&meta_path).map_or(0, |m| m.len());
        // Remove sidecar BEFORE segment (inverse of publish order); ignore NotFound for crash
        // recovery idempotency.
        match disk::remove_file(&meta_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(StorageError::Io(e)),
        }
        match disk::remove_file(&wal_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(StorageError::Io(e)),
        }
        removed_generations.push(meta.wal_generation);
        freed_bytes = freed_bytes
            .saturating_add(meta.byte_len)
            .saturating_add(meta_len);
    }
    let retained_segments = report.segments.len().saturating_sub(prune_prefix_len);
    sync_dir_best_effort(archive_dir)?;
    match disk::remove_file(archive_dir.join(PRUNE_MARKER_FILE)) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(StorageError::Io(e)),
    }
    sync_dir_best_effort(archive_dir)?;

    Ok(ArchivePruneReport {
        archive_dir: archive_dir.to_path_buf(),
        retain_from_lsn,
        removed_generations,
        retained_segments,
        freed_bytes,
    })
}

/// Fail-closed `WalStore` decorator that atomically archives every completed WAL generation to
/// `config.archive_dir` inside `reset()` **before** truncating the live WAL.
///
/// If archiving fails (e.g., archive disk full, read-only path, or divergent generation collision),
/// `reset()` returns `Err` without truncating the live WAL so zero committed history is ever lost.
pub struct ArchivingWalStore {
    inner: Box<dyn WalStore>,
    config: WalArchiveConfig,
}

impl ArchivingWalStore {
    pub fn new(inner: Box<dyn WalStore>, config: WalArchiveConfig) -> Result<Self, StorageError> {
        create_dir_all_durable(&config.archive_dir)?;
        Ok(Self { inner, config })
    }
}

impl WalStore for ArchivingWalStore {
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
        self.inner.sync_data()
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        self.inner.sync_all()
    }

    fn truncate(&mut self, new_len: u64) -> Result<(), StorageError> {
        self.inner.truncate(new_len)
    }

    fn prepare_reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.inner.prepare_reset(header)
    }

    fn reset(&mut self, header: &[u8; WAL_HEADER_SIZE]) -> Result<(), StorageError> {
        self.reset_with_wal_observer(header, &mut |_| {})
    }

    fn observes_wal_on_reset(&self) -> bool {
        true
    }

    fn reset_with_wal_observer(
        &mut self,
        header: &[u8; WAL_HEADER_SIZE],
        on_complete_wal: &mut dyn FnMut(&[u8]),
    ) -> Result<(), StorageError> {
        let cur_len = self.inner.len()?;
        if cur_len > WAL_HEADER_SIZE as u64 {
            let wal_bytes = self.inner.read_all()?;
            // Only archive/observe if the WAL contains at least one valid frame beyond the 32-byte header.
            let summary = inspect_wal_bytes(&wal_bytes)?;
            if summary.valid_bytes > WAL_HEADER_SIZE {
                archive_wal_bytes_with_summary(&self.config.archive_dir, &wal_bytes, &summary)?;
                on_complete_wal(&wal_bytes[..summary.valid_bytes]);
            }
        }
        // ONLY AFTER archival is durably synced on disk do we truncate/recycle the live WAL!
        self.inner.reset(header)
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

    /// The runs that the rule in the comment of `encode_page_delta` gives, byte by byte.
    fn delta_byte_by_byte(prev: &[u8; PAGE_SIZE], next: &[u8; PAGE_SIZE]) -> Vec<u8> {
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for at in (0..PAGE_SIZE).filter(|&at| prev[at] != next[at]) {
            match runs.last_mut() {
                Some((_, end)) if at - *end <= DELTA_COALESCE_GAP => *end = at + 1,
                _ => runs.push((at, at + 1)),
            }
        }
        let mut out = (runs.len() as u16).to_le_bytes().to_vec();
        for (start, end) in runs {
            out.extend_from_slice(&(start as u16).to_le_bytes());
            out.extend_from_slice(&((end - start) as u16).to_le_bytes());
            out.extend_from_slice(&next[start..end]);
        }
        out
    }

    #[test]
    fn page_delta_has_the_runs_that_a_comparison_of_each_byte_gives() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = move |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 11) as usize % below
        };
        for round in 0..400 {
            let mut prev = [0u8; PAGE_SIZE];
            prev.iter_mut().for_each(|b| *b = random(256) as u8);
            let mut next = prev;
            for _ in 0..random(1 + round) {
                let (at, len) = (random(PAGE_SIZE), 1 + random(24));
                let end = (at + len).min(PAGE_SIZE);
                next[at..end].iter_mut().for_each(|b| *b = random(4) as u8);
            }
            for edge in [0, PAGE_SIZE - 1] {
                next[edge] ^= random(2) as u8;
            }
            assert!(
                encode_page_delta(&prev, &next) == delta_byte_by_byte(&prev, &next),
                "round {round}"
            );
        }
        let (prev, next) = ([0u8; PAGE_SIZE], [1u8; PAGE_SIZE]);
        assert!(encode_page_delta(&prev, &next) == delta_byte_by_byte(&prev, &next));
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

    /// A power failure during the last commit's sync leaves any of its sectors unwritten, in any
    /// order. That commit was not acknowledged, so the log ends before it.
    #[test]
    fn a_last_commit_torn_in_any_order_is_dropped_and_older_damage_is_not() {
        const SECTOR: usize = 512;
        let mut sb = Superblock::new_empty();
        sb.total_pages = 4;
        let mut wal = WalHeader::new(1).encode().to_vec();
        encode_fpi_frame(&mut wal, 1, 1, 1, 0, &sb.encode_page_with_lsn(3));
        encode_fpi_frame(&mut wal, 1, 2, 1, 1, &make_valid_leaf(1, 3, 0x33));
        encode_commit_timed_frame(&mut wal, 1, 3, 1, 1_000);
        let first_end = wal.len();
        encode_fpi_frame(&mut wal, 1, 4, 2, 2, &make_valid_leaf(2, 6, 0x44));
        encode_fpi_frame(&mut wal, 1, 5, 2, 3, &make_valid_leaf(3, 6, 0x55));
        encode_commit_timed_frame(&mut wal, 1, 6, 2, 2_000);
        let second_end = wal.len();
        let mut after = wal.clone();
        encode_fpi_frame(&mut after, 1, 7, 3, 2, &make_valid_leaf(2, 8, 0x66));
        encode_commit_timed_frame(&mut after, 1, 8, 3, 3_000);
        for log in [&mut wal, &mut after] {
            log.resize(64 * 1024, 0);
        }
        // Zeroes the sectors `lost` names, as far as they were written after `synced`.
        let tear = |log: &[u8], synced: usize, lost: &dyn Fn(usize) -> bool| {
            let mut log = log.to_vec();
            for (at, byte) in log.iter_mut().enumerate().skip(synced) {
                if lost(at / SECTOR) {
                    *byte = 0;
                }
            }
            log
        };
        let open = |log: &[u8]| {
            let mut store = MemWalStore::new();
            store.append(log).unwrap();
            recover(&mut MemPageStore::new(), &mut store).map(|report| report.last_lsn)
        };
        assert_eq!(open(&wal).unwrap(), 6);

        let sectors = first_end / SECTOR..second_end / SECTOR + 1;
        // Every single sector, every sector kept alone, and pseudo-random sets.
        for sector in sectors.clone() {
            let missing = tear(&wal, first_end, &|s| s == sector);
            // A sector that is zero anyway is not missed.
            let expected = if missing == wal { 6 } else { 3 };
            assert_eq!(open(&missing).unwrap(), expected, "without {sector}");
            assert_eq!(inspect_wal_bytes(&missing).unwrap().last_lsn, expected);
            let alone = tear(&wal, first_end, &|s| s != sector);
            assert_eq!(open(&alone).unwrap(), 3, "only {sector}");
        }
        let mut seed = 1u64;
        for round in 0..500 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let torn = tear(&wal, first_end, &|s| seed >> (s % 64) & 1 == 1);
            let last = open(&torn).unwrap_or_else(|err| panic!("round {round}: {err}"));
            assert_eq!(last, if torn == wal { 6 } else { 3 }, "round {round}");
        }

        // The same holes with another commit behind them: that one was written after the sync.
        for sector in sectors {
            let torn = tear(&after, first_end, &|s| {
                s == sector && s < second_end / SECTOR
            });
            if torn != after {
                open(&torn).expect_err("a durable commit is damaged");
                inspect_wal_bytes(&torn).expect_err("a durable commit is damaged");
            }
        }
        // A flipped bit is no unwritten sector: the commit may have been acknowledged.
        let mut flipped = wal.clone();
        flipped[first_end + WAL_FRAME_HEADER_SIZE + 40] ^= 1;
        open(&flipped).expect_err("a commit is damaged");
    }

    #[test]
    fn a_full_archive_disk_keeps_the_log_to_be_archived_later() {
        let dir = std::env::temp_dir().join(format!("rustsql_wal_full_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let archive = dir.join("archive");
        let mut log = MemWalStore::new();
        log.reset(&WalHeader::new(1).encode()).unwrap();
        let config = WalArchiveConfig::new(&archive);
        let mut store = ArchivingWalStore::new(Box::new(log), config).unwrap();
        let mut frames = Vec::new();
        encode_checkpoint_frame(&mut frames, 1, 1, 0);
        store.append(&frames).unwrap();
        let before = store.read_all().unwrap();

        ARCHIVE_DISK_IS_FULL.set(true);
        let next = WalHeader::new(2).encode();
        let err = store.reset(&next).expect_err("the archive is full");
        assert!(matches!(err, StorageError::DiskFull(_)), "{err}");
        assert_eq!(store.read_all().unwrap(), before);

        ARCHIVE_DISK_IS_FULL.set(false);
        store.reset(&next).unwrap();
        assert_eq!(store.len().unwrap(), WAL_HEADER_SIZE as u64);
        assert!(archive.join(wal_archive_file_name(1)).exists());
        assert!(archive.join(wal_archive_meta_name(1)).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_database_opens_while_its_wal_archive_is_full() {
        let dir = std::env::temp_dir().join(format!("rustsql_wal_open_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = crate::storage::PersistentStoreConfig {
            wal_archive_dir: Some(dir.join("archive")),
            ..Default::default()
        };
        let open =
            || crate::storage::PersistentStore::open_with_config(dir.join("data"), config.clone());
        drop(open().unwrap());
        // The second start marks the archive, which has no segment yet.
        ARCHIVE_DISK_IS_FULL.set(true);
        let opened = open().map(drop);
        ARCHIVE_DISK_IS_FULL.set(false);
        opened.expect("the marker can wait");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A log that ends in its checkpoint and waits for the archive has every commit, and so does
    /// a backup taken then.
    #[test]
    fn a_backup_while_the_log_waits_for_the_archive_has_every_commit() {
        use crate::{Catalog, Session, SessionConfig, catalog::SharedCatalog};
        let dir = std::env::temp_dir().join(format!("rustsql_wal_held_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = crate::storage::PersistentStoreConfig {
            wal_archive_dir: Some(dir.join("archive")),
            ..Default::default()
        };
        let catalog = Catalog::open_with_config(dir.join("data"), config).unwrap();
        let catalog = SharedCatalog::from_catalog(catalog);
        let mut session = Session::with_shared_catalog(SessionConfig::default(), catalog.clone());
        session.execute_one("CREATE TABLE t (id INT)").unwrap();
        session.execute_one("INSERT INTO t VALUES (1)").unwrap();

        ARCHIVE_DISK_IS_FULL.set(true);
        let err = catalog.checkpoint().expect_err("the archive is full");
        assert!(matches!(err, StorageError::DiskFull(_)), "{err}");
        session
            .execute_one("INSERT INTO t VALUES (2)")
            .expect_err("nothing can be written");
        let backup = dir.join("backup");
        crate::admin::hot_backup_shared_catalog(&catalog, None, &backup, None, None).unwrap();
        ARCHIVE_DISK_IS_FULL.set(false);
        let restored = crate::admin::restore_backup(&backup, dir.join("restored")).unwrap();
        assert_eq!(restored.total_rows, 1);
        crate::admin::seed_replica_from_backup(&backup, dir.join("replica")).unwrap();

        catalog.checkpoint().unwrap();
        session.execute_one("INSERT INTO t VALUES (3)").unwrap();
        // And the archive goes on from it.
        catalog.checkpoint().unwrap();
        let latest = crate::admin::restore_backup_pitr(
            &backup,
            dir.join("archive"),
            dir.join("latest"),
            &crate::admin::PitrRestoreOptions::latest(),
        )
        .unwrap();
        assert_eq!(latest.total_rows, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sync can only fail for real on something that is not a file: here the log is
    /// `/dev/null`, which takes all writes and no sync.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_failed_sync_while_making_room_in_the_log_is_reported() {
        let dir = std::env::temp_dir().join(format!("rustsql_wal_sync_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut store = FileWalStore::open(&dir).unwrap();
        store.reset(&WalHeader::new(1).encode()).unwrap();
        store.file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        store.cursor_at_write_pos = false;
        let err = store.append(&[1; 100]).expect_err("the sync failed");
        assert!(matches!(err, StorageError::WalHalted(_)), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Where the first damaged frame lost only a sector that says little about it (here the end
    /// of the header of a free page), a later frame of the same commit can still tell.
    #[test]
    fn a_later_frame_of_the_last_commit_shows_that_it_was_torn() {
        const SECTOR: usize = 512;
        // A sector starts at this byte of the page in the free page's frame.
        const BOUNDARY: usize = 20;
        let mut sb = Superblock::new_empty();
        sb.total_pages = 4;
        let mut wal = WalHeader::new(1).encode().to_vec();
        encode_fpi_frame(&mut wal, 1, 1, 1, 0, &sb.encode_page_with_lsn(3));
        // Enough frames that the frame after the commit record puts the boundary there.
        let mut lsn = 1;
        while !(wal.len() + WAL_FRAME_OVERHEAD + WAL_FRAME_HEADER_SIZE + BOUNDARY)
            .is_multiple_of(SECTOR)
        {
            lsn += 1;
            encode_fpi_frame(&mut wal, 1, lsn, 1, 1, &make_valid_leaf(1, 3, 0x33));
        }
        let mut free = [0u8; PAGE_SIZE];
        let mut header = PageHeader::new(PageType::FreeList, 2);
        header.aux0 = 4;
        header.encode(&mut free);
        crate::storage::format::stamp_page_checksum(&mut free);
        encode_commit_frame(&mut wal, 1, lsn + 1, 1);
        let free_at = wal.len();
        encode_fpi_frame(&mut wal, 1, lsn + 2, 2, 2, &free);
        let leaf_at = wal.len();
        encode_fpi_frame(&mut wal, 1, lsn + 3, 2, 3, &make_valid_leaf(3, 6, 0x55));
        encode_commit_timed_frame(&mut wal, 1, lsn + 4, 2, 2_000);
        wal.resize(wal.len().next_multiple_of(SECTOR) + SECTOR, 0);
        let open = |log: &[u8]| {
            let mut store = MemWalStore::new();
            store.append(log).unwrap();
            recover(&mut MemPageStore::new(), &mut store).map(|report| report.last_lsn)
        };
        assert_eq!(open(&wal).unwrap(), lsn + 4);

        let lost = (free_at + WAL_FRAME_HEADER_SIZE + BOUNDARY) / SECTOR * SECTOR;
        assert_eq!(lost, free_at + WAL_FRAME_HEADER_SIZE + BOUNDARY);
        // And one in the middle of the next frame.
        let other = (leaf_at + 2 * SECTOR).next_multiple_of(SECTOR);
        let mut torn = wal.clone();
        torn[lost..lost + SECTOR].fill(0);
        assert_ne!(torn, wal);
        torn[other..other + SECTOR].fill(0);
        assert_eq!(open(&torn).unwrap(), lsn + 1);
        assert_eq!(inspect_wal_bytes(&torn).unwrap().last_lsn, lsn + 1);

        // Two flipped bits are no unwritten sectors.
        let mut flipped = wal.clone();
        flipped[free_at + WAL_FRAME_HEADER_SIZE + BOUNDARY] ^= 1;
        flipped[other] ^= 1;
        open(&flipped).expect_err("a commit is damaged");
    }

    /// A crash inside the recycle must leave the completed log or the new one, never an empty file:
    /// an empty log would start again at generation 1, and replicas would refuse this primary.
    #[test]
    fn recycling_the_log_replaces_the_file_in_one_step() {
        let dir = std::env::temp_dir().join(format!("rustsql_wal_recycle_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut frames = Vec::new();
        encode_commit_frame(&mut frames, 1, 1, 1);

        let mut wal = FileWalStore::open(&dir).unwrap();
        wal.reset(&WalHeader::new(1).encode()).unwrap();
        wal.append(&frames).unwrap();
        wal.sync_data().unwrap();
        let completed = std::fs::read(wal.path()).unwrap();
        let mut old_file = File::open(wal.path()).unwrap();

        wal.reset(&WalHeader::new(2).encode()).unwrap();
        let mut left = Vec::new();
        old_file.read_to_end(&mut left).unwrap();
        assert!(left == completed, "the completed log was cut in place");

        assert_eq!(
            std::fs::read(wal.path()).unwrap(),
            WalHeader::new(2).encode()
        );
        wal.append(&frames).unwrap();
        wal.sync_data().unwrap();
        let mut head = vec![0u8; WAL_HEADER_SIZE + frames.len()];
        wal.read_at(0, &mut head).unwrap();
        assert_eq!(head, [&WalHeader::new(2).encode()[..], &frames].concat());
        drop(wal);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [WAL_FILE_NAME], "nothing else is left");
        std::fs::remove_dir_all(&dir).unwrap();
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

    #[test]
    fn parse_segment_meta_json_strict_validation() {
        let valid_meta = ArchivedSegmentMeta {
            format_version: WAL_ARCHIVE_META_VERSION,
            wal_generation: 3,
            timeline_id: Some("0123456789abcdef0123456789abcdef".to_owned()),
            file_name: wal_archive_file_name(3),
            sha256: "a".repeat(64),
            byte_len: 128,
            first_lsn: 10,
            last_lsn: 20,
            first_commit_lsn: 12,
            last_commit_lsn: 19,
            first_commit_ts_us: Some(-500),
            last_commit_ts_us: None,
            committed_txs: 2,
            checkpoint_lsn: 19,
            ended_with_checkpoint: true,
            has_untimestamped_commits: false,
        };
        let valid_json = serialize_segment_meta_json(&valid_meta);
        assert_eq!(parse_segment_meta_json(&valid_json).unwrap(), valid_meta);

        // Legacy 15-field JSON without `timeline_id` decodes as `timeline_id: None`.
        let legacy_json = valid_json.replace(
            "  \"timeline_id\": \"0123456789abcdef0123456789abcdef\",\n",
            "",
        );
        let mut legacy_meta = valid_meta.clone();
        legacy_meta.timeline_id = None;
        assert_eq!(parse_segment_meta_json(&legacy_json).unwrap(), legacy_meta);

        // Uppercase or all-zero `timeline_id` rejected.
        let upper_tid = valid_json.replace(
            "0123456789abcdef0123456789abcdef",
            "0123456789ABCDEF0123456789ABCDEF",
        );
        assert!(parse_segment_meta_json(&upper_tid).is_err());
        let zero_tid = valid_json.replace("0123456789abcdef0123456789abcdef", &"0".repeat(32));
        assert!(parse_segment_meta_json(&zero_tid).is_err());

        // Extra/unknown key rejected.
        let extra_key = valid_json.replace(
            "\"has_untimestamped_commits\": false\n}",
            "\"has_untimestamped_commits\": false,\n  \"unknown\": 1\n}",
        );
        assert!(parse_segment_meta_json(&extra_key).is_err());

        // wal_generation == 0 rejected.
        let zero_gen = valid_json
            .replace("\"wal_generation\": 3", "\"wal_generation\": 0")
            .replace(&wal_archive_file_name(3), &wal_archive_file_name(0));
        assert!(parse_segment_meta_json(&zero_gen).is_err());

        // Uppercase SHA-256 hex rejected.
        let upper_sha = valid_json.replace(&"a".repeat(64), &"A".repeat(64));
        assert!(parse_segment_meta_json(&upper_sha).is_err());

        // Non-JSON integer prefixes (`+`, leading zero `01`, `-01`) rejected.
        let plus_int = valid_json.replace("\"byte_len\": 128", "\"byte_len\": +128");
        assert!(parse_segment_meta_json(&plus_int).is_err());
        let leading_zero_u64 = valid_json.replace("\"byte_len\": 128", "\"byte_len\": 0128");
        assert!(parse_segment_meta_json(&leading_zero_u64).is_err());
        let leading_zero_i64 = valid_json.replace(
            "\"first_commit_ts_us\": -500",
            "\"first_commit_ts_us\": -0500",
        );
        assert!(parse_segment_meta_json(&leading_zero_i64).is_err());

        // Trailing comma on final line rejected.
        let trailing_comma = valid_json.replace(
            "\"has_untimestamped_commits\": false\n}",
            "\"has_untimestamped_commits\": false,\n}",
        );
        assert!(parse_segment_meta_json(&trailing_comma).is_err());

        // Missing comma on non-final line rejected.
        let missing_comma = valid_json.replace("\"byte_len\": 128,", "\"byte_len\": 128");
        assert!(parse_segment_meta_json(&missing_comma).is_err());

        // Duplicate comma rejected.
        let double_comma = valid_json.replace("\"byte_len\": 128,", "\"byte_len\": 128,,");
        assert!(parse_segment_meta_json(&double_comma).is_err());
    }

    #[test]
    fn inspect_wal_bytes_preserves_ended_with_checkpoint_across_uncommitted_tail() {
        let mut sb = Superblock::new_empty();
        sb.total_pages = 2;
        let p0 = sb.encode_page_with_lsn(1);
        let p1 = make_valid_leaf(1, 4, 0x44);

        let mut wal = Vec::new();
        wal.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut wal, 1, 1, 1, 0, &p0);
        encode_commit_timed_frame(&mut wal, 1, 2, 1, 1_000_000);
        encode_checkpoint_frame(&mut wal, 1, 3, 2);
        let cp_end = wal.len();
        // Uncommitted FPI after checkpoint (simulating crash before Commit).
        encode_fpi_frame(&mut wal, 1, 4, 2, 1, &p1);

        let summary = inspect_wal_bytes(&wal).unwrap();
        assert!(summary.ended_with_checkpoint);
        assert_eq!(summary.valid_bytes, cp_end);
        assert_eq!(summary.last_lsn, 3);
        assert_eq!(summary.uncommitted_txs, 1);

        // And `recover` surfaces `last_commit_ts_us`.
        let mut ps = MemPageStore::new();
        let mut ws = MemWalStore::new();
        ws.append(&wal).unwrap();
        let report = recover(&mut ps, &mut ws).unwrap();
        assert_eq!(report.last_commit_ts_us, Some(1_000_000));
    }

    #[test]
    fn recover_to_target_enforces_tx_id_monotonicity_time_blip_guard_and_boundaries() {
        let make_base = |cp_lsn: u64| {
            let mut ps = MemPageStore::new();
            let mut sb = Superblock::new_empty();
            sb.total_pages = 2;
            sb.checkpoint_lsn = cp_lsn;
            let p0 = sb.encode_page_with_lsn(cp_lsn);
            let p1 = make_valid_leaf(1, cp_lsn, 0x01);
            ps.write_page(0, &p0).unwrap();
            ps.write_page(1, &p1).unwrap();
            ps.sync_all().unwrap();
            ps
        };

        // M2: TargetLsn { lsn: 0, inclusive: false } rejected even when base_checkpoint_lsn == 0.
        let mut ps0 = make_base(0);
        assert!(
            recover_to_target(
                &mut ps0,
                &[],
                PitrTarget::TargetLsn {
                    lsn: 0,
                    inclusive: false
                }
            )
            .is_err()
        );

        // M2: base_checkpoint_lsn == 0 requires first_lsn == 1 (rejects gap starting at LSN 5).
        let mut gap_seg = Vec::new();
        gap_seg.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut gap_seg, 1, 5, 1, 1, &make_valid_leaf(1, 5, 0xAA));
        encode_commit_timed_frame(&mut gap_seg, 1, 6, 1, 100);
        assert!(recover_to_target(&mut ps0, &[gap_seg.as_slice()], PitrTarget::Latest).is_err());

        // C1: Post-restart tx_id reset fails closed under TargetTxId (even after exact_match!).
        let mut seg1 = Vec::new();
        seg1.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut seg1, 1, 1, 1, 1, &make_valid_leaf(1, 1, 0x11));
        encode_commit_timed_frame(&mut seg1, 1, 2, 1, 100);
        encode_fpi_frame(&mut seg1, 1, 3, 2, 1, &make_valid_leaf(1, 3, 0x22));
        encode_commit_timed_frame(&mut seg1, 1, 4, 2, 200);

        let mut seg2_reset = Vec::new();
        seg2_reset.extend_from_slice(&WalHeader::new(2).encode());
        // tx_id reset back to 1 after restart!
        encode_fpi_frame(&mut seg2_reset, 2, 5, 1, 1, &make_valid_leaf(1, 5, 0x33));
        encode_commit_timed_frame(&mut seg2_reset, 2, 6, 1, 300);

        let mut ps_tx = make_base(0);
        let ps_tx_before_pages = ps_tx.raw_pages().to_vec();
        let ps_tx_before_syncs = ps_tx.sync_count();
        let err = recover_to_target(
            &mut ps_tx,
            &[seg1.as_slice(), seg2_reset.as_slice()],
            PitrTarget::TargetTxId {
                tx_id: 1,
                inclusive: true,
            },
        )
        .expect_err("post-restart tx_id reset must fail closed");
        assert!(
            err.to_string()
                .contains("transaction IDs reset or moved backward"),
            "{err}"
        );
        assert_eq!(ps_tx.raw_pages(), ps_tx_before_pages.as_slice());
        assert_eq!(ps_tx.sync_count(), ps_tx_before_syncs);

        // H4 + C1: Same-microsecond ties replay under TargetTimeUs, and an unrelated post-target
        // backward NTP blip (still > target) does NOT break restoring to the earlier target.
        let mut seg_time = Vec::new();
        seg_time.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut seg_time, 1, 1, 1, 1, &make_valid_leaf(1, 1, 0xA1));
        encode_commit_timed_frame(&mut seg_time, 1, 2, 1, 100);
        encode_fpi_frame(&mut seg_time, 1, 3, 2, 1, &make_valid_leaf(1, 3, 0xA2));
        encode_commit_timed_frame(&mut seg_time, 1, 4, 2, 100); // exact tie!
        encode_fpi_frame(&mut seg_time, 1, 5, 3, 1, &make_valid_leaf(1, 5, 0xA3));
        encode_commit_timed_frame(&mut seg_time, 1, 6, 3, 500);
        encode_fpi_frame(&mut seg_time, 1, 7, 4, 1, &make_valid_leaf(1, 7, 0xA4));
        encode_commit_timed_frame(&mut seg_time, 1, 8, 4, 450); // post-target blip > 100

        let mut ps_t = make_base(0);
        let rep = recover_to_target(
            &mut ps_t,
            &[seg_time.as_slice()],
            PitrTarget::TargetTimeUs {
                ts_us: 100,
                inclusive: true,
            },
        )
        .expect("same-us ties and unrelated post-target blip must succeed");
        assert_eq!(rep.replayed_txs, 2);
        assert_eq!(rep.skipped_txs_after_target, 2);
        assert_eq!(rep.stopped_at_lsn, 4);

        // H4: Backward jump that falls back on or before the target MUST fail closed!
        let mut seg_bad_blip = seg_time.clone();
        encode_fpi_frame(&mut seg_bad_blip, 1, 9, 5, 1, &make_valid_leaf(1, 9, 0xA5));
        encode_commit_timed_frame(&mut seg_bad_blip, 1, 10, 5, 90); // falls <= 100!
        let mut ps_t2 = make_base(0);
        let ps_t2_before_pages = ps_t2.raw_pages().to_vec();
        let ps_t2_before_syncs = ps_t2.sync_count();
        assert!(
            recover_to_target(
                &mut ps_t2,
                &[seg_bad_blip.as_slice()],
                PitrTarget::TargetTimeUs {
                    ts_us: 100,
                    inclusive: true
                }
            )
            .is_err()
        );
        assert_eq!(ps_t2.raw_pages(), ps_t2_before_pages.as_slice());
        assert_eq!(ps_t2.sync_count(), ps_t2_before_syncs);
    }

    #[test]
    fn recover_with_expected_timeline_heals_torn_page0_and_rejects_mismatches() {
        use crate::storage::format::{generate_distinct_timeline_id, generate_timeline_id};

        let tid_a = generate_timeline_id();
        let tid_b = generate_distinct_timeline_id(Some(tid_a));

        let mut sb_a = Superblock::new_empty();
        sb_a.total_pages = 2;
        sb_a.generation = 2;
        sb_a.timeline_id = tid_a;
        let p0_a = sb_a.encode_page_with_lsn(2);
        let p1_a = make_valid_leaf(1, 2, 0x5A);

        // 1. Torn (unaligned 4096-byte) Page 0 heals cleanly from synced WAL with matching Page 0 FPI.
        let disk = FaultDiskBackend::new();
        disk.mutate_durable_db(|db| {
            db.extend_from_slice(&p0_a[..4096]);
        });
        let mut wal_good = Vec::new();
        wal_good.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut wal_good, 1, 1, 1, 0, &p0_a);
        encode_fpi_frame(&mut wal_good, 1, 2, 1, 1, &p1_a);
        encode_commit_timed_with_timeline_frame(&mut wal_good, 1, 3, 1, 1_000, tid_a);
        disk.append_durable_wal(&wal_good);

        let (mut ps, mut ws) = disk.new_handles();
        let report = recover_with_expected_timeline(&mut ps, &mut ws, Some(tid_a)).unwrap();
        assert_eq!(report.replayed_txs, 1);
        assert_eq!(report.replayed_pages, 2);
        let mut healed_p0 = [0u8; PAGE_SIZE];
        ps.read_page(0, &mut healed_p0).unwrap();
        let (healed_sb, _) = Superblock::decode_without_size_check(&healed_p0).unwrap();
        assert_eq!(healed_sb.timeline_id, tid_a);

        // 2. Torn Page 0 with WAL missing a Page 0 FPI fails closed BEFORE mutating page_store or wal_store.
        let mut ps_no_p0 = MemPageStore::new();
        let mut bad_p0 = p0_a;
        bad_p0[0] ^= 0xFF;
        ps_no_p0.write_page(0, &bad_p0).unwrap();
        ps_no_p0
            .write_page(1, &make_valid_leaf(1, 1, 0x11))
            .unwrap();
        let before_pages = ps_no_p0.raw_pages().to_vec();
        let mut ws_no_p0 = MemWalStore::new();
        let mut wal_no_p0 = Vec::new();
        wal_no_p0.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut wal_no_p0, 1, 2, 1, 1, &p1_a);
        encode_commit_timed_with_timeline_frame(&mut wal_no_p0, 1, 3, 1, 1_000, tid_a);
        wal_no_p0.extend_from_slice(&[0u8; 64]); // trailing zero tail must NOT be truncated on failure
        ws_no_p0.append(&wal_no_p0).unwrap();
        let before_wal = ws_no_p0.raw_bytes().to_vec();

        let err = recover_with_expected_timeline(&mut ps_no_p0, &mut ws_no_p0, Some(tid_a))
            .expect_err("torn Page 0 without WAL Page 0 FPI must fail closed");
        assert!(err.to_string().contains("torn Page 0"), "{err}");
        assert_eq!(ps_no_p0.raw_pages(), before_pages.as_slice());
        assert_eq!(ws_no_p0.raw_bytes(), before_wal.as_slice());

        // 3. Torn Page 0 with mismatched timeline WAL fails closed BEFORE mutating page_store or wal_store.
        let mut sb_b = sb_a;
        sb_b.timeline_id = tid_b;
        let p0_b = sb_b.encode_page_with_lsn(2);
        let mut wal_wrong_tid = Vec::new();
        wal_wrong_tid.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut wal_wrong_tid, 1, 1, 1, 0, &p0_b);
        encode_commit_timed_with_timeline_frame(&mut wal_wrong_tid, 1, 2, 1, 1_000, tid_b);
        let mut ws_wrong = MemWalStore::new();
        ws_wrong.append(&wal_wrong_tid).unwrap();
        let err = recover_with_expected_timeline(&mut ps_no_p0, &mut ws_wrong, Some(tid_a))
            .expect_err("mismatched WAL timeline must fail closed");
        assert!(err.to_string().contains("WAL timeline mismatch"), "{err}");
        assert_eq!(ps_no_p0.raw_pages(), before_pages.as_slice());

        // 4. Readable Page 0 expecting tid_a rejects untimelined WAL commits BEFORE mutating page_store.
        let mut ps_ok = MemPageStore::new();
        ps_ok.write_page(0, &p0_a).unwrap();
        ps_ok.write_page(1, &make_valid_leaf(1, 1, 0x22)).unwrap();
        let before_ok_pages = ps_ok.raw_pages().to_vec();
        let mut wal_untimelined = Vec::new();
        wal_untimelined.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(
            &mut wal_untimelined,
            1,
            3,
            1,
            1,
            &make_valid_leaf(1, 3, 0x99),
        );
        encode_commit_frame(&mut wal_untimelined, 1, 4, 1);
        let mut ws_untimelined = MemWalStore::new();
        ws_untimelined.append(&wal_untimelined).unwrap();
        let err = recover_with_expected_timeline(&mut ps_ok, &mut ws_untimelined, Some(tid_a))
            .expect_err("untimelined WAL commits must fail closed on timeline-bound DB");
        assert!(err.to_string().contains("WAL timeline mismatch"), "{err}");
        assert_eq!(ps_ok.raw_pages(), before_ok_pages.as_slice());
    }

    #[test]
    fn verify_wal_archive_caps_huge_gaps_catches_empty_seg_lsn_gap_and_orphan_sidecar() {
        let dir = std::env::temp_dir().join(format!(
            "rustsql_wal_verify_hardening_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. C2: Huge gap (gen 1 -> gen u64::MAX) caps missing_generations at 1024 without OOM!
        let huge_dir = dir.join("huge_gap");
        let mut g1 = Vec::new();
        g1.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut g1, 1, 1, 1, 1, &make_valid_leaf(1, 1, 0x11));
        encode_commit_timed_frame(&mut g1, 1, 2, 1, 100);
        archive_wal_bytes(&huge_dir, &g1).unwrap();

        let mut g_max = Vec::new();
        g_max.extend_from_slice(&WalHeader::new(u64::MAX).encode());
        encode_fpi_frame(&mut g_max, u64::MAX, 3, 2, 1, &make_valid_leaf(1, 3, 0x22));
        encode_commit_timed_frame(&mut g_max, u64::MAX, 4, 2, 200);
        archive_wal_bytes(&huge_dir, &g_max).unwrap();

        let rep = verify_wal_archive(&huge_dir).unwrap();
        assert!(!rep.verified);
        assert_eq!(rep.missing_generations.len(), 1_024);
        assert_eq!(rep.missing_generations[0], 2);
        assert!(
            rep.continuity_errors
                .iter()
                .any(|e| e.contains("listing capped at 1024")),
            "{:?}",
            rep.continuity_errors
        );

        // 2. C2: Empty middle segment cannot hide an LSN gap between Gen 1 (1..2) and Gen 3 (500..501).
        let empty_gap_dir = dir.join("empty_gap");
        archive_wal_bytes(&empty_gap_dir, &g1).unwrap();
        let g2_empty = WalHeader::new(2).encode();
        archive_wal_bytes(&empty_gap_dir, &g2_empty).unwrap();
        let mut g3_jump = Vec::new();
        g3_jump.extend_from_slice(&WalHeader::new(3).encode());
        encode_fpi_frame(&mut g3_jump, 3, 500, 2, 1, &make_valid_leaf(1, 500, 0x33));
        encode_commit_timed_frame(&mut g3_jump, 3, 501, 2, 300);
        archive_wal_bytes(&empty_gap_dir, &g3_jump).unwrap();

        let rep2 = verify_wal_archive(&empty_gap_dir).unwrap();
        assert!(!rep2.verified);
        assert!(rep2.missing_generations.is_empty());
        assert!(
            rep2.continuity_errors
                .iter()
                .any(|e| e.contains("WAL LSN discontinuity")),
            "{:?}",
            rep2.continuity_errors
        );

        // 3. C2: Full 15-field sidecar check catches tampered `ended_with_checkpoint`.
        let meta1_path = empty_gap_dir.join(wal_archive_meta_name(1));
        let tampered_meta = fs::read_to_string(&meta1_path).unwrap().replace(
            "\"ended_with_checkpoint\": false",
            "\"ended_with_checkpoint\": true",
        );
        fs::write(&meta1_path, tampered_meta).unwrap();
        assert!(verify_wal_archive(&empty_gap_dir).is_err());

        // 4. M1: Orphaned `.meta.json` without `.wal` fails closed in `archive_wal_bytes`.
        let orphan_dir = dir.join("orphan");
        fs::create_dir_all(&orphan_dir).unwrap();
        fs::write(orphan_dir.join(wal_archive_meta_name(1)), b"{}").unwrap();
        let err =
            archive_wal_bytes(&orphan_dir, &g1).expect_err("orphaned sidecar must fail closed");
        assert!(err.to_string().contains("orphaned"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn timeline_frames_archive_config_crash_safe_prune_live_snapshot_and_streaming_replayer() {
        use crate::storage::format::{generate_distinct_timeline_id, generate_timeline_id};

        let dir =
            std::env::temp_dir().join(format!("rustsql_wal_track1_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        create_dir_all_durable(&dir.join("nested/sub")).unwrap();
        assert!(dir.join("nested/sub").is_dir());

        // Non-directory blocker fails create_dir_all_durable with AlreadyExists.
        let blocker = dir.join("blocker_file");
        fs::write(&blocker, b"x").unwrap();
        assert!(create_dir_all_durable(&blocker).is_err());

        // 1. Timeline-tagged CommitTimed & Checkpoint frames + conflict detection.
        let tid_a = generate_timeline_id();
        let tid_b = generate_distinct_timeline_id(Some(tid_a));

        let mut sb = Superblock::new_empty();
        sb.total_pages = 2;
        sb.checkpoint_lsn = 1;
        sb.timeline_id = tid_a;
        let p0_base = sb.encode_page_with_lsn(1);
        let p1_base = make_valid_leaf(1, 1, 0x10);

        let mut seg1 = Vec::new();
        seg1.extend_from_slice(&WalHeader::new(1).encode());
        encode_fpi_frame(&mut seg1, 1, 2, 1, 1, &make_valid_leaf(1, 2, 0x20));
        encode_commit_timed_with_timeline_frame(&mut seg1, 1, 3, 1, 1000, tid_a);
        encode_checkpoint_with_timeline_frame(&mut seg1, 1, 4, 3, tid_a);
        let sum1 = inspect_wal_bytes(&seg1).unwrap();
        assert_eq!(sum1.timeline_id, Some(tid_a));
        assert!(sum1.ended_with_checkpoint);
        assert_eq!(sum1.checkpoint_lsn, 3);

        // Conflicting timeline_id inside a single segment fails closed.
        let mut bad_seg = seg1.clone();
        encode_fpi_frame(&mut bad_seg, 1, 5, 2, 1, &make_valid_leaf(1, 5, 0x30));
        encode_commit_timed_with_timeline_frame(&mut bad_seg, 1, 6, 2, 2000, tid_b);
        assert!(inspect_wal_bytes(&bad_seg).is_err());

        // 2. Streaming PitrReplayer + O(1) record_skipped_verified_segment + timeline switch.
        let mut seg2 = Vec::new();
        seg2.extend_from_slice(&WalHeader::new(2).encode());
        encode_fpi_frame(&mut seg2, 2, 5, 2, 1, &make_valid_leaf(1, 5, 0x40));
        encode_commit_timed_with_timeline_frame(&mut seg2, 2, 6, 2, 2000, tid_a);
        encode_checkpoint_with_timeline_frame(&mut seg2, 2, 7, 6, tid_a);

        let arch_dir = dir.join("archive");
        let meta1 = archive_wal_bytes(&arch_dir, &seg1).unwrap();
        let meta2 = archive_wal_bytes(&arch_dir, &seg2).unwrap();
        assert_eq!(meta1.timeline_id, format_timeline_id_hex(tid_a));
        assert_eq!(meta2.timeline_id, format_timeline_id_hex(tid_a));

        let mut ps = MemPageStore::new();
        ps.write_page(0, &p0_base).unwrap();
        ps.write_page(1, &p1_base).unwrap();
        ps.sync_all().unwrap();

        let mut replayer = PitrReplayer::new(
            &mut ps,
            PitrTarget::TargetLsn {
                lsn: 3,
                inclusive: true,
            },
            Some(tid_a),
        )
        .unwrap();
        replayer.apply_segment(&mut ps, &seg1).unwrap();
        assert!(replayer.can_skip_remaining_segments());
        replayer.record_skipped_verified_segment(&meta2).unwrap();
        let rep = replayer.finish(&mut ps, Some(tid_b)).unwrap();
        assert_eq!(rep.replayed_txs, 1);
        assert_eq!(rep.skipped_txs_after_target, 1);
        assert_eq!(rep.segments_scanned, 2);
        assert_eq!(rep.segments_replayed, 1);

        let mut out_p0 = [0u8; PAGE_SIZE];
        ps.read_page(0, &mut out_p0).unwrap();
        let (out_sb, _) = Superblock::decode_without_size_check(&out_p0).unwrap();
        assert_eq!(out_sb.timeline_id, tid_b);

        // 3. Live WAL snapshot publishes `.live.wal` without polluting verified archive.
        let mut seg3 = Vec::new();
        seg3.extend_from_slice(&WalHeader::new(3).encode());
        encode_fpi_frame(&mut seg3, 3, 8, 3, 1, &make_valid_leaf(1, 8, 0x50));
        encode_commit_timed_with_timeline_frame(&mut seg3, 3, 9, 3, 3000, tid_a);
        let live_meta = archive_live_wal_snapshot_bytes(&arch_dir, &seg3).unwrap();
        assert_eq!(live_meta.file_name, wal_live_snapshot_file_name(3));
        assert!(arch_dir.join(&live_meta.file_name).exists());
        let arch_rep = verify_wal_archive(&arch_dir).unwrap();
        assert!(arch_rep.verified);
        assert_eq!(arch_rep.segments.len(), 2);

        // 4. Crash-safe `.prune-in-progress` marker keeps verify/list read-only and finishes on next prune.
        let marker_json = "{\n  \"format_version\": 1,\n  \"max_pruned_gen\": 1\n}\n";
        write_file_atomic_replace(&arch_dir, PRUNE_MARKER_FILE, marker_json.as_bytes()).unwrap();
        // Simulate crash mid-prune: meta1 deleted, wal1 still left behind!
        fs::remove_file(arch_dir.join(wal_archive_meta_name(1))).unwrap();
        assert_eq!(list_archived_segments(&arch_dir).unwrap().len(), 1);
        let mid_rep = verify_wal_archive(&arch_dir).unwrap();
        assert!(mid_rep.verified);
        assert_eq!(mid_rep.segments.len(), 1);
        assert_eq!(mid_rep.segments[0].wal_generation, 2);
        // Next prune finishes deleting wal1 and clears `.prune-in-progress`.
        prune_wal_archive(&arch_dir, 1).unwrap();
        assert!(!arch_dir.join(wal_archive_file_name(1)).exists());
        assert!(!arch_dir.join(PRUNE_MARKER_FILE).exists());

        // 5. PersistedWalArchiveConfig handles Windows backslashes & quotes cleanly.
        let cfg_dir = dir.join("cfg");
        let win_path = PathBuf::from(r#"C:\Users\alice\"quoted"\wal_archive"#);
        let cfg = PersistedWalArchiveConfig {
            archive_dir: win_path,
            timeline_id: format_timeline_id_hex(tid_a),
        };
        save_persisted_wal_archive_config(&cfg_dir, &cfg).unwrap();
        assert_eq!(
            load_persisted_wal_archive_config(&cfg_dir).unwrap(),
            Some(cfg)
        );
        assert!(remove_persisted_wal_archive_config(&cfg_dir).unwrap());
        assert_eq!(load_persisted_wal_archive_config(&cfg_dir).unwrap(), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
