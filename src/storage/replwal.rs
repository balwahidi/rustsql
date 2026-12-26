//! Completed WAL segments kept on disk for replicas, in `<data_dir>/rustsql.replwal/`:
//! `wal-<generation>.wal` (the layout of a WAL archive segment), `limit` (the most segment bytes
//! to keep) and `history` (one `generation last_commit_lsn last_commit_ts_us` line per completed
//! generation, kept after its segment is evicted so a replica's history can still be checked).
//!
//! Every writable open keeps feeding an existing directory, so a restart without
//! `--replication-port` or an offline tool does not open a gap in front of the replicas.
//! Nothing here is needed to recover the primary, so no failure here halts it: a replica that
//! needs a missing segment is told to reseed.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::storage::format::StorageError;
use crate::storage::tx::DEFAULT_WAL_KEEP_BYTES;
use crate::storage::wal::{
    WAL_HEADER_SIZE, WalFrameKind, WalFrameScan, create_dir_all_durable,
    parse_commit_timed_payload, scan_wal_frame, write_file_atomic_replace,
};

pub const REPLICATION_WAL_DIR: &str = "rustsql.replwal";
const LIMIT_FILE: &str = "limit";
const HISTORY_FILE: &str = "history";

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join(REPLICATION_WAL_DIR)
}

pub fn is_enabled(data_dir: &Path) -> bool {
    dir(data_dir).is_dir()
}

/// Starts keeping completed segments, up to `limit` bytes in total.
pub fn enable(data_dir: &Path, limit: u64) -> Result<(), StorageError> {
    let dir = dir(data_dir);
    create_dir_all_durable(&dir)?;
    write_file_atomic_replace(&dir, LIMIT_FILE, limit.to_string().as_bytes())?;
    evict(&dir, limit, u64::MAX);
    Ok(())
}

pub fn limit(data_dir: &Path) -> u64 {
    fs::read_to_string(dir(data_dir).join(LIMIT_FILE))
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(DEFAULT_WAL_KEEP_BYTES)
}

/// Directory holding the retained segments, if segments are being kept.
pub fn segment_dir(data_dir: &Path) -> Option<PathBuf> {
    is_enabled(data_dir).then(|| dir(data_dir))
}

/// Keeps the completed segment `wal_bytes` of generation `generation`.
pub fn retain_segment(data_dir: &Path, generation: u64, wal_bytes: &[u8]) {
    let dir = dir(data_dir);
    if !dir.is_dir() || wal_bytes.len() <= WAL_HEADER_SIZE {
        return;
    }
    if let Err(err) = try_retain(&dir, limit(data_dir), generation, wal_bytes) {
        eprintln!(
            "replication: could not retain WAL generation {generation}: {err}; a replica that still needs it must be reseeded"
        );
    }
}

fn try_retain(
    dir: &Path,
    limit: u64,
    generation: u64,
    wal_bytes: &[u8],
) -> Result<(), StorageError> {
    let mut pos = WAL_HEADER_SIZE;
    let mut last_commit = None;
    while pos < wal_bytes.len() {
        let WalFrameScan::Valid(frame) = scan_wal_frame(wal_bytes, pos, generation) else {
            break;
        };
        if frame.kind == WalFrameKind::CommitTimed {
            let payload = &wal_bytes[frame.payload_start..frame.payload_start + frame.payload_len];
            last_commit = Some((frame.lsn, parse_commit_timed_payload(payload, pos)?.0));
        }
        pos += frame.total_len;
    }
    if let Some((lsn, ts_us)) = last_commit {
        let mut history = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(HISTORY_FILE))?;
        history.write_all(format!("{generation} {lsn} {ts_us}\n").as_bytes())?;
    }
    if pos as u64 > limit {
        eprintln!(
            "replication: WAL generation {generation} ({pos} bytes) exceeds --wal-keep-bytes ({limit}) and is not retained"
        );
    } else {
        // Not synced: a segment torn by a crash is rejected when read.
        let temp = dir.join(format!(".wal-{generation:020}.tmp"));
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&temp)?.write_all(&wal_bytes[..pos])?;
        fs::rename(&temp, dir.join(format!("wal-{generation:020}.wal")))?;
    }
    evict(dir, limit, generation);
    Ok(())
}

/// Retained generations and their sizes, oldest first.
fn segments(dir: &Path) -> Vec<(u64, u64)> {
    let mut found: Vec<(u64, u64)> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let generation = name.to_str()?.strip_prefix("wal-")?.strip_suffix(".wal")?;
            Some((generation.parse().ok()?, entry.metadata().ok()?.len()))
        })
        .collect();
    found.sort_unstable();
    found
}

/// Removes the oldest segments beyond `limit`, and any newer than `newest` (left over from
/// before this directory's WAL was replaced).
fn evict(dir: &Path, limit: u64, newest: u64) {
    let found = segments(dir);
    let mut total: u64 = found
        .iter()
        .filter(|(generation, _)| *generation <= newest)
        .map(|(_, len)| len)
        .sum();
    for (generation, len) in found {
        if generation > newest || total > limit {
            let _ = fs::remove_file(dir.join(format!("wal-{generation:020}.wal")));
            if generation <= newest {
                total -= len;
            }
        }
    }
}

pub fn earliest_generation(data_dir: &Path) -> Option<u64> {
    segments(&dir(data_dir))
        .first()
        .map(|(generation, _)| *generation)
}

/// `(lsn, commit_ts_us)` of the last commit in a completed generation.
pub fn last_commit(data_dir: &Path, generation: u64) -> Option<(u64, i64)> {
    fs::read_to_string(dir(data_dir).join(HISTORY_FILE))
        .ok()?
        .lines()
        .rev()
        .find_map(|line| {
            let mut words = line.split(' ');
            if words.next()?.parse::<u64>().ok()? != generation {
                return None;
            }
            Some((words.next()?.parse().ok()?, words.next()?.parse().ok()?))
        })
}

/// The LSN of the last commit in the newest completed generation that had one.
pub fn last_retained_lsn(data_dir: &Path) -> Option<u64> {
    let history = fs::read_to_string(dir(data_dir).join(HISTORY_FILE)).ok()?;
    // Not synced: only a whole line counts, not one that a crash cut short, or that the next one
    // then ran into.
    history.split_inclusive('\n').rev().find_map(|line| {
        let words = line.strip_suffix('\n')?.split(' ');
        match words
            .map(str::parse)
            .collect::<Result<Vec<u64>, _>>()
            .ok()?[..]
        {
            [_, lsn, _] => Some(lsn),
            _ => None,
        }
    })
}

/// Forgets everything retained. Promotion forks the timeline, so none of it applies any more.
pub fn reset(data_dir: &Path) -> Result<(), StorageError> {
    let dir = dir(data_dir);
    if !dir.is_dir() {
        return Ok(());
    }
    evict(&dir, 0, 0);
    match fs::remove_file(dir.join(HISTORY_FILE)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StorageError::Io(e)),
    }
}
