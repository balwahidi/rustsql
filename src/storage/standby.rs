//! `<data_dir>/rustsql.standby` marks a replica directory. While the marker names the timeline
//! on Page 0, the directory opens writable only through promotion: an ordinary write would give
//! it a history that differs from its primary's under the same LSNs.

use std::io::Read;
use std::path::Path;

use crate::storage::format::{
    PAGE_SIZE, StorageError, Superblock, format_timeline_id_hex, parse_timeline_id_hex,
};
use crate::storage::pager::DB_FILE_NAME;
use crate::storage::wal::write_file_atomic_replace;

pub const STANDBY_MARKER_FILE: &str = "rustsql.standby";
const HEADER: &str = "rustsql-standby 1";

/// What a standby can show its primary about the history it holds when its WAL has no commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryPoint {
    /// Nothing recorded (a directory written by an older version).
    Unknown,
    /// The last commit applied.
    Commit { lsn: u64, ts_us: i64 },
    /// Seeded from a backup: every commit held happened at or before this time.
    Before { ts_us: i64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandbyMarker {
    pub timeline_id: [u8; 16],
    /// `history` describes the directory only while its WAL is on this generation.
    pub wal_generation: u64,
    pub history: HistoryPoint,
}

pub fn write_standby_marker(dir: &Path, marker: &StandbyMarker) -> Result<(), StorageError> {
    let history = match marker.history {
        HistoryPoint::Unknown => "unknown".to_owned(),
        HistoryPoint::Commit { lsn, ts_us } => format!("commit {lsn} {ts_us}"),
        HistoryPoint::Before { ts_us } => format!("before {ts_us}"),
    };
    let text = format!(
        "{HEADER}\ntimeline {}\nwal_generation {}\nhistory {history}\n",
        format_timeline_id_hex(marker.timeline_id).unwrap_or_else(|| "-".to_owned()),
        marker.wal_generation
    );
    write_file_atomic_replace(dir, STANDBY_MARKER_FILE, text.as_bytes())
}

pub fn remove_standby_marker(dir: &Path) -> Result<(), StorageError> {
    match crate::storage::disk::remove_file(dir.join(STANDBY_MARKER_FILE)) {
        Ok(()) => crate::storage::wal::sync_dir_best_effort(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StorageError::Io(e)),
    }
}

pub fn read_standby_marker(dir: &Path) -> Result<Option<StandbyMarker>, StorageError> {
    let path = dir.join(STANDBY_MARKER_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(StorageError::Io(e)),
    };
    parse(&text).map(Some).ok_or_else(|| {
        StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unreadable replica marker '{}'", path.display()),
        ))
    })
}

fn parse(text: &str) -> Option<StandbyMarker> {
    let mut lines = text.lines();
    if lines.next()? != HEADER {
        return None;
    }
    let timeline_id = match lines.next()?.strip_prefix("timeline ")? {
        "-" => [0u8; 16],
        hex => parse_timeline_id_hex(hex).ok()?,
    };
    let wal_generation = lines
        .next()?
        .strip_prefix("wal_generation ")?
        .parse()
        .ok()?;
    let mut words = lines.next()?.strip_prefix("history ")?.split(' ');
    let history = match words.next()? {
        "unknown" => HistoryPoint::Unknown,
        "commit" => HistoryPoint::Commit {
            lsn: words.next()?.parse().ok()?,
            ts_us: words.next()?.parse().ok()?,
        },
        "before" => HistoryPoint::Before {
            ts_us: words.next()?.parse().ok()?,
        },
        _ => return None,
    };
    Some(StandbyMarker {
        timeline_id,
        wal_generation,
        history,
    })
}

/// Whether `dir` is a replica: it has a marker for the timeline on Page 0 (a marker left behind
/// by an interrupted promotion names the old timeline). Fails closed on an unreadable Page 0.
/// Reads only.
pub fn is_standby_dir(dir: &Path) -> Result<bool, StorageError> {
    let Some(marker) = read_standby_marker(dir)? else {
        return Ok(false);
    };
    let mut page0 = [0u8; PAGE_SIZE];
    let timeline = std::fs::File::open(dir.join(DB_FILE_NAME))
        .and_then(|mut file| file.read_exact(&mut page0))
        .ok()
        .and_then(|()| Superblock::decode_without_size_check(&page0).ok())
        .map(|(superblock, _)| superblock.timeline_id);
    Ok(timeline.is_none_or(|timeline| timeline == marker.timeline_id))
}
