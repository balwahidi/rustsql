//! Block O: core observability engine — lock-free counters, latency histogram, bounded statement
//! digest table, and JSONL slow-query log sink. Zero external dependencies, zero secrets/literal
//! leakage, and strictly leaf-level locks (`L5a` digests, `L5b` slow log) that never call back
//! into catalog/storage/lock subsystems.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use sha2::{Digest, Sha256};

use crate::binary_proto::PreparedStmtGauge;
use crate::catalog::SharedCatalog;
use crate::json::write_json_escaped_str;
use crate::lexer::{Lexer, TokenKind};
use crate::types::{current_utc_datetime_us_precise, datetime_to_ymdhms_us};

/// Fixed Prometheus query-latency histogram bucket upper bounds in microseconds (14 buckets + `+Inf`).
/// Covers sub-millisecond OLTP (100 µs) through slow analytical queries (60 s).
pub const QUERY_LATENCY_BUCKETS_US: [u64; 14] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000,
    5_000_000, 60_000_000,
];

pub const DEFAULT_LONG_QUERY_TIME_MS: u64 = 1_000;
pub const DEFAULT_LONG_QUERY_TIME_US: u64 = DEFAULT_LONG_QUERY_TIME_MS * 1_000;
pub const MAX_DIGEST_ENTRIES: usize = 1_024;
pub const MAX_DIGEST_TEXT_BYTES: usize = 1_024;
pub const MAX_SLOW_SQL_BYTES: usize = 2_048;
pub const DEFAULT_MAX_SLOW_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// Hard bound on rows materialized for `performance_schema.data_locks` / `data_lock_waits`.
pub const MAX_PS_LOCK_ROWS: usize = 1_024;

/// Numeric MySQL version matching `SERVER_VERSION = "8.4.9"` (`MMmmpp` = 80409) for executable
/// versioned comments (`/*!NNNNN ... */`).
const MYSQL_EXEC_COMMENT_VERSION: u32 = 80_409;

const OVERFLOW_DIGEST: &str = "00000000000000000000000000000000";
const OVERFLOW_DIGEST_TEXT: &str = "<OVERFLOW>";

/// Coarse statement classification for `Com_*` / `com_*` counters and digest partitioning.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementKind {
    Select = 0,
    Insert = 1,
    Update = 2,
    Delete = 3,
    Ddl = 4,
    TxBegin = 5,
    TxCommit = 6,
    TxRollback = 7,
    Show = 8,
    Set = 9,
    Explain = 10,
    Admin = 11,
    Other = 12,
}

impl StatementKind {
    pub const COUNT: usize = 13;

    /// All statement kinds sorted alphabetically by [`Self::as_str`] (matches Prometheus labels).
    pub const ALL: [StatementKind; Self::COUNT] = [
        Self::Admin,
        Self::TxBegin,
        Self::TxCommit,
        Self::Ddl,
        Self::Delete,
        Self::Explain,
        Self::Insert,
        Self::Other,
        Self::TxRollback,
        Self::Select,
        Self::Set,
        Self::Show,
        Self::Update,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::Insert => "insert",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Ddl => "ddl",
            Self::TxBegin => "begin",
            Self::TxCommit => "commit",
            Self::TxRollback => "rollback",
            Self::Show => "show",
            Self::Set => "set",
            Self::Explain => "explain",
            Self::Admin => "admin",
            Self::Other => "other",
        }
    }

    pub const fn status_name(self) -> &'static str {
        match self {
            Self::Select => "Com_select",
            Self::Insert => "Com_insert",
            Self::Update => "Com_update",
            Self::Delete => "Com_delete",
            Self::Ddl => "Com_ddl",
            Self::TxBegin => "Com_begin",
            Self::TxCommit => "Com_commit",
            Self::TxRollback => "Com_rollback",
            Self::Show => "Com_show",
            Self::Set => "Com_set",
            Self::Explain => "Com_explain",
            Self::Admin => "Com_admin",
            Self::Other => "Com_other",
        }
    }
}

/// Non-query (and prepared-execute) protocol commands tracked by `queries_total` and per-command
/// counters.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleCommand {
    StmtPrepare = 0,
    StmtExecute = 1,
    StmtClose = 2,
    StmtReset = 3,
    Ping = 4,
    InitDb = 5,
    ResetConnection = 6,
}

impl SimpleCommand {
    pub const COUNT: usize = 7;

    pub const fn index(self) -> usize {
        self as usize
    }
}

fn parse_exec_comment_version(bytes: &[u8], start: usize) -> Option<(u32, usize)> {
    let mut n = 0usize;
    while start + n < bytes.len() && bytes[start + n].is_ascii_digit() && n <= 6 {
        n += 1;
    }
    if n == 5 || n == 6 {
        let mut ver: u32 = 0;
        for &b in &bytes[start..start + n] {
            ver = ver.saturating_mul(10).saturating_add(u32::from(b - b'0'));
        }
        Some((ver, n))
    } else {
        None
    }
}

/// Fast O(keyword) statement classifier: skips leading whitespace, SQL comments (unwrapping active
/// MySQL `/*!...*/` executable comments), and leading `(`, then matches the first keyword token.
/// Zero heap allocation, no full parse.
pub fn classify_sql_statement(sql: &str) -> StatementKind {
    let bytes = sql.as_bytes();
    let mut pos = 0usize;
    let mut in_exec_comment = false;
    loop {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b'(') {
            pos += 1;
        }
        if in_exec_comment && pos + 1 < bytes.len() && bytes[pos] == b'*' && bytes[pos + 1] == b'/'
        {
            pos += 2;
            in_exec_comment = false;
            continue;
        }
        if pos + 1 < bytes.len()
            && bytes[pos] == b'-'
            && bytes[pos + 1] == b'-'
            && bytes.get(pos + 2).is_none_or(|&b| b <= 0x20)
        {
            pos += 2;
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        if pos < bytes.len() && bytes[pos] == b'#' {
            while pos < bytes.len() && bytes[pos] != b'\n' {
                pos += 1;
            }
            continue;
        }
        if pos + 1 < bytes.len() && bytes[pos] == b'/' && bytes[pos + 1] == b'*' {
            if !in_exec_comment && bytes.get(pos + 2) == Some(&b'!') {
                if let Some((ver, digits)) = parse_exec_comment_version(bytes, pos + 3) {
                    if ver <= MYSQL_EXEC_COMMENT_VERSION {
                        pos += 3 + digits;
                        in_exec_comment = true;
                        continue;
                    }
                } else {
                    pos += 3;
                    in_exec_comment = true;
                    continue;
                }
            }
            pos += 2;
            while pos + 1 < bytes.len() && !(bytes[pos] == b'*' && bytes[pos + 1] == b'/') {
                pos += 1;
            }
            pos = (pos + 2).min(bytes.len());
            continue;
        }
        break;
    }

    let start = pos;
    while pos < bytes.len() && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
        pos += 1;
    }
    let word = &sql[start..pos];
    if word.eq_ignore_ascii_case("select")
        || word.eq_ignore_ascii_case("with")
        || word.eq_ignore_ascii_case("table")
    {
        StatementKind::Select
    } else if word.eq_ignore_ascii_case("insert")
        || word.eq_ignore_ascii_case("replace")
        || word.eq_ignore_ascii_case("load")
    {
        StatementKind::Insert
    } else if word.eq_ignore_ascii_case("update") {
        StatementKind::Update
    } else if word.eq_ignore_ascii_case("delete") {
        StatementKind::Delete
    } else if word.eq_ignore_ascii_case("create")
        || word.eq_ignore_ascii_case("alter")
        || word.eq_ignore_ascii_case("drop")
        || word.eq_ignore_ascii_case("truncate")
        || word.eq_ignore_ascii_case("rename")
    {
        StatementKind::Ddl
    } else if word.eq_ignore_ascii_case("begin") {
        StatementKind::TxBegin
    } else if word.eq_ignore_ascii_case("start") {
        let mut p2 = pos;
        while p2 < bytes.len() && bytes[p2].is_ascii_whitespace() {
            p2 += 1;
        }
        let s2 = p2;
        while p2 < bytes.len() && (bytes[p2].is_ascii_alphanumeric() || bytes[p2] == b'_') {
            p2 += 1;
        }
        if sql[s2..p2].eq_ignore_ascii_case("replica") {
            StatementKind::Admin
        } else {
            StatementKind::TxBegin
        }
    } else if word.eq_ignore_ascii_case("stop") || word.eq_ignore_ascii_case("promote") {
        let mut p2 = pos;
        while p2 < bytes.len() && bytes[p2].is_ascii_whitespace() {
            p2 += 1;
        }
        let s2 = p2;
        while p2 < bytes.len() && (bytes[p2].is_ascii_alphanumeric() || bytes[p2] == b'_') {
            p2 += 1;
        }
        if sql[s2..p2].eq_ignore_ascii_case("replica") {
            StatementKind::Admin
        } else {
            StatementKind::Other
        }
    } else if word.eq_ignore_ascii_case("commit") {
        StatementKind::TxCommit
    } else if word.eq_ignore_ascii_case("rollback") {
        StatementKind::TxRollback
    } else if word.eq_ignore_ascii_case("show")
        || word.eq_ignore_ascii_case("describe")
        || word.eq_ignore_ascii_case("desc")
    {
        StatementKind::Show
    } else if word.eq_ignore_ascii_case("set") {
        StatementKind::Set
    } else if word.eq_ignore_ascii_case("explain") {
        StatementKind::Explain
    } else if word.eq_ignore_ascii_case("grant")
        || word.eq_ignore_ascii_case("revoke")
        || word.eq_ignore_ascii_case("kill")
        || word.eq_ignore_ascii_case("lock")
        || word.eq_ignore_ascii_case("unlock")
        || word.eq_ignore_ascii_case("analyze")
        || word.eq_ignore_ascii_case("check")
        || word.eq_ignore_ascii_case("flush")
        || word.eq_ignore_ascii_case("backup")
        || word.eq_ignore_ascii_case("reset")
        || word.eq_ignore_ascii_case("use")
    {
        StatementKind::Admin
    } else {
        StatementKind::Other
    }
}

/// Lock-free non-cumulative latency histogram over [`QUERY_LATENCY_BUCKETS_US`].
#[derive(Debug, Default)]
pub struct LatencyHistogram {
    buckets: [AtomicU64; 14],
    overflow: AtomicU64,
    sum_us: AtomicU64,
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one observation in microseconds (~5 ns, relaxed ordering).
    pub fn observe_us(&self, us: u64) {
        for (i, &bound) in QUERY_LATENCY_BUCKETS_US.iter().enumerate() {
            if us <= bound {
                self.buckets[i].fetch_add(1, Relaxed);
                self.sum_us.fetch_add(us, Relaxed);
                return;
            }
        }
        self.overflow.fetch_add(1, Relaxed);
        self.sum_us.fetch_add(us, Relaxed);
    }

    /// Cumulative Prometheus snapshot. `count` is derived from the bucket total so
    /// `bucket{le="+Inf"} == _count` always holds even under concurrent writes.
    pub fn snapshot(&self) -> LatencyHistogramSnapshot {
        let mut cumulative = [0u64; 14];
        let mut acc = 0u64;
        for (i, b) in self.buckets.iter().enumerate() {
            acc = acc.saturating_add(b.load(Relaxed));
            cumulative[i] = acc;
        }
        let count = acc.saturating_add(self.overflow.load(Relaxed));
        LatencyHistogramSnapshot {
            cumulative,
            count,
            sum_us: self.sum_us.load(Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LatencyHistogramSnapshot {
    /// Cumulative counts: `cumulative[i]` = samples `<= QUERY_LATENCY_BUCKETS_US[i]`.
    pub cumulative: [u64; 14],
    /// Total samples (equals the `+Inf` bucket count).
    pub count: u64,
    pub sum_us: u64,
}

/// Static slow-query log configuration supplied at server startup.
#[derive(Debug, Clone)]
pub struct SlowQueryConfig {
    pub path: PathBuf,
    pub long_query_time_ms: u64,
    pub max_file_bytes: u64,
}

/// One finished query execution reported by the protocol layer.
#[derive(Debug)]
pub struct QueryEvent<'a> {
    pub kind: StatementKind,
    /// `"Query"` (COM_QUERY) or `"Execute"` (COM_STMT_EXECUTE).
    pub command: &'static str,
    /// Raw SQL text (normalized internally before persisting; literals are never written).
    /// For prepared statements this MUST be the `?`-placeholder template, never bound values.
    pub sql: &'a str,
    /// Active session `NO_BACKSLASH_ESCAPES` SQL mode for lexer-consistent redaction/normalization.
    pub no_backslash_escapes: bool,
    pub schema: Option<&'a str>,
    pub duration_us: u64,
    pub lock_wait_us: u64,
    pub rows_sent: u64,
    pub rows_affected: u64,
    /// `0` on success, MySQL errno otherwise.
    pub errno: u16,
    pub conn_id: u32,
    /// `user@host` display string.
    pub user: &'a str,
    /// Effective slow-query threshold in microseconds (session override or server default).
    pub threshold_us: u64,
}

/// Truncates `s` in place to at most `max_bytes` on a UTF-8 char boundary, appending `...` when
/// truncated.
fn truncate_in_place(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    s.push_str("...");
}

fn open_slow_log_file(path: &Path) -> io::Result<(File, u64)> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    // Enforce owner-only permissions even when opening a pre-existing permissive slow-log file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let len = file.metadata()?.len();
    Ok((file, len))
}

/// JSONL slow-query log sink with single-backup size rotation. Runtime I/O errors are non-fatal:
/// the caller increments `slow_log_write_errors` and query execution is never affected.
pub struct SlowLogSink {
    path: PathBuf,
    /// `None` only transiently during rotation or after a failed reopen.
    file: Option<File>,
    written_bytes: u64,
    max_file_bytes: u64,
}

impl std::fmt::Debug for SlowLogSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlowLogSink")
            .field("path", &self.path)
            .field("written_bytes", &self.written_bytes)
            .field("max_file_bytes", &self.max_file_bytes)
            .finish()
    }
}

impl SlowLogSink {
    /// Opens (or creates) the slow log file in append mode (`0o600` on Unix). Startup failures are
    /// fatal to server startup (operator misconfiguration must surface immediately).
    pub fn open(path: PathBuf, max_file_bytes: u64) -> io::Result<Self> {
        let (file, written_bytes) = open_slow_log_file(&path)?;
        Ok(Self {
            path,
            file: Some(file),
            written_bytes,
            max_file_bytes: max_file_bytes.max(1_024),
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            let flush_res = f.flush();
            drop(f); // close BEFORE renaming (required on Windows)
            if let Err(err) = flush_res {
                if let Ok((reopened, len)) = open_slow_log_file(&self.path) {
                    self.file = Some(reopened);
                    self.written_bytes = len;
                }
                return Err(err);
            }
        }
        if self.path.exists() {
            // Backup path is `<path>.1` on the FULL filename (not extension-replaced).
            let mut backup_os = self.path.clone().into_os_string();
            backup_os.push(".1");
            let backup = PathBuf::from(backup_os);
            let _ = std::fs::remove_file(&backup);
            if let Err(err) = std::fs::rename(&self.path, &backup) {
                // Best-effort reopen in append mode so logging resumes cleanly on transient errors.
                if let Ok((reopened, len)) = open_slow_log_file(&self.path) {
                    self.file = Some(reopened);
                    self.written_bytes = len;
                }
                return Err(err);
            }
            // Reset written_bytes immediately after rename succeeds (BEFORE reopening) so a
            // transient open failure never re-rotates and deletes the fresh `.1` backup.
            self.written_bytes = 0;
        } else {
            self.written_bytes = 0;
        }
        let (file, len) = open_slow_log_file(&self.path)?;
        self.file = Some(file);
        self.written_bytes = len;
        Ok(())
    }

    /// Appends one JSONL record (preferably already `\n`-terminated for a single `write_all`
    /// syscall), rotating the file first when the line would exceed the size cap.
    pub fn write_record(&mut self, line: &str) -> io::Result<()> {
        if self.file.is_none() {
            let (file, len) = open_slow_log_file(&self.path)?;
            self.file = Some(file);
            self.written_bytes = len;
        }
        let has_nl = line.ends_with('\n');
        let line_bytes = line.len() as u64 + u64::from(!has_nl);
        if self.written_bytes.saturating_add(line_bytes) > self.max_file_bytes
            && self.written_bytes > 0
        {
            self.rotate()?;
        }
        let file = match self.file.as_mut() {
            Some(f) => f,
            None => return Err(io::Error::other("slow log file closed")),
        };
        file.write_all(line.as_bytes())?;
        if !has_nl {
            file.write_all(b"\n")?;
        }
        file.flush()?;
        self.written_bytes = self.written_bytes.saturating_add(line_bytes);
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct DigestEntry {
    digest_text: String,
    count_star: u64,
    sum_timer_us: u64,
    min_timer_us: u64,
    max_timer_us: u64,
    sum_lock_time_us: u64,
    sum_errors: u64,
    sum_rows_affected: u64,
    sum_rows_sent: u64,
    first_seen_us: i64,
    last_seen_us: i64,
}

impl DigestEntry {
    fn new(digest_text: String, now_us: i64) -> Self {
        Self {
            digest_text,
            count_star: 0,
            sum_timer_us: 0,
            min_timer_us: u64::MAX,
            max_timer_us: 0,
            sum_lock_time_us: 0,
            sum_errors: 0,
            sum_rows_affected: 0,
            sum_rows_sent: 0,
            first_seen_us: now_us,
            last_seen_us: now_us,
        }
    }

    fn record(&mut self, ev: &QueryEvent<'_>, now_us: i64) {
        self.count_star = self.count_star.saturating_add(1);
        self.sum_timer_us = self.sum_timer_us.saturating_add(ev.duration_us);
        self.min_timer_us = self.min_timer_us.min(ev.duration_us);
        self.max_timer_us = self.max_timer_us.max(ev.duration_us);
        self.sum_lock_time_us = self.sum_lock_time_us.saturating_add(ev.lock_wait_us);
        if ev.errno != 0 {
            self.sum_errors = self.sum_errors.saturating_add(1);
        }
        self.sum_rows_affected = self.sum_rows_affected.saturating_add(ev.rows_affected);
        self.sum_rows_sent = self.sum_rows_sent.saturating_add(ev.rows_sent);
        self.first_seen_us = self.first_seen_us.min(now_us);
        self.last_seen_us = self.last_seen_us.max(now_us);
    }

    fn to_snapshot(&self, schema: Option<String>, digest: String) -> DigestSnapshot {
        DigestSnapshot {
            schema,
            digest,
            digest_text: self.digest_text.clone(),
            count_star: self.count_star,
            sum_timer_us: self.sum_timer_us,
            min_timer_us: if self.count_star == 0 {
                0
            } else {
                self.min_timer_us
            },
            avg_timer_us: self.sum_timer_us.checked_div(self.count_star).unwrap_or(0),
            max_timer_us: self.max_timer_us,
            sum_lock_time_us: self.sum_lock_time_us,
            sum_errors: self.sum_errors,
            sum_rows_affected: self.sum_rows_affected,
            sum_rows_sent: self.sum_rows_sent,
            first_seen_us: self.first_seen_us,
            last_seen_us: self.last_seen_us,
        }
    }
}

/// Point-in-time digest row for `performance_schema.events_statements_summary_by_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestSnapshot {
    pub schema: Option<String>,
    pub digest: String,
    pub digest_text: String,
    pub count_star: u64,
    pub sum_timer_us: u64,
    pub min_timer_us: u64,
    pub avg_timer_us: u64,
    pub max_timer_us: u64,
    pub sum_lock_time_us: u64,
    pub sum_errors: u64,
    pub sum_rows_affected: u64,
    pub sum_rows_sent: u64,
    pub first_seen_us: i64,
    pub last_seen_us: i64,
}

fn format_digest_hex(bytes: &[u8; 16]) -> String {
    let mut hex = String::with_capacity(32);
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

type DigestBucket = Vec<(Option<Box<str>>, DigestEntry)>;

/// Bounded normalized-statement statistics table (leaf lock `L5a` — never calls out while held).
/// Keyed by 16-byte SHA-256 prefix with per-hash schema buckets so cache hits perform zero heap
/// allocations under `L5a`.
#[derive(Debug, Default)]
struct DigestTable {
    entries: HashMap<[u8; 16], DigestBucket>,
    entry_count: usize,
    overflow: Option<DigestEntry>,
}

impl DigestTable {
    fn total_rows(&self) -> usize {
        self.entry_count + usize::from(self.overflow.is_some())
    }

    /// Records one execution. Returns `(overflowed, total_rows)`.
    fn record(
        &mut self,
        ev: &QueryEvent<'_>,
        digest: [u8; 16],
        text: &str,
        now_us: i64,
    ) -> (bool, usize) {
        if let Some(bucket) = self.entries.get_mut(&digest) {
            for (schema, entry) in bucket.iter_mut() {
                if schema.as_deref() == ev.schema {
                    entry.record(ev, now_us);
                    return (false, self.total_rows());
                }
            }
        }
        if self.entry_count < MAX_DIGEST_ENTRIES {
            let mut entry = DigestEntry::new(text.to_owned(), now_us);
            entry.record(ev, now_us);
            self.entries
                .entry(digest)
                .or_default()
                .push((ev.schema.map(Box::from), entry));
            self.entry_count += 1;
            return (false, self.total_rows());
        }
        let overflow = self
            .overflow
            .get_or_insert_with(|| DigestEntry::new(OVERFLOW_DIGEST_TEXT.to_owned(), now_us));
        overflow.record(ev, now_us);
        (true, self.total_rows())
    }

    fn snapshot(&self) -> Vec<DigestSnapshot> {
        let mut out: Vec<DigestSnapshot> = Vec::with_capacity(self.total_rows());
        for (digest_bytes, bucket) in &self.entries {
            let digest_hex = format_digest_hex(digest_bytes);
            for (schema, entry) in bucket {
                out.push(
                    entry.to_snapshot(schema.as_deref().map(str::to_owned), digest_hex.clone()),
                );
            }
        }
        if let Some(e) = &self.overflow {
            out.push(e.to_snapshot(None, OVERFLOW_DIGEST.to_owned()));
        }
        out.sort_by(|a, b| {
            b.sum_timer_us
                .cmp(&a.sum_timer_us)
                .then_with(|| a.digest.cmp(&b.digest))
                .then_with(|| a.schema.cmp(&b.schema))
        });
        out
    }
}

/// Normalizes SQL into `(digest_hex_32, normalized_text)` using default backslash-escape rules.
/// See [`normalize_sql_digest_with_mode`].
pub fn normalize_sql_digest(sql: &str) -> (String, String) {
    normalize_sql_digest_with_mode(sql, false)
}

/// Mode-aware SQL normalizer producing `(digest_hex_32, normalized_text)` where all string,
/// numeric, hex, bit, and scientific-notation literals become `?`, `IN` literal lists collapse to
/// `IN ( ...? )`, repeated `VALUES` row tuples are dropped, reserved keywords are uppercased,
/// comments are stripped, and whitespace is collapsed.
///
/// `digest_hex_32` is the first 16 bytes (32 lowercase hex chars) of the SHA-256 of the full
/// normalized text. `normalized_text` is truncated in place on a char boundary to
/// `MAX_DIGEST_TEXT_BYTES`.
pub fn normalize_sql_digest_with_mode(sql: &str, no_backslash_escapes: bool) -> (String, String) {
    let (digest_bytes, text) = normalize_sql_digest_parts(sql, no_backslash_escapes);
    (format_digest_hex(&digest_bytes), text)
}

fn normalize_sql_digest_parts(sql: &str, no_backslash_escapes: bool) -> ([u8; 16], String) {
    // Run password sanitization first so fail-closed/unrecognized password clauses can never leak.
    let sanitized = crate::auth::sanitize_sql_for_processlist_with_mode(sql, no_backslash_escapes);
    let mut normalized = if sanitized == "<redacted>" && sql != "<redacted>" {
        "<redacted>".to_owned()
    } else {
        lex_and_normalize_sql(&sanitized, no_backslash_escapes)
    };

    let digest_bytes: [u8; 16] = {
        let mut hasher = Sha256::new();
        hasher.update(normalized.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&hash[..16]);
        prefix
    };
    truncate_in_place(&mut normalized, MAX_DIGEST_TEXT_BYTES);
    (digest_bytes, normalized)
}

fn lex_and_normalize_sql(sql: &str, no_backslash_escapes: bool) -> String {
    #[derive(Clone, Copy)]
    enum LitPrefix {
        None,
        /// Preceding `IntLit` or `DecLit` ended at this byte offset.
        Num(usize),
        /// Preceding scientific exponent `e`/`E` adjacent to a number ended at this byte offset.
        Exp(usize),
        /// Preceding `+`/`-` adjacent to `e`/`E` ended at this byte offset (tentatively pushed).
        ExpSign(usize),
        /// Preceding 1-char `b`/`B`/`x`/`X` prefix ended at this byte offset (tentatively pushed).
        BitOrHex(usize),
    }

    let mut lexer = Lexer::new(sql, no_backslash_escapes);
    let mut tokens: Vec<Cow<'_, str>> = Vec::with_capacity(16);
    let mut prefix = LitPrefix::None;
    let mut lex_failed = false;

    // Rows after the first of a `VALUES` list are dropped as they are read, so that a bulk
    // insert does not cost a token per value. What is left is bounded like MySQL's
    // `max_digest_length` bounds its digests.
    let mut rows = RowList::Outside;
    loop {
        match lexer.next_token() {
            Ok(tok) => {
                if matches!(tok.kind, TokenKind::Eof) || tokens.len() >= MAX_DIGEST_TOKENS {
                    break;
                }
                if let RowList::Skipping(depth) = rows {
                    rows = match tok.kind {
                        TokenKind::LParen => RowList::Skipping(depth + 1),
                        TokenKind::RParen if depth == 1 => RowList::Between,
                        TokenKind::RParen => RowList::Skipping(depth - 1),
                        _ => rows,
                    };
                    prefix = LitPrefix::None;
                    continue;
                }
                match (prefix, &tok.kind) {
                    // Merge adjacent scientific exponents (`1e10`, `1.5E-3`), uppercase hex
                    // (`0X...`), and bit literals (`0b...`/`0B...`) into the already-emitted `?`.
                    (LitPrefix::Num(prev_end), TokenKind::Word(w))
                        if tok.span.start == prev_end && !w.is_empty() =>
                    {
                        let b0 = w.as_bytes()[0];
                        let tail = &w.as_bytes()[1..];
                        if matches!(b0, b'e' | b'E')
                            && (tail.is_empty() || tail.iter().all(u8::is_ascii_digit))
                        {
                            prefix = if tail.is_empty() {
                                LitPrefix::Exp(tok.span.end)
                            } else {
                                LitPrefix::None
                            };
                            continue;
                        }
                        if (matches!(b0, b'x' | b'X')
                            && !tail.is_empty()
                            && tail.iter().all(u8::is_ascii_hexdigit))
                            || (matches!(b0, b'b' | b'B')
                                && !tail.is_empty()
                                && tail.iter().all(u8::is_ascii_digit))
                        {
                            prefix = LitPrefix::None;
                            continue;
                        }
                    }
                    // Signed scientific exponent (`1.5E-3` / `1e+10`): tentatively record sign.
                    (LitPrefix::Exp(prev_end), TokenKind::Plus | TokenKind::Minus)
                        if tok.span.start == prev_end =>
                    {
                        tokens.push(Cow::Borrowed(if matches!(tok.kind, TokenKind::Plus) {
                            "+"
                        } else {
                            "-"
                        }));
                        prefix = LitPrefix::ExpSign(tok.span.end);
                        continue;
                    }
                    (LitPrefix::ExpSign(prev_end), TokenKind::IntLit(_))
                        if tok.span.start == prev_end =>
                    {
                        tokens.pop(); // drop tentative `+`/`-`
                        prefix = LitPrefix::None;
                        continue;
                    }
                    // Bit/hex quoted literals (`b'0101'`, `B'...'`, `x'...'`, `X'...'`).
                    (LitPrefix::BitOrHex(prev_end), TokenKind::StrLit(_))
                        if tok.span.start == prev_end =>
                    {
                        tokens.pop(); // replace prefix letter with `?`
                        tokens.push(Cow::Borrowed("?"));
                        prefix = LitPrefix::None;
                        continue;
                    }
                    _ => {}
                }

                prefix = LitPrefix::None;
                let piece: Cow<'_, str> = match &tok.kind {
                    TokenKind::Word(w) => {
                        if w.len() == 1 && matches!(w.as_bytes()[0], b'b' | b'B' | b'x' | b'X') {
                            prefix = LitPrefix::BitOrHex(tok.span.end);
                            Cow::Borrowed(*w)
                        } else if crate::lexer::is_reserved_keyword(w) {
                            if w.bytes().any(|b| b.is_ascii_lowercase()) {
                                Cow::Owned(w.to_ascii_uppercase())
                            } else {
                                Cow::Borrowed(*w)
                            }
                        } else {
                            Cow::Borrowed(*w)
                        }
                    }
                    TokenKind::QuotedIdent(id) => {
                        if id.contains('`') {
                            Cow::Owned(format!("`{}`", id.replace('`', "``")))
                        } else {
                            Cow::Owned(format!("`{id}`"))
                        }
                    }
                    TokenKind::IntLit(_) | TokenKind::DecLit(_) => {
                        prefix = LitPrefix::Num(tok.span.end);
                        Cow::Borrowed("?")
                    }
                    TokenKind::HexLit(_) | TokenKind::BitLit(_, _) | TokenKind::StrLit(_) => {
                        Cow::Borrowed("?")
                    }
                    TokenKind::LParen => Cow::Borrowed("("),
                    TokenKind::RParen => Cow::Borrowed(")"),
                    TokenKind::Comma => Cow::Borrowed(","),
                    TokenKind::Semicolon => Cow::Borrowed(";"),
                    TokenKind::Eq => Cow::Borrowed("="),
                    TokenKind::Neq => Cow::Borrowed("<>"),
                    TokenKind::NullSafeEq => Cow::Borrowed("<=>"),
                    TokenKind::Lt => Cow::Borrowed("<"),
                    TokenKind::LtEq => Cow::Borrowed("<="),
                    TokenKind::Gt => Cow::Borrowed(">"),
                    TokenKind::GtEq => Cow::Borrowed(">="),
                    TokenKind::Arrow => Cow::Borrowed("->"),
                    TokenKind::ArrowGt => Cow::Borrowed("->>"),
                    TokenKind::Plus => Cow::Borrowed("+"),
                    TokenKind::Minus => Cow::Borrowed("-"),
                    TokenKind::Star => Cow::Borrowed("*"),
                    TokenKind::Slash => Cow::Borrowed("/"),
                    TokenKind::Percent => Cow::Borrowed("%"),
                    TokenKind::Question => Cow::Borrowed("?"),
                    TokenKind::AtAt => Cow::Borrowed("@@"),
                    TokenKind::At => Cow::Borrowed("@"),
                    TokenKind::ColonEq => Cow::Borrowed(":="),
                    TokenKind::Dot => Cow::Borrowed("."),
                    TokenKind::Eof => unreachable!(),
                };
                rows = match (rows, &tok.kind) {
                    (RowList::Expected, TokenKind::LParen) => RowList::First(1),
                    (RowList::First(depth), TokenKind::LParen) => RowList::First(depth + 1),
                    (RowList::First(1), TokenKind::RParen) => RowList::Between,
                    (RowList::First(depth), TokenKind::RParen) => RowList::First(depth - 1),
                    (RowList::First(depth), _) => RowList::First(depth),
                    (RowList::Expected, TokenKind::Semicolon) => RowList::Outside,
                    (RowList::Expected, _) => RowList::Expected,
                    (RowList::Between, TokenKind::Comma) => RowList::Comma,
                    (RowList::Comma, TokenKind::LParen) => {
                        // Drop the comma again, and this row.
                        tokens.pop();
                        rows = RowList::Skipping(1);
                        continue;
                    }
                    _ if piece == "VALUES" => RowList::Expected,
                    _ => RowList::Outside,
                };
                tokens.push(piece);
            }
            Err(_) => {
                lex_failed = true;
                break;
            }
        }
    }

    if lex_failed {
        // Never fall back to raw SQL: unparseable input must not leak literals into digests.
        "<unparseable>".to_owned()
    } else {
        collapse_digest_tokens(&tokens)
    }
}

/// Longest token list a digest is made of.
const MAX_DIGEST_TOKENS: usize = 16 * 1024;

/// Where the digest lexer is in a `VALUES (..), (..)` list.
#[derive(Clone, Copy)]
enum RowList {
    Outside,
    /// After `VALUES`.
    Expected,
    /// Inside the first row, this many parentheses deep.
    First(u32),
    /// After a row.
    Between,
    /// After the comma that follows a row.
    Comma,
    /// Inside a further row.
    Skipping(u32),
}

/// Joins normalized tokens with single spaces, collapsing `IN ( [+-]? ? , ... )` literal lists to
/// `IN ( ...? )` and dropping repeated `VALUES` row tuples.
fn collapse_digest_tokens(tokens: &[Cow<'_, str>]) -> String {
    // Pass 1: collapse `IN ( [+-]? ? ( , [+-]? ? )* )` -> `IN ( ...? )`.
    let mut out: Vec<&str> = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        let t: &str = tokens[i].as_ref();
        if t.eq_ignore_ascii_case("IN") && tokens.get(i + 1).is_some_and(|x| x == "(") {
            let mut j = i + 2;
            let mut valid = true;
            let mut items = 0usize;
            loop {
                if matches!(tokens.get(j).map(AsRef::as_ref), Some("+" | "-")) {
                    j += 1;
                }
                if tokens.get(j).map(AsRef::as_ref) == Some("?") {
                    items += 1;
                    j += 1;
                } else {
                    valid = false;
                    break;
                }
                match tokens.get(j).map(AsRef::as_ref) {
                    Some(",") => {
                        j += 1;
                    }
                    Some(")") => break,
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if valid && items >= 1 && tokens.get(j).map(AsRef::as_ref) == Some(")") {
                out.push("IN");
                out.push("(");
                out.push("...?");
                out.push(")");
                i = j + 1;
                continue;
            }
        }
        out.push(t);
        i += 1;
    }

    // Pass 2: drop repeated row tuples after VALUES: `VALUES ( ... ) , ( ... )` keeps only the
    // first tuple so multi-row inserts share one digest regardless of row count.
    let mut final_tokens: Vec<&str> = Vec::with_capacity(out.len());
    let mut k = 0usize;
    while k < out.len() {
        final_tokens.push(out[k]);
        if out[k] == "VALUES" {
            // Copy the first balanced tuple verbatim.
            let mut m = k + 1;
            while m < out.len() {
                final_tokens.push(out[m]);
                if out[m] == "(" {
                    let mut depth = 1i32;
                    m += 1;
                    while m < out.len() && depth > 0 {
                        final_tokens.push(out[m]);
                        if out[m] == "(" {
                            depth += 1;
                        } else if out[m] == ")" {
                            depth -= 1;
                        }
                        m += 1;
                    }
                    break;
                }
                if out[m] == ";" {
                    m += 1;
                    break;
                }
                m += 1;
            }
            // Drop any subsequent `, ( ... )` tuples.
            while m < out.len() && out[m] == "," && out.get(m + 1).is_some_and(|x| *x == "(") {
                let mut depth = 0i32;
                let mut n = m + 1;
                while n < out.len() {
                    if out[n] == "(" {
                        depth += 1;
                    } else if out[n] == ")" {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    n += 1;
                }
                if depth != 0 {
                    break;
                }
                m = n + 1;
            }
            k = m;
            continue;
        }
        k += 1;
    }
    final_tokens.join(" ")
}

/// RAII guard tracking in-flight query execution (`threads_running`), panic-safe and zero-alloc.
#[derive(Debug)]
pub struct RunningQueryGuard<'a> {
    counter: &'a AtomicU64,
}

impl Drop for RunningQueryGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Relaxed);
    }
}

#[derive(Debug, Default)]
struct Counters {
    // Connections
    connections_total: AtomicU64,
    active_connections: AtomicU64,
    max_used_connections: AtomicU64,
    rejected_connections_limit: AtomicU64,
    auth_failures_total: AtomicU64,
    aborted_connects_total: AtomicU64,
    aborted_clients_total: AtomicU64,
    threads_running: AtomicU64,
    // Wire traffic
    bytes_received_total: AtomicU64,
    bytes_sent_total: AtomicU64,
    // Queries
    questions_total: AtomicU64,
    queries_total: AtomicU64,
    errors_total: AtomicU64,
    slow_queries_total: AtomicU64,
    com_stmt: [AtomicU64; StatementKind::COUNT],
    com_simple: [AtomicU64; SimpleCommand::COUNT],
    // Slow log & digests
    slow_log_write_errors: AtomicU64,
    digest_overflow_total: AtomicU64,
    digest_entries: AtomicUsize,
    // Block Q2: plan cache & spill counters
    plan_cache_hits_total: AtomicU64,
    plan_cache_misses_total: AtomicU64,
    spill_bytes_total: AtomicU64,
    spill_operations_total: AtomicU64,
    created_tmp_disk_tables_total: AtomicU64,
    sort_merge_passes_total: AtomicU64,
}

#[derive(Debug)]
struct ObservabilityInner {
    started_at: Instant,
    counters: Counters,
    query_latency: LatencyHistogram,
    long_query_time_us: AtomicU64,
    slow_log_file: Option<PathBuf>,
    digests: Mutex<DigestTable>,
    slow_log: Mutex<Option<SlowLogSink>>,
    prepared_stmts: Arc<PreparedStmtGauge>,
}

/// Streaming Prometheus 0.0.4 text writer (auto-prefixed with `rustsql_`, zero intermediate
/// family `Vec` or per-metric `String` allocations).
struct PromWriter<'a>(&'a mut String);

impl PromWriter<'_> {
    fn header(&mut self, suffix: &str, ty: &str, help: &str) {
        let _ = writeln!(
            self.0,
            "# HELP rustsql_{suffix} {help}\n# TYPE rustsql_{suffix} {ty}"
        );
    }

    fn c(&mut self, suffix: &str, help: &str, val: impl std::fmt::Display) {
        self.header(suffix, "counter", help);
        let _ = writeln!(self.0, "rustsql_{suffix} {val}");
    }

    fn g(&mut self, suffix: &str, help: &str, val: impl std::fmt::Display) {
        self.header(suffix, "gauge", help);
        let _ = writeln!(self.0, "rustsql_{suffix} {val}");
    }
}

/// Cloneable `Arc` handle to the server-wide observability registry. All hot-path updates are
/// lock-free `AtomicU64` operations; the two mutexes are leaf locks (`L5a`/`L5b`) that never
/// re-enter catalog, storage, or lock subsystems.
#[derive(Clone, Debug)]
pub struct ObservabilityRegistry {
    inner: Arc<ObservabilityInner>,
}

impl Default for ObservabilityRegistry {
    fn default() -> Self {
        Self::new_default()
    }
}

impl ObservabilityRegistry {
    /// Creates a registry, opening the slow-query log file when configured. Startup open failure
    /// is returned as `io::Error` so the server fails fast on operator misconfiguration.
    pub fn new(slow_log: Option<SlowQueryConfig>) -> io::Result<Self> {
        let (sink, threshold_us, path) = match slow_log {
            Some(cfg) => {
                let sink = SlowLogSink::open(cfg.path.clone(), cfg.max_file_bytes)?;
                (
                    Some(sink),
                    cfg.long_query_time_ms.saturating_mul(1_000),
                    Some(cfg.path),
                )
            }
            None => (None, DEFAULT_LONG_QUERY_TIME_US, None),
        };
        Ok(Self {
            inner: Arc::new(ObservabilityInner {
                started_at: Instant::now(),
                counters: Counters::default(),
                query_latency: LatencyHistogram::new(),
                long_query_time_us: AtomicU64::new(threshold_us),
                slow_log_file: path,
                digests: Mutex::new(DigestTable::default()),
                slow_log: Mutex::new(sink),
                prepared_stmts: Arc::default(),
            }),
        })
    }

    /// Infallible registry with the slow-query log disabled (embedded sessions and unit tests).
    pub fn new_default() -> Self {
        Self::new(None).expect("slow-log-free registry construction is infallible")
    }

    /// The count of prepared statements shared by the connections of the server.
    pub(crate) fn prepared_stmt_gauge(&self) -> Arc<PreparedStmtGauge> {
        Arc::clone(&self.inner.prepared_stmts)
    }

    pub fn uptime_seconds(&self) -> f64 {
        self.inner.started_at.elapsed().as_secs_f64()
    }

    pub fn uptime_secs_whole(&self) -> u64 {
        self.inner.started_at.elapsed().as_secs()
    }

    pub fn record_connection_accepted(&self) {
        let c = &self.inner.counters;
        c.connections_total.fetch_add(1, Relaxed);
        let active = c.active_connections.fetch_add(1, Relaxed) + 1;
        c.max_used_connections.fetch_max(active, Relaxed);
    }

    /// Decrements active connections and, when `aborted` is true (an authenticated client closed
    /// without `COM_QUIT`), increments `aborted_clients_total`.
    pub fn record_connection_closed(&self, aborted: bool) {
        let c = &self.inner.counters;
        c.active_connections.fetch_sub(1, Relaxed);
        if aborted {
            c.aborted_clients_total.fetch_add(1, Relaxed);
        }
    }

    pub fn record_connection_rejected(&self) {
        let c = &self.inner.counters;
        c.connections_total.fetch_add(1, Relaxed);
        c.rejected_connections_limit.fetch_add(1, Relaxed);
    }

    pub fn record_auth_failure(&self) {
        self.inner
            .counters
            .auth_failures_total
            .fetch_add(1, Relaxed);
    }

    pub fn record_plan_cache_hit(&self) {
        self.inner
            .counters
            .plan_cache_hits_total
            .fetch_add(1, Relaxed);
    }

    pub fn record_plan_cache_miss(&self) {
        self.inner
            .counters
            .plan_cache_misses_total
            .fetch_add(1, Relaxed);
    }

    pub fn record_spill_stats(
        &self,
        bytes: u64,
        ops: u64,
        tmp_disk_tables: u64,
        merge_passes: u64,
    ) {
        let c = &self.inner.counters;
        if bytes > 0 {
            c.spill_bytes_total.fetch_add(bytes, Relaxed);
        }
        if ops > 0 {
            c.spill_operations_total.fetch_add(ops, Relaxed);
        }
        if tmp_disk_tables > 0 {
            c.created_tmp_disk_tables_total
                .fetch_add(tmp_disk_tables, Relaxed);
        }
        if merge_passes > 0 {
            c.sort_merge_passes_total.fetch_add(merge_passes, Relaxed);
        }
    }

    /// Records a pre-authentication connection abort (handshake disconnect / protocol error).
    pub fn record_aborted_connect(&self) {
        self.inner
            .counters
            .aborted_connects_total
            .fetch_add(1, Relaxed);
    }

    pub fn record_bytes_in(&self, n: u64) {
        self.inner
            .counters
            .bytes_received_total
            .fetch_add(n, Relaxed);
    }

    pub fn record_bytes_out(&self, n: u64) {
        self.inner.counters.bytes_sent_total.fetch_add(n, Relaxed);
    }

    /// Increments the in-flight query counter; the returned guard decrements it on drop.
    pub fn begin_running_query(&self) -> RunningQueryGuard<'_> {
        self.inner.counters.threads_running.fetch_add(1, Relaxed);
        RunningQueryGuard {
            counter: &self.inner.counters.threads_running,
        }
    }

    /// Non-query command counters (`queries_total` + per-command).
    pub fn record_simple_command(&self, cmd: SimpleCommand) {
        let c = &self.inner.counters;
        c.queries_total.fetch_add(1, Relaxed);
        c.com_simple[cmd.index()].fetch_add(1, Relaxed);
    }

    /// Increments `errors_total` for a failed non-query command (e.g. prepare failure).
    pub fn record_command_error(&self) {
        self.inner.counters.errors_total.fetch_add(1, Relaxed);
    }

    pub fn slow_log_enabled(&self) -> bool {
        self.inner.slow_log_file.is_some()
    }

    pub fn long_query_time_us(&self) -> u64 {
        self.inner.long_query_time_us.load(Relaxed)
    }

    pub fn set_long_query_time_us(&self, us: u64) {
        self.inner.long_query_time_us.store(us, Relaxed);
    }

    pub fn long_query_time_ms(&self) -> u64 {
        self.long_query_time_us() / 1_000
    }

    pub fn set_long_query_time_ms(&self, ms: u64) {
        self.set_long_query_time_us(ms.saturating_mul(1_000));
    }

    pub fn slow_log_file_path(&self) -> Option<&Path> {
        self.inner.slow_log_file.as_deref()
    }

    pub fn digest_overflow_total(&self) -> u64 {
        self.inner.counters.digest_overflow_total.load(Relaxed)
    }

    /// Records a finished query execution: lock-free counters + histogram first, then the digest
    /// table under `L5a`, then — only when slow and enabled — the normalized JSONL slow log under
    /// `L5b`.
    pub fn record_query(&self, ev: &QueryEvent<'_>) {
        let c = &self.inner.counters;
        c.questions_total.fetch_add(1, Relaxed);
        c.queries_total.fetch_add(1, Relaxed);
        c.com_stmt[ev.kind.index()].fetch_add(1, Relaxed);
        if ev.errno != 0 {
            c.errors_total.fetch_add(1, Relaxed);
        }
        if ev.command == "Execute" {
            c.com_simple[SimpleCommand::StmtExecute.index()].fetch_add(1, Relaxed);
        }
        self.inner.query_latency.observe_us(ev.duration_us);

        let slow = ev.duration_us >= ev.threshold_us;
        if slow {
            c.slow_queries_total.fetch_add(1, Relaxed);
        }

        let (digest_bytes, digest_text) =
            normalize_sql_digest_parts(ev.sql, ev.no_backslash_escapes);
        let now_us = current_utc_datetime_us_precise();
        let (overflowed, total_rows) = {
            let mut table = lock_ignore_poison(&self.inner.digests);
            table.record(ev, digest_bytes, &digest_text, now_us)
        };
        c.digest_entries.store(total_rows, Relaxed);
        if overflowed {
            c.digest_overflow_total.fetch_add(1, Relaxed);
        }

        if slow && self.inner.slow_log_file.is_some() {
            let line = format_slow_log_line(ev, &digest_bytes, &digest_text, now_us);
            let write_failed = {
                let mut guard = lock_ignore_poison(&self.inner.slow_log);
                match guard.as_mut() {
                    Some(sink) => sink.write_record(&line).is_err(),
                    None => false,
                }
            };
            if write_failed {
                c.slow_log_write_errors.fetch_add(1, Relaxed);
            }
        }
    }

    /// Sorted digest rows (`sum_timer_us` descending) for `events_statements_summary_by_digest`.
    pub fn snapshot_digests(&self) -> Vec<DigestSnapshot> {
        lock_ignore_poison(&self.inner.digests).snapshot()
    }

    /// Lock-free current digest entry count (including `<OVERFLOW>` when present).
    pub fn digest_entry_count(&self) -> usize {
        self.inner.counters.digest_entries.load(Relaxed)
    }

    /// 100% lock-free point-in-time copy of every registry counter (for `SHOW STATUS` and
    /// Prometheus). Never acquires `L5a` or `L5b`.
    pub fn counter_snapshot(&self) -> RegistryCounterSnapshot {
        let c = &self.inner.counters;
        let active_connections = c.active_connections.load(Relaxed);
        let max_used_connections = c.max_used_connections.load(Relaxed).max(active_connections);
        RegistryCounterSnapshot {
            uptime_seconds: self.uptime_seconds(),
            connections_total: c.connections_total.load(Relaxed),
            active_connections,
            max_used_connections,
            rejected_connections_limit: c.rejected_connections_limit.load(Relaxed),
            auth_failures_total: c.auth_failures_total.load(Relaxed),
            aborted_connects_total: c.aborted_connects_total.load(Relaxed),
            aborted_clients_total: c.aborted_clients_total.load(Relaxed),
            threads_running: c.threads_running.load(Relaxed),
            bytes_received_total: c.bytes_received_total.load(Relaxed),
            bytes_sent_total: c.bytes_sent_total.load(Relaxed),
            questions_total: c.questions_total.load(Relaxed),
            queries_total: c.queries_total.load(Relaxed),
            errors_total: c.errors_total.load(Relaxed),
            slow_queries_total: c.slow_queries_total.load(Relaxed),
            com_stmt: std::array::from_fn(|i| c.com_stmt[i].load(Relaxed)),
            com_simple: std::array::from_fn(|i| c.com_simple[i].load(Relaxed)),
            latency: self.inner.query_latency.snapshot(),
            slow_log_write_errors: c.slow_log_write_errors.load(Relaxed),
            digest_overflow_total: c.digest_overflow_total.load(Relaxed),
            digest_entries: c.digest_entries.load(Relaxed),
            plan_cache_hits_total: c.plan_cache_hits_total.load(Relaxed),
            plan_cache_misses_total: c.plan_cache_misses_total.load(Relaxed),
            spill_bytes_total: c.spill_bytes_total.load(Relaxed),
            spill_operations_total: c.spill_operations_total.load(Relaxed),
            created_tmp_disk_tables_total: c.created_tmp_disk_tables_total.load(Relaxed),
            sort_merge_passes_total: c.sort_merge_passes_total.load(Relaxed),
            prepared_stmt_count: self.inner.prepared_stmts.count(),
        }
    }

    /// Renders the full Prometheus 0.0.4 text exposition (`# HELP`/`# TYPE` for every metric,
    /// streamed directly in pre-sorted alphabetical family order). Reads storage telemetry
    /// exclusively through lock-free / non-`L2` getters so scrapes never block behind catalog
    /// locks.
    pub fn render_prometheus(&self, catalog: &SharedCatalog, shutting_down: bool) -> String {
        let s = self.counter_snapshot();
        let pg = catalog.pager_metrics().unwrap_or_default();
        let w = catalog.wal_metrics().unwrap_or_default();
        let r = catalog.recovery_metrics().unwrap_or_default();
        let rep = catalog.replication_metrics_snapshot();
        let m = catalog.mvcc_store_metrics();
        let l = catalog.lock_metrics();
        let halted = catalog.is_halted();

        let mut out = String::with_capacity(14_000);
        let mut p = PromWriter(&mut out);

        macro_rules! emit {
            ($( $ty:ident $name:literal, $help:literal, $val:expr; )*) => {
                $( p.$ty($name, $help, $val); )*
            };
        }

        // Emitted in strict ASCII alphabetical order (verified by unit test).
        emit! {
            c "aborted_clients_total", "Client connections closed without a clean COM_QUIT.", s.aborted_clients_total;
            c "aborted_connects_total", "Connection attempts failed or disconnected before auth.", s.total_aborted_connects();
            c "auth_failures_total", "Failed authentication attempts.", s.auth_failures_total;
            g "connections_active", "Currently open client connections.", s.active_connections;
            g "connections_max_used", "High-water mark of concurrent connections since startup.", s.max_used_connections;
            c "connections_rejected_total", "Connections rejected because max_connections was reached.", s.rejected_connections_limit;
            c "connections_total", "Total client connections accepted since startup.", s.connections_total;
            c "digest_overflow_total", "Statements aggregated into the digest <OVERFLOW> bucket.", s.digest_overflow_total;
            g "digest_table_entries", "Current number of statement digest entries (bounded).", s.digest_entries;
            c "lock_deadlocks_total", "Deadlocks detected by the wait-for graph detector.", l.deadlocks_detected;
            c "lock_timeouts_total", "Row lock wait timeouts.", l.lock_wait_timeouts;
            c "lock_wait_duration_seconds_total", "Cumulative time transactions spent waiting for row locks.", l.total_lock_wait_us as f64 / 1e6;
            c "lock_waits_total", "Lock acquisitions that had to wait.", l.total_lock_waits;
            g "locks_active", "Currently granted row locks.", l.active_locks;
            g "locks_waiting", "Transactions currently waiting for a row lock.", l.active_waiters;
            g "mvcc_active_snapshots", "Open MVCC read snapshots.", m.active_snapshots;
            g "mvcc_retained_chains", "Rows with retained undo versions.", m.retained_chains;
            g "mvcc_retained_undo_bytes", "Bytes of retained undo history.", m.retained_undo_bytes;
            g "mvcc_retained_undo_entries", "Retained undo entries.", m.retained_undo_entries;
            g "mvcc_staged_commits", "Commits staged but not yet visible.", m.staged_commits;
            g "mvcc_undo_budget_bytes", "Configured undo retention budget.", m.max_undo_bytes;
            c "network_bytes_received_total", "Wire bytes received from clients.", s.bytes_received_total;
            c "network_bytes_sent_total", "Wire bytes sent to clients.", s.bytes_sent_total;
            c "pager_cache_hits_total", "Pager cache hits.", pg.cache_hits;
            c "pager_cache_misses_total", "Pager cache misses.", pg.cache_misses;
            g "pager_cached_pages", "Pages currently held in the pager cache.", pg.cached_pages;
            g "pager_capacity_pages", "Pager cache capacity in pages.", pg.max_cached_pages;
            c "pager_dirty_evictions_total", "Evictions that required a disk write.", pg.dirty_evictions;
            g "pager_dirty_pages", "Dirty pages in the pager cache.", pg.dirty_pages;
            c "pager_disk_reads_total", "Physical page reads.", pg.disk_reads;
            c "pager_disk_writes_total", "Physical page writes.", pg.disk_writes;
            c "pager_evictions_total", "Pager cache evictions.", pg.evictions;
            g "pager_memory_bytes", "Estimated pager cache memory footprint.", pg.estimated_memory_bytes;
            g "pager_total_pages", "Total pages in the database file.", pg.total_pages;
            c "plan_cache_hits_total", "Prepared-statement plan cache hits.", s.plan_cache_hits_total;
            c "plan_cache_misses_total", "Prepared-statement plan cache misses.", s.plan_cache_misses_total;
        }

        p.header(
            "prepared_commands_total",
            "counter",
            "Prepared-statement protocol commands.",
        );
        for (op, cmd) in [
            ("close", SimpleCommand::StmtClose),
            ("execute", SimpleCommand::StmtExecute),
            ("prepare", SimpleCommand::StmtPrepare),
            ("reset", SimpleCommand::StmtReset),
        ] {
            let _ = writeln!(
                p.0,
                "rustsql_prepared_commands_total{{op=\"{op}\"}} {}",
                s.simple(cmd)
            );
        }

        p.header(
            "queries_total",
            "counter",
            "Executed SQL statements classified by kind.",
        );
        for kind in StatementKind::ALL {
            let _ = writeln!(
                p.0,
                "rustsql_queries_total{{command=\"{}\"}} {}",
                kind.as_str(),
                s.com(kind)
            );
        }

        p.header(
            "query_duration_seconds",
            "histogram",
            "Query execution latency distribution.",
        );
        for (i, &bound_us) in QUERY_LATENCY_BUCKETS_US.iter().enumerate() {
            let _ = writeln!(
                p.0,
                "rustsql_query_duration_seconds_bucket{{le=\"{}\"}} {}",
                bound_us as f64 / 1e6,
                s.latency.cumulative[i]
            );
        }
        let _ = writeln!(
            p.0,
            "rustsql_query_duration_seconds_bucket{{le=\"+Inf\"}} {}\n\
             rustsql_query_duration_seconds_sum {}\n\
             rustsql_query_duration_seconds_count {}",
            s.latency.count,
            s.latency.sum_us as f64 / 1e6,
            s.latency.count
        );

        emit! {
            c "query_errors_total", "Statements that terminated with an error.", s.errors_total;
            g "ready", "1 when the server is ready to serve traffic (not halted, not shutting down).", u64::from(!halted && !shutting_down);
            g "recovery_discarded_uncommitted_txs", "Transactions discarded during crash recovery.", r.discarded_uncommitted_txs;
            g "recovery_duration_seconds", "Duration of the last crash recovery pass.", r.duration_us as f64 / 1e6;
            g "recovery_replayed_pages", "Pages replayed during crash recovery.", r.replayed_pages;
            g "recovery_replayed_txs", "Transactions replayed during crash recovery.", r.replayed_txs;
            g "recovery_truncated_tail_bytes", "Truncated incomplete WAL tail bytes.", r.truncated_tail_bytes;
            g "replication_applied_lsn", "Highest WAL LSN durably applied on this replica.", rep.applied_lsn;
            c "replication_bytes_received_total", "Replication protocol bytes received.", rep.bytes_received_total;
            c "replication_bytes_sent_total", "Replication protocol bytes sent.", rep.bytes_sent_total;
            g "replication_connected", "1 when this standby is connected to a primary.", u64::from(rep.connected);
            g "replication_connected_replicas", "Number of replicas currently streaming from this primary.", rep.connected_replicas;
            g "replication_is_replica", "1 when this server is running as an unpromoted replica.", u64::from(rep.is_replica);
            g "replication_lag_lsn", "LSN lag between primary/received and applied position.", rep.lag_lsn;
            g "replication_lag_seconds", "Replication apply lag in seconds.", rep.lag_us as f64 / 1e6;
            g "replication_received_lsn", "Highest WAL LSN received from the primary.", rep.received_lsn;
            c "replication_reconnects_total", "Standby reconnect attempts to the primary.", rep.reconnects_total;
            c "slow_log_write_errors_total", "Slow-query log write failures (non-fatal).", s.slow_log_write_errors;
            c "slow_queries_total", "Queries exceeding long_query_time.", s.slow_queries_total;
            c "spill_bytes_total", "Bytes written to temporary spill files.", s.spill_bytes_total;
            c "spill_operations_total", "Query operators that spilled to disk.", s.spill_operations_total;
            g "threads_running", "Queries currently executing.", s.threads_running;
            g "up", "Always 1 when the metrics endpoint is serving.", 1u64;
            g "uptime_seconds", "Server uptime in seconds.", s.uptime_seconds;
            c "wal_bytes_written_total", "WAL bytes written.", w.wal_bytes_written;
            g "wal_checkpoint_age_bytes", "Uncheckpointed WAL bytes.", w.checkpoint_age_bytes;
            g "wal_checkpoint_age_seconds", "Age of the oldest uncheckpointed WAL data.", w.checkpoint_age_ms as f64 / 1e3;
            g "wal_checkpoint_threshold_bytes", "WAL size that triggers an automatic checkpoint.", w.checkpoint_threshold_bytes;
            c "wal_checkpoints_total", "Completed checkpoints.", w.checkpoints;
            c "wal_commits_total", "Committed transactions.", w.commits;
            c "wal_delta_frames_total", "WAL delta frames written.", w.wal_delta_frames;
            c "wal_fpi_frames_total", "WAL full-page-image frames written.", w.wal_fpi_frames;
            c "wal_group_batches_total", "Group-commit batches flushed.", w.group_batches;
            g "wal_halted", "1 when the WAL/store is halted after an uncertain sync outcome.", u64::from(w.halted);
            g "wal_last_sync_seconds", "Duration of the most recent WAL sync.", w.last_sync_us as f64 / 1e6;
            g "wal_pending_commits", "Commits waiting in the group-commit queue.", w.pending_commits;
            g "wal_size_bytes", "Current WAL file length.", w.wal_len;
            c "wal_sync_calls_total", "WAL sync_data() calls.", w.sync_calls;
            c "wal_sync_duration_seconds_total", "Cumulative WAL sync duration.", w.total_sync_us as f64 / 1e6;
        }

        out
    }

    /// Produces sorted `SHOW GLOBAL STATUS` `(Variable_name, Value)` pairs per the Block O
    /// Section 4.2 catalog. Takes a single lock-free counter snapshot and reads storage telemetry
    /// exclusively through lock-free / non-`L2` getters; in-memory mode emits `0` for
    /// pager/WAL/recovery rows.
    pub fn global_status_rows(&self, catalog: &SharedCatalog) -> Vec<(&'static str, String)> {
        let snap = self.counter_snapshot();
        let pager = catalog.pager_metrics().unwrap_or_default();
        let wal = catalog.wal_metrics().unwrap_or_default();
        let recovery = catalog.recovery_metrics().unwrap_or_default();
        let rep = catalog.replication_metrics_snapshot();
        let mvcc = catalog.mvcc_store_metrics();
        let locks = catalog.lock_metrics();

        let mut rows: Vec<(&'static str, String)> = Vec::with_capacity(48);
        let mut push = |name: &'static str, val: u64| rows.push((name, val.to_string()));

        push("Aborted_clients", snap.aborted_clients_total);
        push("Aborted_connects", snap.total_aborted_connects());
        push("Bytes_received", snap.bytes_received_total);
        push("Bytes_sent", snap.bytes_sent_total);
        for kind in StatementKind::ALL {
            if kind != StatementKind::Other {
                push(kind.status_name(), snap.com(kind));
            }
        }
        push("Com_stmt_execute", snap.simple(SimpleCommand::StmtExecute));
        push("Com_stmt_prepare", snap.simple(SimpleCommand::StmtPrepare));
        push("Connections", snap.connections_total);
        push(
            "Created_tmp_disk_tables",
            snap.created_tmp_disk_tables_total,
        );
        push("Innodb_buffer_pool_pages_data", pager.cached_pages);
        push("Innodb_buffer_pool_pages_dirty", pager.dirty_pages);
        push(
            "Innodb_buffer_pool_pages_free",
            pager.max_cached_pages.saturating_sub(pager.cached_pages),
        );
        push("Innodb_buffer_pool_pages_total", pager.max_cached_pages);
        push(
            "Innodb_buffer_pool_read_requests",
            pager.cache_hits.saturating_add(pager.cache_misses),
        );
        push("Innodb_buffer_pool_reads", pager.disk_reads);
        push("Innodb_row_lock_current_waits", locks.active_waiters as u64);
        push("Innodb_row_lock_time", locks.total_lock_wait_us / 1000);
        push("Innodb_row_lock_waits", locks.total_lock_waits);
        push("Max_used_connections", snap.max_used_connections);
        push("Plan_cache_hits", snap.plan_cache_hits_total);
        push("Prepared_stmt_count", snap.prepared_stmt_count as u64);
        push("Plan_cache_misses", snap.plan_cache_misses_total);
        push("Queries", snap.queries_total);
        push("Questions", snap.questions_total);
        push(
            "Rustsql_mvcc_active_snapshots",
            mvcc.active_snapshots as u64,
        );
        push("Rustsql_mvcc_undo_bytes", mvcc.retained_undo_bytes as u64);
        push("Rustsql_pager_evictions", pager.evictions);
        push("Rustsql_recovery_duration_ms", recovery.duration_us / 1000);
        push("Rustsql_replication_applied_lsn", rep.applied_lsn);
        push(
            "Rustsql_replication_bytes_received",
            rep.bytes_received_total,
        );
        push("Rustsql_replication_bytes_sent", rep.bytes_sent_total);
        push("Rustsql_replication_connected", u64::from(rep.connected));
        push(
            "Rustsql_replication_connected_replicas",
            rep.connected_replicas,
        );
        push("Rustsql_replication_is_replica", u64::from(rep.is_replica));
        push("Rustsql_replication_lag_lsn", rep.lag_lsn);
        push("Rustsql_replication_lag_ms", rep.lag_us / 1000);
        push("Rustsql_replication_received_lsn", rep.received_lsn);
        push("Rustsql_replication_reconnects", rep.reconnects_total);
        push("Rustsql_wal_checkpoint_age_bytes", wal.checkpoint_age_bytes);
        push("Rustsql_wal_checkpoint_age_ms", wal.checkpoint_age_ms);
        push("Rustsql_wal_checkpoints", wal.checkpoints);
        push("Rustsql_wal_size_bytes", wal.wal_len);
        push("Slow_queries", snap.slow_queries_total);
        push("Sort_merge_passes", snap.sort_merge_passes_total);
        push("Threads_connected", snap.active_connections);
        push("Threads_running", snap.threads_running);
        push("Uptime", snap.uptime_seconds as u64);

        rows.sort_unstable_by(|a, b| a.0.cmp(b.0));
        rows
    }
}

/// Copy of all lock-free registry counters at one instant.
#[derive(Debug, Clone, Copy)]
pub struct RegistryCounterSnapshot {
    pub uptime_seconds: f64,
    pub connections_total: u64,
    pub active_connections: u64,
    pub max_used_connections: u64,
    pub rejected_connections_limit: u64,
    pub auth_failures_total: u64,
    pub aborted_connects_total: u64,
    pub aborted_clients_total: u64,
    pub threads_running: u64,
    pub bytes_received_total: u64,
    pub bytes_sent_total: u64,
    pub questions_total: u64,
    pub queries_total: u64,
    pub errors_total: u64,
    pub slow_queries_total: u64,
    pub com_stmt: [u64; StatementKind::COUNT],
    pub com_simple: [u64; SimpleCommand::COUNT],
    pub latency: LatencyHistogramSnapshot,
    pub slow_log_write_errors: u64,
    pub digest_overflow_total: u64,
    pub digest_entries: usize,
    pub plan_cache_hits_total: u64,
    pub plan_cache_misses_total: u64,
    pub spill_bytes_total: u64,
    pub spill_operations_total: u64,
    pub created_tmp_disk_tables_total: u64,
    pub sort_merge_passes_total: u64,
    pub prepared_stmt_count: usize,
}

impl RegistryCounterSnapshot {
    pub const fn com(&self, kind: StatementKind) -> u64 {
        self.com_stmt[kind.index()]
    }

    pub const fn simple(&self, cmd: SimpleCommand) -> u64 {
        self.com_simple[cmd.index()]
    }

    /// Total `Aborted_connects` = auth failures + connection-limit rejections + handshake aborts.
    pub const fn total_aborted_connects(&self) -> u64 {
        self.auth_failures_total
            .saturating_add(self.rejected_connections_limit)
            .saturating_add(self.aborted_connects_total)
    }
}

fn lock_ignore_poison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Formats one `\n`-terminated JSONL slow-query record using the normalized `digest_text`
/// (zero PII / literal / secret leakage).
fn format_slow_log_line(
    ev: &QueryEvent<'_>,
    digest_bytes: &[u8; 16],
    digest_text: &str,
    now_us: i64,
) -> String {
    let duration_ms = ev.duration_us as f64 / 1_000.0;
    let lock_wait_ms = ev.lock_wait_us as f64 / 1_000.0;
    let (y, mo, d, h, mi, s, micros) = datetime_to_ymdhms_us(now_us);

    let sql_text: Cow<'_, str> = if digest_text.len() <= MAX_SLOW_SQL_BYTES {
        Cow::Borrowed(digest_text)
    } else {
        let mut owned = digest_text.to_owned();
        truncate_in_place(&mut owned, MAX_SLOW_SQL_BYTES);
        Cow::Owned(owned)
    };

    let mut line = String::with_capacity(256 + sql_text.len());
    let _ = write!(
        line,
        "{{\"ts\":\"{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{micros:06}Z\",\"conn_id\":{},\"user\":",
        ev.conn_id
    );
    write_json_escaped_str(&mut line, ev.user);
    line.push_str(",\"db\":");
    match ev.schema {
        Some(db) => write_json_escaped_str(&mut line, db),
        None => line.push_str("null"),
    }
    line.push_str(",\"command\":");
    write_json_escaped_str(&mut line, ev.command);
    let _ = write!(
        line,
        ",\"duration_ms\":{duration_ms:.3},\"lock_wait_ms\":{lock_wait_ms:.3},\"rows_sent\":{},\"rows_affected\":{},\"errno\":{},\"digest\":\"",
        ev.rows_sent, ev.rows_affected, ev.errno
    );
    for b in digest_bytes {
        let _ = write!(line, "{b:02x}");
    }
    line.push_str("\",\"sql\":");
    write_json_escaped_str(&mut line, &sql_text);
    line.push_str("}\n");
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_event<'a>(sql: &'a str) -> QueryEvent<'a> {
        QueryEvent {
            kind: StatementKind::Select,
            command: "Query",
            sql,
            no_backslash_escapes: false,
            schema: Some("db"),
            duration_us: 10,
            lock_wait_us: 0,
            rows_sent: 1,
            rows_affected: 0,
            errno: 0,
            conn_id: 1,
            user: "root@localhost",
            threshold_us: DEFAULT_LONG_QUERY_TIME_US,
        }
    }

    #[test]
    fn histogram_cumulative_monotonic() {
        let h = LatencyHistogram::new();
        h.observe_us(50);
        h.observe_us(100);
        h.observe_us(300);
        h.observe_us(70_000_000);
        let s = h.snapshot();
        for i in 1..14 {
            assert!(s.cumulative[i] >= s.cumulative[i - 1]);
        }
        assert_eq!(s.count, 4);
        assert_eq!(s.cumulative[13], 3);
        assert!(s.count >= s.cumulative[13]);
    }

    #[test]
    fn classify_fast_and_edge_cases() {
        assert_eq!(classify_sql_statement("SELECT 1"), StatementKind::Select);
        assert_eq!(
            classify_sql_statement("  -- hi\n insert into t values (1)"),
            StatementKind::Insert
        );
        assert_eq!(
            classify_sql_statement("/* x */ UPDATE t SET a=1"),
            StatementKind::Update
        );
        assert_eq!(
            classify_sql_statement("start transaction"),
            StatementKind::TxBegin
        );
        assert_eq!(
            classify_sql_statement("GRANT SELECT ON t TO u"),
            StatementKind::Admin
        );
        assert_eq!(classify_sql_statement("USE mydb"), StatementKind::Admin);
        // H10: executable comments unwrapped, parenthesized SELECTs classified, prefix identifiers rejected.
        assert_eq!(
            classify_sql_statement("/*!80000 SELECT 1 */"),
            StatementKind::Select
        );
        assert_eq!(
            classify_sql_statement("/*! SELECT 1 */"),
            StatementKind::Select
        );
        assert_eq!(
            classify_sql_statement("/*!99999 INSERT INTO t VALUES (1) */ SELECT 1"),
            StatementKind::Select
        );
        assert_eq!(
            classify_sql_statement("(SELECT 1) UNION (SELECT 2)"),
            StatementKind::Select
        );
        assert_eq!(classify_sql_statement("SELECT_1"), StatementKind::Other);
    }

    #[test]
    fn digest_normalizes_literals_in_lists_and_edge_cases() {
        let (d1, t1) = normalize_sql_digest(
            "SELECT * FROM users WHERE email = 'alice@example.com' AND id IN (1, 2, 3)",
        );
        let (d2, t2) = normalize_sql_digest(
            "select * from users where email = 'bob@example.com' and id in (-9, +8)",
        );
        assert_eq!(d1, d2);
        assert_eq!(t1, t2);
        assert!(!t1.contains("alice@example.com"));
        assert!(!t1.contains('1'));
        assert!(t1.contains("SELECT"));
        assert!(t1.contains("IN ( ...? )"));

        // Invalid IN() / IN(,) must NOT mis-collapse.
        let (_, empty_in) = normalize_sql_digest("SELECT 1 WHERE id IN ()");
        assert!(empty_in.contains("IN ( )"), "got: {empty_in}");
        let (_, comma_in) = normalize_sql_digest("SELECT 1 WHERE id IN (,)");
        assert!(comma_in.contains("IN ( , )"), "got: {comma_in}");

        // Hex, bit, and scientific-notation literals normalize completely to `?`.
        let (_, sci) =
            normalize_sql_digest("SELECT 1e10, 1.5E-3, 0Xdeadbeef, 0b1010, b'0101', X'abcd'");
        assert_eq!(sci, "SELECT ? , ? , ? , ? , ? , ?");

        // Embedded backticks inside QuotedIdent are re-escaped.
        let (_, qid) = normalize_sql_digest("SELECT `a``b` FROM `t``1`");
        assert_eq!(qid, "SELECT `a``b` FROM `t``1`");

        // Pass 2 VALUES ; must not emit a duplicate semicolon.
        let (_, vals_semi) = normalize_sql_digest("INSERT INTO t VALUES ; SELECT 1");
        assert_eq!(vals_semi, "INSERT INTO t VALUES ; SELECT ?");
    }

    #[test]
    fn digest_redacts_passwords_including_no_backslash_escapes() {
        let (_, text) = normalize_sql_digest("CREATE USER 'alice' IDENTIFIED BY 'SuperSecret!'");
        assert!(!text.contains("SuperSecret"));
        assert!(!text.contains("alice"));

        let nbe_sql = r"CREATE USER 'a\' IDENTIFIED BY 'RealSecret123' /* ' */";
        let (_, nbe_text) = normalize_sql_digest_with_mode(nbe_sql, true);
        assert!(!nbe_text.contains("RealSecret123"), "leaked: {nbe_text}");

        let (_, hex_upper) = normalize_sql_digest("CREATE USER 'u' IDENTIFIED BY 0X736563726574");
        assert!(!hex_upper.contains("736563726574"), "leaked: {hex_upper}");
    }

    #[test]
    fn digest_values_collapse() {
        let (d1, _) = normalize_sql_digest("INSERT INTO t VALUES (1, 2), (3, 4), (5, 6)");
        let (d2, _) = normalize_sql_digest("INSERT INTO t VALUES (9, 9)");
        assert_eq!(d1, d2);
    }

    #[test]
    fn slow_log_contains_zero_pii_and_valid_json() {
        let ev = mk_event("INSERT INTO users VALUES (1, 'SSN-000-00-0000')");
        let (digest_bytes, digest_text) = normalize_sql_digest_parts(ev.sql, false);
        let line = format_slow_log_line(&ev, &digest_bytes, &digest_text, 1_700_000_000_000_000);
        assert!(line.ends_with('\n'));
        assert!(!line.contains("SSN-000-00-0000"), "PII leaked: {line}");
        assert!(line.contains("\"sql\":\"INSERT INTO users VALUES ( ? , ? )\""));
        crate::json::parse_json(line.trim_end(), None).expect("valid JSONL line");
    }

    #[test]
    fn truncate_in_place_char_boundary() {
        let mut s = "abéxy".to_owned();
        truncate_in_place(&mut s, 3);
        assert_eq!(s, "ab...");
    }

    #[test]
    fn digest_table_bounded_and_lock_free_count() {
        let reg = ObservabilityRegistry::new_default();
        for i in 0..1200u32 {
            let sql = format!("SELECT * FROM table_{i} WHERE id = 1");
            reg.record_query(&mk_event(&sql));
        }
        assert!(reg.digest_entry_count() <= MAX_DIGEST_ENTRIES + 1);
        assert_eq!(
            reg.counter_snapshot().digest_entries,
            reg.digest_entry_count()
        );
        assert!(reg.digest_overflow_total() >= 176);
    }

    #[test]
    fn histogram_snapshot_plus_inf_equals_count() {
        let h = LatencyHistogram::new();
        for us in [1, 100, 101, 60_000_000, 61_000_000] {
            h.observe_us(us);
        }
        let s = h.snapshot();
        assert_eq!(s.count, 5);
    }

    #[test]
    fn prometheus_families_strictly_alphabetical() {
        let cat = SharedCatalog::new();
        let reg = ObservabilityRegistry::new_default();
        let text = reg.render_prometheus(&cat, false);

        let mut prev_name: Option<&str> = None;
        let mut last_help: Option<&str> = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                last_help = rest.split_whitespace().next();
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let name = rest.split_whitespace().next().expect("metric family name");
                assert_eq!(last_help, Some(name), "HELP/TYPE mismatch for {name}");
                if let Some(prev) = prev_name {
                    assert!(
                        prev < name,
                        "Prometheus metric families out of alphabetical order: {prev} >= {name}"
                    );
                }
                prev_name = Some(name);
            }
        }
        assert!(prev_name.is_some(), "expected non-empty Prometheus output");
    }

    #[test]
    fn slow_log_sink_recovers_after_transient_rotation_failure() {
        let dir = std::env::temp_dir().join(format!(
            "rustsql_slowlog_recover_{}_{}",
            std::process::id(),
            current_utc_datetime_us_precise()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("slow.jsonl");
        let blocker = dir.join("slow.jsonl.1");
        std::fs::create_dir_all(&blocker).unwrap();

        let mut sink = SlowLogSink::open(path.clone(), 1024).unwrap();
        let big_line = format!("{{\"sql\":\"{}\"}}\n", "a".repeat(600));
        sink.write_record(&big_line).unwrap();
        // Second write triggers rotation, which fails because `.1` is a directory.
        assert!(sink.write_record(&big_line).is_err());
        // Remove the blocker directory -> subsequent write recovers and rotates cleanly!
        std::fs::remove_dir(&blocker).unwrap();
        sink.write_record(&big_line).unwrap();
        assert!(blocker.is_file(), "backup .1 created after recovery");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
