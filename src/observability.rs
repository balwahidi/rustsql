//! Block O: core observability engine — lock-free counters, latency histogram, bounded statement
//! digest table, and JSONL slow-query log sink. Zero external dependencies, zero secrets/literal
//! leakage, and strictly leaf-level locks (`L5a` digests, `L5b` slow log) that never call back
//! into catalog/storage/lock subsystems.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use sha2::{Digest, Sha256};

use crate::catalog::SharedCatalog;
use crate::lexer::{Lexer, TokenKind};
use crate::types::{current_utc_datetime_us_precise, datetime_to_ymdhms_us};

/// Fixed Prometheus query-latency histogram bucket upper bounds in microseconds (14 buckets + `+Inf`).
/// Covers sub-millisecond OLTP (100 µs) through slow analytical queries (60 s).
pub const QUERY_LATENCY_BUCKETS_US: [u64; 14] = [
    100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 1_000_000,
    5_000_000, 60_000_000,
];

pub const DEFAULT_LONG_QUERY_TIME_MS: u64 = 1_000;
pub const MAX_DIGEST_ENTRIES: usize = 1_024;
pub const MAX_DIGEST_TEXT_BYTES: usize = 1_024;
pub const MAX_SLOW_SQL_BYTES: usize = 2_048;
pub const DEFAULT_MAX_SLOW_LOG_BYTES: u64 = 64 * 1024 * 1024;
/// Hard bound on rows materialized for `performance_schema.data_locks` / `data_lock_waits`.
pub const MAX_PS_LOCK_ROWS: usize = 1_024;

const OVERFLOW_DIGEST: &str = "00000000000000000000000000000000";
const OVERFLOW_DIGEST_TEXT: &str = "<OVERFLOW>";

/// Coarse statement classification for `Com_*` / `com_*` counters and digest partitioning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementKind {
    Select,
    Insert,
    Update,
    Delete,
    Ddl,
    TxBegin,
    TxCommit,
    TxRollback,
    Show,
    Set,
    Explain,
    Admin,
    Other,
}

impl StatementKind {
    pub fn as_str(&self) -> &'static str {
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
}

/// Fast O(keyword) statement classifier: skips leading whitespace and SQL comments, then matches
/// only the first keyword. Zero heap allocation, no full parse.
pub fn classify_sql_statement(sql: &str) -> StatementKind {
    let bytes = sql.as_bytes();
    let mut pos = 0usize;
    // Skip leading whitespace and `--`, `#`, `/* ... */` comments.
    loop {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos + 1 < bytes.len() && bytes[pos] == b'-' && bytes[pos + 1] == b'-' {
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
    while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
        pos += 1;
    }
    let word = &sql[start..pos];
    if word.eq_ignore_ascii_case("select")
        || word.eq_ignore_ascii_case("with")
        || word.eq_ignore_ascii_case("table")
    {
        StatementKind::Select
    } else if word.eq_ignore_ascii_case("insert") || word.eq_ignore_ascii_case("replace") {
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
    } else if word.eq_ignore_ascii_case("begin") || word.eq_ignore_ascii_case("start") {
        StatementKind::TxBegin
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
    {
        StatementKind::Admin
    } else {
        StatementKind::Other
    }
}

/// Lock-free non-cumulative latency histogram over [`QUERY_LATENCY_BUCKETS_US`].
#[derive(Debug)]
pub struct LatencyHistogram {
    buckets: [AtomicU64; 14],
    overflow: AtomicU64,
    sum_us: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl LatencyHistogram {
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            overflow: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
        }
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
        let mut raw = [0u64; 14];
        for (i, b) in self.buckets.iter().enumerate() {
            raw[i] = b.load(Relaxed);
        }
        let overflow = self.overflow.load(Relaxed);
        let mut cumulative = [0u64; 14];
        let mut acc = 0u64;
        for (i, &v) in raw.iter().enumerate() {
            acc = acc.saturating_add(v);
            cumulative[i] = acc;
        }
        let count = acc.saturating_add(overflow);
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
    /// Raw SQL text (sanitized internally before persisting). For prepared statements this MUST
    /// be the `?`-placeholder template, never inlined parameter values.
    pub sql: &'a str,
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
    /// Effective slow-query threshold in milliseconds (session override or server default).
    pub threshold_ms: u64,
}

fn json_escape_into(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// Formats a UTC microsecond epoch as RFC 3339 `YYYY-MM-DDTHH:MM:SS.ffffffZ`.
fn format_utc_iso8601(us: i64) -> String {
    let (y, mo, d, h, mi, s, micros) = datetime_to_ymdhms_us(us);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{micros:06}Z")
}

/// Truncates `s` to at most `max_bytes` on a UTF-8 char boundary, appending `...` when truncated.
fn truncate_on_char_boundary(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&s[..end]);
    out.push_str("...");
    out
}

/// JSONL slow-query log sink with single-backup size rotation. Runtime I/O errors are non-fatal:
/// the caller increments `slow_log_write_errors` and query execution is never affected.
pub struct SlowLogSink {
    path: PathBuf,
    /// `None` only transiently during rotation (handle must close before rename on Windows).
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
    /// Opens (or creates) the slow log file in append mode. Startup failures are fatal to
    /// server startup (operator misconfiguration must surface immediately).
    pub fn open(path: PathBuf, max_file_bytes: u64) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let written_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            file: Some(file),
            written_bytes,
            max_file_bytes: max_file_bytes.max(1_024),
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        if let Some(mut f) = self.file.take() {
            f.flush()?;
            drop(f); // close BEFORE renaming (required on Windows)
        }
        // Backup path is `<path>.1` on the FULL filename (not extension-replaced).
        let mut backup_os = self.path.clone().into_os_string();
        backup_os.push(".1");
        let backup = PathBuf::from(backup_os);
        let _ = std::fs::remove_file(&backup);
        std::fs::rename(&self.path, &backup)?;
        self.file = Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?,
        );
        self.written_bytes = 0;
        Ok(())
    }

    /// Appends one JSONL record, rotating the file first when the line would exceed the size cap.
    pub fn write_record(&mut self, line: &str) -> io::Result<()> {
        let line_bytes = line.len() as u64 + 1;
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
        file.write_all(b"\n")?;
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
        self.last_seen_us = now_us;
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

/// Bounded normalized-statement statistics table (leaf lock `L5a` — never calls out while held).
#[derive(Debug, Default)]
struct DigestTable {
    entries: HashMap<(Option<String>, String), DigestEntry>,
    overflow: Option<DigestEntry>,
}

impl DigestTable {
    /// Records one execution. Returns `true` when the digest overflowed into `<OVERFLOW>`.
    fn record(&mut self, ev: &QueryEvent<'_>, digest: &str, text: &str, now_us: i64) -> bool {
        let key = (ev.schema.map(str::to_owned), digest.to_owned());
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.record(ev, now_us);
            return false;
        }
        if self.entries.len() < MAX_DIGEST_ENTRIES {
            let mut entry = DigestEntry::new(text.to_owned(), now_us);
            entry.record(ev, now_us);
            self.entries.insert(key, entry);
            return false;
        }
        let overflow = self
            .overflow
            .get_or_insert_with(|| DigestEntry::new(OVERFLOW_DIGEST_TEXT.to_owned(), now_us));
        overflow.record(ev, now_us);
        true
    }

    fn snapshot(&self) -> Vec<DigestSnapshot> {
        let mut out: Vec<DigestSnapshot> = Vec::with_capacity(self.entries.len() + 1);
        for ((schema, digest), e) in &self.entries {
            out.push(DigestSnapshot {
                schema: schema.clone(),
                digest: digest.clone(),
                digest_text: e.digest_text.clone(),
                count_star: e.count_star,
                sum_timer_us: e.sum_timer_us,
                min_timer_us: if e.count_star == 0 { 0 } else { e.min_timer_us },
                avg_timer_us: e.sum_timer_us.checked_div(e.count_star).unwrap_or(0),
                max_timer_us: e.max_timer_us,
                sum_lock_time_us: e.sum_lock_time_us,
                sum_errors: e.sum_errors,
                sum_rows_affected: e.sum_rows_affected,
                sum_rows_sent: e.sum_rows_sent,
                first_seen_us: e.first_seen_us,
                last_seen_us: e.last_seen_us,
            });
        }
        if let Some(e) = &self.overflow {
            out.push(DigestSnapshot {
                schema: None,
                digest: OVERFLOW_DIGEST.to_owned(),
                digest_text: e.digest_text.clone(),
                count_star: e.count_star,
                sum_timer_us: e.sum_timer_us,
                min_timer_us: if e.count_star == 0 { 0 } else { e.min_timer_us },
                avg_timer_us: e.sum_timer_us.checked_div(e.count_star).unwrap_or(0),
                max_timer_us: e.max_timer_us,
                sum_lock_time_us: e.sum_lock_time_us,
                sum_errors: e.sum_errors,
                sum_rows_affected: e.sum_rows_affected,
                sum_rows_sent: e.sum_rows_sent,
                first_seen_us: e.first_seen_us,
                last_seen_us: e.last_seen_us,
            });
        }
        out.sort_by(|a, b| {
            b.sum_timer_us
                .cmp(&a.sum_timer_us)
                .then_with(|| a.digest.cmp(&b.digest))
        });
        out
    }
}

/// Normalizes SQL into `(digest_hex_32, normalized_text)` where all string/number/hex literals
/// are replaced by `?`, `IN` literal lists collapse to `( ? )`, repeated `VALUES` row tuples are
/// dropped, keywords are uppercased, comments are stripped, and whitespace is collapsed.
/// `digest_hex_32` is the first 16 bytes (32 lowercase hex chars) of the SHA-256 of the full
/// normalized text. `normalized_text` is truncated on a char boundary to `MAX_DIGEST_TEXT_BYTES`.
pub fn normalize_sql_digest(sql: &str) -> (String, String) {
    let mut lexer = Lexer::new(sql, false);
    // Zero-copy token pieces: words/operators borrow from the source, literals map to the
    // static "?", and only lowercase keywords / quoted identifiers ever allocate.
    let mut tokens: Vec<Cow<'_, str>> = Vec::with_capacity(16);
    let mut lex_failed = false;
    loop {
        match lexer.next_token() {
            Ok(tok) => {
                if matches!(tok.kind, TokenKind::Eof) {
                    break;
                }
                let piece: Cow<'_, str> = match &tok.kind {
                    TokenKind::Word(w) => {
                        if crate::lexer::is_reserved_keyword(w) {
                            if w.bytes().any(|b| b.is_ascii_lowercase()) {
                                Cow::Owned(w.to_ascii_uppercase())
                            } else {
                                Cow::Borrowed(*w)
                            }
                        } else {
                            Cow::Borrowed(*w)
                        }
                    }
                    TokenKind::QuotedIdent(id) => Cow::Owned(format!("`{id}`")),
                    TokenKind::IntLit(_) | TokenKind::DecLit(_) | TokenKind::HexLit(_) => {
                        Cow::Borrowed("?")
                    }
                    TokenKind::StrLit(_) => Cow::Borrowed("?"),
                    TokenKind::LParen => Cow::Borrowed("("),
                    TokenKind::RParen => Cow::Borrowed(")"),
                    TokenKind::Comma => Cow::Borrowed(","),
                    TokenKind::Semicolon => Cow::Borrowed(";"),
                    TokenKind::Eq => Cow::Borrowed("="),
                    TokenKind::Neq => Cow::Borrowed("<>"),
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
                tokens.push(piece);
            }
            Err(_) => {
                lex_failed = true;
                break;
            }
        }
    }

    let normalized_full = if lex_failed {
        // Never fall back to raw SQL: unparseable input must not leak literals into digests.
        "<unparseable>".to_owned()
    } else {
        collapse_digest_tokens(&tokens)
    };

    let digest = {
        let mut hasher = Sha256::new();
        hasher.update(normalized_full.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();
        let mut hex = String::with_capacity(32);
        for b in &hash[..16] {
            let _ = write!(hex, "{b:02x}");
        }
        hex
    };
    let text = truncate_on_char_boundary(&normalized_full, MAX_DIGEST_TEXT_BYTES);
    (digest, text)
}

/// Joins normalized tokens with single spaces, collapsing `IN ( ? , ? )` literal lists and
/// dropping repeated `VALUES` row tuples.
fn collapse_digest_tokens(tokens: &[Cow<'_, str>]) -> String {
    // Pass 1: collapse IN-lists and VALUES row repetitions on the token stream.
    let mut out: Vec<&str> = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    let is_q = |t: &str| t == "?";
    let is_comma = |t: &str| t == ",";
    while i < tokens.len() {
        let t: &str = tokens[i].as_ref();
        if t.eq_ignore_ascii_case("IN") && tokens.get(i + 1).is_some_and(|x| x == "(") {
            // Scan the parenthesized group: collapse when it consists only of `?` and `,`.
            let mut j = i + 2;
            let mut pure = true;
            let mut depth = 1i32;
            while j < tokens.len() && depth > 0 {
                let u: &str = tokens[j].as_ref();
                if u == "(" {
                    depth += 1;
                    pure = false;
                } else if u == ")" {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                    pure = false;
                } else if !is_q(u) && !is_comma(u) {
                    pure = false;
                }
                j += 1;
            }
            if pure && depth == 0 && j < tokens.len() {
                out.push("IN");
                out.push("(");
                out.push("?");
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
                    break;
                }
                m += 1;
            }
            // Drop any subsequent `, ( ... )` tuples (pure collapse: the digest is identical
            // regardless of row count, mirroring MySQL's digest semantics).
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

/// RAII guard tracking in-flight query execution (`threads_running`), panic-safe.
#[derive(Debug)]
pub struct RunningQueryGuard {
    counter: Arc<AtomicU64>,
}

impl Drop for RunningQueryGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Relaxed);
    }
}

#[derive(Debug)]
struct ObservabilityInner {
    started_at: Instant,
    started_at_utc_us: i64,
    // Connections
    connections_total: AtomicU64,
    active_connections: AtomicU64,
    max_used_connections: AtomicU64,
    rejected_connections_limit: AtomicU64,
    auth_failures_total: AtomicU64,
    aborted_clients_total: AtomicU64,
    threads_running: Arc<AtomicU64>,
    // Wire traffic
    bytes_received_total: AtomicU64,
    bytes_sent_total: AtomicU64,
    // Queries
    questions_total: AtomicU64,
    queries_total: AtomicU64,
    errors_total: AtomicU64,
    slow_queries_total: AtomicU64,
    com_select: AtomicU64,
    com_insert: AtomicU64,
    com_update: AtomicU64,
    com_delete: AtomicU64,
    com_ddl: AtomicU64,
    com_begin: AtomicU64,
    com_commit: AtomicU64,
    com_rollback: AtomicU64,
    com_show: AtomicU64,
    com_set: AtomicU64,
    com_explain: AtomicU64,
    com_admin: AtomicU64,
    com_other: AtomicU64,
    com_stmt_prepare: AtomicU64,
    com_stmt_execute: AtomicU64,
    com_stmt_close: AtomicU64,
    com_stmt_reset: AtomicU64,
    com_ping: AtomicU64,
    com_init_db: AtomicU64,
    com_reset_connection: AtomicU64,
    query_latency: LatencyHistogram,
    // Slow log & digests
    slow_query_threshold_ms: AtomicU64,
    slow_log_enabled: AtomicBool,
    slow_log_write_errors: AtomicU64,
    slow_log_file: Mutex<Option<PathBuf>>,
    digest_overflow_total: AtomicU64,
    digests: Mutex<DigestTable>,
    slow_log: Mutex<Option<SlowLogSink>>,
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
        let (sink, threshold, path) = match slow_log {
            Some(cfg) => {
                let sink = SlowLogSink::open(cfg.path.clone(), cfg.max_file_bytes)?;
                (Some(sink), cfg.long_query_time_ms, Some(cfg.path))
            }
            None => (None, DEFAULT_LONG_QUERY_TIME_MS, None),
        };
        Ok(Self {
            inner: Arc::new(ObservabilityInner {
                started_at: Instant::now(),
                started_at_utc_us: current_utc_datetime_us_precise(),
                connections_total: AtomicU64::new(0),
                active_connections: AtomicU64::new(0),
                max_used_connections: AtomicU64::new(0),
                rejected_connections_limit: AtomicU64::new(0),
                auth_failures_total: AtomicU64::new(0),
                aborted_clients_total: AtomicU64::new(0),
                threads_running: Arc::new(AtomicU64::new(0)),
                bytes_received_total: AtomicU64::new(0),
                bytes_sent_total: AtomicU64::new(0),
                questions_total: AtomicU64::new(0),
                queries_total: AtomicU64::new(0),
                errors_total: AtomicU64::new(0),
                slow_queries_total: AtomicU64::new(0),
                com_select: AtomicU64::new(0),
                com_insert: AtomicU64::new(0),
                com_update: AtomicU64::new(0),
                com_delete: AtomicU64::new(0),
                com_ddl: AtomicU64::new(0),
                com_begin: AtomicU64::new(0),
                com_commit: AtomicU64::new(0),
                com_rollback: AtomicU64::new(0),
                com_show: AtomicU64::new(0),
                com_set: AtomicU64::new(0),
                com_explain: AtomicU64::new(0),
                com_admin: AtomicU64::new(0),
                com_other: AtomicU64::new(0),
                com_stmt_prepare: AtomicU64::new(0),
                com_stmt_execute: AtomicU64::new(0),
                com_stmt_close: AtomicU64::new(0),
                com_stmt_reset: AtomicU64::new(0),
                com_ping: AtomicU64::new(0),
                com_init_db: AtomicU64::new(0),
                com_reset_connection: AtomicU64::new(0),
                query_latency: LatencyHistogram::new(),
                slow_query_threshold_ms: AtomicU64::new(threshold),
                slow_log_enabled: AtomicBool::new(sink.is_some()),
                slow_log_write_errors: AtomicU64::new(0),
                slow_log_file: Mutex::new(path),
                digest_overflow_total: AtomicU64::new(0),
                digests: Mutex::new(DigestTable::default()),
                slow_log: Mutex::new(sink),
            }),
        })
    }

    /// Infallible registry with the slow-query log disabled (embedded sessions and unit tests).
    pub fn new_default() -> Self {
        Self::new(None).expect("slow-log-free registry construction is infallible")
    }

    pub fn uptime_seconds(&self) -> f64 {
        self.inner.started_at.elapsed().as_secs_f64()
    }

    pub fn uptime_secs_whole(&self) -> u64 {
        self.inner.started_at.elapsed().as_secs()
    }

    pub fn started_at_utc_us(&self) -> i64 {
        self.inner.started_at_utc_us
    }

    pub fn record_connection_accepted(&self) {
        self.inner.connections_total.fetch_add(1, Relaxed);
        let active = self.inner.active_connections.fetch_add(1, Relaxed) + 1;
        self.inner.max_used_connections.fetch_max(active, Relaxed);
    }

    pub fn record_connection_closed(&self, aborted: bool) {
        self.inner.active_connections.fetch_sub(1, Relaxed);
        if aborted {
            self.inner.aborted_clients_total.fetch_add(1, Relaxed);
        }
    }

    pub fn record_connection_rejected(&self) {
        self.inner.connections_total.fetch_add(1, Relaxed);
        self.inner.rejected_connections_limit.fetch_add(1, Relaxed);
    }

    pub fn record_auth_failure(&self) {
        self.inner.auth_failures_total.fetch_add(1, Relaxed);
    }

    pub fn record_bytes_in(&self, n: u64) {
        self.inner.bytes_received_total.fetch_add(n, Relaxed);
    }

    pub fn record_bytes_out(&self, n: u64) {
        self.inner.bytes_sent_total.fetch_add(n, Relaxed);
    }

    /// Increments the in-flight query counter; the returned guard decrements it on drop.
    pub fn begin_running_query(&self) -> RunningQueryGuard {
        self.inner.threads_running.fetch_add(1, Relaxed);
        RunningQueryGuard {
            counter: Arc::clone(&self.inner.threads_running),
        }
    }

    /// Non-query command counters (`queries_total` + per-command).
    pub fn record_simple_command(&self, cmd: SimpleCommand) {
        self.inner.queries_total.fetch_add(1, Relaxed);
        let counter = match cmd {
            SimpleCommand::StmtPrepare => &self.inner.com_stmt_prepare,
            SimpleCommand::StmtClose => &self.inner.com_stmt_close,
            SimpleCommand::StmtReset => &self.inner.com_stmt_reset,
            SimpleCommand::Ping => &self.inner.com_ping,
            SimpleCommand::InitDb => &self.inner.com_init_db,
            SimpleCommand::ResetConnection => &self.inner.com_reset_connection,
        };
        counter.fetch_add(1, Relaxed);
    }

    /// Increments `errors_total` for a failed non-query command (e.g. prepare failure).
    pub fn record_command_error(&self) {
        self.inner.errors_total.fetch_add(1, Relaxed);
    }

    pub fn slow_log_enabled(&self) -> bool {
        self.inner.slow_log_enabled.load(Relaxed)
    }

    pub fn long_query_time_ms(&self) -> u64 {
        self.inner.slow_query_threshold_ms.load(Relaxed)
    }

    pub fn set_long_query_time_ms(&self, ms: u64) {
        self.inner.slow_query_threshold_ms.store(ms, Relaxed);
    }

    pub fn slow_log_file_path(&self) -> Option<PathBuf> {
        lock_ignore_poison(&self.inner.slow_log_file).clone()
    }

    pub fn digest_overflow_total(&self) -> u64 {
        self.inner.digest_overflow_total.load(Relaxed)
    }

    /// Records a finished query execution: lock-free counters + histogram first, then the digest
    /// table under `L5a`, then — only when slow and enabled — the JSONL slow log under `L5b`.
    pub fn record_query(&self, ev: &QueryEvent<'_>) {
        self.inner.questions_total.fetch_add(1, Relaxed);
        self.inner.queries_total.fetch_add(1, Relaxed);
        let kind_counter = match ev.kind {
            StatementKind::Select => &self.inner.com_select,
            StatementKind::Insert => &self.inner.com_insert,
            StatementKind::Update => &self.inner.com_update,
            StatementKind::Delete => &self.inner.com_delete,
            StatementKind::Ddl => &self.inner.com_ddl,
            StatementKind::TxBegin => &self.inner.com_begin,
            StatementKind::TxCommit => &self.inner.com_commit,
            StatementKind::TxRollback => &self.inner.com_rollback,
            StatementKind::Show => &self.inner.com_show,
            StatementKind::Set => &self.inner.com_set,
            StatementKind::Explain => &self.inner.com_explain,
            StatementKind::Admin => &self.inner.com_admin,
            StatementKind::Other => &self.inner.com_other,
        };
        kind_counter.fetch_add(1, Relaxed);
        if ev.errno != 0 {
            self.inner.errors_total.fetch_add(1, Relaxed);
        }
        if ev.command == "Execute" {
            self.inner.com_stmt_execute.fetch_add(1, Relaxed);
        }
        self.inner.query_latency.observe_us(ev.duration_us);

        let slow = ev.duration_us >= ev.threshold_ms.saturating_mul(1_000);
        if slow {
            self.inner.slow_queries_total.fetch_add(1, Relaxed);
        }

        let (digest, digest_text) = normalize_sql_digest(ev.sql);
        let now_us = current_utc_datetime_us_precise();
        let overflowed = {
            let mut table = lock_ignore_poison(&self.inner.digests);
            table.record(ev, &digest, &digest_text, now_us)
        };
        if overflowed {
            self.inner.digest_overflow_total.fetch_add(1, Relaxed);
        }

        if slow && self.inner.slow_log_enabled.load(Relaxed) {
            let line = format_slow_log_line(ev, &digest, now_us);
            let write_failed = {
                let mut guard = lock_ignore_poison(&self.inner.slow_log);
                match guard.as_mut() {
                    Some(sink) => sink.write_record(&line).is_err(),
                    None => false,
                }
            };
            if write_failed {
                self.inner.slow_log_write_errors.fetch_add(1, Relaxed);
            }
        }
    }

    /// Sorted digest rows (`sum_timer_us` descending) for `events_statements_summary_by_digest`.
    pub fn snapshot_digests(&self) -> Vec<DigestSnapshot> {
        lock_ignore_poison(&self.inner.digests).snapshot()
    }

    pub fn digest_entry_count(&self) -> usize {
        let table = lock_ignore_poison(&self.inner.digests);
        table.entries.len() + usize::from(table.overflow.is_some())
    }

    pub fn reset_digests(&self) {
        let mut table = lock_ignore_poison(&self.inner.digests);
        table.entries.clear();
        table.overflow = None;
    }

    /// Point-in-time copy of every lock-free counter (for `SHOW STATUS` and Prometheus).
    pub fn counter_snapshot(&self) -> RegistryCounterSnapshot {
        let i = &*self.inner;
        RegistryCounterSnapshot {
            uptime_seconds: self.uptime_seconds(),
            connections_total: i.connections_total.load(Relaxed),
            active_connections: i.active_connections.load(Relaxed),
            max_used_connections: i.max_used_connections.load(Relaxed),
            rejected_connections_limit: i.rejected_connections_limit.load(Relaxed),
            auth_failures_total: i.auth_failures_total.load(Relaxed),
            aborted_clients_total: i.aborted_clients_total.load(Relaxed),
            threads_running: i.threads_running.load(Relaxed),
            bytes_received_total: i.bytes_received_total.load(Relaxed),
            bytes_sent_total: i.bytes_sent_total.load(Relaxed),
            questions_total: i.questions_total.load(Relaxed),
            queries_total: i.queries_total.load(Relaxed),
            errors_total: i.errors_total.load(Relaxed),
            slow_queries_total: i.slow_queries_total.load(Relaxed),
            com_select: i.com_select.load(Relaxed),
            com_insert: i.com_insert.load(Relaxed),
            com_update: i.com_update.load(Relaxed),
            com_delete: i.com_delete.load(Relaxed),
            com_ddl: i.com_ddl.load(Relaxed),
            com_begin: i.com_begin.load(Relaxed),
            com_commit: i.com_commit.load(Relaxed),
            com_rollback: i.com_rollback.load(Relaxed),
            com_show: i.com_show.load(Relaxed),
            com_set: i.com_set.load(Relaxed),
            com_explain: i.com_explain.load(Relaxed),
            com_admin: i.com_admin.load(Relaxed),
            com_other: i.com_other.load(Relaxed),
            com_stmt_prepare: i.com_stmt_prepare.load(Relaxed),
            com_stmt_execute: i.com_stmt_execute.load(Relaxed),
            com_stmt_close: i.com_stmt_close.load(Relaxed),
            com_stmt_reset: i.com_stmt_reset.load(Relaxed),
            com_ping: i.com_ping.load(Relaxed),
            com_init_db: i.com_init_db.load(Relaxed),
            com_reset_connection: i.com_reset_connection.load(Relaxed),
            latency: self.inner.query_latency.snapshot(),
            slow_log_write_errors: i.slow_log_write_errors.load(Relaxed),
            digest_overflow_total: i.digest_overflow_total.load(Relaxed),
            digest_entries: self.digest_entry_count(),
        }
    }

    /// Renders the full Prometheus 0.0.4 text exposition (`# HELP`/`# TYPE` for every metric,
    /// families sorted alphabetically by name). Reads storage telemetry exclusively through
    /// lock-free / non-`L2` getters so scrapes never block behind catalog locks.
    pub fn render_prometheus(&self, catalog: &SharedCatalog, shutting_down: bool) -> String {
        let snap = self.counter_snapshot();
        let pager = catalog.pager_metrics().unwrap_or_default();
        let wal = catalog.wal_metrics().unwrap_or_default();
        let recovery = catalog.recovery_metrics().unwrap_or_default();
        let mvcc = catalog.mvcc_store_metrics();
        let locks = catalog.lock_metrics();
        let halted = catalog.is_halted();

        // (name, type, help, sample lines) — sorted alphabetically before emission.
        let mut families: Vec<(&str, &str, &str, String)> = Vec::with_capacity(64);
        fn push_c(
            families: &mut Vec<(&'static str, &'static str, &'static str, String)>,
            name: &'static str,
            help: &'static str,
            val: String,
        ) {
            families.push((name, "counter", help, format!("{name} {val}\n")));
        }
        fn push_g(
            families: &mut Vec<(&'static str, &'static str, &'static str, String)>,
            name: &'static str,
            help: &'static str,
            val: String,
        ) {
            families.push((name, "gauge", help, format!("{name} {val}\n")));
        }

        push_c(
            &mut families,
            "rustsql_aborted_clients_total",
            "Client connections closed without a clean COM_QUIT.",
            snap.aborted_clients_total.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_auth_failures_total",
            "Failed authentication attempts.",
            snap.auth_failures_total.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_connections_active",
            "Currently open client connections.",
            snap.active_connections.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_connections_max_used",
            "High-water mark of concurrent connections since startup.",
            snap.max_used_connections.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_connections_rejected_total",
            "Connections rejected because max_connections was reached.",
            snap.rejected_connections_limit.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_connections_total",
            "Total client connections accepted since startup.",
            snap.connections_total.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_digest_overflow_total",
            "Statements aggregated into the digest <OVERFLOW> bucket.",
            snap.digest_overflow_total.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_digest_table_entries",
            "Current number of statement digest entries (bounded).",
            snap.digest_entries.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_lock_deadlocks_total",
            "Deadlocks detected by the wait-for graph detector.",
            locks.deadlocks_detected.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_lock_timeouts_total",
            "Row lock wait timeouts.",
            locks.lock_wait_timeouts.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_lock_wait_duration_seconds_total",
            "Cumulative time transactions spent waiting for row locks.",
            (locks.total_lock_wait_us as f64 / 1e6).to_string(),
        );
        push_c(
            &mut families,
            "rustsql_lock_waits_total",
            "Lock acquisitions that had to wait.",
            locks.total_lock_waits.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_locks_active",
            "Currently granted row locks.",
            locks.active_locks.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_locks_waiting",
            "Transactions currently waiting for a row lock.",
            locks.active_waiters.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_mvcc_active_snapshots",
            "Open MVCC read snapshots.",
            mvcc.active_snapshots.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_mvcc_retained_chains",
            "Rows with retained undo versions.",
            mvcc.retained_chains.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_mvcc_retained_undo_bytes",
            "Bytes of retained undo history.",
            mvcc.retained_undo_bytes.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_mvcc_retained_undo_entries",
            "Retained undo entries.",
            mvcc.retained_undo_entries.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_mvcc_staged_commits",
            "Commits staged but not yet visible.",
            mvcc.staged_commits.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_mvcc_undo_budget_bytes",
            "Configured undo retention budget.",
            crate::storage::mvcc::DEFAULT_MAX_UNDO_BYTES.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_network_bytes_received_total",
            "Wire bytes received from clients.",
            snap.bytes_received_total.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_network_bytes_sent_total",
            "Wire bytes sent to clients.",
            snap.bytes_sent_total.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_pager_cache_hits_total",
            "Pager cache hits.",
            pager.cache_hits.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_pager_cache_misses_total",
            "Pager cache misses.",
            pager.cache_misses.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_pager_cached_pages",
            "Pages currently held in the pager cache.",
            pager.cached_pages.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_pager_capacity_pages",
            "Pager cache capacity in pages.",
            pager.max_cached_pages.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_pager_dirty_evictions_total",
            "Evictions that required a disk write.",
            pager.dirty_evictions.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_pager_dirty_pages",
            "Dirty pages in the pager cache.",
            pager.dirty_pages.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_pager_disk_reads_total",
            "Physical page reads.",
            pager.disk_reads.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_pager_disk_writes_total",
            "Physical page writes.",
            pager.disk_writes.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_pager_evictions_total",
            "Pager cache evictions.",
            pager.evictions.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_pager_memory_bytes",
            "Estimated pager cache memory footprint.",
            pager.estimated_memory_bytes.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_pager_total_pages",
            "Total pages in the database file.",
            pager.total_pages.to_string(),
        );
        {
            let mut body = String::new();
            let kinds: [(&str, u64); 13] = [
                ("admin", snap.com_admin),
                ("begin", snap.com_begin),
                ("commit", snap.com_commit),
                ("ddl", snap.com_ddl),
                ("delete", snap.com_delete),
                ("explain", snap.com_explain),
                ("insert", snap.com_insert),
                ("other", snap.com_other),
                ("rollback", snap.com_rollback),
                ("select", snap.com_select),
                ("set", snap.com_set),
                ("show", snap.com_show),
                ("update", snap.com_update),
            ];
            for (label, val) in kinds {
                let _ = writeln!(body, "rustsql_queries_total{{command=\"{label}\"}} {val}");
            }
            families.push((
                "rustsql_queries_total",
                "counter",
                "Executed SQL statements classified by kind.",
                body,
            ));
        }
        {
            let mut body = String::new();
            for (i, &bound_us) in QUERY_LATENCY_BUCKETS_US.iter().enumerate() {
                let secs = bound_us as f64 / 1e6;
                let _ = writeln!(
                    body,
                    "rustsql_query_duration_seconds_bucket{{le=\"{secs}\"}} {}",
                    snap.latency.cumulative[i]
                );
            }
            let _ = writeln!(
                body,
                "rustsql_query_duration_seconds_bucket{{le=\"+Inf\"}} {}",
                snap.latency.count
            );
            let _ = writeln!(
                body,
                "rustsql_query_duration_seconds_sum {}",
                snap.latency.sum_us as f64 / 1e6
            );
            let _ = writeln!(
                body,
                "rustsql_query_duration_seconds_count {}",
                snap.latency.count
            );
            families.push((
                "rustsql_query_duration_seconds",
                "histogram",
                "Query execution latency distribution.",
                body,
            ));
        }
        push_c(
            &mut families,
            "rustsql_query_errors_total",
            "Statements that terminated with an error.",
            snap.errors_total.to_string(),
        );
        {
            let mut body = String::new();
            let ops: [(&str, u64); 4] = [
                ("close", snap.com_stmt_close),
                ("execute", snap.com_stmt_execute),
                ("prepare", snap.com_stmt_prepare),
                ("reset", snap.com_stmt_reset),
            ];
            for (label, val) in ops {
                let _ = writeln!(
                    body,
                    "rustsql_prepared_commands_total{{op=\"{label}\"}} {val}"
                );
            }
            families.push((
                "rustsql_prepared_commands_total",
                "counter",
                "Prepared-statement protocol commands.",
                body,
            ));
        }
        push_g(
            &mut families,
            "rustsql_ready",
            "1 when the server is ready to serve traffic (not halted, not shutting down).",
            u64::from(!halted && !shutting_down).to_string(),
        );
        push_g(
            &mut families,
            "rustsql_recovery_discarded_uncommitted_txs",
            "Transactions discarded during crash recovery.",
            recovery.discarded_uncommitted_txs.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_recovery_duration_seconds",
            "Duration of the last crash recovery pass.",
            (recovery.duration_us as f64 / 1e6).to_string(),
        );
        push_g(
            &mut families,
            "rustsql_recovery_replayed_pages",
            "Pages replayed during crash recovery.",
            recovery.replayed_pages.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_recovery_replayed_txs",
            "Transactions replayed during crash recovery.",
            recovery.replayed_txs.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_recovery_truncated_tail_bytes",
            "Truncated incomplete WAL tail bytes.",
            recovery.truncated_tail_bytes.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_slow_log_write_errors_total",
            "Slow-query log write failures (non-fatal).",
            snap.slow_log_write_errors.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_slow_queries_total",
            "Queries exceeding long_query_time.",
            snap.slow_queries_total.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_threads_running",
            "Queries currently executing.",
            snap.threads_running.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_up",
            "Always 1 when the metrics endpoint is serving.",
            1u64.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_uptime_seconds",
            "Server uptime in seconds.",
            snap.uptime_seconds.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_wal_bytes_written_total",
            "WAL bytes written.",
            wal.wal_bytes_written.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_wal_checkpoint_age_bytes",
            "Uncheckpointed WAL bytes.",
            wal.checkpoint_age_bytes.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_wal_checkpoint_age_seconds",
            "Age of the oldest uncheckpointed WAL data.",
            (wal.checkpoint_age_ms as f64 / 1e3).to_string(),
        );
        push_g(
            &mut families,
            "rustsql_wal_checkpoint_threshold_bytes",
            "WAL size that triggers an automatic checkpoint.",
            wal.checkpoint_threshold_bytes.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_wal_checkpoints_total",
            "Completed checkpoints.",
            wal.checkpoints.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_wal_commits_total",
            "Committed transactions.",
            wal.commits.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_wal_delta_frames_total",
            "WAL delta frames written.",
            wal.wal_delta_frames.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_wal_fpi_frames_total",
            "WAL full-page-image frames written.",
            wal.wal_fpi_frames.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_wal_group_batches_total",
            "Group-commit batches flushed.",
            wal.group_batches.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_wal_halted",
            "1 when the WAL/store is halted after an uncertain sync outcome.",
            u64::from(wal.halted).to_string(),
        );
        push_g(
            &mut families,
            "rustsql_wal_last_sync_seconds",
            "Duration of the most recent WAL sync.",
            (wal.last_sync_us as f64 / 1e6).to_string(),
        );
        push_g(
            &mut families,
            "rustsql_wal_pending_commits",
            "Commits waiting in the group-commit queue.",
            wal.pending_commits.to_string(),
        );
        push_g(
            &mut families,
            "rustsql_wal_size_bytes",
            "Current WAL file length.",
            wal.wal_len.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_wal_sync_calls_total",
            "WAL sync_data() calls.",
            wal.sync_calls.to_string(),
        );
        push_c(
            &mut families,
            "rustsql_wal_sync_duration_seconds_total",
            "Cumulative WAL sync duration.",
            (wal.total_sync_us as f64 / 1e6).to_string(),
        );

        families.sort_unstable_by(|a, b| a.0.cmp(b.0));
        let mut out = String::with_capacity(14_000);
        for (name, ty, help, body) in families {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} {ty}");
            out.push_str(&body);
        }
        out
    }

    /// Produces sorted `SHOW GLOBAL STATUS` `(Variable_name, Value)` pairs per the Block O
    /// Section 4.2 catalog. Reads storage telemetry exclusively through lock-free / non-`L2`
    /// getters; in-memory mode emits `0` for pager/WAL/recovery rows.
    pub fn global_status_rows(&self, catalog: &SharedCatalog) -> Vec<(&'static str, String)> {
        let snap = self.counter_snapshot();
        let pager = catalog.pager_metrics().unwrap_or_default();
        let wal = catalog.wal_metrics().unwrap_or_default();
        let recovery = catalog.recovery_metrics().unwrap_or_default();
        let mvcc = catalog.mvcc_store_metrics();
        let locks = catalog.lock_metrics();

        let mut rows: Vec<(&'static str, String)> = Vec::with_capacity(48);
        let mut push = |name: &'static str, val: u64| rows.push((name, val.to_string()));

        push("Aborted_clients", snap.aborted_clients_total);
        push(
            "Aborted_connects",
            snap.auth_failures_total
                .saturating_add(snap.rejected_connections_limit),
        );
        push("Bytes_received", snap.bytes_received_total);
        push("Bytes_sent", snap.bytes_sent_total);
        push("Com_admin", snap.com_admin);
        push("Com_begin", snap.com_begin);
        push("Com_commit", snap.com_commit);
        push("Com_ddl", snap.com_ddl);
        push("Com_delete", snap.com_delete);
        push("Com_explain", snap.com_explain);
        push("Com_insert", snap.com_insert);
        push("Com_rollback", snap.com_rollback);
        push("Com_select", snap.com_select);
        push("Com_set", snap.com_set);
        push("Com_show", snap.com_show);
        push("Com_stmt_execute", snap.com_stmt_execute);
        push("Com_stmt_prepare", snap.com_stmt_prepare);
        push("Com_update", snap.com_update);
        push("Connections", snap.connections_total);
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
        push("Queries", snap.queries_total);
        push("Questions", snap.questions_total);
        push(
            "Rustsql_mvcc_active_snapshots",
            mvcc.active_snapshots as u64,
        );
        push("Rustsql_mvcc_undo_bytes", mvcc.retained_undo_bytes as u64);
        push("Rustsql_pager_evictions", pager.evictions);
        push("Rustsql_recovery_duration_ms", recovery.duration_us / 1000);
        push("Rustsql_wal_checkpoint_age_bytes", wal.checkpoint_age_bytes);
        push("Rustsql_wal_checkpoint_age_ms", wal.checkpoint_age_ms);
        push("Rustsql_wal_checkpoints", wal.checkpoints);
        push("Rustsql_wal_size_bytes", wal.wal_len);
        push("Slow_queries", snap.slow_queries_total);
        push("Threads_connected", snap.active_connections);
        push("Threads_running", snap.threads_running);
        push("Uptime", self.uptime_secs_whole());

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
    pub aborted_clients_total: u64,
    pub threads_running: u64,
    pub bytes_received_total: u64,
    pub bytes_sent_total: u64,
    pub questions_total: u64,
    pub queries_total: u64,
    pub errors_total: u64,
    pub slow_queries_total: u64,
    pub com_select: u64,
    pub com_insert: u64,
    pub com_update: u64,
    pub com_delete: u64,
    pub com_ddl: u64,
    pub com_begin: u64,
    pub com_commit: u64,
    pub com_rollback: u64,
    pub com_show: u64,
    pub com_set: u64,
    pub com_explain: u64,
    pub com_admin: u64,
    pub com_other: u64,
    pub com_stmt_prepare: u64,
    pub com_stmt_execute: u64,
    pub com_stmt_close: u64,
    pub com_stmt_reset: u64,
    pub com_ping: u64,
    pub com_init_db: u64,
    pub com_reset_connection: u64,
    pub latency: LatencyHistogramSnapshot,
    pub slow_log_write_errors: u64,
    pub digest_overflow_total: u64,
    pub digest_entries: usize,
}

/// Non-query protocol commands tracked by `queries_total` and per-command counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimpleCommand {
    StmtPrepare,
    StmtClose,
    StmtReset,
    Ping,
    InitDb,
    ResetConnection,
}

fn lock_ignore_poison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn format_slow_log_line(ev: &QueryEvent<'_>, digest: &str, now_us: i64) -> String {
    // Sanitize first (password redaction), then truncate on a char boundary, then JSON-escape.
    let sanitized = crate::auth::sanitize_sql_for_processlist(ev.sql);
    let truncated = truncate_on_char_boundary(&sanitized, MAX_SLOW_SQL_BYTES);
    let mut sql_escaped = String::with_capacity(truncated.len() + 16);
    json_escape_into(&mut sql_escaped, &truncated);
    let mut user_escaped = String::with_capacity(ev.user.len() + 8);
    json_escape_into(&mut user_escaped, ev.user);

    let duration_ms = ev.duration_us as f64 / 1_000.0;
    let lock_wait_ms = ev.lock_wait_us as f64 / 1_000.0;
    let ts = format_utc_iso8601(now_us);

    let mut line = String::with_capacity(256 + sql_escaped.len());
    line.push_str("{\"ts\":\"");
    line.push_str(&ts);
    line.push_str("\",\"conn_id\":");
    let _ = write!(line, "{}", ev.conn_id);
    line.push_str(",\"user\":\"");
    line.push_str(&user_escaped);
    line.push_str("\",\"db\":");
    match ev.schema {
        Some(db) => {
            let mut db_escaped = String::with_capacity(db.len() + 8);
            json_escape_into(&mut db_escaped, db);
            line.push('"');
            line.push_str(&db_escaped);
            line.push('"');
        }
        None => line.push_str("null"),
    }
    line.push_str(",\"command\":\"");
    line.push_str(ev.command);
    let _ = write!(
        line,
        "\",\"duration_ms\":{duration_ms:.3},\"lock_wait_ms\":{lock_wait_ms:.3},\"rows_sent\":{},\"rows_affected\":{},\"errno\":{},\"digest\":\"{digest}\",\"sql\":\"",
        ev.rows_sent, ev.rows_affected, ev.errno
    );
    line.push_str(&sql_escaped);
    line.push_str("\"}");
    line
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn classify_fast() {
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
    }

    #[test]
    fn digest_normalizes_literals_and_in_lists() {
        let (d1, t1) = normalize_sql_digest(
            "SELECT * FROM users WHERE email = 'alice@example.com' AND id IN (1, 2, 3)",
        );
        let (d2, t2) = normalize_sql_digest(
            "select * from users where email = 'bob@example.com' and id in (9, 8)",
        );
        assert_eq!(d1, d2);
        assert_eq!(t1, t2);
        assert!(!t1.contains("alice@example.com"));
        assert!(!t1.contains('1'));
        assert!(t1.contains("SELECT"));
        assert!(t1.contains("IN ( ? )"));
    }

    #[test]
    fn digest_redacts_passwords() {
        let (_, text) = normalize_sql_digest("CREATE USER 'alice' IDENTIFIED BY 'SuperSecret!'");
        assert!(!text.contains("SuperSecret"));
        assert!(!text.contains("alice"));
    }

    #[test]
    fn digest_values_collapse() {
        let (d1, _) = normalize_sql_digest("INSERT INTO t VALUES (1, 2), (3, 4), (5, 6)");
        let (d2, _) = normalize_sql_digest("INSERT INTO t VALUES (9, 9)");
        assert_eq!(d1, d2);
    }

    #[test]
    fn json_escape_blocks_injection() {
        let mut out = String::new();
        json_escape_into(&mut out, "a\n\"b\\c\u{0001}");
        assert_eq!(out, "a\\n\\\"b\\\\c\\u0001");
    }

    #[test]
    fn truncate_char_boundary() {
        let s = "abéxy";
        let t = truncate_on_char_boundary(s, 3);
        assert!(t.starts_with("ab"));
    }

    #[test]
    fn digest_table_bounded() {
        let reg = ObservabilityRegistry::new_default();
        for i in 0..1200u32 {
            let sql = format!("SELECT * FROM table_{i} WHERE id = 1");
            let ev = QueryEvent {
                kind: StatementKind::Select,
                command: "Query",
                sql: &sql,
                schema: Some("db"),
                duration_us: 10,
                lock_wait_us: 0,
                rows_sent: 1,
                rows_affected: 0,
                errno: 0,
                conn_id: 1,
                user: "root@localhost",
                threshold_ms: 1000,
            };
            reg.record_query(&ev);
        }
        assert!(reg.digest_entry_count() <= MAX_DIGEST_ENTRIES + 1);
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
}
