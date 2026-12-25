//! Block N1: `LOAD DATA [LOCAL] INFILE` CSV/TSV parser and hardened `secure_file_priv`
//! containment loader.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::admin::{
    normalize_path_for_compare, path_has_nul, path_starts_with_platform, paths_equal_platform,
    paths_overlap, validate_path_component_portable,
};
use crate::ast::LoadDataStmt;
use crate::error::{ErrorCategory, SqlError};
use crate::memory::Charge;

/// One parsed field value from a `LOAD DATA` input record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadField {
    Null,
    Text(String),
    Bytes(Vec<u8>),
    /// Text with a character that is not whole.
    Malformed(Vec<u8>),
}

/// Validated parsing options extracted from a [`LoadDataStmt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadDataParseOptions {
    pub fields_terminated_by: Vec<u8>,
    pub fields_enclosed_char: Option<char>,
    pub fields_escaped_by: Option<char>,
    pub lines_starting_by: Vec<u8>,
    pub lines_terminated_by: Vec<u8>,
    pub ignore_lines: u64,
    pub is_binary: bool,
}

/// Validates separator lengths and charset options for a `LOAD DATA` statement.
pub fn validate_load_data_options(
    stmt: &LoadDataStmt<'_>,
) -> Result<LoadDataParseOptions, SqlError> {
    if stmt.file_name.is_empty() || stmt.file_name.contains('\0') {
        return Err(SqlError::syntax(
            "LOAD DATA file name must be non-empty and must not contain NUL bytes",
            Some(stmt.file_name_span),
        ));
    }

    let is_binary = match stmt.charset.as_deref() {
        None => false,
        Some(cs) if cs.eq_ignore_ascii_case("utf8mb4") => false,
        Some(cs) if cs.eq_ignore_ascii_case("binary") => true,
        Some(cs) => {
            return Err(SqlError::unknown_charset(cs, Some(stmt.file_name_span)));
        }
    };

    if stmt.fields_terminated_by.is_empty() {
        return Err(SqlError::invalid_field_separator(
            "Field separator argument is not what is expected; FIELDS TERMINATED BY must not be empty",
            Some(stmt.file_name_span),
        ));
    }

    let fields_enclosed_char = match stmt.fields_enclosed_by.chars().count() {
        0 => None,
        1 => stmt.fields_enclosed_by.chars().next(),
        _ => {
            return Err(SqlError::invalid_field_separator(
                "Field separator argument is not what is expected; ENCLOSED BY must be a single character",
                Some(stmt.file_name_span),
            ));
        }
    };
    let fields_escaped_char = match stmt.fields_escaped_by.chars().count() {
        0 => None,
        1 => stmt.fields_escaped_by.chars().next(),
        _ => {
            return Err(SqlError::invalid_field_separator(
                "Field separator argument is not what is expected; ESCAPED BY must be a single character",
                Some(stmt.file_name_span),
            ));
        }
    };

    Ok(LoadDataParseOptions {
        fields_terminated_by: stmt.fields_terminated_by.as_bytes().to_vec(),
        fields_enclosed_char,
        fields_escaped_by: fields_escaped_char,
        lines_starting_by: stmt.lines_starting_by.as_bytes().to_vec(),
        lines_terminated_by: stmt.lines_terminated_by.as_bytes().to_vec(),
        ignore_lines: stmt.ignore_lines,
        is_binary,
    })
}

#[cfg(unix)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(windows)]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(any(unix, windows)))]
fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Validates `--secure-file-priv <DIR>` once at server startup.
///
/// The directory MUST already exist, must not be a symlink (or reparse point), must be a
/// directory, and must not overlap `data_dir`, `wal_archive_dir`, or `backup_base_dir`.
pub(crate) fn validate_secure_file_priv_dir(
    dir: &Path,
    data_dir: Option<&Path>,
    wal_archive_dir: Option<&Path>,
    backup_base_dir: Option<&Path>,
) -> Result<PathBuf, SqlError> {
    if dir.as_os_str().is_empty() || dir.as_os_str().to_string_lossy().trim().is_empty() {
        return Err(SqlError::secure_file_priv_error(
            "--secure-file-priv must not be empty or whitespace-only",
        ));
    }
    if path_has_nul(dir) {
        return Err(SqlError::secure_file_priv_error(
            "--secure-file-priv must not contain NUL bytes",
        ));
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| {
        SqlError::secure_file_priv_error(format!(
            "--secure-file-priv directory '{}' must exist and be accessible: {e}",
            dir.display()
        ))
    })?;
    if is_symlink_or_reparse(&meta) {
        return Err(SqlError::secure_file_priv_error(format!(
            "--secure-file-priv directory '{}' must not be a symlink",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(SqlError::secure_file_priv_error(format!(
            "--secure-file-priv '{}' is not a directory",
            dir.display()
        )));
    }
    let canonical = fs::canonicalize(dir).map_err(|e| {
        SqlError::secure_file_priv_error(format!(
            "failed to canonicalize --secure-file-priv '{}': {e}",
            dir.display()
        ))
    })?;
    if let Some(dd) = data_dir
        && paths_overlap(&canonical, dd)
    {
        return Err(SqlError::secure_file_priv_error(
            "--secure-file-priv must not overlap --data-dir",
        ));
    }
    if let Some(arch) = wal_archive_dir
        && paths_overlap(&canonical, arch)
    {
        return Err(SqlError::secure_file_priv_error(
            "--secure-file-priv must not overlap --wal-archive-dir",
        ));
    }
    if let Some(bkp) = backup_base_dir
        && paths_overlap(&canonical, bkp)
    {
        return Err(SqlError::secure_file_priv_error(
            "--secure-file-priv must not overlap --backup-dir",
        ));
    }
    Ok(canonical)
}

/// Creates the new file of `SELECT ... INTO OUTFILE` inside `secure_file_priv`.
pub(crate) fn create_secure_file(
    raw_path: &str,
    secure_file_priv: &Path,
) -> Result<File, SqlError> {
    let refused = || {
        SqlError::secure_file_priv_error(
            "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement",
        )
    };
    let requested = Path::new(raw_path);
    let file_name = requested.file_name().ok_or_else(refused)?;
    validate_path_component_portable(&file_name.to_string_lossy(), requested)
        .map_err(|_| refused())?;
    if raw_path.contains('\0') || requested.components().any(|c| c == Component::ParentDir) {
        return Err(refused());
    }
    let base = fs::canonicalize(secure_file_priv).map_err(|_| refused())?;
    let parent = base.join(requested.parent().unwrap_or_else(|| Path::new("")));
    let parent = fs::canonicalize(parent).map_err(|_| refused())?;
    if !paths_equal_platform(&parent, &base) && !path_starts_with_platform(&parent, &base) {
        return Err(refused());
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    options.open(parent.join(file_name)).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            SqlError::new(
                ErrorCategory::UnknownTable,
                1086,
                "HY000",
                format!("File '{raw_path}' already exists"),
                None,
            )
        } else {
            SqlError::load_data_file_error(format!("Failed to create file '{raw_path}': {e}"))
        }
    })
}

/// Validates and opens a server-side `LOAD DATA INFILE` file strictly confined within
/// `secure_file_priv`, rejecting traversal, symlinks/reparse points, Windows device names/ADS,
/// drive-relative paths and non-regular files (FIFOs/sockets/devices/dirs).
///
/// # Security note (residual intermediate-directory TOCTOU)
/// Under `#![forbid(unsafe_code)]` with zero OS-bindings crates, Rust's standard library cannot
/// perform per-component `openat(..., O_NOFOLLOW | O_DIRECTORY)` traversal. Final-component
/// `O_NOFOLLOW | O_NONBLOCK` prevents following a symlink at the leaf and re-verifies the opened
/// descriptor via `file.metadata()`, while ancestor symlinks are checked with `symlink_metadata`
/// and canonical-path equality. Therefore, `--secure-file-priv` and its subdirectories must NOT
/// be writable by untrusted local users.
pub fn open_secure_file(raw_path: &str, secure_file_priv: &Path) -> Result<File, SqlError> {
    if raw_path.is_empty() || raw_path.trim().is_empty() {
        return Err(SqlError::secure_file_priv_error(
            "LOAD DATA INFILE path must not be empty or whitespace-only",
        ));
    }
    if raw_path.contains('\0') {
        return Err(SqlError::secure_file_priv_error(
            "LOAD DATA INFILE path must not contain NUL bytes",
        ));
    }
    let req_path = Path::new(raw_path);
    let has_prefix = req_path
        .components()
        .any(|c| matches!(c, Component::Prefix(_)));
    if req_path.is_relative() && (req_path.has_root() || has_prefix) {
        return Err(SqlError::secure_file_priv_error(
            "LOAD DATA INFILE path must not be rooted or drive-relative",
        ));
    }
    if req_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SqlError::secure_file_priv_error(
            "LOAD DATA INFILE path must not contain '..'",
        ));
    }
    for comp in req_path.components() {
        if let Component::Normal(name) = comp {
            let s = name.to_string_lossy();
            validate_path_component_portable(&s, req_path).map_err(|_| {
                SqlError::secure_file_priv_error(format!(
                    "LOAD DATA INFILE path contains disallowed component '{s}'"
                ))
            })?;
        }
    }

    // Re-verify `secure_file_priv` itself has not been swapped for a symlink or deleted.
    let base_meta = fs::symlink_metadata(secure_file_priv).map_err(|_| {
        SqlError::secure_file_priv_error("The server --secure-file-priv directory is unavailable")
    })?;
    if is_symlink_or_reparse(&base_meta) || !base_meta.is_dir() {
        return Err(SqlError::secure_file_priv_error(
            "The server --secure-file-priv directory must remain a non-symlink directory",
        ));
    }
    let canonical_base = fs::canonicalize(secure_file_priv).map_err(|_| {
        SqlError::secure_file_priv_error(
            "Failed to resolve the server --secure-file-priv directory",
        )
    })?;
    if !paths_equal_platform(&canonical_base, secure_file_priv) {
        return Err(SqlError::secure_file_priv_error(
            "The server --secure-file-priv directory resolution changed",
        ));
    }

    let candidate = if req_path.is_relative() {
        canonical_base.join(req_path)
    } else {
        req_path.to_path_buf()
    };

    // Require the candidate to stay lexically under `secure_file_priv` (comparing normalized
    // paths so Windows `\\?\` verbatim prefixes and case differences match accurately) before
    // walking individual components with original casing.
    let norm_cand = normalize_path_for_compare(&candidate);
    let norm_base = normalize_path_for_compare(&canonical_base);
    let norm_rel = norm_cand.strip_prefix(&norm_base).map_err(|_| {
        SqlError::secure_file_priv_error(
            "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement",
        )
    })?;
    let rel_count = norm_rel.components().count();
    let cand_comps: Vec<Component<'_>> = candidate.components().collect();
    if rel_count == 0 || rel_count > cand_comps.len() {
        return Err(SqlError::secure_file_priv_error(
            "LOAD DATA INFILE path must reference a regular file inside --secure-file-priv",
        ));
    }
    let rel_comps = &cand_comps[cand_comps.len() - rel_count..];

    let mut cur = canonical_base.clone();
    let mut last_meta: Option<fs::Metadata> = None;
    for &comp in rel_comps {
        match comp {
            Component::CurDir => {}
            Component::Normal(name) => {
                cur.push(name);
                let meta = fs::symlink_metadata(&cur).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        SqlError::load_data_file_error(format!(
                            "File '{}' not found",
                            req_path.display()
                        ))
                    } else {
                        SqlError::load_data_file_error(format!(
                            "Failed to inspect file '{}': {e}",
                            req_path.display()
                        ))
                    }
                })?;
                if is_symlink_or_reparse(&meta) {
                    return Err(SqlError::secure_file_priv_error(
                        "LOAD DATA INFILE path must not traverse or target a symlink",
                    ));
                }
                last_meta = Some(meta);
            }
            _ => {
                return Err(SqlError::secure_file_priv_error(
                    "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement",
                ));
            }
        }
    }

    let canonical_target = fs::canonicalize(&cur).map_err(|_| {
        SqlError::load_data_file_error(format!("File '{}' not found", req_path.display()))
    })?;
    if paths_equal_platform(&canonical_target, &canonical_base)
        || !path_starts_with_platform(&canonical_target, &canonical_base)
    {
        return Err(SqlError::secure_file_priv_error(
            "The MySQL server is running with the --secure-file-priv option so it cannot execute this statement",
        ));
    }

    // Check regular-file status BEFORE calling open() so FIFOs/devices cannot block on open.
    let pre_meta = last_meta.ok_or_else(|| {
        SqlError::secure_file_priv_error(
            "LOAD DATA INFILE path must reference a regular file inside --secure-file-priv",
        )
    })?;
    if !pre_meta.is_file() {
        return Err(SqlError::secure_file_priv_error(
            "LOAD DATA INFILE path must reference a regular file",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::runtime_config::unix_nofollow_nonblock_flags());
    }
    let file: File = opts.open(&canonical_target).map_err(|e| {
        SqlError::load_data_file_error(format!("Failed to open file '{}': {e}", req_path.display()))
    })?;

    // Re-check file metadata on the open descriptor to close the stat-to-open TOCTOU window.
    let open_meta = file.metadata().map_err(|e| {
        SqlError::load_data_file_error(format!(
            "Failed to stat open file '{}': {e}",
            req_path.display()
        ))
    })?;
    if !open_meta.is_file() {
        return Err(SqlError::secure_file_priv_error(
            "LOAD DATA INFILE path must reference a regular file",
        ));
    }
    Ok(file)
}

fn check_cancelled(cancel_flag: Option<&AtomicBool>) -> Result<(), SqlError> {
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(SqlError::query_interrupted());
    }
    Ok(())
}

/// What an escaped byte stands for.
fn unescape(b: u8) -> u8 {
    match b {
        b'0' => 0,
        b'b' => 0x08,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'Z' => 0x1A,
        other => other,
    }
}

/// How many bytes are read at once.
const READ_BYTES: usize = 256 * 1024;

/// Reads the rows of a file one after the other, as `READ_INFO` of MySQL 8.4 does. Only the
/// field that is being read has to fit into memory.
pub struct LoadReader<'a> {
    source: &'a mut dyn Read,
    opts: &'a LoadDataParseOptions,
    cancel_flag: Option<&'a AtomicBool>,
    enclosed_by: Vec<u8>,
    escaped_by: Vec<u8>,
    /// Empty if fields end in the same way: then a line has as many fields as are asked for.
    line_end: &'a [u8],
    /// Bytes that may start something with a meaning.
    special: [bool; 256],
    /// So many bytes have to be there to know what they mean.
    lookahead: usize,
    buf: Vec<u8>,
    pos: usize,
    source_is_read: bool,
    at_line_start: bool,
    line_is_done: bool,
    at_end: bool,
    /// The line had more than what was read of it.
    has_more_fields: bool,
    memory: Charge,
}

impl<'a> LoadReader<'a> {
    pub fn new(
        source: &'a mut dyn Read,
        opts: &'a LoadDataParseOptions,
        cancel_flag: Option<&'a AtomicBool>,
    ) -> Self {
        let bytes = |c: Option<char>| c.map(String::from).unwrap_or_default().into_bytes();
        let (enclosed_by, escaped_by) = (
            bytes(opts.fields_enclosed_char),
            bytes(opts.fields_escaped_by),
        );
        let line_end = if opts.lines_terminated_by == opts.fields_terminated_by {
            &[]
        } else {
            opts.lines_terminated_by.as_slice()
        };
        let mut special = [false; 256];
        let mut longest = 4;
        for part in [
            &opts.fields_terminated_by,
            line_end,
            &enclosed_by,
            &escaped_by,
        ] {
            if let Some(&first) = part.first() {
                special[first as usize] = true;
            }
            longest = longest.max(part.len());
        }
        Self {
            // A quote or an escape can come first.
            lookahead: (longest + 4).max(opts.lines_starting_by.len()),
            at_line_start: !opts.lines_starting_by.is_empty(),
            source,
            opts,
            cancel_flag,
            enclosed_by,
            escaped_by,
            line_end,
            special,
            buf: Vec::new(),
            pos: 0,
            source_is_read: false,
            line_is_done: false,
            at_end: false,
            has_more_fields: false,
            memory: crate::memory::charge(),
        }
    }

    /// Reads on until there are enough bytes, or the file ends.
    fn fill(&mut self) -> Result<(), SqlError> {
        if self.source_is_read || self.buf.len() - self.pos >= self.lookahead {
            return Ok(());
        }
        check_cancelled(self.cancel_flag)?;
        self.buf.drain(..self.pos);
        self.pos = 0;
        while self.buf.len() < self.lookahead {
            let len = self.buf.len();
            self.buf.resize(len + READ_BYTES, 0);
            let read = match self.source.read(&mut self.buf[len..]) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => 0,
                Err(e) => {
                    return Err(SqlError::load_data_file_error(format!(
                        "Failed to read the file of LOAD DATA: {e}"
                    )));
                }
                Ok(0) => {
                    self.source_is_read = true;
                    self.buf.truncate(len);
                    return Ok(());
                }
                Ok(read) => read,
            };
            self.buf.truncate(len + read);
        }
        Ok(())
    }

    fn has(&self, at: usize, part: &[u8]) -> bool {
        !part.is_empty() && self.buf[at.min(self.buf.len())..].starts_with(part)
    }

    /// Goes behind the next `LINES STARTING BY`. False if there is none.
    fn find_line_start(&mut self) -> Result<bool, SqlError> {
        let opts = self.opts;
        loop {
            self.fill()?;
            if self.has(self.pos, &opts.lines_starting_by) {
                self.pos += opts.lines_starting_by.len();
                return Ok(true);
            }
            if self.pos >= self.buf.len() {
                return Ok(false);
            }
            self.pos += 1;
        }
    }

    /// The next field of the line. `None` if the line has no more, or the file.
    fn field(&mut self) -> Result<Option<LoadField>, SqlError> {
        if self.line_is_done {
            return Ok(None);
        }
        let found = !std::mem::take(&mut self.at_line_start) || self.find_line_start()?;
        self.fill()?;
        if !found || self.pos == self.buf.len() {
            self.line_is_done = true;
            self.at_end = true;
            return Ok(None);
        }
        let opts = self.opts;
        let mut raw = Vec::new();
        let mut saw_escaped_n = false;
        let mut is_enclosed = self.has(self.pos, &self.enclosed_by);
        if is_enclosed {
            self.pos += self.enclosed_by.len();
        }
        loop {
            self.fill()?;
            let rest = &self.buf[self.pos..];
            let plain = rest.iter().position(|&b| self.special[b as usize]);
            let plain = plain.unwrap_or(rest.len());
            if plain > 0 {
                raw.extend_from_slice(&rest[..plain]);
                self.pos += plain;
                if raw.len() > READ_BYTES {
                    self.memory.grow_to(raw.capacity())?;
                }
                continue;
            }
            if rest.is_empty() {
                // Without its end, the quote is a part of the field.
                if is_enclosed {
                    raw.splice(..0, self.enclosed_by.iter().copied());
                    is_enclosed = false;
                }
                self.line_is_done = true;
                self.at_end = true;
                break;
            }
            if self.has(self.pos, &self.escaped_by) {
                let next = self.pos + self.escaped_by.len();
                // If it is the quote, it only escapes itself.
                if self.escaped_by != self.enclosed_by || self.has(next, &self.escaped_by) {
                    let Some(&b) = self.buf.get(next) else {
                        raw.extend_from_slice(&self.escaped_by);
                        self.pos = next;
                        continue;
                    };
                    let width = if opts.is_binary {
                        1
                    } else {
                        utf8_char_width(b)
                    };
                    if width == 1 {
                        saw_escaped_n |= b == b'N';
                        raw.push(unescape(b));
                        self.pos = next + 1;
                    } else {
                        self.pos = (next + width).min(self.buf.len());
                        raw.extend_from_slice(&self.buf[next..self.pos]);
                    }
                    continue;
                }
            }
            if !is_enclosed && self.has(self.pos, self.line_end) {
                self.pos += self.line_end.len();
                self.line_is_done = true;
                break;
            }
            if is_enclosed && self.has(self.pos, &self.enclosed_by) {
                let next = self.pos + self.enclosed_by.len();
                if self.has(next, &self.enclosed_by) {
                    raw.extend_from_slice(&self.enclosed_by);
                    self.pos = next + self.enclosed_by.len();
                    continue;
                }
                if next == self.buf.len() || self.has(next, self.line_end) {
                    self.pos = (next + self.line_end.len()).min(self.buf.len());
                    self.line_is_done = true;
                    break;
                }
                if self.has(next, &opts.fields_terminated_by) {
                    self.pos = next + opts.fields_terminated_by.len();
                    break;
                }
                // A quote in the middle of the field.
                raw.extend_from_slice(&self.enclosed_by);
                self.pos = next;
                continue;
            }
            if !is_enclosed && self.has(self.pos, &opts.fields_terminated_by) {
                self.pos += opts.fields_terminated_by.len();
                break;
            }
            raw.push(self.buf[self.pos]);
            self.pos += 1;
        }
        if (saw_escaped_n && raw.len() == 1)
            || (!is_enclosed && !self.enclosed_by.is_empty() && raw == b"NULL")
        {
            return Ok(Some(LoadField::Null));
        }
        if opts.is_binary {
            return Ok(Some(LoadField::Bytes(raw)));
        }
        match String::from_utf8(raw) {
            Ok(text) => Ok(Some(LoadField::Text(text))),
            Err(err) => {
                let valid = err.utf8_error().valid_up_to();
                let quote = if is_enclosed {
                    &self.enclosed_by[..]
                } else {
                    &[]
                };
                malformed_text(err.into_bytes(), valid, quote, self.at_end).map(Some)
            }
        }
    }

    /// Goes to the start of the next line. False if there is none.
    fn next_line(&mut self) -> Result<bool, SqlError> {
        self.has_more_fields = false;
        self.at_line_start = !self.opts.lines_starting_by.is_empty();
        if std::mem::take(&mut self.line_is_done) || self.at_end {
            return Ok(!self.at_end);
        }
        if self.line_end.is_empty() {
            return Ok(true);
        }
        loop {
            self.fill()?;
            let Some(&b) = self.buf.get(self.pos) else {
                self.at_end = true;
                return Ok(false);
            };
            let width = if self.opts.is_binary {
                1
            } else {
                utf8_char_width(b)
            };
            if self.has(self.pos, &self.escaped_by) {
                self.pos = (self.pos + self.escaped_by.len() + 1).min(self.buf.len());
            } else if self.has(self.pos, self.line_end) {
                self.pos += self.line_end.len();
                return Ok(true);
            } else {
                self.pos = (self.pos + width).min(self.buf.len());
            }
            self.has_more_fields = true;
        }
    }

    /// Goes behind the first lines, for `IGNORE n LINES`.
    pub fn skip_lines(&mut self, lines: u64, fields: usize) -> Result<(), SqlError> {
        for _ in 0..lines {
            if self.line_end.is_empty() {
                for _ in 0..fields {
                    self.field()?;
                }
            } else if !self.next_line()? {
                break;
            }
        }
        Ok(())
    }

    /// Reads the next line, and up to `wanted` of its fields. `None` after the last one.
    pub fn next_row(
        &mut self,
        wanted: usize,
        fields: &mut Vec<LoadField>,
    ) -> Result<Option<LoadLine>, SqlError> {
        fields.clear();
        if self.at_end {
            return Ok(None);
        }
        while fields.len() < wanted
            && let Some(field) = self.field()?
        {
            fields.push(field);
        }
        if fields.is_empty() {
            return Ok(None);
        }
        let goes_on = self.next_line()?;
        Ok(Some(LoadLine {
            // As in MySQL, the last line is not checked if nothing ends it.
            has_more_fields: goes_on && self.has_more_fields,
        }))
    }
}

/// What is known of a line besides its fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadLine {
    pub has_more_fields: bool,
}

/// Text that is not valid from `valid` on. A byte that starts no character is an error at once, as
/// in MySQL. A character that the end of the file cuts off is dropped.
fn malformed_text(
    mut raw: Vec<u8>,
    valid: usize,
    quote: &[u8],
    ends_file: bool,
) -> Result<LoadField, SqlError> {
    let mut at = valid;
    while at < raw.len() {
        let b = raw[at];
        let width = utf8_char_width(b);
        if b >= 0x80 && width == 1 {
            let before = String::from_utf8_lossy(&raw[..at]).replace('\u{FFFD}', "?");
            return Err(SqlError::invalid_utf8_string(format!(
                "Invalid utf8mb4 character string: '{}{before}'",
                String::from_utf8_lossy(quote)
            )));
        }
        let end = at + width;
        if end > raw.len() && ends_file {
            raw.truncate(at);
            break;
        }
        let is_whole = raw
            .get(at..end)
            .is_some_and(|character| std::str::from_utf8(character).is_ok());
        at = if is_whole { end } else { at + 1 };
    }
    Ok(match String::from_utf8(raw) {
        Ok(text) => LoadField::Text(text),
        Err(err) => LoadField::Malformed(err.into_bytes()),
    })
}

/// The length of a character by its first byte, 1 if none starts with it.
const fn utf8_char_width(first: u8) -> usize {
    match first {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_opts() -> LoadDataParseOptions {
        LoadDataParseOptions {
            fields_terminated_by: b"\t".to_vec(),
            fields_enclosed_char: None,
            fields_escaped_by: Some('\\'),
            lines_starting_by: Vec::new(),
            lines_terminated_by: b"\n".to_vec(),
            ignore_lines: 0,
            is_binary: false,
        }
    }

    fn collect_rows(
        bytes: &[u8],
        opts: &LoadDataParseOptions,
    ) -> Result<Vec<Vec<LoadField>>, SqlError> {
        // However the bytes arrive.
        let mut results = [bytes.len().max(1), 1, 3].map(|step| {
            let mut source = Steps(bytes, step);
            let mut reader = LoadReader::new(&mut source, opts, None);
            let wanted = 3;
            reader.skip_lines(opts.ignore_lines, wanted)?;
            let (mut out, mut fields) = (Vec::new(), Vec::new());
            while reader.next_row(wanted, &mut fields)?.is_some() {
                out.push(std::mem::take(&mut fields));
            }
            Ok(out)
        });
        assert_eq!(results[0], results[1]);
        assert_eq!(results[0], results[2]);
        std::mem::replace(&mut results[0], Ok(Vec::new()))
    }

    /// Gives a few bytes at a time.
    struct Steps<'a>(&'a [u8], usize);

    impl Read for Steps<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let len = self.1.min(self.0.len()).min(out.len());
            out[..len].copy_from_slice(&self.0[..len]);
            self.0 = &self.0[len..];
            Ok(len)
        }
    }

    #[test]
    fn tsv_and_csv_escaping_and_nulls() {
        let rows = collect_rows(
            b"1\thello\\tworld\t\\N\n2\t\\Nfoo\tline1\\nline2\n",
            &default_opts(),
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            vec![
                LoadField::Text("1".into()),
                LoadField::Text("hello\tworld".into()),
                LoadField::Null,
            ]
        );
        assert_eq!(
            rows[1],
            vec![
                LoadField::Text("2".into()),
                LoadField::Text("Nfoo".into()),
                LoadField::Text("line1\nline2".into()),
            ]
        );

        let csv_opts = LoadDataParseOptions {
            fields_terminated_by: b",".to_vec(),
            fields_enclosed_char: Some('"'),
            fields_escaped_by: Some('\\'),
            lines_starting_by: Vec::new(),
            lines_terminated_by: b"\r\n".to_vec(),
            ignore_lines: 1,
            is_binary: false,
        };
        let csv_rows = collect_rows(
            b"id,name,note\r\n1,\"Alice, \"\"A\"\"\",\"\\N\"\r\n2,\"multi\r\nline\",\\N\r\n",
            &csv_opts,
        )
        .unwrap();
        assert_eq!(csv_rows.len(), 2);
        assert_eq!(
            csv_rows[0],
            vec![
                LoadField::Text("1".into()),
                LoadField::Text("Alice, \"A\"".into()),
                LoadField::Null,
            ]
        );
        assert_eq!(
            csv_rows[1],
            vec![
                LoadField::Text("2".into()),
                LoadField::Text("multi\r\nline".into()),
                LoadField::Null,
            ]
        );
    }

    #[test]
    fn rejects_invalid_utf8_for_utf8mb4_and_preserves_for_binary() {
        let opts = default_opts();
        let err = collect_rows(b"1\t\xff\xfe\n", &opts).unwrap_err();
        assert_eq!(err.errno, 1300);

        let mut bin_opts = opts;
        bin_opts.is_binary = true;
        let rows = collect_rows(b"1\t\xff\xfe\n", &bin_opts).unwrap();
        assert_eq!(
            rows[0],
            vec![
                LoadField::Bytes(b"1".to_vec()),
                LoadField::Bytes(vec![0xFF, 0xFE]),
            ]
        );
        // Binary charset must escape exactly 1 byte, never swallowing the following `\t`.
        let esc_rows = collect_rows(b"1\t\\\xC3\tfoo\n", &bin_opts).unwrap();
        assert_eq!(
            esc_rows[0],
            vec![
                LoadField::Bytes(b"1".to_vec()),
                LoadField::Bytes(vec![0xC3]),
                LoadField::Bytes(b"foo".to_vec()),
            ]
        );
        // Enclosed binary escape also consumes exactly 1 byte.
        let mut bin_enc_opts = bin_opts;
        bin_enc_opts.fields_enclosed_char = Some('"');
        let enc_rows = collect_rows(b"1\t\"\\\xC3\"\tbar\n", &bin_enc_opts).unwrap();
        assert_eq!(
            enc_rows[0],
            vec![
                LoadField::Bytes(b"1".to_vec()),
                LoadField::Bytes(vec![0xC3]),
                LoadField::Bytes(b"bar".to_vec()),
            ]
        );
    }

    #[test]
    fn lines_starting_by_skips_non_matching_lines() {
        let mut opts = default_opts();
        opts.fields_terminated_by = b",".to_vec();
        opts.lines_starting_by = b"ROW:".to_vec();
        let rows = collect_rows(b"ignore me\nROW:1,a\ncomment\nROW:2,b", &opts).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][0], LoadField::Text("1".into()));
        assert_eq!(rows[1][0], LoadField::Text("2".into()));
    }

    /// Lines that MySQL 8.4 reads in a way of its own.
    #[test]
    fn unusual_lines_are_read_as_in_mysql() {
        let text = |s: &str| LoadField::Text(s.into());
        let mut csv = default_opts();
        csv.fields_terminated_by = b",".to_vec();
        csv.fields_enclosed_char = Some('"');
        // A quote without its end belongs to the field, which goes on to the end of the file.
        let rows = collect_rows(b"a,\"b\nc,d\n", &csv).unwrap();
        assert_eq!(rows, [[text("a"), text("\"b\nc,d\n")]]);
        // A quote only ends a field in front of a separator.
        let rows = collect_rows(b"\"a\"x\"y,b\",d\n\"c\",d\n", &csv).unwrap();
        assert_eq!(
            rows,
            [[text("a\"x\"y,b"), text("d")], [text("c"), text("d")]]
        );
        let rows = collect_rows(b"NULL,\"NULL\"\n\\N,\"\\N\"\n", &csv).unwrap();
        assert_eq!(rows[0], [LoadField::Null, text("NULL")]);
        assert_eq!(rows[1], [LoadField::Null, LoadField::Null]);
        // An escape at the end of the file stands for itself.
        let rows = collect_rows(b"\"a\",\"b\\", &csv).unwrap();
        assert_eq!(rows, [[text("a"), text("\"b\\")]]);
        csv.fields_escaped_by = Some('"');
        let rows = collect_rows(b"\"a\"\"b\",c\n\"a\"b\",c\n", &csv).unwrap();
        assert_eq!(rows, [[text("a\"b"), text("c")], [text("a\"b"), text("c")]]);
        // `IGNORE n LINES` does not look at quotes.
        csv.ignore_lines = 1;
        let rows = collect_rows(b"\"h\n1\",h2\na,b\n", &csv).unwrap();
        assert_eq!(rows, [[text("1\""), text("h2")], [text("a"), text("b")]]);
        // A line can start anywhere, and need not end.
        let mut opts = default_opts();
        opts.fields_terminated_by = b",".to_vec();
        opts.lines_starting_by = b"xxx".to_vec();
        let rows = collect_rows(b"xxa,xxxb,c\nxxxxd,e", &opts).unwrap();
        assert_eq!(rows, [[text("b"), text("c")], [text("xd"), text("e")]]);
        opts.lines_starting_by.clear();
        opts.lines_terminated_by.clear();
        let rows = collect_rows(b"a,b,c,d,e\n,f", &opts).unwrap();
        assert_eq!(rows[1], [text("d"), text("e\n"), text("f")]);
    }

    #[test]
    fn malformed_text_is_an_error_or_a_warning() {
        let opts = default_opts();
        let bad = |bytes| collect_rows(bytes, &opts).unwrap_err().message;
        assert_eq!(bad(b"a\xff\tb\n"), "Invalid utf8mb4 character string: 'a'");
        assert_eq!(
            bad(b"x\xe2\x82\tb\n"),
            "Invalid utf8mb4 character string: 'x?'"
        );
        let rows = collect_rows(b"a\xc3(\tb\n", &opts).unwrap();
        assert_eq!(rows[0][0], LoadField::Malformed(b"a\xc3(".to_vec()));
        // What the end of the file cuts off is dropped.
        let rows = collect_rows(b"a\xc3", &opts).unwrap();
        assert_eq!(rows, [[LoadField::Text("a".into())]]);
        // Nothing looks at what is not read.
        let rows = collect_rows(b"1\t2\t3\t\xff\xff\n4\t5\t6\n", &opts).unwrap();
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn a_field_can_be_longer_than_what_is_read_at_once() {
        let mut opts = default_opts();
        opts.fields_enclosed_char = Some('"');
        let long = "x".repeat(3 * READ_BYTES + 5);
        let line = format!("\"{long}\"\t{long}\n");
        let mut source = line.as_bytes();
        let mut reader = LoadReader::new(&mut source, &opts, None);
        let mut fields = Vec::new();
        let line = reader.next_row(1, &mut fields).unwrap().unwrap();
        assert!(line.has_more_fields);
        assert_eq!(fields, [LoadField::Text(long)]);
        assert!(reader.next_row(1, &mut fields).unwrap().is_none());
    }
}
