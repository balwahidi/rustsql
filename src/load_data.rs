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

/// Default maximum total payload size accepted by `LOAD DATA [LOCAL] INFILE` (1 GiB). MySQL has
/// none, but here the file and its rows are held in memory and committed as one transaction.
pub const DEFAULT_MAX_LOAD_DATA_BYTES: usize = 1024 * 1024 * 1024;

/// Maximum single record/line length accepted while parsing `LOAD DATA` input (64 MiB, the
/// default `max_allowed_packet`).
pub const MAX_LOAD_DATA_RECORD_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of fields accepted in a single `LOAD DATA` record.
pub const MAX_LOAD_DATA_FIELDS_PER_ROW: usize = 4_096;

/// Maximum number of emitted data rows accepted in a single `LOAD DATA` statement.
pub const MAX_LOAD_DATA_ROWS: usize = 1_000_000;

/// Maximum decoded in-memory byte budget (`row.len() * size_of::<Value>()` plus `Text`/`Bytes`
/// payload lengths) accepted for a single `LOAD DATA` statement (1 GiB).
pub const MAX_LOAD_DATA_DECODED_BYTES: usize = 1024 * 1024 * 1024;

/// One parsed field value from a `LOAD DATA` input record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadField {
    Null,
    Text(String),
    Bytes(Vec<u8>),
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
    if stmt.lines_terminated_by.is_empty() {
        return Err(SqlError::invalid_field_separator(
            "Field separator argument is not what is expected; LINES TERMINATED BY must not be empty",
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

/// Validates and reads a server-side `LOAD DATA INFILE` file strictly confined within
/// `secure_file_priv`, rejecting traversal, symlinks/reparse points, Windows device names/ADS,
/// drive-relative paths, non-regular files (FIFOs/sockets/devices/dirs), and oversized files.
///
/// # Security note (residual intermediate-directory TOCTOU)
/// Under `#![forbid(unsafe_code)]` with zero OS-bindings crates, Rust's standard library cannot
/// perform per-component `openat(..., O_NOFOLLOW | O_DIRECTORY)` traversal. Final-component
/// `O_NOFOLLOW | O_NONBLOCK` prevents following a symlink at the leaf and re-verifies the opened
/// descriptor via `file.metadata()`, while ancestor symlinks are checked with `symlink_metadata`
/// and canonical-path equality. Therefore, `--secure-file-priv` and its subdirectories must NOT
/// be writable by untrusted local users.
pub fn read_secure_file(
    raw_path: &str,
    secure_file_priv: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, SqlError> {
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
    if pre_meta.len() > max_bytes as u64 {
        return Err(SqlError::new(
            ErrorCategory::LimitExceeded,
            1153,
            "42000",
            format!("LOAD DATA file exceeds maximum allowed size of {max_bytes} bytes"),
            None,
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
    if open_meta.len() > max_bytes as u64 {
        return Err(SqlError::new(
            ErrorCategory::LimitExceeded,
            1153,
            "42000",
            format!("LOAD DATA file exceeds maximum allowed size of {max_bytes} bytes"),
            None,
        ));
    }

    let cap = usize::try_from(open_meta.len())
        .unwrap_or(max_bytes)
        .min(max_bytes);
    let mut bytes = Vec::with_capacity(cap);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            SqlError::load_data_file_error(format!(
                "Failed to read file '{}': {e}",
                req_path.display()
            ))
        })?;
    if bytes.len() > max_bytes {
        return Err(SqlError::new(
            ErrorCategory::LimitExceeded,
            1153,
            "42000",
            format!("LOAD DATA file exceeds maximum allowed size of {max_bytes} bytes"),
            None,
        ));
    }
    Ok(bytes)
}

#[inline]
fn check_cancelled(cancel_flag: Option<&AtomicBool>) -> Result<(), SqlError> {
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(SqlError::query_interrupted());
    }
    Ok(())
}

fn decode_escape_byte(b: u8, out: &mut Vec<u8>) {
    match b {
        b'0' => out.push(0x00),
        b'b' => out.push(0x08),
        b'n' => out.push(0x0A),
        b'r' => out.push(0x0D),
        b't' => out.push(0x09),
        b'Z' => out.push(0x1A),
        b'\\' => out.push(b'\\'),
        other => out.push(other),
    }
}

fn match_char_at(bytes: &[u8], pos: usize, ch: char, buf: &mut [u8; 4]) -> Option<usize> {
    let enc = ch.encode_utf8(buf);
    if bytes[pos..].starts_with(enc.as_bytes()) {
        Some(enc.len())
    } else {
        None
    }
}

/// Streams parsed `LOAD DATA` rows directly to `on_row`, reusing a single per-row field buffer
/// and enforcing `max_fields_per_row` and `max_rows` bounds to prevent memory amplification.
pub fn for_each_load_data_row<F>(
    bytes: &[u8],
    opts: &LoadDataParseOptions,
    cancel_flag: Option<&AtomicBool>,
    max_fields_per_row: usize,
    max_rows: usize,
    mut on_row: F,
) -> Result<u64, SqlError>
where
    F: FnMut(u64, &mut Vec<LoadField>) -> Result<(), SqlError>,
{
    if opts.fields_terminated_by.is_empty() || opts.lines_terminated_by.is_empty() {
        return Err(SqlError::syntax(
            "LOAD DATA delimiters must not be empty",
            None,
        ));
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let field_term = opts.fields_terminated_by.as_slice();
    let line_term = opts.lines_terminated_by.as_slice();
    let line_start = opts.lines_starting_by.as_slice();
    let enc_char = opts.fields_enclosed_char;
    let esc_char = opts.fields_escaped_by;
    let esc_eq_enc = esc_char.is_some() && esc_char == enc_char;

    let mut enc_buf = [0u8; 4];
    let mut esc_buf = [0u8; 4];
    let mut pos = 0usize;
    let mut fields = Vec::new();
    let mut line_idx = 0u64;
    let mut skipped_lines = 0u64;
    let mut emitted_rows = 0u64;

    while pos < bytes.len() {
        if line_idx.is_multiple_of(1024) {
            check_cancelled(cancel_flag)?;
        }
        line_idx += 1;
        let record_start = pos;
        let mut next_poll = pos;
        let mut check_record = |cursor: usize| -> Result<(), SqlError> {
            if cursor - record_start > MAX_LOAD_DATA_RECORD_BYTES {
                return Err(SqlError::new(
                    ErrorCategory::LimitExceeded,
                    1153,
                    "42000",
                    format!(
                        "LOAD DATA record exceeds maximum length of {MAX_LOAD_DATA_RECORD_BYTES} bytes"
                    ),
                    None,
                ));
            }
            if cursor >= next_poll {
                check_cancelled(cancel_flag)?;
                next_poll = cursor.saturating_add(4096);
            }
            Ok(())
        };

        // If `LINES STARTING BY` is set and we're past `IGNORE n LINES`, seek the prefix within
        // the current line; lines lacking the prefix are skipped entirely.
        if !line_start.is_empty() && skipped_lines >= opts.ignore_lines {
            let mut matched_prefix = false;
            while pos < bytes.len() {
                check_record(pos)?;
                if bytes[pos..].starts_with(line_start) {
                    pos += line_start.len();
                    matched_prefix = true;
                    break;
                }
                if bytes[pos..].starts_with(line_term) {
                    pos += line_term.len();
                    break;
                }
                pos += 1;
            }
            if !matched_prefix {
                if pos == bytes.len() && !bytes.ends_with(line_term) {
                    check_record(pos)?;
                }
                continue;
            }
        }

        fields.clear();
        let should_ignore = skipped_lines < opts.ignore_lines;
        if !should_ignore && emitted_rows >= max_rows as u64 {
            return Err(SqlError::new(
                ErrorCategory::LimitExceeded,
                1153,
                "42000",
                format!("LOAD DATA input exceeds maximum of {max_rows} rows"),
                None,
            ));
        }
        loop {
            check_record(pos)?;

            let (field, end_of_line) = if let Some(ec) = enc_char
                && let Some(ec_len) = match_char_at(bytes, pos, ec, &mut enc_buf)
            {
                // Enclosed field.
                pos += ec_len;
                let mut raw = Vec::new();
                let mut closed = false;
                while pos < bytes.len() {
                    check_record(pos)?;
                    if let Some(el) = match_char_at(bytes, pos, ec, &mut enc_buf) {
                        // Doubled enclosure produces one literal enclosure character.
                        if let Some(el2) = match_char_at(bytes, pos + el, ec, &mut enc_buf) {
                            raw.extend_from_slice(&bytes[pos..pos + el]);
                            pos += el + el2;
                            continue;
                        }
                        pos += el;
                        closed = true;
                        break;
                    }
                    if !esc_eq_enc
                        && let Some(esc) = esc_char
                        && let Some(es_len) = match_char_at(bytes, pos, esc, &mut esc_buf)
                    {
                        pos += es_len;
                        if pos >= bytes.len() {
                            return Err(SqlError::syntax(
                                "LOAD DATA input ended with dangling escape character",
                                None,
                            ));
                        }
                        let ch_len = if opts.is_binary {
                            1
                        } else {
                            utf8_char_width(bytes[pos])
                        };
                        if ch_len == 1 {
                            decode_escape_byte(bytes[pos], &mut raw);
                            pos += 1;
                        } else {
                            let end = (pos + ch_len).min(bytes.len());
                            raw.extend_from_slice(&bytes[pos..end]);
                            pos = end;
                        }
                        continue;
                    }
                    raw.push(bytes[pos]);
                    pos += 1;
                }
                check_record(pos)?;
                if !closed {
                    return Err(SqlError::syntax(
                        "LOAD DATA input has an unterminated enclosed field",
                        None,
                    ));
                }
                let eol = if pos >= bytes.len() {
                    true
                } else if bytes[pos..].starts_with(field_term) {
                    pos += field_term.len();
                    false
                } else if bytes[pos..].starts_with(line_term) {
                    pos += line_term.len();
                    true
                } else {
                    return Err(SqlError::syntax(
                        format!(
                            "LOAD DATA unexpected character after closing enclosure at record {line_idx}"
                        ),
                        None,
                    ));
                };
                let f = if should_ignore {
                    LoadField::Null
                } else if opts.is_binary {
                    LoadField::Bytes(raw)
                } else {
                    let s = String::from_utf8(raw).map_err(|_| {
                        SqlError::invalid_utf8_string(format!(
                            "Invalid utf8mb4 character string at LOAD DATA record {line_idx}"
                        ))
                    })?;
                    LoadField::Text(s)
                };
                (f, eol)
            } else {
                // Only a literal, unquoted NULL is a null marker in enclosed formats.
                let field_start = pos;
                let mut raw = Vec::new();
                let mut saw_only_escape_null = false;
                let mut first_token = true;
                let eol;
                loop {
                    check_record(pos)?;
                    if pos >= bytes.len() {
                        eol = true;
                        break;
                    }
                    if bytes[pos..].starts_with(field_term) {
                        pos += field_term.len();
                        eol = false;
                        break;
                    }
                    if bytes[pos..].starts_with(line_term) {
                        pos += line_term.len();
                        eol = true;
                        break;
                    }
                    if let Some(esc) = esc_char
                        && let Some(es_len) = match_char_at(bytes, pos, esc, &mut esc_buf)
                    {
                        pos += es_len;
                        if pos >= bytes.len() {
                            return Err(SqlError::syntax(
                                "LOAD DATA input ended with dangling escape character",
                                None,
                            ));
                        }
                        if first_token && bytes[pos] == b'N' {
                            saw_only_escape_null = true;
                            raw.push(b'N');
                            pos += 1;
                            first_token = false;
                            continue;
                        }
                        saw_only_escape_null = false;
                        first_token = false;
                        let ch_len = if opts.is_binary {
                            1
                        } else {
                            utf8_char_width(bytes[pos])
                        };
                        if ch_len == 1 {
                            decode_escape_byte(bytes[pos], &mut raw);
                            pos += 1;
                        } else {
                            let end = (pos + ch_len).min(bytes.len());
                            raw.extend_from_slice(&bytes[pos..end]);
                            pos = end;
                        }
                        continue;
                    }
                    saw_only_escape_null = false;
                    first_token = false;
                    raw.push(bytes[pos]);
                    pos += 1;
                }
                let f = if should_ignore
                    || (saw_only_escape_null && raw.len() == 1)
                    || (enc_char.is_some()
                        && raw == b"NULL"
                        && bytes[field_start..].starts_with(b"NULL"))
                {
                    LoadField::Null
                } else if opts.is_binary {
                    LoadField::Bytes(raw)
                } else {
                    let s = String::from_utf8(raw).map_err(|_| {
                        SqlError::invalid_utf8_string(format!(
                            "Invalid utf8mb4 character string at LOAD DATA record {line_idx}"
                        ))
                    })?;
                    LoadField::Text(s)
                };
                (f, eol)
            };

            if !should_ignore {
                if fields.len() >= max_fields_per_row {
                    return Err(SqlError::new(
                        ErrorCategory::LimitExceeded,
                        1153,
                        "42000",
                        format!("LOAD DATA row exceeds maximum of {max_fields_per_row} fields"),
                        None,
                    ));
                }
                fields.push(field);
            }
            if end_of_line {
                break;
            }
        }

        if should_ignore {
            skipped_lines += 1;
        } else {
            on_row(emitted_rows, &mut fields)?;
            emitted_rows += 1;
        }
    }

    Ok(emitted_rows)
}

#[inline]
const fn utf8_char_width(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if (first & 0xE0) == 0xC0 {
        2
    } else if (first & 0xF0) == 0xE0 {
        3
    } else if (first & 0xF8) == 0xF0 {
        4
    } else {
        1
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
        let mut out = Vec::new();
        for_each_load_data_row(
            bytes,
            opts,
            None,
            MAX_LOAD_DATA_FIELDS_PER_ROW,
            MAX_LOAD_DATA_ROWS,
            |_idx, fields| {
                out.push(std::mem::take(fields));
                Ok(())
            },
        )?;
        Ok(out)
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
                LoadField::Text("N".into()),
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

    #[test]
    fn rejects_empty_delimiters_and_oversized_quoted_record() {
        let mut opts = default_opts();
        opts.ignore_lines = 1;
        opts.fields_terminated_by.clear();
        assert!(collect_rows(b"x", &opts).is_err());
        let mut opts = default_opts();
        opts.fields_enclosed_char = Some('"');
        let mut bytes = vec![b'x'; MAX_LOAD_DATA_RECORD_BYTES + 1];
        bytes[0] = b'"';
        bytes[MAX_LOAD_DATA_RECORD_BYTES] = b'"';
        assert_eq!(collect_rows(&bytes, &opts).unwrap_err().errno, 1153);
    }

    #[test]
    fn enforces_field_and_row_bounds() {
        let opts = default_opts();
        let err =
            for_each_load_data_row(b"a\tb\tc\n", &opts, None, 2, 100, |_, _| Ok(())).unwrap_err();
        assert_eq!((err.errno, err.sqlstate.as_ref()), (1153, "42000"));
        let err =
            for_each_load_data_row(b"1\n2\n3\n", &opts, None, 10, 2, |_, _| Ok(())).unwrap_err();
        assert_eq!((err.errno, err.sqlstate.as_ref()), (1153, "42000"));
    }
}
