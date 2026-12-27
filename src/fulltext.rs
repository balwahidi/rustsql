use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use crate::ast::FulltextMode;
use crate::catalog::{IndexDef, IndexKeyPart, TableSchema};
use crate::collation::Collation;
use crate::error::SqlError;
use crate::storage::btree::BTree;
use crate::storage::format::{StorageError, next_prefix_key};
use crate::storage::pager::PageAccess;
use crate::types::Value;

mod query;
pub use query::{BooleanClause, BooleanOp, BooleanTerm, FulltextQuery};

/// A word that would make a longer key than this is not indexed. Changing it would need a rebuild of
/// the existing indexes.
const MAX_WORD_KEY_BYTES: usize = 1536;

/// Minimum token length (in Unicode scalar values) indexed by FULLTEXT.
pub const MIN_TOKEN_LEN: usize = 3;

/// Maximum token length (in Unicode scalar values), matching InnoDB's default `innodb_ft_max_token_size`.
pub const MAX_TOKEN_LEN: usize = 84;

/// Maximum FULLTEXT query string length scanned per `MATCH ... AGAINST` call.
pub const MAX_FULLTEXT_QUERY_BYTES: usize = 4096;

/// BM25 term-frequency saturation parameter.
pub const BM25_K1: f64 = 1.2;

/// BM25 document-length normalization parameter.
pub const BM25_B: f64 = 0.75;

/// Number of top pass-1 documents inspected during `WITH QUERY EXPANSION`.
const QUERY_EXPANSION_TOP_DOCS: usize = 5;

/// Maximum number of expansion terms added in pass 2 of `WITH QUERY EXPANSION`.
const QUERY_EXPANSION_MAX_TERMS: usize = 16;

/// Collision-free 1-byte key-namespace tags stored inside a FULLTEXT index B+ tree.
pub const TAG_HEADER: u8 = 0x00;
pub const TAG_DOC_META: u8 = 0x01;
pub const TAG_POSTING: u8 = 0x02;

/// Standard MySQL InnoDB English stopword list (sorted, deduplicated — 35 distinct entries).
const STOPWORDS: &[&str] = &[
    "a", "about", "an", "are", "as", "at", "be", "by", "com", "de", "en", "for", "from", "how",
    "i", "in", "is", "it", "la", "of", "on", "or", "that", "the", "this", "to", "und", "was",
    "what", "when", "where", "who", "will", "with", "www",
];

#[inline]
pub fn is_stopword(token: &str) -> bool {
    STOPWORDS.binary_search(&token).is_ok()
}

#[inline]
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '\u{0307}'
}

/// The collation of the columns if words are compared with it, and not as lower case text.
pub fn word_collation(schema: &TableSchema, idx: &IndexDef) -> Option<Collation> {
    fulltext_col_indices(idx)
        .first()
        .and_then(|&c| schema.columns.get(c))
        .map(|c| c.collation)
        .filter(|collation| collation.is_ci())
}

/// Fails if the index has words of an older version that the words of `query` cannot be found with:
/// all but those that are made of ASCII letters without their accents.
pub fn check_words(schema: &TableSchema, idx_pos: usize, query: &str) -> Result<(), SqlError> {
    let Some(collation) = schema
        .old_keys()
        .contains(&idx_pos)
        .then(|| word_collation(schema, &schema.indexes[idx_pos]))
        .flatten()
    else {
        return Ok(());
    };
    if collation.fold(query).is_ascii() {
        return Ok(());
    }
    Err(SqlError::unsupported(
        "This FULLTEXT index still has the words of an older version, which has to be updated on the primary, so it only finds words with ASCII letters",
        None,
    ))
}

fn folded(token: String, collation: Option<Collation>) -> String {
    match collation {
        Some(collation) if !token.is_ascii() => collation.fold(&token),
        _ => token,
    }
}

/// Lowercases a token and strips combining dot above (U+0307) so precomposed `'İ'` (U+0130)
/// and decomposed `"I\u{0307}"` both fold identically to `"i"` in indexing and querying.
#[inline]
fn normalize_token(slice: &str) -> String {
    slice
        .to_lowercase()
        .chars()
        .filter(|&c| c != '\u{0307}')
        .collect()
}

/// Caps a FULLTEXT query string cleanly on a UTF-8 character boundary.
#[inline]
fn cap_query_str(query: &str) -> &str {
    if query.len() <= MAX_FULLTEXT_QUERY_BYTES {
        return query;
    }
    let mut end = MAX_FULLTEXT_QUERY_BYTES;
    while end > 0 && !query.is_char_boundary(end) {
        end -= 1;
    }
    &query[..end]
}

/// Escapes `0x00` and `0x01` in a UTF-8 token while preserving lexicographical byte order so
/// `0x00` can serve as an unambiguous token/locator separator inside `[0x02 || token || 0x00 || loc]`.
pub fn escape_token(token: &str) -> Vec<u8> {
    let bytes = token.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            0x00 => {
                out.push(0x01);
                out.push(0x01);
            }
            0x01 => {
                out.push(0x01);
                out.push(0x02);
            }
            _ => out.push(b),
        }
    }
    out
}

#[inline]
pub fn header_key() -> [u8; 1] {
    [TAG_HEADER]
}

#[inline]
pub fn doc_meta_key(locator: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + locator.len());
    k.push(TAG_DOC_META);
    k.extend_from_slice(locator);
    k
}

#[inline]
pub fn posting_key(token: &str, locator: &[u8]) -> Vec<u8> {
    let esc = escape_token(token);
    let mut k = Vec::with_capacity(2 + esc.len() + locator.len());
    k.push(TAG_POSTING);
    k.extend_from_slice(&esc);
    k.push(0x00);
    k.extend_from_slice(locator);
    k
}

#[inline]
fn posting_token_bounds(token: &str) -> (Vec<u8>, Vec<u8>) {
    let esc = escape_token(token);
    let mut start = Vec::with_capacity(2 + esc.len());
    start.push(TAG_POSTING);
    start.extend_from_slice(&esc);
    start.push(0x00);
    let mut end = Vec::with_capacity(2 + esc.len());
    end.push(TAG_POSTING);
    end.extend_from_slice(&esc);
    end.push(0x01);
    (start, end)
}

#[inline]
fn posting_prefix_bounds(prefix: &str) -> (Vec<u8>, Option<Vec<u8>>, usize) {
    let esc = escape_token(prefix);
    let mut start = Vec::with_capacity(1 + esc.len());
    start.push(TAG_POSTING);
    start.extend_from_slice(&esc);
    let end = next_prefix_key(&start);
    (start, end, esc.len())
}

#[inline]
pub fn encode_header(doc_count: u64, total_tokens: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&doc_count.to_le_bytes());
    out[8..16].copy_from_slice(&total_tokens.to_le_bytes());
    out
}

#[inline]
pub fn decode_header(bytes: &[u8]) -> Result<(u64, u64), StorageError> {
    if bytes.len() != 16 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "corrupt FULLTEXT corpus header length {} (expected 16)",
                bytes.len()
            ),
        });
    }
    let mut dc = [0u8; 8];
    let mut tt = [0u8; 8];
    dc.copy_from_slice(&bytes[..8]);
    tt.copy_from_slice(&bytes[8..16]);
    Ok((u64::from_le_bytes(dc), u64::from_le_bytes(tt)))
}

#[inline]
fn encode_u32_le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

#[inline]
fn decode_u32_le(bytes: &[u8], what: &str) -> Result<u32, StorageError> {
    if bytes.len() != 4 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "corrupt FULLTEXT {what} length {} (expected 4)",
                bytes.len()
            ),
        });
    }
    let mut arr = [0u8; 4];
    arr.copy_from_slice(bytes);
    Ok(u32::from_le_bytes(arr))
}

/// Tokenizes text into lowercased raw word tokens without length or stopword filtering.
/// Used for exact adjacent phrase matching within each indexed column.
pub fn tokenize_raw_words(text: &str) -> Vec<String> {
    tokenize_raw_words_as(text, None)
}

fn tokenize_raw_words_as(text: &str, word_collation: Option<Collation>) -> Vec<String> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, c) in text.char_indices() {
        if is_word_char(c) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            let norm = folded(normalize_token(&text[s..idx]), word_collation);
            if !norm.is_empty() {
                out.push(norm);
            }
        }
    }
    if let Some(s) = start {
        let norm = folded(normalize_token(&text[s..]), word_collation);
        if !norm.is_empty() {
            out.push(norm);
        }
    }
    out
}

/// Tokenizes text into indexed FULLTEXT terms (lowercased, `MIN_TOKEN_LEN..=MAX_TOKEN_LEN`,
/// excluding InnoDB English stopwords).
pub fn tokenize_text(text: &str) -> Vec<String> {
    tokenize_text_as(text, None)
}

fn tokenize_text_as(text: &str, word_collation: Option<Collation>) -> Vec<String> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut push_tok = |slice: &str| {
        let lower = folded(normalize_token(slice), word_collation);
        let len = lower.chars().count();
        if (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&len) && !is_stopword(&lower) {
            out.push(lower);
        }
    };
    for (idx, c) in text.char_indices() {
        if is_word_char(c) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            push_tok(&text[s..idx]);
        }
    }
    if let Some(s) = start {
        push_tok(&text[s..]);
    }
    out
}

/// Aggregated token counts for a single indexed row across all columns of a `FULLTEXT` index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocTokens {
    pub doc_len: u32,
    pub term_freqs: BTreeMap<String, u32>,
}

/// Ranked FULLTEXT search result: `(primary_locator, visible_row, relevance_score)`.
pub type FulltextHit = (Vec<u8>, Vec<Value>, f64);

/// Returns the column indices covered by a `FULLTEXT` index in key-part order.
pub fn fulltext_col_indices(idx: &IndexDef) -> Vec<usize> {
    if !idx.key_parts.is_empty() {
        idx.key_parts
            .iter()
            .filter_map(|p| match p {
                IndexKeyPart::Column { col_idx, .. } => Some(*col_idx),
                IndexKeyPart::Expr { .. } => None,
            })
            .collect()
    } else {
        idx.columns.clone()
    }
}

/// Returns true if two rows have identical values on all columns indexed by `idx`.
pub fn fulltext_cols_equal(idx: &IndexDef, old_row: &[Value], new_row: &[Value]) -> bool {
    fulltext_col_indices(idx)
        .into_iter()
        .all(|c| old_row.get(c) == new_row.get(c))
}

/// Tokenizes a row across all non-NULL text columns belonging to `idx`.
pub fn tokenize_row_doc(
    idx: &IndexDef,
    word_collation: Option<Collation>,
    row: &[Value],
    locator_len: usize,
) -> DocTokens {
    let mut doc = DocTokens::default();
    for col_idx in fulltext_col_indices(idx) {
        if let Some(Value::Text(s)) = row.get(col_idx) {
            for tok in tokenize_text_as(s, word_collation) {
                let esc_len = escape_token(&tok).len();
                if 2usize.saturating_add(esc_len).saturating_add(locator_len) > MAX_WORD_KEY_BYTES {
                    continue;
                }
                let entry = doc.term_freqs.entry(tok).or_insert(0);
                *entry = entry.saturating_add(1);
                doc.doc_len = doc.doc_len.saturating_add(1);
            }
        }
    }
    doc
}

/// Checks whether a row contains the exact adjacent `phrase_words` inside at least one
/// indexed column (never matching across column boundaries).
pub fn row_contains_phrase(
    idx: &IndexDef,
    word_collation: Option<Collation>,
    row: &[Value],
    phrase_words: &[String],
) -> bool {
    if phrase_words.is_empty() {
        return false;
    }
    for col_idx in fulltext_col_indices(idx) {
        if let Some(Value::Text(s)) = row.get(col_idx) {
            let words = tokenize_raw_words_as(s, word_collation);
            if words.len() >= phrase_words.len()
                && words.windows(phrase_words.len()).any(|w| w == phrase_words)
            {
                return true;
            }
        }
    }
    false
}

/// Whether one column of the row has all `words` among `within` words that follow each other.
fn row_has_words_near(
    idx: &IndexDef,
    word_collation: Option<Collation>,
    row: &[Value],
    words: &[String],
    within: usize,
) -> bool {
    let wanted: BTreeSet<&String> = words.iter().collect();
    fulltext_col_indices(idx).into_iter().any(|col| {
        let Some(Value::Text(text)) = row.get(col) else {
            return false;
        };
        // The last place of each word: the oldest of them is where the span starts.
        let mut last: BTreeMap<&String, usize> = BTreeMap::new();
        let found = tokenize_raw_words_as(text, word_collation);
        found.iter().enumerate().any(|(at, word)| {
            let Some(word) = wanted.get(word) else {
                return false;
            };
            last.insert(word, at);
            last.len() == wanted.len()
                && last
                    .values()
                    .min()
                    .is_some_and(|&first| at - first < within)
        })
    })
}

/// Finds a `FULLTEXT` index on `schema` whose column set exactly matches `col_indices`
/// (order-insensitive, matching MySQL 8.4).
pub fn find_matching_fulltext_index(schema: &TableSchema, col_indices: &[usize]) -> Option<usize> {
    if col_indices.is_empty() {
        return None;
    }
    let mut target: Vec<usize> = col_indices.to_vec();
    target.sort_unstable();
    target.dedup();
    if target.len() != col_indices.len() {
        return None;
    }
    schema.indexes.iter().enumerate().find_map(|(pos, idx)| {
        if !idx.is_fulltext() {
            return None;
        }
        let mut idx_cols = fulltext_col_indices(idx);
        idx_cols.sort_unstable();
        (idx_cols == target).then_some(pos)
    })
}

// ============================================================================
// KV Abstraction (shared across in-memory BTreeMap and persistent BTree)
// ============================================================================

pub trait FtKvReader {
    fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError>;
    fn visit_range<F>(
        &mut self,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        visitor: F,
    ) -> Result<(), StorageError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<bool, StorageError>;
}

pub trait FtKvWriter: FtKvReader {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError>;
    fn delete(&mut self, key: &[u8]) -> Result<(), StorageError>;
}

pub struct BTreeMapFtReader<'a>(pub &'a BTreeMap<Vec<u8>, Vec<u8>>);

impl FtKvReader for BTreeMapFtReader<'_> {
    fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.0.get(key).cloned())
    }

    fn visit_range<F>(
        &mut self,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        mut visitor: F,
    ) -> Result<(), StorageError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<bool, StorageError>,
    {
        let lo = match start {
            None => Bound::Unbounded,
            Some(k) if start_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        let hi = match end {
            None => Bound::Unbounded,
            Some(k) if end_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        if let (Some(s), Some(e)) = (start, end)
            && (s > e || (s == e && (!start_inc || !end_inc)))
        {
            return Ok(());
        }
        for (k, v) in self.0.range::<[u8], _>((lo, hi)) {
            if !visitor(k.as_slice(), v.as_slice())? {
                break;
            }
        }
        Ok(())
    }
}

impl FtKvReader for BTreeMap<Vec<u8>, Vec<u8>> {
    fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(BTreeMap::get(self, key).cloned())
    }

    fn visit_range<F>(
        &mut self,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        visitor: F,
    ) -> Result<(), StorageError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<bool, StorageError>,
    {
        BTreeMapFtReader(self).visit_range(start, start_inc, end, end_inc, visitor)
    }
}

impl FtKvWriter for BTreeMap<Vec<u8>, Vec<u8>> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StorageError> {
        self.remove(key);
        Ok(())
    }
}

pub struct PersistentFtKv<'a, P: PageAccess + ?Sized> {
    pub pager: &'a mut P,
    pub root: u32,
}

impl<P: PageAccess + ?Sized> FtKvReader for PersistentFtKv<'_, P> {
    fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        BTree::get(self.pager, self.root, key)
    }

    fn visit_range<F>(
        &mut self,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        visitor: F,
    ) -> Result<(), StorageError>
    where
        F: FnMut(&[u8], &[u8]) -> Result<bool, StorageError>,
    {
        BTree::visit_range(
            self.pager, self.root, start, start_inc, end, end_inc, visitor,
        )
    }
}

impl<P: PageAccess + ?Sized> FtKvWriter for PersistentFtKv<'_, P> {
    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        let (new_root, _) = BTree::insert(self.pager, self.root, key, value, true)?;
        self.root = new_root;
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StorageError> {
        let (new_root, _) = BTree::delete(self.pager, self.root, key)?;
        self.root = new_root;
        Ok(())
    }
}

// ============================================================================
// Index Maintenance & Integrity Verification
// ============================================================================

pub fn read_header<R: FtKvReader + ?Sized>(kv: &mut R) -> Result<(u64, u64), StorageError> {
    match kv.get(&header_key())? {
        Some(bytes) => decode_header(&bytes),
        None => Ok((0, 0)),
    }
}

fn write_header<W: FtKvWriter + ?Sized>(
    kv: &mut W,
    doc_count: u64,
    total_tokens: u64,
) -> Result<(), StorageError> {
    if doc_count == 0 && total_tokens == 0 {
        kv.delete(&header_key())
    } else {
        let encoded = encode_header(doc_count, total_tokens);
        kv.put(&header_key(), &encoded)
    }
}

pub fn read_doc_len<R: FtKvReader + ?Sized>(
    kv: &mut R,
    locator: &[u8],
) -> Result<Option<u32>, StorageError> {
    match kv.get(&doc_meta_key(locator))? {
        Some(bytes) => Ok(Some(decode_u32_le(&bytes, "doc_len")?)),
        None => Ok(None),
    }
}

/// Inserts a row document's metadata and inverted postings, updating the `[0x00]` corpus header.
pub fn insert_doc<W: FtKvWriter + ?Sized>(
    kv: &mut W,
    idx: &IndexDef,
    word_collation: Option<Collation>,
    locator: &[u8],
    row: &[Value],
) -> Result<(), StorageError> {
    let doc = tokenize_row_doc(idx, word_collation, row, locator.len());
    let (doc_count, total_tokens) = read_header(kv)?;
    kv.put(&doc_meta_key(locator), &encode_u32_le(doc.doc_len))?;
    for (tok, tf) in doc.term_freqs {
        kv.put(&posting_key(&tok, locator), &encode_u32_le(tf))?;
    }
    write_header(
        kv,
        doc_count
            .checked_add(1)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: "FULLTEXT doc_count overflow".to_owned(),
            })?,
        total_tokens.saturating_add(u64::from(doc.doc_len)),
    )
}

/// Removes a row document's metadata and inverted postings, updating the `[0x00]` corpus header.
pub fn delete_doc<W: FtKvWriter + ?Sized>(
    kv: &mut W,
    idx: &IndexDef,
    word_collation: Option<Collation>,
    locator: &[u8],
    old_row: &[Value],
) -> Result<(), StorageError> {
    let doc = tokenize_row_doc(idx, word_collation, old_row, locator.len());
    let (doc_count, total_tokens) = read_header(kv)?;
    if doc_count == 0 {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "FULLTEXT index '{}' corpus header underflow on delete",
                idx.name
            ),
        });
    }
    let stored_len = read_doc_len(kv, locator)?.unwrap_or(doc.doc_len);
    for tok in doc.term_freqs.keys() {
        kv.delete(&posting_key(tok, locator))?;
    }
    kv.delete(&doc_meta_key(locator))?;
    let next_dc = doc_count - 1;
    let next_tt = if next_dc == 0 {
        0
    } else {
        total_tokens.saturating_sub(u64::from(stored_len))
    };
    write_header(kv, next_dc, next_tt)
}

/// Verifies internal FULLTEXT index invariants:
/// - only tags `0x00`, `0x01`, `0x02` exist
/// - header `doc_count == count(0x01) == primary_count`
/// - header `total_tokens == sum(0x01.doc_len) == sum(0x02.term_freq)`
pub fn verify_fulltext_index_invariants<R: FtKvReader + ?Sized>(
    kv: &mut R,
    index_name: &str,
    primary_count: u64,
) -> Result<(), StorageError> {
    let mut header: Option<(u64, u64)> = None;
    let mut doc_entries: u64 = 0;
    let mut doc_len_sum: u64 = 0;
    let mut posting_tf_sum: u64 = 0;
    let idx_name = index_name.to_owned();
    kv.visit_range(None, false, None, false, |k, v| {
        let Some(&tag) = k.first() else {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!("FULLTEXT index '{idx_name}' contains empty key"),
            });
        };
        match tag {
            TAG_HEADER => {
                if k.len() != 1 {
                    return Err(StorageError::CorruptPage {
                        page_id: 0,
                        reason: format!(
                            "FULLTEXT index '{idx_name}' has invalid header key length"
                        ),
                    });
                }
                header = Some(decode_header(v)?);
            }
            TAG_DOC_META => {
                let dl = decode_u32_le(v, "doc_len")?;
                doc_entries = doc_entries.saturating_add(1);
                doc_len_sum = doc_len_sum.saturating_add(u64::from(dl));
            }
            TAG_POSTING => {
                if !k[1..].contains(&0x00) {
                    return Err(StorageError::CorruptPage {
                        page_id: 0,
                        reason: format!(
                            "FULLTEXT index '{idx_name}' posting key missing 0x00 separator"
                        ),
                    });
                }
                let tf = decode_u32_le(v, "term_freq")?;
                posting_tf_sum = posting_tf_sum.saturating_add(u64::from(tf));
            }
            other => {
                return Err(StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!(
                        "FULLTEXT index '{idx_name}' has unknown key tag 0x{other:02X}"
                    ),
                });
            }
        }
        Ok(true)
    })?;

    let (hdr_docs, hdr_tokens) = header.unwrap_or((0, 0));
    if hdr_docs != doc_entries || doc_entries != primary_count {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "FULLTEXT index '{idx_name}' doc count mismatch: header={hdr_docs}, meta={doc_entries}, primary={primary_count}"
            ),
        });
    }
    if hdr_tokens != doc_len_sum || doc_len_sum != posting_tf_sum {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "FULLTEXT index '{idx_name}' token total mismatch: header={hdr_tokens}, meta_sum={doc_len_sum}, posting_sum={posting_tf_sum}"
            ),
        });
    }
    Ok(())
}

// ============================================================================
// Query Parsing & BM25 Scoring (with MVCC Delta Reconciliation)
// ============================================================================

/// Overlay representing uncommitted local writes and/or MVCC historical snapshot versions
/// relative to the committed FULLTEXT B+ tree.
pub struct FtMvccOverlay<'a> {
    pub idx: &'a IndexDef,
    /// Every modified locator mapped to `Some((visible_row, tokenized_doc))` or `None` if deleted.
    pub delta: BTreeMap<Vec<u8>, Option<(Vec<Value>, DocTokens)>>,
}

impl<'a> FtMvccOverlay<'a> {
    pub fn from_raw_delta(
        idx: &'a IndexDef,
        word_collation: Option<Collation>,
        raw_delta: BTreeMap<Vec<u8>, Option<Vec<Value>>>,
    ) -> Self {
        Self::from_raw_delta_with_loc_len(idx, word_collation, raw_delta, None)
    }

    /// Builds an MVCC delta overlay, optionally overriding the locator length used for the
    /// `MAX_WORD_KEY_BYTES` token budget (e.g., `Some(8)` on wide-PK `RowId` tables whose synthetic
    /// MVCC key `[0xFF || raw_pk]` is longer than the physical 8-byte RowID locator).
    pub fn from_raw_delta_with_loc_len(
        idx: &'a IndexDef,
        word_collation: Option<Collation>,
        raw_delta: BTreeMap<Vec<u8>, Option<Vec<Value>>>,
        loc_len_override: Option<usize>,
    ) -> Self {
        let mut delta = BTreeMap::new();
        for (loc, opt_row) in raw_delta {
            match opt_row {
                Some(row) => {
                    let budget_loc_len = loc_len_override.unwrap_or(loc.len());
                    let doc = tokenize_row_doc(idx, word_collation, &row, budget_loc_len);
                    delta.insert(loc, Some((row, doc)));
                }
                None => {
                    delta.insert(loc, None);
                }
            }
        }
        Self { idx, delta }
    }
}

fn effective_corpus_stats<R: FtKvReader + ?Sized>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
) -> Result<(u64, u64), StorageError> {
    let (mut doc_count, mut total_tokens) = read_header(kv)?;
    if let Some(ov) = overlay {
        for (loc, entry) in &ov.delta {
            if let Some(old_len) = read_doc_len(kv, loc)? {
                doc_count = doc_count.saturating_sub(1);
                total_tokens = total_tokens.saturating_sub(u64::from(old_len));
            }
            if let Some((_, doc)) = entry {
                doc_count = doc_count.saturating_add(1);
                total_tokens = total_tokens.saturating_add(u64::from(doc.doc_len));
            }
        }
    }
    Ok((doc_count, total_tokens))
}

fn effective_doc_len<R: FtKvReader + ?Sized>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
    locator: &[u8],
) -> Result<u32, StorageError> {
    if let Some(ov) = overlay
        && let Some(entry) = ov.delta.get(locator)
    {
        return Ok(entry.as_ref().map_or(0, |(_, d)| d.doc_len));
    }
    Ok(read_doc_len(kv, locator)?.unwrap_or(0))
}

fn load_term_postings<R: FtKvReader + ?Sized>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
    token: &str,
    cancel_check: &mut dyn FnMut() -> Result<(), StorageError>,
) -> Result<BTreeMap<Vec<u8>, u32>, StorageError> {
    let (start, end) = posting_token_bounds(token);
    let prefix_len = start.len();
    let mut postings = BTreeMap::new();
    let mut seen: usize = 0;
    kv.visit_range(Some(&start), true, Some(&end), false, |k, v| {
        if (seen & 0x3F) == 0 {
            cancel_check()?;
        }
        seen = seen.wrapping_add(1);
        if k.len() > prefix_len {
            let loc = &k[prefix_len..];
            let tf = decode_u32_le(v, "term_freq")?;
            postings.insert(loc.to_vec(), tf);
        }
        Ok(true)
    })?;
    if let Some(ov) = overlay {
        for (loc, entry) in &ov.delta {
            postings.remove(loc);
            if let Some((_, doc)) = entry
                && let Some(&tf) = doc.term_freqs.get(token)
            {
                postings.insert(loc.clone(), tf);
            }
        }
    }
    Ok(postings)
}

fn load_prefix_postings<R: FtKvReader + ?Sized>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
    prefix: &str,
    cancel_check: &mut dyn FnMut() -> Result<(), StorageError>,
) -> Result<BTreeMap<Vec<u8>, u32>, StorageError> {
    let (start, end, esc_len) = posting_prefix_bounds(prefix);
    let mut postings: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut seen: usize = 0;
    kv.visit_range(Some(&start), true, end.as_deref(), false, |k, v| {
        if (seen & 0x3F) == 0 {
            cancel_check()?;
        }
        seen = seen.wrapping_add(1);
        if k.len() > 1 + esc_len
            && let Some(sep_rel) = k[1 + esc_len..].iter().position(|&b| b == 0x00)
        {
            let loc = &k[1 + esc_len + sep_rel + 1..];
            if !loc.is_empty() {
                let tf = decode_u32_le(v, "term_freq")?;
                let slot = postings.entry(loc.to_vec()).or_insert(0);
                *slot = slot.saturating_add(tf);
            }
        }
        Ok(true)
    })?;
    if let Some(ov) = overlay {
        for (loc, entry) in &ov.delta {
            postings.remove(loc);
            if let Some((_, doc)) = entry {
                let mut sum_tf = 0u32;
                for (tok, &tf) in &doc.term_freqs {
                    if tok.starts_with(prefix) {
                        sum_tf = sum_tf.saturating_add(tf);
                    }
                }
                if sum_tf > 0 {
                    postings.insert(loc.clone(), sum_tf);
                }
            }
        }
    }
    Ok(postings)
}

#[inline]
fn bm25_contribution(tf: u32, doc_len: u32, avgdl: f64, doc_count: f64, df: f64) -> f64 {
    let idf = ((doc_count - df + 0.5) / (df + 0.5) + 1.0).ln();
    let tf_f = tf as f64;
    let dl_f = doc_len as f64;
    idf * (tf_f * (BM25_K1 + 1.0)) / (tf_f + BM25_K1 * (1.0 - BM25_B + BM25_B * dl_f / avgdl))
}

fn score_weighted_terms<R: FtKvReader + ?Sized>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
    weighted_terms: &BTreeMap<String, f64>,
    cancel_check: &mut dyn FnMut() -> Result<(), StorageError>,
) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
    if weighted_terms.is_empty() {
        return Ok(BTreeMap::new());
    }
    let (doc_count, total_tokens) = effective_corpus_stats(kv, overlay)?;
    if doc_count == 0 {
        return Ok(BTreeMap::new());
    }
    let n_f = doc_count as f64;
    let avgdl = if total_tokens > 0 {
        total_tokens as f64 / n_f
    } else {
        1.0
    };
    let mut doc_len_cache: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut scores: BTreeMap<Vec<u8>, f64> = BTreeMap::new();
    for (i, (term, &weight)) in weighted_terms.iter().enumerate() {
        cancel_check()?;
        if weight <= 0.0 {
            continue;
        }
        let postings = load_term_postings(kv, overlay, term, cancel_check)?;
        if postings.is_empty() {
            continue;
        }
        let df_f = postings.len() as f64;
        for (loc, tf) in postings {
            cancel_check()?;
            let dl = if let Some(&cached) = doc_len_cache.get(&loc) {
                cached
            } else {
                let len = effective_doc_len(kv, overlay, &loc)?;
                // Each posting list has unique locators. Only later terms can reuse this length.
                if i + 1 < weighted_terms.len() {
                    doc_len_cache.insert(loc.clone(), len);
                }
                len
            };
            let contrib = weight * bm25_contribution(tf, dl, avgdl, n_f, df_f);
            *scores.entry(loc).or_insert(0.0) += contrib;
        }
    }
    Ok(scores)
}

/// The documents that `query` finds, with a score other than 0. `fetch_base_row` reads the row of a
/// document that `overlay` does not have.
pub fn search<R, F>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
    idx: &IndexDef,
    word_collation: Option<Collation>,
    query: &FulltextQuery,
    mut fetch_base_row: F,
    cancel_check: &mut dyn FnMut() -> Result<(), StorageError>,
) -> Result<BTreeMap<Vec<u8>, f64>, StorageError>
where
    R: FtKvReader + ?Sized,
    F: FnMut(&mut R, &[u8]) -> Result<Option<Vec<Value>>, StorageError>,
{
    cancel_check()?;
    let mut search = Search {
        kv,
        overlay,
        idx,
        word_collation,
        doc_count: 0.0,
        avgdl: 1.0,
        fetch_base_row: &mut fetch_base_row,
        cancel_check,
        rows: BTreeMap::new(),
    };
    match query.mode {
        FulltextMode::Boolean => {
            let mut scores = search.clauses(&query.clauses)?;
            for score in scores.values_mut() {
                if *score == 0.0 {
                    *score = 1.0;
                }
            }
            Ok(scores)
        }
        FulltextMode::NaturalLanguage => {
            let (words, others) = weigh_words(&query.clauses);
            search.natural_language(&words, &others)
        }
        FulltextMode::NaturalLanguageQueryExpansion | FulltextMode::QueryExpansion => {
            search.query_expansion(&query.clauses)
        }
    }
}

/// The indexed words of a query in natural language mode with how often each is there, and its
/// clauses that are more than one word.
fn weigh_words(clauses: &[BooleanClause]) -> (BTreeMap<String, f64>, Vec<BooleanClause>) {
    let mut words = BTreeMap::new();
    let mut others = Vec::new();
    for clause in clauses {
        match &clause.term {
            BooleanTerm::Word {
                text,
                prefix: false,
            } => {
                if query::is_indexed(text) {
                    *words.entry(text.clone()).or_insert(0.0) += 1.0;
                }
            }
            _ => others.push(clause.clone()),
        }
    }
    (words, others)
}

struct Search<'s, 'o, R: ?Sized, F> {
    kv: &'s mut R,
    overlay: Option<&'s FtMvccOverlay<'o>>,
    idx: &'s IndexDef,
    word_collation: Option<Collation>,
    doc_count: f64,
    avgdl: f64,
    fetch_base_row: &'s mut F,
    cancel_check: &'s mut dyn FnMut() -> Result<(), StorageError>,
    rows: BTreeMap<Vec<u8>, Option<Vec<Value>>>,
}

impl<R, F> Search<'_, '_, R, F>
where
    R: FtKvReader + ?Sized,
    F: FnMut(&mut R, &[u8]) -> Result<Option<Vec<Value>>, StorageError>,
{
    /// The documents with any of `words` or `others`.
    fn natural_language(
        &mut self,
        words: &BTreeMap<String, f64>,
        others: &[BooleanClause],
    ) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
        let mut scores = score_weighted_terms(self.kv, self.overlay, words, self.cancel_check)?;
        for (loc, score) in self.clauses(others)? {
            *scores.entry(loc).or_insert(0.0) += score;
        }
        Ok(scores)
    }

    /// Searches again with the words of the documents that a first search finds best.
    fn query_expansion(
        &mut self,
        clauses: &[BooleanClause],
    ) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
        let (base_terms, others) = weigh_words(clauses);
        let pass1 = self.natural_language(&base_terms, &others)?;
        if pass1.is_empty() {
            return Ok(pass1);
        }
        // The words of a phrase are in the query too.
        let mut known: BTreeSet<&String> = base_terms.keys().collect();
        for clause in &others {
            if let BooleanTerm::Phrase { index_terms, .. } = &clause.term {
                known.extend(index_terms);
            }
        }

        // pass1 visits locators in ascending order. Insert after equal scores to preserve
        // that tie-break without copying or sorting the whole result set.
        let mut ranked: Vec<(&[u8], f64)> = Vec::with_capacity(QUERY_EXPANSION_TOP_DOCS);
        for (loc, &score) in &pass1 {
            let pos = ranked.partition_point(|(_, prior)| prior.total_cmp(&score).is_ge());
            if pos < QUERY_EXPANSION_TOP_DOCS {
                if ranked.len() == QUERY_EXPANSION_TOP_DOCS {
                    ranked.pop();
                }
                ranked.insert(pos, (loc, score));
            }
        }

        let mut exp_counts: BTreeMap<String, u32> = BTreeMap::new();
        for (loc, _) in ranked {
            (self.cancel_check)()?;
            let tokenized;
            let doc = match self.overlay.and_then(|ov| ov.delta.get(loc)) {
                Some(Some((_, doc))) => doc,
                Some(None) => continue,
                None => {
                    let Some(row) = (self.fetch_base_row)(self.kv, loc)? else {
                        continue;
                    };
                    tokenized = tokenize_row_doc(self.idx, self.word_collation, &row, loc.len());
                    &tokenized
                }
            };
            for (token, &freq) in &doc.term_freqs {
                if !known.contains(token) {
                    let slot = exp_counts.entry(token.clone()).or_insert(0);
                    *slot = slot.saturating_add(freq);
                }
            }
        }

        if exp_counts.is_empty() {
            return Ok(pass1);
        }

        let mut exp_ranked: Vec<(String, u32)> = exp_counts.into_iter().collect();
        exp_ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let max_cnt = exp_ranked[0].1.max(1) as f64;
        let mut expanded = base_terms;
        for (tok, cnt) in exp_ranked.into_iter().take(QUERY_EXPANSION_MAX_TERMS) {
            // Keep expansion terms weighted strictly below original query terms so exact matches lead.
            expanded.insert(tok, 0.5 * (cnt as f64 / max_cnt));
        }
        self.natural_language(&expanded, &others)
    }

    /// [`Self::group`] for the clauses of the whole query.
    fn clauses(
        &mut self,
        clauses: &[BooleanClause],
    ) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
        if clauses.is_empty() {
            return Ok(BTreeMap::new());
        }
        let (doc_count, total_tokens) = effective_corpus_stats(self.kv, self.overlay)?;
        if doc_count == 0 {
            return Ok(BTreeMap::new());
        }
        self.doc_count = doc_count as f64;
        if total_tokens > 0 {
            self.avgdl = total_tokens as f64 / self.doc_count;
        }
        self.group(clauses)
    }

    /// The documents that match `clauses` together, with their scores: every required clause, or
    /// without one any optional clause, and no prohibited one.
    fn group(&mut self, clauses: &[BooleanClause]) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
        let mut required: Option<BTreeMap<Vec<u8>, f64>> = None;
        let mut optional: BTreeMap<Vec<u8>, f64> = BTreeMap::new();
        let mut prohibited: BTreeSet<Vec<u8>> = BTreeSet::new();
        for clause in clauses {
            (self.cancel_check)()?;
            let found = self.term(&clause.term)?;
            match clause.op {
                BooleanOp::Required => {
                    required = Some(match required {
                        None => found,
                        Some(mut all) => {
                            all.retain(|loc, score| {
                                let more = found.get(loc);
                                *score += more.copied().unwrap_or(0.0);
                                more.is_some()
                            });
                            all
                        }
                    });
                }
                BooleanOp::Optional => {
                    for (loc, score) in found {
                        *optional.entry(loc).or_insert(0.0) += score;
                    }
                }
                BooleanOp::Prohibited => prohibited.extend(found.into_keys()),
            }
        }
        let mut out = match required {
            Some(mut all) => {
                for (loc, score) in &mut all {
                    *score += optional.get(loc).copied().unwrap_or(0.0);
                }
                all
            }
            None => optional,
        };
        out.retain(|loc, _| !prohibited.contains(loc));
        Ok(out)
    }

    fn term(&mut self, term: &BooleanTerm) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
        match term {
            BooleanTerm::Group(clauses) => self.group(clauses),
            BooleanTerm::Ranked(term, by) => {
                let mut found = self.term(term)?;
                for score in found.values_mut() {
                    *score += f64::from(*by);
                }
                Ok(found)
            }
            BooleanTerm::Word { text, prefix } => {
                let postings = if *prefix {
                    load_prefix_postings(self.kv, self.overlay, text, self.cancel_check)?
                } else {
                    load_term_postings(self.kv, self.overlay, text, self.cancel_check)?
                };
                self.score(postings)
            }
            BooleanTerm::Phrase {
                raw_words,
                index_terms,
            } => self.words_together(index_terms, raw_words, None),
            BooleanTerm::Near {
                index_terms,
                within,
            } => self.words_together(index_terms, index_terms, Some(*within)),
        }
    }

    /// The documents that have `words` one after the other, or `within` so many words in any order.
    /// Those of them that are in the index are `index_terms`.
    fn words_together(
        &mut self,
        index_terms: &[String],
        words: &[String],
        within: Option<usize>,
    ) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
        let mut acc: Option<BTreeMap<Vec<u8>, u32>> = None;
        for word in index_terms {
            let found = load_term_postings(self.kv, self.overlay, word, self.cancel_check)?;
            acc = Some(match acc {
                None => found,
                Some(mut all) => {
                    all.retain(|loc, tf| {
                        let more = found.get(loc);
                        *tf = tf.saturating_add(more.copied().unwrap_or(0));
                        more.is_some()
                    });
                    all
                }
            });
        }
        let mut postings = acc.unwrap_or_default();
        let mut absent = Vec::new();
        // The index is enough to find one word.
        for loc in postings.keys().filter(|_| words.len() > 1) {
            (self.cancel_check)()?;
            if !self.holds_phrase(loc, words, within)? {
                absent.push(loc.clone());
            }
        }
        for loc in absent {
            postings.remove(&loc);
        }
        self.score(postings)
    }

    fn holds_phrase(
        &mut self,
        loc: &[u8],
        words: &[String],
        within: Option<usize>,
    ) -> Result<bool, StorageError> {
        if !self.rows.contains_key(loc) {
            let row = match self.overlay.and_then(|ov| ov.delta.get(loc)) {
                Some(entry) => entry.as_ref().map(|(row, _)| row.clone()),
                None => (self.fetch_base_row)(self.kv, loc)?,
            };
            self.rows.insert(loc.to_vec(), row);
        }
        Ok(self.rows[loc].as_ref().is_some_and(|row| match within {
            Some(within) => row_has_words_near(self.idx, self.word_collation, row, words, within),
            None => row_contains_phrase(self.idx, self.word_collation, row, words),
        }))
    }

    fn score(
        &mut self,
        postings: BTreeMap<Vec<u8>, u32>,
    ) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
        let df = postings.len() as f64;
        let mut out = BTreeMap::new();
        for (loc, tf) in postings {
            (self.cancel_check)()?;
            let len = effective_doc_len(self.kv, self.overlay, &loc)?;
            let score = bm25_contribution(tf, len, self.avgdl, self.doc_count, df);
            out.insert(loc, score);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ColumnDef, TableSchema};
    use crate::storage::format::MAX_KEY_BYTES;
    use crate::types::ColumnType;

    type Tree = BTreeMap<Vec<u8>, Vec<u8>>;
    type Scores = Result<BTreeMap<Vec<u8>, f64>, StorageError>;

    fn parse(query: &str, mode: FulltextMode) -> FulltextQuery {
        FulltextQuery::parse(query, mode, None).expect(query)
    }

    fn eval_boolean_mode(
        tree: &mut Tree,
        idx: &IndexDef,
        query: &str,
        rows: impl FnMut(&mut Tree, &[u8]) -> Result<Option<Vec<Value>>, StorageError>,
    ) -> Scores {
        let query = parse(query, FulltextMode::Boolean);
        search(tree, None, idx, None, &query, rows, &mut || Ok(()))
    }

    fn eval_natural_language(
        tree: &mut Tree,
        query: &str,
        cancel_check: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Scores {
        let query = parse(query, FulltextMode::NaturalLanguage);
        let idx = sample_schema().1;
        search(
            tree,
            None,
            &idx,
            None,
            &query,
            |_, _| Ok(None),
            cancel_check,
        )
    }

    fn make_col(name: &str, col_type: ColumnType, not_null: bool, primary_key: bool) -> ColumnDef {
        ColumnDef {
            name: name.to_owned(),
            col_type,
            temporal_fsp: 0,
            not_null,
            primary_key,
            auto_increment: false,
            default_current_timestamp: false,
            default_current_timestamp_fsp: 0,
            collation: crate::collation::Collation::Utf8mb4Bin,
            zerofill: false,
            display_width: None,
            enum_values: Vec::new(),
            generated: None,
            extra: None,
        }
    }

    fn sample_schema() -> (TableSchema, IndexDef) {
        let mut schema = TableSchema {
            name: "docs".to_owned(),
            columns: vec![
                make_col("id", ColumnType::Int, true, true),
                make_col("title", ColumnType::Varchar(128), false, false),
                make_col("body", ColumnType::Text, false, false),
            ],
            pk_index: Some(0),
            pk_columns: vec![0],
            indexes: Vec::new(),
            column_defaults: vec![None, None, None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: crate::collation::Collation::Utf8mb4Bin,
            extra: None,
        };
        let mut idx = IndexDef::plain("ft_tb".to_owned(), vec![1, 2], false, 0);
        idx.kind = crate::catalog::IndexKind::Fulltext;
        schema.indexes.push(idx.clone());
        (schema, idx)
    }

    #[test]
    fn tokenize_and_stopwords() {
        let toks = tokenize_text("The Quick, brown fox_123 is in a database! WWW.com");
        assert_eq!(toks, vec!["quick", "brown", "fox_123", "database"]);
        assert_eq!(
            escape_token("a\0b\x01c"),
            vec![b'a', 0x01, 0x01, b'b', 0x01, 0x02, b'c']
        );
    }

    #[test]
    fn boolean_query_and_cross_column_phrase() {
        let (_schema, idx) = sample_schema();
        let mut tree: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let r1 = vec![
            Value::Int(1),
            Value::Text("rust database".to_owned()),
            Value::Text("engine for fast search".to_owned()),
        ];
        let r2 = vec![
            Value::Int(2),
            Value::Text("fast".to_owned()),
            Value::Text("database engine with rustacean tools".to_owned()),
        ];
        insert_doc(&mut tree, &idx, None, &[1], &r1).unwrap();
        insert_doc(&mut tree, &idx, None, &[2], &r2).unwrap();
        verify_fulltext_index_invariants(&mut tree, &idx.name, 2).unwrap();

        let rows = |_: &mut BTreeMap<Vec<u8>, Vec<u8>>,
                    loc: &[u8]|
         -> Result<Option<Vec<Value>>, StorageError> {
            Ok(match loc {
                [1] => Some(r1.clone()),
                [2] => Some(r2.clone()),
                _ => None,
            })
        };

        // Cross-column "database engine" must NOT match r1 (end of title + start of body)!
        let res = eval_boolean_mode(&mut tree, &idx, "\"database engine\"", rows).unwrap();
        assert_eq!(res.keys().cloned().collect::<Vec<_>>(), vec![vec![2]]);

        // Prefix wildcard rust* matches both r1 ("rust") and r2 ("rustacean").
        let res = eval_boolean_mode(&mut tree, &idx, "+rust* -fast", rows).unwrap();
        assert!(res.is_empty());
        let res = eval_boolean_mode(&mut tree, &idx, "+rust* -search", rows).unwrap();
        assert_eq!(res.keys().cloned().collect::<Vec<_>>(), vec![vec![2]]);

        // Prohibited-only query returns empty per MySQL 8.4.
        let res = eval_boolean_mode(&mut tree, &idx, "-search", rows).unwrap();
        assert!(res.is_empty());

        delete_doc(&mut tree, &idx, None, &[1], &r1).unwrap();
        verify_fulltext_index_invariants(&mut tree, &idx.name, 1).unwrap();
        // Single-row BM25 score must be strictly > 0.
        let nl = eval_natural_language(&mut tree, "rustacean", &mut || Ok(())).unwrap();
        assert!(nl.get(&vec![2]).copied().unwrap_or(0.0) > 0.0);
    }

    #[test]
    fn the_order_of_the_clauses_does_not_matter() {
        let (_, idx) = sample_schema();
        let mut tree = Tree::new();
        for (id, text) in [(1, "quick brown fox"), (2, "lazy dog"), (3, "brown bear")] {
            let row = [Value::Int(id), Value::Text(text.to_owned()), Value::Null];
            insert_doc(&mut tree, &idx, None, &[id as u8], &row).unwrap();
        }
        let rows = |_: &mut Tree, loc: &[u8]| {
            let text = ["quick brown fox", "lazy dog", "brown bear"][usize::from(loc[0]) - 1];
            Ok(Some(vec![
                Value::Null,
                Value::Text(text.to_owned()),
                Value::Null,
            ]))
        };
        for (one, other, expected) in [
            ("+fox (lazy dog)", "(lazy dog) +fox", vec![1]),
            ("+brown.fox lazy", "lazy +brown.fox", vec![1]),
            ("-lazy.cat dog bear", "dog bear -lazy.cat", vec![3]),
            ("\"quick brown\" b*", "b* \"quick brown\"", vec![1, 3]),
        ] {
            for query in [one, other] {
                let found = eval_boolean_mode(&mut tree, &idx, query, rows).unwrap();
                let found: Vec<u8> = found.into_keys().map(|loc| loc[0]).collect();
                assert_eq!(found, expected, "{query}");
            }
        }
    }

    #[test]
    fn expansion_keeps_the_best_five_and_breaks_ties_by_locator() {
        let (_, idx) = sample_schema();
        let mut tree = Tree::new();
        for id in 1..=7 {
            let text = if id == 7 { "coffee" } else { "coffee beans" };
            let row = [Value::Null, Value::Text(text.to_owned()), Value::Null];
            insert_doc(&mut tree, &idx, None, &[id], &row).unwrap();
        }
        let mut fetched = Vec::new();
        let query = parse("coffee", FulltextMode::QueryExpansion);
        search(
            &mut tree,
            None,
            &idx,
            None,
            &query,
            |_, loc| {
                fetched.push(loc[0]);
                Ok(None)
            },
            &mut || Ok(()),
        )
        .unwrap();
        assert_eq!(fetched, [7, 1, 2, 3, 4]);
    }

    #[test]
    fn query_expansion_reuses_tokens_for_synthetic_mvcc_locators() {
        let (_, idx) = sample_schema();
        let mut tree: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let related = vec![Value::Int(1), Value::Text("nebula".to_owned()), Value::Null];
        insert_doc(&mut tree, &idx, None, &[1], &related).unwrap();

        let mut synthetic = vec![0xff; 1540];
        synthetic[1] = 1;
        let seed = vec![
            Value::Int(2),
            Value::Text("quantum nebula".to_owned()),
            Value::Null,
        ];
        let overlay = FtMvccOverlay::from_raw_delta_with_loc_len(
            &idx,
            None,
            BTreeMap::from([(synthetic, Some(seed))]),
            Some(8),
        );
        let results = search(
            &mut tree,
            Some(&overlay),
            &idx,
            None,
            &parse("quantum", FulltextMode::QueryExpansion),
            |_, loc| Ok((loc == [1]).then(|| related.clone())),
            &mut || Ok(()),
        )
        .unwrap();
        assert!(results.contains_key(&[1][..]));
    }

    #[test]
    fn round1_unicode_boolean_cancel_and_wide_pk_overlay() {
        let (_schema, idx) = sample_schema();

        // Unicode combining-mark normalization: precomposed 'İ' and decomposed "I\u{0307}" fold identically.
        assert_eq!(
            tokenize_text("İstanbul I\u{0307}stanbul"),
            vec!["istanbul", "istanbul"]
        );
        assert_eq!(tokenize_text("İa"), Vec::<String>::new());

        let mut tree: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let r1 = vec![
            Value::Int(1),
            Value::Text("İstanbul guide".to_owned()),
            Value::Text("to be or not rust engine".to_owned()),
        ];
        insert_doc(&mut tree, &idx, None, &[1], &r1).unwrap();
        let rows = |_: &mut BTreeMap<Vec<u8>, Vec<u8>>,
                    loc: &[u8]|
         -> Result<Option<Vec<Value>>, StorageError> {
            Ok(if loc == [1] { Some(r1.clone()) } else { None })
        };

        // Precomposed/decomposed İstanbul match.
        assert_eq!(
            eval_natural_language(&mut tree, "istanbul", &mut || Ok(()))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            eval_natural_language(&mut tree, "İstanbul", &mut || Ok(()))
                .unwrap()
                .len(),
            1
        );

        // Duplicate +word +word and +word word produce identical score to single +word.
        let s_single = eval_boolean_mode(&mut tree, &idx, "+rust", rows).unwrap();
        let s_dup = eval_boolean_mode(&mut tree, &idx, "+rust +rust rust", rows).unwrap();
        assert_eq!(s_single, s_dup);

        // Stopword-only -"to be" is symmetric with +"to be" (does not exclude r1).
        assert!(
            eval_boolean_mode(&mut tree, &idx, "+\"to be\"", rows)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            eval_boolean_mode(&mut tree, &idx, "+rust -\"to be\"", rows)
                .unwrap()
                .len(),
            1
        );

        // Cancellation polling returns StorageError::QueryCancelled.
        let err =
            eval_natural_language(&mut tree, "rust", &mut || Err(StorageError::QueryCancelled))
                .unwrap_err();
        assert!(matches!(err, StorageError::QueryCancelled));

        // Wide-PK synthetic MVCC key without room for a token still preserves tokens when loc_len_override = Some(8).
        let mut synth = vec![0xFFu8];
        synth.resize(MAX_KEY_BYTES + 4, b'k');
        let mut delta = BTreeMap::new();
        delta.insert(synth.clone(), Some(r1));
        let ov_default = FtMvccOverlay::from_raw_delta(&idx, None, delta.clone());
        assert!(
            ov_default.delta[&synth]
                .as_ref()
                .unwrap()
                .1
                .term_freqs
                .is_empty()
        );
        let ov_wide = FtMvccOverlay::from_raw_delta_with_loc_len(&idx, None, delta, Some(8));
        assert!(
            ov_wide.delta[&synth]
                .as_ref()
                .unwrap()
                .1
                .term_freqs
                .contains_key("rust")
        );
    }
}
