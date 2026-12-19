use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use crate::catalog::{IndexDef, IndexKeyPart, TableSchema};
use crate::storage::btree::BTree;
use crate::storage::format::{MAX_KEY_BYTES, StorageError, next_prefix_key};
use crate::storage::pager::PageAccess;
use crate::types::Value;

/// Minimum token length (in Unicode scalar values) indexed by FULLTEXT.
pub const MIN_TOKEN_LEN: usize = 3;

/// Maximum token length (in Unicode scalar values), matching InnoDB's default `innodb_ft_max_token_size`.
pub const MAX_TOKEN_LEN: usize = 84;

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
    c.is_alphanumeric() || c == '_'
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
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, c) in text.char_indices() {
        if is_word_char(c) {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            out.push(text[s..idx].to_lowercase());
        }
    }
    if let Some(s) = start {
        out.push(text[s..].to_lowercase());
    }
    out
}

/// Tokenizes text into indexed FULLTEXT terms (lowercased, `MIN_TOKEN_LEN..=MAX_TOKEN_LEN`,
/// excluding InnoDB English stopwords).
pub fn tokenize_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut push_tok = |slice: &str| {
        let lower = slice.to_lowercase();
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
pub fn tokenize_row_doc(idx: &IndexDef, row: &[Value], locator_len: usize) -> DocTokens {
    let mut doc = DocTokens::default();
    for col_idx in fulltext_col_indices(idx) {
        if let Some(Value::Text(s)) = row.get(col_idx) {
            for tok in tokenize_text(s) {
                let esc_len = escape_token(&tok).len();
                if 2usize.saturating_add(esc_len).saturating_add(locator_len) > MAX_KEY_BYTES {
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
pub fn row_contains_phrase(idx: &IndexDef, row: &[Value], phrase_words: &[String]) -> bool {
    if phrase_words.is_empty() {
        return false;
    }
    for col_idx in fulltext_col_indices(idx) {
        if let Some(Value::Text(s)) = row.get(col_idx) {
            let words = tokenize_raw_words(s);
            if words.len() >= phrase_words.len()
                && words.windows(phrase_words.len()).any(|w| w == phrase_words)
            {
                return true;
            }
        }
    }
    false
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
    locator: &[u8],
    row: &[Value],
) -> Result<(), StorageError> {
    let doc = tokenize_row_doc(idx, row, locator.len());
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
    locator: &[u8],
    old_row: &[Value],
) -> Result<(), StorageError> {
    let doc = tokenize_row_doc(idx, old_row, locator.len());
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BooleanTerm {
    Word {
        text: String,
        prefix: bool,
    },
    Phrase {
        raw_words: Vec<String>,
        index_terms: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BooleanOp {
    Required,
    Prohibited,
    Optional,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BooleanClause {
    pub op: BooleanOp,
    pub term: BooleanTerm,
}

/// Parses a MySQL-style `IN BOOLEAN MODE` query string supporting `+word`, `-word`, `word`,
/// `word*`, `"exact phrase"`, `+"exact phrase"`, and `-"exact phrase"`.
pub fn parse_boolean_query(query: &str) -> Vec<BooleanClause> {
    let chars: Vec<(usize, char)> = query.char_indices().collect();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < chars.len() {
        let (_, c) = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        let op = match c {
            '+' => {
                i += 1;
                BooleanOp::Required
            }
            '-' => {
                i += 1;
                BooleanOp::Prohibited
            }
            _ => BooleanOp::Optional,
        };
        if i >= chars.len() {
            break;
        }
        if chars[i].1 == '"' {
            i += 1;
            let content_start = if i < chars.len() {
                chars[i].0
            } else {
                query.len()
            };
            while i < chars.len() && chars[i].1 != '"' {
                i += 1;
            }
            let content_end = if i < chars.len() {
                let end = chars[i].0;
                i += 1; // consume closing '"'
                end
            } else {
                query.len()
            };
            let phrase_slice = &query[content_start..content_end];
            let raw_words = tokenize_raw_words(phrase_slice);
            let index_terms = tokenize_text(phrase_slice);
            if !raw_words.is_empty() {
                out.push(BooleanClause {
                    op,
                    term: BooleanTerm::Phrase {
                        raw_words,
                        index_terms,
                    },
                });
            }
        } else if is_word_char(chars[i].1) {
            let word_start = chars[i].0;
            while i < chars.len() && is_word_char(chars[i].1) {
                i += 1;
            }
            let word_end = if i < chars.len() {
                chars[i].0
            } else {
                query.len()
            };
            let prefix = if i < chars.len() && chars[i].1 == '*' {
                i += 1;
                true
            } else {
                false
            };
            let lower = query[word_start..word_end].to_lowercase();
            let char_len = lower.chars().count();
            if prefix {
                if (1..=MAX_TOKEN_LEN).contains(&char_len) {
                    out.push(BooleanClause {
                        op,
                        term: BooleanTerm::Word {
                            text: lower,
                            prefix: true,
                        },
                    });
                }
            } else if (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&char_len) && !is_stopword(&lower) {
                out.push(BooleanClause {
                    op,
                    term: BooleanTerm::Word {
                        text: lower,
                        prefix: false,
                    },
                });
            }
        } else {
            // Skip stray punctuation/operators.
            i += 1;
        }
    }
    out
}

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
        raw_delta: BTreeMap<Vec<u8>, Option<Vec<Value>>>,
    ) -> Self {
        let mut delta = BTreeMap::new();
        for (loc, opt_row) in raw_delta {
            match opt_row {
                Some(row) => {
                    let doc = tokenize_row_doc(idx, &row, loc.len());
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
) -> Result<BTreeMap<Vec<u8>, u32>, StorageError> {
    let (start, end) = posting_token_bounds(token);
    let prefix_len = start.len();
    let mut postings = BTreeMap::new();
    kv.visit_range(Some(&start), true, Some(&end), false, |k, v| {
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
) -> Result<BTreeMap<Vec<u8>, u32>, StorageError> {
    let (start, end, esc_len) = posting_prefix_bounds(prefix);
    let mut postings: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    kv.visit_range(Some(&start), true, end.as_deref(), false, |k, v| {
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
    for (term, &weight) in weighted_terms {
        if weight <= 0.0 {
            continue;
        }
        let postings = load_term_postings(kv, overlay, term)?;
        if postings.is_empty() {
            continue;
        }
        let df_f = postings.len() as f64;
        for (loc, tf) in postings {
            let dl = if let Some(&cached) = doc_len_cache.get(&loc) {
                cached
            } else {
                let len = effective_doc_len(kv, overlay, &loc)?;
                doc_len_cache.insert(loc.clone(), len);
                len
            };
            let contrib = weight * bm25_contribution(tf, dl, avgdl, n_f, df_f);
            *scores.entry(loc).or_insert(0.0) += contrib;
        }
    }
    Ok(scores)
}

/// Evaluates `MATCH(...) AGAINST(query IN NATURAL LANGUAGE MODE)`.
pub fn eval_natural_language<R: FtKvReader + ?Sized>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
    query: &str,
) -> Result<BTreeMap<Vec<u8>, f64>, StorageError> {
    let mut weighted: BTreeMap<String, f64> = BTreeMap::new();
    for tok in tokenize_text(query) {
        *weighted.entry(tok).or_insert(0.0) += 1.0;
    }
    score_weighted_terms(kv, overlay, &weighted)
}

/// Evaluates `MATCH(...) AGAINST(query [IN NATURAL LANGUAGE MODE] WITH QUERY EXPANSION)`
/// using a 2-pass pseudo-relevance feedback expansion over the top pass-1 documents.
pub fn eval_query_expansion<R, F>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
    idx: &IndexDef,
    query: &str,
    mut fetch_base_row: F,
) -> Result<BTreeMap<Vec<u8>, f64>, StorageError>
where
    R: FtKvReader + ?Sized,
    F: FnMut(&mut R, &[u8]) -> Result<Option<Vec<Value>>, StorageError>,
{
    let mut base_terms: BTreeMap<String, f64> = BTreeMap::new();
    for tok in tokenize_text(query) {
        *base_terms.entry(tok).or_insert(0.0) += 1.0;
    }
    if base_terms.is_empty() {
        return Ok(BTreeMap::new());
    }
    let pass1 = score_weighted_terms(kv, overlay, &base_terms)?;
    if pass1.is_empty() {
        return Ok(pass1);
    }

    let mut ranked: Vec<(Vec<u8>, f64)> = pass1.into_iter().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut exp_counts: BTreeMap<String, u32> = BTreeMap::new();
    for (loc, _) in ranked.into_iter().take(QUERY_EXPANSION_TOP_DOCS) {
        let row_opt = if let Some(ov) = overlay
            && let Some(entry) = ov.delta.get(&loc)
        {
            entry.as_ref().map(|(r, _)| r.clone())
        } else {
            fetch_base_row(kv, &loc)?
        };
        if let Some(row) = row_opt {
            let doc = tokenize_row_doc(idx, &row, loc.len());
            for (tok, tf) in doc.term_freqs {
                if !base_terms.contains_key(&tok) {
                    let slot = exp_counts.entry(tok).or_insert(0);
                    *slot = slot.saturating_add(tf);
                }
            }
        }
    }

    if exp_counts.is_empty() {
        return score_weighted_terms(kv, overlay, &base_terms);
    }

    let mut exp_ranked: Vec<(String, u32)> = exp_counts.into_iter().collect();
    exp_ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let max_cnt = exp_ranked[0].1.max(1) as f64;
    let mut expanded = base_terms;
    for (tok, cnt) in exp_ranked.into_iter().take(QUERY_EXPANSION_MAX_TERMS) {
        // Keep expansion terms weighted strictly below original query terms so exact matches lead.
        expanded.insert(tok, 0.5 * (cnt as f64 / max_cnt));
    }
    score_weighted_terms(kv, overlay, &expanded)
}

/// Evaluates `MATCH(...) AGAINST(query IN BOOLEAN MODE)`.
/// Guarantees every matching document returns score `> 0.0` and non-matching documents are omitted.
pub fn eval_boolean_mode<R, F>(
    kv: &mut R,
    overlay: Option<&FtMvccOverlay<'_>>,
    idx: &IndexDef,
    query: &str,
    mut fetch_base_row: F,
) -> Result<BTreeMap<Vec<u8>, f64>, StorageError>
where
    R: FtKvReader + ?Sized,
    F: FnMut(&mut R, &[u8]) -> Result<Option<Vec<Value>>, StorageError>,
{
    let clauses = parse_boolean_query(query);
    if clauses.is_empty() {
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

    let mut required_postings: Vec<(BooleanTerm, BTreeMap<Vec<u8>, u32>)> = Vec::new();
    let mut optional_postings: Vec<(BooleanTerm, BTreeMap<Vec<u8>, u32>)> = Vec::new();
    let mut prohibited_words: Vec<BTreeMap<Vec<u8>, u32>> = Vec::new();
    let mut prohibited_phrases: Vec<Vec<String>> = Vec::new();

    // Load postings for every word/phrase clause up front.
    let load_clause_postings =
        |kv: &mut R, term: &BooleanTerm| -> Result<BTreeMap<Vec<u8>, u32>, StorageError> {
            match term {
                BooleanTerm::Word {
                    text,
                    prefix: false,
                } => load_term_postings(kv, overlay, text),
                BooleanTerm::Word { text, prefix: true } => load_prefix_postings(kv, overlay, text),
                BooleanTerm::Phrase { index_terms, .. } => {
                    if index_terms.is_empty() {
                        // Phrase contains only stopwords / < MIN_TOKEN_LEN words; no indexable anchor.
                        return Ok(BTreeMap::new());
                    }
                    let mut acc: Option<BTreeMap<Vec<u8>, u32>> = None;
                    for t in index_terms {
                        let p = load_term_postings(kv, overlay, t)?;
                        if p.is_empty() {
                            return Ok(BTreeMap::new());
                        }
                        acc = Some(match acc {
                            None => p,
                            Some(prev) => {
                                let mut next = BTreeMap::new();
                                for (loc, tf1) in prev {
                                    if let Some(&tf2) = p.get(&loc) {
                                        next.insert(loc, tf1.saturating_add(tf2));
                                    }
                                }
                                if next.is_empty() {
                                    return Ok(BTreeMap::new());
                                }
                                next
                            }
                        });
                    }
                    Ok(acc.unwrap_or_default())
                }
            }
        };

    for clause in clauses {
        match clause.op {
            BooleanOp::Required => {
                let p = load_clause_postings(kv, &clause.term)?;
                if p.is_empty() {
                    return Ok(BTreeMap::new());
                }
                required_postings.push((clause.term, p));
            }
            BooleanOp::Optional => {
                let p = load_clause_postings(kv, &clause.term)?;
                optional_postings.push((clause.term, p));
            }
            BooleanOp::Prohibited => match clause.term {
                BooleanTerm::Word { .. } => {
                    prohibited_words.push(load_clause_postings(kv, &clause.term)?);
                }
                BooleanTerm::Phrase { raw_words, .. } => {
                    prohibited_phrases.push(raw_words);
                }
            },
        }
    }

    // Build initial candidate locator set (MySQL 8.4: prohibited-only returns empty).
    let mut candidates: BTreeSet<Vec<u8>> = if !required_postings.is_empty() {
        let mut iter = required_postings.iter();
        let mut set: BTreeSet<Vec<u8>> =
            iter.next().expect("non-empty").1.keys().cloned().collect();
        for (_, p) in iter {
            set.retain(|loc| p.contains_key(loc));
            if set.is_empty() {
                return Ok(BTreeMap::new());
            }
        }
        set
    } else if !optional_postings.is_empty() {
        let mut set = BTreeSet::new();
        for (_, p) in &optional_postings {
            set.extend(p.keys().cloned());
        }
        set
    } else {
        return Ok(BTreeMap::new());
    };

    // Exclude prohibited words via posting lists.
    for p in &prohibited_words {
        candidates.retain(|loc| !p.contains_key(loc));
    }
    if candidates.is_empty() {
        return Ok(BTreeMap::new());
    }

    let need_rows = !prohibited_phrases.is_empty()
        || required_postings
            .iter()
            .any(|(t, _)| matches!(t, BooleanTerm::Phrase { .. }))
        || optional_postings
            .iter()
            .any(|(t, _)| matches!(t, BooleanTerm::Phrase { .. }));

    let mut row_cache: BTreeMap<Vec<u8>, Option<Vec<Value>>> = BTreeMap::new();
    let mut doc_len_cache: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
    let mut scores: BTreeMap<Vec<u8>, f64> = BTreeMap::new();

    for loc in candidates {
        if need_rows {
            let row_opt = if let Some(cached) = row_cache.get(&loc) {
                cached.clone()
            } else {
                let fetched = if let Some(ov) = overlay
                    && let Some(entry) = ov.delta.get(&loc)
                {
                    entry.as_ref().map(|(r, _)| r.clone())
                } else {
                    fetch_base_row(kv, &loc)?
                };
                row_cache.insert(loc.clone(), fetched.clone());
                fetched
            };
            let Some(row) = row_opt else {
                continue;
            };
            // Check prohibited phrases.
            if prohibited_phrases
                .iter()
                .any(|pw| row_contains_phrase(idx, &row, pw))
            {
                continue;
            }
            // Check required phrases.
            let all_req_ok = required_postings.iter().all(|(term, _)| match term {
                BooleanTerm::Word { .. } => true,
                BooleanTerm::Phrase { raw_words, .. } => row_contains_phrase(idx, &row, raw_words),
            });
            if !all_req_ok {
                continue;
            }
            // If there were no required clauses, ensure at least one optional clause truly matches.
            if required_postings.is_empty() {
                let any_opt_ok = optional_postings.iter().any(|(term, p)| {
                    if !p.contains_key(&loc) {
                        return false;
                    }
                    match term {
                        BooleanTerm::Word { .. } => true,
                        BooleanTerm::Phrase { raw_words, .. } => {
                            row_contains_phrase(idx, &row, raw_words)
                        }
                    }
                });
                if !any_opt_ok {
                    continue;
                }
            }
        }

        let dl = if let Some(&cached) = doc_len_cache.get(&loc) {
            cached
        } else {
            let len = effective_doc_len(kv, overlay, &loc)?;
            doc_len_cache.insert(loc.clone(), len);
            len
        };

        let mut total_score = 0.0f64;
        for (term, p) in &required_postings {
            if let Some(&tf) = p.get(&loc) {
                let phrase_ok = match term {
                    BooleanTerm::Word { .. } => true,
                    BooleanTerm::Phrase { .. } => true, // already verified above
                };
                if phrase_ok {
                    total_score += bm25_contribution(tf, dl, avgdl, n_f, p.len() as f64);
                }
            }
        }
        for (term, p) in &optional_postings {
            if let Some(&tf) = p.get(&loc) {
                let ok = match term {
                    BooleanTerm::Word { .. } => true,
                    BooleanTerm::Phrase { raw_words, .. } => row_cache
                        .get(&loc)
                        .and_then(|o| o.as_ref())
                        .is_some_and(|r| row_contains_phrase(idx, r, raw_words)),
                };
                if ok {
                    total_score += bm25_contribution(tf, dl, avgdl, n_f, p.len() as f64);
                }
            }
        }
        scores.insert(loc, if total_score > 0.0 { total_score } else { 1.0 });
    }

    Ok(scores)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ColumnDef, TableSchema};
    use crate::types::ColumnType;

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
            comment: None,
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
        insert_doc(&mut tree, &idx, &[1], &r1).unwrap();
        insert_doc(&mut tree, &idx, &[2], &r2).unwrap();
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
        let res = eval_boolean_mode(&mut tree, None, &idx, "\"database engine\"", rows).unwrap();
        assert_eq!(res.keys().cloned().collect::<Vec<_>>(), vec![vec![2]]);

        // Prefix wildcard rust* matches both r1 ("rust") and r2 ("rustacean").
        let res = eval_boolean_mode(&mut tree, None, &idx, "+rust* -fast", rows).unwrap();
        assert!(res.is_empty());
        let res = eval_boolean_mode(&mut tree, None, &idx, "+rust* -search", rows).unwrap();
        assert_eq!(res.keys().cloned().collect::<Vec<_>>(), vec![vec![2]]);

        // Prohibited-only query returns empty per MySQL 8.4.
        let res = eval_boolean_mode(&mut tree, None, &idx, "-search", rows).unwrap();
        assert!(res.is_empty());

        delete_doc(&mut tree, &idx, &[1], &r1).unwrap();
        verify_fulltext_index_invariants(&mut tree, &idx.name, 1).unwrap();
        // Single-row BM25 score must be strictly > 0.
        let nl = eval_natural_language(&mut tree, None, "rustacean").unwrap();
        assert!(nl.get(&vec![2]).copied().unwrap_or(0.0) > 0.0);
    }
}
