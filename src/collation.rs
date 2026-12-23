//! Pure-Rust Unicode collation engine supporting MySQL 8.4 `utf8mb4_*` and `binary` collations.
//!
//! Zero external dependencies; preserves strict equivalence between [`Collation::cmp_str`] and
//! lexicographic comparison of [`Collation::sort_key`] across all supported collations.

use std::borrow::Cow;
use std::cmp::Ordering;

use crate::error::{ErrorCategory, Span, SqlError};

/// Supported character set collations with MySQL 8.4 wire protocol collation IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Collation {
    /// Wire ID `46` (`utf8mb4_bin`): codepoint/UTF-8 byte order, `NO PAD`.
    /// Default for backward compatibility with V1–V7 catalogs and existing tests.
    #[default]
    Utf8mb4Bin,
    /// Wire ID `255` (`utf8mb4_0900_ai_ci`): case-insensitive, accent-insensitive, `NO PAD`.
    Utf8mb40900AiCi,
    /// Wire ID `224` (`utf8mb4_unicode_ci`): case-insensitive, accent-insensitive, `PAD SPACE`.
    Utf8mb4UnicodeCi,
    /// Wire ID `45` (`utf8mb4_general_ci`): case-insensitive, accent-insensitive, `PAD SPACE`,
    /// legacy `ß -> s` folding.
    Utf8mb4GeneralCi,
    /// Wire ID `278` (`utf8mb4_0900_as_cs`): accent-sensitive, case-sensitive multi-level UCA
    /// order, `NO PAD`.
    Utf8mb40900AsCs,
    /// Wire ID `309` (`utf8mb4_0900_bin`): codepoint/UTF-8 byte order, `NO PAD`.
    Utf8mb40900Bin,
    /// Wire ID `63` (`binary`): raw bytes, `NO PAD`.
    Binary,
}

/// All supported collations in canonical display order.
pub const ALL_COLLATIONS: [Collation; 7] = [
    Collation::Utf8mb4Bin,
    Collation::Utf8mb40900AiCi,
    Collation::Utf8mb4UnicodeCi,
    Collation::Utf8mb4GeneralCi,
    Collation::Utf8mb40900AsCs,
    Collation::Utf8mb40900Bin,
    Collation::Binary,
];

impl Collation {
    /// Parses a collation name (ASCII case-insensitive).
    pub fn from_name(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "utf8mb4_bin" => Some(Self::Utf8mb4Bin),
            "utf8mb4_0900_ai_ci" => Some(Self::Utf8mb40900AiCi),
            "utf8mb4_unicode_ci" => Some(Self::Utf8mb4UnicodeCi),
            "utf8mb4_general_ci" => Some(Self::Utf8mb4GeneralCi),
            "utf8mb4_0900_as_cs" => Some(Self::Utf8mb40900AsCs),
            "utf8mb4_0900_bin" => Some(Self::Utf8mb40900Bin),
            "binary" => Some(Self::Binary),
            _ => None,
        }
    }

    /// Resolves a MySQL wire protocol collation ID.
    pub const fn from_wire_id(id: u16) -> Option<Self> {
        match id {
            46 => Some(Self::Utf8mb4Bin),
            255 => Some(Self::Utf8mb40900AiCi),
            224 => Some(Self::Utf8mb4UnicodeCi),
            45 => Some(Self::Utf8mb4GeneralCi),
            278 => Some(Self::Utf8mb40900AsCs),
            309 => Some(Self::Utf8mb40900Bin),
            63 => Some(Self::Binary),
            _ => None,
        }
    }

    /// Returns the MySQL 8.4 wire protocol collation ID.
    pub const fn wire_id(self) -> u16 {
        match self {
            Self::Utf8mb4Bin => 46,
            Self::Utf8mb40900AiCi => 255,
            Self::Utf8mb4UnicodeCi => 224,
            Self::Utf8mb4GeneralCi => 45,
            Self::Utf8mb40900AsCs => 278,
            Self::Utf8mb40900Bin => 309,
            Self::Binary => 63,
        }
    }

    /// Returns the canonical lowercase MySQL collation name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Utf8mb4Bin => "utf8mb4_bin",
            Self::Utf8mb40900AiCi => "utf8mb4_0900_ai_ci",
            Self::Utf8mb4UnicodeCi => "utf8mb4_unicode_ci",
            Self::Utf8mb4GeneralCi => "utf8mb4_general_ci",
            Self::Utf8mb40900AsCs => "utf8mb4_0900_as_cs",
            Self::Utf8mb40900Bin => "utf8mb4_0900_bin",
            Self::Binary => "binary",
        }
    }

    /// Returns the owning character set name (`"utf8mb4"` or `"binary"`).
    pub const fn charset_name(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            _ => "utf8mb4",
        }
    }

    /// Returns `true` for binary / codepoint-order collations (`utf8mb4_bin`, `utf8mb4_0900_bin`, `binary`).
    pub const fn is_binary(self) -> bool {
        matches!(self, Self::Utf8mb4Bin | Self::Utf8mb40900Bin | Self::Binary)
    }

    /// Returns `true` for case-insensitive collations.
    pub const fn is_ci(self) -> bool {
        matches!(
            self,
            Self::Utf8mb40900AiCi | Self::Utf8mb4UnicodeCi | Self::Utf8mb4GeneralCi
        )
    }

    /// Returns `true` for `PAD SPACE` collations (`utf8mb4_unicode_ci`, `utf8mb4_general_ci`).
    pub const fn is_pad_space(self) -> bool {
        matches!(self, Self::Utf8mb4UnicodeCi | Self::Utf8mb4GeneralCi)
    }

    /// Returns the MySQL `PAD_ATTRIBUTE` string (`"PAD SPACE"` or `"NO PAD"`).
    pub const fn pad_attribute(self) -> &'static str {
        if self.is_pad_space() {
            "PAD SPACE"
        } else {
            "NO PAD"
        }
    }

    /// Returns `true` for the default collation of its charset (`utf8mb4_bin` is RustSQL's compat default).
    pub const fn is_default_for_charset(self) -> bool {
        matches!(self, Self::Utf8mb4Bin | Self::Binary)
    }

    /// Returns the sort key byte sequence such that for ALL `a, b: &str`,
    /// `self.cmp_str(a, b) == self.sort_key(a).cmp(&self.sort_key(b))`.
    ///
    /// Note on `PAD SPACE` collations (`utf8mb4_unicode_ci`, `utf8mb4_general_ci`): trailing ASCII
    /// spaces (`0x20`) are stripped so `'a' == 'a '` holds consistently in comparisons and variable-
    /// length B+ tree index keys; control characters `< 0x20` following a shorter string therefore
    /// sort after the shorter string rather than before a conceptual trailing `0x20` pad, while
    /// keeping `cmp_str(a, b) == sort_key(a).cmp(&sort_key(b))` exact for all inputs.
    pub fn sort_key<'a>(&self, s: &'a str) -> Cow<'a, [u8]> {
        match self {
            Self::Utf8mb4Bin | Self::Utf8mb40900Bin | Self::Binary => Cow::Borrowed(s.as_bytes()),
            Self::Utf8mb40900AiCi => fold_ci_ai_bytes(s, false),
            Self::Utf8mb4UnicodeCi => fold_ci_ai_bytes(s.trim_end_matches(' '), false),
            Self::Utf8mb4GeneralCi => fold_ci_ai_bytes(s.trim_end_matches(' '), true),
            Self::Utf8mb40900AsCs => Cow::Owned(encode_as_cs_sort_key(s)),
        }
    }

    /// Compares two strings according to this collation.
    ///
    /// Strictly matches `self.sort_key(a).cmp(&self.sort_key(b))`.
    pub fn cmp_str(&self, a: &str, b: &str) -> Ordering {
        match self {
            Self::Utf8mb4Bin | Self::Utf8mb40900Bin | Self::Binary => {
                a.as_bytes().cmp(b.as_bytes())
            }
            Self::Utf8mb40900AiCi => {
                if a.is_ascii() && b.is_ascii() {
                    cmp_ascii_ci(a.as_bytes(), b.as_bytes())
                } else {
                    self.sort_key(a).cmp(&self.sort_key(b))
                }
            }
            Self::Utf8mb4UnicodeCi | Self::Utf8mb4GeneralCi => {
                let ta = a.trim_end_matches(' ');
                let tb = b.trim_end_matches(' ');
                if ta.is_ascii() && tb.is_ascii() {
                    cmp_ascii_ci(ta.as_bytes(), tb.as_bytes())
                } else {
                    self.sort_key(a).cmp(&self.sort_key(b))
                }
            }
            Self::Utf8mb40900AsCs => {
                if a.is_ascii() && b.is_ascii() {
                    cmp_ascii_as_cs(a.as_bytes(), b.as_bytes())
                } else {
                    self.sort_key(a).cmp(&self.sort_key(b))
                }
            }
        }
    }

    /// Tests equality of two strings under this collation.
    #[inline]
    pub fn eq_str(&self, a: &str, b: &str) -> bool {
        self.cmp_str(a, b) == Ordering::Equal
    }

    /// Evaluates SQL `LIKE` matching under this collation (`%` matches 0+ units, `_` matches 1 unit).
    ///
    /// Note: MySQL `LIKE` compares character-by-character without `PAD SPACE` trailing space stripping.
    pub fn like_match(&self, text: &str, pattern: &str, escape: Option<char>) -> bool {
        self.like_pattern(pattern, escape).matches(text)
    }

    /// Prepares a `LIKE` pattern that is matched against many strings.
    pub fn like_pattern(&self, pattern: &str, escape: Option<char>) -> LikePattern {
        let folds_ascii_case = !self.is_binary() && *self != Self::Utf8mb40900AsCs;
        let tokens = match self {
            Self::Utf8mb4Bin | Self::Utf8mb40900Bin | Self::Binary => {
                LikeTokens::Exact(parse_like_pattern_chars(pattern, escape))
            }
            Self::Utf8mb40900AiCi | Self::Utf8mb4UnicodeCi | Self::Utf8mb4GeneralCi => {
                let general = matches!(self, Self::Utf8mb4GeneralCi);
                LikeTokens::Folded {
                    general,
                    tokens: parse_like_pattern_chars_ci_ai(pattern, escape, general),
                }
            }
            Self::Utf8mb40900AsCs => {
                LikeTokens::Units(parse_like_pattern_units_as_cs(pattern, escape))
            }
        };
        LikePattern {
            ascii: pattern
                .is_ascii()
                .then(|| AsciiLike::new(pattern, escape, folds_ascii_case)),
            tokens,
        }
    }

    /// Finds the 1-based character position of `needle` in `haystack` starting at `start_1based`
    /// (returns `0` if not found; empty `needle` returns `start_1based` if in range else `0` per MySQL).
    pub fn locate_char_pos(&self, haystack: &str, needle: &str, start_1based: usize) -> usize {
        if start_1based == 0 {
            return 0;
        }
        let h_chars: Vec<char> = haystack.chars().collect();
        let start_idx = start_1based - 1;
        if needle.is_empty() {
            return if start_idx <= h_chars.len() {
                start_1based
            } else {
                0
            };
        }
        if start_idx >= h_chars.len() {
            return 0;
        }
        if self.is_binary() {
            let n_chars: Vec<char> = needle.chars().collect();
            if n_chars.len() > h_chars.len() - start_idx {
                return 0;
            }
            for i in start_idx..=(h_chars.len() - n_chars.len()) {
                if h_chars[i..i + n_chars.len()] == n_chars[..] {
                    return i + 1;
                }
            }
            return 0;
        }

        if matches!(self, Self::Utf8mb40900AsCs) {
            return locate_char_pos_as_cs(haystack, needle, start_1based);
        }

        // Pre-fold haystack once into contiguous cluster-aligned folded bytes so matching runs in
        // O(N + M) typical / O(N*M) worst case with zero per-position re-folding allocations.
        let general_ci = matches!(self, Self::Utf8mb4GeneralCi);
        let n_key = fold_ci_ai_bytes(needle, general_ci);
        if n_key.is_empty() {
            // Combining-mark-only needle carries zero weight under accent-insensitive collations.
            return start_1based;
        }
        let mut h_folded: Vec<u8> = Vec::with_capacity(haystack.len());
        let mut cluster_starts: Vec<(usize, usize)> = Vec::with_capacity(h_chars.len() + 1);
        for (idx, &ch) in h_chars.iter().enumerate() {
            if is_combining_mark(ch) {
                continue;
            }
            cluster_starts.push((idx + 1, h_folded.len()));
            let (base, _, _) = decompose_char(ch, general_ci);
            h_folded.extend_from_slice(base.as_bytes());
        }
        let total_folded = h_folded.len();
        if n_key.len() > total_folded || cluster_starts.is_empty() {
            return 0;
        }
        let mut is_boundary = vec![false; total_folded + 1];
        for &(_, off) in &cluster_starts {
            is_boundary[off] = true;
        }
        is_boundary[total_folded] = true;

        let n_bytes = n_key.as_ref();
        for &(char_pos_1based, b_start) in &cluster_starts {
            if char_pos_1based < start_1based {
                continue;
            }
            let Some(b_end) = b_start.checked_add(n_bytes.len()) else {
                break;
            };
            if b_end > total_folded {
                break;
            }
            if is_boundary[b_end] && &h_folded[b_start..b_end] == n_bytes {
                return char_pos_1based;
            }
        }
        0
    }
}

struct AsCsClusters {
    char_pos_1based: Vec<usize>,
    l1_starts: Vec<usize>,
    l2_starts: Vec<usize>,
    l1: Vec<u8>,
    l2: Vec<u8>,
    l3: Vec<u8>,
}

fn build_as_cs_clusters(s: &str) -> AsCsClusters {
    let mut char_pos_1based = Vec::new();
    let mut l1_starts = Vec::new();
    let mut l2_starts = Vec::new();
    let mut l1 = Vec::with_capacity(s.len());
    let mut l2 = Vec::with_capacity(s.len());
    let mut l3 = Vec::new();
    let mut accents: Vec<u16> = Vec::new();
    let mut chars = s.chars().enumerate().peekable();
    while let Some((idx, ch)) = chars.next() {
        char_pos_1based.push(idx + 1);
        l1_starts.push(l1.len());
        l2_starts.push(l2.len());
        if is_combining_mark(ch) {
            accents.clear();
            accents.push(ch as u16);
            while let Some(&(_, next)) = chars.peek() {
                if is_combining_mark(next) {
                    accents.push(next as u16);
                    chars.next();
                } else {
                    break;
                }
            }
            accents.sort_unstable();
            push_accents_l2(&mut l2, &accents);
            l3.push(0x01);
            continue;
        }
        let (base, acc, is_upper) = decompose_char(ch, false);
        for &b in base.as_bytes() {
            push_escaped_byte(&mut l1, b);
        }
        accents.clear();
        if acc != 0 {
            accents.push(acc);
        }
        if let Some(extra) = extra_combining_accent(ch) {
            accents.push(extra);
        }
        while let Some(&(_, next)) = chars.peek() {
            if is_combining_mark(next) {
                accents.push(next as u16);
                chars.next();
            } else {
                break;
            }
        }
        accents.sort_unstable();
        push_accents_l2(&mut l2, &accents);
        l3.push(if is_upper { 0x02 } else { 0x01 });
    }
    l1_starts.push(l1.len());
    l2_starts.push(l2.len());
    AsCsClusters {
        char_pos_1based,
        l1_starts,
        l2_starts,
        l1,
        l2,
        l3,
    }
}

fn locate_char_pos_as_cs(haystack: &str, needle: &str, start_1based: usize) -> usize {
    let n = build_as_cs_clusters(needle);
    let n_count = n.l3.len();
    if n_count == 0 {
        return start_1based;
    }
    let h = build_as_cs_clusters(haystack);
    let h_count = h.l3.len();
    if n_count > h_count {
        return 0;
    }
    for i in 0..=(h_count - n_count) {
        let pos_1based = h.char_pos_1based[i];
        if pos_1based < start_1based {
            continue;
        }
        let j = i + n_count;
        if h.l1[h.l1_starts[i]..h.l1_starts[j]] == n.l1[..]
            && h.l2[h.l2_starts[i]..h.l2_starts[j]] == n.l2[..]
            && h.l3[i..j] == n.l3[..]
        {
            return pos_1based;
        }
    }
    0
}

/// MySQL expression collation coercibility levels (lower value wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Coercibility {
    Explicit = 0,
    None = 1,
    Implicit = 2,
    SysConst = 3,
    Coercible = 4,
    Numeric = 5,
    Ignorable = 6,
}

/// Derived collation attached to an expression during semantic analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DerivedCollation {
    pub collation: Collation,
    pub coercibility: Coercibility,
}

impl DerivedCollation {
    pub const fn new(collation: Collation, coercibility: Coercibility) -> Self {
        Self {
            collation,
            coercibility,
        }
    }

    pub const fn numeric() -> Self {
        Self {
            collation: Collation::Binary,
            coercibility: Coercibility::Numeric,
        }
    }

    pub const fn ignorable() -> Self {
        Self {
            collation: Collation::Binary,
            coercibility: Coercibility::Ignorable,
        }
    }
}

/// MySQL's collation aggregation of two operands of a string expression. The lower coercibility
/// wins; at equal coercibility a binary string, then a `_bin` collation, wins. Two other implicit
/// collations give `utf8mb4_bin` with no derivation ([`Coercibility::None`]), which a string
/// function may return but a comparison rejects. Two explicit ones raise `1267 / HY000`.
pub fn aggregate_collations(
    a: DerivedCollation,
    b: DerivedCollation,
    span: Option<Span>,
) -> Result<DerivedCollation, SqlError> {
    if a.coercibility == Coercibility::Ignorable {
        return Ok(b);
    }
    if b.coercibility == Coercibility::Ignorable {
        return Ok(a);
    }
    if b.coercibility == Coercibility::Numeric {
        return Ok(a);
    }
    if a.coercibility == Coercibility::Numeric {
        return Ok(b);
    }

    match a.coercibility.cmp(&b.coercibility) {
        Ordering::Less => Ok(a),
        Ordering::Greater => Ok(b),
        Ordering::Equal => {
            if a.collation == b.collation {
                return Ok(a);
            }
            if a.coercibility == Coercibility::Explicit {
                return Err(illegal_mix(a, b, span));
            }
            if a.collation == Collation::Binary {
                return Ok(a);
            }
            if b.collation == Collation::Binary {
                return Ok(b);
            }
            if a.collation.is_binary() {
                return Ok(a);
            }
            if b.collation.is_binary() {
                return Ok(b);
            }
            if a.coercibility <= Coercibility::Implicit {
                return Ok(DerivedCollation::new(
                    Collation::Utf8mb4Bin,
                    Coercibility::None,
                ));
            }
            // SysConst/Coercible tie: keep left deterministically.
            Ok(a)
        }
    }
}

/// Resolves the collation for a comparison (or any operation that needs one collation) between two
/// operands, raising MySQL `1267 / HY000` ("Illegal mix of collations") when there is none.
pub fn resolve_binary_collation(
    a: DerivedCollation,
    b: DerivedCollation,
    span: Option<Span>,
) -> Result<DerivedCollation, SqlError> {
    let result = aggregate_collations(a, b, span)?;
    if result.coercibility == Coercibility::None
        && a.coercibility != Coercibility::Numeric
        && b.coercibility != Coercibility::Numeric
    {
        return Err(illegal_mix(a, b, span));
    }
    Ok(result)
}

fn illegal_mix(a: DerivedCollation, b: DerivedCollation, span: Option<Span>) -> SqlError {
    SqlError::new(
        ErrorCategory::TypeError,
        1267,
        "HY000",
        format!(
            "Illegal mix of collations ({},{}) and ({},{}) for operation",
            a.collation.name(),
            coercibility_name(a.coercibility),
            b.collation.name(),
            coercibility_name(b.coercibility),
        ),
        span,
    )
}

const fn coercibility_name(c: Coercibility) -> &'static str {
    match c {
        Coercibility::Explicit => "EXPLICIT",
        Coercibility::None => "NONE",
        Coercibility::Implicit => "IMPLICIT",
        Coercibility::SysConst => "SYSCONST",
        Coercibility::Coercible => "COERCIBLE",
        Coercibility::Numeric => "NUMERIC",
        Coercibility::Ignorable => "IGNORABLE",
    }
}

// ============================================================================
// Pure-Rust ASCII fast paths
// ============================================================================

#[inline]
fn cmp_ascii_ci(a: &[u8], b: &[u8]) -> Ordering {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        let ord = a[i].to_ascii_lowercase().cmp(&b[i].to_ascii_lowercase());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

#[inline]
fn cmp_ascii_as_cs(a: &[u8], b: &[u8]) -> Ordering {
    // Matches `encode_as_cs_sort_key` strictly for pure ASCII strings:
    // L1: ASCII lowercased bytes, L2: all 0x01 (same length as L1), L3: 'a' for non-upper / 'A' for upper.
    match cmp_ascii_ci(a, b) {
        Ordering::Equal => {
            for (&ba, &bb) in a.iter().zip(b.iter()) {
                let ca = u8::from(ba.is_ascii_uppercase());
                let cb = u8::from(bb.is_ascii_uppercase());
                match ca.cmp(&cb) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            Ordering::Equal
        }
        ord => ord,
    }
}

// ============================================================================
// Unicode accent stripping, case folding & ligature tables
// ============================================================================

#[inline]
fn is_combining_mark(ch: char) -> bool {
    matches!(ch, '\u{0300}'..='\u{036F}')
}

/// Returns `(base_str, accent_code, is_upper)` for a single character.
///
/// `accent_code == 0` means no diacritic; non-zero values identify distinct accents for `as_cs`.
fn decompose_char(ch: char, general_ci: bool) -> (Cow<'static, str>, u16, bool) {
    if ch.is_ascii() {
        let upper = ch.is_ascii_uppercase();
        let lower = ch.to_ascii_lowercase();
        let s: &'static str = ASCII_LOWER_STR[lower as usize];
        return (Cow::Borrowed(s), 0, upper);
    }

    // German sharp s & ligatures.
    match ch {
        'ß' => {
            return (Cow::Borrowed(if general_ci { "s" } else { "ss" }), 0, false);
        }
        'ẞ' => {
            return (Cow::Borrowed(if general_ci { "s" } else { "ss" }), 0, true);
        }
        'Æ' => return (Cow::Borrowed("ae"), 0, true),
        'æ' => return (Cow::Borrowed("ae"), 0, false),
        'Œ' => return (Cow::Borrowed("oe"), 0, true),
        'œ' => return (Cow::Borrowed("oe"), 0, false),
        'Ĳ' => return (Cow::Borrowed("ij"), 0, true),
        'ĳ' => return (Cow::Borrowed("ij"), 0, false),
        'ﬀ' => return (Cow::Borrowed("ff"), 0, false),
        'ﬁ' => return (Cow::Borrowed("fi"), 0, false),
        'ﬂ' => return (Cow::Borrowed("fl"), 0, false),
        'ﬃ' => return (Cow::Borrowed("ffi"), 0, false),
        'ﬄ' => return (Cow::Borrowed("ffl"), 0, false),
        // Cyrillic Yo -> Ye (Russian ё / Ё sort with е).
        'Ё' => return (Cow::Borrowed("е"), 0x0308, true),
        'ё' => return (Cow::Borrowed("е"), 0x0308, false),
        _ => {}
    }

    // Latin-1 Supplement (U+00C0..=U+00FF)
    if let Some((base, acc, upper)) = latin1_decompose(ch) {
        return (Cow::Borrowed(base), acc, upper);
    }
    // Latin Extended-A (U+0100..=U+017F)
    if let Some((base, acc, upper)) = latin_ext_a_decompose(ch) {
        return (Cow::Borrowed(base), acc, upper);
    }
    // Common Latin Extended-B (U+0180..=U+024F)
    if let Some((base, acc, upper)) = latin_ext_b_decompose(ch) {
        return (Cow::Borrowed(base), acc, upper);
    }
    // Greek monotonic accents (U+0386..=U+03CE)
    if let Some((base, acc, upper)) = greek_decompose(ch) {
        return (Cow::Borrowed(base), acc, upper);
    }

    let is_upper = ch.is_uppercase();
    if is_upper {
        let mut lower_iter = ch.to_lowercase();
        let first = lower_iter.next().unwrap_or(ch);
        if lower_iter.next().is_none() {
            let mut s = String::with_capacity(first.len_utf8());
            s.push(first);
            return (Cow::Owned(s), 0, true);
        }
        let s: String = ch.to_lowercase().collect();
        return (Cow::Owned(s), 0, true);
    }

    let mut s = String::with_capacity(ch.len_utf8());
    s.push(ch);
    (Cow::Owned(s), 0, false)
}

const ASCII_LOWER_STR: [&str; 128] = [
    "\x00", "\x01", "\x02", "\x03", "\x04", "\x05", "\x06", "\x07", "\x08", "\t", "\n", "\x0b",
    "\x0c", "\r", "\x0e", "\x0f", "\x10", "\x11", "\x12", "\x13", "\x14", "\x15", "\x16", "\x17",
    "\x18", "\x19", "\x1a", "\x1b", "\x1c", "\x1d", "\x1e", "\x1f", " ", "!", "\"", "#", "$", "%",
    "&", "'", "(", ")", "*", "+", ",", "-", ".", "/", "0", "1", "2", "3", "4", "5", "6", "7", "8",
    "9", ":", ";", "<", "=", ">", "?", "@", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k",
    "l", "m", "n", "o", "p", "q", "r", "s", "t", "u", "v", "w", "x", "y", "z", "[", "\\", "]", "^",
    "_", "`", "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q",
    "r", "s", "t", "u", "v", "w", "x", "y", "z", "{", "|", "}", "~", "\x7f",
];

fn latin1_decompose(ch: char) -> Option<(&'static str, u16, bool)> {
    // Accent tags match Unicode combining mark codepoints for canonical equivalence.
    Some(match ch {
        'À' => ("a", 0x0300, true),
        'Á' => ("a", 0x0301, true),
        'Â' => ("a", 0x0302, true),
        'Ã' => ("a", 0x0303, true),
        'Ä' => ("a", 0x0308, true),
        'Å' => ("a", 0x030A, true),
        'Ç' => ("c", 0x0327, true),
        'È' => ("e", 0x0300, true),
        'É' => ("e", 0x0301, true),
        'Ê' => ("e", 0x0302, true),
        'Ë' => ("e", 0x0308, true),
        'Ì' => ("i", 0x0300, true),
        'Í' => ("i", 0x0301, true),
        'Î' => ("i", 0x0302, true),
        'Ï' => ("i", 0x0308, true),
        'Ð' => ("d", 0x0335, true),
        'Ñ' => ("n", 0x0303, true),
        'Ò' => ("o", 0x0300, true),
        'Ó' => ("o", 0x0301, true),
        'Ô' => ("o", 0x0302, true),
        'Õ' => ("o", 0x0303, true),
        'Ö' => ("o", 0x0308, true),
        'Ø' => ("o", 0x0338, true),
        'Ù' => ("u", 0x0300, true),
        'Ú' => ("u", 0x0301, true),
        'Û' => ("u", 0x0302, true),
        'Ü' => ("u", 0x0308, true),
        'Ý' => ("y", 0x0301, true),
        'Þ' => ("th", 0, true),
        'à' => ("a", 0x0300, false),
        'á' => ("a", 0x0301, false),
        'â' => ("a", 0x0302, false),
        'ã' => ("a", 0x0303, false),
        'ä' => ("a", 0x0308, false),
        'å' => ("a", 0x030A, false),
        'ç' => ("c", 0x0327, false),
        'è' => ("e", 0x0300, false),
        'é' => ("e", 0x0301, false),
        'ê' => ("e", 0x0302, false),
        'ë' => ("e", 0x0308, false),
        'ì' => ("i", 0x0300, false),
        'í' => ("i", 0x0301, false),
        'î' => ("i", 0x0302, false),
        'ï' => ("i", 0x0308, false),
        'ð' => ("d", 0x0335, false),
        'ñ' => ("n", 0x0303, false),
        'ò' => ("o", 0x0300, false),
        'ó' => ("o", 0x0301, false),
        'ô' => ("o", 0x0302, false),
        'õ' => ("o", 0x0303, false),
        'ö' => ("o", 0x0308, false),
        'ø' => ("o", 0x0338, false),
        'ù' => ("u", 0x0300, false),
        'ú' => ("u", 0x0301, false),
        'û' => ("u", 0x0302, false),
        'ü' => ("u", 0x0308, false),
        'ý' => ("y", 0x0301, false),
        'þ' => ("th", 0, false),
        'ÿ' => ("y", 0x0308, false),
        _ => return None,
    })
}

fn latin_ext_a_decompose(ch: char) -> Option<(&'static str, u16, bool)> {
    Some(match ch {
        'Ā' => ("a", 0x0304, true),
        'ā' => ("a", 0x0304, false),
        'Ă' => ("a", 0x0306, true),
        'ă' => ("a", 0x0306, false),
        'Ą' => ("a", 0x0328, true),
        'ą' => ("a", 0x0328, false),
        'Ć' => ("c", 0x0301, true),
        'ć' => ("c", 0x0301, false),
        'Ĉ' => ("c", 0x0302, true),
        'ĉ' => ("c", 0x0302, false),
        'Ċ' => ("c", 0x0307, true),
        'ċ' => ("c", 0x0307, false),
        'Č' => ("c", 0x030C, true),
        'č' => ("c", 0x030C, false),
        'Ď' => ("d", 0x030C, true),
        'ď' => ("d", 0x030C, false),
        'Đ' => ("d", 0x0335, true),
        'đ' => ("d", 0x0335, false),
        'Ē' => ("e", 0x0304, true),
        'ē' => ("e", 0x0304, false),
        'Ĕ' => ("e", 0x0306, true),
        'ĕ' => ("e", 0x0306, false),
        'Ė' => ("e", 0x0307, true),
        'ė' => ("e", 0x0307, false),
        'Ę' => ("e", 0x0328, true),
        'ę' => ("e", 0x0328, false),
        'Ě' => ("e", 0x030C, true),
        'ě' => ("e", 0x030C, false),
        'Ĝ' => ("g", 0x0302, true),
        'ĝ' => ("g", 0x0302, false),
        'Ğ' => ("g", 0x0306, true),
        'ğ' => ("g", 0x0306, false),
        'Ġ' => ("g", 0x0307, true),
        'ġ' => ("g", 0x0307, false),
        'Ģ' => ("g", 0x0327, true),
        'ģ' => ("g", 0x0327, false),
        'Ĥ' => ("h", 0x0302, true),
        'ĥ' => ("h", 0x0302, false),
        'Ħ' => ("h", 0x0335, true),
        'ħ' => ("h", 0x0335, false),
        'Ĩ' => ("i", 0x0303, true),
        'ĩ' => ("i", 0x0303, false),
        'Ī' => ("i", 0x0304, true),
        'ī' => ("i", 0x0304, false),
        'Ĭ' => ("i", 0x0306, true),
        'ĭ' => ("i", 0x0306, false),
        'Į' => ("i", 0x0328, true),
        'į' => ("i", 0x0328, false),
        'İ' => ("i", 0x0307, true),
        'ı' => ("i", 0, false),
        'Ĵ' => ("j", 0x0302, true),
        'ĵ' => ("j", 0x0302, false),
        'Ķ' => ("k", 0x0327, true),
        'ķ' => ("k", 0x0327, false),
        'Ĺ' => ("l", 0x0301, true),
        'ĺ' => ("l", 0x0301, false),
        'Ļ' => ("l", 0x0327, true),
        'ļ' => ("l", 0x0327, false),
        'Ľ' => ("l", 0x030C, true),
        'ľ' => ("l", 0x030C, false),
        'Ŀ' => ("l", 0x00B7, true),
        'ŀ' => ("l", 0x00B7, false),
        'Ł' => ("l", 0x0338, true),
        'ł' => ("l", 0x0338, false),
        'Ń' => ("n", 0x0301, true),
        'ń' => ("n", 0x0301, false),
        'Ņ' => ("n", 0x0327, true),
        'ņ' => ("n", 0x0327, false),
        'Ň' => ("n", 0x030C, true),
        'ň' => ("n", 0x030C, false),
        'Ō' => ("o", 0x0304, true),
        'ō' => ("o", 0x0304, false),
        'Ŏ' => ("o", 0x0306, true),
        'ŏ' => ("o", 0x0306, false),
        'Ő' => ("o", 0x030B, true),
        'ő' => ("o", 0x030B, false),
        'Ŕ' => ("r", 0x0301, true),
        'ŕ' => ("r", 0x0301, false),
        'Ŗ' => ("r", 0x0327, true),
        'ŗ' => ("r", 0x0327, false),
        'Ř' => ("r", 0x030C, true),
        'ř' => ("r", 0x030C, false),
        'Ś' => ("s", 0x0301, true),
        'ś' => ("s", 0x0301, false),
        'Ŝ' => ("s", 0x0302, true),
        'ŝ' => ("s", 0x0302, false),
        'Ş' => ("s", 0x0327, true),
        'ş' => ("s", 0x0327, false),
        'Š' => ("s", 0x030C, true),
        'š' => ("s", 0x030C, false),
        'Ţ' => ("t", 0x0327, true),
        'ţ' => ("t", 0x0327, false),
        'Ť' => ("t", 0x030C, true),
        'ť' => ("t", 0x030C, false),
        'Ŧ' => ("t", 0x0335, true),
        'ŧ' => ("t", 0x0335, false),
        'Ũ' => ("u", 0x0303, true),
        'ũ' => ("u", 0x0303, false),
        'Ū' => ("u", 0x0304, true),
        'ū' => ("u", 0x0304, false),
        'Ŭ' => ("u", 0x0306, true),
        'ŭ' => ("u", 0x0306, false),
        'Ů' => ("u", 0x030A, true),
        'ů' => ("u", 0x030A, false),
        'Ű' => ("u", 0x030B, true),
        'ű' => ("u", 0x030B, false),
        'Ų' => ("u", 0x0328, true),
        'ų' => ("u", 0x0328, false),
        'Ŵ' => ("w", 0x0302, true),
        'ŵ' => ("w", 0x0302, false),
        'Ŷ' => ("y", 0x0302, true),
        'ŷ' => ("y", 0x0302, false),
        'Ÿ' => ("y", 0x0308, true),
        'Ź' => ("z", 0x0301, true),
        'ź' => ("z", 0x0301, false),
        'Ż' => ("z", 0x0307, true),
        'ż' => ("z", 0x0307, false),
        'Ž' => ("z", 0x030C, true),
        'ž' => ("z", 0x030C, false),
        _ => return None,
    })
}

fn latin_ext_b_decompose(ch: char) -> Option<(&'static str, u16, bool)> {
    Some(match ch {
        'Ǎ' => ("a", 0x030C, true),
        'ǎ' => ("a", 0x030C, false),
        'Ǐ' => ("i", 0x030C, true),
        'ǐ' => ("i", 0x030C, false),
        'Ǒ' => ("o", 0x030C, true),
        'ǒ' => ("o", 0x030C, false),
        'Ǔ' => ("u", 0x030C, true),
        'ǔ' => ("u", 0x030C, false),
        'Ș' => ("s", 0x0326, true),
        'ș' => ("s", 0x0326, false),
        'Ț' => ("t", 0x0326, true),
        'ț' => ("t", 0x0326, false),
        'Ǻ' => ("a", 0x030A, true),
        'ǻ' => ("a", 0x030A, false),
        'Ǽ' => ("ae", 0x0301, true),
        'ǽ' => ("ae", 0x0301, false),
        'Ǿ' => ("o", 0x0338, true),
        'ǿ' => ("o", 0x0338, false),
        _ => return None,
    })
}

#[inline]
const fn extra_combining_accent(ch: char) -> Option<u16> {
    // Greek vowels with both dialytika (U+0308) and tonos (U+0301).
    match ch {
        'ΐ' | 'ΰ' => Some(0x0301),
        _ => None,
    }
}

fn greek_decompose(ch: char) -> Option<(&'static str, u16, bool)> {
    Some(match ch {
        'Ά' => ("α", 0x0301, true),
        'Έ' => ("ε", 0x0301, true),
        'Ή' => ("η", 0x0301, true),
        'Ί' => ("ι", 0x0301, true),
        'Ό' => ("ο", 0x0301, true),
        'Ύ' => ("υ", 0x0301, true),
        'Ώ' => ("ω", 0x0301, true),
        'Ϊ' => ("ι", 0x0308, true),
        'Ϋ' => ("υ", 0x0308, true),
        'ά' => ("α", 0x0301, false),
        'έ' => ("ε", 0x0301, false),
        'ή' => ("η", 0x0301, false),
        'ί' => ("ι", 0x0301, false),
        'ό' => ("ο", 0x0301, false),
        'ύ' => ("υ", 0x0301, false),
        'ώ' => ("ω", 0x0301, false),
        'ϊ' => ("ι", 0x0308, false),
        'ϋ' => ("υ", 0x0308, false),
        'ΐ' => ("ι", 0x0308, false),
        'ΰ' => ("υ", 0x0308, false),
        'ς' => ("σ", 0, false),
        _ => return None,
    })
}

fn fold_ci_ai_bytes<'a>(s: &'a str, general_ci: bool) -> Cow<'a, [u8]> {
    if s.is_ascii() {
        if !s.bytes().any(|b| b.is_ascii_uppercase()) {
            return Cow::Borrowed(s.as_bytes());
        }
        let mut out = Vec::with_capacity(s.len());
        for b in s.bytes() {
            out.push(b.to_ascii_lowercase());
        }
        return Cow::Owned(out);
    }

    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        if is_combining_mark(ch) {
            continue;
        }
        let (base, _, _) = decompose_char(ch, general_ci);
        out.extend_from_slice(base.as_bytes());
    }
    Cow::Owned(out)
}

#[inline]
fn push_escaped_byte(out: &mut Vec<u8>, b: u8) {
    if b == 0x00 {
        out.push(0x00);
        out.push(0x01);
    } else {
        out.push(b);
    }
}

/// Encodes a multi-level `utf8mb4_0900_as_cs` sort key:
/// - Level 1: base folded bytes (`0x00` escaped as `0x00 0x01`), terminated by `0x00 0x00`.
/// - Level 2: canonical sorted combining mark codes per base cluster (`0x01` cluster terminator,
///   marks encoded as non-zero bytes `(code - 0x02FE)` or `(hi, lo)` shifted +2), terminated by
///   `0x00 0x00`.
/// - Level 3: case bits per base cluster (`0x01` = lower/caseless, `0x02` = upper).
fn encode_as_cs_sort_key(s: &str) -> Vec<u8> {
    if s.is_ascii() {
        let mut out = Vec::with_capacity(s.len() * 3 + 4);
        for b in s.bytes() {
            push_escaped_byte(&mut out, b.to_ascii_lowercase());
        }
        out.push(0x00);
        out.push(0x00);
        out.resize(out.len() + s.len(), 0x01);
        out.push(0x00);
        out.push(0x00);
        for b in s.bytes() {
            out.push(if b.is_ascii_uppercase() { 0x02 } else { 0x01 });
        }
        return out;
    }

    let mut l1 = Vec::with_capacity(s.len());
    let mut l2 = Vec::with_capacity(s.len());
    let mut l3 = Vec::with_capacity(s.len());

    let mut chars = s.chars().peekable();
    let mut accents: Vec<u16> = Vec::new();
    while let Some(ch) = chars.next() {
        if is_combining_mark(ch) {
            // Orphan leading combining mark: emit empty base cluster with mark only.
            accents.clear();
            accents.push(ch as u16);
            while let Some(&next) = chars.peek() {
                if is_combining_mark(next) {
                    accents.push(next as u16);
                    chars.next();
                } else {
                    break;
                }
            }
            accents.sort_unstable();
            push_accents_l2(&mut l2, &accents);
            l3.push(0x01);
            continue;
        }
        let (base, acc, is_upper) = decompose_char(ch, false);
        for &b in base.as_bytes() {
            push_escaped_byte(&mut l1, b);
        }
        accents.clear();
        if acc != 0 {
            accents.push(acc);
        }
        if let Some(extra) = extra_combining_accent(ch) {
            accents.push(extra);
        }
        while let Some(&next) = chars.peek() {
            if is_combining_mark(next) {
                accents.push(next as u16);
                chars.next();
            } else {
                break;
            }
        }
        accents.sort_unstable();
        push_accents_l2(&mut l2, &accents);
        l3.push(if is_upper { 0x02 } else { 0x01 });
    }

    let mut out = Vec::with_capacity(l1.len() + l2.len() + l3.len() + 4);
    out.extend_from_slice(&l1);
    out.push(0x00);
    out.push(0x00);
    out.extend_from_slice(&l2);
    out.push(0x00);
    out.push(0x00);
    out.extend_from_slice(&l3);
    out
}

#[inline]
fn push_accents_l2(l2: &mut Vec<u8>, accents: &[u16]) {
    for &mark in accents {
        // Encode mark codepoint as two non-zero bytes strictly >= 0x02 so 0x01 (no accent / end of
        // cluster) always sorts strictly before any combining mark.
        let hi = ((mark >> 8) as u8).saturating_add(2);
        let lo = (mark as u8).saturating_add(2);
        l2.push(hi);
        l2.push(lo);
    }
    l2.push(0x01);
}

// ============================================================================
// LIKE matching helpers
// ============================================================================

/// A parsed `LIKE` pattern, see [`Collation::like_pattern`].
#[derive(Debug, Clone)]
pub struct LikePattern {
    /// Matches ASCII strings byte by byte. `None` if the pattern has other characters.
    ascii: Option<AsciiLike>,
    tokens: LikeTokens,
}

#[derive(Debug, Clone)]
enum LikeTokens {
    Exact(Vec<LikePatChar>),
    Folded {
        general: bool,
        tokens: Vec<LikePatChar>,
    },
    Units(Vec<LikePatUnit>),
}

impl LikePattern {
    pub fn matches(&self, text: &str) -> bool {
        if let Some(ascii) = &self.ascii
            && text.is_ascii()
        {
            return ascii.matches(text.as_bytes());
        }
        match &self.tokens {
            LikeTokens::Exact(tokens) => {
                like_match_pat_chars(&text.chars().collect::<Vec<_>>(), tokens)
            }
            LikeTokens::Folded { general, tokens } => {
                like_match_pat_chars(&like_chars_ci_ai(text, *general), tokens)
            }
            LikeTokens::Units(tokens) => like_match_units(&like_units_as_cs(text), tokens),
        }
    }
}

/// An ASCII `LIKE` pattern cut at its `%` wildcards. In a part, `None` stands for `_`.
#[derive(Debug, Clone)]
struct AsciiLike {
    parts: Vec<Vec<Option<u8>>>,
    ignore_case: bool,
}

impl AsciiLike {
    fn new(pattern: &str, escape: Option<char>, ignore_case: bool) -> Self {
        let mut parts = vec![Vec::new()];
        for token in parse_like_pattern_chars(pattern, escape) {
            let part = parts.last_mut().expect("never empty");
            match token {
                LikePatChar::Percent => parts.push(Vec::new()),
                LikePatChar::Underscore => part.push(None),
                LikePatChar::Literal(ch) => {
                    let byte = ch as u8;
                    part.push(Some(if ignore_case {
                        byte.to_ascii_lowercase()
                    } else {
                        byte
                    }));
                }
            }
        }
        Self { parts, ignore_case }
    }

    #[inline]
    fn part_matches(&self, text: &[u8], part: &[Option<u8>]) -> bool {
        text.iter().zip(part).all(|(&t, p)| match p {
            None => true,
            Some(p) if self.ignore_case => t.to_ascii_lowercase() == *p,
            Some(p) => t == *p,
        })
    }

    fn matches(&self, text: &[u8]) -> bool {
        let (first, rest) = self.parts.split_first().expect("never empty");
        let Some((last, middle)) = rest.split_last() else {
            return text.len() == first.len() && self.part_matches(text, first);
        };
        if text.len() < first.len() + last.len() || !self.part_matches(text, first) {
            return false;
        }
        let end = text.len() - last.len();
        let mut pos = first.len();
        for part in middle {
            // The leftmost match leaves the most text for the parts that follow.
            let Some(found) = (pos..=end)
                .take_while(|p| p + part.len() <= end)
                .find(|&p| self.part_matches(&text[p..], part))
            else {
                return false;
            };
            pos = found + part.len();
        }
        self.part_matches(&text[end..], last)
    }
}

fn parse_like_pattern_chars(pattern: &str, escape: Option<char>) -> Vec<LikePatChar> {
    let mut out = Vec::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        out.push(if Some(ch) == escape && chars.peek().is_some() {
            LikePatChar::Literal(chars.next().expect("peeked"))
        } else if ch == '%' {
            LikePatChar::Percent
        } else if ch == '_' {
            LikePatChar::Underscore
        } else {
            LikePatChar::Literal(ch)
        });
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LikePatChar {
    Percent,
    Underscore,
    Literal(char),
}

fn like_chars_ci_ai(s: &str, general_ci: bool) -> Vec<char> {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        if is_combining_mark(ch) {
            continue;
        }
        let (base, _, _) = decompose_char(ch, general_ci);
        out.extend(base.chars());
    }
    out
}

fn parse_like_pattern_chars_ci_ai(
    pattern: &str,
    escape: Option<char>,
    general_ci: bool,
) -> Vec<LikePatChar> {
    let p_raw: Vec<char> = pattern.chars().collect();
    let mut out = Vec::with_capacity(p_raw.len());
    let mut idx = 0usize;
    while idx < p_raw.len() {
        let ch = p_raw[idx];
        if Some(ch) == escape && idx + 1 < p_raw.len() {
            let next = p_raw[idx + 1];
            idx += 2;
            if is_combining_mark(next) {
                continue;
            }
            let (base, _, _) = decompose_char(next, general_ci);
            for bch in base.chars() {
                out.push(LikePatChar::Literal(bch));
            }
        } else if ch == '%' {
            out.push(LikePatChar::Percent);
            idx += 1;
        } else if ch == '_' {
            out.push(LikePatChar::Underscore);
            idx += 1;
        } else if is_combining_mark(ch) {
            idx += 1;
        } else {
            let (base, _, _) = decompose_char(ch, general_ci);
            for bch in base.chars() {
                out.push(LikePatChar::Literal(bch));
            }
            idx += 1;
        }
    }
    out
}

fn like_match_pat_chars(text: &[char], pattern: &[LikePatChar]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && matches!(pattern[pi], LikePatChar::Percent) {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pattern.len()
            && match pattern[pi] {
                LikePatChar::Underscore => true,
                LikePatChar::Literal(lit) => text[ti] == lit,
                LikePatChar::Percent => false,
            }
        {
            ti += 1;
            pi += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && matches!(pattern[pi], LikePatChar::Percent) {
        pi += 1;
    }
    pi == pattern.len()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LikePatUnit {
    Percent,
    Underscore,
    Literal(Vec<u8>),
}

fn like_units_as_cs(s: &str) -> Vec<Vec<u8>> {
    let mut units = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        let mut cluster = String::new();
        cluster.push(ch);
        while let Some(&next) = chars.peek() {
            if is_combining_mark(next) {
                cluster.push(next);
                chars.next();
            } else {
                break;
            }
        }
        units.push(encode_as_cs_sort_key(&cluster));
    }
    units
}

fn parse_like_pattern_units_as_cs(pattern: &str, escape: Option<char>) -> Vec<LikePatUnit> {
    let mut out = Vec::new();
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        if Some(ch) == escape
            && let Some(next) = chars.next()
        {
            let mut cluster = String::new();
            cluster.push(next);
            while let Some(&m) = chars.peek() {
                if is_combining_mark(m) {
                    cluster.push(m);
                    chars.next();
                } else {
                    break;
                }
            }
            out.push(LikePatUnit::Literal(encode_as_cs_sort_key(&cluster)));
            continue;
        }
        if ch == '%' {
            out.push(LikePatUnit::Percent);
        } else if ch == '_' {
            out.push(LikePatUnit::Underscore);
        } else {
            let mut cluster = String::new();
            cluster.push(ch);
            while let Some(&m) = chars.peek() {
                if is_combining_mark(m) {
                    cluster.push(m);
                    chars.next();
                } else {
                    break;
                }
            }
            out.push(LikePatUnit::Literal(encode_as_cs_sort_key(&cluster)));
        }
    }
    out
}

fn like_match_units(text: &[Vec<u8>], pattern: &[LikePatUnit]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && matches!(pattern[pi], LikePatUnit::Percent) {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pattern.len()
            && match &pattern[pi] {
                LikePatUnit::Underscore => true,
                LikePatUnit::Literal(lit) => text[ti] == *lit,
                LikePatUnit::Percent => false,
            }
        {
            ti += 1;
            pi += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && matches!(pattern[pi], LikePatUnit::Percent) {
        pi += 1;
    }
    pi == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_like_matches_like_the_general_matcher() {
        let texts = [
            "", "a", "A", "ab", "aB", "abc", "aabab", "a%b", "a_b", "x\\y", "ba", "abab ab", "  ",
        ];
        let patterns = [
            "", "%", "_", "%%", "a", "A%", "%b", "%aB%", "a%b", "_b%", "%a_a%", "a\\%b", "a\\_b",
            "%ab%ab%", "ab%b", "%\\", "x\\\\y", "|%", "a|%b", "%_%_%", "ab ab", " %",
        ];
        for coll in [
            Collation::Utf8mb4Bin,
            Collation::Utf8mb40900AiCi,
            Collation::Utf8mb4GeneralCi,
            Collation::Utf8mb4UnicodeCi,
            Collation::Utf8mb40900AsCs,
        ] {
            for escape in [Some('\\'), Some('|'), None] {
                for pattern in patterns {
                    let fast = coll.like_pattern(pattern, escape);
                    let general = LikePattern {
                        ascii: None,
                        ..fast.clone()
                    };
                    for text in texts {
                        assert_eq!(
                            fast.matches(text),
                            general.matches(text),
                            "{coll:?} {text:?} LIKE {pattern:?} ESCAPE {escape:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn cmp_str_matches_sort_key_across_all_collations() {
        let samples = [
            "",
            " ",
            "   ",
            "\0",
            "\0a",
            "a\0",
            "a\0b",
            "a",
            "a ",
            "a  ",
            "A",
            "A ",
            "a\t",
            "ab",
            "a!",
            "b",
            "B",
            "cafe",
            "café",
            "cafe\u{0301}",
            "CAFÉ",
            "CAFE\u{0301}",
            "Straße",
            "strasse",
            "strase",
            "STRASSE",
            "æ",
            "ae",
            "AE",
            "œ",
            "oe",
            "ёлка",
            "елка",
            "Ёлка",
            "αλφα",
            "άλφα",
            "ΑΛΦΑ",
            "e",
            "E",
            "é",
            "É",
            "è",
            "f",
        ];

        for &col in &ALL_COLLATIONS {
            for &a in &samples {
                let ka = col.sort_key(a);
                for &b in &samples {
                    let kb = col.sort_key(b);
                    assert_eq!(
                        col.cmp_str(a, b),
                        ka.cmp(&kb),
                        "cmp_str != sort_key.cmp for {col:?} on {a:?} vs {b:?}"
                    );
                    assert_eq!(
                        col.cmp_str(a, b),
                        col.cmp_str(b, a).reverse(),
                        "antisymmetry failed for {col:?} on {a:?} vs {b:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn collation_semantics_accent_case_pad_and_ligatures() {
        assert!(Collation::Utf8mb40900AiCi.eq_str("café", "CAFE\u{0301}"));
        assert!(Collation::Utf8mb40900AiCi.eq_str("Straße", "STRASSE"));
        assert!(!Collation::Utf8mb40900AiCi.eq_str("a", "a "));
        assert!(Collation::Utf8mb40900AiCi.eq_str("ёлка", "ЕЛКА"));
        assert!(Collation::Utf8mb40900AiCi.eq_str("æther", "AETHER"));
        assert!(Collation::Utf8mb40900AiCi.eq_str("œuf", "OEUF"));
        assert!(Collation::Utf8mb40900AiCi.eq_str("άλφα", "ΑΛΦΑ"));

        assert!(Collation::Utf8mb4UnicodeCi.eq_str("a", "a  "));
        assert!(Collation::Utf8mb4UnicodeCi.eq_str("Straße", "strasse"));
        assert!(Collation::Utf8mb4GeneralCi.eq_str("a", "a  "));
        assert!(Collation::Utf8mb4GeneralCi.eq_str("Straße", "strase"));
        assert!(!Collation::Utf8mb4GeneralCi.eq_str("Straße", "strasse"));

        assert!(Collation::Utf8mb40900AsCs.eq_str("café", "cafe\u{0301}"));
        assert!(!Collation::Utf8mb40900AsCs.eq_str("café", "cafe"));
        assert!(!Collation::Utf8mb40900AsCs.eq_str("café", "CAFÉ"));
        assert_eq!(Collation::Utf8mb40900AsCs.cmp_str("e", "E"), Ordering::Less);
        assert_eq!(Collation::Utf8mb40900AsCs.cmp_str("E", "é"), Ordering::Less);
        assert_eq!(Collation::Utf8mb40900AsCs.cmp_str("é", "É"), Ordering::Less);
        assert_eq!(Collation::Utf8mb40900AsCs.cmp_str("É", "f"), Ordering::Less);

        assert!(!Collation::Utf8mb4Bin.eq_str("a", "A"));
        assert_eq!(Collation::Utf8mb4Bin.cmp_str("B", "a"), Ordering::Less);
        assert!(!Collation::Utf8mb4Bin.eq_str("a", "a "));
    }

    #[test]
    fn like_and_locate_and_coercibility() {
        assert!(Collation::Utf8mb40900AiCi.like_match("Café Latte", "%fe%", None));
        assert!(Collation::Utf8mb40900AiCi.like_match("Straße", "%ss%", None));
        assert!(!Collation::Utf8mb40900AiCi.like_match("a", "a ", None));
        assert!(!Collation::Utf8mb4UnicodeCi.like_match("a", "a ", None));
        assert!(Collation::Utf8mb40900AsCs.like_match("café", "cafe\u{0301}", None));
        assert!(!Collation::Utf8mb40900AsCs.like_match("café", "cafe", None));
        assert_eq!(
            Collation::Utf8mb40900AiCi.locate_char_pos("Café", "FE", 1),
            3
        );
        assert_eq!(
            Collation::Utf8mb40900AiCi.locate_char_pos("Straße", "SS", 1),
            5
        );
        assert_eq!(Collation::Utf8mb4Bin.locate_char_pos("Café", "FE", 1), 0);

        let a = DerivedCollation::new(Collation::Utf8mb4Bin, Coercibility::Implicit);
        let b = DerivedCollation::new(Collation::Utf8mb40900AiCi, Coercibility::Implicit);
        // As in MySQL, `_bin` wins over `_ci`; two different `_ci` collations do not mix.
        assert_eq!(resolve_binary_collation(a, b, None).unwrap(), a);
        assert_eq!(resolve_binary_collation(b, a, None).unwrap(), a);
        let general = DerivedCollation::new(Collation::Utf8mb4GeneralCi, Coercibility::Implicit);
        assert_eq!(
            resolve_binary_collation(general, b, None)
                .unwrap_err()
                .errno,
            1267
        );
        let none = aggregate_collations(general, b, None).unwrap();
        assert_eq!(none.coercibility, Coercibility::None);
        assert_eq!(
            resolve_binary_collation(none, a, None).unwrap_err().errno,
            1267
        );

        let bin = DerivedCollation::new(Collation::Binary, Coercibility::Implicit);
        assert_eq!(resolve_binary_collation(a, bin, None).unwrap(), bin);
        let exp = DerivedCollation::new(Collation::Utf8mb40900AiCi, Coercibility::Explicit);
        assert_eq!(resolve_binary_collation(a, exp, None).unwrap(), exp);
    }
}
