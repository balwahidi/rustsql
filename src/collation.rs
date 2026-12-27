//! MySQL 8.4's `utf8mb4_*` and `binary` collations.
//!
//! The weights of the characters are those of MySQL, see [`weights`]. [`Collation::cmp_str`] and the
//! order of [`Collation::sort_key`] are always the same.

use std::borrow::Cow;
use std::cmp::Ordering;

mod weights;

use weights::{General, Uca, general, uca_0900, uca_unicode};

use crate::catalog::NamedCollation;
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
            "utf8mb4_0900_bin" | "utf8mb4_nopad_bin" => Some(Self::Utf8mb40900Bin),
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

    fn table(self) -> Table {
        match self {
            Self::Utf8mb4Bin | Self::Utf8mb40900Bin | Self::Binary => Table::Bytes,
            Self::Utf8mb40900AiCi | Self::Utf8mb40900AsCs => Table::Uca(uca_0900()),
            Self::Utf8mb4UnicodeCi => Table::Uca(uca_unicode()),
            Self::Utf8mb4GeneralCi => Table::General(general()),
        }
    }

    /// Bytes that compare like the strings: `a.cmp_str(b) == sort_key(a).cmp(sort_key(b))`.
    pub fn sort_key<'a>(&self, s: &'a str) -> Cow<'a, [u8]> {
        if self.is_binary() {
            return Cow::Borrowed(s.as_bytes());
        }
        let mut out = Vec::with_capacity(s.len() + 2);
        self.push_sort_key(s, &mut out);
        Cow::Owned(out)
    }

    /// Appends the [`Self::sort_key`].
    pub fn push_sort_key(&self, s: &str, out: &mut Vec<u8>) {
        let table = self.table();
        if self.is_pad_space() {
            push_padded(table, s, out);
            return;
        }
        table.push_text(s, out);
        if let (Self::Utf8mb40900AsCs, Table::Uca(uca)) = (self, table) {
            uca.push_accents(s, out);
        }
    }

    /// The bytes that the [`Self::sort_key`] of every string starts with whose first characters are
    /// equal to `prefix` one by one.
    pub fn prefix_key<'a>(&self, prefix: &'a str) -> Cow<'a, [u8]> {
        if self.is_binary() {
            return Cow::Borrowed(prefix.as_bytes());
        }
        let table = self.table();
        let mut out = Vec::with_capacity(prefix.len());
        if !self.is_pad_space() {
            table.push_text(prefix, &mut out);
            return Cow::Owned(out);
        }
        // How a space is written with padding depends on what follows it.
        let space = table.space();
        let mut at_space = false;
        for c in prefix.chars() {
            table.weights(c, &mut |weight| {
                at_space |= weight == space;
                if !at_space {
                    table.push(weight, &mut out);
                }
            });
        }
        Cow::Owned(out)
    }

    /// The text with the same character in place of all that are equal in a `_ci` collation: the lower
    /// case letter for those of ASCII letters.
    pub fn fold(&self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for c in s.chars() {
            match self.table() {
                Table::Bytes => out.push(c),
                Table::General(general) => {
                    let upper = char::from_u32(general.weight(c).into()).unwrap_or(c);
                    out.push(upper.to_ascii_lowercase());
                }
                Table::Uca(uca) => {
                    uca.primaries(c, &mut |weight| out.push(uca.character(c, weight)));
                }
            }
        }
        out
    }

    /// The bytes of MySQL's `WEIGHT_STRING`.
    pub fn weight_string(&self, s: &str) -> Vec<u8> {
        let mut weights = Vec::with_capacity(s.len());
        match (self, self.table()) {
            (Self::Utf8mb4Bin, _) => {
                return s
                    .chars()
                    .flat_map(|c| u32::from(c).to_be_bytes().into_iter().skip(1))
                    .collect();
            }
            (_, Table::Bytes) => return s.as_bytes().to_vec(),
            (_, Table::General(general)) => {
                weights.extend(s.chars().map(|c| general.weight(c)));
            }
            (_, Table::Uca(uca)) => {
                let levels = if *self == Self::Utf8mb40900AsCs { 3 } else { 1 };
                uca.weight_string(s, levels, &mut weights);
            }
        }
        weights.iter().flat_map(|w| w.to_be_bytes()).collect()
    }

    /// Compares two strings according to this collation.
    pub fn cmp_str(&self, a: &str, b: &str) -> Ordering {
        let table = match self.table() {
            Table::Bytes => return a.as_bytes().cmp(b.as_bytes()),
            table => table,
        };
        let first = cmp_ascii(table, self.is_pad_space(), a.as_bytes(), b.as_bytes());
        match (self, table, first) {
            (Self::Utf8mb40900AsCs, Table::Uca(uca), Some(Ordering::Equal)) => {
                // Without a difference between ASCII letters but their case.
                a.bytes()
                    .zip(b.bytes())
                    .find(|(x, y)| x != y)
                    .map_or(Ordering::Equal, |(x, y)| {
                        uca.ascii_case(x).cmp(&uca.ascii_case(y))
                    })
            }
            (_, _, Some(order)) => order,
            _ => {
                let (mut x, mut y) = (Vec::new(), Vec::new());
                self.push_sort_key(a, &mut x);
                self.push_sort_key(b, &mut y);
                x.cmp(&y)
            }
        }
    }

    /// Tests equality of two strings under this collation.
    #[inline]
    pub fn eq_str(&self, a: &str, b: &str) -> bool {
        a == b || self.cmp_str(a, b) == Ordering::Equal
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
            _ => {
                let chars = LikeChars {
                    table: self.table(),
                    cased: matches!(self, Self::Utf8mb40900AsCs),
                };
                let tokens = parse_like_pattern_chars(pattern, escape)
                    .into_iter()
                    .map(|token| match token {
                        LikeToken::Percent => LikeToken::Percent,
                        LikeToken::Underscore => LikeToken::Underscore,
                        LikeToken::Literal(ch) => LikeToken::Literal(chars.of(ch)),
                    })
                    .collect();
                LikeTokens::Folded { chars, tokens }
            }
        };
        LikePattern {
            ascii: pattern
                .is_ascii()
                .then(|| AsciiLike::new(pattern, escape, folds_ascii_case)),
            tokens,
        }
    }

    /// Equality without the padding of [`Self::eq_str`]: `'a'` and `'a '` differ in all collations.
    pub fn eq_unpadded(&self, a: &str, b: &str) -> bool {
        if !self.is_pad_space() || a == b {
            return self.eq_str(a, b);
        }
        let (mut x, mut y) = (Vec::new(), Vec::new());
        self.table().push_text(a, &mut x);
        self.table().push_text(b, &mut y);
        x == y
    }

    /// Finds the 1-based character position of `needle` in `haystack` starting at `start_1based`
    /// (returns `0` if not found; empty `needle` returns `start_1based` if in range else `0` per MySQL).
    ///
    /// Like MySQL, this compares `needle` with as many bytes of `haystack` as it has itself, so
    /// `'é'` is not found in `'ae'`. A character that those bytes cut off does not count, except
    /// in `utf8mb4_general_ci`, where nothing equals it.
    pub fn locate_char_pos(&self, haystack: &str, needle: &str, start_1based: usize) -> usize {
        let Some(skipped) = start_1based.checked_sub(1) else {
            return 0;
        };
        if needle.is_empty() {
            return if skipped <= haystack.chars().count() {
                start_1based
            } else {
                0
            };
        }
        if needle.len() > haystack.len() {
            return 0;
        }
        let Some((from, _)) = haystack.char_indices().nth(skipped) else {
            return 0;
        };
        if self.is_binary() {
            return haystack[from..].find(needle).map_or(0, |at| {
                start_1based + haystack[from..from + at].chars().count()
            });
        }
        let table = self.table();
        let cased = matches!(self, Self::Utf8mb40900AsCs);
        if !cased && let (Some(text), Some(needle)) = (table.ascii(haystack), table.ascii(needle)) {
            return text[from..]
                .windows(needle.len())
                .position(|w| w == needle)
                .map_or(0, |at| start_1based + at);
        }

        let general = matches!(self, Self::Utf8mb4GeneralCi);
        let mut key = Vec::new();
        // Each character by itself, as the key of a letter can depend on the one before it.
        for ch in needle.chars() {
            table.push_text(ch.encode_utf8(&mut [0; 4]), &mut key);
        }
        // Where each character starts in the string and in the weights.
        let mut folded: Vec<u8> = Vec::with_capacity(haystack.len());
        let mut starts: Vec<(usize, usize)> = Vec::with_capacity(haystack.len() + 1);
        for (at, ch) in haystack.char_indices() {
            starts.push((at, folded.len()));
            table.push_text(ch.encode_utf8(&mut [0; 4]), &mut folded);
        }
        starts.push((haystack.len(), folded.len()));
        let mut end = skipped;
        for (index, &(at, folded_at)) in starts.iter().enumerate().skip(skipped) {
            let cut = at + needle.len();
            if cut > haystack.len() {
                break;
            }
            while starts.get(end + 1).is_some_and(|next| next.0 <= cut) {
                end += 1;
            }
            let (whole, folded_end) = starts[end];
            if folded[folded_at..folded_end] == key[..]
                && (whole == cut || !general)
                && (!cased || self.eq_str(&haystack[at..whole], needle))
            {
                return index + 1;
            }
        }
        0
    }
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
    /// A `BIT` column: a number next to numbers, a binary string next to strings.
    Bits = 5,
    Numeric = 6,
    Ignorable = 7,
}

impl Coercibility {
    /// The value of `COERCIBILITY()`.
    pub const fn level(self) -> u8 {
        match self {
            Self::Explicit => 0,
            Self::None => 1,
            Self::Implicit | Self::Bits => 2,
            Self::SysConst => 3,
            Self::Coercible => 4,
            Self::Numeric => 5,
            Self::Ignorable => 6,
        }
    }

    /// Whether the value is a string wherever it stands.
    pub const fn is_string(self) -> bool {
        !matches!(self, Self::Bits | Self::Numeric | Self::Ignorable)
    }
}

/// The character set of a text, next to the collation that it compares with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextCharset {
    /// The one that the collation belongs to: `utf8mb4` or `binary`.
    OfCollation,
    /// `utf8mb3`, `ascii` or `latin1`, by the name of the collation.
    Legacy(&'static str),
    /// Nothing tells it here, as for a column outside of its query.
    Unknown,
}

/// Derived collation attached to an expression during semantic analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DerivedCollation {
    pub collation: Collation,
    pub coercibility: Coercibility,
    pub charset: TextCharset,
}

impl DerivedCollation {
    pub const fn new(collation: Collation, coercibility: Coercibility) -> Self {
        Self {
            collation,
            coercibility,
            charset: TextCharset::OfCollation,
        }
    }

    pub fn named(collation: NamedCollation, coercibility: Coercibility) -> Self {
        Self {
            collation: collation.compares,
            coercibility,
            charset: match collation.legacy {
                Some(legacy) => TextCharset::Legacy(legacy),
                None => TextCharset::OfCollation,
            },
        }
    }

    /// That of a `BIT` column.
    pub const fn bits() -> Self {
        Self::new(Collation::Binary, Coercibility::Bits)
    }

    /// A `BIT` column as the binary string that it is next to a string.
    pub const fn of_bytes(self) -> Self {
        match self.coercibility {
            Coercibility::Bits => Self::new(Collation::Binary, Coercibility::Implicit),
            _ => self,
        }
    }

    pub const fn numeric() -> Self {
        Self::new(Collation::Binary, Coercibility::Numeric)
    }

    pub const fn ignorable() -> Self {
        Self::new(Collation::Binary, Coercibility::Ignorable)
    }

    pub fn as_named(self) -> NamedCollation {
        NamedCollation {
            compares: self.collation,
            legacy: match self.charset {
                TextCharset::Legacy(legacy) => Some(legacy),
                _ => None,
            },
        }
    }

    /// Whether the texts of `other` can become texts of the character set of `self`, as MySQL
    /// decides it from the character sets alone.
    fn takes_in(self, other: Self) -> bool {
        let (own, of) = (
            self.as_named().charset_name(),
            other.as_named().charset_name(),
        );
        let is_equal = match self.coercibility.cmp(&other.coercibility) {
            Ordering::Less => false,
            Ordering::Equal => self.coercibility != Coercibility::Explicit,
            Ordering::Greater => return false,
        };
        let is_first = self.coercibility < other.coercibility;
        let is_wider = match own {
            "utf8mb4" => true,
            "utf8mb3" => of != "utf8mb4",
            _ => false,
        };
        let is_unicode = own.starts_with("utf8");
        (is_unicode && is_first) || (is_equal && is_wider) || {
            of == "ascii" && (is_first || (is_equal && own != "ascii"))
        }
    }
}

/// [`aggregate_collations`] of texts in two character sets: one is converted to the other, or
/// there is no common collation.
fn aggregate_charsets(a: DerivedCollation, b: DerivedCollation) -> DerivedCollation {
    // A literal is converted, whatever is in it.
    let gives_way = |x: DerivedCollation, y: DerivedCollation| {
        x.coercibility < y.coercibility && y.coercibility >= Coercibility::SysConst
    };
    if a.takes_in(b) || gives_way(a, b) {
        a
    } else if b.takes_in(a) || gives_way(b, a) {
        b
    } else {
        DerivedCollation::new(Collation::Utf8mb4Bin, Coercibility::None)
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
    if a.coercibility == Coercibility::Bits && b.coercibility == Coercibility::Bits {
        return Ok(a);
    }
    let (a, b) = (a.of_bytes(), b.of_bytes());

    let is_known =
        |d: DerivedCollation| d.charset != TextCharset::Unknown && d.collation != Collation::Binary;
    let (own, other) = (a.as_named(), b.as_named());
    if (own.legacy.is_some() || other.legacy.is_some())
        && is_known(a)
        && is_known(b)
        && own.charset_name() != other.charset_name()
    {
        let common = aggregate_charsets(a, b);
        let is_explicit = |d: DerivedCollation| d.coercibility == Coercibility::Explicit;
        if common.coercibility == Coercibility::None && is_explicit(a) && is_explicit(b) {
            return Err(illegal_mix(a, b, span));
        }
        return Ok(common);
    }

    match a.coercibility.cmp(&b.coercibility) {
        Ordering::Less => Ok(a),
        Ordering::Greater => Ok(b),
        Ordering::Equal => {
            if a.collation == b.collation && (own == other || !is_known(a) || !is_known(b)) {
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
                let bin = NamedCollation::bin_of(own.charset_name());
                return Ok(DerivedCollation::named(bin, Coercibility::None));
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
            a.as_named().name(),
            coercibility_name(a.coercibility),
            b.as_named().name(),
            coercibility_name(b.coercibility),
        ),
        span,
    )
}

const fn coercibility_name(c: Coercibility) -> &'static str {
    match c {
        Coercibility::Explicit => "EXPLICIT",
        Coercibility::None => "NONE",
        Coercibility::Implicit | Coercibility::Bits => "IMPLICIT",
        Coercibility::SysConst => "SYSCONST",
        Coercibility::Coercible => "COERCIBLE",
        Coercibility::Numeric => "NUMERIC",
        Coercibility::Ignorable => "IGNORABLE",
    }
}

/// Where a collation has its weights from.
#[derive(Debug, Clone, Copy)]
enum Table {
    Bytes,
    Uca(&'static Uca),
    General(&'static General),
}

impl Table {
    /// Appends the weights of the first level as key bytes.
    fn push_text(self, text: &str, out: &mut Vec<u8>) {
        match self {
            Self::Bytes => out.extend_from_slice(text.as_bytes()),
            Self::Uca(uca) => uca.push_text(text, out),
            Self::General(_) if text.is_ascii() => {
                out.extend(text.bytes().map(|b| b.to_ascii_uppercase()));
            }
            Self::General(general) => {
                for c in text.chars() {
                    General::push(general.weight(c), out);
                }
            }
        }
    }

    /// Calls `each` with the weights of the first level.
    #[inline]
    fn weights(self, c: char, each: &mut impl FnMut(u32)) {
        match self {
            Self::Bytes => each(c.into()),
            Self::Uca(uca) => uca.primaries(c, each),
            Self::General(general) => each(general.weight(c).into()),
        }
    }

    /// Appends the key bytes of a weight.
    #[inline]
    fn push(self, weight: u32, out: &mut Vec<u8>) {
        match self {
            Self::Bytes => out.push(weight as u8),
            Self::Uca(uca) => uca.push(weight, out),
            Self::General(_) => General::push(weight as u16, out),
        }
    }

    fn space(self) -> u32 {
        let mut space = 0;
        self.weights(' ', &mut |weight| space = weight);
        space
    }

    /// The key byte of an ASCII character, or `None` if it is ignored.
    #[inline]
    fn ascii_byte(self, byte: u8) -> Option<u8> {
        match self {
            Self::Bytes => Some(byte),
            Self::Uca(uca) => match uca.ascii[usize::from(byte)] {
                0 => None,
                key => Some(key),
            },
            Self::General(_) => Some(byte.to_ascii_uppercase()),
        }
    }

    /// The key bytes of a string in which each character is an ASCII one with a weight.
    fn ascii(self, text: &str) -> Option<Vec<u8>> {
        if !text.is_ascii() {
            return None;
        }
        text.bytes().map(|b| self.ascii_byte(b)).collect()
    }
}

/// Compares the first level of two strings, whose padding counts for nothing if `pad`. `None` where
/// that needs more than a look at ASCII characters.
#[inline]
fn cmp_ascii(table: Table, pad: bool, a: &[u8], b: &[u8]) -> Option<Ordering> {
    match table {
        Table::Bytes => Some(a.cmp(b)),
        Table::Uca(uca) => cmp_ascii_by(|x| uca.ascii[usize::from(x)], pad, a, b),
        // NUL has a weight there. No other character has one below that of a space.
        Table::General(_) => cmp_ascii_by(|x| x.to_ascii_uppercase().wrapping_add(1), pad, a, b),
    }
}

/// `key` is 0 for an ignored character.
#[inline]
fn cmp_ascii_by(key: impl Fn(u8) -> u8, pad: bool, a: &[u8], b: &[u8]) -> Option<Ordering> {
    let common = a.len().min(b.len());
    for (&x, &y) in a.iter().zip(b) {
        // The same characters have the same weights, whatever they are.
        if x == y {
            continue;
        }
        if !x.is_ascii() || !y.is_ascii() {
            return None;
        }
        let (x, y) = (key(x), key(y));
        if x == 0 || y == 0 {
            return None;
        }
        if x != y {
            return Some(x.cmp(&y));
        }
    }
    let (rest, order) = if a.len() > common {
        (&a[common..], Ordering::Greater)
    } else {
        (&b[common..], Ordering::Less)
    };
    for &x in rest {
        if !x.is_ascii() || key(x) == 0 {
            return None;
        }
        if !pad {
            return Some(order);
        }
        match key(x).cmp(&key(b' ')) {
            Ordering::Equal => {}
            Ordering::Greater => return Some(order),
            Ordering::Less => return Some(order.reverse()),
        }
    }
    Some(Ordering::Equal)
}

/// What follows the weight of a space in the key of a collation that pads the shorter string with
/// spaces: the end of the string, of which the spaces before it are part, or how the first other
/// weight compares with a space.
const SPACE_THEN_LESS: u8 = 1;
const SPACE_THEN_END: u8 = 2;
const SPACE_THEN_MORE: u8 = 3;

fn push_padded(table: Table, s: &str, out: &mut Vec<u8>) {
    let s = s.trim_end_matches(' ');
    match table {
        Table::Uca(uca) if s.is_ascii() => {
            let key = |b: u8| uca.ascii[usize::from(b & 0x7F)];
            push_padded_ascii(s, key(b' '), key, out);
        }
        Table::General(_) if s.is_ascii() => {
            // No character is ignored.
            push_padded_ascii(s, b' ', |b| b.to_ascii_uppercase(), out);
        }
        _ => push_padded_text(table, s, out),
    }
}

/// `key` gives the key byte of a character.
#[inline]
fn push_padded_ascii(s: &str, space: u8, key: impl Fn(u8) -> u8, out: &mut Vec<u8>) {
    let mut spaces = 0;
    for b in s.bytes() {
        let key = key(b);
        if key == space {
            spaces += 1;
            continue;
        }
        // In `utf8mb4_general_ci` that is the weight of NUL, and elsewhere an ignored character.
        if key == 0 && space != b' ' {
            continue;
        }
        if spaces > 0 {
            push_spaces(&[space], key < space, &mut spaces, out);
        }
        out.push(key);
    }
    out.extend_from_slice(&[space, SPACE_THEN_END]);
}

fn push_spaces(space: &[u8], is_less: bool, spaces: &mut usize, out: &mut Vec<u8>) {
    for _ in 0..std::mem::take(spaces) {
        out.extend_from_slice(space);
        out.push(if is_less {
            SPACE_THEN_LESS
        } else {
            SPACE_THEN_MORE
        });
    }
}

fn push_padded_text(table: Table, s: &str, out: &mut Vec<u8>) {
    let space = table.space();
    let mut space_key = Vec::new();
    table.push(space, &mut space_key);
    let mut spaces = 0;
    for c in s.chars() {
        table.weights(c, &mut |weight| {
            // Other characters can have the weight of a space.
            if weight == space {
                spaces += 1;
                return;
            }
            push_spaces(&space_key, weight < space, &mut spaces, out);
            table.push(weight, out);
        });
    }
    out.extend_from_slice(&space_key);
    out.push(SPACE_THEN_END);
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
    Exact(Vec<LikeToken<char>>),
    Folded {
        chars: LikeChars,
        tokens: Vec<LikeToken<LikeChar>>,
    },
}

#[derive(Debug, Clone, Copy)]
enum LikeToken<T> {
    Percent,
    Underscore,
    Literal(T),
}

/// What a character compares as. MySQL matches a pattern character by character, so `'ß'` is not
/// `LIKE 'ss'` although the two strings are equal, and a combining mark is a character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LikeChar(u32);

#[derive(Debug, Clone, Copy)]
struct LikeChars {
    table: Table,
    cased: bool,
}

impl LikeChars {
    fn of(self, ch: char) -> LikeChar {
        LikeChar(match self.table {
            Table::Bytes => ch.into(),
            Table::Uca(uca) => uca.class(ch, self.cased),
            Table::General(general) => general.weight(ch).into(),
        })
    }
}

impl LikePattern {
    pub fn matches(&self, text: &str) -> bool {
        if let Some(ascii) = &self.ascii
            && text.is_ascii()
        {
            return ascii.matches(text.as_bytes());
        }
        match &self.tokens {
            LikeTokens::Exact(tokens) => like_match(&text.chars().collect::<Vec<_>>(), tokens),
            LikeTokens::Folded { chars, tokens } => {
                let text: Vec<LikeChar> = text.chars().map(|ch| chars.of(ch)).collect();
                like_match(&text, tokens)
            }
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
                LikeToken::Percent => parts.push(Vec::new()),
                LikeToken::Underscore => part.push(None),
                LikeToken::Literal(ch) => {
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

fn parse_like_pattern_chars(pattern: &str, escape: Option<char>) -> Vec<LikeToken<char>> {
    let mut out = Vec::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        out.push(if Some(ch) == escape && chars.peek().is_some() {
            LikeToken::Literal(chars.next().expect("peeked"))
        } else if ch == '%' {
            LikeToken::Percent
        } else if ch == '_' {
            LikeToken::Underscore
        } else {
            LikeToken::Literal(ch)
        });
    }
    out
}

fn like_match<T: PartialEq>(text: &[T], pattern: &[LikeToken<T>]) -> bool {
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < text.len() {
        if pi < pattern.len() && matches!(pattern[pi], LikeToken::Percent) {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < pattern.len()
            && match &pattern[pi] {
                LikeToken::Underscore => true,
                LikeToken::Literal(lit) => text[ti] == *lit,
                LikeToken::Percent => false,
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
    while pi < pattern.len() && matches!(pattern[pi], LikeToken::Percent) {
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
        // `LIKE` compares single characters.
        assert!(!Collation::Utf8mb40900AiCi.like_match("Straße", "%ss%", None));
        assert!(Collation::Utf8mb40900AiCi.like_match("Straße", "%\u{1e9e}%", None));
        assert!(!Collation::Utf8mb40900AiCi.like_match("a", "a ", None));
        assert!(!Collation::Utf8mb4UnicodeCi.like_match("a", "a ", None));
        assert!(!Collation::Utf8mb40900AsCs.like_match("café", "cafe\u{0301}", None));
        assert!(!Collation::Utf8mb40900AsCs.like_match("café", "cafe", None));
        assert_eq!(
            Collation::Utf8mb40900AiCi.locate_char_pos("Café", "FE", 1),
            0,
            "MySQL compares pieces with as many bytes as the needle"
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
