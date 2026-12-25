//! Attributes few tables, indexes and columns have. They are written to the catalog only when
//! something has one (Catalog V12+).

use crate::collation::Collation;

/// `CHARACTER SET` other than `utf8mb4` and `binary`: values are stored as UTF-8, checked against
/// the character set, and compared with the nearest `utf8mb4` collation.
pub const LEGACY_COLLATIONS: [(&str, &str, Collation); 8] = [
    ("utf8mb3_general_ci", "utf8mb3", Collation::Utf8mb4GeneralCi),
    ("utf8mb3_unicode_ci", "utf8mb3", Collation::Utf8mb4UnicodeCi),
    ("utf8mb3_bin", "utf8mb3", Collation::Utf8mb4Bin),
    ("ascii_general_ci", "ascii", Collation::Utf8mb4GeneralCi),
    ("ascii_bin", "ascii", Collation::Utf8mb4Bin),
    ("latin1_swedish_ci", "latin1", Collation::Utf8mb4GeneralCi),
    ("latin1_general_ci", "latin1", Collation::Utf8mb4GeneralCi),
    ("latin1_bin", "latin1", Collation::Utf8mb4Bin),
];

/// The entry of [`LEGACY_COLLATIONS`] for a collation name (`utf8_...` means `utf8mb3_...`).
pub fn legacy_collation(name: &str) -> Option<(&'static str, &'static str, Collation)> {
    let lower = name.to_ascii_lowercase();
    let lower = match lower.strip_prefix("utf8_") {
        Some(rest) => format!("utf8mb3_{rest}"),
        None => lower,
    };
    LEGACY_COLLATIONS
        .into_iter()
        .find(|(collation, _, _)| *collation == lower)
}

/// The default collation of a legacy character set.
pub fn legacy_charset(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "utf8mb3" | "utf8" => Some("utf8mb3_general_ci"),
        "ascii" => Some("ascii_general_ci"),
        "latin1" => Some("latin1_swedish_ci"),
        _ => None,
    }
}

/// The most bytes of a character in the character set of a legacy collation.
pub fn legacy_max_bytes(collation: &str) -> u32 {
    if collation.starts_with("utf8mb3") {
        3
    } else {
        1
    }
}

/// Whether `c` exists in the character set of the legacy collation `collation`. MySQL's `latin1`
/// is Windows code page 1252.
pub fn charset_has(collation: &str, c: char) -> bool {
    if collation.starts_with("utf8mb3") {
        c <= '\u{ffff}'
    } else if collation.starts_with("ascii") {
        c.is_ascii()
    } else {
        matches!(c,
            '\0'..='\u{7f}' | '\u{a0}'..='\u{ff}' | '\u{81}' | '\u{8d}' | '\u{8f}' | '\u{90}'
            | '\u{9d}' | '€' | '‚' | 'ƒ' | '„' | '…' | '†' | '‡' | 'ˆ' | '‰' | 'Š' | '‹' | 'Œ'
            | 'Ž' | '‘' | '’' | '“' | '”' | '•' | '–' | '—' | '˜' | '™' | 'š' | '›' | 'œ' | 'ž'
            | 'Ÿ')
    }
}

/// `USING BTREE|HASH` as written; every index is a B+ tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexAlgorithm {
    BTree,
    Hash,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexExtra {
    pub comment: String,
    /// Bit `n`: key part `n` was declared `DESC`. The entries are kept in ascending order.
    pub descending: u64,
    pub using: Option<IndexAlgorithm>,
    /// The planner does not use the index.
    pub invisible: bool,
    /// Made for a foreign key without an index of its own. Another index that serves as well
    /// replaces it.
    pub generated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableExtra {
    pub comment: String,
    /// The table's default legacy collation, if its `CHARACTER SET` is not `utf8mb4`.
    pub charset: Option<&'static str>,
    /// By index name; `PRIMARY` for the primary key.
    pub indexes: Vec<(String, IndexExtra)>,
    /// Rows with the primary key of another row, which an older version told apart, in order.
    pub repeated_rows: Vec<RowMark>,
    /// Not saved: the indexes with keys of an older version, by position or [`OLD_PRIMARY`]. Only a
    /// replica of an older primary has them for longer than its start takes.
    pub old_keys: Vec<usize>,
    /// Not saved: MySQL keeps the rows of this view, derived table or CTE in a temporary table.
    pub kept: bool,
}

/// A hash of the primary key of a row.
pub type RowMark = [u8; 16];

/// The primary key in [`TableExtra::old_keys`].
pub const OLD_PRIMARY: usize = usize::MAX;
