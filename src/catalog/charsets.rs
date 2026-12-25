//! The character sets and collations that the server accepts, as `SHOW` and `INFORMATION_SCHEMA`
//! list them.

use super::table_extra::{LEGACY_COLLATIONS, legacy_charset};
use crate::collation::{ALL_COLLATIONS, Collation};

/// The bytes of the longest character, by character set, in the order of the names.
const CHARSETS: [(&str, &str, u32); 5] = [
    ("ascii", "US ASCII", 1),
    ("binary", "Binary pseudo charset", 1),
    ("latin1", "cp1252 West European", 1),
    ("utf8mb3", "UTF-8 Unicode", 3),
    ("utf8mb4", "UTF-8 Unicode", 4),
];

/// MySQL's numbers of [`LEGACY_COLLATIONS`].
const LEGACY_IDS: [(&str, u16); 8] = [
    ("utf8mb3_general_ci", 33),
    ("utf8mb3_unicode_ci", 192),
    ("utf8mb3_bin", 83),
    ("ascii_general_ci", 11),
    ("ascii_bin", 65),
    ("latin1_swedish_ci", 8),
    ("latin1_general_ci", 48),
    ("latin1_bin", 47),
];

/// A collation that a connection can have, but no column. It compares by code point.
const CONNECTION_ONLY: (&str, &str, u16) = ("latin1_general_cs", "latin1", 49);

#[derive(Debug, Clone, Copy)]
pub struct CharsetInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub default_collation: &'static str,
    pub max_bytes: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct CollationInfo {
    pub name: &'static str,
    pub charset: &'static str,
    pub id: u16,
    pub is_default: bool,
    pub sort_len: i64,
    pub pad_attribute: &'static str,
}

/// The character sets, by name.
pub fn charsets() -> impl Iterator<Item = CharsetInfo> {
    CHARSETS
        .into_iter()
        .map(|(name, description, max_bytes)| CharsetInfo {
            name,
            description,
            default_collation: default_collation(name),
            max_bytes,
        })
}

fn default_collation(charset: &str) -> &'static str {
    legacy_charset(charset).unwrap_or_else(|| {
        ALL_COLLATIONS
            .into_iter()
            .find(|c| c.charset_name() == charset && c.is_default_for_charset())
            .map_or("", Collation::name)
    })
}

/// The bytes of the longest character in a character set.
pub fn charset_max_bytes(charset: &str) -> u32 {
    CHARSETS
        .into_iter()
        .find(|(name, ..)| *name == charset)
        .map_or(1, |(.., bytes)| bytes)
}

/// The collations, by name.
pub fn collations() -> Vec<CollationInfo> {
    let info = |name, charset, id, compares: Collation| CollationInfo {
        name,
        charset,
        id,
        is_default: default_collation(charset) == name,
        sort_len: match compares {
            Collation::Utf8mb4UnicodeCi => 8,
            Collation::Utf8mb40900AiCi | Collation::Utf8mb40900AsCs => 0,
            _ => 1,
        },
        pad_attribute: compares.pad_attribute(),
    };
    let (name, charset, id) = CONNECTION_ONLY;
    let mut all: Vec<CollationInfo> = ALL_COLLATIONS
        .into_iter()
        .map(|c| info(c.name(), c.charset_name(), c.wire_id(), c))
        .chain(
            LEGACY_COLLATIONS
                .into_iter()
                .zip(LEGACY_IDS)
                .map(|((name, charset, compares), (_, id))| info(name, charset, id, compares)),
        )
        .chain([info(name, charset, id, Collation::Utf8mb4Bin)])
        .collect();
    all.sort_by_key(|c| c.name);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_collation_has_its_number_and_every_charset_one_default() {
        for ((name, ..), (numbered, _)) in LEGACY_COLLATIONS.into_iter().zip(LEGACY_IDS) {
            assert_eq!(name, numbered);
        }
        let all = collations();
        for charset in charsets() {
            let defaults: Vec<&str> = all
                .iter()
                .filter(|c| c.charset == charset.name && c.is_default)
                .map(|c| c.name)
                .collect();
            assert_eq!(defaults, [charset.default_collation], "{}", charset.name);
        }
        for collation in all {
            assert!(charsets().any(|c| c.name == collation.charset));
        }
    }
}
