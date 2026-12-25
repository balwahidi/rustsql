//! A collation under the name that a statement gives it.

use super::charset_of;
use super::table_extra::{legacy_charset, legacy_collation};
use crate::collation::Collation;

/// The collation of a character set other than `utf8mb4` and `binary` is known by its name; texts
/// are compared with the nearest `utf8mb4` collation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NamedCollation {
    pub compares: Collation,
    pub legacy: Option<&'static str>,
}

impl NamedCollation {
    /// The default of a server and of `CREATE DATABASE`.
    pub const DEFAULT: Self = Self {
        compares: Collation::Utf8mb4Bin,
        legacy: None,
    };

    pub fn from_name(name: &str) -> Option<Self> {
        if let Some(collation) = Collation::from_name(name) {
            return Some(collation.into());
        }
        let (legacy, _, compares) = legacy_collation(name)?;
        Some(Self {
            compares,
            legacy: Some(legacy),
        })
    }

    /// The default collation of a character set.
    pub fn of_charset(charset: &str) -> Option<Self> {
        if charset.eq_ignore_ascii_case("utf8mb4") {
            Some(Self::DEFAULT)
        } else if charset.eq_ignore_ascii_case("binary") {
            Some(Collation::Binary.into())
        } else {
            legacy_charset(charset).and_then(Self::from_name)
        }
    }

    /// The collation of a character set that compares by bytes.
    pub fn bin_of(charset: &str) -> Self {
        Self::from_name(&format!("{charset}_bin")).unwrap_or(Self::DEFAULT)
    }

    pub fn name(self) -> &'static str {
        self.legacy.unwrap_or_else(|| self.compares.name())
    }

    pub fn charset_name(self) -> &'static str {
        match self.legacy {
            Some(legacy) => charset_of(legacy),
            None => self.compares.charset_name(),
        }
    }

    /// Whether naming the character set names the collation too, for `SHOW CREATE DATABASE`.
    pub fn goes_without_saying(self) -> bool {
        let charset = self.charset_name();
        charset != "utf8mb4" && Self::of_charset(charset) == Some(self)
    }
}

impl From<Collation> for NamedCollation {
    fn from(compares: Collation) -> Self {
        Self {
            compares,
            legacy: None,
        }
    }
}
