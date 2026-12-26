//! What a build can read, so that a replica can tell whether it fits its primary.

use super::index_rebuild::INDEX_KEY_REVISION;
use super::{
    CATALOG_EXT_COLUMN_ATTRS, CATALOG_EXT_COLUMN_COMMENTS, CATALOG_EXT_DATABASE_CHARSETS,
    CATALOG_EXT_DDL_ATTRS, CATALOG_EXT_GENERATED_COLUMNS, CATALOG_EXT_INDEX_FLAGS,
    CATALOG_EXT_INDEX_KEYS, CATALOG_EXT_INDEX_METADATA, CATALOG_EXT_TABLE_ATTRS,
    CATALOG_EXT_TEXT_KEYS, CATALOG_EXT_TRIGGERS, CATALOG_EXT_UTC_KEYS, CATALOG_FORMAT_VERSION,
};

/// The catalog sections that this build knows. The catalog is refused if it has another one, so a
/// new section has to be added here.
pub(super) const CATALOG_SECTIONS: u16 = CATALOG_EXT_GENERATED_COLUMNS
    | CATALOG_EXT_INDEX_METADATA
    | CATALOG_EXT_COLUMN_COMMENTS
    | CATALOG_EXT_COLUMN_ATTRS
    | CATALOG_EXT_TRIGGERS
    | CATALOG_EXT_TABLE_ATTRS
    | CATALOG_EXT_INDEX_KEYS
    | CATALOG_EXT_DDL_ATTRS
    | CATALOG_EXT_TEXT_KEYS
    | CATALOG_EXT_INDEX_FLAGS
    | CATALOG_EXT_DATABASE_CHARSETS
    | CATALOG_EXT_UTC_KEYS;

/// The formats of a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BuildFormat {
    pub catalog_version: u32,
    pub catalog_sections: u16,
    pub index_key_revision: u32,
}

impl BuildFormat {
    pub(crate) const OWN: Self = Self {
        catalog_version: CATALOG_FORMAT_VERSION,
        catalog_sections: CATALOG_SECTIONS,
        index_key_revision: INDEX_KEY_REVISION,
    };

    /// Why a replica of the build `self` cannot follow a primary of the build `primary`.
    pub(crate) fn refuses(&self, primary: &Self) -> Option<String> {
        let unknown = primary.catalog_sections & !self.catalog_sections;
        if unknown != 0 || primary.catalog_version > self.catalog_version {
            return Some(
                "the primary can write table definitions that this replica does not know; \
                 upgrade the replica"
                    .to_owned(),
            );
        }
        // Indexes with the keys of an older primary are not used, see `mark_old_keys`.
        if primary.index_key_revision > self.index_key_revision {
            return Some(format!(
                "they compute the keys of indexes on expressions and virtual columns differently \
                 (revision {} on the primary, {} on this replica); upgrade the replica",
                primary.index_key_revision, self.index_key_revision
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_replica_follows_a_primary_whose_formats_it_knows() {
        let own = BuildFormat::OWN;
        assert_eq!(own.refuses(&own), None);
        let older = BuildFormat {
            catalog_sections: own.catalog_sections & !CATALOG_EXT_TABLE_ATTRS,
            ..own
        };
        assert_eq!(own.refuses(&older), None);
        let newer = BuildFormat {
            catalog_sections: own.catalog_sections | 0x4000,
            ..own
        };
        assert!(own.refuses(&newer).unwrap().contains("upgrade the replica"));
        let newer = BuildFormat {
            index_key_revision: own.index_key_revision + 1,
            ..own
        };
        let why = own.refuses(&newer).unwrap();
        assert!(why.ends_with("upgrade the replica"), "{why}");
        let older = BuildFormat {
            index_key_revision: own.index_key_revision - 1,
            catalog_sections: own.catalog_sections & !CATALOG_EXT_TEXT_KEYS,
            ..own
        };
        assert_eq!(own.refuses(&older), None);
    }
}
