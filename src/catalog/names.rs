//! The names and definitions of tables, views and databases, for reading them without the catalog
//! lock.
//!
//! They change only while a statement holds the schema lock for writing, so a copy is good as long
//! as [`SchemaLock::generation`](crate::storage::lock_mgr::SchemaLock::generation) stays the same.

use std::sync::PoisonError;

use super::{Catalog, SharedCatalog};
use crate::storage::PersistentStore;
use crate::storage::format::PAGE_SIZE;
use crate::storage::format::StorageError;
use crate::storage::pager::PageStore;

/// The names as of one generation of the schema lock.
///
/// Its catalog has no pages. The roots, the counters and the statistics of its tables are those of
/// some moment since the last DDL statement: read them under the catalog lock instead.
#[derive(Debug)]
pub(crate) struct CatalogNames {
    generation: u64,
    pub(crate) catalog: Catalog,
    pub(crate) any_foreign_key: bool,
}

impl CatalogNames {
    fn copy(&self) -> Option<Self> {
        Some(Self {
            generation: self.generation,
            catalog: without_pages(self.catalog.persistent_store()?),
            any_foreign_key: self.any_foreign_key,
        })
    }
}

fn without_pages(store: &PersistentStore) -> Catalog {
    Catalog::from_persistent_store(store.frozen_reader(Box::new(NoPages)))
}

impl SharedCatalog {
    /// Whether `names` are still those of the catalog.
    pub(crate) fn are_current(&self, names: &CatalogNames) -> bool {
        let current = self.schema_lock.generation() == Some(names.generation);
        #[cfg(debug_assertions)]
        self.check_names(names);
        current
    }

    /// The names as they are now, or `None` for a catalog in memory and while the schema changes.
    pub(crate) fn names(&self) -> Option<CatalogNames> {
        // Nothing changes them while this is held, and all changes made before are published.
        let _schema = self.schema_lock.try_read()?;
        let generation = self.schema_lock.generation()?;
        let last = self.names.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(names) = last.as_ref().filter(|n| n.generation == generation) {
            return names.copy();
        }
        drop(last);
        let catalog = without_pages(self.lock().persistent_store()?);
        let entries = catalog.persistent_store()?.latest_entries();
        let names = CatalogNames {
            generation,
            any_foreign_key: (entries.values()).any(|e| !e.schema.foreign_keys.is_empty()),
            catalog,
        };
        let copy = names.copy();
        *self.names.lock().unwrap_or_else(PoisonError::into_inner) = Some(names);
        copy
    }

    /// Panics if a change of the schema did not take the schema lock.
    #[cfg(debug_assertions)]
    fn check_names(&self, names: &CatalogNames) {
        let Some(_schema) = self.schema_lock.try_read() else {
            return;
        };
        if self.schema_lock.generation() != Some(names.generation) {
            return;
        }
        let catalog = self.lock();
        let stores = (catalog.persistent_store(), names.catalog.persistent_store());
        let (Some(now), Some(seen)) = stores else {
            return;
        };
        let (now, seen) = (now.latest_entries(), seen.latest_entries());
        assert!(now.keys().eq(seen.keys()), "tables changed without a lock");
        for (now, seen) in now.values().zip(seen.values()) {
            let (now, seen) = (&now.schema, &seen.schema);
            assert!(
                now.name == seen.name
                    && now.columns == seen.columns
                    && now.foreign_keys == seen.foreign_keys
                    && (now.indexes.iter().map(|i| &i.name))
                        .eq(seen.indexes.iter().map(|i| &i.name)),
                "table {} changed without a lock",
                now.name
            );
        }
        assert_eq!(catalog.views_cloned(), names.catalog.views_cloned());
        assert_eq!(
            catalog.triggers_entries_cloned(),
            names.catalog.triggers_entries_cloned()
        );
        assert_eq!(
            catalog.effective_default_db(),
            names.catalog.effective_default_db()
        );
    }
}

/// The pages of a catalog that has none.
struct NoPages;

impl NoPages {
    fn none<T>() -> Result<T, StorageError> {
        Err(StorageError::Io(std::io::Error::other(
            "a copy of the names has no pages",
        )))
    }
}

impl PageStore for NoPages {
    fn page_count(&self) -> Result<u32, StorageError> {
        Self::none()
    }

    fn read_page(&mut self, _: u32, _: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        Self::none()
    }

    fn write_page(&mut self, _: u32, _: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        Self::none()
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        Self::none()
    }

    fn truncate_pages(&mut self, _: u32) -> Result<(), StorageError> {
        Self::none()
    }
}
