use std::collections::BTreeMap;
use std::collections::btree_map::Keys;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::error::SqlError;
use crate::storage::format::StorageError;
use crate::storage::tx::{StagedCommitTicket, WalCoordinator, WalMetrics, WriteGate};
use crate::storage::{CatalogEntry, PersistentStore, StoreStats};
use crate::types::{ColumnMeta, ColumnType, Value};

/// Definition of one column in a table schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: ColumnType,
    pub not_null: bool,
    pub primary_key: bool,
}

/// Immutable schema of a table stored in the session catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<ColumnDef>,
    pub pk_index: Option<usize>,
}

impl TableSchema {
    /// Finds a column index and definition using ASCII case-insensitive matching.
    pub fn find_column(&self, name: &str) -> Option<(usize, &ColumnDef)> {
        self.columns
            .iter()
            .enumerate()
            .find(|(_, c)| c.name.eq_ignore_ascii_case(name))
    }

    /// Builds MySQL-compatible column metadata for column `idx`.
    pub fn column_meta(&self, idx: usize) -> ColumnMeta {
        let col = &self.columns[idx];
        ColumnMeta::new(
            col.name.clone(),
            self.name.clone(),
            col.col_type,
            col.not_null,
            col.primary_key,
        )
    }

    /// Renders a valid MySQL `CREATE TABLE` DDL statement for `SHOW CREATE TABLE`.
    pub fn render_create_table_ddl(&self) -> String {
        fn quote_ident(name: &str) -> String {
            format!("`{}`", name.replace('`', "``"))
        }

        let mut lines: Vec<String> = Vec::with_capacity(self.columns.len() + 1);
        for col in &self.columns {
            let type_sql = match col.col_type {
                ColumnType::Int => "int".to_owned(),
                ColumnType::BigInt => "bigint".to_owned(),
                ColumnType::Varchar(n) => format!("varchar({n})"),
            };
            let null_sql = if col.not_null { " NOT NULL" } else { "" };
            lines.push(format!("  {} {type_sql}{null_sql}", quote_ident(&col.name)));
        }
        if let Some(pk_idx) = self.pk_index {
            lines.push(format!(
                "  PRIMARY KEY ({})",
                quote_ident(&self.columns[pk_idx].name)
            ));
        }
        format!(
            "CREATE TABLE {} (\n{}\n)",
            quote_ident(&self.name),
            lines.join(",\n")
        )
    }
}

/// Primary storage representation for a table's rows.
#[derive(Debug, Clone)]
pub enum TableStorage {
    IntPk {
        pk_col: usize,
        rows: BTreeMap<i32, Vec<Value>>,
    },
    VarcharPk {
        pk_col: usize,
        rows: BTreeMap<String, Vec<Value>>,
    },
    Heap {
        rows: Vec<Vec<Value>>,
    },
}

/// In-memory table combining schema and row storage.
#[derive(Debug, Clone)]
pub struct Table {
    pub schema: TableSchema,
    pub storage: TableStorage,
}

impl Table {
    pub fn new(schema: TableSchema) -> Self {
        let storage = match schema.pk_index {
            Some(pk_col) => match schema.columns[pk_col].col_type {
                ColumnType::Int => TableStorage::IntPk {
                    pk_col,
                    rows: BTreeMap::new(),
                },
                ColumnType::Varchar(_) => TableStorage::VarcharPk {
                    pk_col,
                    rows: BTreeMap::new(),
                },
                ColumnType::BigInt => TableStorage::Heap { rows: Vec::new() },
            },
            None => TableStorage::Heap { rows: Vec::new() },
        };
        Self { schema, storage }
    }

    pub fn row_count(&self) -> usize {
        match &self.storage {
            TableStorage::IntPk { rows, .. } => rows.len(),
            TableStorage::VarcharPk { rows, .. } => rows.len(),
            TableStorage::Heap { rows } => rows.len(),
        }
    }

    /// Estimates heap bytes owned by this table's schema and rows.
    pub fn estimated_memory_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>() + self.schema.name.capacity();
        total += self.schema.columns.capacity() * std::mem::size_of::<ColumnDef>();
        for c in &self.schema.columns {
            total += c.name.capacity();
        }
        let add_row = |row: &Vec<Value>| -> usize {
            let mut b = row.capacity() * std::mem::size_of::<Value>();
            for v in row {
                if let Value::Text(s) = v {
                    b += s.capacity();
                }
            }
            b
        };
        match &self.storage {
            TableStorage::IntPk { rows, .. } => {
                // Approximate BTreeMap node overhead per entry (~32 bytes) + key + Vec<Value>.
                for row in rows.values() {
                    total += 32 + std::mem::size_of::<i32>() + std::mem::size_of::<Vec<Value>>();
                    total += add_row(row);
                }
            }
            TableStorage::VarcharPk { rows, .. } => {
                for (k, row) in rows {
                    total += 32
                        + std::mem::size_of::<String>()
                        + k.capacity()
                        + std::mem::size_of::<Vec<Value>>();
                    total += add_row(row);
                }
            }
            TableStorage::Heap { rows } => {
                total += rows.capacity() * std::mem::size_of::<Vec<Value>>();
                for row in rows {
                    total += add_row(row);
                }
            }
        }
        total
    }
}

#[derive(Debug)]
enum CatalogInner {
    InMemory { tables: BTreeMap<String, Table> },
    Persistent(Box<PersistentStore>),
}

enum TableNamesIter<'a> {
    InMemory(Keys<'a, String, Table>),
    Persistent(Vec<&'a str>, usize),
}

impl<'a> Iterator for TableNamesIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::InMemory(it) => it.next().map(String::as_str),
            Self::Persistent(names, idx) => {
                let item = names.get(*idx).copied();
                if item.is_some() {
                    *idx += 1;
                }
                item
            }
        }
    }
}

/// Session catalog backed either by in-memory tables (Stage 1/2) or a persistent 8 KiB B+ tree
/// `PersistentStore` (Stage 3+).
#[derive(Debug)]
pub struct Catalog {
    inner: CatalogInner,
}

impl Default for Catalog {
    fn default() -> Self {
        Self::new()
    }
}

impl Catalog {
    /// Creates an empty in-memory catalog.
    pub fn new() -> Self {
        Self {
            inner: CatalogInner::InMemory {
                tables: BTreeMap::new(),
            },
        }
    }

    /// Opens or initializes a persistent catalog stored inside `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, SqlError> {
        Self::open_storage(data_dir).map_err(SqlError::from)
    }

    /// Opens or initializes a persistent catalog, preserving structured `StorageError` details.
    pub fn open_storage(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        let store = PersistentStore::open(data_dir)?;
        Ok(Self {
            inner: CatalogInner::Persistent(Box::new(store)),
        })
    }

    /// Wraps an already-opened `PersistentStore` inside a `Catalog`.
    pub fn from_persistent_store(store: PersistentStore) -> Self {
        Self {
            inner: CatalogInner::Persistent(Box::new(store)),
        }
    }

    pub fn is_persistent(&self) -> bool {
        matches!(self.inner, CatalogInner::Persistent(_))
    }

    pub fn persistent_store(&self) -> Option<&PersistentStore> {
        match &self.inner {
            CatalogInner::Persistent(store) => Some(store),
            CatalogInner::InMemory { .. } => None,
        }
    }

    pub fn persistent_store_mut(&mut self) -> Option<&mut PersistentStore> {
        match &mut self.inner {
            CatalogInner::Persistent(store) => Some(store),
            CatalogInner::InMemory { .. } => None,
        }
    }

    pub fn in_memory_tables(&self) -> Option<&BTreeMap<String, Table>> {
        match &self.inner {
            CatalogInner::InMemory { tables } => Some(tables),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn in_memory_tables_mut(&mut self) -> Option<&mut BTreeMap<String, Table>> {
        match &mut self.inner {
            CatalogInner::InMemory { tables } => Some(tables),
            CatalogInner::Persistent(_) => None,
        }
    }

    /// Flushes and durably syncs all dirty pages if this catalog is persistent.
    pub fn flush(&mut self) -> Result<(), SqlError> {
        match &mut self.inner {
            CatalogInner::InMemory { .. } => Ok(()),
            CatalogInner::Persistent(store) => store.flush_and_sync().map_err(SqlError::from),
        }
    }

    /// Runs full storage integrity verification if this catalog is persistent.
    pub fn verify_integrity(&mut self) -> Result<Option<StoreStats>, StorageError> {
        match &mut self.inner {
            CatalogInner::InMemory { .. } => Ok(None),
            CatalogInner::Persistent(store) => store.verify_integrity().map(Some),
        }
    }

    pub fn clear(&mut self) {
        match &mut self.inner {
            CatalogInner::InMemory { tables } => tables.clear(),
            CatalogInner::Persistent(store) => {
                let _ = store.clear_all_tables();
            }
        }
    }

    pub fn table_count(&self) -> usize {
        match &self.inner {
            CatalogInner::InMemory { tables } => tables.len(),
            CatalogInner::Persistent(store) => store.table_count(),
        }
    }

    pub fn table_names(&self) -> impl Iterator<Item = &str> {
        match &self.inner {
            CatalogInner::InMemory { tables } => TableNamesIter::InMemory(tables.keys()),
            CatalogInner::Persistent(store) => {
                TableNamesIter::Persistent(store.table_names().collect(), 0)
            }
        }
    }

    pub fn has_table(&self, name: &str) -> bool {
        match &self.inner {
            CatalogInner::InMemory { tables } => tables.contains_key(name),
            CatalogInner::Persistent(store) => store.get_entry(name).is_some(),
        }
    }

    pub fn get_schema(&self, name: &str) -> Result<&TableSchema, SqlError> {
        match &self.inner {
            CatalogInner::InMemory { tables } => tables
                .get(name)
                .map(|t| &t.schema)
                .ok_or_else(|| SqlError::unknown_table(name, None)),
            CatalogInner::Persistent(store) => store
                .get_entry(name)
                .map(|e| &e.schema)
                .ok_or_else(|| SqlError::unknown_table(name, None)),
        }
    }

    pub fn get_catalog_entry(&self, name: &str) -> Option<&CatalogEntry> {
        match &self.inner {
            CatalogInner::InMemory { .. } => None,
            CatalogInner::Persistent(store) => store.get_entry(name),
        }
    }

    pub fn create_table(&mut self, schema: TableSchema) -> Result<(), SqlError> {
        if self.has_table(&schema.name) {
            return Err(SqlError::duplicate_table(&schema.name, None));
        }
        match &mut self.inner {
            CatalogInner::InMemory { tables } => {
                let name = schema.name.clone();
                tables.insert(name, Table::new(schema));
                Ok(())
            }
            CatalogInner::Persistent(store) => {
                store.create_table(schema).map_err(SqlError::from)?;
                Ok(())
            }
        }
    }

    pub fn get_table(&self, name: &str) -> Result<&Table, SqlError> {
        match &self.inner {
            CatalogInner::InMemory { tables } => tables
                .get(name)
                .ok_or_else(|| SqlError::unknown_table(name, None)),
            CatalogInner::Persistent(_) => Err(SqlError::unsupported(
                "Direct in-memory Table reference is not available for persistent catalogs",
                None,
            )),
        }
    }

    pub fn get_table_mut(&mut self, name: &str) -> Result<&mut Table, SqlError> {
        match &mut self.inner {
            CatalogInner::InMemory { tables } => tables
                .get_mut(name)
                .ok_or_else(|| SqlError::unknown_table(name, None)),
            CatalogInner::Persistent(_) => Err(SqlError::unsupported(
                "Direct in-memory Table reference is not available for persistent catalogs",
                None,
            )),
        }
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        match &self.inner {
            CatalogInner::InMemory { tables } => {
                tables.values().map(Table::estimated_memory_bytes).sum()
            }
            CatalogInner::Persistent(store) => store.estimated_memory_bytes(),
        }
    }
}

/// Thread-safe handle to a shared `Catalog` (in-memory or persistent) across concurrent sessions.
#[derive(Debug, Clone)]
pub struct SharedCatalog {
    inner: Arc<Mutex<Catalog>>,
    write_gate: Arc<WriteGate>,
    wal: Option<Arc<WalCoordinator>>,
}

impl Default for SharedCatalog {
    fn default() -> Self {
        Self::from_catalog(Catalog::new())
    }
}

impl SharedCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens or initializes a persistent `SharedCatalog` stored inside `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, SqlError> {
        Ok(Self::from_catalog(Catalog::open(data_dir)?))
    }

    pub fn from_catalog(catalog: Catalog) -> Self {
        let (write_gate, wal) = match catalog.persistent_store() {
            Some(store) => (store.write_gate(), Some(store.wal_coordinator())),
            None => (Arc::new(WriteGate::new()), None),
        };
        Self {
            inner: Arc::new(Mutex::new(catalog)),
            write_gate,
            wal,
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, Catalog> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn write_gate(&self) -> &Arc<WriteGate> {
        &self.write_gate
    }

    pub fn wal_coordinator(&self) -> Option<&Arc<WalCoordinator>> {
        self.wal.as_ref()
    }

    pub fn wal_metrics(&self) -> Option<WalMetrics> {
        self.wal.as_ref().map(|w| w.metrics())
    }

    /// Completes a staged commit through `WalCoordinator` WITHOUT holding `SharedCatalog::lock()`
    /// or `WriteGate` during `wal.sync_data()`, enabling full multi-writer group-commit batching.
    pub fn commit_staged_ticket(&self, ticket: StagedCommitTicket) -> Result<(), StorageError> {
        let wal = Arc::clone(&ticket.wal);
        let res = wal.wait_or_lead(ticket, |action| {
            let mut cat = self.lock();
            cat.persistent_store_mut()
                .expect("staged ticket implies persistent catalog")
                .apply_wal_action(action)
        })?;
        if res.needs_checkpoint {
            self.try_checkpoint()?;
        }
        Ok(())
    }

    /// Best-effort non-overlapping auto-checkpoint triggered when WAL crosses threshold or cache
    /// dirty pressure exceeds 75%.
    pub fn try_checkpoint(&self) -> Result<(), StorageError> {
        let Some(wal) = self.wal.as_ref() else {
            return Ok(());
        };
        let Some(_cp_guard) = wal.try_begin_checkpoint() else {
            return Ok(());
        };
        self.run_checkpoint_inner(wal)
    }

    /// Runs a synchronized 2-sync checkpoint (`rustsql.db` flush + sync -> WAL `Checkpoint` +
    /// recycle) obeying the strict global lock order `L1 (WriteGate) -> L2 (Catalog) -> L3 -> L4`.
    pub fn checkpoint(&self) -> Result<(), StorageError> {
        let Some(wal) = self.wal.as_ref() else {
            return Ok(());
        };
        let _cp_guard = wal.try_begin_checkpoint();
        self.run_checkpoint_inner(wal)
    }

    fn run_checkpoint_inner(&self, wal: &Arc<WalCoordinator>) -> Result<(), StorageError> {
        let _write_guard = self.write_gate.acquire();
        wal.wait_until_quiescent()?;

        let synced_lsn = wal.synced_lsn();
        let did_flush = {
            let mut cat = self.lock();
            match cat.persistent_store_mut() {
                Some(store) => store.checkpoint_flush_only(synced_lsn)?,
                None => false,
            }
        };
        if !did_flush {
            return Ok(());
        }

        wal.record_checkpoint_and_recycle(synced_lsn)?;
        {
            let mut cat = self.lock();
            if let Some(store) = cat.persistent_store_mut() {
                store.mark_wal_recycled();
            }
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), SqlError> {
        if self.wal.is_some() {
            self.checkpoint().map_err(SqlError::from)
        } else {
            self.lock().flush()
        }
    }

    pub fn clear(&self) {
        let _guard = self.write_gate.acquire();
        self.lock().clear();
    }

    pub fn table_count(&self) -> usize {
        self.lock().table_count()
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        self.lock().estimated_memory_bytes()
    }
}
