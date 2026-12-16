pub mod btree;
pub mod format;
pub mod pager;

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use crate::catalog::{ColumnDef, TableSchema};
use crate::storage::btree::{BTree, BTreeStats};
use crate::storage::format::{
    INVALID_PAGE_ID, PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, PageType, StorageError, decode_row,
    encode_row, encode_u64_key,
};
use crate::storage::pager::{DEFAULT_MAX_CACHED_PAGES, FilePageStore, Pager};
use crate::types::{ColumnType, Value};

const CATALOG_FORMAT_VERSION: u32 = 1;
const CATALOG_PAGE_CAPACITY: usize = PAGE_SIZE - PAGE_HEADER_SIZE;
const COL_TYPE_INT: u8 = 1;
const COL_TYPE_BIGINT: u8 = 2;
const COL_TYPE_VARCHAR: u8 = 3;
const COL_FLAG_NOT_NULL: u8 = 0x01;
const COL_FLAG_PRIMARY_KEY: u8 = 0x02;

/// Encoded primary/RowID key paired with a decoded typed row.
pub type KeyedRow = (Vec<u8>, Vec<Value>);

/// Primary table storage layout mode (selected in Gate B E05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TableLayoutMode {
    /// Clustered B+ tree keyed directly by primary key bytes (Gate B E05 default for compact PKs).
    Clustered = 1,
    /// Monotonic 64-bit RowID B+ tree (heap tables in Stage 3; reserved for wide-PK RowID mode in Stage 5).
    RowId = 2,
}

impl TableLayoutMode {
    fn from_u8(raw: u8, page_id: u32) -> Result<Self, StorageError> {
        match raw {
            1 => Ok(Self::Clustered),
            2 => Ok(Self::RowId),
            other => Err(StorageError::CorruptPage {
                page_id,
                reason: format!("unknown table layout mode {other}"),
            }),
        }
    }
}

/// Persistent catalog metadata for a single table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub table_id: u32,
    pub schema: TableSchema,
    pub layout_mode: TableLayoutMode,
    pub root_page_id: u32,
    pub next_row_id: u64,
}

/// Whole-database integrity and storage statistics returned by `PersistentStore::verify_integrity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreStats {
    pub total_pages: u32,
    pub catalog_pages: u32,
    pub free_pages: u32,
    pub tables: BTreeMap<String, BTreeStats>,
}

/// Persistent table and catalog storage engine backed by checksummed 8 KiB B+ tree pages.
#[derive(Debug)]
pub struct PersistentStore {
    pager: Pager,
    entries: BTreeMap<String, CatalogEntry>,
}

impl PersistentStore {
    /// Opens or creates a persistent database inside `data_dir` with default 4 MiB page cache.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_cache(data_dir, DEFAULT_MAX_CACHED_PAGES)
    }

    /// Opens or creates a persistent database inside `data_dir` with an explicit page cache bound.
    pub fn open_with_cache(
        data_dir: impl AsRef<Path>,
        max_cached_pages: usize,
    ) -> Result<Self, StorageError> {
        let store = FilePageStore::open(data_dir)?;
        let pager = Pager::open(Box::new(store), max_cached_pages)?;
        Self::open_with_pager(pager)
    }

    /// Wraps an already-opened `Pager` (useful for deterministic `MemPageStore` / `FaultDisk` tests).
    pub fn open_with_pager(mut pager: Pager) -> Result<Self, StorageError> {
        let catalog_root = pager.superblock().catalog_root_page;
        let total_pages = pager.superblock().total_pages;
        let entries = if catalog_root == INVALID_PAGE_ID {
            BTreeMap::new()
        } else {
            let (payload, _) = read_catalog_pages(&mut pager, catalog_root)?;
            decode_catalog(&payload, total_pages, catalog_root)?
        };
        Ok(Self { pager, entries })
    }

    pub fn pager(&self) -> &Pager {
        &self.pager
    }

    pub fn pager_mut(&mut self) -> &mut Pager {
        &mut self.pager
    }

    pub fn table_count(&self) -> usize {
        self.entries.len()
    }

    pub fn table_names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    pub fn get_entry(&self, name: &str) -> Option<&CatalogEntry> {
        self.entries.get(name)
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        let catalog_bytes: usize = self
            .entries
            .values()
            .map(|e| {
                std::mem::size_of::<CatalogEntry>()
                    + e.schema.name.capacity()
                    + e.schema.columns.len() * std::mem::size_of::<ColumnDef>()
            })
            .sum();
        self.pager.estimated_memory_bytes() + catalog_bytes
    }

    /// Creates a new persistent table with its own B+ tree root page and updates the on-disk catalog.
    pub fn create_table(&mut self, schema: TableSchema) -> Result<&CatalogEntry, StorageError> {
        let layout_mode = if schema.pk_index.is_some() {
            TableLayoutMode::Clustered
        } else {
            TableLayoutMode::RowId
        };
        let root_page_id = BTree::create(&mut self.pager)?;
        let table_id = self.pager.superblock().next_table_id;
        self.pager.superblock_mut().next_table_id =
            table_id
                .checked_add(1)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: "next_table_id overflow".to_owned(),
                })?;

        let name = schema.name.clone();
        self.entries.insert(
            name.clone(),
            CatalogEntry {
                table_id,
                schema,
                layout_mode,
                root_page_id,
                next_row_id: 1,
            },
        );
        self.persist_catalog()?;
        self.pager.flush_dirty_pages()?;
        Ok(self.entries.get(&name).expect("just inserted"))
    }

    /// Looks up one row by its encoded B+ tree key.
    pub fn get_row(
        &mut self,
        table_name: &str,
        key: &[u8],
    ) -> Result<Option<Vec<Value>>, StorageError> {
        let (root_page_id, columns) = {
            let entry = self
                .entries
                .get(table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
            (entry.root_page_id, entry.schema.columns.clone())
        };

        let Some(raw) = BTree::get(&mut self.pager, root_page_id, key)? else {
            return Ok(None);
        };
        let row = decode_row(&raw, &columns)?;
        Ok(Some(row))
    }

    /// Checks whether `key` exists in `table_name` without loading overflow pages.
    pub fn contains_key(&mut self, table_name: &str, key: &[u8]) -> Result<bool, StorageError> {
        let root_page_id = self
            .entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;
        BTree::contains_key(&mut self.pager, root_page_id, key)
    }

    /// Scans all `(encoded_key, decoded_row)` entries in ascending B+ tree key order.
    pub fn scan_rows(&mut self, table_name: &str) -> Result<Vec<KeyedRow>, StorageError> {
        let (root_page_id, columns) = {
            let entry = self
                .entries
                .get(table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
            (entry.root_page_id, entry.schema.columns.clone())
        };

        let raw_entries = BTree::scan_all(&mut self.pager, root_page_id)?;
        let mut out = Vec::with_capacity(raw_entries.len());
        for (key, val_bytes) in raw_entries {
            let row = decode_row(&val_bytes, &columns)?;
            out.push((key, row));
        }
        Ok(out)
    }

    /// Inserts pre-validated rows into `table_name`, persisting any root or RowID metadata changes.
    pub fn insert_rows(
        &mut self,
        table_name: &str,
        rows: Vec<(Option<Vec<u8>>, Vec<Value>)>,
    ) -> Result<(), StorageError> {
        let (old_root, old_next_row_id, layout_mode) = {
            let entry = self
                .entries
                .get(table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
            (entry.root_page_id, entry.next_row_id, entry.layout_mode)
        };

        let mut root = old_root;
        let mut next_row_id = old_next_row_id;

        for (maybe_key, row) in rows {
            let key = match (layout_mode, maybe_key) {
                (TableLayoutMode::Clustered, Some(k)) => k,
                (TableLayoutMode::RowId, None) => {
                    let rid = next_row_id;
                    next_row_id =
                        next_row_id
                            .checked_add(1)
                            .ok_or_else(|| StorageError::CorruptPage {
                                page_id: 0,
                                reason: "table RowID counter overflow".to_owned(),
                            })?;
                    encode_u64_key(rid).to_vec()
                }
                (TableLayoutMode::RowId, Some(k)) => k,
                (TableLayoutMode::Clustered, None) => {
                    return Err(StorageError::CorruptPage {
                        page_id: 0,
                        reason: "missing primary key for clustered table insert".to_owned(),
                    });
                }
            };
            let encoded = encode_row(&row);
            let (new_root, existed) = BTree::insert(&mut self.pager, root, &key, &encoded, false)?;
            if existed {
                return Err(StorageError::CorruptPage {
                    page_id: new_root,
                    reason: "unexpected duplicate key during pre-validated insert".to_owned(),
                });
            }
            root = new_root;
        }

        let catalog_changed = root != old_root || next_row_id != old_next_row_id;
        if let Some(entry) = self.entries.get_mut(table_name) {
            entry.root_page_id = root;
            entry.next_row_id = next_row_id;
        }
        if catalog_changed {
            self.persist_catalog()?;
        }
        self.pager.flush_dirty_pages()?;
        Ok(())
    }

    /// Applies pre-validated updates: deletes `delete_keys` (if any PKs changed) then upserts
    /// all `(key, new_row)` entries.
    pub fn apply_updates(
        &mut self,
        table_name: &str,
        delete_keys: &[Vec<u8>],
        upserts: &[(Vec<u8>, Vec<Value>)],
    ) -> Result<(), StorageError> {
        let old_root = self
            .entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;

        let mut root = old_root;
        for old_key in delete_keys {
            let (new_root, _) = BTree::delete(&mut self.pager, root, old_key)?;
            root = new_root;
        }
        for (key, new_row) in upserts {
            let encoded = encode_row(new_row);
            let (new_root, _) = BTree::insert(&mut self.pager, root, key, &encoded, true)?;
            root = new_root;
        }

        if root != old_root {
            if let Some(entry) = self.entries.get_mut(table_name) {
                entry.root_page_id = root;
            }
            self.persist_catalog()?;
        }
        self.pager.flush_dirty_pages()?;
        Ok(())
    }

    /// Deletes all `keys` from `table_name`, reclaiming empty leaves and overflow pages.
    pub fn delete_keys(&mut self, table_name: &str, keys: &[Vec<u8>]) -> Result<(), StorageError> {
        if keys.is_empty() {
            return Ok(());
        }
        let old_root = self
            .entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;

        let mut root = old_root;
        for key in keys {
            let (new_root, _) = BTree::delete(&mut self.pager, root, key)?;
            root = new_root;
        }

        if root != old_root {
            if let Some(entry) = self.entries.get_mut(table_name) {
                entry.root_page_id = root;
            }
            self.persist_catalog()?;
        }
        self.pager.flush_dirty_pages()?;
        Ok(())
    }

    /// Drops every table in the store, reclaiming all B+ tree and catalog pages.
    pub fn clear_all_tables(&mut self) -> Result<(), StorageError> {
        let roots: Vec<u32> = self.entries.values().map(|e| e.root_page_id).collect();
        self.entries.clear();
        for root in roots {
            BTree::drop_tree(&mut self.pager, root)?;
        }
        self.persist_catalog()?;
        self.pager.flush_dirty_pages()?;
        Ok(())
    }

    pub fn flush_dirty_pages(&mut self) -> Result<(), StorageError> {
        self.pager.flush_dirty_pages()
    }

    pub fn flush_and_sync(&mut self) -> Result<(), StorageError> {
        self.pager.flush_and_sync()
    }

    pub fn table_stats(&mut self, table_name: &str) -> Result<BTreeStats, StorageError> {
        let root_page_id = self
            .entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;
        BTree::stats(&mut self.pager, root_page_id)
    }

    /// Verifies the entire database: superblock, catalog chain, free-list chain, every table's
    /// B+ tree + overflow chains, and complete page accounting (zero leaked or shared pages).
    pub fn verify_integrity(&mut self) -> Result<StoreStats, StorageError> {
        let total_pages = self.pager.superblock().total_pages;
        let catalog_root = self.pager.superblock().catalog_root_page;

        let mut accounted: HashSet<u32> = HashSet::with_capacity(total_pages as usize);

        // 1. Verify catalog page chain.
        let catalog_page_ids = if catalog_root == INVALID_PAGE_ID {
            Vec::new()
        } else {
            let (_, pids) = read_catalog_pages(&mut self.pager, catalog_root)?;
            pids
        };
        for &pid in &catalog_page_ids {
            if !accounted.insert(pid) {
                return Err(StorageError::CorruptPage {
                    page_id: pid,
                    reason: "duplicate page in catalog chain".to_owned(),
                });
            }
        }

        // 2. Verify free-list chain.
        let free_ids = self.pager.verify_free_list()?;
        for &pid in &free_ids {
            if !accounted.insert(pid) {
                return Err(StorageError::CorruptPage {
                    page_id: pid,
                    reason: format!("page {pid} appears in both catalog and free-list"),
                });
            }
        }

        // 3. Verify every table's B+ tree and overflow chains.
        let table_roots: Vec<(String, u32)> = self
            .entries
            .iter()
            .map(|(name, e)| (name.clone(), e.root_page_id))
            .collect();
        let mut table_stats = BTreeMap::new();
        for (name, root_pid) in table_roots {
            let (stats, owned) = BTree::verify_integrity(&mut self.pager, root_pid)?;
            for pid in owned {
                if !accounted.insert(pid) {
                    return Err(StorageError::CorruptPage {
                        page_id: pid,
                        reason: format!(
                            "page {pid} double-owned (conflict while verifying table '{name}')"
                        ),
                    });
                }
            }
            table_stats.insert(name, stats);
        }

        // 4. Verify zero leaked pages across 1..total_pages.
        let expected_data_pages = (total_pages - 1) as usize;
        if accounted.len() != expected_data_pages {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "page accounting mismatch: accounted {} pages, expected {expected_data_pages} (leaked pages detected)",
                    accounted.len()
                ),
            });
        }

        Ok(StoreStats {
            total_pages,
            catalog_pages: catalog_page_ids.len() as u32,
            free_pages: free_ids.len() as u32,
            tables: table_stats,
        })
    }

    fn persist_catalog(&mut self) -> Result<(), StorageError> {
        let old_head = self.pager.superblock().catalog_root_page;
        let old_pages = if old_head == INVALID_PAGE_ID {
            Vec::new()
        } else {
            let (_, pids) = read_catalog_pages(&mut self.pager, old_head)?;
            pids
        };

        let new_head = if self.entries.is_empty() {
            INVALID_PAGE_ID
        } else {
            let payload = encode_catalog(&self.entries);
            write_catalog_pages(&mut self.pager, &payload)?
        };

        self.pager.superblock_mut().catalog_root_page = new_head;

        for old_pid in old_pages {
            self.pager.free_page(old_pid)?;
        }
        Ok(())
    }
}

fn encode_catalog(entries: &BTreeMap<String, CatalogEntry>) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&CATALOG_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());

    for entry in entries.values() {
        out.extend_from_slice(&entry.table_id.to_le_bytes());
        out.push(entry.layout_mode as u8);
        out.extend_from_slice(&entry.root_page_id.to_le_bytes());
        out.extend_from_slice(&entry.next_row_id.to_le_bytes());

        let name_bytes = entry.schema.name.as_bytes();
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);

        match entry.schema.pk_index {
            Some(pk_idx) => {
                out.push(1);
                out.extend_from_slice(&(pk_idx as u16).to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u16.to_le_bytes());
            }
        }

        out.extend_from_slice(&(entry.schema.columns.len() as u16).to_le_bytes());
        for col in &entry.schema.columns {
            let col_name = col.name.as_bytes();
            out.extend_from_slice(&(col_name.len() as u16).to_le_bytes());
            out.extend_from_slice(col_name);

            let (type_tag, type_arg) = match col.col_type {
                ColumnType::Int => (COL_TYPE_INT, 0u32),
                ColumnType::BigInt => (COL_TYPE_BIGINT, 0u32),
                ColumnType::Varchar(n) => (COL_TYPE_VARCHAR, n),
            };
            out.push(type_tag);
            out.extend_from_slice(&type_arg.to_le_bytes());

            let mut flags = 0u8;
            if col.not_null {
                flags |= COL_FLAG_NOT_NULL;
            }
            if col.primary_key {
                flags |= COL_FLAG_PRIMARY_KEY;
            }
            out.push(flags);
        }
    }

    out
}

fn decode_catalog(
    bytes: &[u8],
    total_pages: u32,
    catalog_root: u32,
) -> Result<BTreeMap<String, CatalogEntry>, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage {
        page_id: catalog_root,
        reason,
    };

    let read_exact_slice = |pos: &mut usize, n: usize| -> Result<&[u8], StorageError> {
        let end = pos
            .checked_add(n)
            .ok_or_else(|| corrupt("catalog offset overflow".to_owned()))?;
        let slice = bytes
            .get(*pos..end)
            .ok_or_else(|| corrupt(format!("catalog truncated at offset {}", *pos)))?;
        *pos = end;
        Ok(slice)
    };

    let mut pos = 0usize;
    let ver_bytes = read_exact_slice(&mut pos, 4)?;
    let ver = u32::from_le_bytes([ver_bytes[0], ver_bytes[1], ver_bytes[2], ver_bytes[3]]);
    if ver != CATALOG_FORMAT_VERSION {
        return Err(corrupt(format!(
            "unsupported catalog payload version {ver}"
        )));
    }

    let tc_bytes = read_exact_slice(&mut pos, 4)?;
    let table_count =
        u32::from_le_bytes([tc_bytes[0], tc_bytes[1], tc_bytes[2], tc_bytes[3]]) as usize;
    let mut entries = BTreeMap::new();

    for _ in 0..table_count {
        let tid_b = read_exact_slice(&mut pos, 4)?;
        let table_id = u32::from_le_bytes([tid_b[0], tid_b[1], tid_b[2], tid_b[3]]);

        let mode_b = read_exact_slice(&mut pos, 1)?[0];
        let layout_mode = TableLayoutMode::from_u8(mode_b, catalog_root)?;

        let root_b = read_exact_slice(&mut pos, 4)?;
        let root_page_id = u32::from_le_bytes([root_b[0], root_b[1], root_b[2], root_b[3]]);
        if root_page_id == INVALID_PAGE_ID || root_page_id >= total_pages {
            return Err(corrupt(format!(
                "catalog table root_page_id {root_page_id} out of bounds (total_pages={total_pages})"
            )));
        }

        let nrid_b = read_exact_slice(&mut pos, 8)?;
        let next_row_id = u64::from_le_bytes([
            nrid_b[0], nrid_b[1], nrid_b[2], nrid_b[3], nrid_b[4], nrid_b[5], nrid_b[6], nrid_b[7],
        ]);

        let name_len_b = read_exact_slice(&mut pos, 2)?;
        let name_len = u16::from_le_bytes([name_len_b[0], name_len_b[1]]) as usize;
        let name_bytes = read_exact_slice(&mut pos, name_len)?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|err| corrupt(format!("invalid UTF-8 table name in catalog: {err}")))?
            .to_owned();

        let has_pk = read_exact_slice(&mut pos, 1)?[0];
        let pk_idx_b = read_exact_slice(&mut pos, 2)?;
        let pk_idx_raw = u16::from_le_bytes([pk_idx_b[0], pk_idx_b[1]]) as usize;

        let col_count_b = read_exact_slice(&mut pos, 2)?;
        let col_count = u16::from_le_bytes([col_count_b[0], col_count_b[1]]) as usize;
        if col_count == 0 {
            return Err(corrupt(format!("catalog table '{name}' has 0 columns")));
        }

        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            let cname_len_b = read_exact_slice(&mut pos, 2)?;
            let cname_len = u16::from_le_bytes([cname_len_b[0], cname_len_b[1]]) as usize;
            let cname_bytes = read_exact_slice(&mut pos, cname_len)?;
            let cname = std::str::from_utf8(cname_bytes)
                .map_err(|err| corrupt(format!("invalid UTF-8 column name in catalog: {err}")))?
                .to_owned();

            let type_tag = read_exact_slice(&mut pos, 1)?[0];
            let type_arg_b = read_exact_slice(&mut pos, 4)?;
            let type_arg =
                u32::from_le_bytes([type_arg_b[0], type_arg_b[1], type_arg_b[2], type_arg_b[3]]);
            let col_type = match type_tag {
                COL_TYPE_INT => ColumnType::Int,
                COL_TYPE_BIGINT => ColumnType::BigInt,
                COL_TYPE_VARCHAR => {
                    if type_arg == 0 || type_arg > 65_535 {
                        return Err(corrupt(format!(
                            "invalid catalog VARCHAR length {type_arg} for column '{cname}'"
                        )));
                    }
                    ColumnType::Varchar(type_arg)
                }
                other => {
                    return Err(corrupt(format!(
                        "unknown column type tag {other} for column '{cname}'"
                    )));
                }
            };

            let flags = read_exact_slice(&mut pos, 1)?[0];
            columns.push(ColumnDef {
                name: cname,
                col_type,
                not_null: (flags & COL_FLAG_NOT_NULL) != 0,
                primary_key: (flags & COL_FLAG_PRIMARY_KEY) != 0,
            });
        }

        let pk_index = match has_pk {
            0 => None,
            1 => {
                if pk_idx_raw >= columns.len() {
                    return Err(corrupt(format!(
                        "catalog pk_index {pk_idx_raw} out of bounds for table '{name}'"
                    )));
                }
                Some(pk_idx_raw)
            }
            other => {
                return Err(corrupt(format!(
                    "invalid catalog has_pk flag {other} for table '{name}'"
                )));
            }
        };

        let schema = TableSchema {
            name: name.clone(),
            columns,
            pk_index,
        };
        if entries
            .insert(
                name.clone(),
                CatalogEntry {
                    table_id,
                    schema,
                    layout_mode,
                    root_page_id,
                    next_row_id,
                },
            )
            .is_some()
        {
            return Err(corrupt(format!(
                "duplicate table '{name}' in catalog payload"
            )));
        }
    }

    if pos != bytes.len() {
        return Err(corrupt(format!(
            "trailing {} bytes in catalog payload",
            bytes.len() - pos
        )));
    }
    Ok(entries)
}

fn write_catalog_pages(pager: &mut Pager, payload: &[u8]) -> Result<u32, StorageError> {
    debug_assert!(!payload.is_empty());
    let num_pages = payload.len().div_ceil(CATALOG_PAGE_CAPACITY);
    let mut pids = Vec::with_capacity(num_pages);
    for _ in 0..num_pages {
        pids.push(pager.alloc_page()?);
    }

    let total_len = u32::try_from(payload.len()).map_err(|_| StorageError::CorruptPage {
        page_id: 0,
        reason: "catalog payload exceeds u32::MAX".to_owned(),
    })?;

    for (i, chunk) in payload.chunks(CATALOG_PAGE_CAPACITY).enumerate() {
        let pid = pids[i];
        let next_pid = pids.get(i + 1).copied().unwrap_or(INVALID_PAGE_ID);
        let mut page = Box::new([0u8; PAGE_SIZE]);
        let mut header = PageHeader::new(PageType::CatalogPage, pid);
        header.aux0 = chunk.len() as u32;
        header.aux1 = next_pid;
        header.aux2 = if i == 0 { total_len } else { 0 };
        header.encode(page.as_mut());
        page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + chunk.len()].copy_from_slice(chunk);
        pager.write_page(pid, page)?;
    }

    Ok(pids[0])
}

fn read_catalog_pages(pager: &mut Pager, head: u32) -> Result<(Vec<u8>, Vec<u32>), StorageError> {
    let mut payload = Vec::new();
    let mut pids = Vec::new();
    let mut seen = HashSet::new();
    let max_hops = pager.superblock().total_pages;
    let mut cur = head;
    let mut declared_total: Option<usize> = None;

    while cur != INVALID_PAGE_ID {
        if pids.len() as u32 >= max_hops || !seen.insert(cur) {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: "cycle detected in catalog page chain".to_owned(),
            });
        }
        let page = pager.read_page_box(cur)?;
        let header = PageHeader::decode(page.as_ref(), cur)?;
        if header.page_type != PageType::CatalogPage {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: format!("expected CatalogPage, got {:?}", header.page_type),
            });
        }
        let chunk_len = header.aux0 as usize;
        if chunk_len == 0 || chunk_len > CATALOG_PAGE_CAPACITY {
            return Err(StorageError::CorruptPage {
                page_id: cur,
                reason: format!("invalid catalog page chunk_len {chunk_len}"),
            });
        }
        if declared_total.is_none() {
            declared_total = Some(header.aux2 as usize);
        }
        payload.extend_from_slice(&page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + chunk_len]);
        pids.push(cur);
        cur = header.aux1;
    }

    if let Some(expected) = declared_total
        && payload.len() != expected
    {
        return Err(StorageError::CorruptPage {
            page_id: head,
            reason: format!(
                "catalog chain length {} does not match declared {expected}",
                payload.len()
            ),
        });
    }

    Ok((payload, pids))
}
