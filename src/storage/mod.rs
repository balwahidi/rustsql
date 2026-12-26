pub mod btree;
mod build_format;
mod catalog_patch;
mod check_table;
mod column_extras;
mod database_charsets;
mod ddl_extras;
pub(crate) mod decimal_codec;
pub mod disk;
pub mod format;
mod index_flags;
mod index_rebuild;
pub mod lock_mgr;
pub mod mvcc;
pub(crate) mod ordered;
pub mod pager;
mod repeated_keys;
pub mod replwal;
pub mod standby;
mod table_extras;
pub(crate) mod text_key;
pub mod tx;
pub mod wal;

pub(crate) use build_format::BuildFormat;
use catalog_patch::EncodedCatalog;
use index_rebuild::{KeyRevisions, SavedRevisions};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::ast::{SortDirection, TriggerEvent, TriggerTiming};
use crate::catalog::NamedCollation;
use crate::catalog::{
    CheckConstraintDef, ColumnDef, DEFAULT_DATABASE, ForeignKeyDef, GeneratedColDef,
    GeneratedStorage, IndexDef, IndexKeyPart, IndexKind, OnDeleteAction, TABLE_KEY_SEP,
    TableSchema, TriggerDef, ViewDef, drop_table_triggers_in_map, drop_trigger_in_map,
    encode_storage_table_key, format_storage_key_for_stats, insert_trigger_in_map,
    is_empty_default_catalog_state, is_information_schema_name, is_performance_schema_name,
    is_reserved_database_name, rename_table_triggers_in_map, resolve_database_in_set,
    resolve_table_key_in_map, resolve_trigger_key_in_map, split_storage_table_key,
    table_has_triggers_in_map,
};
use crate::error::{Span, SqlError};
use crate::fast_hash::FastMap;
use crate::fulltext::{self, FtKvReader, FtMvccOverlay, FulltextQuery, PersistentFtKv};
pub use crate::storage::format::{
    format_timeline_id_hex, generate_distinct_timeline_id, generate_timeline_id,
    parse_timeline_id_hex,
};
pub use crate::storage::pager::RESTORE_IN_PROGRESS_MARKER;
pub use crate::storage::wal::{
    PersistedWalArchiveConfig, PitrReplayer, WAL_ARCHIVE_CONFIG_FILE, WAL_LIVE_SNAPSHOT_SUFFIX,
    archive_live_wal_snapshot_bytes, create_dir_all_durable, encode_checkpoint_with_timeline_frame,
    encode_commit_timed_with_timeline_frame, load_persisted_wal_archive_config,
    recover_with_expected_timeline, remove_persisted_wal_archive_config,
    save_persisted_wal_archive_config, sync_dir_best_effort, wal_live_snapshot_file_name,
    write_file_atomic_replace,
};

use crate::collation::Collation;
use crate::stats::{TableStats, decode_table_stats_section, encode_table_stats_section};
use crate::storage::btree::{BTree, BTreeStats, ScanBounds, ScanStep};
use crate::storage::format::{
    DecodedLocator, FILE_MAGIC, INVALID_PAGE_ID, MAX_KEY_BYTES, PAGE_HEADER_SIZE, PAGE_SIZE,
    PageHeader, PageType, RawColSpan, RowColFilter, SUPERBLOCK_MAGIC_OFFSET, StorageError,
    Superblock, compare_raw_encoded_col_with_collation, decode_f32_key, decode_f64_key,
    decode_i8_key, decode_i16_key, decode_i32_key, decode_i64_key, decode_i128_key,
    decode_index_row, decode_row, decode_row_projected, decode_secondary_index_key_for_def,
    decode_u16_key, decode_u64_key, encode_f32_key, encode_f64_key, encode_i8_key, encode_i16_key,
    encode_i32_key, encode_i64_key, encode_i128_key, encode_index_col_with_prefix,
    encode_index_prefix, encode_pk_locator, encode_raw_row_text_cells, encode_row, encode_u16_key,
    encode_u64_key, leading_index_col_slice, next_prefix_key, pack_row_id, reconstruct_enum_label,
    reconstruct_set_label, scan_raw_row_spans,
};
use crate::storage::mvcc::{BeforeImage, RowMutation, TxWriteBuffer};
use crate::storage::pager::{
    DEFAULT_MAX_CACHED_PAGES, FilePageStore, PageAccess, PageFlush, PageMap, PageRef, PageSet,
    PageStore, Pager,
};
use crate::storage::tx::{
    DEFAULT_CHECKPOINT_WAL_BYTES, DEFAULT_MAX_TX_DIRTY_PAGES, OverlayPager,
    PreparedCheckpointRecycle, ReadOverlayPager, ReadStagedPager, StagedCommitTicket, TxOverlay,
    WalCoordinator, WalMetrics, WalPublishAction, WriteGate,
};
use crate::storage::wal::{
    ArchivingWalStore, FileWalStore, MemWalStore, RecoveryReport, WAL_HEADER_SIZE,
    WalArchiveConfig, WalHeader, WalStore,
};
use crate::types::{ColumnType, MAX_DECIMAL_PRECISION, Value};

const CATALOG_FORMAT_VERSION_V1: u32 = 1;
const CATALOG_FORMAT_VERSION_V2: u32 = 2;
const CATALOG_FORMAT_VERSION_V3: u32 = 3;
const CATALOG_FORMAT_VERSION_V4: u32 = 4;
const CATALOG_FORMAT_VERSION_V5: u32 = 5;
const CATALOG_FORMAT_VERSION_V6: u32 = 6;
const CATALOG_FORMAT_VERSION_V7: u32 = 7;
const CATALOG_FORMAT_VERSION_V8: u32 = 8;
const CATALOG_FORMAT_VERSION_V9: u32 = 9;
const CATALOG_FORMAT_VERSION_V10: u32 = 10;
const CATALOG_FORMAT_VERSION_V11: u32 = 11;
const CATALOG_FORMAT_VERSION_V12: u32 = 12;
const CATALOG_FORMAT_VERSION: u32 = CATALOG_FORMAT_VERSION_V12;
/// Catalog V11/V12 extensible TLV trailer section tags.
const CATALOG_EXT_GENERATED_COLUMNS: u16 = 0x0001;
const CATALOG_EXT_INDEX_METADATA: u16 = 0x0002;
const CATALOG_EXT_COLUMN_COMMENTS: u16 = 0x0004;
/// `ON UPDATE CURRENT_TIMESTAMP` and `DEFAULT (expr)`.
const CATALOG_EXT_COLUMN_ATTRS: u16 = 0x0008;
const CATALOG_EXT_TRIGGERS: u16 = 0x0010;
/// Table comments, legacy character sets, index attributes and `DOUBLE(M,D)`.
const CATALOG_EXT_TABLE_ATTRS: u16 = 0x0020;
/// Only with indexes whose keys are computed: the `INDEX_KEY_REVISION` that they were built with.
const CATALOG_EXT_INDEX_KEYS: u16 = 0x0040;
/// `INVISIBLE` columns and `NOT ENFORCED` checks.
const CATALOG_EXT_DDL_ATTRS: u16 = 0x0080;
/// Only with keys of texts that do not compare by bytes: the `TEXT_KEY_REVISION` that they were made
/// with, and the tables with rows whose primary keys an older build told apart.
const CATALOG_EXT_TEXT_KEYS: u16 = 0x0100;
/// `INVISIBLE` indexes, those of foreign keys and primary keys with a prefix.
const CATALOG_EXT_INDEX_FLAGS: u16 = 0x0200;
/// Databases whose default character set is `latin1`, `ascii` or `utf8mb3`.
const CATALOG_EXT_DATABASE_CHARSETS: u16 = 0x0400;
/// Added to the tag of a `SQL SECURITY INVOKER` view. Older builds refuse it; they would read the
/// tables of the view for everybody.
const VIEW_TAG_INVOKER: u8 = 8;
const CATALOG_PAGE_CAPACITY: usize = PAGE_SIZE - PAGE_HEADER_SIZE;
const COL_TYPE_INT: u8 = 1;
const COL_TYPE_BIGINT: u8 = 2;
const COL_TYPE_VARCHAR: u8 = 3;
const COL_TYPE_DOUBLE: u8 = 4;
const COL_TYPE_TINYINT: u8 = 5;
const COL_TYPE_DECIMAL: u8 = 6;
const COL_TYPE_DATE: u8 = 7;
const COL_TYPE_DATETIME: u8 = 8;
const COL_TYPE_TIMESTAMP: u8 = 9;
const COL_TYPE_TEXT: u8 = 10;
const COL_TYPE_JSON: u8 = 11;
const COL_TYPE_BLOB: u8 = 12;
const COL_TYPE_VARBINARY: u8 = 13;
const COL_TYPE_BINARY: u8 = 14;
const COL_TYPE_TINYINT_UNSIGNED: u8 = 15;
const COL_TYPE_SMALLINT: u8 = 16;
const COL_TYPE_SMALLINT_UNSIGNED: u8 = 17;
const COL_TYPE_MEDIUMINT: u8 = 18;
const COL_TYPE_MEDIUMINT_UNSIGNED: u8 = 19;
const COL_TYPE_INT_UNSIGNED: u8 = 20;
const COL_TYPE_BIGINT_UNSIGNED: u8 = 21;
const COL_TYPE_FLOAT: u8 = 22;
const COL_TYPE_CHAR: u8 = 23;
const COL_TYPE_TIME: u8 = 24;
const COL_TYPE_YEAR: u8 = 25;
const COL_TYPE_BIT: u8 = 26;
const COL_TYPE_ENUM: u8 = 27;
const COL_TYPE_SET: u8 = 28;
const COL_FLAG_NOT_NULL: u8 = 0x01;
const COL_FLAG_PRIMARY_KEY: u8 = 0x02;
const COL_FLAG_AUTO_INCREMENT: u8 = 0x04;
const COL_FLAG_DEFAULT_CURRENT_TIMESTAMP: u8 = 0x08;
const COL_FLAG_DEFAULT_TS_FSP_SHIFT: u8 = 4;
const COL_FLAG_DEFAULT_TS_FSP_MASK: u8 = 0x70;
const COL_EXT_ZEROFILL: u8 = 0x01;
const COL_EXT_HAS_DISPLAY_WIDTH: u8 = 0x02;
const DEF_TAG_NONE: u8 = 0;
const DEF_TAG_NULL: u8 = 1;
const DEF_TAG_INT: u8 = 2;
const DEF_TAG_BIGINT: u8 = 3;
const DEF_TAG_FLOAT: u8 = 4;
const DEF_TAG_TEXT: u8 = 5;
const DEF_TAG_TINYINT: u8 = 6;
const DEF_TAG_DECIMAL: u8 = 7;
const DEF_TAG_DATE: u8 = 8;
const DEF_TAG_DATETIME: u8 = 9;
const DEF_TAG_JSON: u8 = 10;
const DEF_TAG_BYTES: u8 = 11;
const DEF_TAG_SMALLINT: u8 = 12;
const DEF_TAG_UINT: u8 = 13;
const DEF_TAG_FLOAT32: u8 = 14;
const DEF_TAG_TIME: u8 = 15;
const DEF_TAG_YEAR: u8 = 16;
const DEF_TAG_BIT: u8 = 17;
const DEF_TAG_ENUM: u8 = 18;
const DEF_TAG_SET: u8 = 19;
const DEF_TAG_LONG_DECIMAL: u8 = 20;

/// Lightweight resolved B+ tree root handle for hoisting PK lookup metadata out of join loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedPkLookup {
    pub table_id: u32,
    pub root_page_id: u32,
    pub pk_index_root_page: u32,
}

/// Lightweight resolved secondary-index root handle for hoisting existence/range checks out of join loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedSecLookup {
    pub table_id: u32,
    pub idx_root_page_id: u32,
}

/// Cursor-resumable PK chunk result: `(decoded_rows, last_visited_raw_pk_or_eof)`.
pub type PkRowChunk = (Vec<Vec<Value>>, Option<Vec<u8>>);

/// Selects the Gate B E05 hybrid adaptive table storage layout mode:
/// - Fixed-width single-column scalar PKs (`TINYINT`, `INT`, `BIGINT`, `DOUBLE`, `DECIMAL`,
///   `DATE`, `DATETIME`, `TIMESTAMP`) or compact `VARCHAR(<=8)` PK -> `Clustered` (`0` extra PK
///   mapping index)
/// - Composite PKs (`PRIMARY KEY (a, b, ...)`), wide `VARCHAR(>8)` PK (e.g. `VARCHAR(36)` UUID),
///   `TEXT` PK, or heap (no PK) -> `RowId`
pub fn select_layout_mode(schema: &TableSchema) -> TableLayoutMode {
    if schema.pk_cols().len() > 1 {
        return TableLayoutMode::RowId;
    }
    match schema.pk_index {
        None => TableLayoutMode::RowId,
        Some(pk_idx) => {
            let pk_col = &schema.columns[pk_idx];
            if pk_col.col_type.is_text_like() && !pk_col.collation.is_binary() {
                // Non-binary collated text/char PKs store lossy sort keys in the PK map while
                // primary rows preserve original casing/accents.
                return TableLayoutMode::RowId;
            }
            match pk_col.col_type {
                ColumnType::TinyInt
                | ColumnType::TinyIntUnsigned
                | ColumnType::SmallInt
                | ColumnType::SmallIntUnsigned
                | ColumnType::MediumInt
                | ColumnType::MediumIntUnsigned
                | ColumnType::Int
                | ColumnType::IntUnsigned
                | ColumnType::BigInt
                | ColumnType::BigIntUnsigned
                | ColumnType::Float
                | ColumnType::Double
                | ColumnType::Decimal { .. }
                | ColumnType::Date
                | ColumnType::DateTime
                | ColumnType::Timestamp
                | ColumnType::Time
                | ColumnType::Year
                | ColumnType::Bit(_)
                | ColumnType::Enum
                | ColumnType::Set => TableLayoutMode::Clustered,
                ColumnType::Char(n)
                | ColumnType::Varchar(n)
                | ColumnType::VarBinary(n)
                | ColumnType::Binary(n)
                    if n <= 8 =>
                {
                    TableLayoutMode::Clustered
                }
                ColumnType::Char(_)
                | ColumnType::Varchar(_)
                | ColumnType::Text
                | ColumnType::VarBinary(_)
                | ColumnType::Binary(_)
                | ColumnType::Blob
                | ColumnType::Json => TableLayoutMode::RowId,
            }
        }
    }
}

/// Encodes a table's primary key value(s) into raw B+ tree key bytes (enforcing `MAX_KEY_BYTES`).
pub fn encode_raw_pk(schema: &TableSchema, row: &[Value]) -> Result<Option<Vec<u8>>, StorageError> {
    if schema.pk_cols().is_empty() {
        return Ok(None);
    }
    repeated_keys::own_key(schema, row, encode_pk_cols(schema, row)).map(Some)
}

fn encode_pk_cols(schema: &TableSchema, row: &[Value]) -> Result<Vec<u8>, StorageError> {
    let pk_cols = schema.pk_cols();
    if let &[pk_col] = pk_cols {
        return encode_raw_pk_val(&schema.columns[pk_col], &row[pk_col]);
    }
    let (bytes, has_null) = encode_index_prefix(row, &schema.columns, pk_cols)?;
    if has_null {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: "NULL value in composite primary key".to_owned(),
        });
    }
    if bytes.len() > MAX_KEY_BYTES {
        return Err(StorageError::KeyTooLarge {
            len: bytes.len(),
            max: MAX_KEY_BYTES,
        });
    }
    Ok(bytes)
}

/// Encodes a single typed primary key `Value` into raw B+ tree key bytes.
pub fn encode_raw_pk_val(col: &ColumnDef, val: &Value) -> Result<Vec<u8>, StorageError> {
    let col_type = col.col_type;
    match (col_type, val) {
        (ColumnType::TinyInt, Value::TinyInt(k)) => Ok(encode_i8_key(*k).to_vec()),
        (ColumnType::SmallInt, Value::SmallInt(k)) => Ok(encode_i16_key(*k).to_vec()),
        (ColumnType::MediumInt | ColumnType::Int, Value::Int(k)) => Ok(encode_i32_key(*k).to_vec()),
        (ColumnType::BigInt, Value::BigInt(k)) => Ok(encode_i64_key(*k).to_vec()),
        (
            ColumnType::TinyIntUnsigned
            | ColumnType::SmallIntUnsigned
            | ColumnType::MediumIntUnsigned
            | ColumnType::IntUnsigned
            | ColumnType::BigIntUnsigned,
            Value::UInt(k),
        ) => Ok(encode_u64_key(*k).to_vec()),
        (ColumnType::Float, Value::Float32(k)) => Ok(encode_f32_key(*k).to_vec()),
        (ColumnType::Double, Value::Float(k)) => Ok(encode_f64_key(*k).to_vec()),
        (ColumnType::Decimal { precision, scale }, Value::Decimal(d)) => {
            let mut key = Vec::with_capacity(decimal_codec::key_len(precision));
            decimal_codec::append_key(&mut key, *d, precision, scale)?;
            Ok(key)
        }
        (ColumnType::Date, Value::Date(days)) => Ok(encode_i32_key(*days).to_vec()),
        (ColumnType::DateTime | ColumnType::Timestamp, Value::DateTime(us)) => {
            Ok(encode_i64_key(*us).to_vec())
        }
        (ColumnType::Time, Value::Time(us)) => Ok(encode_i64_key(*us).to_vec()),
        (ColumnType::Year, Value::Year(y)) => Ok(encode_u16_key(*y).to_vec()),
        (ColumnType::Bit(_), Value::Bit { value, .. }) => Ok(encode_u64_key(*value).to_vec()),
        (ColumnType::Enum, Value::Enum { idx, .. }) => Ok(encode_u16_key(*idx).to_vec()),
        (ColumnType::Set, Value::Set { bits, .. }) => Ok(encode_u64_key(*bits).to_vec()),
        (ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text, Value::Text(s)) => {
            let key = text_key::text_key(col.collation, s, text_key::chars(col_type, None));
            if key.len() > MAX_KEY_BYTES {
                return Err(StorageError::KeyTooLarge {
                    len: key.len(),
                    max: MAX_KEY_BYTES,
                });
            }
            Ok(key.into_owned())
        }
        (ColumnType::VarBinary(_) | ColumnType::Binary(_), Value::Bytes(b)) => {
            if b.len() > MAX_KEY_BYTES {
                return Err(StorageError::KeyTooLarge {
                    len: b.len(),
                    max: MAX_KEY_BYTES,
                });
            }
            Ok(b.to_vec())
        }
        _ => Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("invalid primary key value {val:?} for type {col_type:?}"),
        }),
    }
}

/// Decodes raw primary B+ tree key bytes back into a typed `Value`.
pub fn decode_raw_pk(col: &ColumnDef, bytes: &[u8]) -> Result<Value, StorageError> {
    let col_type = col.col_type;
    match col_type {
        ColumnType::TinyInt => Ok(Value::TinyInt(decode_i8_key(bytes)?)),
        ColumnType::SmallInt => Ok(Value::SmallInt(decode_i16_key(bytes)?)),
        ColumnType::MediumInt | ColumnType::Int => Ok(Value::Int(decode_i32_key(bytes)?)),
        ColumnType::BigInt => Ok(Value::BigInt(decode_i64_key(bytes)?)),
        ColumnType::TinyIntUnsigned
        | ColumnType::SmallIntUnsigned
        | ColumnType::MediumIntUnsigned
        | ColumnType::IntUnsigned
        | ColumnType::BigIntUnsigned => Ok(Value::UInt(decode_u64_key(bytes)?)),
        ColumnType::Float => Ok(Value::float32(decode_f32_key(bytes)?)),
        ColumnType::Double => Ok(Value::float(decode_f64_key(bytes)?)),
        ColumnType::Decimal { precision, scale } => Ok(Value::Decimal(decimal_codec::read_key(
            bytes, precision, scale,
        )?)),
        ColumnType::Date => Ok(Value::Date(decode_i32_key(bytes)?)),
        ColumnType::DateTime | ColumnType::Timestamp => Ok(Value::DateTime(decode_i64_key(bytes)?)),
        ColumnType::Time => Ok(Value::Time(decode_i64_key(bytes)?)),
        ColumnType::Year => Ok(Value::Year(decode_u16_key(bytes)?)),
        ColumnType::Bit(width) => Ok(Value::Bit {
            value: decode_u64_key(bytes)?,
            width,
        }),
        ColumnType::Enum => {
            let idx = decode_u16_key(bytes)?;
            Ok(Value::Enum {
                idx,
                label: reconstruct_enum_label(&col.enum_values, idx),
            })
        }
        ColumnType::Set => {
            let bits = decode_u64_key(bytes)?;
            Ok(Value::Set {
                bits,
                label: reconstruct_set_label(&col.enum_values, bits),
            })
        }
        ColumnType::Char(_) | ColumnType::Varchar(_) | ColumnType::Text => {
            if !col.collation.is_binary() {
                return Err(StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!(
                        "cannot reconstruct non-binary collated primary key '{}' from sort key",
                        col.name
                    ),
                });
            }
            let s = std::str::from_utf8(bytes).map_err(|err| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("invalid UTF-8 in primary key bytes: {err}"),
            })?;
            Ok(Value::Text(s.to_owned()))
        }
        ColumnType::VarBinary(_) | ColumnType::Binary(_) => {
            Ok(Value::Bytes(bytes.to_vec().into_boxed_slice()))
        }
        ColumnType::Json | ColumnType::Blob => Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("non-indexable primary key type {col_type:?}"),
        }),
    }
}

/// Encodes the trailing row locator appended to every secondary index key.
pub fn encode_row_locator(
    layout_mode: TableLayoutMode,
    schema: &TableSchema,
    row: &[Value],
    row_id: Option<u64>,
) -> Result<Vec<u8>, StorageError> {
    match layout_mode {
        TableLayoutMode::Clustered => {
            let pk_col = schema.pk_index.ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: "clustered table missing pk_index".to_owned(),
            })?;
            let mut out = Vec::with_capacity(16);
            encode_pk_locator(&mut out, &schema.columns[pk_col], &row[pk_col])?;
            Ok(out)
        }
        TableLayoutMode::RowId => {
            let rid = row_id.ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: "missing RowID for RowId table locator".to_owned(),
            })?;
            Ok(encode_u64_key(rid).to_vec())
        }
    }
}

/// Builds `(full_secondary_key, column_prefix, has_null)` for a row and enforces `MAX_KEY_BYTES`.
pub fn build_secondary_index_key(
    layout_mode: TableLayoutMode,
    schema: &TableSchema,
    idx_cols: &[usize],
    row: &[Value],
    row_id: Option<u64>,
) -> Result<(Vec<u8>, Vec<u8>, bool), StorageError> {
    let (prefix, has_null) = encode_index_prefix(row, &schema.columns, idx_cols)?;
    let locator = encode_row_locator(layout_mode, schema, row, row_id)?;
    let mut full = Vec::with_capacity(prefix.len() + locator.len());
    full.extend_from_slice(&prefix);
    full.extend_from_slice(&locator);
    if full.len() > MAX_KEY_BYTES {
        return Err(StorageError::KeyTooLarge {
            len: full.len(),
            max: MAX_KEY_BYTES,
        });
    }
    Ok((full, prefix, has_null))
}

/// Encodes only the key-part prefix (no row locator) for any `IndexDef` (plain, prefix,
/// `BLOB(N)`, or functional/expression index), returning `(prefix_bytes, has_null)`.
pub fn encode_index_prefix_for_def(
    schema: &TableSchema,
    idx: &IndexDef,
    row: &[Value],
) -> Result<(Vec<u8>, bool), StorageError> {
    if idx.is_fulltext() {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("FULLTEXT index '{}' has no B+ tree key", idx.name),
        });
    }
    let own = crate::exec::index_row(schema, idx, row)?;
    let row = own.as_ref().map_or(row, |(row, _)| row);
    if idx.is_plain_col_index() {
        return encode_index_prefix(row, &schema.columns, &idx.columns);
    }
    let mut prefix = Vec::with_capacity(idx.key_parts.len() * 12);
    let mut has_null = false;
    for part in &idx.key_parts {
        match part {
            IndexKeyPart::Column {
                col_idx,
                prefix_len,
            } => {
                let col = &schema.columns[*col_idx];
                let val = &row[*col_idx];
                if matches!(val, Value::Null) {
                    has_null = true;
                }
                encode_index_col_with_prefix(
                    &mut prefix,
                    col.col_type,
                    col.collation,
                    val,
                    *prefix_len,
                )?;
            }
            IndexKeyPart::Expr {
                expr_sql,
                inferred_type,
                collation,
            } => {
                let val = index_expr_value(schema, idx, row, expr_sql, *inferred_type)?;
                if matches!(val, Value::Null) {
                    has_null = true;
                }
                encode_index_col_with_prefix(&mut prefix, *inferred_type, *collation, &val, None)?;
            }
        }
    }
    Ok((prefix, has_null))
}

fn index_expr_value(
    schema: &TableSchema,
    index: &IndexDef,
    row: &[Value],
    expr_sql: &str,
    inferred_type: ColumnType,
) -> Result<Value, StorageError> {
    crate::exec::eval_index_expr_value(schema, row, expr_sql, inferred_type).map_err(|error| {
        // Out of the range of the key's type; an expression has its own errors.
        let is_out_of_range =
            error.errno == 1264 || error.errno == 1690 && error.message.starts_with("DECIMAL");
        let error = if is_out_of_range {
            SqlError::functional_index_out_of_range(&index.name)
        } else {
            error
        };
        StorageError::IndexExpression(Box::new(error))
    })
}

/// Builds `(full_secondary_key, column_prefix, has_null)` for any `IndexDef` (plain, prefix,
/// `BLOB(N)`, or functional/expression index), enforcing `MAX_KEY_BYTES`.
pub fn build_secondary_index_key_for_def(
    layout_mode: TableLayoutMode,
    schema: &TableSchema,
    idx: &IndexDef,
    row: &[Value],
    row_id: Option<u64>,
) -> Result<(Vec<u8>, Vec<u8>, bool), StorageError> {
    if idx.is_fulltext() {
        return Err(StorageError::CorruptPage {
            page_id: 0,
            reason: format!("FULLTEXT index '{}' has no B+ tree key", idx.name),
        });
    }
    let own = crate::exec::index_row(schema, idx, row)?;
    let row = own.as_ref().map_or(row, |(row, _)| row);
    if idx.is_plain_col_index() {
        return build_secondary_index_key(layout_mode, schema, &idx.columns, row, row_id);
    }
    let mut prefix = Vec::with_capacity(idx.key_parts.len() * 12);
    let mut has_null = false;
    for part in &idx.key_parts {
        match part {
            IndexKeyPart::Column {
                col_idx,
                prefix_len,
            } => {
                let col = &schema.columns[*col_idx];
                let val = &row[*col_idx];
                if matches!(val, Value::Null) {
                    has_null = true;
                }
                encode_index_col_with_prefix(
                    &mut prefix,
                    col.col_type,
                    col.collation,
                    val,
                    *prefix_len,
                )?;
            }
            IndexKeyPart::Expr {
                expr_sql,
                inferred_type,
                collation,
            } => {
                let val = index_expr_value(schema, idx, row, expr_sql, *inferred_type)?;
                if matches!(val, Value::Null) {
                    has_null = true;
                }
                encode_index_col_with_prefix(&mut prefix, *inferred_type, *collation, &val, None)?;
            }
        }
    }
    let locator = encode_row_locator(layout_mode, schema, row, row_id)?;
    let mut full = Vec::with_capacity(prefix.len() + locator.len());
    full.extend_from_slice(&prefix);
    full.extend_from_slice(&locator);
    if full.len() > MAX_KEY_BYTES {
        return Err(StorageError::KeyTooLarge {
            len: full.len(),
            max: MAX_KEY_BYTES,
        });
    }
    Ok((full, prefix, has_null))
}

fn leading_index_part_type(idx: &IndexDef, columns: &[ColumnDef]) -> ColumnType {
    match idx.key_parts.first() {
        Some(IndexKeyPart::Column { col_idx, .. }) => columns[*col_idx].col_type,
        Some(IndexKeyPart::Expr { inferred_type, .. }) => *inferred_type,
        None => columns[idx.columns[0]].col_type,
    }
}

fn encode_row_bytes_for_schema(schema: &TableSchema, row: &[Value]) -> Vec<u8> {
    if !schema.has_virtual_column() {
        return encode_row(row);
    }
    let mut stripped = row.to_vec();
    for (col, slot) in schema.columns.iter().zip(stripped.iter_mut()) {
        if col.is_virtual() {
            *slot = Value::Null;
        }
    }
    encode_row(&stripped)
}

/// The bytes that `row`, as the session sees it, is stored as.
fn encode_session_row(schema: &TableSchema, row: &[Value]) -> Result<Vec<u8>, StorageError> {
    if crate::exec::rows_are_in_stored_form(schema) {
        return Ok(encode_row_bytes_for_schema(schema, row));
    }
    let mut stored = row.to_vec();
    crate::exec::row_to_storage(schema, &mut stored)?;
    Ok(encode_row_bytes_for_schema(schema, &stored))
}

/// Whether an update certainly leaves the entry of the row in `idx` as it is. That is only said of
/// an index on stored columns: other sessions may compute another value for the others.
pub fn update_keeps_index_entry(
    layout_mode: TableLayoutMode,
    schema: &TableSchema,
    idx: &IndexDef,
    old_row: &[Value],
    new_row: &[Value],
) -> bool {
    let is_kept = |col: usize| !schema.columns[col].is_virtual() && old_row[col] == new_row[col];
    idx.kind == IndexKind::BTree
        && idx.key_parts.iter().all(|part| match part {
            IndexKeyPart::Column { col_idx, .. } => is_kept(*col_idx),
            IndexKeyPart::Expr { .. } => false,
        })
        && (layout_mode == TableLayoutMode::RowId || schema.pk_cols().iter().all(|&c| is_kept(c)))
}

fn decode_row_for_schema(bytes: &[u8], schema: &TableSchema) -> Result<Vec<Value>, StorageError> {
    let mut row = decode_row(bytes, &schema.columns)?;
    if schema.has_virtual_column() {
        crate::exec::materialize_virtual_columns_storage(schema, &mut row, None)?;
    }
    crate::memory::row_was_read(&row)?;
    Ok(row)
}

fn decode_row_projected_for_schema(
    bytes: &[u8],
    schema: &TableSchema,
    needed_mask: Option<u64>,
    filter: Option<RowColFilter>,
) -> Result<Option<Vec<Value>>, StorageError> {
    let effective_filter = match filter {
        Some(RowColFilter::IsNull(c) | RowColFilter::IsNotNull(c))
            if schema.columns.get(c).is_some_and(ColumnDef::is_virtual) =>
        {
            None
        }
        other => other,
    };
    let Some(mut row) =
        decode_row_projected(bytes, &schema.columns, needed_mask, effective_filter)?
    else {
        return Ok(None);
    };
    if schema.has_virtual_column() {
        crate::exec::materialize_virtual_columns_storage(schema, &mut row, needed_mask)?;
    }
    crate::memory::row_was_read(&row)?;
    Ok(Some(row))
}

fn find_entry<'a>(
    entries: &'a BTreeMap<String, Arc<CatalogEntry>>,
    table_name: &str,
) -> Result<&'a CatalogEntry, StorageError> {
    entries
        .get(table_name)
        .map(Arc::as_ref)
        .ok_or_else(|| StorageError::CorruptPage {
            page_id: 0,
            reason: format!("missing catalog entry for table '{table_name}'"),
        })
}

/// Encoded primary/RowID key paired with a decoded typed row.
pub type KeyedRow = (Vec<u8>, Vec<Value>);

/// Configuration parameters for opening a persistent Stage 4 store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistentStoreConfig {
    pub max_cached_pages: usize,
    pub max_tx_dirty_pages: usize,
    pub checkpoint_wal_bytes: u64,
    /// Archive completed WAL generations here before recycling the live WAL.
    pub wal_archive_dir: Option<PathBuf>,
    /// Block R3: opens the store in read-only standby mode (skips `reclaim_all_pending_drops()`
    /// and rejects `--wal-archive-dir`).
    pub standby_mode: bool,
    /// Block R3: bounded in-memory completed WAL segment retention cap (`0` when disabled).
    pub wal_keep_bytes: u64,
}

impl Default for PersistentStoreConfig {
    fn default() -> Self {
        Self {
            max_cached_pages: DEFAULT_MAX_CACHED_PAGES,
            max_tx_dirty_pages: DEFAULT_MAX_TX_DIRTY_PAGES,
            checkpoint_wal_bytes: DEFAULT_CHECKPOINT_WAL_BYTES,
            wal_archive_dir: None,
            standby_mode: false,
            wal_keep_bytes: 0,
        }
    }
}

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

/// Pre-encoded MySQL text-protocol row payloads stored in a single flat arena (zero per-row
/// `Value`, `String`, or `Vec<Value>` allocations).
#[derive(Debug)]
pub struct WireTextRowBatch {
    pub arena: Vec<u8>,
    /// `(start, len)` byte spans inside `arena` in exact final output order.
    pub rows: Vec<(usize, usize)>,
}

/// Persistent catalog metadata for a single table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogEntry {
    pub table_id: u32,
    pub schema: Arc<TableSchema>,
    pub layout_mode: TableLayoutMode,
    pub root_page_id: u32,
    /// Hidden unique PK -> 8-byte RowID mapping B+ tree root page for `TableLayoutMode::RowId`
    /// tables with a primary key (`INVALID_PAGE_ID` / `0` when absent).
    pub pk_index_root_page: u32,
    pub next_row_id: u64,
    pub next_auto_inc: u64,
}

/// Whole-database integrity and storage statistics returned by `PersistentStore::verify_integrity`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreStats {
    pub total_pages: u32,
    pub catalog_pages: u32,
    pub free_pages: u32,
    pub tables: BTreeMap<String, BTreeStats>,
    pub pk_map_stats: BTreeMap<String, BTreeStats>,
    pub index_stats: BTreeMap<String, BTreeMap<String, BTreeStats>>,
}

/// One pre-validated row update applied atomically across primary, PK-map, and secondary indexes.
#[derive(Debug, Clone)]
pub struct RowUpdateOp {
    pub old_primary_key: Vec<u8>,
    pub old_row: Vec<Value>,
    pub new_row: Vec<Value>,
    pub changed: bool,
}

#[derive(Debug)]
struct StagedTx {
    commit_lsn: u64,
    dirty_pages: Vec<(u32, PageRef)>,
    superblock: Option<Superblock>,
    entries: Option<Arc<BTreeMap<String, Arc<CatalogEntry>>>>,
    views: Option<Arc<BTreeMap<String, ViewDef>>>,
    triggers: Option<Arc<BTreeMap<String, TriggerDef>>>,
    databases: Option<Arc<BTreeSet<String>>>,
    database_collations: Option<Arc<BTreeMap<String, NamedCollation>>>,
    table_stats: Option<Arc<BTreeMap<String, TableStats>>>,
    default_db: Option<Option<String>>,
    databases_explicit: Option<bool>,
    pending_drop_roots: Option<Vec<u32>>,
}

/// Block O: crash-recovery telemetry snapshot recorded once during `open_with_stores`.
/// Stored behind `Arc` so observability scrapes read it without acquiring any storage lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RecoveryMetrics {
    pub duration_us: u64,
    pub wal_generation: u64,
    pub checkpoint_lsn: u64,
    pub replayed_txs: u64,
    pub replayed_pages: u64,
    pub discarded_uncommitted_txs: u64,
    pub truncated_tail_bytes: u64,
}

/// Refuses a data directory whose database file is missing or empty while files that are only
/// written beside a database remain: opening it would start an empty database over the old one.
/// A log that still holds everything ever committed is let through: recovery rebuilds the database.
/// Refuses files that are behind what was written only once the database had got further: they are
/// older copies. `log_end` is the last LSN in the log, 0 in one without records, and `replica_log`
/// the generation of the log of a replica.
pub(crate) fn check_not_behind(
    dir: &Path,
    superblock: &Superblock,
    log_end: u64,
    replica_log: Option<u64>,
) -> Result<(), StorageError> {
    let reached = log_end.max(superblock.checkpoint_lsn);
    let retained = replwal::last_retained_lsn(dir).map(|lsn| {
        let remedy = "or give the commits after it up: remove rustsql.replwal, and set the replicas up again";
        (lsn, "rustsql.replwal", remedy)
    });
    // The marker counts beside a log beyond the one that Page 0 names, as an older database is
    // left with. An empty log put in place of a lost one, to give its commits up, takes Page 0's
    // own number, and the marker still knows of them then. It must be of this database, and not
    // left over from before a promotion.
    let marked = replica_log
        .filter(|log| superblock.log_generation != 0 && *log > superblock.log_generation)
        .map(|_| standby::read_standby_marker(dir))
        .transpose()?
        .flatten()
        .filter(|marker| marker.timeline_id == superblock.timeline_id)
        .and_then(|marker| match marker.history {
            standby::HistoryPoint::Commit { lsn, .. } => Some((
                lsn,
                "rustsql.standby",
                "or set the replica up again with `rustsql replica-init`",
            )),
            _ => None,
        });
    for (lsn, witness, remedy) in [retained, marked].into_iter().flatten() {
        if lsn > reached {
            return Err(StorageError::CorruptWal(format!(
                "rustsql.db and rustsql.wal are older than {witness}: they end at LSN {reached}, but {witness} knows of a commit at LSN {lsn}. Put back the files that belong together, {remedy}"
            )));
        }
    }
    Ok(())
}

fn check_database_file_present(dir: &Path) -> Result<(), StorageError> {
    let db = dir.join(crate::storage::pager::DB_FILE_NAME);
    if std::fs::metadata(&db).is_ok_and(|m| m.len() > 0) {
        return Ok(());
    }
    let left: Vec<&str> = [
        crate::storage::wal::WAL_FILE_NAME,
        "rustsql.auth",
        crate::runtime_config::AUTO_CNF_FILE,
        crate::storage::wal::WAL_ARCHIVE_CONFIG_FILE,
        replwal::REPLICATION_WAL_DIR,
        standby::STANDBY_MARKER_FILE,
    ]
    .into_iter()
    .filter(|name| std::fs::metadata(dir.join(name)).is_ok_and(|m| m.is_dir() || m.len() > 0))
    .collect();
    if left.is_empty() {
        return Ok(());
    }
    let wal = dir.join(crate::storage::wal::WAL_FILE_NAME);
    if left.contains(&crate::storage::wal::WAL_FILE_NAME)
        && crate::storage::wal::holds_complete_history(&std::fs::read(wal)?)
    {
        return Ok(());
    }
    Err(StorageError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "'{}' has no database: {} is missing or empty, but {} remain. Restore the directory from a backup. To start an empty database instead, use an empty directory",
            dir.display(),
            crate::storage::pager::DB_FILE_NAME,
            left.join(", "),
        ),
    )))
}

/// A power failure during the first start can leave Page 0 in part, or as zeros of its length, and
/// no later start would get past it. Nothing was committed to such a database: the log is written
/// only after that page is synced, and nothing else is beside it yet. It is emptied, to be made
/// again. Anything else is left for the checks to report.
fn discard_half_made_database(
    dir: &Path,
    pages: &mut FilePageStore,
    log: &FileWalStore,
) -> Result<(), StorageError> {
    let len = pages.raw_len()?;
    let beside = [
        "rustsql.auth",
        crate::runtime_config::AUTO_CNF_FILE,
        crate::storage::wal::WAL_ARCHIVE_CONFIG_FILE,
        replwal::REPLICATION_WAL_DIR,
        standby::STANDBY_MARKER_FILE,
    ];
    if len == 0
        || len > PAGE_SIZE as u64
        || !log.is_empty()?
        || beside.iter().any(|name| dir.join(name).exists())
    {
        return Ok(());
    }
    let mut page = std::fs::read(dir.join(crate::storage::pager::DB_FILE_NAME))?;
    let whole = page.len() == PAGE_SIZE;
    page.resize(PAGE_SIZE, 0);
    // What is there is of a new database, or was never written: the magic, and no second page.
    let magic = &page[SUPERBLOCK_MAGIC_OFFSET..SUPERBLOCK_MAGIC_OFFSET + 8];
    let ours = magic.iter().zip(FILE_MAGIC).all(|(&b, m)| b == 0 || b == m);
    let alone = u32::from_le_bytes(page[48..52].try_into().expect("four bytes")) <= 1;
    let zeros = page.iter().all(|&b| b == 0);
    if zeros || (!whole && ours && alone) {
        pages.truncate_pages(0)?;
        pages.sync_all()?;
    }
    Ok(())
}

/// What is left to do to flush the pages of a checkpoint.
pub(crate) enum CheckpointFlush {
    /// There was nothing to write.
    Clean,
    /// The store has only one way to write, so it is done already.
    Written,
    Write(PageFlush),
}

/// Persistent table and catalog storage engine backed by checksummed 8 KiB B+ tree pages,
/// a binary Redo WAL with `0.25 ms` adaptive bounded group commit, and private `TxOverlay` buffers.
#[derive(Debug)]
pub struct PersistentStore {
    pager: Pager,
    entries: Arc<BTreeMap<String, Arc<CatalogEntry>>>,
    views: Arc<BTreeMap<String, ViewDef>>,
    triggers: Arc<BTreeMap<String, TriggerDef>>,
    databases: Arc<BTreeSet<String>>,
    database_collations: Arc<BTreeMap<String, NamedCollation>>,
    table_stats: Arc<BTreeMap<String, TableStats>>,
    default_db: Option<String>,
    databases_explicit: bool,
    /// Older than `KeyRevisions::CURRENT` until `rebuild_old_indexes` has run.
    key_revisions: KeyRevisions,
    /// Where the catalog that was encoded last has its tables.
    encoded_catalog: Option<EncodedCatalog>,
    pending_drop_roots: Vec<u32>,
    /// Publish epoch after which no new read view can reach a page of `pending_drop_roots`.
    pending_drops_epoch: u64,
    staged: VecDeque<StagedTx>,
    staged_pages: PageMap<PageRef>,
    staged_epoch: u64,
    /// How many commits were staged since the store was opened.
    staged_commits: u64,
    wal: Arc<WalCoordinator>,
    write_gate: Arc<WriteGate>,
    halted_error: Option<String>,
    max_tx_dirty_pages: usize,
    needs_page0_in_wal: bool,
    fpi_logged_pages: PageSet,
    last_wal_page0: Option<Box<[u8; PAGE_SIZE]>>,
    /// Block O: immutable recovery telemetry captured at open time.
    recovery_metrics: Arc<RecoveryMetrics>,
    /// Block O: lock-free mirror of `halted_error.is_some() || wal.is_halted()` for `/readyz`.
    halted_flag: Arc<AtomicBool>,
    /// Resolved effective WAL archive directory bound to this store, if archiving is enabled.
    wal_archive_dir: Option<PathBuf>,
    /// Data directory path for persistent stores (`None` for pure in-memory/custom `PageStore`s).
    data_dir: Option<PathBuf>,
    /// True while operating as an unpromoted standby replica (prevents startup DB mutations).
    standby_mode: bool,
}

pub(crate) fn resolve_canonical_or_ancestor(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let comps: Vec<Component<'_>> = abs.components().collect();
    let mut resolved = PathBuf::new();
    let mut matched = 0usize;
    for k in (1..=comps.len()).rev() {
        let prefix: PathBuf = comps[..k].iter().collect();
        if let Ok(canon) = std::fs::canonicalize(&prefix) {
            resolved = canon;
            matched = k;
            break;
        }
    }
    for comp in &comps[matched..] {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    resolved.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    resolved.pop();
                } else if resolved.as_os_str().is_empty()
                    || matches!(
                        resolved.components().next_back(),
                        Some(Component::ParentDir)
                    )
                {
                    resolved.push(comp.as_os_str());
                }
            }
            Component::Normal(seg) => {
                resolved.push(seg);
                if let Ok(canon) = std::fs::canonicalize(&resolved) {
                    resolved = canon;
                }
            }
            Component::Prefix(_) | Component::RootDir => {
                resolved.push(comp.as_os_str());
            }
        }
    }
    resolved
}

/// Returns `true` if `a` and `b` resolve to the same path or one contains the other,
/// normalizing relative paths, `.`/`..`, symlinks, and non-existent leaf paths.
pub(crate) fn paths_overlap_resolved(a: &Path, b: &Path) -> bool {
    let ca = resolve_canonical_or_ancestor(a);
    let cb = resolve_canonical_or_ancestor(b);
    ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca)
}

impl PersistentStore {
    /// Opens or creates a persistent database inside `data_dir` with default cache and WAL bounds,
    /// running crash recovery BEFORE `Pager::open()`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_config(data_dir, PersistentStoreConfig::default())
    }

    /// Opens or creates a persistent database inside `data_dir` with an explicit page cache bound.
    pub fn open_with_cache(
        data_dir: impl AsRef<Path>,
        max_cached_pages: usize,
    ) -> Result<Self, StorageError> {
        Self::open_with_config(
            data_dir,
            PersistentStoreConfig {
                max_cached_pages,
                ..PersistentStoreConfig::default()
            },
        )
    }

    /// Opens or creates a persistent database inside `data_dir` with explicit cache, tx, and WAL config.
    pub fn open_with_config(
        data_dir: impl AsRef<Path>,
        config: PersistentStoreConfig,
    ) -> Result<Self, StorageError> {
        Self::open_with_config_checked(data_dir, config, |_| Ok(()))
    }

    /// Opens or creates a persistent database inside `data_dir`, invoking `validate_archive` with
    /// the resolved effective WAL archive directory while holding `rustsql.lock` and BEFORE
    /// opening `rustsql.wal`, running WAL recovery/checkpoints, or creating any archive directory.
    pub(crate) fn open_with_config_checked<F>(
        data_dir: impl AsRef<Path>,
        mut config: PersistentStoreConfig,
        validate_archive: F,
    ) -> Result<Self, StorageError>
    where
        F: FnOnce(Option<&Path>) -> Result<(), StorageError>,
    {
        let dir = data_dir.as_ref();
        if let Some(ref archive_dir) = config.wal_archive_dir
            && paths_overlap_resolved(dir, archive_dir)
        {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "wal_archive_dir must not overlap data_dir",
            )));
        }

        // Before anything creates a file in the directory.
        check_database_file_present(dir)?;

        // Acquire the exclusive directory lock (`rustsql.lock`) BEFORE reading or updating
        // `rustsql.archive.json` so concurrent opens cannot race on archive binding state.
        let mut page_store = FilePageStore::open(dir)?;
        // Before recovery, which writes: a replica directory takes no writes of its own.
        if !config.standby_mode && standby::is_standby_dir(dir)? {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "'{0}' is a replica (standby) data directory and local writes would diverge it from its primary; start it with `rustsql serve --data-dir {0} --replica-of <HOST:PORT>`, or make it writable with `rustsql replica-promote --data-dir {0}`",
                    dir.display()
                ),
            )));
        }
        let persisted = load_persisted_wal_archive_config(dir)?;
        if config.standby_mode && (config.wal_archive_dir.is_some() || persisted.is_some()) {
            return Err(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "standby mode cannot be combined with --wal-archive-dir or an archive-bound data directory",
            )));
        }
        let expected_persisted_tid = match persisted.as_ref().and_then(|p| p.timeline_id.as_deref())
        {
            Some(ptid) => Some(parse_timeline_id_hex(ptid)?),
            None => None,
        };

        if let Some(ref p) = persisted {
            // Fail closed BEFORE WAL recovery/reset if `rustsql.db` has a readable Page 0
            // belonging to a different database timeline than the persisted `rustsql.archive.json`
            // binding. If Page 0 is torn or the file is unaligned (`raw_len`), defer to
            // `wal::recover_with_expected_timeline` so a synced WAL Page 0 FPI can still heal it.
            if let Some(ref ptid) = p.timeline_id
                && page_store.raw_len()? >= PAGE_SIZE as u64
            {
                let mut page0 = Box::new([0u8; PAGE_SIZE]);
                if page_store.read_page(0, &mut page0).is_ok()
                    && let Ok((sb, _)) = Superblock::decode_without_size_check(&page0)
                {
                    let db_tid_hex = format_timeline_id_hex(sb.timeline_id);
                    if db_tid_hex.as_deref() != Some(ptid.as_str()) {
                        return Err(StorageError::CorruptWal(format!(
                            "persisted archive config timeline_id mismatch: {WAL_ARCHIVE_CONFIG_FILE} expects '{ptid}', but database has '{}'",
                            db_tid_hex.as_deref().unwrap_or("none"),
                        )));
                    }
                }
            }
            match &config.wal_archive_dir {
                None => {
                    if paths_overlap_resolved(dir, &p.archive_dir) {
                        return Err(StorageError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "wal_archive_dir must not overlap data_dir",
                        )));
                    }
                    config.wal_archive_dir = Some(p.archive_dir.clone());
                }
                Some(passed) => {
                    if resolve_canonical_or_ancestor(&p.archive_dir)
                        != resolve_canonical_or_ancestor(passed)
                    {
                        return Err(StorageError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "database '{}' is bound to WAL archive '{}' and cannot be opened with different --wal-archive-dir '{}'; pass the bound archive directory or run 'rustsql archive-disable --data-dir {}' first",
                                dir.display(),
                                p.archive_dir.display(),
                                passed.display(),
                                dir.display(),
                            ),
                        )));
                    }
                }
            }
        }

        validate_archive(config.wal_archive_dir.as_deref())?;

        let effective_archive_dir = config.wal_archive_dir.clone();
        wal::check_log_present(dir)?;
        let wal_store = FileWalStore::open(dir)?;
        discard_half_made_database(dir, &mut page_store, &wal_store)?;
        let (mut store, _report) = Self::open_with_stores_inner(
            Box::new(page_store),
            Box::new(wal_store),
            config,
            expected_persisted_tid,
            Some(dir),
        )?;
        store.data_dir = Some(dir.to_path_buf());
        store.wal.set_data_dir(dir.to_path_buf());

        let store_tid_hex = format_timeline_id_hex(store.timeline_id());
        if let Some(ref p) = persisted
            && let Some(ref ptid) = p.timeline_id
            && store_tid_hex.as_deref() != Some(ptid.as_str())
        {
            return Err(StorageError::CorruptWal(format!(
                "persisted archive config timeline_id mismatch: {WAL_ARCHIVE_CONFIG_FILE} expects '{ptid}', but database has '{}'",
                store_tid_hex.as_deref().unwrap_or("none"),
            )));
        }

        if let Some(ref arch_dir) = effective_archive_dir {
            // Not on the first binding: until then a new archive is an empty directory.
            if persisted.is_some() {
                let (generation, ..) = store.wal.wal_generation_and_len();
                let timeline = store_tid_hex.as_deref().unwrap_or_default();
                match wal::mark_wal_archive(arch_dir, timeline, generation) {
                    // The next start writes it.
                    Err(StorageError::DiskFull(reason)) => crate::log::storage_error(&format!(
                        "the WAL archive is full, it could not be marked: {reason}"
                    )),
                    marked => marked?,
                }
            }
            let need_save = match &persisted {
                None => true,
                Some(p) => p.timeline_id.is_none() && store_tid_hex.is_some(),
            };
            if need_save {
                let canonical_arch = resolve_canonical_or_ancestor(arch_dir);
                save_persisted_wal_archive_config(
                    dir,
                    &PersistedWalArchiveConfig {
                        archive_dir: canonical_arch,
                        timeline_id: store_tid_hex,
                    },
                )?;
            }
        }
        if !store.standby_mode {
            store.rebuild_old_indexes()?;
        }

        Ok(store)
    }

    /// Runs Redo WAL recovery on raw `(page_store, wal_store)` BEFORE `Pager::open()`, then opens
    /// the verified database and returns `(PersistentStore, RecoveryReport)`.
    pub fn open_with_stores(
        page_store: Box<dyn PageStore>,
        wal_store: Box<dyn WalStore>,
        config: PersistentStoreConfig,
    ) -> Result<(Self, RecoveryReport), StorageError> {
        Self::open_with_stores_inner(page_store, wal_store, config, None, None)
    }

    fn open_with_stores_inner(
        mut page_store: Box<dyn PageStore>,
        mut wal_store: Box<dyn WalStore>,
        config: PersistentStoreConfig,
        expected_timeline_id: Option<[u8; 16]>,
        data_dir: Option<&Path>,
    ) -> Result<(Self, RecoveryReport), StorageError> {
        let wal_archive_dir = config.wal_archive_dir;

        // 1. Crash recovery runs on raw stores BEFORE Pager::open() validates Page 0!
        let recovery_start = Instant::now();
        let report = wal::recover_with_expected_timeline(
            page_store.as_mut(),
            wal_store.as_mut(),
            expected_timeline_id,
        )?;
        let recovery_duration_us = recovery_start
            .elapsed()
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;

        // Refuse to let `Pager::open` initialize a fresh random-timeline DB when a persisted
        // archive config already binds this directory to a specific timeline ID.
        if let Some(exp_tid) = expected_timeline_id
            && page_store.raw_len()? == 0
        {
            return Err(StorageError::CorruptWal(format!(
                "persisted archive config timeline_id mismatch: {WAL_ARCHIVE_CONFIG_FILE} expects '{}', but database file is empty",
                format_timeline_id_hex(exp_tid).unwrap_or_default(),
            )));
        }

        let initial_wal_page0 = if config.standby_mode
            && wal_store.len()? > WAL_HEADER_SIZE as u64
            && page_store.raw_len()? >= PAGE_SIZE as u64
        {
            let mut p0 = Box::new([0u8; PAGE_SIZE]);
            page_store.read_page(0, &mut p0)?;
            Some(p0)
        } else {
            None
        };

        // 2. Open Pager and verify Page 0 Superblock & catalog chain.
        let mut pager = Pager::open(page_store, config.max_cached_pages)?;
        pager.set_flush_on_drop(false);
        let db_timeline_id = pager.superblock().timeline_id;
        let db_timeline_hex = format_timeline_id_hex(db_timeline_id);

        // Enforce expected timeline BEFORE checking/resetting WAL or publishing to archive.
        if let Some(exp_tid) = expected_timeline_id
            && db_timeline_id != exp_tid
        {
            return Err(StorageError::CorruptWal(format!(
                "persisted archive config timeline_id mismatch: {WAL_ARCHIVE_CONFIG_FILE} expects '{}', but database has '{}'",
                format_timeline_id_hex(exp_tid).unwrap_or_default(),
                db_timeline_hex.as_deref().unwrap_or("none"),
            )));
        }

        let catalog_root = pager.superblock().catalog_root_page;
        let total_pages = pager.superblock().total_pages;
        let decoded = if catalog_root == INVALID_PAGE_ID {
            DecodedCatalog::empty_default()
        } else {
            let (payload, _) = read_catalog_pages(&mut pager, catalog_root)?;
            decode_catalog(&payload, total_pages, catalog_root)?
        };

        // Verify existing archive segments against this database's 128-bit timeline BEFORE any
        // `ArchivingWalStore::new` or `wal_store.reset(...)` can create or touch the archive directory.
        let existing_archived = if let Some(ref arch) = wal_archive_dir {
            let archived = wal::list_archived_segments(arch)?;
            if report.needs_wal_init
                && pager.superblock().checkpoint_lsn == 0
                && !archived.is_empty()
            {
                return Err(StorageError::CorruptWal(
                    "refusing to initialize a new database against a non-empty WAL archive directory"
                        .to_owned(),
                ));
            }
            for seg in &archived {
                let seg_has_frames =
                    seg.last_lsn > 0 || seg.committed_txs > 0 || seg.ended_with_checkpoint;
                match (&db_timeline_hex, &seg.timeline_id) {
                    (Some(expected), Some(actual)) if expected != actual => {
                        return Err(StorageError::CorruptWal(format!(
                            "WAL archive timeline mismatch: archived generation {} has timeline_id '{actual}', expected '{expected}'",
                            seg.wal_generation
                        )));
                    }
                    (Some(expected), None) if seg_has_frames => {
                        return Err(StorageError::CorruptWal(format!(
                            "WAL archive timeline mismatch: archived generation {} is untimelined, expected '{expected}'",
                            seg.wal_generation
                        )));
                    }
                    (None, Some(actual)) => {
                        return Err(StorageError::CorruptWal(format!(
                            "WAL archive timeline mismatch: archived generation {} has timeline_id '{actual}', but legacy database is untimelined",
                            seg.wal_generation
                        )));
                    }
                    _ => {}
                }
            }
            Some(archived)
        } else {
            None
        };

        if let Some(ref dir) = wal_archive_dir {
            wal_store = Box::new(ArchivingWalStore::new(
                wal_store,
                WalArchiveConfig::new(dir.clone()),
            )?);
        }

        if let Some(dir) = data_dir {
            let replica_log = config.standby_mode.then_some(report.wal_generation);
            check_not_behind(dir, pager.superblock(), report.last_lsn, replica_log)?;
        }
        // The archive has a segment only once the database has all of it. A log that has no
        // commit yet does not show an older database; the archive does.
        let sb = pager.superblock();
        if !report.needs_wal_init
            && sb.checkpoint_lsn > 0
            && let Some(last) = existing_archived.as_ref().and_then(|a| a.last())
            && last.wal_generation < report.wal_generation
            && last.last_commit_lsn > report.last_lsn.max(sb.checkpoint_lsn)
        {
            return Err(StorageError::CorruptWal(format!(
                "rustsql.db is older than its WAL archive: it was checkpointed at LSN {}, but the archive has commits up to LSN {}. Restore a backup and replay the archive",
                sb.checkpoint_lsn, last.last_commit_lsn
            )));
        }

        let mut wal_generation = report.wal_generation;
        let mut seed_commit_ts_us = report.last_commit_ts_us;
        let mut unfinished = None;
        if report.needs_wal_init {
            if let Some(ref archived) = existing_archived
                && pager.superblock().checkpoint_lsn > 0
                && let Some(last) = archived.last()
            {
                let sb = pager.superblock();
                if last.last_commit_lsn > sb.checkpoint_lsn {
                    return Err(StorageError::CorruptWal(format!(
                        "rustsql.db is older than its WAL archive: it was checkpointed at LSN {}, but the archive has commits up to LSN {}. Restore a backup and replay the archive",
                        sb.checkpoint_lsn, last.last_commit_lsn
                    )));
                }
                let next = last.wal_generation.checked_add(1).ok_or_else(|| {
                    StorageError::CorruptWal("WAL generation overflow".to_owned())
                })?;
                wal_generation = next.max(sb.log_generation);
                if let Some(arch_ts) = archived.iter().rev().find_map(|m| m.last_commit_ts_us) {
                    seed_commit_ts_us =
                        Some(seed_commit_ts_us.map_or(arch_ts, |cur| cur.max(arch_ts)));
                }
            }
            wal_store.reset(&WalHeader::new(wal_generation).encode())?;
        } else if let Some(ref archived) = existing_archived
            && let Some(last) = archived.last()
            && (last.wal_generation > wal_generation
                || last.wal_generation == wal_generation
                    && last.last_commit_lsn
                        > report.last_lsn.max(pager.superblock().checkpoint_lsn))
        {
            return Err(StorageError::CorruptWal(format!(
                "rustsql.wal is older than its WAL archive: it is of generation {wal_generation} and ends at LSN {}, but the archive has generation {} with commits up to LSN {}. Put the files back that belong together, or restore a backup and replay the archive",
                report.last_lsn.max(pager.superblock().checkpoint_lsn),
                last.wal_generation,
                last.last_commit_lsn
            )));
        } else if !config.standby_mode
            && report.trailing_checkpoint_lsn.is_some_and(|lsn| {
                lsn == pager.superblock().checkpoint_lsn
                    || report.last_lsn == pager.superblock().checkpoint_lsn
            })
        {
            // A crash can leave a synced checkpoint (with or without a published archive) before
            // the WAL file is reset to `wal_generation + 1`. Finish that recycle before a new
            // writer can append further frames to the checkpointed generation.
            if let Some(dir) = data_dir.filter(|dir| replwal::is_enabled(dir)) {
                replwal::retain_segment(dir, wal_generation, &wal_store.read_all()?);
            }
            let next = wal_generation
                .checked_add(1)
                .ok_or_else(|| StorageError::CorruptWal("WAL generation exhausted".into()))?;
            // Page 0 first: the LSN of the checkpoint's frame would be given out again if the
            // new log were all that told how far the database had come.
            let lsn = report.last_lsn.max(pager.superblock().checkpoint_lsn);
            pager.superblock_mut().log_generation = next;
            let header = WalHeader::new(next).encode();
            let recycled = pager
                .checkpoint_flush(lsn)
                .and_then(|()| wal_store.prepare_reset(&header))
                .and_then(|()| wal_store.reset(&header));
            match recycled {
                Ok(()) => wal_generation = next,
                // The database opens, and reads; the rest is done once there is room.
                Err(StorageError::DiskFull(reason)) => {
                    let prep = PreparedCheckpointRecycle::found_in_log(wal_generation, next, lsn);
                    unfinished = Some((prep, reason));
                }
                Err(err) => return Err(err),
            }
        }
        // Page 0 notes that the database has a log, once that is durably there. From then on a
        // start without one is refused, also before the first checkpoint.
        let sb = pager.superblock();
        if !config.standby_mode && sb.checkpoint_lsn == 0 && sb.log_generation == 0 {
            wal_store.sync_all()?;
            pager.superblock_mut().log_generation = wal_generation;
            match pager.checkpoint_flush(0) {
                Ok(()) | Err(StorageError::DiskFull(_)) => {}
                Err(err) => return Err(err),
            }
        }
        if seed_commit_ts_us.is_none()
            && let Some(ref archived) = existing_archived
            && let Some(arch_ts) = archived.iter().rev().find_map(|m| m.last_commit_ts_us)
        {
            seed_commit_ts_us = Some(arch_ts);
        }

        let wal_len = wal_store.len()?;
        let synced_lsn = report.last_lsn.max(pager.superblock().checkpoint_lsn);
        let next_lsn = synced_lsn.saturating_add(1);
        let next_tx_id = report.last_tx_id.saturating_add(1);
        let write_gate = Arc::new(WriteGate::new());
        let wal = Arc::new(WalCoordinator::new(
            wal_store,
            Arc::clone(&write_gate),
            wal_generation,
            next_lsn,
            next_tx_id,
            synced_lsn,
            wal_len,
            config.checkpoint_wal_bytes,
        ));
        wal.set_timeline_id(db_timeline_id);
        wal.set_wal_archive_dir(wal_archive_dir.clone());
        wal.set_wal_keep_bytes(config.wal_keep_bytes);
        wal.seed_last_commit_ts_us(seed_commit_ts_us);

        let recovery_metrics = Arc::new(RecoveryMetrics {
            duration_us: recovery_duration_us,
            wal_generation: report.wal_generation,
            checkpoint_lsn: report.checkpoint_lsn,
            replayed_txs: report.replayed_txs,
            replayed_pages: report.replayed_pages,
            discarded_uncommitted_txs: report.discarded_uncommitted_txs,
            truncated_tail_bytes: report.truncated_tail_bytes,
        });
        let mut store = Self {
            pager,
            entries: Arc::new(decoded.entries),
            views: Arc::new(decoded.views),
            triggers: Arc::new(decoded.triggers),
            databases: Arc::new(decoded.databases),
            database_collations: Arc::new(decoded.database_collations),
            table_stats: Arc::new(decoded.table_stats),
            default_db: decoded.default_db,
            databases_explicit: decoded.databases_explicit,
            key_revisions: decoded.key_revisions,
            encoded_catalog: None,
            pending_drop_roots: decoded.pending_drop_roots,
            pending_drops_epoch: 0,
            staged: VecDeque::new(),
            staged_pages: PageMap::default(),
            staged_epoch: 0,
            staged_commits: 0,
            wal,
            write_gate,
            halted_error: None,
            max_tx_dirty_pages: config.max_tx_dirty_pages.max(1),
            needs_page0_in_wal: wal_len <= WAL_HEADER_SIZE as u64,
            fpi_logged_pages: PageSet::default(),
            last_wal_page0: initial_wal_page0,
            recovery_metrics,
            halted_flag: Arc::new(AtomicBool::new(false)),
            wal_archive_dir,
            data_dir: None,
            standby_mode: config.standby_mode,
        };
        if let Some((prep, reason)) = unfinished {
            store.wal.defer_checkpoint(prep, &reason);
            store.checkpoint_deferred(prep);
        }
        if !config.standby_mode
            && store.has_pending_drops()
            && let Err(err) = store.reclaim_all_pending_drops()
        {
            match err {
                StorageError::DiskFull(_) | StorageError::TransactionTooLarge { .. }
                    if !store.is_halted() => {}
                other => return Err(other),
            }
        }
        Ok((store, report))
    }

    /// Builds the private read-only store of a read view: the committed catalog as it is now, with
    /// every page served by `pages` as of the current publish epoch.
    pub(crate) fn frozen_reader(&self, pages: Box<dyn crate::storage::pager::PageStore>) -> Self {
        Self {
            pager: Pager::for_read_view(pages, *self.pager.superblock()),
            entries: Arc::clone(&self.entries),
            views: Arc::clone(&self.views),
            triggers: Arc::clone(&self.triggers),
            databases: Arc::clone(&self.databases),
            database_collations: Arc::clone(&self.database_collations),
            table_stats: Arc::clone(&self.table_stats),
            default_db: self.default_db.clone(),
            databases_explicit: self.databases_explicit,
            key_revisions: self.key_revisions,
            encoded_catalog: None,
            pending_drop_roots: Vec::new(),
            pending_drops_epoch: 0,
            staged: VecDeque::new(),
            staged_pages: PageMap::default(),
            staged_epoch: self.staged_epoch,
            staged_commits: self.staged_commits,
            wal: Arc::clone(&self.wal),
            write_gate: Arc::clone(&self.write_gate),
            halted_error: None,
            max_tx_dirty_pages: self.max_tx_dirty_pages,
            needs_page0_in_wal: false,
            fpi_logged_pages: PageSet::default(),
            last_wal_page0: None,
            recovery_metrics: Arc::clone(&self.recovery_metrics),
            halted_flag: Arc::clone(&self.halted_flag),
            wal_archive_dir: None,
            data_dir: None,
            standby_mode: self.standby_mode,
        }
    }

    /// Wraps an already-opened `Pager` paired with an in-memory WAL (backward-compatible helper).
    pub fn open_with_pager(mut pager: Pager) -> Result<Self, StorageError> {
        pager.set_flush_on_drop(false);
        let catalog_root = pager.superblock().catalog_root_page;
        let total_pages = pager.superblock().total_pages;
        let decoded = if catalog_root == INVALID_PAGE_ID {
            DecodedCatalog::empty_default()
        } else {
            let (payload, _) = read_catalog_pages(&mut pager, catalog_root)?;
            decode_catalog(&payload, total_pages, catalog_root)?
        };

        let mut wal_store = MemWalStore::new();
        let hdr = WalHeader::new(1).encode();
        wal_store.reset(&hdr)?;

        let synced_lsn = pager.superblock().checkpoint_lsn;
        let write_gate = Arc::new(WriteGate::new());
        let wal = Arc::new(WalCoordinator::new(
            Box::new(wal_store),
            Arc::clone(&write_gate),
            1,
            synced_lsn.saturating_add(1),
            1,
            synced_lsn,
            WAL_HEADER_SIZE as u64,
            DEFAULT_CHECKPOINT_WAL_BYTES,
        ));
        wal.set_timeline_id(pager.superblock().timeline_id);

        Ok(Self {
            pager,
            entries: Arc::new(decoded.entries),
            views: Arc::new(decoded.views),
            triggers: Arc::new(decoded.triggers),
            databases: Arc::new(decoded.databases),
            database_collations: Arc::new(decoded.database_collations),
            table_stats: Arc::new(decoded.table_stats),
            default_db: decoded.default_db,
            databases_explicit: decoded.databases_explicit,
            key_revisions: decoded.key_revisions,
            encoded_catalog: None,
            pending_drop_roots: decoded.pending_drop_roots,
            pending_drops_epoch: 0,
            staged: VecDeque::new(),
            staged_pages: PageMap::default(),
            staged_epoch: 0,
            staged_commits: 0,
            wal,
            write_gate,
            halted_error: None,
            max_tx_dirty_pages: DEFAULT_MAX_TX_DIRTY_PAGES,
            needs_page0_in_wal: true,
            fpi_logged_pages: PageSet::default(),
            last_wal_page0: None,
            recovery_metrics: Arc::new(RecoveryMetrics::default()),
            halted_flag: Arc::new(AtomicBool::new(false)),
            wal_archive_dir: None,
            data_dir: None,
            standby_mode: false,
        })
    }

    pub fn pager(&self) -> &Pager {
        &self.pager
    }

    /// Returns this database's 128-bit timeline identifier (`[0; 16]` for legacy untimelined DBs).
    pub fn timeline_id(&self) -> [u8; 16] {
        self.pager.superblock().timeline_id
    }

    /// Returns the effective WAL archive directory bound to this store, if archiving is enabled.
    pub fn effective_wal_archive_dir(&self) -> Option<&Path> {
        self.wal_archive_dir.as_deref()
    }

    /// Returns the persistent data directory path (`None` for in-memory/custom stores).
    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    /// Captures a clean, untorn snapshot of Page 0 (`checkpoint_lsn == sb.checkpoint_lsn`) along
    /// with its decoded `Superblock` for Block R2 online hot backups.
    pub fn superblock_snapshot_page0(&self) -> (Superblock, Box<[u8; PAGE_SIZE]>) {
        let sb = *self.pager.superblock();
        let page0 = Box::new(sb.encode_page_with_lsn(sb.checkpoint_lsn));
        (sb, page0)
    }

    /// Forces the next staged commit after a hot-backup end fence to emit fresh full-page images
    /// (`FpiPage`) for Page 0 and every modified page so post-backup PITR replay never depends on
    /// pre-backup `PageDelta` base images.
    pub fn force_fpi_barrier(&mut self) {
        self.fpi_logged_pages.clear();
        self.last_wal_page0 = None;
        self.needs_page0_in_wal = true;
    }

    pub fn pager_mut(&mut self) -> &mut Pager {
        &mut self.pager
    }

    pub fn wal_coordinator(&self) -> Arc<WalCoordinator> {
        Arc::clone(&self.wal)
    }

    pub fn write_gate(&self) -> Arc<WriteGate> {
        Arc::clone(&self.write_gate)
    }

    pub fn wal_metrics(&self) -> WalMetrics {
        self.wal.metrics()
    }

    pub fn is_halted(&self) -> bool {
        self.halted_error.is_some() || self.wal.is_halted()
    }

    /// Permanently mirrors a fault-halt onto this store and its lock-free `/readyz` flag.
    pub fn mark_halted(&mut self, reason: String) {
        crate::log::storage_halted(&reason);
        self.halted_error = Some(reason);
        self.halted_flag.store(true, Ordering::Release);
    }

    fn check_halted(&self) -> Result<(), StorageError> {
        if let Some(ref halted) = self.halted_error {
            return Err(StorageError::WalHalted(halted.clone()));
        }
        if self.wal.is_halted() {
            return Err(StorageError::WalHalted(
                self.wal
                    .halted_reason()
                    .unwrap_or_else(|| "WAL halted after uncertain sync failure".to_owned()),
            ));
        }
        Ok(())
    }

    /// Block O: lock-free pager telemetry handle (`Arc<PagerStats>`, zero storage locks on read).
    pub fn pager_stats_handle(&self) -> Arc<crate::storage::pager::PagerStats> {
        self.pager.stats_handle()
    }

    /// Block O: point-in-time pager telemetry copy.
    pub fn pager_metrics(&self) -> crate::storage::pager::PagerMetrics {
        self.pager.metrics()
    }

    /// Block O: crash-recovery telemetry recorded at open time.
    pub fn recovery_metrics(&self) -> RecoveryMetrics {
        *self.recovery_metrics
    }

    /// Block O: shared handle to the immutable recovery telemetry snapshot.
    pub fn recovery_metrics_handle(&self) -> Arc<RecoveryMetrics> {
        Arc::clone(&self.recovery_metrics)
    }

    /// Block O: lock-free halt mirror for `/readyz` (no storage locks needed).
    pub fn halted_flag_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.halted_flag)
    }

    pub fn staged_epoch(&self) -> u64 {
        self.staged_epoch
    }

    /// How many commits were staged since the store was opened. An overlay is only good for as long
    /// as this stays the same.
    pub fn staged_commits(&self) -> u64 {
        self.staged_commits
    }

    pub fn has_staged_commits(&self) -> bool {
        !self.staged.is_empty()
    }

    /// Returns `true` if dropped or truncated B+ tree pages are still pending bounded reclamation.
    pub fn has_pending_drops(&self) -> bool {
        !self.latest_pending_drops_for_writer().is_empty()
    }

    /// Returns `true` if dropped pages wait to be freed and no open read view can still need them.
    /// Freeing them earlier would keep a copy of every page in memory for that view.
    pub fn can_reclaim_pending_drops(&self) -> bool {
        self.has_pending_drops()
            && self
                .pager
                .oldest_read_view()
                .is_none_or(|epoch| epoch >= self.pending_drops_epoch)
    }

    pub fn get_latest_entry(&self, name: &str) -> Option<&CatalogEntry> {
        self.latest_entries_for_writer().get(name).map(Arc::as_ref)
    }

    pub fn latest_entries(&self) -> &BTreeMap<String, Arc<CatalogEntry>> {
        self.latest_entries_for_writer().as_ref()
    }

    pub fn set_checkpoint_wal_bytes(&self, bytes: u64) {
        self.wal.set_checkpoint_wal_bytes(bytes);
    }

    pub fn set_max_tx_dirty_pages(&mut self, max_pages: usize) {
        self.max_tx_dirty_pages = max_pages.max(1);
    }

    pub fn table_count(&self) -> usize {
        self.entries.len()
    }

    pub fn table_names(&self) -> impl Iterator<Item = &str> {
        self.entries.keys().map(String::as_str)
    }

    pub fn databases_set(&self) -> &BTreeSet<String> {
        &self.databases
    }

    pub fn default_database(&self) -> Option<&str> {
        self.default_db.as_deref()
    }

    pub fn effective_default_db(&self) -> &str {
        self.default_db.as_deref().unwrap_or(DEFAULT_DATABASE)
    }

    pub fn databases_explicit(&self) -> bool {
        self.databases_explicit
    }

    pub fn get_entry(&self, name: &str) -> Option<&CatalogEntry> {
        self.entries.get(name).map(Arc::as_ref)
    }

    pub(crate) fn schema_of_table_id(&self, table_id: u32) -> Option<&TableSchema> {
        let mut entries = self.entries.values();
        entries
            .find(|entry| entry.table_id == table_id)
            .map(|entry| entry.schema.as_ref())
    }

    pub fn get_entry_in_tx<'a>(
        &'a self,
        overlay: Option<&'a TxOverlay>,
        name: &str,
    ) -> Option<&'a CatalogEntry> {
        match overlay {
            Some(ov) => ov.staged_entries.get(name).map(Arc::as_ref),
            None => self.entries.get(name).map(Arc::as_ref),
        }
    }

    pub fn views(&self) -> &BTreeMap<String, ViewDef> {
        self.views.as_ref()
    }

    pub fn triggers(&self) -> &BTreeMap<String, TriggerDef> {
        self.triggers.as_ref()
    }

    pub fn triggers_in_tx<'a>(
        &'a self,
        overlay: Option<&'a TxOverlay>,
    ) -> &'a BTreeMap<String, TriggerDef> {
        match overlay {
            Some(ov) => ov.staged_triggers.as_ref(),
            None => self.triggers.as_ref(),
        }
    }

    pub fn get_trigger_in_db(&self, db: &str, name: &str) -> Option<&TriggerDef> {
        let canonical_db = resolve_database_in_set(&self.databases, db)?;
        let key = resolve_trigger_key_in_map(
            self.triggers.as_ref(),
            canonical_db,
            name,
            self.effective_default_db(),
        )?;
        self.triggers.get(key)
    }

    pub fn get_trigger_in_db_in_tx<'a>(
        &'a self,
        overlay: Option<&'a TxOverlay>,
        db: &str,
        name: &str,
    ) -> Option<&'a TriggerDef> {
        let (map, dbs) = match overlay {
            Some(ov) => (ov.staged_triggers.as_ref(), &ov.staged_databases),
            None => (self.triggers.as_ref(), &self.databases),
        };
        let canonical_db = resolve_database_in_set(dbs, db)?;
        let eff = self.effective_default_db_in_tx(overlay);
        let key = resolve_trigger_key_in_map(map, canonical_db, name, eff)?;
        map.get(key)
    }

    pub fn get_view(&self, name: &str) -> Option<&ViewDef> {
        self.get_view_in_db(self.effective_default_db(), name)
    }

    pub fn get_view_in_db(&self, db: &str, name: &str) -> Option<&ViewDef> {
        let canonical_db = resolve_database_in_set(&self.databases, db)?;
        let key = resolve_table_key_in_map(
            self.views.as_ref(),
            canonical_db,
            name,
            self.effective_default_db(),
        )?;
        self.views.get(key)
    }

    pub fn get_view_in_tx<'a>(
        &'a self,
        overlay: Option<&'a TxOverlay>,
        name: &str,
    ) -> Option<&'a ViewDef> {
        let eff = self.effective_default_db_in_tx(overlay);
        self.get_view_in_db_in_tx(overlay, eff, name)
    }

    pub fn get_view_in_db_in_tx<'a>(
        &'a self,
        overlay: Option<&'a TxOverlay>,
        db: &str,
        name: &str,
    ) -> Option<&'a ViewDef> {
        let (map, dbs) = match overlay {
            Some(ov) => (ov.staged_views.as_ref(), &ov.staged_databases),
            None => (self.views.as_ref(), &self.databases),
        };
        let canonical_db = resolve_database_in_set(dbs, db)?;
        let eff = self.effective_default_db_in_tx(overlay);
        let key = resolve_table_key_in_map(map, canonical_db, name, eff)?;
        map.get(key)
    }

    pub fn views_in_tx<'a>(
        &'a self,
        overlay: Option<&'a TxOverlay>,
    ) -> &'a BTreeMap<String, ViewDef> {
        match overlay {
            Some(ov) => ov.staged_views.as_ref(),
            None => self.views.as_ref(),
        }
    }

    pub fn databases_in_tx<'a>(&'a self, overlay: Option<&'a TxOverlay>) -> &'a BTreeSet<String> {
        match overlay {
            Some(ov) => &ov.staged_databases,
            None => &self.databases,
        }
    }

    pub fn effective_default_db_in_tx<'a>(&'a self, overlay: Option<&'a TxOverlay>) -> &'a str {
        match overlay {
            Some(ov) => ov.staged_default_db.as_deref().unwrap_or(DEFAULT_DATABASE),
            None => self.effective_default_db(),
        }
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
        self.pager.estimated_memory_bytes()
            + catalog_bytes
            + self.pending_drop_roots.capacity() * std::mem::size_of::<u32>()
    }

    fn latest_superblock_for_writer(&self) -> Superblock {
        for tx in self.staged.iter().rev() {
            if let Some(sb) = tx.superblock {
                return sb;
            }
        }
        *self.pager.superblock()
    }

    fn latest_entries_for_writer(&self) -> &Arc<BTreeMap<String, Arc<CatalogEntry>>> {
        for tx in self.staged.iter().rev() {
            if let Some(ref entries) = tx.entries {
                return entries;
            }
        }
        &self.entries
    }

    fn latest_views_for_writer(&self) -> &Arc<BTreeMap<String, ViewDef>> {
        for tx in self.staged.iter().rev() {
            if let Some(ref views) = tx.views {
                return views;
            }
        }
        &self.views
    }

    fn latest_triggers_for_writer(&self) -> &Arc<BTreeMap<String, TriggerDef>> {
        for tx in self.staged.iter().rev() {
            if let Some(ref triggers) = tx.triggers {
                return triggers;
            }
        }
        &self.triggers
    }

    fn latest_databases_for_writer(&self) -> &Arc<BTreeSet<String>> {
        for tx in self.staged.iter().rev() {
            if let Some(ref dbs) = tx.databases {
                return dbs;
            }
        }
        &self.databases
    }

    fn latest_database_collations_for_writer(&self) -> &Arc<BTreeMap<String, NamedCollation>> {
        for tx in self.staged.iter().rev() {
            if let Some(ref map) = tx.database_collations {
                return map;
            }
        }
        &self.database_collations
    }

    fn latest_table_stats_for_writer(&self) -> &Arc<BTreeMap<String, TableStats>> {
        for tx in self.staged.iter().rev() {
            if let Some(ref map) = tx.table_stats {
                return map;
            }
        }
        &self.table_stats
    }

    /// Returns a snapshot reference to all persisted `table_stats` keyed by canonical storage key.
    pub fn table_stats_map(&self) -> &BTreeMap<String, TableStats> {
        &self.table_stats
    }

    /// Looks up persisted `TableStats` for `table_key` inside optional `overlay`.
    pub fn table_stats_in_tx<'a>(
        &'a self,
        overlay: Option<&'a TxOverlay>,
        table_key: &str,
    ) -> Option<&'a TableStats> {
        match overlay {
            Some(ov) => ov.staged_table_stats.get(table_key),
            None => self.table_stats.get(table_key),
        }
    }

    /// Persists `stats` for `table_key` inside `overlay` (verifying the table still exists).
    pub fn set_table_stats_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_key: &str,
        stats: TableStats,
    ) -> Result<(), StorageError> {
        if !overlay.staged_entries.contains_key(table_key) {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_key}'"),
            });
        }
        Arc::make_mut(&mut overlay.staged_table_stats).insert(table_key.to_owned(), stats);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)
    }

    /// Returns the default collation for `db` (`Collation::Utf8mb4Bin` if unspecified).
    pub fn database_collation(&self, db: &str) -> NamedCollation {
        let key = resolve_database_in_set(&self.databases, db).unwrap_or(db);
        self.database_collations
            .get(key)
            .copied()
            .or_else(|| {
                self.database_collations
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(db))
                    .map(|(_, &c)| c)
            })
            .unwrap_or(NamedCollation::DEFAULT)
    }

    /// Returns a cloned snapshot of all non-default database collations.
    pub fn database_collations_map(&self) -> &BTreeMap<String, NamedCollation> {
        &self.database_collations
    }

    /// Sets the default collation for an existing database inside `overlay`.
    pub fn set_database_collation_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        db: &str,
        collation: NamedCollation,
    ) -> Result<(), StorageError> {
        let canonical = resolve_database_in_set(&overlay.staged_databases, db)
            .map(str::to_owned)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("unknown database '{db}'"),
            })?;
        let map = Arc::make_mut(&mut overlay.staged_database_collations);
        if collation == NamedCollation::DEFAULT {
            map.remove(&canonical);
        } else {
            map.insert(canonical, collation);
        }
        overlay.staged_databases_explicit = true;
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)
    }

    /// Updates the default collation for an existing database durably.
    pub fn set_database_collation(
        &mut self,
        db: &str,
        collation: NamedCollation,
    ) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        self.set_database_collation_in_tx(&mut overlay, db, collation)?;
        self.commit_overlay_owned(overlay)
    }

    fn latest_default_db_for_writer(&self) -> Option<String> {
        for tx in self.staged.iter().rev() {
            if let Some(ref def) = tx.default_db {
                return def.clone();
            }
        }
        self.default_db.clone()
    }

    fn latest_databases_explicit_for_writer(&self) -> bool {
        for tx in self.staged.iter().rev() {
            if let Some(explicit) = tx.databases_explicit {
                return explicit;
            }
        }
        self.databases_explicit
    }

    fn latest_pending_drops_for_writer(&self) -> &[u32] {
        for tx in self.staged.iter().rev() {
            if let Some(ref pending) = tx.pending_drop_roots {
                return pending;
            }
        }
        &self.pending_drop_roots
    }

    /// Creates a new private `TxOverlay` snapshotting the latest committed/staged state in O(1)
    /// via copy-on-write `Arc::clone` of the catalog map.
    pub fn begin_overlay(&self) -> Result<TxOverlay, StorageError> {
        self.check_halted()?;
        Ok(TxOverlay::new(
            self.latest_superblock_for_writer(),
            Arc::clone(self.latest_entries_for_writer()),
            Arc::clone(self.latest_views_for_writer()),
            Arc::clone(self.latest_triggers_for_writer()),
            Arc::clone(self.latest_databases_for_writer()),
            Arc::clone(self.latest_database_collations_for_writer()),
            Arc::clone(self.latest_table_stats_for_writer()),
            self.latest_default_db_for_writer(),
            self.latest_databases_explicit_for_writer(),
            self.latest_pending_drops_for_writer().to_vec(),
            self.staged_epoch,
            self.max_tx_dirty_pages,
        ))
    }

    /// Resolves lightweight PK B+ tree roots once so hot join loops skip catalog lookups & clones.
    pub fn resolve_pk_lookup(
        &self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
    ) -> Result<ResolvedPkLookup, StorageError> {
        let entry =
            self.get_entry_in_tx(overlay, table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
        Ok(ResolvedPkLookup {
            table_id: entry.table_id,
            root_page_id: entry.root_page_id,
            pk_index_root_page: entry.pk_index_root_page,
        })
    }

    /// Resolves lightweight secondary-index B+ tree root once for hoisted join existence probes.
    pub fn resolve_sec_lookup(
        &self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        idx_pos: usize,
    ) -> Result<ResolvedSecLookup, StorageError> {
        let entry =
            self.get_entry_in_tx(overlay, table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
        Ok(ResolvedSecLookup {
            table_id: entry.table_id,
            idx_root_page_id: entry.schema.indexes[idx_pos].root_page_id,
        })
    }

    /// O(log N) existence check on a pre-resolved PK B+ tree root (zero row decode or alloc).
    pub fn pk_exists_by_roots(
        &mut self,
        overlay: Option<&TxOverlay>,
        roots: ResolvedPkLookup,
        raw_pk: &[u8],
    ) -> Result<bool, StorageError> {
        let lookup_root = if roots.pk_index_root_page != INVALID_PAGE_ID {
            roots.pk_index_root_page
        } else {
            roots.root_page_id
        };
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::contains_key(&mut reader, lookup_root, raw_pk)
            }
            None => BTree::contains_key(&mut self.pager, lookup_root, raw_pk),
        }
    }

    /// O(log N) prefix existence check on a pre-resolved secondary-index root (zero row decode).
    pub fn secondary_prefix_exists_by_root(
        &mut self,
        overlay: Option<&TxOverlay>,
        roots: ResolvedSecLookup,
        prefix: &[u8],
    ) -> Result<bool, StorageError> {
        let end = next_prefix_key(prefix);
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::has_key_in_range(
                    &mut reader,
                    roots.idx_root_page_id,
                    Some(prefix),
                    true,
                    end.as_deref(),
                    false,
                )
            }
            None => BTree::has_key_in_range(
                &mut self.pager,
                roots.idx_root_page_id,
                Some(prefix),
                true,
                end.as_deref(),
                false,
            ),
        }
    }

    /// Zero-clone projected PK lookup using pre-resolved B+ tree roots and `BTree::get_with`.
    pub fn get_row_projected_by_roots(
        &mut self,
        overlay: Option<&TxOverlay>,
        roots: ResolvedPkLookup,
        schema: &TableSchema,
        raw_pk: &[u8],
        needed_mask: Option<u64>,
    ) -> Result<Option<Vec<Value>>, StorageError> {
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                get_row_projected_with_pager(&mut reader, roots, schema, raw_pk, needed_mask)
            }
            None => {
                get_row_projected_with_pager(&mut self.pager, roots, schema, raw_pk, needed_mask)
            }
        }
    }

    /// Looks up one row by its encoded primary key (`raw_pk`), returning `(primary_tree_key, row)`
    /// (where `primary_tree_key` is `raw_pk` for Clustered and 8-byte `row_id` for RowId).
    pub fn get_keyed_row_by_pk_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        raw_pk: &[u8],
    ) -> Result<Option<KeyedRow>, StorageError> {
        match overlay {
            Some(ov) => {
                let entry =
                    ov.staged_entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                get_keyed_row_by_pk_with_pager(&mut reader, entry, raw_pk)
            }
            None => {
                let entry =
                    self.entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                get_keyed_row_by_pk_with_pager(&mut self.pager, entry, raw_pk)
            }
        }
    }

    /// Looks up one row by its encoded primary key (`raw_pk`), routing through `pk_index_root_page`
    /// for `RowId` wide-PK tables or directly into `root_page_id` for `Clustered` tables.
    pub fn get_row_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        raw_pk: &[u8],
    ) -> Result<Option<Vec<Value>>, StorageError> {
        self.get_row_projected_in_tx(overlay, table_name, raw_pk, None)
    }

    /// Looks up one row by `raw_pk`, decoding only columns enabled in `needed_mask`.
    pub fn get_row_projected_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        raw_pk: &[u8],
        needed_mask: Option<u64>,
    ) -> Result<Option<Vec<Value>>, StorageError> {
        match overlay {
            Some(ov) => {
                let entry =
                    ov.staged_entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                let roots = ResolvedPkLookup {
                    table_id: entry.table_id,
                    root_page_id: entry.root_page_id,
                    pk_index_root_page: entry.pk_index_root_page,
                };
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                get_row_projected_with_pager(&mut reader, roots, &entry.schema, raw_pk, needed_mask)
            }
            None => {
                let entry =
                    self.entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                let roots = ResolvedPkLookup {
                    table_id: entry.table_id,
                    root_page_id: entry.root_page_id,
                    pk_index_root_page: entry.pk_index_root_page,
                };
                get_row_projected_with_pager(
                    &mut self.pager,
                    roots,
                    &entry.schema,
                    raw_pk,
                    needed_mask,
                )
            }
        }
    }

    /// Checks whether `raw_pk` exists in `table_name` (routing via `pk_index_root_page` on RowId
    /// wide-PK tables or `root_page_id` on Clustered tables).
    pub fn contains_key_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        raw_pk: &[u8],
    ) -> Result<bool, StorageError> {
        let entry =
            self.get_entry_in_tx(overlay, table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
        let lookup_root = if entry.pk_index_root_page != INVALID_PAGE_ID {
            entry.pk_index_root_page
        } else {
            entry.root_page_id
        };
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::contains_key(&mut reader, lookup_root, raw_pk)
            }
            None => BTree::contains_key(&mut self.pager, lookup_root, raw_pk),
        }
    }

    /// Locking current-read: looks up the latest (committed + in-flight ELR staged) row by `raw_pk`.
    pub fn get_latest_keyed_row_by_pk(
        &mut self,
        table_name: &str,
        raw_pk: &[u8],
    ) -> Result<Option<KeyedRow>, StorageError> {
        let entries = Arc::clone(self.latest_entries_for_writer());
        let entry = find_entry(&entries, table_name)?;
        if self.staged_pages.is_empty() {
            get_keyed_row_by_pk_with_pager(&mut self.pager, entry, raw_pk)
        } else {
            let sb = self.latest_superblock_for_writer();
            let mut reader = ReadStagedPager::new(&mut self.pager, &self.staged_pages, sb);
            get_keyed_row_by_pk_with_pager(&mut reader, entry, raw_pk)
        }
    }

    /// Locking current-read: the latest rows for canonical keys, fastest in key order.
    pub fn get_latest_rows<'k>(
        &mut self,
        table_name: &str,
        keys: impl Iterator<Item = &'k [u8]>,
    ) -> Result<Vec<Option<Vec<Value>>>, StorageError> {
        let entries = Arc::clone(self.latest_entries_for_writer());
        let mut lookup = KeyedRowLookup::new(find_entry(&entries, table_name)?);
        let sb = self.latest_superblock_for_writer();
        let mut reader = ReadStagedPager::new(&mut self.pager, &self.staged_pages, sb);
        keys.map(|key| Ok(lookup.get(&mut reader, key)?.map(|(_, row)| row)))
            .collect()
    }

    /// Locking current-read: looks up a row directly by its primary B+ tree key (`raw_pk` for
    /// Clustered, 8-byte `row_id` for RowId/heap) across committed + ELR staged pages.
    pub fn get_latest_row_by_primary_key(
        &mut self,
        table_name: &str,
        primary_key: &[u8],
    ) -> Result<Option<Vec<Value>>, StorageError> {
        let entries = Arc::clone(self.latest_entries_for_writer());
        let entry = find_entry(&entries, table_name)?;
        let raw = if self.staged_pages.is_empty() {
            BTree::get(&mut self.pager, entry.root_page_id, primary_key)?
        } else {
            let sb = self.latest_superblock_for_writer();
            let mut reader = ReadStagedPager::new(&mut self.pager, &self.staged_pages, sb);
            BTree::get(&mut reader, entry.root_page_id, primary_key)?
        };
        raw.map(|b| decode_row_for_schema(&b, &entry.schema))
            .transpose()
    }

    /// Whether the latest state has a row for each of the canonical keys, fastest in key order.
    pub fn latest_contains_keys<'k>(
        &mut self,
        table_name: &str,
        keys: impl Iterator<Item = &'k [u8]>,
    ) -> Result<Vec<bool>, StorageError> {
        let entries = Arc::clone(self.latest_entries_for_writer());
        let entry = find_entry(&entries, table_name)?;
        let lookup_root = if entry.pk_index_root_page != INVALID_PAGE_ID {
            entry.pk_index_root_page
        } else {
            entry.root_page_id
        };
        let sb = self.latest_superblock_for_writer();
        let mut reader = ReadStagedPager::new(&mut self.pager, &self.staged_pages, sb);
        let mut leaf_hint = None;
        keys.map(|key| {
            BTree::contains_key_with_leaf_hint(&mut reader, lookup_root, key, &mut leaf_hint)
        })
        .collect()
    }

    /// Locking current-read: checks whether `raw_pk` exists in latest committed + ELR staged state.
    pub fn latest_contains_key(
        &mut self,
        table_name: &str,
        raw_pk: &[u8],
    ) -> Result<bool, StorageError> {
        let entry = self
            .latest_entries_for_writer()
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        let lookup_root = if entry.pk_index_root_page != INVALID_PAGE_ID {
            entry.pk_index_root_page
        } else {
            entry.root_page_id
        };
        if self.staged_pages.is_empty() {
            BTree::contains_key(&mut self.pager, lookup_root, raw_pk)
        } else {
            let sb = self.latest_superblock_for_writer();
            let mut reader = ReadStagedPager::new(&mut self.pager, &self.staged_pages, sb);
            BTree::contains_key(&mut reader, lookup_root, raw_pk)
        }
    }

    /// Locking current-read: scans all rows across latest committed + ELR staged state.
    pub fn scan_latest_rows(&mut self, table_name: &str) -> Result<Vec<KeyedRow>, StorageError> {
        let entries = Arc::clone(self.latest_entries_for_writer());
        let entry = find_entry(&entries, table_name)?;
        if self.staged_pages.is_empty() {
            scan_rows_with_pager(&mut self.pager, entry)
        } else {
            let sb = self.latest_superblock_for_writer();
            let mut reader = ReadStagedPager::new(&mut self.pager, &self.staged_pages, sb);
            scan_rows_with_pager(&mut reader, entry)
        }
    }

    /// Locking current-read: probes secondary unique index `idx_pos` for `prefix` across latest
    /// committed + ELR staged state and returns the owning row's canonical key (`raw_pk` if the
    /// table has a PK, else 8-byte `row_id`).
    pub fn latest_unique_prefix_canonical_key(
        &mut self,
        table_name: &str,
        idx_pos: usize,
        prefix: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let entries = Arc::clone(self.latest_entries_for_writer());
        let entry = find_entry(&entries, table_name)?;
        if self.staged_pages.is_empty() {
            unique_prefix_canonical_key_with_pager(&mut self.pager, entry, idx_pos, prefix)
        } else {
            let sb = self.latest_superblock_for_writer();
            let mut reader = ReadStagedPager::new(&mut self.pager, &self.staged_pages, sb);
            unique_prefix_canonical_key_with_pager(&mut reader, entry, idx_pos, prefix)
        }
    }

    /// Scans committed `Pager` (at `visible_seq`) PK range returning `(raw_pk, row)` pairs for
    /// exact MVCC snapshot merging.
    pub fn scan_committed_pk_range_keyed(
        &mut self,
        table_name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        limit: Option<usize>,
    ) -> Result<Vec<KeyedRow>, StorageError> {
        let entries = Arc::clone(&self.entries);
        let entry = find_entry(&entries, table_name)?;
        if entry.pk_index_root_page != INVALID_PAGE_ID {
            let pk_entries = BTree::scan_range_limit(
                &mut self.pager,
                entry.pk_index_root_page,
                start,
                start_inc,
                end,
                end_inc,
                limit,
            )?;
            let mut out = Vec::with_capacity(pk_entries.len());
            let mut leaf_hint = None;
            for (raw_pk, rid_bytes) in pk_entries {
                let row = BTree::get_with_leaf_hint(
                    &mut self.pager,
                    entry.root_page_id,
                    &rid_bytes,
                    &mut leaf_hint,
                    |raw| decode_row_for_schema(raw, &entry.schema),
                )?;
                let Some(row) = row else {
                    return Err(StorageError::CorruptPage {
                        page_id: entry.root_page_id,
                        reason: format!(
                            "PK map points to missing RowID in table '{}'",
                            entry.schema.name
                        ),
                    });
                };
                out.push((raw_pk, row));
            }
            Ok(out)
        } else {
            let bounds = ScanBounds {
                lower: start,
                lower_inclusive: start_inc,
                upper: end,
                upper_inclusive: end_inc,
            };
            let limit = limit.map(|n| n as u64);
            let mut out = Vec::new();
            let root = entry.root_page_id;
            BTree::scan_ordered(
                &mut self.pager,
                root,
                bounds,
                false,
                0,
                limit,
                |key, raw| {
                    out.push((key.to_vec(), decode_row_for_schema(raw, &entry.schema)?));
                    Ok(ScanStep::Next)
                },
            )?;
            Ok(out)
        }
    }

    /// Scans committed `Pager` (at `visible_seq`) secondary index `idx_pos` returning
    /// `(canonical_key, full_row)` pairs for exact MVCC snapshot merging.
    pub fn scan_committed_secondary_keyed(
        &mut self,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Result<Vec<KeyedRow>, StorageError> {
        let found = self.scan_committed_secondary_entries(
            table_name, idx_pos, start, start_inc, end, end_inc, None,
        )?;
        Ok(found.into_iter().map(|(_, row)| row).collect())
    }

    /// The first `limit` rows of [`Self::scan_committed_secondary_keyed`] in index order, with their
    /// index keys.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_committed_secondary_entries(
        &mut self,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        limit: Option<usize>,
    ) -> Result<Vec<(Vec<u8>, KeyedRow)>, StorageError> {
        let entries = Arc::clone(&self.entries);
        let entry = find_entry(&entries, table_name)?;
        let idx_def = &entry.schema.indexes[idx_pos];
        let clustered_pk_col = if entry.layout_mode == TableLayoutMode::Clustered {
            entry.schema.pk_index.map(|c| &entry.schema.columns[c])
        } else {
            None
        };
        let index_entries = BTree::scan_range_limit(
            &mut self.pager,
            idx_def.root_page_id,
            start,
            start_inc,
            end,
            end_inc,
            limit,
        )?;
        // Rows that are neighbours in the table are read one after another.
        let mut by_place: Vec<(Vec<u8>, usize)> = Vec::with_capacity(index_entries.len());
        for (at, (index_key, _)) in index_entries.iter().enumerate() {
            let (_, locator) = decode_secondary_index_key_for_def(
                index_key,
                &entry.schema.columns,
                idx_def,
                clustered_pk_col,
            )?;
            let place = match locator {
                DecodedLocator::Clustered { raw_pk, .. } => raw_pk,
                DecodedLocator::RowId { raw_key, .. } => raw_key.to_vec(),
            };
            by_place.push((place, at));
        }
        by_place.sort_unstable();
        let mut rows: Vec<Option<KeyedRow>> = index_entries.iter().map(|_| None).collect();
        let mut leaf_hint = None;
        for (place, at) in by_place {
            let row = BTree::get_with_leaf_hint(
                &mut self.pager,
                entry.root_page_id,
                &place,
                &mut leaf_hint,
                |raw| decode_row_for_schema(raw, &entry.schema),
            )?;
            let Some(row) = row else {
                return Err(StorageError::CorruptPage {
                    page_id: entry.root_page_id,
                    reason: format!(
                        "secondary index '{}.{}' points to missing primary row",
                        entry.schema.name, idx_def.name
                    ),
                });
            };
            let canonical_key = match entry.layout_mode {
                TableLayoutMode::RowId if entry.schema.has_pk() => {
                    encode_raw_pk(&entry.schema, &row)?.unwrap_or(place)
                }
                _ => place,
            };
            rows[at] = Some((canonical_key, row));
        }
        Ok(index_entries
            .into_iter()
            .zip(rows)
            .filter_map(|((index_key, _), row)| Some((index_key, row?)))
            .collect())
    }

    /// Materializes a Stage 6 logical `TxWriteBuffer` into a fresh `TxOverlay` during the brief
    /// `L2` commit critical section, updating primary B+ trees, PK maps, and secondary indexes
    /// while capturing exact pre-mutation `BeforeImage`s for `MvccVersionStore`.
    pub fn apply_logical_write_buffer_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        write_buf: TxWriteBuffer,
    ) -> Result<Vec<BeforeImage>, StorageError> {
        /// Adds the first of at most `most` elements. Most statements only do one kind of change.
        fn push<T>(list: &mut Vec<T>, element: T, most: usize) {
            if list.is_empty() {
                list.reserve_exact(most);
            }
            list.push(element);
        }

        let mut before_images = Vec::new();

        for (table_id, key_muts) in write_buf.into_tables() {
            if key_muts.is_empty() {
                continue;
            }
            let changes = key_muts.len();
            before_images.reserve(changes);
            let entries_arc = Arc::clone(&overlay.staged_entries);
            let (storage_key, entry) = entries_arc
                .iter()
                .find(|(_, e)| e.table_id == table_id)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table_id {table_id}"),
                })?;
            let table_name = storage_key.as_str();
            let image = |key: Vec<u8>, prev_row: Option<Vec<Value>>| BeforeImage {
                table_id,
                key,
                prev_row,
            };

            // The old rows are first needed for the indexes, and then become the before images.
            // Their canonical keys are only listed where these are not those of the primary tree.
            let has_pk_map = entry.pk_index_root_page != INVALID_PAGE_ID;
            let mut delete_keys: Vec<Vec<u8>> = Vec::new();
            let mut deletes: Vec<KeyedRow> = Vec::new();
            let mut update_keys: Vec<Vec<u8>> = Vec::new();
            let mut updates: Vec<RowUpdateOp> = Vec::new();
            let mut inserts: Vec<(Option<Vec<u8>>, Vec<Value>)> = Vec::new();
            let mut heap_inserts: Vec<(Option<Vec<u8>>, Vec<Value>)> = Vec::new();
            {
                let mut reader =
                    ReadOverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
                let mut lookup = KeyedRowLookup::new(entry);
                let has_pk = entry.schema.has_pk();
                for (key, mutation) in key_muts {
                    let (new_row, known) = match mutation {
                        // Has no row id yet.
                        RowMutation::Upsert {
                            row,
                            is_synthetic_heap: true,
                            ..
                        } if !has_pk => {
                            push(&mut heap_inserts, (None, row), changes);
                            continue;
                        }
                        RowMutation::Upsert { row, replaces, .. } => (Some(row), replaces),
                        RowMutation::Delete => (None, None),
                    };
                    let existing = match known {
                        Some(old_row) if !has_pk_map => Some((None, old_row)),
                        _ => lookup.get(&mut reader, &key)?,
                    };
                    match (existing, new_row) {
                        (Some((_, old_row)), Some(new_row)) if old_row == new_row => {}
                        (Some((row_id, old_row)), Some(new_row)) => {
                            let old_primary_key = match row_id {
                                Some(row_id) => {
                                    update_keys.push(key);
                                    row_id
                                }
                                None => key,
                            };
                            let update = RowUpdateOp {
                                old_primary_key,
                                old_row,
                                new_row,
                                changed: true,
                            };
                            push(&mut updates, update, changes);
                        }
                        (Some((Some(row_id), old_row)), None) => {
                            delete_keys.push(key);
                            push(&mut deletes, (row_id, old_row), changes);
                        }
                        (Some((None, old_row)), None) => {
                            push(&mut deletes, (key, old_row), changes);
                        }
                        (None, Some(new_row)) if has_pk => {
                            before_images.push(image(key.clone(), None));
                            push(&mut inserts, (Some(key), new_row), changes);
                        }
                        (None, _) => {}
                    }
                }
            }

            if !deletes.is_empty() {
                self.delete_rows_in_tx(overlay, table_name, &deletes)?;
            }
            if !updates.is_empty() {
                self.apply_row_updates_in_tx(overlay, table_name, &updates)?;
            }
            if !inserts.is_empty() {
                self.insert_rows_in_tx(overlay, table_name, inserts)?;
            }
            if !heap_inserts.is_empty() {
                let start_slot = overlay
                    .staged_entries
                    .get(table_name)
                    .expect("validated table")
                    .next_row_id;
                for i in 0..heap_inserts.len() {
                    let rid = pack_row_id(1, start_slot + i as u64);
                    before_images.push(image(encode_u64_key(rid).to_vec(), None));
                }
                self.insert_rows_in_tx(overlay, table_name, heap_inserts)?;
            }

            // The version store keeps rows in stored form, so that every session reads its own.
            let old_rows = deletes
                .into_iter()
                .chain(updates.into_iter().map(|u| (u.old_primary_key, u.old_row)));
            let mut canonical_keys = delete_keys.into_iter().chain(update_keys);
            for (primary_key, mut old_row) in old_rows {
                let key = canonical_keys.next().unwrap_or(primary_key);
                crate::exec::row_to_storage(&entry.schema, &mut old_row)?;
                before_images.push(image(key, Some(old_row)));
            }
        }
        Ok(before_images)
    }

    /// Scans all `(primary_tree_key, decoded_row)` entries. For `RowId` wide-PK tables, walks
    /// `pk_index_root_page` in ascending PK order and returns `(row_id_bytes, row)`.
    pub fn scan_rows_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
    ) -> Result<Vec<KeyedRow>, StorageError> {
        let entry = self
            .get_entry_in_tx(overlay, table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .clone();
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                scan_rows_with_pager(&mut reader, &entry)
            }
            None => scan_rows_with_pager(&mut self.pager, &entry),
        }
    }

    /// Range-scans the primary key B+ tree (`root_page_id` for Clustered, `pk_index_root_page`
    /// for RowId wide-PK), optionally skipping primary row fetches when `covering_only` is true.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_pk_range_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
    ) -> Result<Vec<Vec<Value>>, StorageError> {
        self.scan_pk_range_limit_in_tx(
            overlay,
            table_name,
            start,
            start_inc,
            end,
            end_inc,
            covering_only,
            None,
        )
    }

    /// Range-scans up to `limit` rows from the primary key B+ tree.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_pk_range_limit_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
        limit: Option<usize>,
    ) -> Result<Vec<Vec<Value>>, StorageError> {
        self.scan_pk_range_projected_in_tx(
            overlay,
            table_name,
            start,
            start_inc,
            end,
            end_inc,
            covering_only,
            None,
            None,
            limit,
        )
    }

    /// Zero-copy projected range scan over the primary key B+ tree with optional raw-byte filter
    /// and post-filter early `limit`.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_pk_range_projected_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
        needed_mask: Option<u64>,
        filter: Option<RowColFilter>,
        limit: Option<usize>,
    ) -> Result<Vec<Vec<Value>>, StorageError> {
        match overlay {
            Some(ov) => {
                let entry =
                    ov.staged_entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                scan_pk_range_with_pager(
                    &mut reader,
                    entry,
                    start,
                    start_inc,
                    end,
                    end_inc,
                    covering_only,
                    needed_mask,
                    filter,
                    limit,
                )
            }
            None => {
                let entry =
                    self.entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                scan_pk_range_with_pager(
                    &mut self.pager,
                    entry,
                    start,
                    start_inc,
                    end,
                    end_inc,
                    covering_only,
                    needed_mask,
                    filter,
                    limit,
                )
            }
        }
    }

    /// Calls `visit` with the key and the encoded row of each entry of the table's main tree in the
    /// given key range, in key order, until it returns `false`. The keys are primary keys, or row
    /// ids if the table has none or keeps its primary key in a separate tree.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn visit_encoded_rows(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, StorageError>,
    ) -> Result<(), StorageError> {
        let entries = overlay.map_or(&self.entries, |ov| &ov.staged_entries);
        let root = entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::visit_range(&mut reader, root, start, start_inc, end, end_inc, visit)
            }
            None => {
                BTree::visit_range(&mut self.pager, root, start, start_inc, end, end_inc, visit)
            }
        }
    }

    /// Calls `visit` with the key and the encoded row that each entry of an index in the given key
    /// range stands for, in the order of the index, until it returns `false`.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn visit_rows_by_index(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, StorageError>,
    ) -> Result<(), StorageError> {
        let entries = overlay.map_or(&self.entries, |ov| &ov.staged_entries);
        let entry = entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        let range = (start, start_inc, end, end_inc);
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                rows_by_index(&mut reader, entry, idx_pos, range, visit)
            }
            None => rows_by_index(&mut self.pager, entry, idx_pos, range, visit),
        }
    }

    /// Calls `visit` with a row for each entry of an index in the given key range, in key order,
    /// until it returns `false`. The row holds the columns that the index has; the others are
    /// `NULL`.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn visit_index_rows(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        needed: Option<u64>,
        visit: &mut dyn FnMut(&[Value]) -> Result<bool, StorageError>,
    ) -> Result<(), StorageError> {
        let entries = overlay.map_or(&self.entries, |ov| &ov.staged_entries);
        let entry = entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        let index = &entry.schema.indexes[idx_pos];
        let columns = &entry.schema.columns;
        let clustered_pk = (entry.layout_mode == TableLayoutMode::Clustered)
            .then_some(entry.schema.pk_index)
            .flatten();
        let root = index.root_page_id;
        // Nothing behind the last column that is needed has to be read.
        let is_needed =
            |&col: &usize| needed.is_none_or(|mask| col >= 64 || mask & (1 << col) != 0);
        let clustered_pk = clustered_pk.filter(is_needed);
        let read = match clustered_pk {
            Some(_) => index.columns.len(),
            None => index
                .columns
                .iter()
                .rposition(is_needed)
                .map_or(0, |last| last + 1),
        };
        let index_columns = &index.columns[..read];
        let mut row = vec![Value::Null; columns.len()];
        let mut visit_entry = |key: &[u8], _: &[u8]| {
            decode_index_row(key, columns, index_columns, clustered_pk, &mut row)?;
            visit(&row)
        };
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::visit_range(
                    &mut reader,
                    root,
                    start,
                    start_inc,
                    end,
                    end_inc,
                    &mut visit_entry,
                )
            }
            None => BTree::visit_range(
                &mut self.pager,
                root,
                start,
                start_inc,
                end,
                end_inc,
                &mut visit_entry,
            ),
        }
    }

    /// Cursor-resumable chunked PK scan returning `(rows, last_visited_raw_pk)` so streaming joins
    /// with `LIMIT` avoid scanning and decoding the entire outer table upfront.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_pk_chunk_projected_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        after_raw_pk: Option<&[u8]>,
        needed_mask: Option<u64>,
        filter: Option<RowColFilter>,
        chunk_limit: usize,
    ) -> Result<PkRowChunk, StorageError> {
        match overlay {
            Some(ov) => {
                let entry =
                    ov.staged_entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                scan_pk_chunk_with_pager(
                    &mut reader,
                    entry,
                    after_raw_pk,
                    needed_mask,
                    filter,
                    chunk_limit,
                )
            }
            None => {
                let entry =
                    self.entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                scan_pk_chunk_with_pager(
                    &mut self.pager,
                    entry,
                    after_raw_pk,
                    needed_mask,
                    filter,
                    chunk_limit,
                )
            }
        }
    }

    /// Range-scans secondary index `idx_pos`, reconstructing rows directly from keys when
    /// `covering_only` is true (`Using index`) or fetching full primary rows otherwise.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_secondary_index_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
    ) -> Result<Vec<Vec<Value>>, StorageError> {
        self.scan_secondary_index_limit_in_tx(
            overlay,
            table_name,
            idx_pos,
            start,
            start_inc,
            end,
            end_inc,
            covering_only,
            None,
        )
    }

    /// Range-scans up to `limit` entries from secondary index `idx_pos`.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_secondary_index_limit_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
        limit: Option<usize>,
    ) -> Result<Vec<Vec<Value>>, StorageError> {
        self.scan_secondary_projected_in_tx(
            overlay,
            table_name,
            idx_pos,
            start,
            start_inc,
            end,
            end_inc,
            covering_only,
            None,
            None,
            limit,
            false,
        )
    }

    /// Projected secondary index scan avoiding unnecessary column allocations and index-key clones.
    /// When `prefix_group_limit` is true and `limit = Some(n)`, stops scanning as soon as at least
    /// `n` entries are collected and the leading indexed column value advances past the `n`-th
    /// entry's tie group (enabling exact top-K pushdown for `ORDER BY lead_col ASC, tie_col ... LIMIT`).
    #[allow(clippy::too_many_arguments)]
    pub fn scan_secondary_projected_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
        needed_mask: Option<u64>,
        filter: Option<RowColFilter>,
        limit: Option<usize>,
        prefix_group_limit: bool,
    ) -> Result<Vec<Vec<Value>>, StorageError> {
        match overlay {
            Some(ov) => {
                let entry =
                    ov.staged_entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                scan_secondary_with_pager(
                    &mut reader,
                    entry,
                    idx_pos,
                    start,
                    start_inc,
                    end,
                    end_inc,
                    covering_only,
                    needed_mask,
                    filter,
                    limit,
                    prefix_group_limit,
                )
            }
            None => {
                let entry =
                    self.entries
                        .get(table_name)
                        .ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: format!("missing catalog entry for table '{table_name}'"),
                        })?;
                scan_secondary_with_pager(
                    &mut self.pager,
                    entry,
                    idx_pos,
                    start,
                    start_inc,
                    end,
                    end_inc,
                    covering_only,
                    needed_mask,
                    filter,
                    limit,
                    prefix_group_limit,
                )
            }
        }
    }

    /// Zero-allocation direct-to-wire secondary index range scan on committed `Pager` state.
    ///
    /// Encodes projected columns straight from borrowed B+ tree page slices into a single flat
    /// `WireTextRowBatch::arena`, optionally sorting in place on up to 4 raw-encoded sort columns
    /// and applying `limit_offset`, eliminating per-row `Value`/`String`/`Vec` allocations.
    ///
    /// Returns `None` if the rows are wanted `in_index_order`, and that may not be the order of their
    /// values because a text has a shortened key.
    #[allow(clippy::too_many_arguments)]
    pub fn scan_secondary_wire_text(
        &mut self,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        proj_cols: &[usize],
        order_specs: &[(usize, SortDirection)],
        limit_offset: Option<(usize, usize)>,
        prefix_group_limit: bool,
        in_index_order: bool,
    ) -> Result<Option<WireTextRowBatch>, StorageError> {
        let entry = self
            .entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        let columns = &entry.schema.columns;
        debug_assert!(columns.len() <= 64 && order_specs.len() <= 4);
        let scan_col_limit = proj_cols
            .iter()
            .copied()
            .chain(order_specs.iter().map(|&(c, _)| c))
            .max()
            .map_or(0, |m| m + 1);

        let fetch_limit = match limit_offset {
            Some((offset, count)) => {
                if count == 0 {
                    return Ok(Some(WireTextRowBatch {
                        arena: Vec::new(),
                        rows: Vec::new(),
                    }));
                }
                if order_specs.is_empty() || prefix_group_limit {
                    Some(offset.saturating_add(count))
                } else {
                    None
                }
            }
            None => None,
        };

        let idx_def = &entry.schema.indexes[idx_pos];
        if entry.schema.has_virtual_column() || !idx_def.is_plain_col_index() {
            return Err(StorageError::CorruptPage {
                page_id: idx_def.root_page_id,
                reason: "scan_secondary_wire_text called with virtual column or non-plain index"
                    .to_owned(),
            });
        }
        let lead_col_type = leading_index_part_type(idx_def, columns);
        let use_prefix_group = prefix_group_limit && fetch_limit.is_some();
        let long = text_key::LongTexts::of(&entry.schema, entry.layout_mode, Some(idx_def))
            .filter(|_| in_index_order);
        let mut misplaced = false;

        #[derive(Clone, Copy, Default)]
        struct WireSortEntry {
            payload_start: usize,
            payload_len: usize,
            sort_keys: [(u8, usize, usize); 4],
        }

        let mut arena: Vec<u8> = Vec::new();
        let mut sort_arena: Vec<u8> = Vec::new();
        let mut raw_entries: Vec<WireSortEntry>;

        if entry.layout_mode == TableLayoutMode::RowId {
            let mut rids: Vec<[u8; 8]> = Vec::with_capacity(fetch_limit.unwrap_or(64).min(1024));
            let mut cutoff_prefix: Option<Vec<u8>> = None;
            BTree::visit_range(
                &mut self.pager,
                idx_def.root_page_id,
                start,
                start_inc,
                end,
                end_inc,
                |sec_key, _| {
                    if use_prefix_group
                        && let Some(lim) = fetch_limit
                        && rids.len() >= lim
                    {
                        let lead = leading_index_col_slice(sec_key, lead_col_type)?;
                        if cutoff_prefix.as_deref() != Some(lead) {
                            return Ok(false);
                        }
                    }
                    if let Some(long) = &long
                        && long.may_misplace(sec_key)?
                    {
                        misplaced = true;
                        return Ok(false);
                    }
                    if sec_key.len() < 8 {
                        return Err(StorageError::CorruptPage {
                            page_id: idx_def.root_page_id,
                            reason: format!(
                                "secondary index key too short ({} bytes) for RowID locator",
                                sec_key.len()
                            ),
                        });
                    }
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(&sec_key[sec_key.len() - 8..]);
                    rids.push(arr);
                    if let Some(lim) = fetch_limit {
                        if use_prefix_group {
                            if rids.len() == lim {
                                cutoff_prefix =
                                    Some(leading_index_col_slice(sec_key, lead_col_type)?.to_vec());
                            }
                        } else if rids.len() >= lim {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            )?;

            if misplaced {
                return Ok(None);
            }
            let n = rids.len();
            if n == 0 {
                return Ok(Some(WireTextRowBatch {
                    arena: Vec::new(),
                    rows: Vec::new(),
                }));
            }
            arena.reserve(n.saturating_mul(proj_cols.len().saturating_mul(16).max(32)));
            if !order_specs.is_empty() {
                sort_arena.reserve(n.saturating_mul(order_specs.len().saturating_mul(16)));
            }
            raw_entries = vec![WireSortEntry::default(); n];
            let mut spans: [RawColSpan; 64] = [(0, 0, 0); 64];
            let mut leaf_hint: Option<u32> = None;

            if n >= 16 {
                let mut order: Vec<([u8; 8], usize)> =
                    rids.iter().enumerate().map(|(i, &r)| (r, i)).collect();
                order.sort_unstable_by_key(|&(rid, _)| rid);
                for (rid, orig_idx) in order {
                    let entry_val = BTree::get_with_leaf_hint(
                        &mut self.pager,
                        entry.root_page_id,
                        &rid,
                        &mut leaf_hint,
                        |val_bytes| {
                            scan_raw_row_spans(val_bytes, columns, scan_col_limit, &mut spans)?;
                            let p_start = arena.len();
                            encode_raw_row_text_cells(
                                val_bytes, columns, &spans, proj_cols, &mut arena,
                            )?;
                            let p_len = arena.len() - p_start;
                            let mut sort_keys = [(0u8, 0usize, 0usize); 4];
                            for (k_i, &(col_idx, _)) in order_specs.iter().enumerate() {
                                let (tag, s, e) = spans[col_idx];
                                let k_start = sort_arena.len();
                                sort_arena.extend_from_slice(&val_bytes[s..e]);
                                sort_keys[k_i] = (tag, k_start, e - s);
                            }
                            Ok(WireSortEntry {
                                payload_start: p_start,
                                payload_len: p_len,
                                sort_keys,
                            })
                        },
                    )?
                    .ok_or_else(|| StorageError::CorruptPage {
                        page_id: entry.root_page_id,
                        reason: format!(
                            "secondary index '{}.{}' points to missing primary row",
                            entry.schema.name, idx_def.name
                        ),
                    })?;
                    raw_entries[orig_idx] = entry_val;
                }
            } else {
                for (orig_idx, rid) in rids.iter().enumerate() {
                    let entry_val = BTree::get_with_leaf_hint(
                        &mut self.pager,
                        entry.root_page_id,
                        rid,
                        &mut leaf_hint,
                        |val_bytes| {
                            scan_raw_row_spans(val_bytes, columns, scan_col_limit, &mut spans)?;
                            let p_start = arena.len();
                            encode_raw_row_text_cells(
                                val_bytes, columns, &spans, proj_cols, &mut arena,
                            )?;
                            let p_len = arena.len() - p_start;
                            let mut sort_keys = [(0u8, 0usize, 0usize); 4];
                            for (k_i, &(col_idx, _)) in order_specs.iter().enumerate() {
                                let (tag, s, e) = spans[col_idx];
                                let k_start = sort_arena.len();
                                sort_arena.extend_from_slice(&val_bytes[s..e]);
                                sort_keys[k_i] = (tag, k_start, e - s);
                            }
                            Ok(WireSortEntry {
                                payload_start: p_start,
                                payload_len: p_len,
                                sort_keys,
                            })
                        },
                    )?
                    .ok_or_else(|| StorageError::CorruptPage {
                        page_id: entry.root_page_id,
                        reason: format!(
                            "secondary index '{}.{}' points to missing primary row",
                            entry.schema.name, idx_def.name
                        ),
                    })?;
                    raw_entries[orig_idx] = entry_val;
                }
            }
        } else {
            let pk_col = entry
                .schema
                .pk_index
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: entry.root_page_id,
                    reason: "Clustered table missing pk_index".to_owned(),
                })?;
            let mut pks: Vec<Vec<u8>> = Vec::with_capacity(fetch_limit.unwrap_or(64).min(1024));
            let mut cutoff_prefix: Option<Vec<u8>> = None;
            BTree::visit_range(
                &mut self.pager,
                idx_def.root_page_id,
                start,
                start_inc,
                end,
                end_inc,
                |sec_key, _| {
                    if use_prefix_group
                        && let Some(lim) = fetch_limit
                        && pks.len() >= lim
                    {
                        let lead = leading_index_col_slice(sec_key, lead_col_type)?;
                        if cutoff_prefix.as_deref() != Some(lead) {
                            return Ok(false);
                        }
                    }
                    if let Some(long) = &long
                        && long.may_misplace(sec_key)?
                    {
                        misplaced = true;
                        return Ok(false);
                    }
                    let (_, loc) = decode_secondary_index_key_for_def(
                        sec_key,
                        columns,
                        idx_def,
                        Some(&columns[pk_col]),
                    )?;
                    let DecodedLocator::Clustered { raw_pk, .. } = loc else {
                        unreachable!();
                    };
                    pks.push(raw_pk);
                    if let Some(lim) = fetch_limit {
                        if use_prefix_group {
                            if pks.len() == lim {
                                cutoff_prefix =
                                    Some(leading_index_col_slice(sec_key, lead_col_type)?.to_vec());
                            }
                        } else if pks.len() >= lim {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            )?;
            if misplaced {
                return Ok(None);
            }
            let n = pks.len();
            if n == 0 {
                return Ok(Some(WireTextRowBatch {
                    arena: Vec::new(),
                    rows: Vec::new(),
                }));
            }
            arena.reserve(n.saturating_mul(proj_cols.len().saturating_mul(16).max(32)));
            if !order_specs.is_empty() {
                sort_arena.reserve(n.saturating_mul(order_specs.len().saturating_mul(16)));
            }
            raw_entries = Vec::with_capacity(n);
            let mut spans: [RawColSpan; 64] = [(0, 0, 0); 64];
            let mut leaf_hint: Option<u32> = None;
            for pk in &pks {
                let entry_val = BTree::get_with_leaf_hint(
                    &mut self.pager,
                    entry.root_page_id,
                    pk,
                    &mut leaf_hint,
                    |val_bytes| {
                        scan_raw_row_spans(val_bytes, columns, scan_col_limit, &mut spans)?;
                        let p_start = arena.len();
                        encode_raw_row_text_cells(
                            val_bytes, columns, &spans, proj_cols, &mut arena,
                        )?;
                        let p_len = arena.len() - p_start;
                        let mut sort_keys = [(0u8, 0usize, 0usize); 4];
                        for (k_i, &(col_idx, _)) in order_specs.iter().enumerate() {
                            let (tag, s, e) = spans[col_idx];
                            let k_start = sort_arena.len();
                            sort_arena.extend_from_slice(&val_bytes[s..e]);
                            sort_keys[k_i] = (tag, k_start, e - s);
                        }
                        Ok(WireSortEntry {
                            payload_start: p_start,
                            payload_len: p_len,
                            sort_keys,
                        })
                    },
                )?
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: entry.root_page_id,
                    reason: format!(
                        "secondary index '{}.{}' points to missing primary row",
                        entry.schema.name, idx_def.name
                    ),
                })?;
                raw_entries.push(entry_val);
            }
        }

        if !order_specs.is_empty() && raw_entries.len() > 1 {
            let num_keys = order_specs.len();
            raw_entries.sort_by(|a, b| {
                for (k_i, &(col_idx, dir)) in order_specs.iter().enumerate().take(num_keys) {
                    let (ta, sa, la) = a.sort_keys[k_i];
                    let (tb, sb, lb) = b.sort_keys[k_i];
                    let ord = compare_raw_encoded_col_with_collation(
                        ta,
                        &sort_arena[sa..sa + la],
                        tb,
                        &sort_arena[sb..sb + lb],
                        columns[col_idx].collation,
                    );
                    let directed = match dir {
                        SortDirection::Asc => ord,
                        SortDirection::Desc => ord.reverse(),
                    };
                    if directed != std::cmp::Ordering::Equal {
                        return directed;
                    }
                }
                std::cmp::Ordering::Equal
            });
        }

        let (slice_start, slice_end) = match limit_offset {
            Some((offset, count)) => {
                let s = offset.min(raw_entries.len());
                let e = s.saturating_add(count).min(raw_entries.len());
                (s, e)
            }
            None => (0, raw_entries.len()),
        };

        let mut rows = Vec::with_capacity(slice_end - slice_start);
        for item in &raw_entries[slice_start..slice_end] {
            rows.push((item.payload_start, item.payload_len));
        }

        Ok(Some(WireTextRowBatch { arena, rows }))
    }
    #[allow(clippy::too_many_arguments)]
    pub fn count_secondary_index_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Result<u64, StorageError> {
        let root = self
            .get_entry_in_tx(overlay, table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .schema
            .indexes[idx_pos]
            .root_page_id;
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::count_range(&mut reader, root, start, start_inc, end, end_inc)
            }
            None => BTree::count_range(&mut self.pager, root, start, start_inc, end, end_inc),
        }
    }

    /// Zero-allocation count of matching entries in the primary key B+ tree.
    #[allow(clippy::too_many_arguments)]
    pub fn count_pk_range_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Result<u64, StorageError> {
        let entry =
            self.get_entry_in_tx(overlay, table_name)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
        let root = if entry.pk_index_root_page != INVALID_PAGE_ID {
            entry.pk_index_root_page
        } else {
            entry.root_page_id
        };
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::count_range(&mut reader, root, start, start_inc, end, end_inc)
            }
            None => BTree::count_range(&mut self.pager, root, start, start_inc, end, end_inc),
        }
    }

    /// Probes secondary index `idx_pos` for any key beginning with `prefix` and returns its
    /// trailing locator bytes (for O(log N) `UNIQUE` constraint pre-validation).
    pub fn unique_prefix_locator_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
        idx_pos: usize,
        prefix: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let idx_root = self
            .get_entry_in_tx(overlay, table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .schema
            .indexes[idx_pos]
            .root_page_id;
        let hi = next_prefix_key(prefix);
        let found = match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::scan_range_limit(
                    &mut reader,
                    idx_root,
                    Some(prefix),
                    true,
                    hi.as_deref(),
                    false,
                    Some(1),
                )?
            }
            None => BTree::scan_range_limit(
                &mut self.pager,
                idx_root,
                Some(prefix),
                true,
                hi.as_deref(),
                false,
                Some(1),
            )?,
        };
        Ok(found
            .into_iter()
            .next()
            .map(|(k, _)| k[prefix.len()..].to_vec()))
    }

    /// Looks up the 8-byte `RowId` key for a wide-PK `RowId` table's `raw_pk` (if present).
    pub fn lookup_pk_map_row_id(
        &mut self,
        table_name: &str,
        tx_overlay: Option<&TxOverlay>,
        raw_pk: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(entry) = self.get_entry_in_tx(tx_overlay, table_name) else {
            return Ok(None);
        };
        if entry.pk_index_root_page == INVALID_PAGE_ID {
            return Ok(None);
        }
        let pk_map_root = entry.pk_index_root_page;
        match tx_overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::get(&mut reader, pk_map_root, raw_pk)
            }
            None => BTree::get(&mut self.pager, pk_map_root, raw_pk),
        }
    }

    /// Evaluates a `FULLTEXT` index query against committed storage (optionally layered with a
    /// `TxOverlay` for non-concurrent explicit transactions and/or an MVCC delta overlay),
    /// returning `(locator, visible_row, score)`.
    pub fn eval_fulltext_committed(
        &mut self,
        table_name: &str,
        tx_overlay: Option<&TxOverlay>,
        idx_pos: usize,
        query: &FulltextQuery,
        mvcc_overlay: Option<&FtMvccOverlay<'_>>,
    ) -> Result<Vec<fulltext::FulltextHit>, StorageError> {
        self.eval_fulltext_committed_with_cancel(
            table_name,
            tx_overlay,
            idx_pos,
            query,
            mvcc_overlay,
            &mut || Ok(()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn eval_fulltext_committed_with_cancel(
        &mut self,
        table_name: &str,
        tx_overlay: Option<&TxOverlay>,
        idx_pos: usize,
        query: &FulltextQuery,
        mvcc_overlay: Option<&FtMvccOverlay<'_>>,
        cancel_check: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Result<Vec<fulltext::FulltextHit>, StorageError> {
        struct DualFtKv<'a, P: PageAccess + ?Sized> {
            pager: &'a mut P,
            ft_root: u32,
            primary_root: u32,
            schema: &'a TableSchema,
        }
        impl<P: PageAccess + ?Sized> FtKvReader for DualFtKv<'_, P> {
            fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
                BTree::get(self.pager, self.ft_root, key)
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
                    self.pager,
                    self.ft_root,
                    start,
                    start_inc,
                    end,
                    end_inc,
                    visitor,
                )
            }
        }
        fn fetch_row<P: PageAccess + ?Sized>(
            kv: &mut DualFtKv<'_, P>,
            loc: &[u8],
        ) -> Result<Option<Vec<Value>>, StorageError> {
            let Some(bytes) = BTree::get(kv.pager, kv.primary_root, loc)? else {
                return Ok(None);
            };
            Ok(Some(decode_row_for_schema(&bytes, kv.schema)?))
        }
        fn run_on_pager<P: PageAccess + ?Sized>(
            pager: &mut P,
            entry: &CatalogEntry,
            idx: &IndexDef,
            query: &FulltextQuery,
            mvcc_overlay: Option<&FtMvccOverlay<'_>>,
            cancel_check: &mut dyn FnMut() -> Result<(), StorageError>,
        ) -> Result<Vec<fulltext::FulltextHit>, StorageError> {
            let mut kv = DualFtKv {
                pager,
                ft_root: idx.root_page_id,
                primary_root: entry.root_page_id,
                schema: &entry.schema,
            };
            let collation = fulltext::word_collation(&entry.schema, idx);
            let scores = fulltext::search(
                &mut kv,
                mvcc_overlay,
                idx,
                collation,
                query,
                fetch_row,
                cancel_check,
            )?;
            let mut out = Vec::with_capacity(scores.len());
            for (loc, score) in scores {
                cancel_check()?;
                if score == 0.0 {
                    continue;
                }
                let row_opt = if let Some(ov) = mvcc_overlay
                    && let Some(e) = ov.delta.get(&loc)
                {
                    e.as_ref().map(|(r, _)| r.clone())
                } else {
                    fetch_row(&mut kv, &loc)?
                };
                if let Some(row) = row_opt {
                    out.push((loc, row, score));
                }
            }
            Ok(out)
        }

        let entry = self
            .get_entry_in_tx(tx_overlay, table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .clone();
        let idx = entry
            .schema
            .indexes
            .get(idx_pos)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing FULLTEXT index pos {idx_pos} on '{table_name}'"),
            })?;
        match tx_overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                run_on_pager(&mut reader, &entry, idx, query, mvcc_overlay, cancel_check)
            }
            None => run_on_pager(
                &mut self.pager,
                &entry,
                idx,
                query,
                mvcc_overlay,
                cancel_check,
            ),
        }
    }

    /// Computes exact live row count for a table (used by `EXPLAIN` row estimates).
    pub fn table_entry_count_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
    ) -> Result<u64, StorageError> {
        let root_page_id = self
            .get_entry_in_tx(overlay, table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .root_page_id;
        let stats = match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::stats(&mut reader, root_page_id)?
            }
            None => BTree::stats(&mut self.pager, root_page_id)?,
        };
        Ok(stats.entry_count)
    }

    /// About how many rows a table has. This reads a few pages only.
    pub fn estimated_row_count_in_tx(
        &mut self,
        overlay: Option<&TxOverlay>,
        table_name: &str,
    ) -> Result<u64, StorageError> {
        let Some(entry) = self.get_entry_in_tx(overlay, table_name) else {
            return Ok(0);
        };
        let root = entry.root_page_id;
        match overlay {
            Some(ov) => {
                let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, ov);
                BTree::estimate_entry_count(&mut reader, root)
            }
            None => BTree::estimate_entry_count(&mut self.pager, root),
        }
    }

    /// Creates a new table exclusively inside `overlay`, auto-selecting Gate B E05 `Clustered`
    /// vs `RowId` (+ hidden `pk_index_root_page`) and allocating all inline/table secondary indexes.
    pub fn create_table_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        schema: TableSchema,
    ) -> Result<(), StorageError> {
        self.create_table_with_auto_inc_in_tx(overlay, schema, 1)?;
        Ok(())
    }

    /// Creates a new table exclusively inside `overlay` with an explicit initial `AUTO_INCREMENT`
    /// floor (`>= 1`), returning the allocated `table_id`.
    pub fn create_table_with_auto_inc_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        schema: TableSchema,
        initial_auto_inc: u64,
    ) -> Result<u32, StorageError> {
        let storage_key = schema.name.clone();
        self.create_table_keyed_with_auto_inc_in_tx(overlay, storage_key, schema, initial_auto_inc)
    }

    /// Creates a new table exclusively inside `overlay` stored under canonical `storage_key`
    /// (keeping `schema.name` as the unqualified display name), returning the allocated `table_id`.
    pub fn create_table_keyed_with_auto_inc_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        storage_key: String,
        mut schema: TableSchema,
        initial_auto_inc: u64,
    ) -> Result<u32, StorageError> {
        // `CREATE TABLE ... LIKE` copies them from a table with rows.
        schema.set_old_keys(Vec::new());
        schema.set_repeated_rows(Vec::new());
        let layout_mode = select_layout_mode(&schema);
        let (root_page_id, pk_index_root_page) = {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let primary_root = BTree::create(&mut op)?;
            let pk_map_root = if layout_mode == TableLayoutMode::RowId && schema.has_pk() {
                BTree::create(&mut op)?
            } else {
                INVALID_PAGE_ID
            };
            for idx in &mut schema.indexes {
                idx.root_page_id = BTree::create(&mut op)?;
            }
            (primary_root, pk_map_root)
        };
        let table_id = overlay.staged_superblock.next_table_id;
        overlay.staged_superblock.next_table_id =
            table_id
                .checked_add(1)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: "next_table_id overflow".to_owned(),
                })?;
        overlay.superblock_dirty = true;
        overlay.has_writes = true;

        Arc::make_mut(&mut overlay.staged_entries).insert(
            storage_key,
            Arc::new(CatalogEntry {
                table_id,
                schema: Arc::new(schema),
                layout_mode,
                root_page_id,
                pk_index_root_page,
                next_row_id: 1,
                next_auto_inc: initial_auto_inc.max(1),
            }),
        );
        overlay.staged_databases_explicit = true;
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(table_id)
    }

    /// Creates database `db` inside `overlay` and persists the updated V8 catalog.
    pub fn create_database_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        db: &str,
    ) -> Result<(), StorageError> {
        self.create_database_with_collation_in_tx(overlay, db, NamedCollation::DEFAULT)
    }

    /// Creates database `db` with explicit default collation inside `overlay`.
    pub fn create_database_with_collation_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        db: &str,
        collation: NamedCollation,
    ) -> Result<(), StorageError> {
        Arc::make_mut(&mut overlay.staged_databases).insert(db.to_owned());
        if collation != NamedCollation::DEFAULT {
            Arc::make_mut(&mut overlay.staged_database_collations).insert(db.to_owned(), collation);
        }
        overlay.staged_databases_explicit = true;
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)
    }

    /// Drops `canonical_db` and every table belonging to it inside `overlay` in O(1) dirty pages,
    /// enqueueing all primary, PK-map, and secondary-index B+ tree roots for crash-safe bounded
    /// batch reclamation. Returns the dropped `table_id`s.
    pub fn drop_database_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        canonical_db: &str,
    ) -> Result<Vec<u32>, StorageError> {
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let keys_to_drop: Vec<String> = overlay
            .staged_entries
            .keys()
            .filter(|k| {
                split_storage_table_key(k, &eff_default)
                    .0
                    .eq_ignore_ascii_case(canonical_db)
            })
            .cloned()
            .collect();
        let mut dropped_tids = Vec::with_capacity(keys_to_drop.len());
        let entries_mut = Arc::make_mut(&mut overlay.staged_entries);
        let stats_mut = Arc::make_mut(&mut overlay.staged_table_stats);
        for key in keys_to_drop {
            if let Some(entry) = entries_mut.remove(&key) {
                Self::push_table_roots(&mut overlay.staged_pending_drops, &entry);
                dropped_tids.push(entry.table_id);
            }
            stats_mut.remove(&key);
        }
        let view_keys_to_drop: Vec<String> = overlay
            .staged_views
            .keys()
            .filter(|k| {
                split_storage_table_key(k, &eff_default)
                    .0
                    .eq_ignore_ascii_case(canonical_db)
            })
            .cloned()
            .collect();
        if !view_keys_to_drop.is_empty() {
            let views_mut = Arc::make_mut(&mut overlay.staged_views);
            for vk in view_keys_to_drop {
                views_mut.remove(&vk);
            }
        }
        let trig_keys_to_drop: Vec<String> = overlay
            .staged_triggers
            .keys()
            .filter(|k| {
                split_storage_table_key(k, &eff_default)
                    .0
                    .eq_ignore_ascii_case(canonical_db)
            })
            .cloned()
            .collect();
        if !trig_keys_to_drop.is_empty() {
            let trigs_mut = Arc::make_mut(&mut overlay.staged_triggers);
            for tk in trig_keys_to_drop {
                trigs_mut.remove(&tk);
            }
        }
        Arc::make_mut(&mut overlay.staged_databases).remove(canonical_db);
        Arc::make_mut(&mut overlay.staged_database_collations).remove(canonical_db);
        overlay.staged_databases_explicit = true;
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(dropped_tids)
    }

    /// Creates database `db` durably as one atomic WAL-committed transaction.
    pub fn create_database(&mut self, db: &str) -> Result<(), StorageError> {
        self.create_database_with_collation(db, NamedCollation::DEFAULT)
    }

    /// Creates database `db` with explicit default collation durably.
    pub fn create_database_with_collation(
        &mut self,
        db: &str,
        collation: NamedCollation,
    ) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        self.create_database_with_collation_in_tx(&mut overlay, db, collation)?;
        self.commit_overlay_owned(overlay)?;
        self.databases_explicit = true;
        Ok(())
    }

    /// Seeds or ensures a startup database exists on an owned `&mut PersistentStore`.
    pub fn ensure_startup_database(
        &mut self,
        db: &str,
        persist_if_new: bool,
    ) -> Result<(), StorageError> {
        if db.is_empty() || is_reserved_database_name(db) {
            return Ok(());
        }
        if self.standby_mode && !persist_if_new {
            return Ok(());
        }
        if !self.databases_explicit {
            if db.eq_ignore_ascii_case(DEFAULT_DATABASE) && !persist_if_new {
                return Ok(());
            }
            if persist_if_new {
                let mut overlay = self.begin_overlay()?;
                let dbs = Arc::make_mut(&mut overlay.staged_databases);
                dbs.clear();
                dbs.insert(db.to_owned());
                overlay.staged_default_db = Some(db.to_owned());
                overlay.staged_databases_explicit = true;
                overlay.catalog_dirty = true;
                self.persist_catalog_in_tx(&mut overlay)?;
                self.commit_overlay_owned(overlay)?;
            } else {
                let mut dbs = BTreeSet::new();
                dbs.insert(db.to_owned());
                self.databases = Arc::new(dbs);
                self.default_db = Some(db.to_owned());
            }
            self.databases_explicit = true;
            return Ok(());
        }
        if persist_if_new
            && resolve_database_in_set(self.latest_databases_for_writer(), db).is_none()
        {
            self.create_database(db)?;
        }
        Ok(())
    }

    /// Makes `next` the next `AUTO_INCREMENT` value of the table for the transaction and those after.
    pub(crate) fn set_auto_inc_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        next: u64,
    ) -> Result<(), StorageError> {
        let entries = Arc::make_mut(&mut overlay.staged_entries);
        let Some(entry) = entries.get_mut(table_name).map(Arc::make_mut) else {
            return Ok(());
        };
        entry.next_auto_inc = next;
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)
    }

    /// Raises `next_auto_inc` of the tables whose entry in `marks` (by table id, the next value
    /// to hand out) is ahead of the catalog. `None` when there is nothing to write.
    pub(crate) fn raise_auto_inc_staged(
        &mut self,
        marks: &HashMap<u32, u64>,
    ) -> Result<Option<StagedCommitTicket>, StorageError> {
        if self.standby_mode || self.check_halted().is_err() {
            return Ok(None);
        }
        let ahead: Vec<(String, u64)> = self
            .latest_entries_for_writer()
            .iter()
            .filter_map(|(name, entry)| {
                let mark = *marks.get(&entry.table_id)?;
                (mark > entry.next_auto_inc).then(|| (name.clone(), mark))
            })
            .collect();
        if ahead.is_empty() {
            return Ok(None);
        }
        let mut overlay = self.begin_overlay()?;
        let entries = Arc::make_mut(&mut overlay.staged_entries);
        for (name, mark) in ahead {
            if let Some(entry) = entries.get_mut(&name).map(Arc::make_mut) {
                entry.next_auto_inc = mark;
            }
        }
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(&mut overlay)?;
        self.stage_commit(overlay)
    }

    /// Stages (without performing WAL sync under L2) seeding or creating a startup database
    /// for `SharedCatalog::ensure_startup_database`.
    pub fn ensure_startup_database_staged(
        &mut self,
        db: &str,
        persist_if_new: bool,
    ) -> Result<(bool, Option<StagedCommitTicket>), StorageError> {
        if db.is_empty() || is_reserved_database_name(db) {
            return Ok((false, None));
        }
        if self.standby_mode && !persist_if_new {
            return Ok((false, None));
        }
        if !self.databases_explicit {
            if db.eq_ignore_ascii_case(DEFAULT_DATABASE) && !persist_if_new {
                return Ok((false, None));
            }
            if persist_if_new {
                let mut overlay = self.begin_overlay()?;
                let dbs = Arc::make_mut(&mut overlay.staged_databases);
                dbs.clear();
                dbs.insert(db.to_owned());
                overlay.staged_default_db = Some(db.to_owned());
                overlay.staged_databases_explicit = true;
                overlay.catalog_dirty = true;
                self.persist_catalog_in_tx(&mut overlay)?;
                let ticket = self.stage_commit(overlay)?;
                return Ok((true, ticket));
            } else {
                let mut dbs = BTreeSet::new();
                dbs.insert(db.to_owned());
                self.databases = Arc::new(dbs);
                self.default_db = Some(db.to_owned());
                self.databases_explicit = true;
                return Ok((true, None));
            }
        }
        if persist_if_new
            && resolve_database_in_set(self.latest_databases_for_writer(), db).is_none()
        {
            let mut overlay = self.begin_overlay()?;
            self.create_database_in_tx(&mut overlay, db)?;
            let ticket = self.stage_commit(overlay)?;
            return Ok((true, ticket));
        }
        Ok((false, None))
    }

    fn push_table_roots(dst: &mut Vec<u32>, entry: &CatalogEntry) {
        if entry.root_page_id != INVALID_PAGE_ID {
            dst.push(entry.root_page_id);
        }
        if entry.pk_index_root_page != INVALID_PAGE_ID {
            dst.push(entry.pk_index_root_page);
        }
        for idx in &entry.schema.indexes {
            if idx.root_page_id != INVALID_PAGE_ID {
                dst.push(idx.root_page_id);
            }
        }
    }

    /// Drops `table_name` inside `overlay` in O(1) dirty pages by removing its catalog entry and
    /// durably enqueueing its primary, PK-map, and secondary-index B+ tree roots for crash-safe
    /// bounded batch reclamation. Returns the dropped table's `table_id`.
    pub fn drop_table_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
    ) -> Result<u32, StorageError> {
        let entry = Arc::make_mut(&mut overlay.staged_entries)
            .remove(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        Self::push_table_roots(&mut overlay.staged_pending_drops, &entry);
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let (tdb, tdisp) = split_storage_table_key(table_name, &eff_default);
        let tdb = tdb.to_owned();
        let tdisp = tdisp.to_owned();
        if table_has_triggers_in_map(&overlay.staged_triggers, &tdb, &eff_default, &tdisp) {
            drop_table_triggers_in_map(
                Arc::make_mut(&mut overlay.staged_triggers),
                &tdb,
                &eff_default,
                &tdisp,
            );
        }
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(entry.table_id)
    }

    /// Truncates `table_name` inside `overlay` in O(1) dirty pages by allocating fresh empty
    /// B+ trees for primary storage, optional PK map, and every secondary index, resetting
    /// `next_row_id` and `next_auto_inc` to `1`, and durably enqueueing the old tree roots for
    /// crash-safe bounded batch reclamation. Returns the table's `table_id`.
    pub fn truncate_table_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
    ) -> Result<u32, StorageError> {
        let old_entry = overlay
            .staged_entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .clone();
        let needs_pk_map =
            old_entry.layout_mode == TableLayoutMode::RowId && old_entry.schema.has_pk();
        let idx_count = old_entry.schema.indexes.len();

        let (new_root, new_pk_map, new_idx_roots) = {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let new_root = BTree::create(&mut op)?;
            let new_pk_map = if needs_pk_map {
                BTree::create(&mut op)?
            } else {
                INVALID_PAGE_ID
            };
            let mut new_idx_roots = Vec::with_capacity(idx_count);
            for _ in 0..idx_count {
                new_idx_roots.push(BTree::create(&mut op)?);
            }
            (new_root, new_pk_map, new_idx_roots)
        };

        Self::push_table_roots(&mut overlay.staged_pending_drops, &old_entry);

        if let Some(e) = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table_name)
            .map(Arc::make_mut)
        {
            Arc::make_mut(&mut e.schema).set_repeated_rows(Vec::new());
            e.root_page_id = new_root;
            e.pk_index_root_page = new_pk_map;
            for (idx, root) in Arc::make_mut(&mut e.schema)
                .indexes
                .iter_mut()
                .zip(new_idx_roots)
            {
                idx.root_page_id = root;
            }
            e.next_row_id = 1;
            e.next_auto_inc = 1;
        }
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(old_entry.table_id)
    }

    /// Reclaims one bounded batch of deferred dropped B+ tree and overflow pages inside `overlay`
    /// and persists the updated catalog.
    ///
    /// Returns `Ok(true)` if at least one page was reclaimed (caller should commit `overlay`),
    /// or `Ok(false)` when no pending drops remain.
    pub fn reclaim_pending_drop_batch_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
    ) -> Result<bool, StorageError> {
        if overlay.staged_pending_drops.is_empty() {
            return Ok(false);
        }
        let old_catalog_pages = {
            let old_head = overlay.staged_superblock.catalog_root_page;
            if old_head == INVALID_PAGE_ID {
                0usize
            } else {
                let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
                let (_, pids) = read_catalog_pages(&mut op, old_head)?;
                pids.len()
            }
        };
        // Each popped B+ tree page frees 1 page and can push at most ~1,000 child pointers
        // (<= 4,000 B < 8,168 B = at most +1 catalog page), while persisting the catalog also
        // dirties all `old_catalog_pages` when freeing them. Guarantee the maintenance overlay
        // can always complete at least 1 reclamation step + full catalog rewrite even under tiny
        // user `max_tx_dirty_pages` settings (such as 2 pages).
        let catalog_overhead = old_catalog_pages.saturating_mul(2).saturating_add(2);
        let min_required = overlay
            .dirty_pages
            .len()
            .saturating_add(catalog_overhead)
            .saturating_add(2);
        if overlay.max_dirty_pages < min_required {
            overlay.max_dirty_pages = min_required;
        }
        let available = overlay
            .max_dirty_pages
            .saturating_sub(overlay.dirty_pages.len());
        let budget = available.saturating_sub(catalog_overhead);
        // Worst-case dirty pages for K steps: 2*C + K + ceil(K/2) <= 2*C + 2*K <= available.
        let batch_limit = (budget / 2).clamp(1, 256);
        let mut pending = std::mem::take(&mut overlay.staged_pending_drops);
        let step_res = {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            BTree::reclaim_pending_step(&mut op, &mut pending, batch_limit)
        };
        overlay.staged_pending_drops = pending;
        let freed = step_res?;
        if freed == 0 {
            return Ok(false);
        }
        overlay.catalog_dirty = true;
        overlay.has_writes = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(true)
    }

    /// Drains all deferred pending-drop B+ tree and overflow pages across one or more bounded,
    /// crash-safe WAL-committed batches until no pending drops remain.
    pub fn reclaim_all_pending_drops(&mut self) -> Result<(), StorageError> {
        while self.has_pending_drops() {
            let mut overlay = self.begin_overlay()?;
            if !self.reclaim_pending_drop_batch_in_tx(&mut overlay)? {
                break;
            }
            self.commit_overlay_owned(overlay)?;
        }
        Ok(())
    }

    /// Creates and backfills a new secondary/unique index on `table_name` inside `overlay`.
    pub fn create_index_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        mut index: IndexDef,
    ) -> Result<(), StorageError> {
        let entry = overlay
            .staged_entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .clone();

        // Scan raw primary tree entries (so RowId tables have their exact 8-byte RowID keys).
        let raw_primary = {
            let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            BTree::scan_all(&mut reader, entry.root_page_id)?
        };

        let idx_root = if index.is_fulltext() {
            let mut decoded_rows: Vec<(Vec<u8>, Vec<Value>)> =
                Vec::with_capacity(raw_primary.len());
            for (primary_key, val_bytes) in raw_primary {
                let row = decode_row_for_schema(&val_bytes, &entry.schema)?;
                decoded_rows.push((primary_key, row));
            }
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let root = BTree::create(&mut op)?;
            let mut ft = PersistentFtKv {
                pager: &mut op,
                root,
            };
            for (primary_key, row) in &decoded_rows {
                fulltext::insert_doc(
                    &mut ft,
                    &index,
                    fulltext::word_collation(&entry.schema, &index),
                    primary_key,
                    row,
                )?;
            }
            ft.root
        } else {
            let mut sec_keys = Vec::with_capacity(raw_primary.len());
            for (primary_key, val_bytes) in raw_primary {
                let row = decode_row_for_schema(&val_bytes, &entry.schema)?;
                let row_id = if entry.layout_mode == TableLayoutMode::RowId {
                    Some(decode_u64_key(&primary_key)?)
                } else {
                    None
                };
                let (sk, _, _) = build_secondary_index_key_for_def(
                    entry.layout_mode,
                    &entry.schema,
                    &index,
                    &row,
                    row_id,
                )?;
                sec_keys.push(sk);
            }
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let mut root = BTree::create(&mut op)?;
            for sk in sec_keys {
                let (new_root, _) = BTree::insert(&mut op, root, &sk, &[], false)?;
                root = new_root;
            }
            root
        };
        index.root_page_id = idx_root;

        if let Some(e) = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table_name)
            .map(Arc::make_mut)
        {
            Arc::make_mut(&mut e.schema).indexes.push(index);
        }
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Drops secondary index at `idx_pos` on `table_name` inside `overlay`, reclaiming all pages.
    pub fn drop_index_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        idx_pos: usize,
    ) -> Result<(), StorageError> {
        let idx_root = {
            let entry = Arc::make_mut(&mut overlay.staged_entries)
                .get_mut(table_name)
                .map(Arc::make_mut)
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog entry for table '{table_name}'"),
                })?;
            Arc::make_mut(&mut entry.schema)
                .indexes
                .remove(idx_pos)
                .root_page_id
        };
        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            BTree::drop_tree(&mut op, idx_root)?;
        }
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Appends a column to `table_name` inside `overlay`, rewriting all existing rows with
    /// `backfill` and optionally creating a unique secondary index and/or attaching a foreign key.
    #[allow(clippy::too_many_arguments)]
    pub fn alter_table_add_column_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        col: ColumnDef,
        default_val: Option<Value>,
        backfill: Value,
        unique_index: Option<IndexDef>,
    ) -> Result<u64, StorageError> {
        let entry = overlay
            .staged_entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .clone();

        let raw_primary = {
            let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            BTree::scan_all(&mut reader, entry.root_page_id)?
        };

        let mut new_schema = TableSchema::clone(&entry.schema);
        new_schema.columns.push(col);
        new_schema.column_defaults.push(default_val);

        let mut rewritten_rows: Vec<(Vec<u8>, Vec<Value>)> = Vec::with_capacity(raw_primary.len());
        for (primary_key, val_bytes) in raw_primary {
            let mut row = decode_row_for_schema(&val_bytes, &entry.schema)?;
            row.push(backfill.clone());
            rewritten_rows.push((primary_key, row));
        }
        let affected = rewritten_rows.len() as u64;

        let mut root = entry.root_page_id;
        let new_unique_idx = {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for (primary_key, row) in &rewritten_rows {
                let encoded = encode_row_bytes_for_schema(&new_schema, row);
                let (new_root, _) = BTree::insert(&mut op, root, primary_key, &encoded, true)?;
                root = new_root;
            }
            if let Some(mut idx) = unique_index {
                let mut idx_root = BTree::create(&mut op)?;
                for (primary_key, row) in &rewritten_rows {
                    let row_id = if entry.layout_mode == TableLayoutMode::RowId {
                        Some(decode_u64_key(primary_key)?)
                    } else {
                        None
                    };
                    let (sk, _, _) = build_secondary_index_key_for_def(
                        entry.layout_mode,
                        &new_schema,
                        &idx,
                        row,
                        row_id,
                    )?;
                    let (new_ir, _) = BTree::insert(&mut op, idx_root, &sk, &[], false)?;
                    idx_root = new_ir;
                }
                idx.root_page_id = idx_root;
                Some(idx)
            } else {
                None
            }
        };

        if let Some(idx) = new_unique_idx {
            new_schema.indexes.push(idx);
        }
        if let Some(e) = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table_name)
            .map(Arc::make_mut)
        {
            e.root_page_id = root;
            e.schema = Arc::new(new_schema);
        }
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(affected)
    }

    /// Drops column `col_idx` from `table_name` inside `overlay`, rewriting all existing rows,
    /// remapping PK/FK/index column positions, and dropping or rebuilding affected secondary indexes.
    pub fn alter_table_drop_column_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        col_idx: usize,
    ) -> Result<u64, StorageError> {
        let entry = overlay
            .staged_entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .clone();

        let raw_primary = {
            let mut reader = ReadOverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            BTree::scan_all(&mut reader, entry.root_page_id)?
        };

        let mut new_schema = TableSchema::clone(&entry.schema);
        new_schema.columns.remove(col_idx);
        if col_idx < new_schema.column_defaults.len() {
            new_schema.column_defaults.remove(col_idx);
        }
        if let Some(ref mut pk) = new_schema.pk_index
            && *pk > col_idx
        {
            *pk -= 1;
        }
        for pk in &mut new_schema.pk_columns {
            if *pk > col_idx {
                *pk -= 1;
            }
        }
        for fk in &mut new_schema.foreign_keys {
            for c in &mut fk.columns {
                if *c > col_idx {
                    *c -= 1;
                }
            }
        }

        let mut rewritten_rows: Vec<(Vec<u8>, Vec<Value>)> = Vec::with_capacity(raw_primary.len());
        for (primary_key, val_bytes) in raw_primary {
            let mut row = decode_row_for_schema(&val_bytes, &entry.schema)?;
            row.remove(col_idx);
            rewritten_rows.push((primary_key, row));
        }
        let affected = rewritten_rows.len() as u64;

        let old_indexes = std::mem::take(&mut new_schema.indexes);
        let mut root = entry.root_page_id;
        let mut kept_indexes = Vec::with_capacity(old_indexes.len());

        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for (primary_key, row) in &rewritten_rows {
                let encoded = encode_row_bytes_for_schema(&new_schema, row);
                let (new_root, _) = BTree::insert(&mut op, root, primary_key, &encoded, true)?;
                root = new_root;
            }

            for mut idx in old_indexes {
                let contained =
                    idx.key_parts.iter().any(
                        |p| matches!(p, IndexKeyPart::Column { col_idx: c, .. } if *c == col_idx),
                    ) || idx.columns.contains(&col_idx);
                if !contained {
                    for p in &mut idx.key_parts {
                        if let IndexKeyPart::Column { col_idx: c, .. } = p
                            && *c > col_idx
                        {
                            *c -= 1;
                        }
                    }
                    idx.sync_columns_from_key_parts();
                    kept_indexes.push(idx);
                } else {
                    BTree::drop_tree(&mut op, idx.root_page_id)?;
                    idx.key_parts.retain(
                        |p| !matches!(p, IndexKeyPart::Column { col_idx: c, .. } if *c == col_idx),
                    );
                    for p in &mut idx.key_parts {
                        if let IndexKeyPart::Column { col_idx: c, .. } = p
                            && *c > col_idx
                        {
                            *c -= 1;
                        }
                    }
                    idx.sync_columns_from_key_parts();
                    if !idx.key_parts.is_empty() {
                        let new_idx_root = BTree::create(&mut op)?;
                        let new_idx_root = if idx.is_fulltext() {
                            let mut ft = PersistentFtKv {
                                pager: &mut op,
                                root: new_idx_root,
                            };
                            for (primary_key, row) in &rewritten_rows {
                                fulltext::insert_doc(
                                    &mut ft,
                                    &idx,
                                    fulltext::word_collation(&new_schema, &idx),
                                    primary_key,
                                    row,
                                )?;
                            }
                            ft.root
                        } else {
                            let mut cur = new_idx_root;
                            for (primary_key, row) in &rewritten_rows {
                                let row_id = if entry.layout_mode == TableLayoutMode::RowId {
                                    Some(decode_u64_key(primary_key)?)
                                } else {
                                    None
                                };
                                let (sk, _, _) = build_secondary_index_key_for_def(
                                    entry.layout_mode,
                                    &new_schema,
                                    &idx,
                                    row,
                                    row_id,
                                )?;
                                let (next_ir, _) = BTree::insert(&mut op, cur, &sk, &[], false)?;
                                cur = next_ir;
                            }
                            cur
                        };
                        idx.root_page_id = new_idx_root;
                        kept_indexes.push(idx);
                    }
                }
            }
        }

        new_schema.indexes = kept_indexes;
        if let Some(e) = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table_name)
            .map(Arc::make_mut)
        {
            e.root_page_id = root;
            e.schema = Arc::new(new_schema);
        }
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(affected)
    }

    /// Renames `old_name` to `new_name` inside `overlay` (metadata-only, zero row rewrite),
    /// updating all foreign key references pointing to `old_name`.
    pub fn alter_table_rename_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        old_name: &str,
        new_name: &str,
    ) -> Result<(), StorageError> {
        self.alter_table_rename_keyed_in_tx(overlay, old_name, new_name, new_name)
    }

    /// Renames `old_key` to `new_key` (with display name `new_display_name`) inside `overlay`,
    /// preserving database isolation and updating both same-DB and cross-DB foreign key references.
    pub fn alter_table_rename_keyed_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        old_key: &str,
        new_key: &str,
        new_display_name: &str,
    ) -> Result<(), StorageError> {
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let (old_db_ref, old_disp_ref) = split_storage_table_key(old_key, &eff_default);
        let old_db = old_db_ref.to_owned();
        let old_display = old_disp_ref.to_owned();
        let new_db = split_storage_table_key(new_key, &eff_default).0.to_owned();

        let entries_mut = Arc::make_mut(&mut overlay.staged_entries);
        let mut entry = entries_mut
            .remove(old_key)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{old_key}'"),
            })?;
        crate::exec::rename_table(
            Arc::make_mut(&mut Arc::make_mut(&mut entry).schema),
            new_display_name,
        );
        // If moving across databases, adjust outgoing FKs on the moved table so their parent
        // database resolution remains exact before updating incoming FKs across all tables.
        if !old_db.eq_ignore_ascii_case(&new_db) {
            if table_has_triggers_in_map(
                &overlay.staged_triggers,
                &old_db,
                &eff_default,
                &old_display,
            ) {
                return Err(StorageError::CorruptPage {
                    page_id: 0,
                    reason: "Trigger in wrong schema".to_owned(),
                });
            }
            for fk in &mut Arc::make_mut(&mut Arc::make_mut(&mut entry).schema).foreign_keys {
                let parent_db = fk.ref_db.as_deref().unwrap_or(&old_db);
                if parent_db.eq_ignore_ascii_case(&old_db) && fk.ref_table == old_display {
                    // Self-referencing FK moves with the table.
                    fk.ref_db = None;
                    fk.ref_table = new_display_name.to_owned();
                } else if parent_db.eq_ignore_ascii_case(&new_db) {
                    fk.ref_db = None;
                } else {
                    fk.ref_db = Some(parent_db.to_owned());
                }
            }
        } else if table_has_triggers_in_map(
            &overlay.staged_triggers,
            &old_db,
            &eff_default,
            &old_display,
        ) {
            rename_table_triggers_in_map(
                Arc::make_mut(&mut overlay.staged_triggers),
                &old_db,
                &eff_default,
                &old_display,
                new_display_name,
            );
        }
        entries_mut.insert(new_key.to_owned(), entry);
        for (child_key, e) in entries_mut.iter_mut() {
            if child_key == new_key && !old_db.eq_ignore_ascii_case(&new_db) {
                continue;
            }
            let (child_db, _) = split_storage_table_key(child_key, &eff_default);
            for fk in &mut Arc::make_mut(&mut Arc::make_mut(e).schema).foreign_keys {
                let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
                if parent_db.eq_ignore_ascii_case(&old_db) && fk.ref_table == old_display {
                    fk.ref_table = new_display_name.to_owned();
                    fk.ref_db = if new_db.eq_ignore_ascii_case(child_db) {
                        None
                    } else {
                        Some(new_db.clone())
                    };
                }
            }
        }
        let stats_mut = Arc::make_mut(&mut overlay.staged_table_stats);
        stats_mut.remove(old_key);
        stats_mut.remove(new_key);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Attaches a validated foreign key constraint to `table_name` inside `overlay`.
    pub fn alter_table_add_foreign_key_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        fk: ForeignKeyDef,
    ) -> Result<(), StorageError> {
        let entry = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table_name)
            .map(Arc::make_mut)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        Arc::make_mut(&mut entry.schema).foreign_keys.push(fk);
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Drops foreign key at `fk_pos` from `table_name` inside `overlay`.
    pub fn alter_table_drop_foreign_key_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        fk_pos: usize,
    ) -> Result<(), StorageError> {
        let entry = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table_name)
            .map(Arc::make_mut)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        Arc::make_mut(&mut entry.schema).foreign_keys.remove(fk_pos);
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Replaces the catalog entry of `table_name` where no stored row or index changes.
    pub fn alter_table_replace_schema_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        schema: TableSchema,
    ) -> Result<(), StorageError> {
        let entry = Arc::make_mut(&mut overlay.staged_entries)
            .get_mut(table_name)
            .map(Arc::make_mut)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        entry.schema = Arc::new(schema);
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Metadata-only `ALTER TABLE t RENAME COLUMN old TO new` inside `overlay`, updating
    /// `table_name`'s column definition, rewritten `CHECK` constraints, and all referencing FKs
    /// across the catalog.
    #[allow(clippy::too_many_arguments)]
    pub fn alter_table_rename_column_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_key: &str,
        col_idx: usize,
        old_col_name: &str,
        new_col_name: &str,
        updated_checks: Vec<CheckConstraintDef>,
        updated_gen_exprs: Vec<(usize, String)>,
        updated_idx_exprs: Vec<(usize, usize, String)>,
    ) -> Result<(), StorageError> {
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let (target_db_ref, target_disp_ref) = split_storage_table_key(table_key, &eff_default);
        let target_db = target_db_ref.to_owned();
        let target_disp = target_disp_ref.to_owned();
        let entries_mut = Arc::make_mut(&mut overlay.staged_entries);
        let entry = entries_mut
            .get_mut(table_key)
            .map(Arc::make_mut)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_key}'"),
            })?;
        Arc::make_mut(&mut entry.schema).columns[col_idx].name = new_col_name.to_owned();
        Arc::make_mut(&mut entry.schema).check_constraints = updated_checks;
        for (g_col_idx, new_expr_sql) in updated_gen_exprs {
            if let Some(ref mut g) = Arc::make_mut(&mut entry.schema).columns[g_col_idx].generated {
                g.expr_sql = new_expr_sql;
            }
        }
        for (i_idx, p_idx, new_expr_sql) in updated_idx_exprs {
            if let Some(IndexKeyPart::Expr { expr_sql, .. }) = Arc::make_mut(&mut entry.schema)
                .indexes
                .get_mut(i_idx)
                .and_then(|idx| idx.key_parts.get_mut(p_idx))
            {
                *expr_sql = new_expr_sql;
            }
        }
        for (child_key, e) in entries_mut.iter_mut() {
            let (child_db, _) = split_storage_table_key(child_key, &eff_default);
            for fk in &mut Arc::make_mut(&mut Arc::make_mut(e).schema).foreign_keys {
                let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
                if parent_db.eq_ignore_ascii_case(&target_db) && fk.ref_table == target_disp {
                    for rc in &mut fk.ref_columns {
                        if rc.eq_ignore_ascii_case(old_col_name) {
                            *rc = new_col_name.to_owned();
                        }
                    }
                }
            }
        }
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_key);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Rebuilds `table_name` inside `overlay` with `new_schema`, `rows`, and `new_next_auto_inc`
    /// (used by `ALTER TABLE MODIFY/CHANGE COLUMN` and `ALTER TABLE DROP PRIMARY KEY`), queuing
    /// all old B+ tree roots for deferred reclamation and updating referencing FKs when
    /// `renamed_col` is `Some((old_col_name, new_col_name))`.
    pub fn alter_table_rebuild_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        mut new_schema: TableSchema,
        rows: Vec<Vec<Value>>,
        new_next_auto_inc: u64,
        renamed_col: Option<(&str, &str)>,
    ) -> Result<u64, StorageError> {
        let old_entry = overlay
            .staged_entries
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?
            .clone();

        let new_layout = select_layout_mode(&new_schema);
        let affected = rows.len() as u64;

        let (mut new_root, mut new_pk_map, mut idx_roots) = {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let r = BTree::create(&mut op)?;
            let pm = if new_layout == TableLayoutMode::RowId && new_schema.has_pk() {
                BTree::create(&mut op)?
            } else {
                INVALID_PAGE_ID
            };
            let mut iroots = Vec::with_capacity(new_schema.indexes.len());
            for _ in &new_schema.indexes {
                iroots.push(BTree::create(&mut op)?);
            }
            (r, pm, iroots)
        };

        let mut next_row_id = 1u64;
        let mut next_auto_inc = new_next_auto_inc.max(1);
        let ai_col = new_schema.auto_increment_index();

        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for row in &rows {
                if let Some(c) = ai_col
                    && let Some(v) = row.get(c).and_then(Value::as_u64)
                    && v > 0
                {
                    next_auto_inc = next_auto_inc.max(v.saturating_add(1));
                }
                let maybe_pk = encode_raw_pk(&new_schema, row)?;
                let encoded = encode_row_bytes_for_schema(&new_schema, row);
                let (primary_key_written, row_id) = match new_layout {
                    TableLayoutMode::Clustered => {
                        let pk = maybe_pk.as_deref().expect("clustered table has PK");
                        let (nr, _) = BTree::insert(&mut op, new_root, pk, &encoded, false)?;
                        new_root = nr;
                        (pk.to_vec(), None)
                    }
                    TableLayoutMode::RowId => {
                        let rid = pack_row_id(1, next_row_id);
                        next_row_id += 1;
                        let rid_bytes = encode_u64_key(rid);
                        let (nr, _) =
                            BTree::insert(&mut op, new_root, &rid_bytes, &encoded, false)?;
                        new_root = nr;
                        if new_pk_map != INVALID_PAGE_ID
                            && let Some(pk) = maybe_pk.as_deref()
                        {
                            let (npm, _) =
                                BTree::insert(&mut op, new_pk_map, pk, &rid_bytes, false)?;
                            new_pk_map = npm;
                        }
                        (rid_bytes.to_vec(), Some(rid))
                    }
                };
                for (i, idx) in new_schema.indexes.iter().enumerate() {
                    if idx.is_fulltext() {
                        let mut ft = PersistentFtKv {
                            pager: &mut op,
                            root: idx_roots[i],
                        };
                        fulltext::insert_doc(
                            &mut ft,
                            idx,
                            fulltext::word_collation(&new_schema, idx),
                            &primary_key_written,
                            row,
                        )?;
                        idx_roots[i] = ft.root;
                        continue;
                    }
                    let (sk, _, _) = build_secondary_index_key_for_def(
                        new_layout,
                        &new_schema,
                        idx,
                        row,
                        row_id,
                    )?;
                    let (nir, _) = BTree::insert(&mut op, idx_roots[i], &sk, &[], false)?;
                    idx_roots[i] = nir;
                }
            }
        }

        for (idx, root_pid) in new_schema.indexes.iter_mut().zip(idx_roots) {
            idx.root_page_id = root_pid;
        }

        Self::push_table_roots(&mut overlay.staged_pending_drops, &old_entry);

        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let (target_db_ref, target_disp_ref) = split_storage_table_key(table_name, &eff_default);
        let target_db = target_db_ref.to_owned();
        let target_disp = target_disp_ref.to_owned();
        let entries_mut = Arc::make_mut(&mut overlay.staged_entries);
        if let Some(e) = entries_mut.get_mut(table_name).map(Arc::make_mut) {
            e.schema = Arc::new(new_schema);
            e.layout_mode = new_layout;
            e.root_page_id = new_root;
            e.pk_index_root_page = new_pk_map;
            e.next_row_id = next_row_id;
            e.next_auto_inc = next_auto_inc;
        }
        if let Some((old_col_name, new_col_name)) = renamed_col {
            for (child_key, e) in entries_mut.iter_mut() {
                let (child_db, _) = split_storage_table_key(child_key, &eff_default);
                for fk in &mut Arc::make_mut(&mut Arc::make_mut(e).schema).foreign_keys {
                    let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
                    if parent_db.eq_ignore_ascii_case(&target_db) && fk.ref_table == target_disp {
                        for rc in &mut fk.ref_columns {
                            if rc.eq_ignore_ascii_case(old_col_name) {
                                *rc = new_col_name.to_owned();
                            }
                        }
                    }
                }
            }
        }
        Arc::make_mut(&mut overlay.staged_table_stats).remove(table_name);
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(affected)
    }

    /// Atomically applies a sequence of `(old_key, new_key)` table/view renames inside `overlay`
    /// (supporting swaps like `a -> tmp, b -> a, tmp -> b` and cross-database moves), updating
    /// referencing FKs and qualified `CHECK` constraints at each step.
    pub fn rename_tables_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        renames: &[(String, String)],
    ) -> Result<(), StorageError> {
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let entries_mut = Arc::make_mut(&mut overlay.staged_entries);
        let views_mut = Arc::make_mut(&mut overlay.staged_views);
        for (old_key, new_key) in renames {
            let (old_db_ref, old_disp_ref) = split_storage_table_key(old_key, &eff_default);
            let old_db = old_db_ref.to_owned();
            let old_display = old_disp_ref.to_owned();
            let (new_db_ref, new_disp_ref) = split_storage_table_key(new_key, &eff_default);
            let new_db = new_db_ref.to_owned();
            let new_display = new_disp_ref.to_owned();
            if let Some(mut entry) = entries_mut.remove(old_key) {
                crate::exec::rename_table(
                    Arc::make_mut(&mut Arc::make_mut(&mut entry).schema),
                    &new_display,
                );
                if !old_db.eq_ignore_ascii_case(&new_db) {
                    if table_has_triggers_in_map(
                        &overlay.staged_triggers,
                        &old_db,
                        &eff_default,
                        &old_display,
                    ) {
                        return Err(StorageError::CorruptPage {
                            page_id: 0,
                            reason: "Trigger in wrong schema".to_owned(),
                        });
                    }
                    for fk in &mut Arc::make_mut(&mut Arc::make_mut(&mut entry).schema).foreign_keys
                    {
                        let parent_db = fk.ref_db.as_deref().unwrap_or(&old_db);
                        if parent_db.eq_ignore_ascii_case(&old_db) && fk.ref_table == old_display {
                            fk.ref_db = None;
                            fk.ref_table = new_display.clone();
                        } else if parent_db.eq_ignore_ascii_case(&new_db) {
                            fk.ref_db = None;
                        } else {
                            fk.ref_db = Some(parent_db.to_owned());
                        }
                    }
                } else if table_has_triggers_in_map(
                    &overlay.staged_triggers,
                    &old_db,
                    &eff_default,
                    &old_display,
                ) {
                    rename_table_triggers_in_map(
                        Arc::make_mut(&mut overlay.staged_triggers),
                        &old_db,
                        &eff_default,
                        &old_display,
                        &new_display,
                    );
                }
                entries_mut.insert(new_key.clone(), entry);
                for (child_key, e) in entries_mut.iter_mut() {
                    if child_key == new_key && !old_db.eq_ignore_ascii_case(&new_db) {
                        continue;
                    }
                    let (child_db, _) = split_storage_table_key(child_key, &eff_default);
                    for fk in &mut Arc::make_mut(&mut Arc::make_mut(e).schema).foreign_keys {
                        let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
                        if parent_db.eq_ignore_ascii_case(&old_db) && fk.ref_table == old_display {
                            fk.ref_table = new_display.clone();
                            fk.ref_db = if new_db.eq_ignore_ascii_case(child_db) {
                                None
                            } else {
                                Some(new_db.clone())
                            };
                        }
                    }
                }
            } else if let Some(mut view) = views_mut.remove(old_key) {
                view.name = new_display;
                views_mut.insert(new_key.clone(), view);
            } else {
                return Err(StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing catalog object '{old_key}' during RENAME TABLE"),
                });
            }
        }
        let stats_mut = Arc::make_mut(&mut overlay.staged_table_stats);
        for (old_key, new_key) in renames {
            stats_mut.remove(old_key);
            stats_mut.remove(new_key);
        }
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Creates or replaces a SQL `VIEW` definition in the effective default DB inside `overlay`.
    pub fn create_or_replace_view_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        view: ViewDef,
    ) -> Result<(), StorageError> {
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        self.create_or_replace_view_in_db_in_tx(overlay, &eff_default, view)
    }

    /// Creates or replaces a SQL `VIEW` definition in `canonical_db` inside `overlay`.
    pub fn create_or_replace_view_in_db_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        db: &str,
        view: ViewDef,
    ) -> Result<(), StorageError> {
        let canonical_db = resolve_database_in_set(&overlay.staged_databases, db)
            .unwrap_or(db)
            .to_owned();
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let storage_key = encode_storage_table_key(&canonical_db, &view.name, &eff_default);
        let views_mut = Arc::make_mut(&mut overlay.staged_views);
        if let Some(existing_key) =
            resolve_table_key_in_map(views_mut, &canonical_db, &view.name, &eff_default)
                .map(str::to_owned)
        {
            views_mut.remove(&existing_key);
        }
        views_mut.insert(storage_key, view);
        overlay.staged_databases_explicit = true;
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Drops a SQL `VIEW` definition in the effective default DB inside `overlay`.
    pub fn drop_view_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        view_name: &str,
    ) -> Result<(), StorageError> {
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        self.drop_view_in_db_in_tx(overlay, &eff_default, view_name)
    }

    /// Drops a SQL `VIEW` definition in `canonical_db` inside `overlay`.
    pub fn drop_view_in_db_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        db: &str,
        view_name: &str,
    ) -> Result<(), StorageError> {
        let canonical_db = resolve_database_in_set(&overlay.staged_databases, db)
            .unwrap_or(db)
            .to_owned();
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let views_mut = Arc::make_mut(&mut overlay.staged_views);
        if let Some(existing_key) =
            resolve_table_key_in_map(views_mut, &canonical_db, view_name, &eff_default)
                .map(str::to_owned)
        {
            views_mut.remove(&existing_key);
        }
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    /// Creates a SQL `TRIGGER` definition in `db` inside `overlay`.
    pub fn create_trigger_in_db_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        db: &str,
        trig: TriggerDef,
        order: Option<(bool, &str)>,
        if_not_exists: bool,
        span: Option<Span>,
    ) -> Result<bool, SqlError> {
        let canonical_db = resolve_database_in_set(&overlay.staged_databases, db)
            .unwrap_or(db)
            .to_owned();
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let inserted = insert_trigger_in_map(
            Arc::make_mut(&mut overlay.staged_triggers),
            &canonical_db,
            &eff_default,
            trig,
            order,
            if_not_exists,
            span,
        )?;
        if inserted {
            overlay.staged_databases_explicit = true;
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(overlay)
                .map_err(SqlError::from)?;
        }
        Ok(inserted)
    }

    /// Drops a SQL `TRIGGER` definition in `db` inside `overlay`, densely renumbering siblings.
    pub fn drop_trigger_in_db_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        db: &str,
        name: &str,
    ) -> Result<Option<TriggerDef>, StorageError> {
        let canonical_db = resolve_database_in_set(&overlay.staged_databases, db)
            .unwrap_or(db)
            .to_owned();
        let eff_default = overlay
            .staged_default_db
            .as_deref()
            .unwrap_or(DEFAULT_DATABASE)
            .to_owned();
        let removed = drop_trigger_in_map(
            Arc::make_mut(&mut overlay.staged_triggers),
            &canonical_db,
            &eff_default,
            name,
        );
        if removed.is_some() {
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(overlay)?;
        }
        Ok(removed)
    }

    /// Inserts pre-validated rows exclusively inside `overlay`, atomically updating the primary
    /// B+ tree, optional `pk_index_root_page` (for RowId wide-PK tables), and all secondary indexes.
    pub fn insert_rows_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        rows: Vec<(Option<Vec<u8>>, Vec<Value>)>,
    ) -> Result<(), StorageError> {
        let entries_arc = Arc::clone(&overlay.staged_entries);
        let entry = entries_arc
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;

        let mut root = entry.root_page_id;
        let mut pk_map_root = entry.pk_index_root_page;
        let mut next_row_id = entry.next_row_id;
        let mut next_auto_inc = entry.next_auto_inc;
        let ai_col = entry.schema.columns.iter().position(|c| c.auto_increment);
        let mut idx_roots: Vec<u32> = entry
            .schema
            .indexes
            .iter()
            .map(|i| i.root_page_id)
            .collect();
        let old_idx_roots = idx_roots.clone();
        let mut idx_inserts: Vec<Vec<Vec<u8>>> = vec![Vec::new(); idx_roots.len()];

        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let (mut leaf_hint, mut pk_map_hint) = (None, None);
            for (maybe_pk, row) in rows {
                if let Some(ai_idx) = ai_col
                    && let Some(v) = row[ai_idx].as_u64()
                    && v >= 1
                {
                    next_auto_inc = next_auto_inc.max(v.saturating_add(1));
                }
                let (primary_key, allocated_row_id) = match entry.layout_mode {
                    TableLayoutMode::Clustered => {
                        let pk = maybe_pk.ok_or_else(|| StorageError::CorruptPage {
                            page_id: 0,
                            reason: "missing primary key for clustered table insert".to_owned(),
                        })?;
                        (pk, None)
                    }
                    TableLayoutMode::RowId => {
                        let slot = next_row_id;
                        next_row_id = next_row_id.checked_add(1).ok_or_else(|| {
                            StorageError::CorruptPage {
                                page_id: 0,
                                reason: "table RowID counter overflow".to_owned(),
                            }
                        })?;
                        let rid = pack_row_id(1, slot);
                        let rid_bytes = encode_u64_key(rid).to_vec();
                        if pk_map_root != INVALID_PAGE_ID {
                            let raw_pk = maybe_pk.ok_or_else(|| StorageError::CorruptPage {
                                page_id: 0,
                                reason: "missing primary key for RowId wide-PK insert".to_owned(),
                            })?;
                            let (new_pk_root, existed) = BTree::insert_with_leaf_hint(
                                &mut op,
                                pk_map_root,
                                &raw_pk,
                                &rid_bytes,
                                false,
                                &mut pk_map_hint,
                            )?;
                            if existed {
                                return Err(StorageError::CorruptPage {
                                    page_id: new_pk_root,
                                    reason: "unexpected duplicate PK in PK map during insert"
                                        .to_owned(),
                                });
                            }
                            pk_map_root = new_pk_root;
                        }
                        (rid_bytes, Some(rid))
                    }
                };

                let encoded = encode_session_row(&entry.schema, &row)?;
                let (new_root, existed) = BTree::insert_with_leaf_hint(
                    &mut op,
                    root,
                    &primary_key,
                    &encoded,
                    false,
                    &mut leaf_hint,
                )?;
                if existed {
                    return Err(StorageError::CorruptPage {
                        page_id: new_root,
                        reason: "unexpected duplicate key during pre-validated insert".to_owned(),
                    });
                }
                root = new_root;

                for (i, idx_def) in entry.schema.indexes.iter().enumerate() {
                    if idx_def.is_fulltext() {
                        let mut ft = PersistentFtKv {
                            pager: &mut op,
                            root: idx_roots[i],
                        };
                        fulltext::insert_doc(
                            &mut ft,
                            idx_def,
                            fulltext::word_collation(&entry.schema, idx_def),
                            &primary_key,
                            &row,
                        )?;
                        idx_roots[i] = ft.root;
                        continue;
                    }
                    let (sec_key, _, _) = build_secondary_index_key_for_def(
                        entry.layout_mode,
                        &entry.schema,
                        idx_def,
                        &row,
                        allocated_row_id,
                    )?;
                    idx_inserts[i].push(sec_key);
                }
            }
            for (root, keys) in idx_roots.iter_mut().zip(idx_inserts) {
                insert_index_keys(&mut op, root, keys)?;
            }
        }

        let indexes_moved = idx_roots != old_idx_roots;
        let catalog_changed = root != entry.root_page_id
            || pk_map_root != entry.pk_index_root_page
            || next_row_id != entry.next_row_id
            || next_auto_inc != entry.next_auto_inc
            || indexes_moved;
        let old_entries = entries_arc;
        if catalog_changed {
            if let Some(e) = Arc::make_mut(&mut overlay.staged_entries)
                .get_mut(table_name)
                .map(Arc::make_mut)
            {
                e.root_page_id = root;
                e.pk_index_root_page = pk_map_root;
                e.next_row_id = next_row_id;
                e.next_auto_inc = next_auto_inc;
                for (idx, new_r) in Arc::make_mut(&mut e.schema)
                    .indexes
                    .iter_mut()
                    .zip(idx_roots)
                {
                    idx.root_page_id = new_r;
                }
            }
            overlay.catalog_dirty = true;
            if indexes_moved || !self.patch_catalog(overlay, &old_entries, table_name)? {
                self.persist_catalog_in_tx(overlay)?;
            }
        }
        Ok(())
    }

    /// Applies pre-validated updates atomically across primary tree, PK map (E05 stable RowID!),
    /// and ONLY affected secondary indexes inside `overlay`.
    pub fn apply_row_updates_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        updates: impl AsRef<[RowUpdateOp]>,
    ) -> Result<(), StorageError> {
        let updates = updates.as_ref();
        let entries_arc = Arc::clone(&overlay.staged_entries);
        let entry = entries_arc
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;
        let schema = &entry.schema;

        let mut root = entry.root_page_id;
        let mut pk_map_root = entry.pk_index_root_page;
        let mut next_auto_inc = entry.next_auto_inc;
        let ai_col = schema.columns.iter().position(|c| c.auto_increment);
        let mut idx_roots: Vec<u32> = schema.indexes.iter().map(|i| i.root_page_id).collect();
        let old_idx_roots = idx_roots.clone();

        let mut idx_deletes: Vec<Vec<Vec<u8>>> = vec![Vec::new(); schema.indexes.len()];
        let mut idx_inserts: Vec<Vec<Vec<u8>>> = vec![Vec::new(); schema.indexes.len()];
        // Updates of indexed text, with the new primary key.
        let mut ft_changes: Vec<Vec<(&RowUpdateOp, Vec<u8>)>> =
            vec![Vec::new(); schema.indexes.len()];
        let mut primary_deletes: Vec<&[u8]> = Vec::new();
        let mut primary_upserts: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(updates.len());
        let mut pk_map_deletes: Vec<Vec<u8>> = Vec::new();
        let mut pk_map_inserts: Vec<(Vec<u8>, &[u8])> = Vec::new();

        for u in updates.iter().filter(|u| u.changed) {
            if let Some(ai_idx) = ai_col
                && let Some(v) = u.new_row[ai_idx].as_u64()
                && v >= 1
            {
                next_auto_inc = next_auto_inc.max(v.saturating_add(1));
            }
            let row_id = if entry.layout_mode == TableLayoutMode::RowId {
                Some(decode_u64_key(&u.old_primary_key)?)
            } else {
                None
            };
            let new_primary_key = match entry.layout_mode {
                TableLayoutMode::Clustered => {
                    encode_raw_pk(schema, &u.new_row)?.ok_or_else(|| StorageError::CorruptPage {
                        page_id: 0,
                        reason: "clustered table missing PK during update".to_owned(),
                    })?
                }
                TableLayoutMode::RowId => u.old_primary_key.clone(),
            };
            for (i, idx_def) in schema.indexes.iter().enumerate() {
                if idx_def.is_fulltext() {
                    if u.old_primary_key != new_primary_key
                        || !fulltext::fulltext_cols_equal(idx_def, &u.old_row, &u.new_row)
                    {
                        ft_changes[i].push((u, new_primary_key.clone()));
                    }
                    continue;
                }
                if update_keeps_index_entry(
                    entry.layout_mode,
                    schema,
                    idx_def,
                    &u.old_row,
                    &u.new_row,
                ) {
                    continue;
                }
                let key_of = |row: &[Value]| {
                    build_secondary_index_key_for_def(
                        entry.layout_mode,
                        schema,
                        idx_def,
                        row,
                        row_id,
                    )
                    .map(|(key, _, _)| key)
                };
                let (old_sk, new_sk) = (key_of(&u.old_row)?, key_of(&u.new_row)?);
                if old_sk != new_sk {
                    idx_deletes[i].push(old_sk);
                    idx_inserts[i].push(new_sk);
                }
            }
            if entry.layout_mode == TableLayoutMode::Clustered {
                if new_primary_key != u.old_primary_key {
                    primary_deletes.push(&u.old_primary_key);
                }
            } else if pk_map_root != INVALID_PAGE_ID {
                // E05 stable RowID: the row stays where it is, and the PK map only changes with
                // the primary key.
                let old_pk = encode_raw_pk(schema, &u.old_row)?.expect("wide PK");
                let new_pk = encode_raw_pk(schema, &u.new_row)?.expect("wide PK");
                if old_pk != new_pk {
                    pk_map_deletes.push(old_pk);
                    pk_map_inserts.push((new_pk, &u.old_primary_key));
                }
            }
            primary_upserts.push((new_primary_key, encode_session_row(schema, &u.new_row)?));
        }

        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let mut leaf_hint = None;
            for old_k in primary_deletes {
                (root, _) = BTree::delete_with_leaf_hint(&mut op, root, old_k, &mut leaf_hint)?;
            }
            for (k, encoded) in &primary_upserts {
                (root, _) =
                    BTree::insert_with_leaf_hint(&mut op, root, k, encoded, true, &mut leaf_hint)?;
            }
            for old_pk in &pk_map_deletes {
                (pk_map_root, _) = BTree::delete(&mut op, pk_map_root, old_pk)?;
            }
            for (new_pk, rid_bytes) in &pk_map_inserts {
                (pk_map_root, _) = BTree::insert(&mut op, pk_map_root, new_pk, rid_bytes, false)?;
            }
            for (i, idx_def) in schema.indexes.iter().enumerate() {
                if idx_def.is_fulltext() {
                    if ft_changes[i].is_empty() {
                        continue;
                    }
                    let mut ft = PersistentFtKv {
                        pager: &mut op,
                        root: idx_roots[i],
                    };
                    let collation = fulltext::word_collation(schema, idx_def);
                    for (u, _) in &ft_changes[i] {
                        let old_loc = &u.old_primary_key;
                        fulltext::delete_doc(&mut ft, idx_def, collation, old_loc, &u.old_row)?;
                    }
                    for (u, new_loc) in &ft_changes[i] {
                        fulltext::insert_doc(&mut ft, idx_def, collation, new_loc, &u.new_row)?;
                    }
                    idx_roots[i] = ft.root;
                    continue;
                }
                let old_keys = std::mem::take(&mut idx_deletes[i]);
                delete_index_keys(&mut op, &mut idx_roots[i], old_keys)?;
                let new_keys = std::mem::take(&mut idx_inserts[i]);
                insert_index_keys(&mut op, &mut idx_roots[i], new_keys)?;
            }
        }

        let catalog_changed = root != entry.root_page_id
            || pk_map_root != entry.pk_index_root_page
            || next_auto_inc != entry.next_auto_inc
            || idx_roots != old_idx_roots;
        drop(entries_arc);
        if catalog_changed {
            if let Some(e) = Arc::make_mut(&mut overlay.staged_entries)
                .get_mut(table_name)
                .map(Arc::make_mut)
            {
                e.root_page_id = root;
                e.pk_index_root_page = pk_map_root;
                e.next_auto_inc = next_auto_inc;
                for (idx, new_r) in Arc::make_mut(&mut e.schema)
                    .indexes
                    .iter_mut()
                    .zip(idx_roots)
                {
                    idx.root_page_id = new_r;
                }
            }
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(overlay)?;
        }
        Ok(())
    }

    /// Deletes matched `(primary_tree_key, old_row)` entries from primary tree, PK map, and all
    /// secondary indexes inside `overlay`.
    pub fn delete_rows_in_tx(
        &mut self,
        overlay: &mut TxOverlay,
        table_name: &str,
        rows: &[(Vec<u8>, Vec<Value>)],
    ) -> Result<(), StorageError> {
        if rows.is_empty() {
            return Ok(());
        }
        let entries_arc = Arc::clone(&overlay.staged_entries);
        let entry = entries_arc
            .get(table_name)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("missing catalog entry for table '{table_name}'"),
            })?;

        let mut root = entry.root_page_id;
        let mut pk_map_root = entry.pk_index_root_page;
        let mut idx_roots: Vec<u32> = entry
            .schema
            .indexes
            .iter()
            .map(|i| i.root_page_id)
            .collect();
        let old_idx_roots = idx_roots.clone();
        let mut idx_deletes: Vec<Vec<Vec<u8>>> = vec![Vec::new(); idx_roots.len()];

        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let (mut leaf_hint, mut pk_map_hint) = (None, None);
            for (primary_key, old_row) in rows {
                let row_id = if entry.layout_mode == TableLayoutMode::RowId {
                    Some(decode_u64_key(primary_key)?)
                } else {
                    None
                };
                for (i, idx_def) in entry.schema.indexes.iter().enumerate() {
                    if idx_def.is_fulltext() {
                        let mut ft = PersistentFtKv {
                            pager: &mut op,
                            root: idx_roots[i],
                        };
                        fulltext::delete_doc(
                            &mut ft,
                            idx_def,
                            fulltext::word_collation(&entry.schema, idx_def),
                            primary_key,
                            old_row,
                        )?;
                        idx_roots[i] = ft.root;
                        continue;
                    }
                    let (old_sk, _, _) = build_secondary_index_key_for_def(
                        entry.layout_mode,
                        &entry.schema,
                        idx_def,
                        old_row,
                        row_id,
                    )?;
                    idx_deletes[i].push(old_sk);
                }
                if pk_map_root != INVALID_PAGE_ID
                    && let Some(old_pk) = encode_raw_pk(&entry.schema, old_row)?
                {
                    (pk_map_root, _) = BTree::delete_with_leaf_hint(
                        &mut op,
                        pk_map_root,
                        &old_pk,
                        &mut pk_map_hint,
                    )?;
                }
                (root, _) =
                    BTree::delete_with_leaf_hint(&mut op, root, primary_key, &mut leaf_hint)?;
            }
            for (root, keys) in idx_roots.iter_mut().zip(idx_deletes) {
                delete_index_keys(&mut op, root, keys)?;
            }
        }

        let catalog_changed = root != entry.root_page_id
            || pk_map_root != entry.pk_index_root_page
            || idx_roots != old_idx_roots;
        drop(entries_arc);
        if catalog_changed {
            if let Some(e) = Arc::make_mut(&mut overlay.staged_entries)
                .get_mut(table_name)
                .map(Arc::make_mut)
            {
                e.root_page_id = root;
                e.pk_index_root_page = pk_map_root;
                for (idx, new_r) in Arc::make_mut(&mut e.schema)
                    .indexes
                    .iter_mut()
                    .zip(idx_roots)
                {
                    idx.root_page_id = new_r;
                }
            }
            overlay.catalog_dirty = true;
            self.persist_catalog_in_tx(overlay)?;
        }
        Ok(())
    }

    /// Drops every table inside `overlay` in O(1) dirty pages by clearing catalog entries and
    /// durably enqueueing all primary, PK-map, and secondary-index B+ tree roots for crash-safe
    /// bounded batch reclamation.
    pub fn clear_all_tables_in_tx(&mut self, overlay: &mut TxOverlay) -> Result<(), StorageError> {
        let is_default_clean = is_empty_default_catalog_state(
            overlay.staged_entries.is_empty(),
            overlay.staged_views.is_empty(),
            overlay.staged_triggers.is_empty(),
            overlay.staged_pending_drops.is_empty(),
            overlay.staged_default_db.as_deref(),
            &overlay.staged_databases,
            overlay.staged_database_collations.is_empty(),
            overlay.staged_table_stats.is_empty(),
        );
        if is_default_clean {
            return Ok(());
        }
        for entry in overlay.staged_entries.values() {
            Self::push_table_roots(&mut overlay.staged_pending_drops, entry);
        }
        Arc::make_mut(&mut overlay.staged_entries).clear();
        Arc::make_mut(&mut overlay.staged_views).clear();
        Arc::make_mut(&mut overlay.staged_triggers).clear();
        let dbs = Arc::make_mut(&mut overlay.staged_databases);
        dbs.clear();
        dbs.insert(DEFAULT_DATABASE.to_owned());
        Arc::make_mut(&mut overlay.staged_database_collations).clear();
        Arc::make_mut(&mut overlay.staged_table_stats).clear();
        overlay.staged_default_db = None;
        overlay.staged_databases_explicit = false;
        overlay.catalog_dirty = true;
        self.persist_catalog_in_tx(overlay)?;
        Ok(())
    }

    fn persist_catalog_in_tx(&mut self, overlay: &mut TxOverlay) -> Result<(), StorageError> {
        let old_head = overlay.staged_superblock.catalog_root_page;
        let mut old_pages = if old_head == INVALID_PAGE_ID {
            Vec::new()
        } else {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            let (_, pids) = read_catalog_pages(&mut op, old_head)?;
            pids
        };

        let surplus;
        let new_head = if is_empty_default_catalog_state(
            overlay.staged_entries.is_empty(),
            overlay.staged_views.is_empty(),
            overlay.staged_triggers.is_empty(),
            overlay.staged_pending_drops.is_empty(),
            overlay.staged_default_db.as_deref(),
            &overlay.staged_databases,
            overlay.staged_database_collations.is_empty(),
            overlay.staged_table_stats.is_empty(),
        ) {
            surplus = old_pages;
            INVALID_PAGE_ID
        } else {
            let mut places = FastMap::default();
            let payload = encode_catalog_with_revision(
                &overlay.staged_entries,
                &overlay.staged_pending_drops,
                &overlay.staged_views,
                &overlay.staged_triggers,
                overlay.staged_default_db.as_deref(),
                &overlay.staged_databases,
                &overlay.staged_database_collations,
                overlay.staged_databases_explicit,
                &overlay.staged_table_stats,
                self.key_revisions,
                &mut places,
            )?;
            self.encoded_catalog = Some(EncodedCatalog::new(overlay, self.key_revisions, places));
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            // Pages that stay as they are cost neither log nor a new place in the file.
            let kept = old_pages
                .len()
                .min(payload.len().div_ceil(CATALOG_PAGE_CAPACITY));
            surplus = old_pages.split_off(kept);
            write_catalog_pages(&mut op, &payload, old_pages)?
        };

        if new_head != old_head {
            overlay.staged_superblock.catalog_root_page = new_head;
            overlay.superblock_dirty = true;
        }
        overlay.has_writes = true;

        {
            let mut op = OverlayPager::new(&mut self.pager, &self.staged_pages, overlay);
            for old_pid in surplus {
                op.free_page(old_pid)?;
            }
        }
        Ok(())
    }

    /// Stages `overlay` into the WAL group-commit queue and in-flight staged overlay WITHOUT
    /// touching `Pager::cache` or doing disk I/O!
    ///
    /// Caller should release `StoreState` lock (L2) and `WriteGate` (L1) immediately after this
    /// returns `Ok(Some(ticket))`, then wait on `WalCoordinator::wait_or_lead`.
    pub fn stage_commit(
        &mut self,
        mut overlay: TxOverlay,
    ) -> Result<Option<StagedCommitTicket>, StorageError> {
        if overlay.is_clean() {
            return Ok(None);
        }
        self.check_halted()?;
        if overlay.base_epoch != self.staged_epoch {
            return Err(StorageError::DiskFull(
                "transaction aborted because an earlier staged WAL batch failed".to_owned(),
            ));
        }

        let superblock_to_log = if overlay.superblock_dirty {
            overlay.staged_superblock.generation =
                overlay.staged_superblock.generation.saturating_add(1);
            Some(overlay.staged_superblock)
        } else if self.needs_page0_in_wal {
            Some(overlay.staged_superblock)
        } else {
            None
        };

        let dirty_pages: Vec<(u32, PageRef)> = overlay.dirty_pages.into_iter().collect();

        // Warm any evicted previously-FPI-logged pages back into `Pager::cache` so we can borrow
        // their exact prior WAL-stamped image zero-copy for compact `PageDelta` encoding.
        if dirty_pages.len() <= self.pager.max_cached_pages() {
            for &(pid, _) in &dirty_pages {
                if self.fpi_logged_pages.contains(&pid)
                    && !self.staged_pages.contains_key(&pid)
                    && self.pager.peek_cached_page(pid).is_none()
                {
                    let _ = self.pager.read_page(pid);
                }
            }
        }

        let staged_pages = &self.staged_pages;
        let pager = &self.pager;
        let fpi_logged = &self.fpi_logged_pages;
        let prev_page0: Option<&[u8; PAGE_SIZE]> = None;
        let enq = self
            .wal
            .enqueue_commit(dirty_pages, superblock_to_log, prev_page0, |pid| {
                if !fpi_logged.contains(&pid) {
                    return None;
                }
                if let Some(p) = staged_pages.get(&pid) {
                    return Some(p.as_ref());
                }
                pager.peek_cached_page(pid)
            })?;
        if let Some(p0) = enq.logged_page0 {
            self.needs_page0_in_wal = false;
            self.fpi_logged_pages.insert(0);
            self.last_wal_page0 = Some(p0);
        }

        for (pid, img) in &enq.stamped_pages {
            self.fpi_logged_pages.insert(*pid);
            self.staged_pages.insert(*pid, Arc::clone(img));
        }
        self.staged_commits += 1;
        self.staged.push_back(StagedTx {
            commit_lsn: enq.commit_lsn,
            dirty_pages: enq.stamped_pages,
            superblock: overlay
                .superblock_dirty
                .then_some(overlay.staged_superblock),
            entries: overlay.catalog_dirty.then_some(overlay.staged_entries),
            views: overlay.catalog_dirty.then_some(overlay.staged_views),
            triggers: overlay.catalog_dirty.then_some(overlay.staged_triggers),
            databases: overlay.catalog_dirty.then_some(overlay.staged_databases),
            database_collations: overlay
                .catalog_dirty
                .then_some(overlay.staged_database_collations),
            table_stats: overlay.catalog_dirty.then_some(overlay.staged_table_stats),
            default_db: overlay.catalog_dirty.then_some(overlay.staged_default_db),
            databases_explicit: overlay
                .catalog_dirty
                .then_some(overlay.staged_databases_explicit),
            pending_drop_roots: overlay
                .catalog_dirty
                .then_some(overlay.staged_pending_drops),
        });

        Ok(Some(enq.ticket))
    }

    /// Applies the post-WAL-I/O publish/abort/halt transition under `StoreState` (L2).
    /// Returns `Ok(true)` if `Pager::cache` dirty pressure exceeds 75% (checkpoint hint).
    pub fn apply_wal_action(&mut self, action: WalPublishAction) -> Result<bool, StorageError> {
        match action {
            WalPublishAction::Publish { commit_lsns, .. } => {
                for expected_lsn in commit_lsns {
                    let Some(tx) = self.staged.pop_front() else {
                        return Err(StorageError::CorruptWal(format!(
                            "missing staged transaction for commit_lsn {expected_lsn}"
                        )));
                    };
                    if tx.commit_lsn != expected_lsn {
                        return Err(StorageError::CorruptWal(format!(
                            "staged commit_lsn {} != published commit_lsn {expected_lsn}",
                            tx.commit_lsn
                        )));
                    }
                    self.pager
                        .apply_committed_batch(tx.dirty_pages, tx.superblock)?;
                    // Reclaim batches change `pending_drop_roots` but no table.
                    let tables_changed = tx
                        .entries
                        .as_ref()
                        .is_some_and(|new| !Arc::ptr_eq(new, &self.entries));
                    if let Some(new_entries) = tx.entries {
                        self.entries = new_entries;
                    }
                    if let Some(new_views) = tx.views {
                        self.views = new_views;
                    }
                    if let Some(new_triggers) = tx.triggers {
                        self.triggers = new_triggers;
                    }
                    if let Some(new_dbs) = tx.databases {
                        self.databases = new_dbs;
                    }
                    if let Some(new_colls) = tx.database_collations {
                        self.database_collations = new_colls;
                    }
                    if let Some(new_stats) = tx.table_stats {
                        self.table_stats = new_stats;
                    }
                    if let Some(new_default_db) = tx.default_db {
                        self.default_db = new_default_db;
                    }
                    if let Some(explicit) = tx.databases_explicit {
                        self.databases_explicit = explicit;
                    }
                    if let Some(new_pending) = tx.pending_drop_roots {
                        self.pending_drop_roots = new_pending;
                        if tables_changed {
                            self.pending_drops_epoch = self.pager.epoch();
                        }
                    }
                }
                if self.staged.is_empty() {
                    self.staged_pages.clear();
                } else {
                    self.staged_pages.clear();
                    for tx in &self.staged {
                        for (pid, img) in &tx.dirty_pages {
                            self.staged_pages.insert(*pid, Arc::clone(img));
                        }
                    }
                }
                Ok(self.pager.dirty_page_count() * 4 >= self.pager.max_cached_pages() * 3)
            }
            WalPublishAction::AbortDiskFull { ticket_ids, reason } => {
                self.staged.clear();
                self.staged_pages.clear();
                // Conservatively clear first-touch FPI tracking so any page whose FPI was in an
                // aborted staged commit emits a fresh full-page image on its next write.
                self.fpi_logged_pages.clear();
                self.last_wal_page0 = None;
                self.staged_epoch = self.staged_epoch.wrapping_add(1);
                if self.wal.wal_len() <= WAL_HEADER_SIZE as u64 {
                    self.needs_page0_in_wal = true;
                }
                // L2 -> L3 atomic reset of GroupState!
                self.wal.complete_disk_full_abort(ticket_ids, reason);
                Ok(false)
            }
            WalPublishAction::FinishCheckpoint => {
                self.finish_unfinished_checkpoint()?;
                Ok(false)
            }
            WalPublishAction::Halt { ticket_ids, reason } => {
                self.mark_halted(reason.clone());
                self.staged.clear();
                self.staged_pages.clear();
                self.fpi_logged_pages.clear();
                self.last_wal_page0 = None;
                self.staged_epoch = self.staged_epoch.wrapping_add(1);
                // L2 -> L3 atomic halt of GroupState!
                self.wal.complete_halt(ticket_ids, reason);
                Ok(false)
            }
        }
    }

    /// Commits `overlay` durably via WAL on a single-owner `&mut PersistentStore`.
    pub fn commit_overlay_owned(&mut self, overlay: TxOverlay) -> Result<(), StorageError> {
        let Some(ticket) = self.stage_commit(overlay)? else {
            return Ok(());
        };
        let wal = Arc::clone(&self.wal);
        let res = wal.wait_or_lead(ticket, |action| self.apply_wal_action(action))?;
        if res.needs_checkpoint {
            // The triggering transaction is already durably synced in WAL and visible in Pager.
            // If the automatic post-commit checkpoint fails, `checkpoint()` records the halt in
            // both `PersistentStore` and `WalCoordinator` so subsequent writes fail closed while
            // this already-committed write still reports `Ok(())`.
            let _ = self.checkpoint();
        }
        Ok(())
    }

    /// Flushes committed dirty pages + Superblock to `rustsql.db` (`PageStore::sync_all()` ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â Sync #1).
    /// Returns `Ok(true)` if a checkpoint occurred and the caller should record the WAL `Checkpoint`
    /// frame + recycle WAL (Sync #2), or `Ok(false)` if the store was already clean.
    pub(crate) fn is_standby(&self) -> bool {
        self.standby_mode
    }

    pub fn checkpoint_flush_only(&mut self, checkpoint_lsn: u64) -> Result<bool, StorageError> {
        self.check_halted()?;
        if self.standby_mode {
            // Only the primary may advance our checkpoint and WAL generation.
            self.pager.flush_dirty_data_pages_only()?;
            return Ok(false);
        }
        let needs_work =
            self.pager.has_dirty_pages() || self.wal.wal_len() > WAL_HEADER_SIZE as u64;
        if !needs_work {
            return Ok(false);
        }
        self.pager.checkpoint_flush(checkpoint_lsn)?;
        Ok(true)
    }

    /// Starts writing the dirty pages ahead of a checkpoint, while commits go on. `None` when
    /// there is too little to write or it has to be done under the lock.
    pub(crate) fn start_early_flush(&mut self) -> Result<Option<PageFlush>, StorageError> {
        const WORTH_IT: usize = 64;
        self.check_halted()?;
        if self.standby_mode || self.pager.dirty_page_count() < WORTH_IT {
            return Ok(None);
        }
        self.pager.start_flush(None)
    }

    /// [`Self::checkpoint_flush_only`] in steps: the pages it returns are to be written without the
    /// lock on this store and then given to [`Self::finish_flush`]. No commit may be staged or
    /// published before that.
    pub(crate) fn start_checkpoint_flush(
        &mut self,
        checkpoint_lsn: u64,
    ) -> Result<CheckpointFlush, StorageError> {
        self.check_halted()?;
        if !self.standby_mode {
            let needs_work =
                self.pager.has_dirty_pages() || self.wal.wal_len() > WAL_HEADER_SIZE as u64;
            if !needs_work {
                return Ok(CheckpointFlush::Clean);
            }
            if let Some(flush) = self.pager.start_flush(Some(checkpoint_lsn))? {
                return Ok(CheckpointFlush::Write(flush));
            }
        }
        Ok(match self.checkpoint_flush_only(checkpoint_lsn)? {
            true => CheckpointFlush::Written,
            false => CheckpointFlush::Clean,
        })
    }

    /// Starts moving `checkpoint_lsn` on Page 0 ahead, as [`Self::checkpoint_flush_replicated`].
    pub(crate) fn start_page0_flush(
        &mut self,
        checkpoint_lsn: u64,
        log_generation: u64,
    ) -> Result<CheckpointFlush, StorageError> {
        self.check_halted()?;
        self.pager.superblock_mut().log_generation = log_generation;
        if let Some(flush) = self.pager.start_flush(Some(checkpoint_lsn))? {
            return Ok(CheckpointFlush::Write(flush));
        }
        self.pager.checkpoint_flush(checkpoint_lsn)?;
        Ok(CheckpointFlush::Written)
    }

    pub(crate) fn finish_flush(&mut self, flush: &PageFlush) {
        self.pager.finish_flush(flush);
    }

    /// See [`Pager::cancel_flush`].
    pub(crate) fn cancel_flush(&mut self, flush: &PageFlush) {
        self.pager.cancel_flush(flush);
    }

    /// Marks that the next commit in the newly recycled WAL generation should include Page 0
    /// and emit fresh first-touch `FpiPage` frames for every modified page.
    pub fn mark_wal_recycled(&mut self) {
        self.needs_page0_in_wal = true;
        self.fpi_logged_pages.clear();
        self.last_wal_page0 = None;
    }

    /// Block R3: returns a copy of a base 8 KiB page for reconstructing a replicated `PageDelta`.
    /// For `page_id == 0`, returns the exact last primary-emitted Page 0 image (`last_wal_page0`)
    /// so `PageDelta(0)` matches bit-for-bit across mid-generation commits and standby restarts.
    pub fn read_page_raw_for_replica(
        &mut self,
        page_id: u32,
    ) -> Result<Box<[u8; PAGE_SIZE]>, StorageError> {
        if page_id == 0 {
            if let Some(ref p0) = self.last_wal_page0 {
                return Ok(p0.clone());
            }
            let sb = *self.pager.superblock();
            return Ok(Box::new(sb.encode_page_with_lsn(sb.checkpoint_lsn)));
        }
        self.pager.read_page_box(page_id)
    }

    /// Block R3: applies a durable replicated transaction's verified pages into `Pager` and
    /// performs ABA-safe catalog reload whenever `catalog_root_page` changes OR any applied page
    /// has `page[0] == PageType::CatalogPage as u8`. Returns `Ok(true)` if catalog was reloaded.
    pub fn apply_replicated_batch(
        &mut self,
        applied_pages: Vec<(u32, Box<[u8; PAGE_SIZE]>)>,
        new_sb: Option<Superblock>,
        new_page0: Option<Box<[u8; PAGE_SIZE]>>,
    ) -> Result<bool, StorageError> {
        self.check_halted()?;
        let local_sb = *self.pager.superblock();
        let old_catalog_root = local_sb.catalog_root_page;
        // A hot seed may already have checkpointed beyond the primary's Page 0.
        // Keep the local fence while retaining the original image for primary deltas.
        let new_sb = new_sb.map(|mut sb| {
            sb.checkpoint_lsn = sb.checkpoint_lsn.max(local_sb.checkpoint_lsn);
            sb
        });
        let mut catalog_touched = new_sb.is_some_and(|sb| sb.catalog_root_page != old_catalog_root);
        for (pid, img) in &applied_pages {
            if *pid != 0 && img[0] == PageType::CatalogPage as u8 {
                catalog_touched = true;
                break;
            }
        }
        self.pager.apply_committed_batch(applied_pages, new_sb)?;
        if let Some(p0) = new_page0 {
            self.last_wal_page0 = Some(p0);
        }
        if catalog_touched {
            let catalog_root = self.pager.superblock().catalog_root_page;
            let total_pages = self.pager.superblock().total_pages;
            let decoded = if catalog_root == INVALID_PAGE_ID {
                DecodedCatalog::empty_default()
            } else {
                let (payload, _) = read_catalog_pages(&mut self.pager, catalog_root)?;
                decode_catalog(&payload, total_pages, catalog_root)?
            };
            self.entries = Arc::new(decoded.entries);
            self.views = Arc::new(decoded.views);
            self.triggers = Arc::new(decoded.triggers);
            self.databases = Arc::new(decoded.databases);
            self.database_collations = Arc::new(decoded.database_collations);
            self.table_stats = Arc::new(decoded.table_stats);
            self.default_db = decoded.default_db;
            self.databases_explicit = decoded.databases_explicit;
            self.key_revisions = decoded.key_revisions;
            self.pending_drop_roots = decoded.pending_drop_roots;
        }
        Ok(catalog_touched)
    }

    /// Block R3: returns `true` when dirty pages occupy >= 75% of the pager cache.
    pub fn needs_dirty_flush(&self) -> bool {
        self.pager.dirty_page_count() * 4 >= self.pager.max_cached_pages() * 3
    }

    /// Block R3: flushes dirty data pages (`page_id >= 1`) mid-generation without writing Page 0
    /// or recycling the WAL.
    pub fn flush_dirty_data_pages_only(&mut self) -> Result<(), StorageError> {
        self.check_halted()?;
        self.pager.flush_dirty_data_pages_only()
    }

    /// Block R3: flushes all dirty pages and updates Page 0 (`checkpoint_lsn`) + `sync_all()`
    /// while applying a primary `Checkpoint` frame. The commits after `checkpoint_lsn` go to the
    /// log generation `log_generation`.
    pub fn checkpoint_flush_replicated(
        &mut self,
        checkpoint_lsn: u64,
        log_generation: u64,
    ) -> Result<(), StorageError> {
        self.check_halted()?;
        self.pager.superblock_mut().log_generation = log_generation;
        self.pager.checkpoint_flush(checkpoint_lsn)
    }

    /// Block R3: checkpoints all dirty pages, forks a distinct 128-bit `timeline_id` onto Page 0,
    /// bumps `generation`, and issues `sync_all()`. Returns `(old_timeline_id, new_timeline_id)`.
    pub fn fork_timeline_and_checkpoint(
        &mut self,
        checkpoint_lsn: u64,
    ) -> Result<([u8; 16], [u8; 16]), StorageError> {
        self.check_halted()?;
        self.pager.fork_timeline_and_checkpoint(checkpoint_lsn)
    }

    /// Block R3: commits a pre-selected `new_timeline_id` onto Page 0 after WAL reset and clears
    /// `standby_mode`.
    pub fn commit_timeline_fork(
        &mut self,
        new_timeline_id: [u8; 16],
        checkpoint_lsn: u64,
        log_generation: u64,
    ) -> Result<(), StorageError> {
        self.check_halted()?;
        let superblock = self.pager.superblock_mut();
        superblock.log_generation = log_generation;
        // Those of the standby, which it has had since its first start.
        superblock.has_accounts = true;
        self.pager
            .commit_timeline_fork(new_timeline_id, checkpoint_lsn)?;
        self.standby_mode = false;
        Ok(())
    }

    /// Whether the accounts of this database are in a file next to it.
    pub(crate) fn has_accounts(&self) -> bool {
        self.pager.superblock().has_accounts
    }

    /// Notes in the database that there is a file with its accounts.
    pub(crate) fn note_accounts(&mut self) -> Result<(), StorageError> {
        self.check_halted()?;
        self.pager.note_accounts()
    }

    /// Block R3: returns current `Superblock.total_pages`.
    pub fn total_pages(&self) -> u32 {
        self.pager.superblock().total_pages
    }

    /// Performs a complete crash-safe checkpoint (`rustsql.db` flush + sync -> WAL `Checkpoint`
    /// frame + sync -> Page 0 `checkpoint_lsn = cp_frame_lsn` + sync -> WAL recycle) on a
    /// single-owner `&mut PersistentStore`. [`StorageError::DiskFull`] leaves the store usable.
    pub fn checkpoint(&mut self) -> Result<(), StorageError> {
        self.check_halted()?;
        self.finish_unfinished_checkpoint()?;
        let synced_lsn = self.wal.synced_lsn();
        let did_flush = match self.checkpoint_flush_only(synced_lsn) {
            Ok(flushed) => flushed,
            Err(err) => {
                if !matches!(err, StorageError::WalHalted(_) | StorageError::DiskFull(_)) {
                    let reason = err.to_string();
                    self.mark_halted(reason.clone());
                    self.wal.complete_halt(Vec::new(), reason);
                }
                return Err(err);
            }
        };
        if !did_flush {
            return Ok(());
        }
        let prep = match self.wal.append_checkpoint_frame_and_sync(synced_lsn) {
            Ok(prep) => prep,
            Err(err) => {
                if !matches!(err, StorageError::DiskFull(_)) {
                    self.mark_halted(err.to_string());
                }
                return Err(err);
            }
        };
        if let Err(err) = self.write_page0_and_recycle(prep) {
            if matches!(err, StorageError::DiskFull(_)) {
                self.checkpoint_deferred(prep);
            }
            return Err(err);
        }
        self.mark_wal_recycled();
        Ok(())
    }

    /// The last steps of a checkpoint. Without room for them the coordinator keeps the log, and
    /// this can be called again; any other failure halts it.
    fn write_page0_and_recycle(
        &mut self,
        prep: PreparedCheckpointRecycle,
    ) -> Result<(), StorageError> {
        match self.checkpoint_flush_replicated(prep.cp_frame_lsn, prep.new_gen) {
            Ok(()) => {}
            Err(StorageError::DiskFull(reason)) => {
                self.wal.defer_checkpoint(prep, &reason);
                return Err(StorageError::DiskFull(reason));
            }
            Err(err) => {
                let reason = err.to_string();
                self.mark_halted(reason.clone());
                self.wal.complete_halt(Vec::new(), reason);
                return Err(err);
            }
        }
        self.wal.finish_checkpoint_recycle(prep).inspect_err(|err| {
            if !matches!(err, StorageError::DiskFull(_)) {
                self.mark_halted(err.to_string());
            }
        })
    }

    /// Finishes a checkpoint that found no room for Page 0 or for the next log before.
    fn finish_unfinished_checkpoint(&mut self) -> Result<(), StorageError> {
        match self.wal.unfinished_checkpoint() {
            Some(prep) => {
                self.check_halted()?;
                self.write_page0_and_recycle(prep)
            }
            None => Ok(()),
        }
    }

    /// Notes in memory that the commits from here on go to the log after the checkpoint, which
    /// is not there yet: see [`WalCoordinator::defer_checkpoint`].
    pub(crate) fn checkpoint_deferred(&mut self, prep: PreparedCheckpointRecycle) {
        let superblock = self.pager.superblock_mut();
        superblock.checkpoint_lsn = prep.cp_frame_lsn;
        superblock.log_generation = prep.new_gen;
        self.mark_wal_recycled();
    }

    /// Creates a new persistent table with its own B+ tree root page and commits it durably via WAL.
    pub fn create_table(&mut self, schema: TableSchema) -> Result<&CatalogEntry, StorageError> {
        self.create_table_with_auto_inc(schema, 1)
    }

    /// Creates a new persistent table with an explicit initial `AUTO_INCREMENT` floor (`>= 1`).
    pub fn create_table_with_auto_inc(
        &mut self,
        schema: TableSchema,
        initial_auto_inc: u64,
    ) -> Result<&CatalogEntry, StorageError> {
        let storage_key = schema.name.clone();
        self.create_table_keyed_with_auto_inc(storage_key, schema, initial_auto_inc)
    }

    /// Creates a new persistent table stored under canonical `storage_key`.
    pub fn create_table_keyed_with_auto_inc(
        &mut self,
        storage_key: String,
        schema: TableSchema,
        initial_auto_inc: u64,
    ) -> Result<&CatalogEntry, StorageError> {
        let mut overlay = self.begin_overlay()?;
        self.create_table_keyed_with_auto_inc_in_tx(
            &mut overlay,
            storage_key.clone(),
            schema,
            initial_auto_inc,
        )?;
        self.commit_overlay_owned(overlay)?;
        Ok(self.entries.get(&storage_key).expect("just committed"))
    }

    /// Looks up one committed row by its encoded primary key.
    pub fn get_row(
        &mut self,
        table_name: &str,
        key: &[u8],
    ) -> Result<Option<Vec<Value>>, StorageError> {
        self.get_row_in_tx(None, table_name, key)
    }

    /// Checks whether `key` exists in committed `table_name` without loading overflow pages.
    pub fn contains_key(&mut self, table_name: &str, key: &[u8]) -> Result<bool, StorageError> {
        self.contains_key_in_tx(None, table_name, key)
    }

    /// Scans all committed `(primary_tree_key, decoded_row)` entries.
    pub fn scan_rows(&mut self, table_name: &str) -> Result<Vec<KeyedRow>, StorageError> {
        self.scan_rows_in_tx(None, table_name)
    }

    /// Inserts pre-validated rows into `table_name` as one atomic WAL-committed transaction.
    pub fn insert_rows(
        &mut self,
        table_name: &str,
        rows: Vec<(Option<Vec<u8>>, Vec<Value>)>,
    ) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        self.insert_rows_in_tx(&mut overlay, table_name, rows)?;
        self.commit_overlay_owned(overlay)
    }

    /// Drops every table in the store as one atomic WAL-committed transaction, then reclaims all
    /// deferred dropped B+ tree pages in bounded crash-safe batches.
    pub fn clear_all_tables(&mut self) -> Result<(), StorageError> {
        let mut overlay = self.begin_overlay()?;
        self.clear_all_tables_in_tx(&mut overlay)?;
        self.commit_overlay_owned(overlay)?;
        self.reclaim_all_pending_drops()
    }

    pub fn flush_dirty_pages(&mut self) -> Result<(), StorageError> {
        self.checkpoint()
    }

    pub fn flush_and_sync(&mut self) -> Result<(), StorageError> {
        self.checkpoint()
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

        // 3. Verify every table's primary B+ tree, optional PK-map, and all secondary indexes,
        //    asserting exact row count match across primary <-> PK-map <-> every secondary index!
        let snapshot_entries: Vec<(String, Arc<CatalogEntry>)> = self
            .entries
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut table_stats = BTreeMap::new();
        let mut pk_map_stats = BTreeMap::new();
        let mut index_stats = BTreeMap::new();

        for (storage_key, entry) in snapshot_entries {
            let name = format_storage_key_for_stats(&storage_key);
            let (stats, owned) = BTree::verify_integrity(&mut self.pager, entry.root_page_id)?;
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
            let primary_count = stats.entry_count;

            if entry.pk_index_root_page != INVALID_PAGE_ID {
                let (pm_stats, pm_owned) =
                    BTree::verify_integrity(&mut self.pager, entry.pk_index_root_page)?;
                for pid in pm_owned {
                    if !accounted.insert(pid) {
                        return Err(StorageError::CorruptPage {
                            page_id: pid,
                            reason: format!(
                                "page {pid} double-owned (conflict while verifying PK map of '{name}')"
                            ),
                        });
                    }
                }
                if pm_stats.entry_count != primary_count {
                    return Err(StorageError::CorruptPage {
                        page_id: entry.pk_index_root_page,
                        reason: format!(
                            "table '{name}' PK map entry count {} != primary row count {primary_count}",
                            pm_stats.entry_count
                        ),
                    });
                }
                pk_map_stats.insert(name.clone(), pm_stats);
            }

            let mut per_table_idx = BTreeMap::new();
            for idx in &entry.schema.indexes {
                let (istats, iowned) = BTree::verify_integrity(&mut self.pager, idx.root_page_id)?;
                for pid in iowned {
                    if !accounted.insert(pid) {
                        return Err(StorageError::CorruptPage {
                            page_id: pid,
                            reason: format!(
                                "page {pid} double-owned (conflict while verifying index '{}.{}')",
                                name, idx.name
                            ),
                        });
                    }
                }
                if idx.is_fulltext() {
                    let mut ft = PersistentFtKv {
                        pager: &mut self.pager,
                        root: idx.root_page_id,
                    };
                    fulltext::verify_fulltext_index_invariants(&mut ft, &idx.name, primary_count)?;
                } else if istats.entry_count != primary_count {
                    return Err(StorageError::CorruptPage {
                        page_id: idx.root_page_id,
                        reason: format!(
                            "index '{}.{}' entry count {} != primary row count {primary_count}",
                            name, idx.name, istats.entry_count
                        ),
                    });
                }
                per_table_idx.insert(idx.name.clone(), istats);
            }
            if !per_table_idx.is_empty() {
                index_stats.insert(name.clone(), per_table_idx);
            }

            table_stats.insert(name, stats);
        }

        // 3b. Account for any pending dropped B+ tree / overflow pages awaiting batch reclamation
        //     (read-only safe, so inspecting a mid-reclamation store never reports false leaks).
        if !self.pending_drop_roots.is_empty() {
            let pending_owned =
                BTree::collect_pending_drop_pages(&mut self.pager, &self.pending_drop_roots)?;
            for pid in pending_owned {
                if !accounted.insert(pid) {
                    return Err(StorageError::CorruptPage {
                        page_id: pid,
                        reason: format!(
                            "page {pid} double-owned (conflict while verifying pending drop set)"
                        ),
                    });
                }
            }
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
            pk_map_stats,
            index_stats,
        })
    }
}

fn get_row_projected_with_pager<P: PageAccess + ?Sized>(
    pager: &mut P,
    roots: ResolvedPkLookup,
    schema: &TableSchema,
    raw_pk: &[u8],
    needed_mask: Option<u64>,
) -> Result<Option<Vec<Value>>, StorageError> {
    if roots.pk_index_root_page != INVALID_PAGE_ID {
        let Some(rid_buf) = BTree::get_with(pager, roots.pk_index_root_page, raw_pk, |val| {
            if val.len() != 8 {
                return Err(StorageError::CorruptPage {
                    page_id: roots.pk_index_root_page,
                    reason: format!("invalid RowID payload length {} in PK map", val.len()),
                });
            }
            let mut arr = [0u8; 8];
            arr.copy_from_slice(val);
            Ok(arr)
        })?
        else {
            return Ok(None);
        };
        BTree::get_with(pager, roots.root_page_id, &rid_buf, |val_bytes| {
            Ok(
                decode_row_projected_for_schema(val_bytes, schema, needed_mask, None)?
                    .expect("no filter"),
            )
        })
    } else {
        BTree::get_with(pager, roots.root_page_id, raw_pk, |val_bytes| {
            Ok(
                decode_row_projected_for_schema(val_bytes, schema, needed_mask, None)?
                    .expect("no filter"),
            )
        })
    }
}

fn get_keyed_row_by_pk_with_pager<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
    raw_pk: &[u8],
) -> Result<Option<KeyedRow>, StorageError> {
    let row = KeyedRowLookup::new(entry).get(pager, raw_pk)?;
    Ok(row.map(|(row_id, row)| (row_id.unwrap_or_else(|| raw_pk.to_vec()), row)))
}

/// A row, and its key in the primary tree where that is not the canonical key.
type FoundRow = (Option<Vec<u8>>, Vec<Value>);

/// Reads rows of one table by canonical key (primary key, or row id without one), fastest in key
/// order. The table must not change in between.
struct KeyedRowLookup<'a> {
    entry: &'a CatalogEntry,
    leaf_hint: Option<u32>,
    pk_map_hint: Option<u32>,
}

impl<'a> KeyedRowLookup<'a> {
    fn new(entry: &'a CatalogEntry) -> Self {
        Self {
            entry,
            leaf_hint: None,
            pk_map_hint: None,
        }
    }

    fn get<P: PageAccess + ?Sized>(
        &mut self,
        pager: &mut P,
        canonical_key: &[u8],
    ) -> Result<Option<FoundRow>, StorageError> {
        let entry = self.entry;
        let row_id = if entry.pk_index_root_page != INVALID_PAGE_ID {
            let found = BTree::get_with_leaf_hint(
                pager,
                entry.pk_index_root_page,
                canonical_key,
                &mut self.pk_map_hint,
                |row_id| Ok(row_id.to_vec()),
            )?;
            if found.is_none() {
                return Ok(None);
            }
            found
        } else {
            None
        };
        let row = BTree::get_with_leaf_hint(
            pager,
            entry.root_page_id,
            row_id.as_deref().unwrap_or(canonical_key),
            &mut self.leaf_hint,
            |raw| decode_row_for_schema(raw, &entry.schema),
        )?;
        Ok(row.map(|row| (row_id, row)))
    }
}

/// Adds `keys` to a secondary index. In key order, neighbours share the way to their page.
fn insert_index_keys<P: PageAccess + ?Sized>(
    pager: &mut P,
    root: &mut u32,
    mut keys: Vec<Vec<u8>>,
) -> Result<(), StorageError> {
    keys.sort_unstable();
    let mut leaf_hint = None;
    for key in keys {
        (*root, _) = BTree::insert_with_leaf_hint(pager, *root, &key, &[], false, &mut leaf_hint)?;
    }
    Ok(())
}

/// Removes `keys` from a secondary index.
fn delete_index_keys<P: PageAccess + ?Sized>(
    pager: &mut P,
    root: &mut u32,
    mut keys: Vec<Vec<u8>>,
) -> Result<(), StorageError> {
    keys.sort_unstable();
    let mut leaf_hint = None;
    for key in keys {
        (*root, _) = BTree::delete_with_leaf_hint(pager, *root, &key, &mut leaf_hint)?;
    }
    Ok(())
}

fn unique_prefix_canonical_key_with_pager<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
    idx_pos: usize,
    prefix: &[u8],
) -> Result<Option<Vec<u8>>, StorageError> {
    let idx_def = &entry.schema.indexes[idx_pos];
    let hi = next_prefix_key(prefix);
    let found = BTree::scan_range_limit(
        pager,
        idx_def.root_page_id,
        Some(prefix),
        true,
        hi.as_deref(),
        false,
        Some(1),
    )?;
    let Some((sec_key, _)) = found.into_iter().next() else {
        return Ok(None);
    };
    let clustered_pk_col = if entry.layout_mode == TableLayoutMode::Clustered {
        entry.schema.pk_index.map(|c| &entry.schema.columns[c])
    } else {
        None
    };
    let (_, loc) = decode_secondary_index_key_for_def(
        &sec_key,
        &entry.schema.columns,
        idx_def,
        clustered_pk_col,
    )?;
    match loc {
        DecodedLocator::Clustered { raw_pk, .. } => Ok(Some(raw_pk)),
        DecodedLocator::RowId { raw_key, .. } => {
            if entry.schema.has_pk() {
                let Some(val_bytes) = BTree::get(pager, entry.root_page_id, &raw_key)? else {
                    return Ok(None);
                };
                let row = decode_row_for_schema(&val_bytes, &entry.schema)?;
                encode_raw_pk(&entry.schema, &row)
            } else {
                Ok(Some(raw_key.to_vec()))
            }
        }
    }
}

fn scan_rows_with_pager<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
) -> Result<Vec<KeyedRow>, StorageError> {
    if entry.pk_index_root_page != INVALID_PAGE_ID {
        let pk_entries = BTree::scan_all(pager, entry.pk_index_root_page)?;
        let mut out = Vec::with_capacity(pk_entries.len());
        for (_raw_pk, rid_bytes) in pk_entries {
            let Some(val_bytes) = BTree::get(pager, entry.root_page_id, &rid_bytes)? else {
                return Err(StorageError::CorruptPage {
                    page_id: entry.root_page_id,
                    reason: format!(
                        "PK map points to missing RowID in table '{}'",
                        entry.schema.name
                    ),
                });
            };
            let row = decode_row_for_schema(&val_bytes, &entry.schema)?;
            out.push((rid_bytes, row));
        }
        Ok(out)
    } else {
        let mut out = Vec::new();
        let visit = |key: &[u8], bytes: &[u8]| {
            out.push((key.to_vec(), decode_row_for_schema(bytes, &entry.schema)?));
            Ok(true)
        };
        BTree::visit_range(pager, entry.root_page_id, None, true, None, true, visit)?;
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_pk_range_with_pager<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
    start: Option<&[u8]>,
    start_inc: bool,
    end: Option<&[u8]>,
    end_inc: bool,
    covering_only: bool,
    needed_mask: Option<u64>,
    filter: Option<RowColFilter>,
    limit: Option<usize>,
) -> Result<Vec<Vec<Value>>, StorageError> {
    if limit == Some(0) {
        return Ok(Vec::new());
    }
    if entry.pk_index_root_page != INVALID_PAGE_ID {
        if covering_only
            && filter.is_none()
            && let Some(pk_col) = entry.schema.pk_index
        {
            let pk_col_def = &entry.schema.columns[pk_col];
            let mut out = Vec::with_capacity(limit.unwrap_or(64).min(1024));
            BTree::visit_range(
                pager,
                entry.pk_index_root_page,
                start,
                start_inc,
                end,
                end_inc,
                |raw_pk, _| {
                    let mut row = vec![Value::Null; entry.schema.columns.len()];
                    row[pk_col] = decode_raw_pk(pk_col_def, raw_pk)?;
                    out.push(row);
                    Ok(limit.is_none_or(|lim| out.len() < lim))
                },
            )?;
            return Ok(out);
        }
        // Collect RowIDs in PK order using stack 8-byte arrays (zero per-key heap allocs).
        let fetch_limit = if filter.is_none() { limit } else { None };
        let mut rids: Vec<[u8; 8]> = Vec::with_capacity(fetch_limit.unwrap_or(64).min(1024));
        BTree::visit_range(
            pager,
            entry.pk_index_root_page,
            start,
            start_inc,
            end,
            end_inc,
            |_, rid_bytes| {
                if rid_bytes.len() != 8 {
                    return Err(StorageError::CorruptPage {
                        page_id: entry.pk_index_root_page,
                        reason: format!("invalid RowID payload length {}", rid_bytes.len()),
                    });
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(rid_bytes);
                rids.push(arr);
                Ok(fetch_limit.is_none_or(|lim| rids.len() < lim))
            },
        )?;
        let mut out = Vec::with_capacity(limit.map_or(rids.len(), |l| l.min(rids.len())));
        for rid in &rids {
            let row_opt = BTree::get_with(pager, entry.root_page_id, rid, |val_bytes| {
                decode_row_projected_for_schema(val_bytes, &entry.schema, needed_mask, filter)
            })?
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: entry.root_page_id,
                reason: format!(
                    "PK map points to missing RowID in table '{}'",
                    entry.schema.name
                ),
            })?;
            if let Some(row) = row_opt {
                out.push(row);
                if let Some(lim) = limit
                    && out.len() >= lim
                {
                    break;
                }
            }
        }
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(limit.unwrap_or(64).min(1024));
        BTree::visit_range(
            pager,
            entry.root_page_id,
            start,
            start_inc,
            end,
            end_inc,
            |_, val_bytes| {
                if let Some(row) =
                    decode_row_projected_for_schema(val_bytes, &entry.schema, needed_mask, filter)?
                {
                    out.push(row);
                    if let Some(lim) = limit
                        && out.len() >= lim
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            },
        )?;
        Ok(out)
    }
}

fn scan_pk_chunk_with_pager<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
    after_raw_pk: Option<&[u8]>,
    needed_mask: Option<u64>,
    filter: Option<RowColFilter>,
    chunk_limit: usize,
) -> Result<PkRowChunk, StorageError> {
    if chunk_limit == 0 {
        return Ok((Vec::new(), None));
    }
    let start_inc = after_raw_pk.is_none();
    if entry.pk_index_root_page != INVALID_PAGE_ID {
        let mut rids: Vec<[u8; 8]> = Vec::with_capacity(chunk_limit.min(1024));
        let mut last_pk: Option<Vec<u8>> = None;
        let mut raw_seen = 0usize;
        BTree::visit_range(
            pager,
            entry.pk_index_root_page,
            after_raw_pk,
            start_inc,
            None,
            true,
            |raw_pk, rid_bytes| {
                if rid_bytes.len() != 8 {
                    return Err(StorageError::CorruptPage {
                        page_id: entry.pk_index_root_page,
                        reason: format!("invalid RowID payload length {}", rid_bytes.len()),
                    });
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(rid_bytes);
                rids.push(arr);
                raw_seen += 1;
                if raw_seen >= chunk_limit {
                    last_pk = Some(raw_pk.to_vec());
                    return Ok(false);
                }
                Ok(true)
            },
        )?;
        let out = if rids.len() >= 16 {
            let mut order: Vec<([u8; 8], usize)> =
                rids.iter().enumerate().map(|(i, &r)| (r, i)).collect();
            order.sort_unstable_by_key(|&(rid, _)| rid);
            let mut slots: Vec<Option<Vec<Value>>> = vec![None; rids.len()];
            let mut leaf_hint: Option<u32> = None;
            for (rid, orig_idx) in order {
                let row_opt = BTree::get_with_leaf_hint(
                    pager,
                    entry.root_page_id,
                    &rid,
                    &mut leaf_hint,
                    |val_bytes| {
                        decode_row_projected_for_schema(
                            val_bytes,
                            &entry.schema,
                            needed_mask,
                            filter,
                        )
                    },
                )?
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: entry.root_page_id,
                    reason: format!(
                        "PK map points to missing RowID in table '{}'",
                        entry.schema.name
                    ),
                })?;
                slots[orig_idx] = row_opt;
            }
            slots.into_iter().flatten().collect()
        } else {
            let mut out = Vec::with_capacity(rids.len());
            for rid in &rids {
                let row_opt = BTree::get_with(pager, entry.root_page_id, rid, |val_bytes| {
                    decode_row_projected_for_schema(val_bytes, &entry.schema, needed_mask, filter)
                })?
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: entry.root_page_id,
                    reason: format!(
                        "PK map points to missing RowID in table '{}'",
                        entry.schema.name
                    ),
                })?;
                if let Some(row) = row_opt {
                    out.push(row);
                }
            }
            out
        };
        Ok((out, last_pk))
    } else {
        let mut out = Vec::with_capacity(chunk_limit.min(1024));
        let mut last_pk: Option<Vec<u8>> = None;
        let mut raw_seen = 0usize;
        BTree::visit_range(
            pager,
            entry.root_page_id,
            after_raw_pk,
            start_inc,
            None,
            true,
            |raw_pk, val_bytes| {
                raw_seen += 1;
                if let Some(row) =
                    decode_row_projected_for_schema(val_bytes, &entry.schema, needed_mask, filter)?
                {
                    out.push(row);
                }
                if out.len() >= chunk_limit || raw_seen >= chunk_limit.saturating_mul(8) {
                    last_pk = Some(raw_pk.to_vec());
                    return Ok(false);
                }
                Ok(true)
            },
        )?;
        Ok((out, last_pk))
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_secondary_with_pager<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
    idx_pos: usize,
    start: Option<&[u8]>,
    start_inc: bool,
    end: Option<&[u8]>,
    end_inc: bool,
    covering_only: bool,
    needed_mask: Option<u64>,
    filter: Option<RowColFilter>,
    limit: Option<usize>,
    prefix_group_limit: bool,
) -> Result<Vec<Vec<Value>>, StorageError> {
    if limit == Some(0) {
        return Ok(Vec::new());
    }
    let idx_def = &entry.schema.indexes[idx_pos];
    let lead_col_type = leading_index_part_type(idx_def, &entry.schema.columns);
    let clustered_pk_col = if entry.layout_mode == TableLayoutMode::Clustered {
        entry.schema.pk_index.map(|c| &entry.schema.columns[c])
    } else {
        None
    };

    if covering_only && filter.is_none() && idx_def.is_plain_col_index() {
        let mut out = Vec::with_capacity(limit.unwrap_or(64).min(1024));
        let mut cutoff_prefix: Option<Vec<u8>> = None;
        BTree::visit_range(
            pager,
            idx_def.root_page_id,
            start,
            start_inc,
            end,
            end_inc,
            |sec_key, _| {
                if prefix_group_limit
                    && let Some(lim) = limit
                    && out.len() >= lim
                {
                    let lead = leading_index_col_slice(sec_key, lead_col_type)?;
                    if cutoff_prefix.as_deref() != Some(lead) {
                        return Ok(false);
                    }
                }
                let mut row = vec![Value::Null; entry.schema.columns.len()];
                decode_index_row(
                    sec_key,
                    &entry.schema.columns,
                    &idx_def.columns,
                    clustered_pk_col.and(entry.schema.pk_index),
                    &mut row,
                )?;
                out.push(row);
                if let Some(lim) = limit {
                    if prefix_group_limit {
                        if out.len() == lim {
                            cutoff_prefix =
                                Some(leading_index_col_slice(sec_key, lead_col_type)?.to_vec());
                        }
                    } else if out.len() >= lim {
                        return Ok(false);
                    }
                }
                Ok(true)
            },
        )?;
        return Ok(out);
    }

    // Fast path for RowId secondary indexes: extract trailing 8-byte RowID locator directly
    // from borrowed index leaf slices without allocating per-key Vec<u8> or decoding index vals.
    if entry.layout_mode == TableLayoutMode::RowId {
        let fetch_limit = if filter.is_none() { limit } else { None };
        let use_prefix_group = prefix_group_limit && fetch_limit.is_some();
        let mut rids: Vec<[u8; 8]> = Vec::with_capacity(fetch_limit.unwrap_or(64).min(1024));
        let mut cutoff_prefix: Option<Vec<u8>> = None;
        BTree::visit_range(
            pager,
            idx_def.root_page_id,
            start,
            start_inc,
            end,
            end_inc,
            |sec_key, _| {
                if use_prefix_group
                    && let Some(lim) = fetch_limit
                    && rids.len() >= lim
                {
                    let lead = leading_index_col_slice(sec_key, lead_col_type)?;
                    if cutoff_prefix.as_deref() != Some(lead) {
                        return Ok(false);
                    }
                }
                if sec_key.len() < 8 {
                    return Err(StorageError::CorruptPage {
                        page_id: idx_def.root_page_id,
                        reason: format!(
                            "secondary index key too short ({} bytes) for RowID locator",
                            sec_key.len()
                        ),
                    });
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&sec_key[sec_key.len() - 8..]);
                rids.push(arr);
                if let Some(lim) = fetch_limit {
                    if use_prefix_group {
                        if rids.len() == lim {
                            cutoff_prefix =
                                Some(leading_index_col_slice(sec_key, lead_col_type)?.to_vec());
                        }
                    } else if rids.len() >= lim {
                        return Ok(false);
                    }
                }
                Ok(true)
            },
        )?;
        let limit = limit.filter(|_| !prefix_group_limit);
        return rows_of_index_entries(pager, entry, idx_def, &rids, needed_mask, filter, limit);
    }

    // Clustered secondary index path.
    let fetch_limit = if filter.is_none() { limit } else { None };
    let use_prefix_group = prefix_group_limit && fetch_limit.is_some();
    let mut pk_keys: Vec<Vec<u8>> = Vec::with_capacity(fetch_limit.unwrap_or(64).min(1024));
    let mut cutoff_prefix: Option<Vec<u8>> = None;
    BTree::visit_range(
        pager,
        idx_def.root_page_id,
        start,
        start_inc,
        end,
        end_inc,
        |sec_key, _| {
            if use_prefix_group
                && let Some(lim) = fetch_limit
                && pk_keys.len() >= lim
            {
                let lead = leading_index_col_slice(sec_key, lead_col_type)?;
                if cutoff_prefix.as_deref() != Some(lead) {
                    return Ok(false);
                }
            }
            let (_, loc) = decode_secondary_index_key_for_def(
                sec_key,
                &entry.schema.columns,
                idx_def,
                clustered_pk_col,
            )?;
            let raw_pk = match loc {
                DecodedLocator::Clustered { raw_pk, .. } => raw_pk,
                DecodedLocator::RowId { raw_key, .. } => raw_key.to_vec(),
            };
            pk_keys.push(raw_pk);
            if let Some(lim) = fetch_limit {
                if use_prefix_group {
                    if pk_keys.len() == lim {
                        cutoff_prefix =
                            Some(leading_index_col_slice(sec_key, lead_col_type)?.to_vec());
                    }
                } else if pk_keys.len() >= lim {
                    return Ok(false);
                }
            }
            Ok(true)
        },
    )?;
    let limit = limit.filter(|_| !prefix_group_limit);
    rows_of_index_entries(pager, entry, idx_def, &pk_keys, needed_mask, filter, limit)
}

/// The length of the primary key at the end of each index entry, if it is the same for all.
fn fixed_locator_len(entry: &CatalogEntry) -> Option<usize> {
    if entry.layout_mode == TableLayoutMode::RowId {
        return Some(8);
    }
    match entry.schema.columns[entry.schema.pk_index?].col_type {
        ColumnType::TinyInt => Some(1),
        ColumnType::SmallInt => Some(2),
        ColumnType::MediumInt | ColumnType::Int => Some(4),
        ColumnType::BigInt
        | ColumnType::TinyIntUnsigned
        | ColumnType::SmallIntUnsigned
        | ColumnType::MediumIntUnsigned
        | ColumnType::IntUnsigned
        | ColumnType::BigIntUnsigned => Some(8),
        _ => None,
    }
}

/// [`PersistentStore::visit_rows_by_index`] on the pages of `pager`.
///
/// A part of the entries is read at a time, more in each part. The rows of a part are copied in the
/// order of the table, where neighbours need one search, and then visited in that of the index.
#[allow(clippy::type_complexity)]
fn rows_by_index<P: PageAccess + ?Sized>(
    pager: &mut P,
    entry: &CatalogEntry,
    idx_pos: usize,
    (start, start_inc, end, end_inc): (Option<&[u8]>, bool, Option<&[u8]>, bool),
    visit: &mut dyn FnMut(&[u8], &[u8]) -> Result<bool, StorageError>,
) -> Result<(), StorageError> {
    const FIRST_PART: usize = 32;
    const MAX_PART: usize = 8 * 1024;
    const MAX_BYTES: usize = 8 * 1024 * 1024;
    let index = &entry.schema.indexes[idx_pos];
    let columns = &entry.schema.columns;
    let clustered_pk = (entry.layout_mode == TableLayoutMode::Clustered)
        .then_some(entry.schema.pk_index)
        .flatten()
        .map(|pk| &columns[pk]);
    let locator_len = fixed_locator_len(entry);
    let root = entry.root_page_id;

    let mut last_entry: Option<Vec<u8>> = None;
    let mut part_len = FIRST_PART;
    let (mut keys, mut key_ends) = (Vec::<u8>::new(), Vec::<usize>::new());
    let (mut bytes, mut spans) = (Vec::<u8>::new(), Vec::<(usize, usize)>::new());
    let mut order = Vec::<u32>::new();
    loop {
        keys.clear();
        key_ends.clear();
        let mut has_more = false;
        let (from, from_inc) = match &last_entry {
            Some(last) => (Some(last.as_slice()), false),
            None => (start, start_inc),
        };
        let mut last = Vec::new();
        BTree::visit_range(
            pager,
            index.root_page_id,
            from,
            from_inc,
            end,
            end_inc,
            |index_key, _| {
                match locator_len {
                    Some(len) if index_key.len() >= len => {
                        keys.extend_from_slice(&index_key[index_key.len() - len..]);
                    }
                    _ => {
                        let (_, locator) = decode_secondary_index_key_for_def(
                            index_key,
                            columns,
                            index,
                            clustered_pk,
                        )?;
                        match locator {
                            DecodedLocator::Clustered { raw_pk, .. } => keys.extend(raw_pk),
                            DecodedLocator::RowId { raw_key, .. } => keys.extend(raw_key),
                        }
                    }
                }
                key_ends.push(keys.len());
                has_more = key_ends.len() == part_len;
                if has_more {
                    last = index_key.to_vec();
                }
                Ok(!has_more)
            },
        )?;
        let key_of = |at: usize| {
            let from = if at == 0 { 0 } else { key_ends[at - 1] };
            &keys[from..key_ends[at]]
        };

        let mut done = 0;
        let mut step = key_ends.len();
        while done < key_ends.len() {
            step = step.min(key_ends.len() - done);
            order.clear();
            order.extend(done as u32..(done + step) as u32);
            order.sort_unstable_by(|&a, &b| key_of(a as usize).cmp(key_of(b as usize)));
            bytes.clear();
            spans.clear();
            spans.resize(step, (0, 0));
            let mut leaf_hint = None;
            for &at in &order {
                let from = bytes.len();
                let key = key_of(at as usize);
                BTree::get_with_leaf_hint(pager, root, key, &mut leaf_hint, |row| {
                    bytes.extend_from_slice(row);
                    Ok(())
                })?
                .ok_or_else(|| StorageError::CorruptPage {
                    page_id: root,
                    reason: format!(
                        "secondary index '{}.{}' points to missing primary row",
                        entry.schema.name, index.name
                    ),
                })?;
                spans[at as usize - done] = (from, bytes.len());
                if bytes.len() > MAX_BYTES {
                    break;
                }
            }
            if bytes.len() > MAX_BYTES && step > 1 {
                // Large rows are read a few at a time.
                step = (step / 8).max(1);
                continue;
            }
            for (at, &(from, to)) in spans.iter().enumerate() {
                if !visit(key_of(done + at), &bytes[from..to])? {
                    return Ok(());
                }
            }
            done += step;
        }
        if !has_more {
            return Ok(());
        }
        last_entry = Some(last);
        part_len = (part_len * 4).min(MAX_PART);
    }
}

/// The rows with the primary keys `keys`, in that order, without those that `filter` drops, and at
/// most `limit` of them. The table is read in the order of its own keys, a part of `keys` at a
/// time, so that rows on the same page need one search from the root and not one each.
fn rows_of_index_entries<P: PageAccess + ?Sized, K: AsRef<[u8]>>(
    pager: &mut P,
    entry: &CatalogEntry,
    index: &IndexDef,
    keys: &[K],
    needed_mask: Option<u64>,
    filter: Option<RowColFilter>,
    limit: Option<usize>,
) -> Result<Vec<Vec<Value>>, StorageError> {
    const MAX_PART: usize = 16 * 1024;
    let limit = limit.unwrap_or(usize::MAX);
    let mut out = Vec::with_capacity(if filter.is_none() { keys.len() } else { 0 });
    let mut rest = keys;
    // With a filter it is not known how many entries the limit takes.
    let mut part_len = if limit == usize::MAX {
        MAX_PART
    } else {
        limit.clamp(64, MAX_PART)
    };
    let mut order: Vec<u32> = Vec::new();
    while !rest.is_empty() && out.len() < limit {
        let (part, after) = rest.split_at(part_len.min(rest.len()));
        (rest, part_len) = (after, (part_len * 2).min(MAX_PART));
        order.clear();
        order.extend(0..part.len() as u32);
        order.sort_unstable_by(|&a, &b| part[a as usize].as_ref().cmp(part[b as usize].as_ref()));
        let mut rows: Vec<Option<Vec<Value>>> = vec![None; part.len()];
        let mut leaf_hint = None;
        for &at in &order {
            let key = part[at as usize].as_ref();
            let root = entry.root_page_id;
            let row = BTree::get_with_leaf_hint(pager, root, key, &mut leaf_hint, |bytes| {
                decode_row_projected_for_schema(bytes, &entry.schema, needed_mask, filter)
            })?;
            rows[at as usize] = row.ok_or_else(|| StorageError::CorruptPage {
                page_id: root,
                reason: format!(
                    "secondary index '{}.{}' points to missing primary row",
                    entry.schema.name, index.name
                ),
            })?;
        }
        out.extend(rows.into_iter().flatten().take(limit - out.len()));
    }
    Ok(out)
}

struct DecodedCatalog {
    entries: BTreeMap<String, Arc<CatalogEntry>>,
    views: BTreeMap<String, ViewDef>,
    triggers: BTreeMap<String, TriggerDef>,
    pending_drop_roots: Vec<u32>,
    databases: BTreeSet<String>,
    database_collations: BTreeMap<String, NamedCollation>,
    table_stats: BTreeMap<String, TableStats>,
    default_db: Option<String>,
    databases_explicit: bool,
    key_revisions: KeyRevisions,
}

impl DecodedCatalog {
    fn empty_default() -> Self {
        let mut databases = BTreeSet::new();
        databases.insert(DEFAULT_DATABASE.to_owned());
        Self {
            entries: BTreeMap::new(),
            views: BTreeMap::new(),
            triggers: BTreeMap::new(),
            pending_drop_roots: Vec::new(),
            databases,
            database_collations: BTreeMap::new(),
            table_stats: BTreeMap::new(),
            default_db: None,
            databases_explicit: false,
            key_revisions: KeyRevisions::CURRENT,
        }
    }
}

fn encode_col_type_v8(col_type: ColumnType, temporal_fsp: u8) -> (u8, u32) {
    match col_type {
        ColumnType::Int => (COL_TYPE_INT, 0u32),
        ColumnType::BigInt => (COL_TYPE_BIGINT, 0u32),
        ColumnType::Double => (COL_TYPE_DOUBLE, 0u32),
        ColumnType::Varchar(n) => (COL_TYPE_VARCHAR, n),
        ColumnType::TinyInt => (COL_TYPE_TINYINT, 0u32),
        ColumnType::Decimal { precision, scale } => (
            COL_TYPE_DECIMAL,
            (u32::from(precision) << 8) | u32::from(scale),
        ),
        ColumnType::Date => (COL_TYPE_DATE, 0u32),
        ColumnType::DateTime => (COL_TYPE_DATETIME, u32::from(temporal_fsp.min(6))),
        ColumnType::Timestamp => (COL_TYPE_TIMESTAMP, u32::from(temporal_fsp.min(6))),
        ColumnType::Text => (COL_TYPE_TEXT, 0u32),
        ColumnType::Json => (COL_TYPE_JSON, 0u32),
        ColumnType::Blob => (COL_TYPE_BLOB, 0u32),
        ColumnType::VarBinary(n) => (COL_TYPE_VARBINARY, n),
        ColumnType::Binary(n) => (COL_TYPE_BINARY, n),
        ColumnType::TinyIntUnsigned => (COL_TYPE_TINYINT_UNSIGNED, 0u32),
        ColumnType::SmallInt => (COL_TYPE_SMALLINT, 0u32),
        ColumnType::SmallIntUnsigned => (COL_TYPE_SMALLINT_UNSIGNED, 0u32),
        ColumnType::MediumInt => (COL_TYPE_MEDIUMINT, 0u32),
        ColumnType::MediumIntUnsigned => (COL_TYPE_MEDIUMINT_UNSIGNED, 0u32),
        ColumnType::IntUnsigned => (COL_TYPE_INT_UNSIGNED, 0u32),
        ColumnType::BigIntUnsigned => (COL_TYPE_BIGINT_UNSIGNED, 0u32),
        ColumnType::Float => (COL_TYPE_FLOAT, 0u32),
        ColumnType::Char(n) => (COL_TYPE_CHAR, n),
        ColumnType::Time => (COL_TYPE_TIME, u32::from(temporal_fsp.min(6))),
        ColumnType::Year => (COL_TYPE_YEAR, 0u32),
        ColumnType::Bit(w) => (COL_TYPE_BIT, u32::from(w.clamp(1, 64))),
        ColumnType::Enum => (COL_TYPE_ENUM, 0u32),
        ColumnType::Set => (COL_TYPE_SET, 0u32),
    }
}

fn decode_col_type_v8(
    type_tag: u8,
    type_arg: u32,
    cname: &str,
    catalog_root: u32,
) -> Result<(ColumnType, u8), StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage {
        page_id: catalog_root,
        reason,
    };
    let mut temporal_fsp = 0u8;
    let col_type = match type_tag {
        COL_TYPE_INT => ColumnType::Int,
        COL_TYPE_BIGINT => ColumnType::BigInt,
        COL_TYPE_DOUBLE => ColumnType::Double,
        COL_TYPE_VARCHAR => {
            if type_arg == 0 || type_arg > 65_535 {
                return Err(corrupt(format!(
                    "invalid catalog VARCHAR length {type_arg} for column '{cname}'"
                )));
            }
            ColumnType::Varchar(type_arg)
        }
        COL_TYPE_TINYINT => ColumnType::TinyInt,
        COL_TYPE_DECIMAL => {
            let precision_u32 = (type_arg >> 8) & 0xFF;
            let scale_u32 = type_arg & 0xFF;
            if (type_arg >> 16) != 0
                || precision_u32 == 0
                || precision_u32 > u32::from(MAX_DECIMAL_PRECISION)
                || scale_u32 > precision_u32
                || scale_u32 > u32::from(decimal_codec::MAX_STORED_SCALE)
            {
                return Err(corrupt(format!(
                    "invalid catalog DECIMAL({precision_u32}, {scale_u32}) for column '{cname}'"
                )));
            }
            ColumnType::Decimal {
                precision: precision_u32 as u8,
                scale: scale_u32 as u8,
            }
        }
        COL_TYPE_DATE => ColumnType::Date,
        COL_TYPE_DATETIME => {
            if type_arg > 6 {
                return Err(corrupt(format!(
                    "invalid catalog DATETIME precision {type_arg} for column '{cname}'"
                )));
            }
            temporal_fsp = type_arg as u8;
            ColumnType::DateTime
        }
        COL_TYPE_TIMESTAMP => {
            if type_arg > 6 {
                return Err(corrupt(format!(
                    "invalid catalog TIMESTAMP precision {type_arg} for column '{cname}'"
                )));
            }
            temporal_fsp = type_arg as u8;
            ColumnType::Timestamp
        }
        COL_TYPE_TEXT => ColumnType::Text,
        COL_TYPE_JSON => ColumnType::Json,
        COL_TYPE_BLOB => ColumnType::Blob,
        COL_TYPE_VARBINARY => {
            if type_arg == 0 || type_arg > 65_535 {
                return Err(corrupt(format!(
                    "invalid catalog VARBINARY length {type_arg} for column '{cname}'"
                )));
            }
            ColumnType::VarBinary(type_arg)
        }
        COL_TYPE_BINARY => {
            if type_arg == 0 || type_arg > 255 {
                return Err(corrupt(format!(
                    "invalid catalog BINARY length {type_arg} for column '{cname}'"
                )));
            }
            ColumnType::Binary(type_arg)
        }
        COL_TYPE_TINYINT_UNSIGNED => ColumnType::TinyIntUnsigned,
        COL_TYPE_SMALLINT => ColumnType::SmallInt,
        COL_TYPE_SMALLINT_UNSIGNED => ColumnType::SmallIntUnsigned,
        COL_TYPE_MEDIUMINT => ColumnType::MediumInt,
        COL_TYPE_MEDIUMINT_UNSIGNED => ColumnType::MediumIntUnsigned,
        COL_TYPE_INT_UNSIGNED => ColumnType::IntUnsigned,
        COL_TYPE_BIGINT_UNSIGNED => ColumnType::BigIntUnsigned,
        COL_TYPE_FLOAT => ColumnType::Float,
        COL_TYPE_CHAR => {
            if type_arg > 255 {
                return Err(corrupt(format!(
                    "invalid catalog CHAR length {type_arg} for column '{cname}'"
                )));
            }
            ColumnType::Char(type_arg)
        }
        COL_TYPE_TIME => {
            if type_arg > 6 {
                return Err(corrupt(format!(
                    "invalid catalog TIME precision {type_arg} for column '{cname}'"
                )));
            }
            temporal_fsp = type_arg as u8;
            ColumnType::Time
        }
        COL_TYPE_YEAR => ColumnType::Year,
        COL_TYPE_BIT => {
            if type_arg == 0 || type_arg > 64 {
                return Err(corrupt(format!(
                    "invalid catalog BIT width {type_arg} for column '{cname}'"
                )));
            }
            ColumnType::Bit(type_arg as u8)
        }
        COL_TYPE_ENUM => ColumnType::Enum,
        COL_TYPE_SET => ColumnType::Set,
        other => {
            return Err(corrupt(format!(
                "unknown column type tag {other} for column '{cname}'"
            )));
        }
    };
    Ok((col_type, temporal_fsp))
}

fn encode_catalog_ext_tlvs(
    out: &mut Vec<u8>,
    entries: &BTreeMap<String, Arc<CatalogEntry>>,
    triggers: &BTreeMap<String, TriggerDef>,
    database_collations: &BTreeMap<String, NamedCollation>,
    key_revisions: KeyRevisions,
) -> Result<(), StorageError> {
    let mut sections: Vec<(u16, Vec<u8>)> = Vec::new();

    // 0x0001: generated columns (sparse)
    let mut gen_items: Vec<(&str, u16, &GeneratedColDef)> = Vec::new();
    for (storage_key, entry) in entries {
        for (col_idx, col) in entry.schema.columns.iter().enumerate() {
            if let Some(ref g) = col.generated {
                let cidx = u16::try_from(col_idx).map_err(|_| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("generated column index {col_idx} exceeds u16::MAX"),
                })?;
                gen_items.push((storage_key.as_str(), cidx, g));
            }
        }
    }
    if !gen_items.is_empty() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(gen_items.len() as u32).to_le_bytes());
        for (skey, cidx, g) in gen_items {
            let kb = skey.as_bytes();
            let klen = u16::try_from(kb.len()).map_err(|_| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("storage key '{skey}' length exceeds u16::MAX"),
            })?;
            buf.extend_from_slice(&klen.to_le_bytes());
            buf.extend_from_slice(kb);
            buf.extend_from_slice(&cidx.to_le_bytes());
            buf.push(g.storage as u8);
            let eb = g.expr_sql.as_bytes();
            let elen = u32::try_from(eb.len()).map_err(|_| StorageError::CorruptPage {
                page_id: 0,
                reason: "generated column expression length exceeds u32::MAX".to_owned(),
            })?;
            buf.extend_from_slice(&elen.to_le_bytes());
            buf.extend_from_slice(eb);
        }
        sections.push((CATALOG_EXT_GENERATED_COLUMNS, buf));
    }

    // 0x0002: sparse non-plain index metadata (prefix, functional/expression, or FULLTEXT)
    let mut idx_items: Vec<(&str, u16, &IndexDef)> = Vec::new();
    for (storage_key, entry) in entries {
        for (idx_pos, idx) in entry.schema.indexes.iter().enumerate() {
            if !idx.is_plain_col_index() {
                let ipos = u16::try_from(idx_pos).map_err(|_| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("index position {idx_pos} exceeds u16::MAX"),
                })?;
                idx_items.push((storage_key.as_str(), ipos, idx));
            }
        }
    }
    if !idx_items.is_empty() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(idx_items.len() as u32).to_le_bytes());
        for (skey, ipos, idx) in idx_items {
            let kb = skey.as_bytes();
            let klen = u16::try_from(kb.len()).map_err(|_| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("storage key '{skey}' length exceeds u16::MAX"),
            })?;
            buf.extend_from_slice(&klen.to_le_bytes());
            buf.extend_from_slice(kb);
            buf.extend_from_slice(&ipos.to_le_bytes());
            buf.push(idx.kind as u8);
            let pcount =
                u16::try_from(idx.key_parts.len()).map_err(|_| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("index '{}' key_parts count exceeds u16::MAX", idx.name),
                })?;
            buf.extend_from_slice(&pcount.to_le_bytes());
            for part in &idx.key_parts {
                match part {
                    IndexKeyPart::Column {
                        col_idx,
                        prefix_len,
                    } => {
                        buf.push(0u8);
                        let cidx =
                            u16::try_from(*col_idx).map_err(|_| StorageError::CorruptPage {
                                page_id: 0,
                                reason: format!("index column index {col_idx} exceeds u16::MAX"),
                            })?;
                        buf.extend_from_slice(&cidx.to_le_bytes());
                        buf.extend_from_slice(&prefix_len.unwrap_or(0).to_le_bytes());
                    }
                    IndexKeyPart::Expr {
                        expr_sql,
                        inferred_type,
                        collation,
                    } => {
                        buf.push(1u8);
                        let eb = expr_sql.as_bytes();
                        let elen =
                            u32::try_from(eb.len()).map_err(|_| StorageError::CorruptPage {
                                page_id: 0,
                                reason: "functional index expression length exceeds u32::MAX"
                                    .to_owned(),
                            })?;
                        buf.extend_from_slice(&elen.to_le_bytes());
                        buf.extend_from_slice(eb);
                        let (type_tag, type_arg) = encode_col_type_v8(*inferred_type, 0);
                        buf.push(type_tag);
                        buf.extend_from_slice(&type_arg.to_le_bytes());
                        buf.extend_from_slice(&collation.wire_id().to_le_bytes());
                    }
                }
            }
        }
        sections.push((CATALOG_EXT_INDEX_METADATA, buf));
    }

    // 0x0004: column comments (sparse)
    let mut cmt_items: Vec<(&str, u16, &str)> = Vec::new();
    for (storage_key, entry) in entries {
        for (col_idx, col) in entry.schema.columns.iter().enumerate() {
            let c = col.comment();
            if !c.is_empty() {
                let cidx = u16::try_from(col_idx).map_err(|_| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("comment column index {col_idx} exceeds u16::MAX"),
                })?;
                cmt_items.push((storage_key.as_str(), cidx, c));
            }
        }
    }
    if !cmt_items.is_empty() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(cmt_items.len() as u32).to_le_bytes());
        for (skey, cidx, comment) in cmt_items {
            let kb = skey.as_bytes();
            let klen = u16::try_from(kb.len()).map_err(|_| StorageError::CorruptPage {
                page_id: 0,
                reason: format!("storage key '{skey}' length exceeds u16::MAX"),
            })?;
            buf.extend_from_slice(&klen.to_le_bytes());
            buf.extend_from_slice(kb);
            buf.extend_from_slice(&cidx.to_le_bytes());
            let cb = comment.as_bytes();
            let clen = u32::try_from(cb.len()).map_err(|_| StorageError::CorruptPage {
                page_id: 0,
                reason: "column comment length exceeds u32::MAX".to_owned(),
            })?;
            buf.extend_from_slice(&clen.to_le_bytes());
            buf.extend_from_slice(cb);
        }
        sections.push((CATALOG_EXT_COLUMN_COMMENTS, buf));
    }

    // 0x0008: the column attributes that few columns have (sparse)
    if column_extras::any(entries) {
        let mut buf = Vec::new();
        column_extras::encode(&mut buf, entries)?;
        sections.push((CATALOG_EXT_COLUMN_ATTRS, buf));
    }

    // 0x0010: triggers (sparse, omitted when empty so empty V12 catalogs have ext_section_count = 0)
    if !triggers.is_empty() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(triggers.len() as u32).to_le_bytes());
        for (skey, trig) in triggers {
            fn push_str16(buf: &mut Vec<u8>, s: &str, what: &str) -> Result<(), StorageError> {
                let b = s.as_bytes();
                let len = u16::try_from(b.len()).map_err(|_| StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("trigger {what} length {} exceeds u16::MAX", b.len()),
                })?;
                buf.extend_from_slice(&len.to_le_bytes());
                buf.extend_from_slice(b);
                Ok(())
            }
            push_str16(&mut buf, skey, "storage key")?;
            push_str16(&mut buf, &trig.name, "name")?;
            push_str16(&mut buf, &trig.table_name, "table_name")?;
            buf.push(trig.timing as u8);
            buf.push(trig.event as u8);
            buf.extend_from_slice(&trig.action_order.to_le_bytes());
            let bb = trig.body_sql.as_bytes();
            let blen = u32::try_from(bb.len()).map_err(|_| StorageError::CorruptPage {
                page_id: 0,
                reason: "trigger body_sql length exceeds u32::MAX".to_owned(),
            })?;
            buf.extend_from_slice(&blen.to_le_bytes());
            buf.extend_from_slice(bb);
            push_str16(&mut buf, &trig.definer, "definer")?;
            push_str16(&mut buf, &trig.sql_mode, "sql_mode")?;
            buf.extend_from_slice(&trig.created_utc_us.to_le_bytes());
            push_str16(&mut buf, &trig.character_set_client, "character_set_client")?;
            push_str16(&mut buf, &trig.collation_connection, "collation_connection")?;
            push_str16(&mut buf, &trig.database_collation, "database_collation")?;
        }
        sections.push((CATALOG_EXT_TRIGGERS, buf));
    }

    // 0x0020: the table, index and column attributes that few tables have (sparse)
    if table_extras::any(entries) {
        let mut buf = Vec::new();
        table_extras::encode(&mut buf, entries);
        sections.push((CATALOG_EXT_TABLE_ATTRS, buf));
    }

    // 0x0040: an older build refuses the section, and would write keys that do not match.
    if index_rebuild::any_computed(entries) {
        let revision = key_revisions.computed.to_le_bytes().to_vec();
        sections.push((CATALOG_EXT_INDEX_KEYS, revision));
    }

    // 0x0080: column flags (sparse)
    if ddl_extras::any(entries) {
        let mut buf = Vec::new();
        ddl_extras::encode(&mut buf, entries);
        sections.push((CATALOG_EXT_DDL_ATTRS, buf));
    }

    // 0x0100: the same for keys of texts
    if index_rebuild::any_text(entries) {
        let payload = index_rebuild::encode_text_keys(key_revisions.text, entries);
        sections.push((CATALOG_EXT_TEXT_KEYS, payload));
    }

    // 0x0200: index flags (sparse)
    if index_flags::any(entries) {
        let mut buf = Vec::new();
        index_flags::encode(&mut buf, entries);
        sections.push((CATALOG_EXT_INDEX_FLAGS, buf));
    }

    // 0x0400: character sets of databases (sparse)
    if database_charsets::any(database_collations) {
        let mut buf = Vec::new();
        database_charsets::encode(&mut buf, database_collations);
        sections.push((CATALOG_EXT_DATABASE_CHARSETS, buf));
    }

    out.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    for (tag, payload) in sections {
        out.extend_from_slice(&tag.to_le_bytes());
        let plen = u32::try_from(payload.len()).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: format!("catalog TLV section 0x{tag:04x} exceeds u32::MAX"),
        })?;
        out.extend_from_slice(&plen.to_le_bytes());
        out.extend_from_slice(&payload);
    }
    Ok(())
}

fn decode_catalog_ext_tlvs(
    bytes: &[u8],
    pos: &mut usize,
    entries: &mut BTreeMap<String, Arc<CatalogEntry>>,
    triggers: &mut BTreeMap<String, TriggerDef>,
    ver: u32,
    default_db: Option<&str>,
    catalog_root: u32,
) -> Result<SavedRevisions, StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage {
        page_id: catalog_root,
        reason,
    };
    fn read_slice<'a>(
        buf: &'a [u8],
        cursor: &mut usize,
        n: usize,
        catalog_root: u32,
    ) -> Result<&'a [u8], StorageError> {
        let end = cursor
            .checked_add(n)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: catalog_root,
                reason: "catalog TLV offset overflow".to_owned(),
            })?;
        let slice = buf
            .get(*cursor..end)
            .ok_or_else(|| StorageError::CorruptPage {
                page_id: catalog_root,
                reason: format!("catalog TLV truncated at offset {}", *cursor),
            })?;
        *cursor = end;
        Ok(slice)
    }
    macro_rules! read_from {
        ($buf:expr, $cur:expr, $n:expr) => {
            read_slice($buf, $cur, $n, catalog_root)
        };
    }

    let sec_count_b = read_from!(bytes, pos, 4)?;
    let sec_count = u32::from_le_bytes([
        sec_count_b[0],
        sec_count_b[1],
        sec_count_b[2],
        sec_count_b[3],
    ]) as usize;
    let remaining = bytes.len() - *pos;
    if sec_count > remaining / 6 {
        return Err(corrupt(format!(
            "catalog TLV section count {sec_count} exceeds remaining {remaining} bytes"
        )));
    }
    let mut seen_tags = HashSet::with_capacity(sec_count);
    let mut saved = SavedRevisions::default();
    for _ in 0..sec_count {
        let tag_b = read_from!(bytes, pos, 2)?;
        let tag = u16::from_le_bytes([tag_b[0], tag_b[1]]);
        if !seen_tags.insert(tag) {
            return Err(corrupt(format!(
                "duplicate catalog TLV section tag 0x{tag:04x}"
            )));
        }
        let plen_b = read_from!(bytes, pos, 4)?;
        let plen = u32::from_le_bytes([plen_b[0], plen_b[1], plen_b[2], plen_b[3]]) as usize;
        let payload = read_from!(bytes, pos, plen)?;
        let mut tp = 0usize;
        if tag & !build_format::CATALOG_SECTIONS != 0 {
            return Err(corrupt(format!(
                "unknown catalog TLV section tag 0x{tag:04x}"
            )));
        }
        match tag {
            CATALOG_EXT_GENERATED_COLUMNS => {
                let cnt_b = read_from!(payload, &mut tp, 4)?;
                let cnt = u32::from_le_bytes([cnt_b[0], cnt_b[1], cnt_b[2], cnt_b[3]]) as usize;
                if cnt > (payload.len() - tp) / 9 {
                    return Err(corrupt(format!(
                        "generated column TLV count {cnt} exceeds payload bounds"
                    )));
                }
                let mut seen = HashSet::with_capacity(cnt);
                for _ in 0..cnt {
                    let klen_b = read_from!(payload, &mut tp, 2)?;
                    let klen = u16::from_le_bytes([klen_b[0], klen_b[1]]) as usize;
                    let skey = std::str::from_utf8(read_from!(payload, &mut tp, klen)?)
                        .map_err(|e| corrupt(format!("invalid UTF-8 key in TLV 0x0001: {e}")))?;
                    let cidx_b = read_from!(payload, &mut tp, 2)?;
                    let cidx = u16::from_le_bytes([cidx_b[0], cidx_b[1]]) as usize;
                    if !seen.insert((skey, cidx)) {
                        return Err(corrupt(format!(
                            "duplicate generated column entry for '{skey}' col {cidx}"
                        )));
                    }
                    let skind_raw = read_from!(payload, &mut tp, 1)?[0];
                    let storage = GeneratedStorage::from_u8(skind_raw).ok_or_else(|| {
                        corrupt(format!(
                            "invalid generated storage kind {skind_raw} for '{skey}' col {cidx}"
                        ))
                    })?;
                    let elen_b = read_from!(payload, &mut tp, 4)?;
                    let elen =
                        u32::from_le_bytes([elen_b[0], elen_b[1], elen_b[2], elen_b[3]]) as usize;
                    let expr_sql = std::str::from_utf8(read_from!(payload, &mut tp, elen)?)
                        .map_err(|e| corrupt(format!("invalid UTF-8 expr in TLV 0x0001: {e}")))?
                        .to_owned();
                    if expr_sql.trim().is_empty() {
                        return Err(corrupt(format!(
                            "TLV 0x0001 empty generated expression for '{skey}' col {cidx}"
                        )));
                    }
                    let entry = entries.get_mut(skey).map(Arc::make_mut).ok_or_else(|| {
                        corrupt(format!("TLV 0x0001 references unknown table '{skey}'"))
                    })?;
                    let has_default = entry
                        .schema
                        .column_defaults
                        .get(cidx)
                        .is_some_and(Option::is_some);
                    let col = Arc::make_mut(&mut entry.schema)
                        .columns
                        .get_mut(cidx)
                        .ok_or_else(|| {
                            corrupt(format!(
                                "TLV 0x0001 column index {cidx} out of bounds for '{skey}'"
                            ))
                        })?;
                    if col.auto_increment {
                        return Err(corrupt(format!(
                            "TLV 0x0001 generated column '{skey}' col {cidx} cannot be AUTO_INCREMENT"
                        )));
                    }
                    if col.default_current_timestamp {
                        return Err(corrupt(format!(
                            "TLV 0x0001 generated column '{skey}' col {cidx} cannot have DEFAULT CURRENT_TIMESTAMP"
                        )));
                    }
                    if has_default {
                        return Err(corrupt(format!(
                            "TLV 0x0001 generated column '{skey}' col {cidx} cannot have a DEFAULT value"
                        )));
                    }
                    if col.primary_key && storage == GeneratedStorage::Virtual {
                        return Err(corrupt(format!(
                            "TLV 0x0001 VIRTUAL generated column '{skey}' col {cidx} cannot be PRIMARY KEY"
                        )));
                    }
                    col.generated = Some(GeneratedColDef { expr_sql, storage });
                }
            }
            CATALOG_EXT_INDEX_METADATA => {
                let cnt_b = read_from!(payload, &mut tp, 4)?;
                let cnt = u32::from_le_bytes([cnt_b[0], cnt_b[1], cnt_b[2], cnt_b[3]]) as usize;
                if cnt > (payload.len() - tp) / 7 {
                    return Err(corrupt(format!(
                        "index metadata TLV count {cnt} exceeds payload bounds"
                    )));
                }
                let mut seen = HashSet::with_capacity(cnt);
                for _ in 0..cnt {
                    let klen_b = read_from!(payload, &mut tp, 2)?;
                    let klen = u16::from_le_bytes([klen_b[0], klen_b[1]]) as usize;
                    let skey = std::str::from_utf8(read_from!(payload, &mut tp, klen)?)
                        .map_err(|e| corrupt(format!("invalid UTF-8 key in TLV 0x0002: {e}")))?;
                    let ipos_b = read_from!(payload, &mut tp, 2)?;
                    let ipos = u16::from_le_bytes([ipos_b[0], ipos_b[1]]) as usize;
                    if !seen.insert((skey, ipos)) {
                        return Err(corrupt(format!(
                            "duplicate index metadata entry for '{skey}' index {ipos}"
                        )));
                    }
                    let kind_raw = read_from!(payload, &mut tp, 1)?[0];
                    let kind = IndexKind::from_u8(kind_raw).ok_or_else(|| {
                        corrupt(format!(
                            "invalid index kind {kind_raw} for '{skey}' index {ipos}"
                        ))
                    })?;
                    let pcnt_b = read_from!(payload, &mut tp, 2)?;
                    let pcnt = u16::from_le_bytes([pcnt_b[0], pcnt_b[1]]) as usize;
                    if pcnt == 0 {
                        return Err(corrupt(format!(
                            "TLV 0x0002 index '{skey}'[{ipos}] has 0 key parts"
                        )));
                    }
                    if pcnt > (payload.len() - tp) / 7 {
                        return Err(corrupt(format!(
                            "TLV 0x0002 index '{skey}'[{ipos}] key part count {pcnt} exceeds payload bounds"
                        )));
                    }
                    let col_len = entries
                        .get(skey)
                        .ok_or_else(|| {
                            corrupt(format!("TLV 0x0002 references unknown table '{skey}'"))
                        })?
                        .schema
                        .columns
                        .len();
                    let mut parts = Vec::with_capacity(pcnt);
                    for _ in 0..pcnt {
                        let ptag = read_from!(payload, &mut tp, 1)?[0];
                        match ptag {
                            0 => {
                                let cidx_b = read_from!(payload, &mut tp, 2)?;
                                let cidx = u16::from_le_bytes([cidx_b[0], cidx_b[1]]) as usize;
                                if cidx >= col_len {
                                    return Err(corrupt(format!(
                                        "TLV 0x0002 column index {cidx} out of bounds for '{skey}'"
                                    )));
                                }
                                let pl_b = read_from!(payload, &mut tp, 4)?;
                                let pl_raw =
                                    u32::from_le_bytes([pl_b[0], pl_b[1], pl_b[2], pl_b[3]]);
                                parts.push(IndexKeyPart::Column {
                                    col_idx: cidx,
                                    prefix_len: if pl_raw == 0 { None } else { Some(pl_raw) },
                                });
                            }
                            1 => {
                                let elen_b = read_from!(payload, &mut tp, 4)?;
                                let elen = u32::from_le_bytes([
                                    elen_b[0], elen_b[1], elen_b[2], elen_b[3],
                                ]) as usize;
                                let expr_sql =
                                    std::str::from_utf8(read_from!(payload, &mut tp, elen)?)
                                        .map_err(|e| {
                                            corrupt(format!(
                                                "invalid UTF-8 expr in TLV 0x0002: {e}"
                                            ))
                                        })?
                                        .to_owned();
                                let ttag = read_from!(payload, &mut tp, 1)?[0];
                                let targ_b = read_from!(payload, &mut tp, 4)?;
                                let targ = u32::from_le_bytes([
                                    targ_b[0], targ_b[1], targ_b[2], targ_b[3],
                                ]);
                                let (inferred_type, _) =
                                    decode_col_type_v8(ttag, targ, &expr_sql, catalog_root)?;
                                let cid_b = read_from!(payload, &mut tp, 2)?;
                                let cid = u16::from_le_bytes([cid_b[0], cid_b[1]]);
                                let collation = Collation::from_wire_id(cid).ok_or_else(|| {
                                    corrupt(format!(
                                        "unknown collation wire ID {cid} in TLV 0x0002"
                                    ))
                                })?;
                                parts.push(IndexKeyPart::Expr {
                                    expr_sql,
                                    inferred_type,
                                    collation,
                                });
                            }
                            other => {
                                return Err(corrupt(format!(
                                    "unknown index key part tag {other} in TLV 0x0002"
                                )));
                            }
                        }
                    }
                    let entry = entries
                        .get_mut(skey)
                        .map(Arc::make_mut)
                        .expect("checked exists");
                    let idx_unique = entry
                        .schema
                        .indexes
                        .get(ipos)
                        .ok_or_else(|| {
                            corrupt(format!(
                                "TLV 0x0002 index position {ipos} out of bounds for '{skey}'"
                            ))
                        })?
                        .unique;
                    if kind == IndexKind::Fulltext && idx_unique {
                        return Err(corrupt(format!(
                            "TLV 0x0002 FULLTEXT index '{skey}'[{ipos}] cannot be UNIQUE"
                        )));
                    }
                    for part in &parts {
                        match part {
                            IndexKeyPart::Column {
                                col_idx,
                                prefix_len,
                            } => {
                                let col = &entry.schema.columns[*col_idx];
                                if kind == IndexKind::Fulltext {
                                    if prefix_len.is_some() {
                                        return Err(corrupt(format!(
                                            "TLV 0x0002 FULLTEXT index '{skey}'[{ipos}] cannot have prefix length"
                                        )));
                                    }
                                    if !matches!(
                                        col.col_type,
                                        ColumnType::Char(_)
                                            | ColumnType::Varchar(_)
                                            | ColumnType::Text
                                    ) {
                                        return Err(corrupt(format!(
                                            "TLV 0x0002 FULLTEXT index '{skey}'[{ipos}] references non-string column {col_idx}"
                                        )));
                                    }
                                } else if let Some(n) = *prefix_len {
                                    if n == 0 {
                                        return Err(corrupt(format!(
                                            "TLV 0x0002 index '{skey}'[{ipos}] has zero prefix length"
                                        )));
                                    }
                                    let valid = match col.col_type {
                                        ColumnType::Char(m)
                                        | ColumnType::Varchar(m)
                                        | ColumnType::Binary(m)
                                        | ColumnType::VarBinary(m) => n <= m,
                                        ColumnType::Text | ColumnType::Blob => true,
                                        _ => false,
                                    };
                                    if !valid {
                                        return Err(corrupt(format!(
                                            "TLV 0x0002 index '{skey}'[{ipos}] invalid prefix {n} for column type {:?}",
                                            col.col_type
                                        )));
                                    }
                                }
                            }
                            IndexKeyPart::Expr {
                                expr_sql,
                                inferred_type,
                                ..
                            } => {
                                if kind == IndexKind::Fulltext {
                                    return Err(corrupt(format!(
                                        "TLV 0x0002 FULLTEXT index '{skey}'[{ipos}] cannot contain expression key part"
                                    )));
                                }
                                if expr_sql.trim().is_empty() {
                                    return Err(corrupt(format!(
                                        "TLV 0x0002 index '{skey}'[{ipos}] has empty expression key part"
                                    )));
                                }
                                if matches!(inferred_type, ColumnType::Json | ColumnType::Blob) {
                                    return Err(corrupt(format!(
                                        "TLV 0x0002 index '{skey}'[{ipos}] has unsupported expression type {:?}",
                                        inferred_type
                                    )));
                                }
                            }
                        }
                    }
                    let idx = &mut Arc::make_mut(&mut entry.schema).indexes[ipos];
                    idx.kind = kind;
                    idx.key_parts = parts;
                    idx.sync_columns_from_key_parts();
                }
            }
            CATALOG_EXT_COLUMN_COMMENTS => {
                let cnt_b = read_from!(payload, &mut tp, 4)?;
                let cnt = u32::from_le_bytes([cnt_b[0], cnt_b[1], cnt_b[2], cnt_b[3]]) as usize;
                if cnt > (payload.len() - tp) / 8 {
                    return Err(corrupt(format!(
                        "column comment TLV count {cnt} exceeds payload bounds"
                    )));
                }
                let mut seen = HashSet::with_capacity(cnt);
                for _ in 0..cnt {
                    let klen_b = read_from!(payload, &mut tp, 2)?;
                    let klen = u16::from_le_bytes([klen_b[0], klen_b[1]]) as usize;
                    let skey = std::str::from_utf8(read_from!(payload, &mut tp, klen)?)
                        .map_err(|e| corrupt(format!("invalid UTF-8 key in TLV 0x0004: {e}")))?;
                    let cidx_b = read_from!(payload, &mut tp, 2)?;
                    let cidx = u16::from_le_bytes([cidx_b[0], cidx_b[1]]) as usize;
                    if !seen.insert((skey, cidx)) {
                        return Err(corrupt(format!(
                            "duplicate column comment entry for '{skey}' col {cidx}"
                        )));
                    }
                    let clen_b = read_from!(payload, &mut tp, 4)?;
                    let clen =
                        u32::from_le_bytes([clen_b[0], clen_b[1], clen_b[2], clen_b[3]]) as usize;
                    let comment = std::str::from_utf8(read_from!(payload, &mut tp, clen)?)
                        .map_err(|e| corrupt(format!("invalid UTF-8 comment in TLV 0x0004: {e}")))?
                        .to_owned();
                    let entry = entries.get_mut(skey).map(Arc::make_mut).ok_or_else(|| {
                        corrupt(format!("TLV 0x0004 references unknown table '{skey}'"))
                    })?;
                    let col = Arc::make_mut(&mut entry.schema)
                        .columns
                        .get_mut(cidx)
                        .ok_or_else(|| {
                            corrupt(format!(
                                "TLV 0x0004 column index {cidx} out of bounds for '{skey}'"
                            ))
                        })?;
                    col.extra.get_or_insert_with(Default::default).comment = comment;
                }
            }
            CATALOG_EXT_COLUMN_ATTRS => {
                column_extras::decode(payload, &mut tp, entries, catalog_root)?;
            }
            CATALOG_EXT_TABLE_ATTRS => {
                table_extras::decode(payload, &mut tp, entries, catalog_root)?;
            }
            CATALOG_EXT_DDL_ATTRS => {
                ddl_extras::decode(payload, &mut tp, entries, catalog_root)?;
            }
            CATALOG_EXT_INDEX_FLAGS => {
                index_flags::decode(payload, &mut tp, entries, catalog_root)?;
            }
            CATALOG_EXT_DATABASE_CHARSETS => {
                saved.database_charsets =
                    database_charsets::decode(payload, &mut tp, catalog_root)?;
            }
            CATALOG_EXT_INDEX_KEYS => {
                saved.computed = Some(index_rebuild::decode_revision(
                    payload,
                    &mut tp,
                    KeyRevisions::CURRENT.computed,
                    catalog_root,
                )?);
            }
            CATALOG_EXT_TEXT_KEYS => {
                saved.text = Some(index_rebuild::decode_text_keys(
                    payload,
                    &mut tp,
                    entries,
                    catalog_root,
                )?);
            }
            CATALOG_EXT_TRIGGERS if ver >= CATALOG_FORMAT_VERSION_V12 => {
                let eff_default = default_db.unwrap_or(DEFAULT_DATABASE);
                let cnt_b = read_from!(payload, &mut tp, 4)?;
                let cnt = u32::from_le_bytes([cnt_b[0], cnt_b[1], cnt_b[2], cnt_b[3]]) as usize;
                // Minimum record size: 7 * 2B len + 2B timing/event + 4B order + 4B body_len + 8B created = 32B.
                if cnt > (payload.len() - tp) / 32 {
                    return Err(corrupt(format!(
                        "catalog trigger count {cnt} exceeds TLV payload size"
                    )));
                }
                let mut seen_names: HashSet<(String, String)> = HashSet::with_capacity(cnt);
                let mut seen_orders: HashSet<(String, String, u8, u8, u32)> =
                    HashSet::with_capacity(cnt);
                for _ in 0..cnt {
                    let read_str16 = |tp: &mut usize, what: &str| -> Result<String, StorageError> {
                        let lb = read_from!(payload, tp, 2)?;
                        let l = u16::from_le_bytes([lb[0], lb[1]]) as usize;
                        let sb = read_from!(payload, tp, l)?;
                        std::str::from_utf8(sb)
                            .map(str::to_owned)
                            .map_err(|e| corrupt(format!("invalid UTF-8 trigger {what}: {e}")))
                    };
                    let skey = read_str16(&mut tp, "storage key")?;
                    let name = read_str16(&mut tp, "name")?;
                    let table_name = read_str16(&mut tp, "table_name")?;
                    let timing_b = read_from!(payload, &mut tp, 1)?[0];
                    let timing = match timing_b {
                        0 => TriggerTiming::Before,
                        1 => TriggerTiming::After,
                        other => {
                            return Err(corrupt(format!(
                                "invalid trigger timing tag {other} for '{name}'"
                            )));
                        }
                    };
                    let event_b = read_from!(payload, &mut tp, 1)?[0];
                    let event = match event_b {
                        0 => TriggerEvent::Insert,
                        1 => TriggerEvent::Update,
                        2 => TriggerEvent::Delete,
                        other => {
                            return Err(corrupt(format!(
                                "invalid trigger event tag {other} for '{name}'"
                            )));
                        }
                    };
                    let ord_b = read_from!(payload, &mut tp, 4)?;
                    let action_order = u32::from_le_bytes([ord_b[0], ord_b[1], ord_b[2], ord_b[3]]);
                    let body_len_b = read_from!(payload, &mut tp, 4)?;
                    let body_len = u32::from_le_bytes([
                        body_len_b[0],
                        body_len_b[1],
                        body_len_b[2],
                        body_len_b[3],
                    ]) as usize;
                    let body_bytes = read_from!(payload, &mut tp, body_len)?;
                    let body_sql = std::str::from_utf8(body_bytes)
                        .map(str::to_owned)
                        .map_err(|e| corrupt(format!("invalid UTF-8 trigger body_sql: {e}")))?;
                    let definer = read_str16(&mut tp, "definer")?;
                    let sql_mode = read_str16(&mut tp, "sql_mode")?;
                    let cr_b = read_from!(payload, &mut tp, 8)?;
                    let created_utc_us = i64::from_le_bytes([
                        cr_b[0], cr_b[1], cr_b[2], cr_b[3], cr_b[4], cr_b[5], cr_b[6], cr_b[7],
                    ]);
                    let character_set_client = read_str16(&mut tp, "character_set_client")?;
                    let collation_connection = read_str16(&mut tp, "collation_connection")?;
                    let database_collation = read_str16(&mut tp, "database_collation")?;
                    if name.is_empty() || table_name.is_empty() || body_sql.trim().is_empty() {
                        return Err(corrupt(
                            "catalog trigger has empty name, table_name, or body_sql".to_owned(),
                        ));
                    }
                    if name.contains(TABLE_KEY_SEP) || table_name.contains(TABLE_KEY_SEP) {
                        return Err(corrupt(format!(
                            "catalog trigger '{name}' or table '{table_name}' contains key separator"
                        )));
                    }
                    if action_order == 0 {
                        return Err(corrupt(format!(
                            "catalog trigger '{name}' has invalid action_order 0"
                        )));
                    }
                    let (tdb, _) = split_storage_table_key(&skey, eff_default);
                    let expected_skey = encode_storage_table_key(tdb, &name, eff_default);
                    if skey != expected_skey {
                        return Err(corrupt(format!(
                            "catalog trigger storage key '{skey}' does not match canonical key '{expected_skey}'"
                        )));
                    }
                    let tdb_ci = tdb.to_ascii_lowercase();
                    if !seen_names.insert((tdb_ci.clone(), name.to_ascii_lowercase())) {
                        return Err(corrupt(format!("duplicate catalog trigger '{tdb}.{name}'")));
                    }
                    let table_key = encode_storage_table_key(tdb, &table_name, eff_default);
                    if !entries.contains_key(&table_key) {
                        return Err(corrupt(format!(
                            "catalog trigger '{tdb}.{name}' references unknown table '{table_name}'"
                        )));
                    }
                    if !seen_orders.insert((
                        tdb_ci,
                        table_name.clone(),
                        timing_b,
                        event_b,
                        action_order,
                    )) {
                        return Err(corrupt(format!(
                            "duplicate catalog trigger action_order {action_order} on '{tdb}.{table_name}'"
                        )));
                    }
                    if triggers.contains_key(&skey) {
                        return Err(corrupt(format!(
                            "duplicate catalog trigger storage key '{skey}'"
                        )));
                    }
                    triggers.insert(
                        skey,
                        TriggerDef {
                            name,
                            table_name,
                            timing,
                            event,
                            action_order,
                            body_sql,
                            definer,
                            sql_mode,
                            created_utc_us,
                            character_set_client,
                            collation_connection,
                            database_collation,
                        },
                    );
                }
            }
            other => {
                return Err(corrupt(format!(
                    "unknown catalog TLV section tag 0x{other:04x}"
                )));
            }
        }
        if tp != payload.len() {
            return Err(corrupt(format!(
                "trailing {} bytes in catalog TLV section 0x{tag:04x}",
                payload.len() - tp
            )));
        }
    }
    Ok(saved)
}

fn validate_catalog_post_tlvs(
    entries: &BTreeMap<String, Arc<CatalogEntry>>,
    catalog_root: u32,
) -> Result<(), StorageError> {
    let corrupt = |reason: String| StorageError::CorruptPage {
        page_id: catalog_root,
        reason,
    };
    for (skey, entry) in entries {
        for idx in &entry.schema.indexes {
            if idx.key_parts.is_empty() {
                return Err(corrupt(format!(
                    "catalog index '{skey}.{}' has 0 key parts",
                    idx.name
                )));
            }
            if idx.is_fulltext() {
                for part in &idx.key_parts {
                    if let IndexKeyPart::Column { col_idx, .. } = part
                        && entry.schema.columns[*col_idx].is_virtual()
                    {
                        return Err(corrupt(format!(
                            "catalog FULLTEXT index '{skey}.{}' cannot reference VIRTUAL column {col_idx}",
                            idx.name
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn encode_catalog(
    entries: &BTreeMap<String, Arc<CatalogEntry>>,
    pending_drop_roots: &[u32],
    views: &BTreeMap<String, ViewDef>,
    triggers: &BTreeMap<String, TriggerDef>,
    default_db: Option<&str>,
    databases: &BTreeSet<String>,
    database_collations: &BTreeMap<String, NamedCollation>,
    databases_explicit: bool,
    table_stats: &BTreeMap<String, TableStats>,
) -> Result<Vec<u8>, StorageError> {
    encode_catalog_with_revision(
        entries,
        pending_drop_roots,
        views,
        triggers,
        default_db,
        databases,
        database_collations,
        databases_explicit,
        table_stats,
        KeyRevisions::CURRENT,
        &mut FastMap::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_catalog_with_revision(
    entries: &BTreeMap<String, Arc<CatalogEntry>>,
    pending_drop_roots: &[u32],
    views: &BTreeMap<String, ViewDef>,
    triggers: &BTreeMap<String, TriggerDef>,
    default_db: Option<&str>,
    databases: &BTreeSet<String>,
    database_collations: &BTreeMap<String, NamedCollation>,
    databases_explicit: bool,
    table_stats: &BTreeMap<String, TableStats>,
    key_revisions: KeyRevisions,
    record_places: &mut FastMap<u32, usize>,
) -> Result<Vec<u8>, StorageError> {
    let mut out = Vec::with_capacity(
        256 + pending_drop_roots.len() * 4 + databases.len() * 16 + views.len() * 64,
    );
    out.extend_from_slice(&CATALOG_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());

    for (storage_key, entry) in entries {
        record_places.insert(entry.table_id, out.len());
        out.extend_from_slice(&catalog_patch::record_start(storage_key, entry));

        let pk_cols = entry.schema.pk_cols();
        out.extend_from_slice(&(pk_cols.len() as u16).to_le_bytes());
        for &pk_col in pk_cols {
            out.extend_from_slice(&(pk_col as u16).to_le_bytes());
        }

        out.extend_from_slice(&(entry.schema.columns.len() as u16).to_le_bytes());
        for col in &entry.schema.columns {
            let col_name = col.name.as_bytes();
            out.extend_from_slice(&(col_name.len() as u16).to_le_bytes());
            out.extend_from_slice(col_name);

            let (type_tag, type_arg) = encode_col_type_v8(col.col_type, col.temporal_fsp);
            out.push(type_tag);
            out.extend_from_slice(&type_arg.to_le_bytes());

            let mut flags = 0u8;
            if col.not_null {
                flags |= COL_FLAG_NOT_NULL;
            }
            if col.primary_key {
                flags |= COL_FLAG_PRIMARY_KEY;
            }
            if col.auto_increment {
                flags |= COL_FLAG_AUTO_INCREMENT;
            }
            if col.default_current_timestamp {
                flags |= COL_FLAG_DEFAULT_CURRENT_TIMESTAMP;
                flags |= (col.default_current_timestamp_fsp.min(6)
                    << COL_FLAG_DEFAULT_TS_FSP_SHIFT)
                    & COL_FLAG_DEFAULT_TS_FSP_MASK;
            }
            out.push(flags);

            // Catalog v8+: per-column collation, zerofill, display_width, and ENUM/SET values.
            out.extend_from_slice(&col.collation.wire_id().to_le_bytes());
            let mut ext_flags = 0u8;
            if col.zerofill {
                ext_flags |= COL_EXT_ZEROFILL;
            }
            if col.display_width.is_some() {
                ext_flags |= COL_EXT_HAS_DISPLAY_WIDTH;
            }
            out.push(ext_flags);
            if let Some(w) = col.display_width {
                out.push(w);
            }
            if matches!(col.col_type, ColumnType::Enum | ColumnType::Set) {
                let mc = u16::try_from(col.enum_values.len()).map_err(|_| {
                    StorageError::CorruptPage {
                        page_id: 0,
                        reason: format!(
                            "ENUM/SET column '{}' has {} members (exceeds u16::MAX)",
                            col.name,
                            col.enum_values.len()
                        ),
                    }
                })?;
                out.extend_from_slice(&mc.to_le_bytes());
                for member in &col.enum_values {
                    let mb = member.as_bytes();
                    let ml = u16::try_from(mb.len()).map_err(|_| StorageError::CorruptPage {
                        page_id: 0,
                        reason: format!(
                            "ENUM/SET member in column '{}' has {} bytes (exceeds u16::MAX)",
                            col.name,
                            mb.len()
                        ),
                    })?;
                    out.extend_from_slice(&ml.to_le_bytes());
                    out.extend_from_slice(mb);
                }
            }
        }

        out.extend_from_slice(&(entry.schema.indexes.len() as u16).to_le_bytes());
        for idx in &entry.schema.indexes {
            let iname = idx.name.as_bytes();
            out.extend_from_slice(&(iname.len() as u16).to_le_bytes());
            out.extend_from_slice(iname);
            out.push(u8::from(idx.unique));
            out.extend_from_slice(&idx.root_page_id.to_le_bytes());
            out.extend_from_slice(&(idx.columns.len() as u16).to_le_bytes());
            for &cidx in &idx.columns {
                out.extend_from_slice(&(cidx as u16).to_le_bytes());
            }
        }

        // Catalog v3+: column default values (parallel to columns) + foreign key constraints.
        let col_count = entry.schema.columns.len();
        out.extend_from_slice(&(col_count as u16).to_le_bytes());
        for i in 0..col_count {
            match entry.schema.stored_default(i) {
                None => out.push(DEF_TAG_NONE),
                Some(Value::Null) => out.push(DEF_TAG_NULL),
                Some(Value::Int(v)) => {
                    out.push(DEF_TAG_INT);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Some(Value::BigInt(v)) => {
                    out.push(DEF_TAG_BIGINT);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Some(Value::Float(v)) => {
                    out.push(DEF_TAG_FLOAT);
                    out.extend_from_slice(&crate::types::normalize_f64(*v).to_bits().to_le_bytes());
                }
                Some(Value::Text(s)) => {
                    out.push(DEF_TAG_TEXT);
                    let sb = s.as_bytes();
                    out.extend_from_slice(&(sb.len() as u32).to_le_bytes());
                    out.extend_from_slice(sb);
                }
                Some(Value::TinyInt(v)) => {
                    out.push(DEF_TAG_TINYINT);
                    out.push(*v as u8);
                }
                Some(Value::SmallInt(v)) => {
                    out.push(DEF_TAG_SMALLINT);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Some(Value::UInt(v)) => {
                    out.push(DEF_TAG_UINT);
                    out.extend_from_slice(&v.to_le_bytes());
                }
                Some(Value::Float32(v)) => {
                    out.push(DEF_TAG_FLOAT32);
                    out.extend_from_slice(&crate::types::normalize_f32(*v).to_bits().to_le_bytes());
                }
                Some(Value::Time(us)) => {
                    out.push(DEF_TAG_TIME);
                    out.extend_from_slice(&us.to_le_bytes());
                }
                Some(Value::Year(y)) => {
                    out.push(DEF_TAG_YEAR);
                    out.extend_from_slice(&y.to_le_bytes());
                }
                Some(Value::Bit { value, width }) => {
                    out.push(DEF_TAG_BIT);
                    out.push(*width);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                Some(Value::Enum { idx, .. }) => {
                    out.push(DEF_TAG_ENUM);
                    out.extend_from_slice(&idx.to_le_bytes());
                }
                Some(Value::Set { bits, .. }) => {
                    out.push(DEF_TAG_SET);
                    out.extend_from_slice(&bits.to_le_bytes());
                }
                Some(Value::Decimal(d)) => {
                    out.push(if decimal_codec::is_long(*d) {
                        DEF_TAG_LONG_DECIMAL
                    } else {
                        DEF_TAG_DECIMAL
                    });
                    decimal_codec::append(&mut out, *d);
                }
                Some(Value::Date(days)) => {
                    out.push(DEF_TAG_DATE);
                    out.extend_from_slice(&days.to_le_bytes());
                }
                Some(Value::DateTime(us)) => {
                    out.push(DEF_TAG_DATETIME);
                    out.extend_from_slice(&us.to_le_bytes());
                }
                Some(Value::Json(s)) => {
                    out.push(DEF_TAG_JSON);
                    let sb = s.as_bytes();
                    out.extend_from_slice(&(sb.len() as u32).to_le_bytes());
                    out.extend_from_slice(sb);
                }
                Some(Value::Bytes(b)) => {
                    out.push(DEF_TAG_BYTES);
                    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                    out.extend_from_slice(b);
                }
            }
        }

        // Catalog v7+: composite FKs with ON DELETE, ON UPDATE, and optional ref_db + CHECK constraints.
        out.extend_from_slice(&(entry.schema.foreign_keys.len() as u16).to_le_bytes());
        for fk in &entry.schema.foreign_keys {
            let fname = fk.name.as_bytes();
            out.extend_from_slice(&(fname.len() as u16).to_le_bytes());
            out.extend_from_slice(fname);
            out.extend_from_slice(&(fk.columns.len() as u16).to_le_bytes());
            for &cidx in &fk.columns {
                out.extend_from_slice(&(cidx as u16).to_le_bytes());
            }
            let rt = fk.ref_table.as_bytes();
            out.extend_from_slice(&(rt.len() as u16).to_le_bytes());
            out.extend_from_slice(rt);
            for rc_str in &fk.ref_columns {
                let rc = rc_str.as_bytes();
                out.extend_from_slice(&(rc.len() as u16).to_le_bytes());
                out.extend_from_slice(rc);
            }
            out.push(fk.on_delete as u8);
            out.push(fk.on_update as u8);
            let ref_db_bytes = fk.ref_db.as_deref().unwrap_or("").as_bytes();
            out.extend_from_slice(&(ref_db_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(ref_db_bytes);
        }

        out.extend_from_slice(&(entry.schema.check_constraints.len() as u16).to_le_bytes());
        for chk in &entry.schema.check_constraints {
            let cname = chk.name.as_bytes();
            out.extend_from_slice(&(cname.len() as u16).to_le_bytes());
            out.extend_from_slice(cname);
            let expr = chk.expr_sql.as_bytes();
            out.extend_from_slice(&(expr.len() as u32).to_le_bytes());
            out.extend_from_slice(expr);
        }

        // Catalog v8+: table default collation.
        out.extend_from_slice(&entry.schema.default_collation.wire_id().to_le_bytes());
    }

    // Catalog v5+: durable pending-drop B+ tree / overflow roots awaiting bounded reclamation.
    out.extend_from_slice(&(pending_drop_roots.len() as u32).to_le_bytes());
    for &pid in pending_drop_roots {
        out.extend_from_slice(&pid.to_le_bytes());
    }

    // Catalog v6+: persisted default database name and explicit database set.
    let def_bytes = default_db.unwrap_or("").as_bytes();
    out.extend_from_slice(&(def_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(def_bytes);
    out.extend_from_slice(&(databases.len() as u32).to_le_bytes());
    for db in databases {
        let db_bytes = db.as_bytes();
        out.extend_from_slice(&(db_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(db_bytes);
    }
    out.push(u8::from(databases_explicit));

    // Catalog v7+: persisted per-database SQL views (keyed by canonical storage key).
    out.extend_from_slice(&(views.len() as u32).to_le_bytes());
    for (view_key, view) in views {
        let vkey = view_key.as_bytes();
        out.extend_from_slice(&(vkey.len() as u16).to_le_bytes());
        out.extend_from_slice(vkey);
        let def = view.definition_sql.as_bytes();
        out.extend_from_slice(&(def.len() as u32).to_le_bytes());
        out.extend_from_slice(def);
        out.extend_from_slice(&(view.columns.len() as u16).to_le_bytes());
        for col_name in &view.columns {
            let cb = col_name.as_bytes();
            out.extend_from_slice(&(cb.len() as u16).to_le_bytes());
            out.extend_from_slice(cb);
        }
    }

    // Catalog v8+: non-default per-database collations.
    let non_default_db_colls: Vec<(&String, Collation)> = database_collations
        .iter()
        .map(|(db, c)| (db, c.compares))
        .filter(|&(_, c)| c != Collation::Utf8mb4Bin)
        .collect();
    out.extend_from_slice(&(non_default_db_colls.len() as u32).to_le_bytes());
    for (db_name, coll) in non_default_db_colls {
        let db_b = db_name.as_bytes();
        let db_len = u16::try_from(db_b.len()).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "database name '{db_name}' length {} exceeds u16::MAX",
                db_b.len()
            ),
        })?;
        out.extend_from_slice(&db_len.to_le_bytes());
        out.extend_from_slice(db_b);
        out.extend_from_slice(&coll.wire_id().to_le_bytes());
    }

    // Catalog v9+: persisted per-table optimizer statistics (outside `TableSchema`).
    encode_table_stats_section(&mut out, table_stats)?;

    // Catalog v10+: view check options and explicit TEMPTABLE algorithms.
    let check_views: Vec<(&String, &ViewDef)> = views
        .iter()
        .filter(|(_, v)| {
            v.temptable || v.invoker || v.check_option != crate::ast::ViewCheckOption::None
        })
        .collect();
    out.extend_from_slice(&(check_views.len() as u32).to_le_bytes());
    for (view_key, view) in check_views {
        let vk_b = view_key.as_bytes();
        let vk_len = u16::try_from(vk_b.len()).map_err(|_| StorageError::CorruptPage {
            page_id: 0,
            reason: format!(
                "view key '{view_key}' length {} exceeds u16::MAX",
                vk_b.len()
            ),
        })?;
        out.extend_from_slice(&vk_len.to_le_bytes());
        out.extend_from_slice(vk_b);
        let tag = match view.check_option {
            crate::ast::ViewCheckOption::Local => 1u8,
            crate::ast::ViewCheckOption::Cascaded => 2u8,
            crate::ast::ViewCheckOption::None if view.temptable => 4u8,
            crate::ast::ViewCheckOption::None => 0u8,
        };
        out.push(if view.invoker {
            tag | VIEW_TAG_INVOKER
        } else {
            tag
        });
    }

    // Catalog v11/v12+: extensible TLV section directory (generated cols, non-plain index meta, comments, triggers).
    encode_catalog_ext_tlvs(
        &mut out,
        entries,
        triggers,
        database_collations,
        key_revisions,
    )?;

    Ok(out)
}

fn decode_catalog(
    bytes: &[u8],
    total_pages: u32,
    catalog_root: u32,
) -> Result<DecodedCatalog, StorageError> {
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
    if !(CATALOG_FORMAT_VERSION_V1..=CATALOG_FORMAT_VERSION).contains(&ver) {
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

        let pk_index_root_page = if ver >= CATALOG_FORMAT_VERSION_V2 {
            let pkr_b = read_exact_slice(&mut pos, 4)?;
            let pkr = u32::from_le_bytes([pkr_b[0], pkr_b[1], pkr_b[2], pkr_b[3]]);
            if pkr >= total_pages {
                return Err(corrupt(format!(
                    "catalog pk_index_root_page {pkr} out of bounds (total_pages={total_pages})"
                )));
            }
            pkr
        } else {
            INVALID_PAGE_ID
        };

        let nrid_b = read_exact_slice(&mut pos, 8)?;
        let next_row_id = u64::from_le_bytes([
            nrid_b[0], nrid_b[1], nrid_b[2], nrid_b[3], nrid_b[4], nrid_b[5], nrid_b[6], nrid_b[7],
        ]);

        let next_auto_inc = if ver >= CATALOG_FORMAT_VERSION_V4 {
            let nai_b = read_exact_slice(&mut pos, 8)?;
            u64::from_le_bytes([
                nai_b[0], nai_b[1], nai_b[2], nai_b[3], nai_b[4], nai_b[5], nai_b[6], nai_b[7],
            ])
        } else {
            1
        };

        let name_len_b = read_exact_slice(&mut pos, 2)?;
        let name_len = u16::from_le_bytes([name_len_b[0], name_len_b[1]]) as usize;
        let name_bytes = read_exact_slice(&mut pos, name_len)?;
        let storage_key = std::str::from_utf8(name_bytes)
            .map_err(|err| corrupt(format!("invalid UTF-8 table name in catalog: {err}")))?
            .to_owned();
        let name = if let Some((db_part, tbl_part)) = storage_key.split_once(TABLE_KEY_SEP) {
            if ver < CATALOG_FORMAT_VERSION_V6
                || db_part.is_empty()
                || tbl_part.is_empty()
                || tbl_part.contains(TABLE_KEY_SEP)
            {
                return Err(corrupt(format!(
                    "malformed qualified table key '{storage_key}' in catalog payload"
                )));
            }
            tbl_part.to_owned()
        } else {
            storage_key.clone()
        };

        let pk_columns = if ver >= CATALOG_FORMAT_VERSION_V5 {
            let pk_count_b = read_exact_slice(&mut pos, 2)?;
            let pk_count = u16::from_le_bytes([pk_count_b[0], pk_count_b[1]]) as usize;
            let mut pk_cols = Vec::with_capacity(pk_count.min(64));
            for _ in 0..pk_count {
                let cb = read_exact_slice(&mut pos, 2)?;
                pk_cols.push(u16::from_le_bytes([cb[0], cb[1]]) as usize);
            }
            pk_cols
        } else {
            let has_pk = read_exact_slice(&mut pos, 1)?[0];
            let pk_idx_b = read_exact_slice(&mut pos, 2)?;
            let pk_idx_raw = u16::from_le_bytes([pk_idx_b[0], pk_idx_b[1]]) as usize;
            match has_pk {
                0 => Vec::new(),
                1 => vec![pk_idx_raw],
                other => {
                    return Err(corrupt(format!(
                        "invalid catalog has_pk flag {other} for table '{name}'"
                    )));
                }
            }
        };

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
            let (col_type, temporal_fsp) =
                decode_col_type_v8(type_tag, type_arg, &cname, catalog_root)?;

            let flags = read_exact_slice(&mut pos, 1)?[0];
            let default_ts_fsp =
                (flags & COL_FLAG_DEFAULT_TS_FSP_MASK) >> COL_FLAG_DEFAULT_TS_FSP_SHIFT;
            if default_ts_fsp > 6 {
                return Err(corrupt(format!(
                    "invalid catalog CURRENT_TIMESTAMP precision {default_ts_fsp} for column '{cname}'"
                )));
            }
            let default_current_timestamp = (flags & COL_FLAG_DEFAULT_CURRENT_TIMESTAMP) != 0;
            let default_current_timestamp_fsp = if default_current_timestamp {
                default_ts_fsp
            } else {
                0
            };
            // Backwards compatibility for catalogs created before `temporal_fsp` was persisted in
            // `type_arg`: promote a zero column precision to match a non-zero `CURRENT_TIMESTAMP(fsp)`
            // default so `SHOW CREATE TABLE` and logical dumps always re-import cleanly.
            let temporal_fsp = if matches!(col_type, ColumnType::DateTime | ColumnType::Timestamp)
                && temporal_fsp == 0
                && default_current_timestamp_fsp > 0
            {
                default_current_timestamp_fsp
            } else {
                temporal_fsp
            };
            let (collation, zerofill, display_width, enum_values) = if ver
                >= CATALOG_FORMAT_VERSION_V8
            {
                let cid_b = read_exact_slice(&mut pos, 2)?;
                let cid = u16::from_le_bytes([cid_b[0], cid_b[1]]);
                let coll = Collation::from_wire_id(cid).ok_or_else(|| {
                    corrupt(format!(
                        "unknown collation wire ID {cid} for column '{cname}'"
                    ))
                })?;
                let ext = read_exact_slice(&mut pos, 1)?[0];
                let zf = (ext & COL_EXT_ZEROFILL) != 0;
                let dw = if (ext & COL_EXT_HAS_DISPLAY_WIDTH) != 0 {
                    Some(read_exact_slice(&mut pos, 1)?[0])
                } else {
                    None
                };
                let mut members = Vec::new();
                if matches!(col_type, ColumnType::Enum | ColumnType::Set) {
                    let mc_b = read_exact_slice(&mut pos, 2)?;
                    let mc = u16::from_le_bytes([mc_b[0], mc_b[1]]) as usize;
                    let remaining = bytes.len() - pos;
                    if mc > remaining / 2 {
                        return Err(corrupt(format!(
                            "ENUM/SET member count {mc} for column '{cname}' exceeds remaining {remaining} bytes"
                        )));
                    }
                    members.reserve(mc);
                    for _ in 0..mc {
                        let ml_b = read_exact_slice(&mut pos, 2)?;
                        let ml = u16::from_le_bytes([ml_b[0], ml_b[1]]) as usize;
                        let mb = read_exact_slice(&mut pos, ml)?;
                        let ms = std::str::from_utf8(mb)
                            .map_err(|err| {
                                corrupt(format!(
                                    "invalid UTF-8 ENUM/SET value in column '{cname}': {err}"
                                ))
                            })?
                            .to_owned();
                        members.push(ms);
                    }
                }
                (coll, zf, dw, members)
            } else {
                let default_coll = if col_type.is_text_like() {
                    Collation::Utf8mb4Bin
                } else {
                    Collation::Binary
                };
                (default_coll, false, None, Vec::new())
            };
            columns.push(ColumnDef {
                name: cname,
                col_type,
                temporal_fsp,
                not_null: (flags & COL_FLAG_NOT_NULL) != 0,
                primary_key: (flags & COL_FLAG_PRIMARY_KEY) != 0,
                auto_increment: (flags & COL_FLAG_AUTO_INCREMENT) != 0,
                default_current_timestamp,
                default_current_timestamp_fsp,
                collation,
                zerofill,
                display_width,
                enum_values,
                extra: None,
                generated: None,
            });
        }

        let mut seen_pk = HashSet::with_capacity(pk_columns.len());
        for &pk_col in &pk_columns {
            if pk_col >= columns.len() {
                return Err(corrupt(format!(
                    "catalog pk_column {pk_col} out of bounds for table '{name}'"
                )));
            }
            if !seen_pk.insert(pk_col) {
                return Err(corrupt(format!(
                    "duplicate catalog pk_column {pk_col} for table '{name}'"
                )));
            }
        }
        let pk_index = if pk_columns.len() == 1 {
            Some(pk_columns[0])
        } else {
            None
        };

        let mut indexes = Vec::new();
        if ver >= CATALOG_FORMAT_VERSION_V2 {
            let idx_count_b = read_exact_slice(&mut pos, 2)?;
            let idx_count = u16::from_le_bytes([idx_count_b[0], idx_count_b[1]]) as usize;
            indexes.reserve(idx_count);
            for _ in 0..idx_count {
                let iname_len_b = read_exact_slice(&mut pos, 2)?;
                let iname_len = u16::from_le_bytes([iname_len_b[0], iname_len_b[1]]) as usize;
                let iname_bytes = read_exact_slice(&mut pos, iname_len)?;
                let iname = std::str::from_utf8(iname_bytes)
                    .map_err(|err| corrupt(format!("invalid UTF-8 index name in catalog: {err}")))?
                    .to_owned();

                let unique_b = read_exact_slice(&mut pos, 1)?[0];
                if unique_b > 1 {
                    return Err(corrupt(format!(
                        "invalid unique flag {unique_b} for index '{name}.{iname}'"
                    )));
                }
                let iroot_b = read_exact_slice(&mut pos, 4)?;
                let iroot = u32::from_le_bytes([iroot_b[0], iroot_b[1], iroot_b[2], iroot_b[3]]);
                if iroot == INVALID_PAGE_ID || iroot >= total_pages {
                    return Err(corrupt(format!(
                        "catalog index '{name}.{iname}' root_page_id {iroot} out of bounds (total_pages={total_pages})"
                    )));
                }
                let icol_count_b = read_exact_slice(&mut pos, 2)?;
                let icol_count = u16::from_le_bytes([icol_count_b[0], icol_count_b[1]]) as usize;
                if icol_count == 0 && ver < CATALOG_FORMAT_VERSION_V11 {
                    return Err(corrupt(format!(
                        "catalog index '{name}.{iname}' has 0 columns"
                    )));
                }
                let mut icols = Vec::with_capacity(icol_count);
                for _ in 0..icol_count {
                    let cb = read_exact_slice(&mut pos, 2)?;
                    let cidx = u16::from_le_bytes([cb[0], cb[1]]) as usize;
                    if cidx >= columns.len() {
                        return Err(corrupt(format!(
                            "catalog index '{name}.{iname}' column index {cidx} out of bounds"
                        )));
                    }
                    icols.push(cidx);
                }
                indexes.push(IndexDef::plain(iname, icols, unique_b == 1, iroot));
            }
        }

        let mut column_defaults = vec![None; columns.len()];
        let mut foreign_keys = Vec::new();
        if ver >= CATALOG_FORMAT_VERSION_V3 {
            let def_count_b = read_exact_slice(&mut pos, 2)?;
            let def_count = u16::from_le_bytes([def_count_b[0], def_count_b[1]]) as usize;
            if def_count != columns.len() {
                return Err(corrupt(format!(
                    "catalog table '{name}' default count {def_count} != column count {}",
                    columns.len()
                )));
            }
            for (col_idx, slot) in column_defaults.iter_mut().enumerate() {
                let tag = read_exact_slice(&mut pos, 1)?[0];
                *slot = match tag {
                    DEF_TAG_NONE => None,
                    DEF_TAG_NULL => Some(Value::Null),
                    DEF_TAG_INT => {
                        let b = read_exact_slice(&mut pos, 4)?;
                        Some(Value::Int(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))
                    }
                    DEF_TAG_BIGINT => {
                        let b = read_exact_slice(&mut pos, 8)?;
                        Some(Value::BigInt(i64::from_le_bytes([
                            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                        ])))
                    }
                    DEF_TAG_FLOAT => {
                        let b = read_exact_slice(&mut pos, 8)?;
                        let bits =
                            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                        Some(Value::float(f64::from_bits(bits)))
                    }
                    DEF_TAG_TEXT => {
                        let lb = read_exact_slice(&mut pos, 4)?;
                        let slen = u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize;
                        let sb = read_exact_slice(&mut pos, slen)?;
                        let s = std::str::from_utf8(sb)
                            .map_err(|err| {
                                corrupt(format!(
                                    "invalid UTF-8 default value in catalog table '{name}': {err}"
                                ))
                            })?
                            .to_owned();
                        Some(Value::Text(s))
                    }
                    DEF_TAG_TINYINT => {
                        let b = read_exact_slice(&mut pos, 1)?[0];
                        Some(Value::TinyInt(b as i8))
                    }
                    DEF_TAG_SMALLINT => {
                        let b = read_exact_slice(&mut pos, 2)?;
                        Some(Value::SmallInt(i16::from_le_bytes([b[0], b[1]])))
                    }
                    DEF_TAG_UINT => {
                        let b = read_exact_slice(&mut pos, 8)?;
                        Some(Value::UInt(u64::from_le_bytes(
                            b.try_into().expect("8 bytes"),
                        )))
                    }
                    DEF_TAG_FLOAT32 => {
                        let b = read_exact_slice(&mut pos, 4)?;
                        let bits = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                        Some(Value::float32(f32::from_bits(bits)))
                    }
                    DEF_TAG_TIME => {
                        let b = read_exact_slice(&mut pos, 8)?;
                        Some(Value::Time(i64::from_le_bytes(
                            b.try_into().expect("8 bytes"),
                        )))
                    }
                    DEF_TAG_YEAR => {
                        let b = read_exact_slice(&mut pos, 2)?;
                        Some(Value::Year(u16::from_le_bytes([b[0], b[1]])))
                    }
                    DEF_TAG_BIT => {
                        let b = read_exact_slice(&mut pos, 9)?;
                        let width = b[0];
                        let value = u64::from_le_bytes(b[1..9].try_into().expect("8 bytes"));
                        Some(Value::Bit { value, width })
                    }
                    DEF_TAG_ENUM => {
                        let b = read_exact_slice(&mut pos, 2)?;
                        let idx = u16::from_le_bytes([b[0], b[1]]);
                        let label = reconstruct_enum_label(&columns[col_idx].enum_values, idx);
                        Some(Value::Enum { idx, label })
                    }
                    DEF_TAG_SET => {
                        let b = read_exact_slice(&mut pos, 8)?;
                        let bits = u64::from_le_bytes(b.try_into().expect("8 bytes"));
                        let label = reconstruct_set_label(&columns[col_idx].enum_values, bits);
                        Some(Value::Set { bits, label })
                    }
                    DEF_TAG_DECIMAL => {
                        let b = read_exact_slice(&mut pos, decimal_codec::SHORT_LEN)?;
                        Some(Value::Decimal(decimal_codec::read(b)?))
                    }
                    DEF_TAG_LONG_DECIMAL => {
                        let b = read_exact_slice(&mut pos, decimal_codec::LONG_LEN)?;
                        Some(Value::Decimal(decimal_codec::read(b)?))
                    }
                    DEF_TAG_DATE => {
                        let b = read_exact_slice(&mut pos, 4)?;
                        Some(Value::Date(i32::from_le_bytes([b[0], b[1], b[2], b[3]])))
                    }
                    DEF_TAG_DATETIME => {
                        let b = read_exact_slice(&mut pos, 8)?;
                        Some(Value::DateTime(i64::from_le_bytes([
                            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                        ])))
                    }
                    DEF_TAG_JSON => {
                        let lb = read_exact_slice(&mut pos, 4)?;
                        let slen = u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize;
                        let sb = read_exact_slice(&mut pos, slen)?;
                        let s = std::str::from_utf8(sb)
                            .map_err(|err| {
                                corrupt(format!(
                                    "invalid UTF-8 JSON default value in catalog table '{name}': {err}"
                                ))
                            })?
                            .to_owned();
                        Some(Value::Json(s.into_boxed_str()))
                    }
                    DEF_TAG_BYTES => {
                        let lb = read_exact_slice(&mut pos, 4)?;
                        let blen = u32::from_le_bytes([lb[0], lb[1], lb[2], lb[3]]) as usize;
                        let bb = read_exact_slice(&mut pos, blen)?;
                        Some(Value::Bytes(bb.to_vec().into_boxed_slice()))
                    }
                    other => {
                        return Err(corrupt(format!(
                            "unknown default value tag {other} in catalog table '{name}'"
                        )));
                    }
                };
            }

            let fk_count_b = read_exact_slice(&mut pos, 2)?;
            let fk_count = u16::from_le_bytes([fk_count_b[0], fk_count_b[1]]) as usize;
            foreign_keys.reserve(fk_count);
            for _ in 0..fk_count {
                let fn_len_b = read_exact_slice(&mut pos, 2)?;
                let fn_len = u16::from_le_bytes([fn_len_b[0], fn_len_b[1]]) as usize;
                let fn_bytes = read_exact_slice(&mut pos, fn_len)?;
                let fk_name = std::str::from_utf8(fn_bytes)
                    .map_err(|err| corrupt(format!("invalid UTF-8 FK name in catalog: {err}")))?
                    .to_owned();

                if ver >= CATALOG_FORMAT_VERSION_V7 {
                    let fc_count_b = read_exact_slice(&mut pos, 2)?;
                    let fc_count = u16::from_le_bytes([fc_count_b[0], fc_count_b[1]]) as usize;
                    if fc_count == 0 {
                        return Err(corrupt(format!(
                            "catalog FK '{name}.{fk_name}' has 0 columns"
                        )));
                    }
                    let mut fk_cols = Vec::with_capacity(fc_count);
                    for _ in 0..fc_count {
                        let col_b = read_exact_slice(&mut pos, 2)?;
                        let col_idx = u16::from_le_bytes([col_b[0], col_b[1]]) as usize;
                        if col_idx >= columns.len() {
                            return Err(corrupt(format!(
                                "catalog FK '{name}.{fk_name}' column index {col_idx} out of bounds"
                            )));
                        }
                        fk_cols.push(col_idx);
                    }
                    let rt_len_b = read_exact_slice(&mut pos, 2)?;
                    let rt_len = u16::from_le_bytes([rt_len_b[0], rt_len_b[1]]) as usize;
                    let rt_bytes = read_exact_slice(&mut pos, rt_len)?;
                    let ref_table = std::str::from_utf8(rt_bytes)
                        .map_err(|err| {
                            corrupt(format!("invalid UTF-8 FK ref_table in catalog: {err}"))
                        })?
                        .to_owned();
                    let mut ref_columns = Vec::with_capacity(fc_count);
                    for _ in 0..fc_count {
                        let rc_len_b = read_exact_slice(&mut pos, 2)?;
                        let rc_len = u16::from_le_bytes([rc_len_b[0], rc_len_b[1]]) as usize;
                        let rc_bytes = read_exact_slice(&mut pos, rc_len)?;
                        let ref_column = std::str::from_utf8(rc_bytes)
                            .map_err(|err| {
                                corrupt(format!("invalid UTF-8 FK ref_column in catalog: {err}"))
                            })?
                            .to_owned();
                        ref_columns.push(ref_column);
                    }
                    let on_del_b = read_exact_slice(&mut pos, 1)?[0];
                    let on_delete = OnDeleteAction::from_u8(on_del_b).ok_or_else(|| {
                        corrupt(format!(
                            "invalid ON DELETE action tag {on_del_b} for FK '{name}.{fk_name}'"
                        ))
                    })?;
                    let on_upd_b = read_exact_slice(&mut pos, 1)?[0];
                    let on_update = OnDeleteAction::from_u8(on_upd_b).ok_or_else(|| {
                        corrupt(format!(
                            "invalid ON UPDATE action tag {on_upd_b} for FK '{name}.{fk_name}'"
                        ))
                    })?;
                    let rdb_len_b = read_exact_slice(&mut pos, 2)?;
                    let rdb_len = u16::from_le_bytes([rdb_len_b[0], rdb_len_b[1]]) as usize;
                    let ref_db = if rdb_len == 0 {
                        None
                    } else {
                        let rdb_bytes = read_exact_slice(&mut pos, rdb_len)?;
                        let rdb = std::str::from_utf8(rdb_bytes)
                            .map_err(|err| {
                                corrupt(format!("invalid UTF-8 FK ref_db in catalog: {err}"))
                            })?
                            .to_owned();
                        Some(rdb)
                    };
                    foreign_keys.push(ForeignKeyDef {
                        name: fk_name,
                        columns: fk_cols,
                        ref_db,
                        ref_table,
                        ref_columns,
                        on_delete,
                        on_update,
                    });
                } else {
                    let col_b = read_exact_slice(&mut pos, 2)?;
                    let col_idx = u16::from_le_bytes([col_b[0], col_b[1]]) as usize;
                    if col_idx >= columns.len() {
                        return Err(corrupt(format!(
                            "catalog FK '{name}.{fk_name}' column index {col_idx} out of bounds"
                        )));
                    }

                    let rt_len_b = read_exact_slice(&mut pos, 2)?;
                    let rt_len = u16::from_le_bytes([rt_len_b[0], rt_len_b[1]]) as usize;
                    let rt_bytes = read_exact_slice(&mut pos, rt_len)?;
                    let ref_table = std::str::from_utf8(rt_bytes)
                        .map_err(|err| {
                            corrupt(format!("invalid UTF-8 FK ref_table in catalog: {err}"))
                        })?
                        .to_owned();

                    let rc_len_b = read_exact_slice(&mut pos, 2)?;
                    let rc_len = u16::from_le_bytes([rc_len_b[0], rc_len_b[1]]) as usize;
                    let rc_bytes = read_exact_slice(&mut pos, rc_len)?;
                    let ref_column = std::str::from_utf8(rc_bytes)
                        .map_err(|err| {
                            corrupt(format!("invalid UTF-8 FK ref_column in catalog: {err}"))
                        })?
                        .to_owned();

                    let on_del_b = read_exact_slice(&mut pos, 1)?[0];
                    let on_delete = OnDeleteAction::from_u8(on_del_b).ok_or_else(|| {
                        corrupt(format!(
                            "invalid ON DELETE action tag {on_del_b} for FK '{name}.{fk_name}'"
                        ))
                    })?;

                    let ref_db = if ver >= CATALOG_FORMAT_VERSION_V6 {
                        let rdb_len_b = read_exact_slice(&mut pos, 2)?;
                        let rdb_len = u16::from_le_bytes([rdb_len_b[0], rdb_len_b[1]]) as usize;
                        if rdb_len == 0 {
                            None
                        } else {
                            let rdb_bytes = read_exact_slice(&mut pos, rdb_len)?;
                            let rdb = std::str::from_utf8(rdb_bytes)
                                .map_err(|err| {
                                    corrupt(format!("invalid UTF-8 FK ref_db in catalog: {err}"))
                                })?
                                .to_owned();
                            Some(rdb)
                        }
                    } else {
                        None
                    };

                    foreign_keys.push(ForeignKeyDef {
                        name: fk_name,
                        columns: vec![col_idx],
                        ref_db,
                        ref_table,
                        ref_columns: vec![ref_column],
                        on_delete,
                        on_update: OnDeleteAction::Restrict,
                    });
                }
            }
        }

        let mut check_constraints = Vec::new();
        if ver >= CATALOG_FORMAT_VERSION_V7 {
            let chk_count_b = read_exact_slice(&mut pos, 2)?;
            let chk_count = u16::from_le_bytes([chk_count_b[0], chk_count_b[1]]) as usize;
            check_constraints.reserve(chk_count);
            for _ in 0..chk_count {
                let cn_len_b = read_exact_slice(&mut pos, 2)?;
                let cn_len = u16::from_le_bytes([cn_len_b[0], cn_len_b[1]]) as usize;
                let cn_bytes = read_exact_slice(&mut pos, cn_len)?;
                let cname = std::str::from_utf8(cn_bytes)
                    .map_err(|err| corrupt(format!("invalid UTF-8 CHECK name in catalog: {err}")))?
                    .to_owned();
                let ex_len_b = read_exact_slice(&mut pos, 4)?;
                let ex_len =
                    u32::from_le_bytes([ex_len_b[0], ex_len_b[1], ex_len_b[2], ex_len_b[3]])
                        as usize;
                let ex_bytes = read_exact_slice(&mut pos, ex_len)?;
                let expr_sql = std::str::from_utf8(ex_bytes)
                    .map_err(|err| corrupt(format!("invalid UTF-8 CHECK expr in catalog: {err}")))?
                    .to_owned();
                check_constraints.push(CheckConstraintDef {
                    name: cname,
                    expr_sql,
                    enforced: true,
                });
            }
        }

        let default_collation = if ver >= CATALOG_FORMAT_VERSION_V8 {
            let cid_b = read_exact_slice(&mut pos, 2)?;
            let cid = u16::from_le_bytes([cid_b[0], cid_b[1]]);
            Collation::from_wire_id(cid).ok_or_else(|| {
                corrupt(format!(
                    "unknown default collation wire ID {cid} for table '{name}'"
                ))
            })?
        } else {
            Collation::Utf8mb4Bin
        };

        let mut schema = TableSchema {
            name: name.clone(),
            columns,
            pk_index,
            pk_columns,
            indexes,
            column_defaults,
            foreign_keys,
            check_constraints,
            default_collation,
            extra: None,
        };
        schema.sort_checks();
        if entries
            .insert(
                storage_key.clone(),
                Arc::new(CatalogEntry {
                    table_id,
                    schema: Arc::new(schema),
                    layout_mode,
                    root_page_id,
                    pk_index_root_page,
                    next_row_id,
                    next_auto_inc,
                }),
            )
            .is_some()
        {
            return Err(corrupt(format!(
                "duplicate table '{storage_key}' in catalog payload"
            )));
        }
    }

    let mut pending_drop_roots = Vec::new();
    if ver >= CATALOG_FORMAT_VERSION_V5 && pos < bytes.len() {
        let pd_count_b = read_exact_slice(&mut pos, 4)?;
        let pd_count =
            u32::from_le_bytes([pd_count_b[0], pd_count_b[1], pd_count_b[2], pd_count_b[3]])
                as usize;
        let remaining = bytes.len() - pos;
        if pd_count > remaining / 4 {
            return Err(corrupt(format!(
                "catalog pending_drop_roots count {pd_count} exceeds remaining {remaining} bytes"
            )));
        }
        pending_drop_roots.reserve(pd_count);
        let mut seen_pending = HashSet::with_capacity(pd_count);
        for _ in 0..pd_count {
            let pid_b = read_exact_slice(&mut pos, 4)?;
            let pid = u32::from_le_bytes([pid_b[0], pid_b[1], pid_b[2], pid_b[3]]);
            if pid == INVALID_PAGE_ID || pid >= total_pages {
                return Err(corrupt(format!(
                    "catalog pending_drop_root {pid} out of bounds (total_pages={total_pages})"
                )));
            }
            if !seen_pending.insert(pid) {
                return Err(corrupt(format!(
                    "duplicate catalog pending_drop_root {pid}"
                )));
            }
            pending_drop_roots.push(pid);
        }
    }

    let (default_db, databases, databases_explicit) = if ver >= CATALOG_FORMAT_VERSION_V6 {
        let def_len_b = read_exact_slice(&mut pos, 2)?;
        let def_len = u16::from_le_bytes([def_len_b[0], def_len_b[1]]) as usize;
        let default_db = if def_len == 0 {
            None
        } else {
            let def_bytes = read_exact_slice(&mut pos, def_len)?;
            let def_s = std::str::from_utf8(def_bytes)
                .map_err(|err| corrupt(format!("invalid UTF-8 default_db in catalog: {err}")))?
                .to_owned();
            // Only `information_schema` has always been forbidden on disk; permit a legacy
            // pre-Block-O physical `performance_schema` entry so upgraded data dirs still open.
            if def_s.contains(TABLE_KEY_SEP) || is_information_schema_name(&def_s) {
                return Err(corrupt(format!("invalid default_db '{def_s}' in catalog")));
            }
            Some(def_s)
        };
        let db_count_b = read_exact_slice(&mut pos, 4)?;
        let db_count =
            u32::from_le_bytes([db_count_b[0], db_count_b[1], db_count_b[2], db_count_b[3]])
                as usize;
        let remaining = bytes.len() - pos;
        if db_count > remaining / 2 {
            return Err(corrupt(format!(
                "catalog database count {db_count} exceeds remaining {remaining} bytes"
            )));
        }
        let mut dbs = BTreeSet::new();
        let mut seen_lower = HashSet::with_capacity(db_count);
        for _ in 0..db_count {
            let dlen_b = read_exact_slice(&mut pos, 2)?;
            let dlen = u16::from_le_bytes([dlen_b[0], dlen_b[1]]) as usize;
            if dlen == 0 {
                return Err(corrupt("empty database name in catalog payload".to_owned()));
            }
            let dbytes = read_exact_slice(&mut pos, dlen)?;
            let db_name = std::str::from_utf8(dbytes)
                .map_err(|err| corrupt(format!("invalid UTF-8 database name in catalog: {err}")))?
                .to_owned();
            if db_name.contains(TABLE_KEY_SEP) || is_information_schema_name(&db_name) {
                return Err(corrupt(format!(
                    "invalid database name '{db_name}' in catalog payload"
                )));
            }
            if !seen_lower.insert(db_name.to_ascii_lowercase()) {
                return Err(corrupt(format!(
                    "duplicate database '{db_name}' in catalog payload"
                )));
            }
            dbs.insert(db_name);
        }
        let explicit = if pos < bytes.len() {
            match read_exact_slice(&mut pos, 1)?[0] {
                0 => false,
                1 => true,
                other => {
                    return Err(corrupt(format!(
                        "invalid databases_explicit flag {other} in catalog payload"
                    )));
                }
            }
        } else {
            true
        };
        (default_db, dbs, explicit)
    } else {
        let mut dbs = BTreeSet::new();
        dbs.insert(DEFAULT_DATABASE.to_owned());
        (None, dbs, false)
    };

    let mut views = BTreeMap::new();
    if ver >= CATALOG_FORMAT_VERSION_V7 && pos < bytes.len() {
        let v_count_b = read_exact_slice(&mut pos, 4)?;
        let v_count =
            u32::from_le_bytes([v_count_b[0], v_count_b[1], v_count_b[2], v_count_b[3]]) as usize;
        for _ in 0..v_count {
            let vn_len_b = read_exact_slice(&mut pos, 2)?;
            let vn_len = u16::from_le_bytes([vn_len_b[0], vn_len_b[1]]) as usize;
            let vn_bytes = read_exact_slice(&mut pos, vn_len)?;
            let view_key = std::str::from_utf8(vn_bytes)
                .map_err(|err| corrupt(format!("invalid UTF-8 view name in catalog: {err}")))?
                .to_owned();
            let vname = if let Some((db_part, v_part)) = view_key.split_once(TABLE_KEY_SEP) {
                if db_part.is_empty() || v_part.is_empty() || v_part.contains(TABLE_KEY_SEP) {
                    return Err(corrupt(format!(
                        "malformed qualified view key '{view_key}' in catalog payload"
                    )));
                }
                v_part.to_owned()
            } else {
                view_key.clone()
            };
            let def_len_b = read_exact_slice(&mut pos, 4)?;
            let def_len =
                u32::from_le_bytes([def_len_b[0], def_len_b[1], def_len_b[2], def_len_b[3]])
                    as usize;
            let def_bytes = read_exact_slice(&mut pos, def_len)?;
            let definition_sql = std::str::from_utf8(def_bytes)
                .map_err(|err| corrupt(format!("invalid UTF-8 view definition in catalog: {err}")))?
                .to_owned();
            let vc_count_b = read_exact_slice(&mut pos, 2)?;
            let vc_count = u16::from_le_bytes([vc_count_b[0], vc_count_b[1]]) as usize;
            let mut vcols = Vec::with_capacity(vc_count);
            for _ in 0..vc_count {
                let c_len_b = read_exact_slice(&mut pos, 2)?;
                let c_len = u16::from_le_bytes([c_len_b[0], c_len_b[1]]) as usize;
                let c_bytes = read_exact_slice(&mut pos, c_len)?;
                let cname = std::str::from_utf8(c_bytes)
                    .map_err(|err| corrupt(format!("invalid UTF-8 view column in catalog: {err}")))?
                    .to_owned();
                vcols.push(cname);
            }
            if views
                .insert(
                    view_key.clone(),
                    ViewDef {
                        name: vname,
                        definition_sql,
                        columns: vcols,
                        check_option: crate::ast::ViewCheckOption::None,
                        temptable: false,
                        invoker: false,
                    },
                )
                .is_some()
            {
                return Err(corrupt(format!(
                    "duplicate view '{view_key}' in catalog payload"
                )));
            }
        }
    }

    let mut database_collations = BTreeMap::new();
    if ver >= CATALOG_FORMAT_VERSION_V8 && pos < bytes.len() {
        let dc_count_b = read_exact_slice(&mut pos, 4)?;
        let dc_count =
            u32::from_le_bytes([dc_count_b[0], dc_count_b[1], dc_count_b[2], dc_count_b[3]])
                as usize;
        let remaining = bytes.len() - pos;
        if dc_count > remaining / 5 {
            return Err(corrupt(format!(
                "catalog database collation count {dc_count} exceeds remaining {remaining} bytes"
            )));
        }
        let mut seen_lower = HashSet::with_capacity(dc_count);
        for _ in 0..dc_count {
            let db_len_b = read_exact_slice(&mut pos, 2)?;
            let db_len = u16::from_le_bytes([db_len_b[0], db_len_b[1]]) as usize;
            if db_len == 0 {
                return Err(corrupt(
                    "empty database name in collation map of catalog payload".to_owned(),
                ));
            }
            let db_bytes = read_exact_slice(&mut pos, db_len)?;
            let db_name = std::str::from_utf8(db_bytes)
                .map_err(|err| {
                    corrupt(format!(
                        "invalid UTF-8 database name in collation map: {err}"
                    ))
                })?
                .to_owned();
            if db_name.contains(TABLE_KEY_SEP)
                || is_information_schema_name(&db_name)
                || is_performance_schema_name(&db_name)
            {
                return Err(corrupt(format!(
                    "invalid database name '{db_name}' in collation map"
                )));
            }
            if !seen_lower.insert(db_name.to_ascii_lowercase()) {
                return Err(corrupt(format!(
                    "duplicate database '{db_name}' in collation map"
                )));
            }
            let cid_b = read_exact_slice(&mut pos, 2)?;
            let cid = u16::from_le_bytes([cid_b[0], cid_b[1]]);
            let coll = Collation::from_wire_id(cid).ok_or_else(|| {
                corrupt(format!(
                    "unknown collation wire ID {cid} for database '{db_name}'"
                ))
            })?;
            if coll != Collation::Utf8mb4Bin {
                database_collations.insert(db_name, coll.into());
            }
        }
    }

    let mut table_stats = BTreeMap::new();
    if ver >= CATALOG_FORMAT_VERSION_V9 && pos < bytes.len() {
        let mut decoded_stats = decode_table_stats_section(bytes, &mut pos, catalog_root)?;
        decoded_stats.retain(|k, _| entries.contains_key(k));
        table_stats = decoded_stats;
    }

    if ver >= CATALOG_FORMAT_VERSION_V10 && pos < bytes.len() {
        let cv_count_b = read_exact_slice(&mut pos, 4)?;
        let cv_count =
            u32::from_le_bytes([cv_count_b[0], cv_count_b[1], cv_count_b[2], cv_count_b[3]])
                as usize;
        let remaining = bytes.len() - pos;
        if cv_count > remaining / 3 {
            return Err(corrupt(format!(
                "catalog view check_option count {cv_count} exceeds remaining {remaining} bytes"
            )));
        }
        let mut seen_view_keys = std::collections::HashSet::with_capacity(cv_count);
        for _ in 0..cv_count {
            let vk_len_b = read_exact_slice(&mut pos, 2)?;
            let vk_len = u16::from_le_bytes([vk_len_b[0], vk_len_b[1]]) as usize;
            let vk_bytes = read_exact_slice(&mut pos, vk_len)?;
            let view_key = std::str::from_utf8(vk_bytes).map_err(|err| {
                corrupt(format!(
                    "invalid UTF-8 view key in check_option section: {err}"
                ))
            })?;
            if !seen_view_keys.insert(view_key) {
                return Err(corrupt(format!(
                    "duplicate view check_option entry for view '{view_key}'"
                )));
            }
            let tag = read_exact_slice(&mut pos, 1)?[0];
            let opt = match tag & !VIEW_TAG_INVOKER {
                0 if tag != 0 => crate::ast::ViewCheckOption::None,
                1 => crate::ast::ViewCheckOption::Local,
                2 => crate::ast::ViewCheckOption::Cascaded,
                4 => crate::ast::ViewCheckOption::None,
                _ => {
                    return Err(corrupt(format!(
                        "unknown view check_option tag {tag} for view '{view_key}'"
                    )));
                }
            };
            let Some(v) = views.get_mut(view_key) else {
                return Err(corrupt(format!(
                    "view check_option entry references unknown view '{view_key}'"
                )));
            };
            v.check_option = opt;
            v.temptable = tag & 4 != 0;
            v.invoker = tag & VIEW_TAG_INVOKER != 0;
        }
    }

    let mut triggers = BTreeMap::new();
    let mut saved = SavedRevisions::default();
    if ver >= CATALOG_FORMAT_VERSION_V11 {
        saved = decode_catalog_ext_tlvs(
            bytes,
            &mut pos,
            &mut entries,
            &mut triggers,
            ver,
            default_db.as_deref(),
            catalog_root,
        )?;
        database_charsets::merge(
            &mut database_collations,
            std::mem::take(&mut saved.database_charsets),
            &databases,
            catalog_root,
        )?;
    }

    validate_catalog_post_tlvs(&entries, catalog_root)?;
    let key_revisions = saved.or_first(&entries);
    index_rebuild::mark_old_keys(&mut entries, key_revisions);

    if pos != bytes.len() {
        return Err(corrupt(format!(
            "trailing {} bytes in catalog payload",
            bytes.len() - pos
        )));
    }
    Ok(DecodedCatalog {
        entries,
        views,
        triggers,
        pending_drop_roots,
        databases,
        database_collations,
        table_stats,
        default_db,
        databases_explicit,
        key_revisions,
    })
}

/// Writes the catalog into the pages `pids`, and into new ones if it needs more. Of the given
/// pages, only those whose content changes are written.
fn write_catalog_pages<P: PageAccess + ?Sized>(
    pager: &mut P,
    payload: &[u8],
    mut pids: Vec<u32>,
) -> Result<u32, StorageError> {
    debug_assert!(!payload.is_empty());
    let num_pages = payload.len().div_ceil(CATALOG_PAGE_CAPACITY);
    let existing = pids.len();
    debug_assert!(existing <= num_pages);
    while pids.len() < num_pages {
        pids.push(pager.alloc_page()?);
    }

    let total_len = u32::try_from(payload.len()).map_err(|_| StorageError::CorruptPage {
        page_id: 0,
        reason: "catalog payload exceeds u32::MAX".to_owned(),
    })?;

    for (i, chunk) in payload.chunks(CATALOG_PAGE_CAPACITY).enumerate() {
        let pid = pids[i];
        let mut header = PageHeader::new(PageType::CatalogPage, pid);
        header.aux0 = chunk.len() as u32;
        header.aux1 = pids.get(i + 1).copied().unwrap_or(INVALID_PAGE_ID);
        header.aux2 = if i == 0 { total_len } else { 0 };
        let content = PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + chunk.len();
        if i < existing {
            let page = pager.read_page(pid)?;
            let old = PageHeader::decode(page, pid)?;
            if (old.aux0, old.aux1, old.aux2) == (header.aux0, header.aux1, header.aux2)
                && page[content.clone()] == *chunk
            {
                continue;
            }
        }
        let mut page = Box::new([0u8; PAGE_SIZE]);
        header.encode(page.as_mut());
        page[content].copy_from_slice(chunk);
        pager.write_page(pid, page)?;
    }

    Ok(pids[0])
}

fn read_catalog_pages<P: PageAccess + ?Sized>(
    pager: &mut P,
    head: u32,
) -> Result<(Vec<u8>, Vec<u32>), StorageError> {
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
        let page = pager.read_page(cur)?;
        let header = PageHeader::decode(page, cur)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_catalog_supports_v2_v3_and_v4_roundtrip() {
        // 1. Construct a synthetic v2 catalog payload (no defaults, no foreign keys, no next_auto_inc).
        let mut v2 = Vec::new();
        v2.extend_from_slice(&CATALOG_FORMAT_VERSION_V2.to_le_bytes());
        v2.extend_from_slice(&1u32.to_le_bytes()); // 1 table
        v2.extend_from_slice(&1u32.to_le_bytes()); // table_id
        v2.push(TableLayoutMode::Clustered as u8);
        v2.extend_from_slice(&2u32.to_le_bytes()); // root_page_id
        v2.extend_from_slice(&0u32.to_le_bytes()); // pk_index_root_page
        v2.extend_from_slice(&1u64.to_le_bytes()); // next_row_id
        v2.extend_from_slice(&5u16.to_le_bytes());
        v2.extend_from_slice(b"items");
        v2.push(1u8); // has_pk
        v2.extend_from_slice(&0u16.to_le_bytes()); // pk_idx = 0
        v2.extend_from_slice(&1u16.to_le_bytes()); // 1 column
        v2.extend_from_slice(&2u16.to_le_bytes());
        v2.extend_from_slice(b"id");
        v2.push(COL_TYPE_INT);
        v2.extend_from_slice(&0u32.to_le_bytes());
        v2.push(COL_FLAG_NOT_NULL | COL_FLAG_PRIMARY_KEY);
        v2.extend_from_slice(&0u16.to_le_bytes()); // 0 indexes

        let decoded_v2 = decode_catalog(&v2, 8, 1).expect("v2 catalog decodes cleanly");
        assert!(decoded_v2.pending_drop_roots.is_empty());
        assert!(decoded_v2.views.is_empty());
        assert!(!decoded_v2.databases_explicit);
        let entry = decoded_v2.entries.get("items").expect("items table");
        assert_eq!(entry.schema.columns.len(), 1);
        assert_eq!(entry.schema.pk_index, Some(0));
        assert_eq!(entry.schema.pk_columns, vec![0]);
        assert_eq!(entry.schema.column_defaults, vec![None]);
        assert!(entry.schema.foreign_keys.is_empty());
        assert_eq!(entry.next_auto_inc, 1);
        assert!(!entry.schema.columns[0].auto_increment);
        assert!(!entry.schema.columns[0].default_current_timestamp);
        assert_eq!(entry.schema.columns[0].default_current_timestamp_fsp, 0);

        // 2. Construct a synthetic v3 catalog payload (with text default tag=5 and foreign key, no next_auto_inc).
        let mut v3 = Vec::new();
        v3.extend_from_slice(&CATALOG_FORMAT_VERSION_V3.to_le_bytes());
        v3.extend_from_slice(&1u32.to_le_bytes()); // 1 table
        v3.extend_from_slice(&1u32.to_le_bytes()); // table_id
        v3.push(TableLayoutMode::Clustered as u8);
        v3.extend_from_slice(&2u32.to_le_bytes()); // root_page_id
        v3.extend_from_slice(&0u32.to_le_bytes()); // pk_index_root_page
        v3.extend_from_slice(&1u64.to_le_bytes()); // next_row_id
        v3.extend_from_slice(&5u16.to_le_bytes());
        v3.extend_from_slice(b"items");
        v3.push(1u8); // has_pk
        v3.extend_from_slice(&0u16.to_le_bytes()); // pk_idx = 0
        v3.extend_from_slice(&2u16.to_le_bytes()); // 2 columns
        v3.extend_from_slice(&2u16.to_le_bytes());
        v3.extend_from_slice(b"id");
        v3.push(COL_TYPE_INT);
        v3.extend_from_slice(&0u32.to_le_bytes());
        v3.push(COL_FLAG_NOT_NULL | COL_FLAG_PRIMARY_KEY);
        v3.extend_from_slice(&4u16.to_le_bytes());
        v3.extend_from_slice(b"name");
        v3.push(COL_TYPE_VARCHAR);
        v3.extend_from_slice(&32u32.to_le_bytes());
        v3.push(0);
        v3.extend_from_slice(&0u16.to_le_bytes()); // 0 indexes
        // v3 column defaults: col 0 = Int(42), col 1 = Text("ok")
        v3.extend_from_slice(&2u16.to_le_bytes());
        v3.push(DEF_TAG_INT);
        v3.extend_from_slice(&42i32.to_le_bytes());
        v3.push(DEF_TAG_TEXT);
        v3.extend_from_slice(&2u32.to_le_bytes());
        v3.extend_from_slice(b"ok");
        // v3 foreign keys: 0
        v3.extend_from_slice(&0u16.to_le_bytes());

        let decoded_v3 = decode_catalog(&v3, 8, 1).expect("v3 catalog decodes cleanly");
        assert!(decoded_v3.pending_drop_roots.is_empty());
        assert!(decoded_v3.views.is_empty());
        let e3 = decoded_v3.entries.get("items").expect("items v3");
        assert_eq!(e3.next_auto_inc, 1);
        assert_eq!(e3.schema.pk_index, Some(0));
        assert_eq!(e3.schema.pk_columns, vec![0]);
        assert_eq!(
            e3.schema.column_defaults,
            vec![Some(Value::Int(42)), Some(Value::Text("ok".to_owned()))]
        );

        // 3. Construct a synthetic v4 catalog payload (with next_auto_inc and legacy has_pk/pk_idx).
        let mut v4 = Vec::new();
        v4.extend_from_slice(&CATALOG_FORMAT_VERSION_V4.to_le_bytes());
        v4.extend_from_slice(&1u32.to_le_bytes()); // 1 table
        v4.extend_from_slice(&3u32.to_le_bytes()); // table_id
        v4.push(TableLayoutMode::Clustered as u8);
        v4.extend_from_slice(&2u32.to_le_bytes()); // root_page_id
        v4.extend_from_slice(&0u32.to_le_bytes()); // pk_index_root_page
        v4.extend_from_slice(&1u64.to_le_bytes()); // next_row_id
        v4.extend_from_slice(&99u64.to_le_bytes()); // next_auto_inc
        v4.extend_from_slice(&5u16.to_le_bytes());
        v4.extend_from_slice(b"users");
        v4.push(1u8); // legacy has_pk
        v4.extend_from_slice(&0u16.to_le_bytes()); // legacy pk_idx = 0
        v4.extend_from_slice(&1u16.to_le_bytes()); // 1 column
        v4.extend_from_slice(&2u16.to_le_bytes());
        v4.extend_from_slice(b"id");
        v4.push(COL_TYPE_BIGINT);
        v4.extend_from_slice(&0u32.to_le_bytes());
        v4.push(COL_FLAG_NOT_NULL | COL_FLAG_PRIMARY_KEY | COL_FLAG_AUTO_INCREMENT);
        v4.extend_from_slice(&0u16.to_le_bytes()); // 0 indexes
        v4.extend_from_slice(&1u16.to_le_bytes()); // 1 default slot
        v4.push(DEF_TAG_NONE);
        v4.extend_from_slice(&0u16.to_le_bytes()); // 0 FKs

        let decoded_v4 = decode_catalog(&v4, 8, 1).expect("v4 catalog decodes cleanly");
        assert!(decoded_v4.pending_drop_roots.is_empty());
        assert!(decoded_v4.views.is_empty());
        let e4 = decoded_v4.entries.get("users").expect("users v4");
        assert_eq!(e4.next_auto_inc, 99);
        assert_eq!(e4.schema.pk_index, Some(0));
        assert_eq!(e4.schema.pk_columns, vec![0]);
        assert!(e4.schema.columns[0].auto_increment);

        // 4. Round-trip through v5 encoder/decoder with single-column PK, composite PK, and heap tables.
        let mut v5_entries = BTreeMap::new();
        let d_val = crate::types::parse_date_str("2026-12-17").unwrap();
        let dt_val = crate::types::parse_datetime_str("2026-12-17 09:30:00").unwrap();
        let v5_schema = TableSchema {
            name: "orders".to_owned(),
            columns: vec![
                ColumnDef {
                    name: "id".to_owned(),
                    col_type: ColumnType::BigInt,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: true,
                    auto_increment: true,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "active".to_owned(),
                    col_type: ColumnType::TinyInt,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "amount".to_owned(),
                    col_type: ColumnType::Decimal {
                        precision: 12,
                        scale: 2,
                    },
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "order_date".to_owned(),
                    col_type: ColumnType::Date,
                    temporal_fsp: 0,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "updated_at".to_owned(),
                    col_type: ColumnType::DateTime,
                    temporal_fsp: 6,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "created_at".to_owned(),
                    col_type: ColumnType::Timestamp,
                    temporal_fsp: 3,
                    not_null: true,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: true,
                    default_current_timestamp_fsp: 3,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "notes".to_owned(),
                    col_type: ColumnType::Text,
                    temporal_fsp: 0,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
            ],
            pk_index: Some(0),
            pk_columns: vec![0],
            indexes: Vec::new(),
            column_defaults: vec![
                None,
                Some(Value::TinyInt(1)),
                Some(Value::Decimal(crate::types::DecimalVal::new(1999, 2))),
                Some(Value::Date(d_val)),
                Some(Value::DateTime(dt_val)),
                None,
                Some(Value::Text("memo".to_owned())),
            ],
            foreign_keys: vec![ForeignKeyDef {
                name: "fk_self".to_owned(),
                columns: vec![0],
                ref_db: None,
                ref_table: "orders".to_owned(),
                ref_columns: vec!["id".to_owned()],
                on_delete: OnDeleteAction::Cascade,
                on_update: OnDeleteAction::SetNull,
            }],
            check_constraints: vec![CheckConstraintDef {
                name: "orders_chk_1".to_owned(),
                expr_sql: "active >= 0".to_owned(),
                enforced: true,
            }],
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        };
        v5_entries.insert(
            "orders".to_owned(),
            Arc::new(CatalogEntry {
                table_id: 7,
                schema: Arc::new(v5_schema),
                layout_mode: TableLayoutMode::Clustered,
                root_page_id: 2,
                pk_index_root_page: 0,
                next_row_id: 1,
                next_auto_inc: 42,
            }),
        );
        let comp_schema = TableSchema {
            name: "memberships".to_owned(),
            columns: vec![
                ColumnDef {
                    name: "tenant_id".to_owned(),
                    col_type: ColumnType::Int,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: true,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "member_id".to_owned(),
                    col_type: ColumnType::Varchar(32),
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: true,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "role".to_owned(),
                    col_type: ColumnType::Varchar(16),
                    temporal_fsp: 0,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
            ],
            pk_index: None,
            pk_columns: vec![0, 1],
            indexes: Vec::new(),
            column_defaults: vec![None, None, None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        };
        v5_entries.insert(
            "memberships".to_owned(),
            Arc::new(CatalogEntry {
                table_id: 8,
                schema: Arc::new(comp_schema),
                layout_mode: TableLayoutMode::RowId,
                root_page_id: 3,
                pk_index_root_page: 4,
                next_row_id: 5,
                next_auto_inc: 1,
            }),
        );
        let heap_schema = TableSchema {
            name: "audit_log".to_owned(),
            columns: vec![ColumnDef {
                name: "msg".to_owned(),
                col_type: ColumnType::Text,
                temporal_fsp: 0,
                not_null: false,
                primary_key: false,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: Collation::Utf8mb4Bin,
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                extra: None,
                generated: None,
            }],
            pk_index: None,
            pk_columns: Vec::new(),
            indexes: Vec::new(),
            column_defaults: vec![None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        };
        v5_entries.insert(
            "audit_log".to_owned(),
            Arc::new(CatalogEntry {
                table_id: 9,
                schema: Arc::new(heap_schema),
                layout_mode: TableLayoutMode::RowId,
                root_page_id: 5,
                pk_index_root_page: 0,
                next_row_id: 10,
                next_auto_inc: 1,
            }),
        );
        let mut v7_views = BTreeMap::new();
        v7_views.insert(
            "active_orders".to_owned(),
            ViewDef {
                name: "active_orders".to_owned(),
                definition_sql: "SELECT id, amount FROM orders WHERE active = 1".to_owned(),
                columns: vec!["order_id".to_owned(), "total".to_owned()],
                check_option: crate::ast::ViewCheckOption::None,
                temptable: false,
                invoker: false,
            },
        );
        v7_views.insert(
            "analytics\0active_orders".to_owned(),
            ViewDef {
                name: "active_orders".to_owned(),
                definition_sql: "SELECT id FROM default.orders".to_owned(),
                columns: Vec::new(),
                check_option: crate::ast::ViewCheckOption::None,
                temptable: false,
                invoker: false,
            },
        );
        let mut default_dbs = BTreeSet::new();
        default_dbs.insert(DEFAULT_DATABASE.to_owned());
        default_dbs.insert("analytics".to_owned());
        let encoded_v7 = encode_catalog(
            &v5_entries,
            &[],
            &v7_views,
            &BTreeMap::new(),
            None,
            &default_dbs,
            &BTreeMap::new(),
            true,
            &BTreeMap::new(),
        )
        .expect("encode v7");
        // Verify V11 -> V12 upgrade preserves empty triggers.
        let mut v11 = encoded_v7.clone();
        v11[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V11.to_le_bytes());
        let decoded_v11 = decode_catalog(&v11, 8, 1).expect("upgrade V11 catalog");
        assert_eq!(decoded_v11.entries, v5_entries);
        assert!(decoded_v11.triggers.is_empty());
        // Verify V10 -> V12 upgrade preserves empty generated columns, index metadata, comments, and triggers.
        let mut v10 = encoded_v7[..encoded_v7.len() - 4].to_vec();
        v10[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V10.to_le_bytes());
        let decoded_v10 = decode_catalog(&v10, 8, 1).expect("upgrade V10 catalog");
        assert_eq!(decoded_v10.entries, v5_entries);
        assert!(decoded_v10.triggers.is_empty());
        // Verify V9 -> V11 upgrade cleanly preserves empty check_option defaults.
        let mut v9 = encoded_v7[..encoded_v7.len() - 8].to_vec();
        v9[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V9.to_le_bytes());
        let decoded_v9 = decode_catalog(&v9, 8, 1).expect("upgrade V9 catalog");
        assert_eq!(decoded_v9.entries, v5_entries);
        assert!(
            decoded_v9
                .views
                .values()
                .all(|v| v.check_option == crate::ast::ViewCheckOption::None)
        );

        // V8 has the same column and table metadata as V11, without the trailing
        // four-byte counts for empty statistics, view check_option, and TLV sections.
        let mut v8 = encoded_v7[..encoded_v7.len() - 12].to_vec();
        v8[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V8.to_le_bytes());
        let decoded_v8 = decode_catalog(&v8, 8, 1).expect("upgrade V8 catalog");
        assert_eq!(decoded_v8.entries, v5_entries);
        assert!(decoded_v8.table_stats.is_empty());

        let decoded_v7 = decode_catalog(&encoded_v7, 8, 1).expect("v7 catalog decodes cleanly");
        assert_eq!(decoded_v7.entries, v5_entries);

        // Verify V11 TLV round-trip (generated cols, prefix/functional/fulltext index metadata, comments)
        // and fail-closed corrupt-TLV rejection.
        {
            let mut tlv_entries = v5_entries.clone();
            let ord = Arc::make_mut(tlv_entries.get_mut("orders").expect("orders"));
            Arc::make_mut(&mut ord.schema).columns[6].extra =
                Some(Box::new(crate::catalog::ColumnExtra {
                    comment: "free-form memo".to_owned(),
                    ..Default::default()
                }));
            Arc::make_mut(&mut ord.schema).columns[1].generated = Some(GeneratedColDef {
                expr_sql: "id > 0".to_owned(),
                storage: GeneratedStorage::Virtual,
            });
            Arc::make_mut(&mut ord.schema).column_defaults[1] = None;
            Arc::make_mut(&mut ord.schema).indexes.push(IndexDef {
                name: "idx_notes_pfx".to_owned(),
                columns: vec![6],
                unique: false,
                root_page_id: 2,
                kind: IndexKind::BTree,
                key_parts: vec![IndexKeyPart::Column {
                    col_idx: 6,
                    prefix_len: Some(16),
                }],
            });
            Arc::make_mut(&mut ord.schema).indexes.push(IndexDef {
                name: "idx_fn_abs".to_owned(),
                columns: Vec::new(),
                unique: false,
                root_page_id: 3,
                kind: IndexKind::BTree,
                key_parts: vec![IndexKeyPart::Expr {
                    expr_sql: "ABS(id)".to_owned(),
                    inferred_type: ColumnType::BigInt,
                    collation: Collation::Binary,
                }],
            });
            Arc::make_mut(&mut ord.schema).indexes.push(IndexDef {
                name: "ft_notes".to_owned(),
                columns: vec![6],
                unique: false,
                root_page_id: 4,
                kind: IndexKind::Fulltext,
                key_parts: vec![IndexKeyPart::Column {
                    col_idx: 6,
                    prefix_len: None,
                }],
            });
            let enc = encode_catalog(
                &tlv_entries,
                &[],
                &v7_views,
                &BTreeMap::new(),
                None,
                &default_dbs,
                &BTreeMap::new(),
                true,
                &BTreeMap::new(),
            )
            .expect("encode v11 tlv");
            let dec = decode_catalog(&enc, 8, 1).expect("decode v11 tlv");
            assert_eq!(dec.entries, tlv_entries);

            // V12 0x0010 trigger TLV round-trip and V11 rejection of 0x0010 tag.
            let mut trigs = BTreeMap::new();
            trigs.insert(
                "trg_ord_ins".to_owned(),
                TriggerDef {
                    name: "trg_ord_ins".to_owned(),
                    table_name: "orders".to_owned(),
                    timing: TriggerTiming::Before,
                    event: TriggerEvent::Insert,
                    action_order: 1,
                    body_sql: "SET NEW.id = NEW.id + 0".to_owned(),
                    definer: "'root'@'127.0.0.1'".to_owned(),
                    sql_mode: "STRICT_TRANS_TABLES".to_owned(),
                    created_utc_us: 1_700_000_000_000_000,
                    character_set_client: "utf8mb4".to_owned(),
                    collation_connection: "utf8mb4_bin".to_owned(),
                    database_collation: "utf8mb4_bin".to_owned(),
                },
            );
            let enc_v12 = encode_catalog(
                &tlv_entries,
                &[],
                &v7_views,
                &trigs,
                None,
                &default_dbs,
                &BTreeMap::new(),
                true,
                &BTreeMap::new(),
            )
            .expect("encode v12 trigger tlv");
            let dec_v12 = decode_catalog(&enc_v12, 8, 1).expect("decode v12 trigger tlv");
            assert_eq!(dec_v12.triggers, trigs);
            let mut v11_with_0010 = enc_v12.clone();
            v11_with_0010[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V11.to_le_bytes());
            assert!(
                decode_catalog(&v11_with_0010, 8, 1)
                    .err()
                    .expect("v11 must reject 0x0010")
                    .to_string()
                    .contains("unknown catalog TLV section tag")
            );
            // Corrupt 0x0010: unknown table, action_order=0, empty body, duplicate CI name.
            let make_trig_tlv =
                |skey: &str, name: &str, tbl: &str, timing: u8, evt: u8, ord: u32, body: &str| {
                    let mut buf = v10.clone();
                    buf[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V12.to_le_bytes());
                    let mut p = Vec::new();
                    p.extend_from_slice(&1u32.to_le_bytes());
                    for s in [skey, name, tbl] {
                        p.extend_from_slice(&(s.len() as u16).to_le_bytes());
                        p.extend_from_slice(s.as_bytes());
                    }
                    p.push(timing);
                    p.push(evt);
                    p.extend_from_slice(&ord.to_le_bytes());
                    p.extend_from_slice(&(body.len() as u32).to_le_bytes());
                    p.extend_from_slice(body.as_bytes());
                    for s in ["'root'@'127.0.0.1'", ""] {
                        p.extend_from_slice(&(s.len() as u16).to_le_bytes());
                        p.extend_from_slice(s.as_bytes());
                    }
                    p.extend_from_slice(&0i64.to_le_bytes());
                    for s in ["utf8mb4", "utf8mb4_bin", "utf8mb4_bin"] {
                        p.extend_from_slice(&(s.len() as u16).to_le_bytes());
                        p.extend_from_slice(s.as_bytes());
                    }
                    buf.extend_from_slice(&1u32.to_le_bytes());
                    buf.extend_from_slice(&CATALOG_EXT_TRIGGERS.to_le_bytes());
                    buf.extend_from_slice(&(p.len() as u32).to_le_bytes());
                    buf.extend_from_slice(&p);
                    buf
                };
            assert!(
                decode_catalog(
                    &make_trig_tlv("t1", "t1", "missing_tbl", 0, 0, 1, "SET @x=1"),
                    8,
                    1
                )
                .is_err()
            );
            assert!(
                decode_catalog(
                    &make_trig_tlv("t1", "t1", "orders", 0, 0, 0, "SET @x=1"),
                    8,
                    1
                )
                .is_err()
            );
            assert!(
                decode_catalog(&make_trig_tlv("t1", "t1", "orders", 0, 0, 1, "   "), 8, 1).is_err()
            );
            assert!(
                decode_catalog(
                    &make_trig_tlv("t1", "t1", "orders", 2, 0, 1, "SET @x=1"),
                    8,
                    1
                )
                .is_err()
            );
            assert!(
                decode_catalog(
                    &make_trig_tlv("t1", "t1", "orders", 0, 3, 1, "SET @x=1"),
                    8,
                    1
                )
                .is_err()
            );
            // Round 1 (#17): skey mismatch, non-canonical default_db prefix, and TABLE_KEY_SEP rejected.
            assert!(matches!(
                decode_catalog(
                    &make_trig_tlv("wrong_key", "t1", "orders", 0, 0, 1, "SET @x=1"),
                    8,
                    1
                ),
                Err(StorageError::CorruptPage { .. })
            ));
            assert!(matches!(
                decode_catalog(
                    &make_trig_tlv("default\0t1", "t1", "orders", 0, 0, 1, "SET @x=1"),
                    8,
                    1
                ),
                Err(StorageError::CorruptPage { .. })
            ));
            assert!(matches!(
                decode_catalog(
                    &make_trig_tlv("t\x00a", "t\x00a", "orders", 0, 0, 1, "SET @x=1"),
                    8,
                    1
                ),
                Err(StorageError::CorruptPage { .. })
            ));
            assert!(matches!(
                decode_catalog(
                    &make_trig_tlv("t1", "t1", "ord\x00ers", 0, 0, 1, "SET @x=1"),
                    8,
                    1
                ),
                Err(StorageError::CorruptPage { .. })
            ));

            // Unknown TLV tag fails closed.
            let mut bad_tag = v10.clone();
            bad_tag[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V11.to_le_bytes());
            bad_tag.extend_from_slice(&1u32.to_le_bytes());
            bad_tag.extend_from_slice(&0x9999u16.to_le_bytes());
            bad_tag.extend_from_slice(&0u32.to_le_bytes());
            assert!(
                decode_catalog(&bad_tag, 8, 1)
                    .err()
                    .expect("unknown TLV tag")
                    .to_string()
                    .contains("unknown catalog TLV section tag")
            );

            // Duplicate TLV tag fails closed.
            let mut dup_tag = v10.clone();
            dup_tag[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V11.to_le_bytes());
            dup_tag.extend_from_slice(&2u32.to_le_bytes());
            for _ in 0..2 {
                dup_tag.extend_from_slice(&CATALOG_EXT_COLUMN_COMMENTS.to_le_bytes());
                dup_tag.extend_from_slice(&4u32.to_le_bytes());
                dup_tag.extend_from_slice(&0u32.to_le_bytes());
            }
            assert!(
                decode_catalog(&dup_tag, 8, 1)
                    .err()
                    .expect("duplicate TLV tag")
                    .to_string()
                    .contains("duplicate catalog TLV section tag")
            );

            // Trailing bytes inside TLV payload fails closed.
            let mut trail_tlv = v10.clone();
            trail_tlv[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V11.to_le_bytes());
            trail_tlv.extend_from_slice(&1u32.to_le_bytes());
            trail_tlv.extend_from_slice(&CATALOG_EXT_GENERATED_COLUMNS.to_le_bytes());
            trail_tlv.extend_from_slice(&5u32.to_le_bytes());
            trail_tlv.extend_from_slice(&0u32.to_le_bytes());
            trail_tlv.push(0xAA);
            assert!(
                decode_catalog(&trail_tlv, 8, 1)
                    .err()
                    .expect("trailing TLV bytes")
                    .to_string()
                    .contains("trailing 1 bytes in catalog TLV section")
            );

            // V11 index with 0 columns and missing TLV 0x0002 fails closed.
            let mut zero_idx_entries = v5_entries.clone();
            let orders = Arc::make_mut(zero_idx_entries.get_mut("orders").expect("orders"));
            Arc::make_mut(&mut orders.schema).indexes.push(IndexDef {
                name: "empty_fn".to_owned(),
                columns: Vec::new(),
                unique: false,
                root_page_id: 2,
                kind: IndexKind::BTree,
                key_parts: Vec::new(),
            });
            let bad_zero = encode_catalog(
                &zero_idx_entries,
                &[],
                &v7_views,
                &BTreeMap::new(),
                None,
                &default_dbs,
                &BTreeMap::new(),
                true,
                &BTreeMap::new(),
            )
            .expect("encode bad zero-part");
            assert!(
                decode_catalog(&bad_zero, 8, 1)
                    .err()
                    .expect("0 key parts must fail")
                    .to_string()
                    .contains("has 0 key parts")
            );

            // Truncated V11 missing ext_section_count fails closed.
            let mut trunc_v11 = v10.clone();
            trunc_v11[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V11.to_le_bytes());
            assert!(decode_catalog(&trunc_v11, 8, 1).is_err());
        }

        // Verify V10 check_option round-trip for Local & Cascaded, and corrupt tag / unknown /
        // duplicate view key rejection.
        {
            let mut v10_views = v7_views.clone();
            v10_views
                .get_mut("active_orders")
                .expect("exists")
                .check_option = crate::ast::ViewCheckOption::Local;
            v10_views
                .get_mut("analytics\0active_orders")
                .expect("exists")
                .check_option = crate::ast::ViewCheckOption::Cascaded;
            let enc = encode_catalog(
                &v5_entries,
                &[],
                &v10_views,
                &BTreeMap::new(),
                None,
                &default_dbs,
                &BTreeMap::new(),
                true,
                &BTreeMap::new(),
            )
            .expect("encode v10");
            let dec = decode_catalog(&enc, 8, 1).expect("decode v10");
            assert_eq!(
                dec.views["active_orders"].check_option,
                crate::ast::ViewCheckOption::Local
            );
            assert_eq!(
                dec.views["analytics\0active_orders"].check_option,
                crate::ast::ViewCheckOption::Cascaded
            );

            // Helper to append a raw check_option section onto the empty-section V9 prefix (stamped V10).
            let make_with_cv = |items: &[(&str, u8)]| {
                let mut buf = v9.clone();
                buf[..4].copy_from_slice(&CATALOG_FORMAT_VERSION_V10.to_le_bytes());
                buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
                for (k, tag) in items {
                    buf.extend_from_slice(&(k.len() as u16).to_le_bytes());
                    buf.extend_from_slice(k.as_bytes());
                    buf.push(*tag);
                }
                buf
            };
            for bad_tag in [0u8, 3u8] {
                let bad = make_with_cv(&[("active_orders", bad_tag)]);
                let err = decode_catalog(&bad, 8, 1)
                    .err()
                    .expect("invalid tag must fail");
                assert!(
                    err.to_string().contains("unknown view check_option tag"),
                    "unexpected err for tag {bad_tag}: {err}"
                );
            }
            let unknown_key = make_with_cv(&[("missing_view", 1)]);
            let err = decode_catalog(&unknown_key, 8, 1)
                .err()
                .expect("unknown key must fail");
            assert!(
                err.to_string().contains("unknown view"),
                "unexpected err for unknown key: {err}"
            );
            let dup_key = make_with_cv(&[("active_orders", 1), ("active_orders", 2)]);
            let err = decode_catalog(&dup_key, 8, 1)
                .err()
                .expect("duplicate key must fail");
            assert!(
                err.to_string().contains("duplicate view check_option"),
                "unexpected err for duplicate key: {err}"
            );
        }
        let orders_dec = &decoded_v7.entries["orders"].schema;
        assert_eq!(orders_dec.columns[4].temporal_fsp, 6);
        assert_eq!(orders_dec.columns[5].temporal_fsp, 3);
        assert_eq!(orders_dec.columns[5].default_current_timestamp_fsp, 3);
        let orders_ddl = orders_dec.render_create_table_ddl_with_auto_inc(None);
        assert!(
            orders_ddl.contains("`updated_at` datetime(6)"),
            "unexpected ddl:\n{orders_ddl}"
        );
        assert!(
            orders_ddl.contains("`created_at` timestamp(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"),
            "unexpected ddl:\n{orders_ddl}"
        );

        // Corrupt catalog temporal_fsp (> 6) must be rejected cleanly on decode.
        for bad_tag in [COL_TYPE_DATETIME, COL_TYPE_TIMESTAMP] {
            let mut bad_payload = Vec::new();
            bad_payload.extend_from_slice(&CATALOG_FORMAT_VERSION.to_le_bytes());
            bad_payload.extend_from_slice(&1u32.to_le_bytes());
            bad_payload.extend_from_slice(&1u32.to_le_bytes());
            bad_payload.push(TableLayoutMode::RowId as u8);
            bad_payload.extend_from_slice(&2u32.to_le_bytes());
            bad_payload.extend_from_slice(&0u32.to_le_bytes());
            bad_payload.extend_from_slice(&1u64.to_le_bytes());
            bad_payload.extend_from_slice(&1u64.to_le_bytes());
            bad_payload.extend_from_slice(&3u16.to_le_bytes());
            bad_payload.extend_from_slice(b"bad");
            bad_payload.extend_from_slice(&0u16.to_le_bytes()); // 0 pk cols
            bad_payload.extend_from_slice(&1u16.to_le_bytes()); // 1 col
            bad_payload.extend_from_slice(&2u16.to_le_bytes());
            bad_payload.extend_from_slice(b"ts");
            bad_payload.push(bad_tag);
            bad_payload.extend_from_slice(&7u32.to_le_bytes()); // invalid fsp = 7
            bad_payload.push(0u8);
            assert!(
                decode_catalog(&bad_payload, 8, 1).is_err(),
                "expected corrupt error for temporal tag {bad_tag} with fsp=7"
            );
        }
        assert!(decoded_v7.pending_drop_roots.is_empty());
        assert_eq!(decoded_v7.databases, default_dbs);
        assert!(decoded_v7.databases_explicit);
        assert_eq!(decoded_v7.views, v7_views);

        // Synthetic V5 catalog payload backward-compatibility check (with legacy FK + pending drop).
        let mut synthetic_v5 = Vec::new();
        synthetic_v5.extend_from_slice(&CATALOG_FORMAT_VERSION_V5.to_le_bytes());
        synthetic_v5.extend_from_slice(&1u32.to_le_bytes());
        synthetic_v5.extend_from_slice(&1u32.to_le_bytes());
        synthetic_v5.push(TableLayoutMode::Clustered as u8);
        synthetic_v5.extend_from_slice(&2u32.to_le_bytes());
        synthetic_v5.extend_from_slice(&0u32.to_le_bytes());
        synthetic_v5.extend_from_slice(&1u64.to_le_bytes());
        synthetic_v5.extend_from_slice(&10u64.to_le_bytes());
        synthetic_v5.extend_from_slice(&5u16.to_le_bytes());
        synthetic_v5.extend_from_slice(b"v5tbl");
        synthetic_v5.extend_from_slice(&1u16.to_le_bytes());
        synthetic_v5.extend_from_slice(&0u16.to_le_bytes());
        synthetic_v5.extend_from_slice(&1u16.to_le_bytes());
        synthetic_v5.extend_from_slice(&2u16.to_le_bytes());
        synthetic_v5.extend_from_slice(b"id");
        synthetic_v5.push(COL_TYPE_INT);
        synthetic_v5.extend_from_slice(&0u32.to_le_bytes());
        synthetic_v5.push(COL_FLAG_NOT_NULL | COL_FLAG_PRIMARY_KEY);
        synthetic_v5.extend_from_slice(&0u16.to_le_bytes()); // 0 indexes
        synthetic_v5.extend_from_slice(&1u16.to_le_bytes()); // 1 default
        synthetic_v5.push(DEF_TAG_NONE);
        synthetic_v5.extend_from_slice(&1u16.to_le_bytes()); // 1 legacy V5 single-col FK
        synthetic_v5.extend_from_slice(&4u16.to_le_bytes());
        synthetic_v5.extend_from_slice(b"fk_1");
        synthetic_v5.extend_from_slice(&0u16.to_le_bytes());
        synthetic_v5.extend_from_slice(&5u16.to_le_bytes());
        synthetic_v5.extend_from_slice(b"v5tbl");
        synthetic_v5.extend_from_slice(&2u16.to_le_bytes());
        synthetic_v5.extend_from_slice(b"id");
        synthetic_v5.push(OnDeleteAction::Cascade as u8);
        let dec_v5_no_pd =
            decode_catalog(&synthetic_v5, 8, 1).expect("v5 without pending drops decodes");
        assert!(dec_v5_no_pd.pending_drop_roots.is_empty());
        assert!(!dec_v5_no_pd.databases_explicit);
        assert!(dec_v5_no_pd.databases.contains(DEFAULT_DATABASE));
        synthetic_v5.extend_from_slice(&1u32.to_le_bytes()); // 1 pending drop
        synthetic_v5.extend_from_slice(&6u32.to_le_bytes());
        let dec_v5 = decode_catalog(&synthetic_v5, 8, 1).expect("v5 catalog decodes cleanly");
        assert_eq!(dec_v5.pending_drop_roots, vec![6]);
        assert!(dec_v5.views.is_empty());
        let e5 = dec_v5.entries.get("v5tbl").expect("v5tbl");
        assert_eq!(e5.schema.foreign_keys[0].columns, vec![0]);
        assert_eq!(e5.schema.foreign_keys[0].ref_db, None);
        assert_eq!(e5.schema.foreign_keys[0].ref_columns, vec!["id".to_owned()]);
        assert_eq!(e5.schema.foreign_keys[0].on_delete, OnDeleteAction::Cascade);
        assert_eq!(
            e5.schema.foreign_keys[0].on_update,
            OnDeleteAction::Restrict
        );

        // Synthetic V6 (Block B4) catalog payload backward-compatibility check:
        // qualified `analytics\0child` key, single-col FK with cross-DB `ref_db`, pending drops,
        // `default_db`, `databases`, `databases_explicit`, and NO check constraints or views.
        let mut synthetic_v6 = Vec::new();
        synthetic_v6.extend_from_slice(&CATALOG_FORMAT_VERSION_V6.to_le_bytes());
        synthetic_v6.extend_from_slice(&1u32.to_le_bytes()); // 1 table
        synthetic_v6.extend_from_slice(&11u32.to_le_bytes()); // table_id
        synthetic_v6.push(TableLayoutMode::Clustered as u8);
        synthetic_v6.extend_from_slice(&2u32.to_le_bytes()); // root_page_id
        synthetic_v6.extend_from_slice(&0u32.to_le_bytes()); // pk_index_root_page
        synthetic_v6.extend_from_slice(&1u64.to_le_bytes()); // next_row_id
        synthetic_v6.extend_from_slice(&5u64.to_le_bytes()); // next_auto_inc
        let qkey = b"analytics\0child";
        synthetic_v6.extend_from_slice(&(qkey.len() as u16).to_le_bytes());
        synthetic_v6.extend_from_slice(qkey);
        synthetic_v6.extend_from_slice(&1u16.to_le_bytes()); // 1 pk col
        synthetic_v6.extend_from_slice(&0u16.to_le_bytes());
        synthetic_v6.extend_from_slice(&1u16.to_le_bytes()); // 1 column
        synthetic_v6.extend_from_slice(&2u16.to_le_bytes());
        synthetic_v6.extend_from_slice(b"id");
        synthetic_v6.push(COL_TYPE_INT);
        synthetic_v6.extend_from_slice(&0u32.to_le_bytes());
        synthetic_v6.push(COL_FLAG_NOT_NULL | COL_FLAG_PRIMARY_KEY);
        synthetic_v6.extend_from_slice(&0u16.to_le_bytes()); // 0 indexes
        synthetic_v6.extend_from_slice(&1u16.to_le_bytes()); // 1 default
        synthetic_v6.push(DEF_TAG_NONE);
        synthetic_v6.extend_from_slice(&1u16.to_le_bytes()); // 1 V6 FK with ref_db
        synthetic_v6.extend_from_slice(&5u16.to_le_bytes());
        synthetic_v6.extend_from_slice(b"fk_v6");
        synthetic_v6.extend_from_slice(&0u16.to_le_bytes());
        synthetic_v6.extend_from_slice(&6u16.to_le_bytes());
        synthetic_v6.extend_from_slice(b"parent");
        synthetic_v6.extend_from_slice(&2u16.to_le_bytes());
        synthetic_v6.extend_from_slice(b"id");
        synthetic_v6.push(OnDeleteAction::Restrict as u8);
        synthetic_v6.extend_from_slice(&7u16.to_le_bytes());
        synthetic_v6.extend_from_slice(b"default");
        synthetic_v6.extend_from_slice(&1u32.to_le_bytes()); // 1 pending drop
        synthetic_v6.extend_from_slice(&7u32.to_le_bytes());
        synthetic_v6.extend_from_slice(&0u16.to_le_bytes()); // default_db = None
        synthetic_v6.extend_from_slice(&2u32.to_le_bytes()); // 2 databases
        synthetic_v6.extend_from_slice(&7u16.to_le_bytes());
        synthetic_v6.extend_from_slice(b"default");
        synthetic_v6.extend_from_slice(&9u16.to_le_bytes());
        synthetic_v6.extend_from_slice(b"analytics");
        synthetic_v6.push(1u8); // databases_explicit = true
        let dec_v6 = decode_catalog(&synthetic_v6, 8, 1).expect("v6 catalog decodes cleanly");
        assert_eq!(dec_v6.pending_drop_roots, vec![7]);
        assert!(dec_v6.views.is_empty());
        assert_eq!(dec_v6.databases, default_dbs);
        assert!(dec_v6.databases_explicit);
        let e6 = dec_v6.entries.get("analytics\0child").expect("v6 child");
        assert_eq!(e6.schema.name, "child");
        assert_eq!(e6.schema.foreign_keys.len(), 1);
        assert_eq!(e6.schema.foreign_keys[0].columns, vec![0]);
        assert_eq!(e6.schema.foreign_keys[0].ref_db.as_deref(), Some("default"));
        assert_eq!(e6.schema.foreign_keys[0].ref_columns, vec!["id".to_owned()]);
        assert_eq!(
            e6.schema.foreign_keys[0].on_update,
            OnDeleteAction::Restrict
        );
        assert!(e6.schema.check_constraints.is_empty());

        // V7 with non-empty pending_drop_roots + 0 tables + multi-DB views.
        let encoded_v7_pending = encode_catalog(
            &v5_entries,
            &[6, 7],
            &v7_views,
            &BTreeMap::new(),
            Some("appdb"),
            &default_dbs,
            &BTreeMap::new(),
            true,
            &BTreeMap::new(),
        )
        .expect("encode v7 pending");
        let decoded_v7_p =
            decode_catalog(&encoded_v7_pending, 8, 1).expect("v7 with pending drops");
        assert_eq!(decoded_v7_p.entries, v5_entries);
        assert_eq!(decoded_v7_p.pending_drop_roots, vec![6, 7]);
        assert_eq!(decoded_v7_p.default_db.as_deref(), Some("appdb"));
        assert_eq!(decoded_v7_p.views, v7_views);

        let empty_entries = BTreeMap::new();
        let empty_views = BTreeMap::new();
        let encoded_v7_only_pending = encode_catalog(
            &empty_entries,
            &[2, 5],
            &empty_views,
            &BTreeMap::new(),
            None,
            &default_dbs,
            &BTreeMap::new(),
            true,
            &BTreeMap::new(),
        )
        .expect("encode v7 only pending");
        let decoded_empty =
            decode_catalog(&encoded_v7_only_pending, 8, 1).expect("v7 with 0 tables + pending");
        assert!(decoded_empty.entries.is_empty());
        assert!(decoded_empty.views.is_empty());
        assert_eq!(decoded_empty.pending_drop_roots, vec![2, 5]);
        assert_eq!(decoded_empty.databases, default_dbs);
    }

    #[test]
    fn composite_pk_drop_and_truncate_preserve_integrity() {
        let (mut store, _) = PersistentStore::open_with_stores(
            Box::new(crate::storage::pager::MemPageStore::new()),
            Box::new(MemWalStore::new()),
            PersistentStoreConfig::default(),
        )
        .expect("open in-memory persistent store");

        let schema = TableSchema {
            name: "memberships".to_owned(),
            columns: vec![
                ColumnDef {
                    name: "pad".to_owned(),
                    col_type: ColumnType::Int,
                    temporal_fsp: 0,
                    not_null: false,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "tenant_id".to_owned(),
                    col_type: ColumnType::Int,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: true,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "member_id".to_owned(),
                    col_type: ColumnType::Int,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: true,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "email".to_owned(),
                    col_type: ColumnType::Varchar(64),
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
            ],
            pk_index: None,
            pk_columns: vec![1, 2],
            indexes: vec![IndexDef::plain("idx_email".to_owned(), vec![3], true, 0)],
            column_defaults: vec![None, None, None, None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        };

        assert_eq!(select_layout_mode(&schema), TableLayoutMode::RowId);
        // NULL in composite PK is rejected.
        let null_row = vec![
            Value::Int(0),
            Value::Int(1),
            Value::Null,
            Value::Text("x@example.com".to_owned()),
        ];
        assert!(encode_raw_pk(&schema, &null_row).is_err());

        let created = store
            .create_table(schema.clone())
            .expect("create composite PK table");
        let table_id = created.table_id;
        assert_eq!(created.layout_mode, TableLayoutMode::RowId);
        assert_ne!(created.pk_index_root_page, INVALID_PAGE_ID);

        let row1 = vec![
            Value::Int(0),
            Value::Int(1),
            Value::Int(20),
            Value::Text("b@example.com".to_owned()),
        ];
        let row2 = vec![
            Value::Int(0),
            Value::Int(1),
            Value::Int(10),
            Value::Text("a@example.com".to_owned()),
        ];
        let pk1 = encode_raw_pk(&schema, &row1).expect("pk1").expect("some");
        let pk2 = encode_raw_pk(&schema, &row2).expect("pk2").expect("some");
        assert!(pk2 < pk1);

        store
            .insert_rows(
                "memberships",
                vec![
                    (Some(pk1.clone()), row1.clone()),
                    (Some(pk2.clone()), row2.clone()),
                ],
            )
            .expect("insert composite PK rows");

        assert!(store.contains_key("memberships", &pk1).expect("contains"));
        assert_eq!(
            store.get_row("memberships", &pk1).expect("get_row"),
            Some(row1.clone())
        );

        // covering_only=true must fall through to full primary decode for composite PKs.
        let range_rows = store
            .scan_pk_range_in_tx(None, "memberships", None, true, None, true, true)
            .expect("scan_pk_range_in_tx");
        assert_eq!(range_rows, vec![row2, row1.clone()]);

        // Secondary index canonical key lookup returns the composite PK bytes.
        let (email_prefix, _) =
            encode_index_prefix(&row1, &schema.columns, &[3]).expect("email prefix");
        assert_eq!(
            store
                .latest_unique_prefix_canonical_key("memberships", 0, &email_prefix)
                .expect("unique prefix lookup"),
            Some(pk1.clone())
        );
        let sec_keyed = store
            .scan_committed_secondary_keyed("memberships", 0, None, true, None, true)
            .expect("scan_committed_secondary_keyed");
        assert_eq!(sec_keyed.len(), 2);
        assert_eq!(sec_keyed[0].0, pk2);
        assert_eq!(sec_keyed[1].0, pk1);

        store.verify_integrity().expect("integrity after insert");

        // Drop leading non-PK column `pad` and verify pk_columns remaps [1, 2] -> [0, 1].
        let mut ov = store.begin_overlay().expect("begin overlay");
        store
            .alter_table_drop_column_in_tx(&mut ov, "memberships", 0)
            .expect("drop pad column");
        store.commit_overlay_owned(ov).expect("commit drop column");
        let after_drop_col = store.get_entry("memberships").expect("entry");
        assert_eq!(after_drop_col.schema.pk_index, None);
        assert_eq!(after_drop_col.schema.pk_columns, vec![0, 1]);
        assert_eq!(
            store
                .get_row("memberships", &pk1)
                .expect("get after drop col"),
            Some(row1[1..].to_vec())
        );
        store
            .verify_integrity()
            .expect("integrity after drop column");

        // TRUNCATE TABLE enqueues old trees, allocates empty trees, resets counters, keeps integrity.
        let mut ov = store.begin_overlay().expect("begin overlay");
        let trunc_tid = store
            .truncate_table_in_tx(&mut ov, "memberships")
            .expect("truncate_table_in_tx");
        store.commit_overlay_owned(ov).expect("commit truncate");
        assert_eq!(trunc_tid, table_id);
        assert!(store.has_pending_drops());
        let after_trunc = store
            .get_entry("memberships")
            .expect("entry after truncate");
        assert_eq!(after_trunc.next_row_id, 1);
        assert_eq!(after_trunc.next_auto_inc, 1);
        assert_ne!(after_trunc.pk_index_root_page, INVALID_PAGE_ID);
        assert!(
            store
                .scan_rows("memberships")
                .expect("scan empty")
                .is_empty()
        );
        // Integrity check passes both before and after draining deferred pending drops.
        store
            .verify_integrity()
            .expect("integrity before truncate reclaim");
        store
            .reclaim_all_pending_drops()
            .expect("reclaim after truncate");
        assert!(!store.has_pending_drops());
        let trunc_stats = store.verify_integrity().expect("integrity after truncate");
        assert_eq!(trunc_stats.tables["memberships"].entry_count, 0);
        assert_eq!(trunc_stats.pk_map_stats["memberships"].entry_count, 0);

        // Re-inserting after truncate works cleanly.
        let short_row = row1[1..].to_vec();
        store
            .insert_rows("memberships", vec![(Some(pk1.clone()), short_row.clone())])
            .expect("re-insert after truncate");
        assert_eq!(
            store.get_row("memberships", &pk1).expect("get re-inserted"),
            Some(short_row)
        );
        store.verify_integrity().expect("integrity after re-insert");

        // DROP TABLE removes catalog entry and reclaims all pages cleanly via pending-drop batches.
        let mut ov = store.begin_overlay().expect("begin overlay");
        let drop_tid = store
            .drop_table_in_tx(&mut ov, "memberships")
            .expect("drop_table_in_tx");
        store.commit_overlay_owned(ov).expect("commit drop table");
        assert_eq!(drop_tid, table_id);
        assert!(store.get_entry("memberships").is_none());
        assert_eq!(store.table_count(), 0);
        assert!(store.has_pending_drops());
        store
            .verify_integrity()
            .expect("integrity before drop reclaim");
        store
            .reclaim_all_pending_drops()
            .expect("reclaim after drop");
        assert!(!store.has_pending_drops());
        let drop_stats = store.verify_integrity().expect("integrity after drop");
        assert_eq!(drop_stats.catalog_pages, 0);
        assert!(drop_stats.tables.is_empty());
        assert_eq!(drop_stats.free_pages, drop_stats.total_pages - 1);
    }

    #[test]
    fn large_table_exceeding_tx_dirty_page_limit_truncates_and_drops_cleanly() {
        const TEST_MAX_PAGES: usize = 1024;
        use std::path::PathBuf;
        use std::time::{SystemTime, UNIX_EPOCH};

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "rustsql_large_drop_truncate_{}_{}",
            std::process::id(),
            nanos
        )));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).expect("create temp dir");

        let schema = TableSchema {
            name: "big_blobs".to_owned(),
            columns: vec![
                ColumnDef {
                    name: "id".to_owned(),
                    col_type: ColumnType::BigInt,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: true,
                    auto_increment: true,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "tag".to_owned(),
                    col_type: ColumnType::Varchar(32),
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "body".to_owned(),
                    col_type: ColumnType::Text,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: false,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
            ],
            pk_index: Some(0),
            pk_columns: vec![0],
            indexes: vec![IndexDef::plain("idx_tag".to_owned(), vec![1], false, 0)],
            column_defaults: vec![None, None, None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        };

        let populate_large = |store: &mut PersistentStore| {
            let big_text = "x".repeat(20_000);
            // 400 rows * 3 overflow pages/row = 1,200+ pages (> the limit of 1024 set below).
            for chunk_idx in 0..10i64 {
                let mut batch = Vec::with_capacity(40);
                for offset in 1..=40i64 {
                    let id = chunk_idx * 40 + offset;
                    let row = vec![
                        Value::BigInt(id),
                        Value::Text(format!("tag-{id:04}")),
                        Value::Text(big_text.clone()),
                    ];
                    let pk = encode_raw_pk(&schema, &row)
                        .expect("encode pk")
                        .expect("some pk");
                    batch.push((Some(pk), row));
                }
                store
                    .insert_rows("big_blobs", batch)
                    .expect("insert 40-row overflow batch");
            }
        };

        {
            let mut store = PersistentStore::open(&dir.0).expect("open persistent store");
            store.set_max_tx_dirty_pages(TEST_MAX_PAGES);
            store
                .create_table(schema.clone())
                .expect("create big_blobs");
            populate_large(&mut store);

            let pre_stats = store.verify_integrity().expect("integrity before truncate");
            let pre_table_pages = pre_stats.tables["big_blobs"].total_pages() as usize;
            assert!(
                pre_table_pages > TEST_MAX_PAGES,
                "expected > {TEST_MAX_PAGES} table pages, got {pre_table_pages}"
            );
            assert_eq!(store.get_entry("big_blobs").unwrap().next_auto_inc, 401);

            // 1. TRUNCATE TABLE commits in O(1) dirty pages, then drains all >1,200 pages cleanly.
            let mut ov = store.begin_overlay().expect("begin truncate overlay");
            store
                .truncate_table_in_tx(&mut ov, "big_blobs")
                .expect("truncate_table_in_tx on >1024-page table");
            assert!(
                ov.dirty_pages.len() <= 8,
                "expected O(1) dirty pages for TRUNCATE, got {}",
                ov.dirty_pages.len()
            );
            store
                .commit_overlay_owned(ov)
                .expect("commit truncate overlay");
            assert!(store.has_pending_drops());
            assert!(
                store
                    .scan_rows("big_blobs")
                    .expect("scan truncated table")
                    .is_empty()
            );
            assert_eq!(store.get_entry("big_blobs").unwrap().next_auto_inc, 1);
            store
                .verify_integrity()
                .expect("verify_integrity before truncate reclamation");

            store
                .reclaim_all_pending_drops()
                .expect("reclaim all pending drops after truncate");
            assert!(!store.has_pending_drops());
            let post_trunc = store
                .verify_integrity()
                .expect("verify_integrity after truncate reclamation");
            assert_eq!(post_trunc.tables["big_blobs"].entry_count, 0);
            assert_eq!(post_trunc.tables["big_blobs"].total_pages(), 1);
            assert_eq!(
                post_trunc.index_stats["big_blobs"]["idx_tag"].entry_count,
                0
            );
            assert!(
                post_trunc.free_pages as usize >= TEST_MAX_PAGES,
                "expected >= {TEST_MAX_PAGES} reclaimed free pages, got {}",
                post_trunc.free_pages
            );

            // 2. Repopulate >1,200 pages (reusing reclaimed free list) and verify DROP TABLE +
            //    full synchronous `reclaim_all_pending_drops()` reclaims every single page.
            populate_large(&mut store);
            let repop_stats = store
                .verify_integrity()
                .expect("integrity after repopulate");
            assert!(repop_stats.tables["big_blobs"].total_pages() as usize > TEST_MAX_PAGES);

            let mut ov = store.begin_overlay().expect("begin drop overlay");
            store
                .drop_table_in_tx(&mut ov, "big_blobs")
                .expect("drop_table_in_tx on >1024-page table");
            assert!(
                ov.dirty_pages.len() <= 4,
                "expected O(1) dirty pages for DROP TABLE, got {}",
                ov.dirty_pages.len()
            );
            store.commit_overlay_owned(ov).expect("commit drop overlay");
            assert!(store.get_entry("big_blobs").is_none());
            assert!(store.has_pending_drops());
            store
                .reclaim_all_pending_drops()
                .expect("reclaim all pending drops after drop");
            assert!(!store.has_pending_drops());
            let post_drop = store
                .verify_integrity()
                .expect("verify_integrity after synchronous drop reclamation");
            assert_eq!(post_drop.catalog_pages, 0);
            assert!(post_drop.tables.is_empty());
            assert_eq!(post_drop.free_pages, post_drop.total_pages - 1);

            // 3. Recreate + repopulate >1,200 pages, drop, run ONE bounded reclaim batch, verify
            //    mid-reclamation read-only integrity, then simulate a crash before completion!
            store
                .create_table(schema.clone())
                .expect("recreate big_blobs for crash test");
            populate_large(&mut store);
            let mut ov = store.begin_overlay().expect("begin crash-test drop");
            store
                .drop_table_in_tx(&mut ov, "big_blobs")
                .expect("drop_table_in_tx for crash test");
            store
                .commit_overlay_owned(ov)
                .expect("commit crash-test drop");
            assert!(store.has_pending_drops());

            let mut batch_ov = store.begin_overlay().expect("begin partial reclaim batch");
            let reclaimed_any = store
                .reclaim_pending_drop_batch_in_tx(&mut batch_ov)
                .expect("reclaim first bounded batch");
            assert!(reclaimed_any);
            store
                .commit_overlay_owned(batch_ov)
                .expect("commit partial reclaim batch");
            assert!(
                store.has_pending_drops(),
                "expected remaining pending drops after single bounded batch on >1200-page table"
            );
            store
                .verify_integrity()
                .expect("verify_integrity must pass cleanly mid-reclamation");
        }

        // 4. Reopen after simulated crash: `PersistentStore::open` must automatically drain
        //    all remaining pending drop pages to 0 catalog pages and 0 leaked pages!
        let mut reopened = PersistentStore::open(&dir.0).expect("reopen after mid-reclaim crash");
        assert!(!reopened.has_pending_drops());
        assert_eq!(reopened.table_count(), 0);
        let final_stats = reopened
            .verify_integrity()
            .expect("verify_integrity after crash-recovery reopen");
        assert_eq!(final_stats.catalog_pages, 0);
        assert!(final_stats.tables.is_empty());
        assert_eq!(final_stats.free_pages, final_stats.total_pages - 1);
    }

    #[test]
    fn catalog_pages_are_kept_and_only_changed_ones_are_written() {
        let mut pager = Pager::open(Box::new(pager::MemPageStore::new()), 64).unwrap();
        let bytes = |len: usize| (0..len).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
        let mut payload = bytes(3 * CATALOG_PAGE_CAPACITY + 100);
        let head = write_catalog_pages(&mut pager, &payload, Vec::new()).unwrap();
        let (read, pids) = read_catalog_pages(&mut pager, head).unwrap();
        assert_eq!((read, pids.len()), (payload.clone(), 4));

        pager.flush_dirty_pages().unwrap();
        write_catalog_pages(&mut pager, &payload, pids.clone()).unwrap();
        assert_eq!(pager.dirty_page_count(), 0);

        payload[CATALOG_PAGE_CAPACITY + 7] ^= 0xFF;
        let head = write_catalog_pages(&mut pager, &payload, pids.clone()).unwrap();
        assert_eq!(pager.dirty_page_count(), 1);
        let expected = (payload.clone(), pids.clone());
        assert_eq!(read_catalog_pages(&mut pager, head).unwrap(), expected);

        // It grows within its last page, onto a new page, and shrinks to exactly two pages.
        for len in [
            3 * CATALOG_PAGE_CAPACITY + 101,
            4 * CATALOG_PAGE_CAPACITY + 1,
        ] {
            payload.resize(len, 9);
            let (_, old) = read_catalog_pages(&mut pager, head).unwrap();
            assert_eq!(
                write_catalog_pages(&mut pager, &payload, old).unwrap(),
                head
            );
            let (read, now) = read_catalog_pages(&mut pager, head).unwrap();
            assert_eq!(read, payload);
            assert_eq!(now[..4], pids[..]);
        }
        payload.truncate(2 * CATALOG_PAGE_CAPACITY);
        write_catalog_pages(&mut pager, &payload, pids[..2].to_vec()).unwrap();
        let expected = (payload, pids[..2].to_vec());
        assert_eq!(read_catalog_pages(&mut pager, head).unwrap(), expected);
    }

    #[test]
    fn reclaim_pending_drops_succeeds_under_two_page_dirty_limit_and_catalog_expansion() {
        use std::path::PathBuf;
        use std::time::{SystemTime, UNIX_EPOCH};

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "rustsql_tiny_dirty_reclaim_{}_{}",
            std::process::id(),
            nanos
        )));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).expect("create temp dir");

        // 1. Populate with default limit: fill 1 catalog page nearly to capacity (< 200 B free)
        //    plus a table `drop_me` whose B+ tree root has >40 child leaves so expanding its root
        //    grows the catalog from 1 page to 2 pages during reclamation.
        {
            let mut store = PersistentStore::open(&dir.0).expect("open store for setup");
            let drop_schema = TableSchema {
                name: "drop_me".to_owned(),
                columns: vec![
                    ColumnDef {
                        name: "id".to_owned(),
                        col_type: ColumnType::Int,
                        temporal_fsp: 0,
                        not_null: true,
                        primary_key: true,
                        auto_increment: false,
                        default_current_timestamp: false,
                        default_current_timestamp_fsp: 0,
                        collation: Collation::Binary,
                        zerofill: false,
                        display_width: None,
                        enum_values: Vec::new(),
                        extra: None,
                        generated: None,
                    },
                    ColumnDef {
                        name: "pad".to_owned(),
                        col_type: ColumnType::Varchar(2048),
                        temporal_fsp: 0,
                        not_null: true,
                        primary_key: false,
                        auto_increment: false,
                        default_current_timestamp: false,
                        default_current_timestamp_fsp: 0,
                        collation: Collation::Binary,
                        zerofill: false,
                        display_width: None,
                        enum_values: Vec::new(),
                        extra: None,
                        generated: None,
                    },
                ],
                pk_index: Some(0),
                pk_columns: vec![0],
                indexes: Vec::new(),
                column_defaults: vec![None, None],
                foreign_keys: Vec::new(),
                check_constraints: Vec::new(),
                default_collation: Collation::Utf8mb4Bin,
                extra: None,
            };
            store
                .create_table(drop_schema.clone())
                .expect("create drop_me table");
            let pad = "x".repeat(1800);
            let mut batch = Vec::with_capacity(200);
            for i in 1..=200i32 {
                let row = vec![Value::Int(i), Value::Text(pad.clone())];
                let pk = encode_raw_pk(&drop_schema, &row)
                    .expect("encode pk")
                    .expect("some pk");
                batch.push((Some(pk), row));
            }
            store
                .insert_rows("drop_me", batch)
                .expect("insert drop_me rows");

            // Fill remaining bytes of the 1-page catalog with surviving tables until < 200 B free.
            let mut tbl_idx = 0usize;
            loop {
                let payload_len = encode_catalog(
                    store.entries.as_ref(),
                    &store.pending_drop_roots,
                    store.views.as_ref(),
                    store.triggers.as_ref(),
                    store.default_db.as_deref(),
                    store.databases.as_ref(),
                    store.database_collations.as_ref(),
                    store.databases_explicit,
                    store.table_stats.as_ref(),
                )
                .expect("encode catalog")
                .len();
                if payload_len + 200 >= CATALOG_PAGE_CAPACITY {
                    break;
                }
                let tname = format!("surviving_table_{tbl_idx:03}");
                let s = TableSchema {
                    name: tname,
                    columns: vec![
                        ColumnDef {
                            name: "id".to_owned(),
                            col_type: ColumnType::Int,
                            temporal_fsp: 0,
                            not_null: true,
                            primary_key: true,
                            auto_increment: false,
                            default_current_timestamp: false,
                            default_current_timestamp_fsp: 0,
                            collation: Collation::Binary,
                            zerofill: false,
                            display_width: None,
                            enum_values: Vec::new(),
                            extra: None,
                            generated: None,
                        },
                        ColumnDef {
                            name: "c1".to_owned(),
                            col_type: ColumnType::Varchar(64),
                            temporal_fsp: 0,
                            not_null: false,
                            primary_key: false,
                            auto_increment: false,
                            default_current_timestamp: false,
                            default_current_timestamp_fsp: 0,
                            collation: Collation::Binary,
                            zerofill: false,
                            display_width: None,
                            enum_values: Vec::new(),
                            extra: None,
                            generated: None,
                        },
                        ColumnDef {
                            name: "c2".to_owned(),
                            col_type: ColumnType::Varchar(64),
                            temporal_fsp: 0,
                            not_null: false,
                            primary_key: false,
                            auto_increment: false,
                            default_current_timestamp: false,
                            default_current_timestamp_fsp: 0,
                            collation: Collation::Binary,
                            zerofill: false,
                            display_width: None,
                            enum_values: Vec::new(),
                            extra: None,
                            generated: None,
                        },
                    ],
                    pk_index: Some(0),
                    pk_columns: vec![0],
                    indexes: Vec::new(),
                    column_defaults: vec![None, None, None],
                    foreign_keys: Vec::new(),
                    check_constraints: Vec::new(),
                    default_collation: Collation::Utf8mb4Bin,
                    extra: None,
                };
                store
                    .create_table(s)
                    .expect("create surviving filler table");
                tbl_idx += 1;
            }
            let stats = store
                .verify_integrity()
                .expect("integrity before tiny-cap drop");
            assert_eq!(
                stats.catalog_pages, 1,
                "expected 1-page catalog right before drop"
            );
            assert!(
                stats.tables["drop_me"].total_pages() > 40,
                "expected drop_me to span >40 pages, got {}",
                stats.tables["drop_me"].total_pages()
            );
        }

        // 2. Reopen with a tiny 2-page dirty limit, drop `drop_me`, leave pending drops on disk
        //    (simulating crash right after DROP commit), then reopen STILL with 2-page limit!
        let tiny_cfg = PersistentStoreConfig {
            max_tx_dirty_pages: 2,
            ..PersistentStoreConfig::default()
        };
        {
            let mut store = PersistentStore::open_with_config(&dir.0, tiny_cfg.clone())
                .expect("open with 2-page dirty limit");
            let mut ov = store.begin_overlay().expect("begin drop overlay");
            store
                .drop_table_in_tx(&mut ov, "drop_me")
                .expect("drop_table_in_tx under 2-page dirty limit");
            store
                .commit_overlay_owned(ov)
                .expect("commit drop under 2-page dirty limit");
            assert!(store.get_entry("drop_me").is_none());
            assert!(store.has_pending_drops());
            // Do NOT drain here so reopen with the exact same 2-page dirty limit exercises recovery!
        }

        let mut reopened = PersistentStore::open_with_config(&dir.0, tiny_cfg)
            .expect("reopen with 2-page dirty limit must reclaim expanding catalog cleanly");
        assert!(!reopened.has_pending_drops());
        assert!(reopened.get_entry("drop_me").is_none());
        let final_stats = reopened
            .verify_integrity()
            .expect("verify_integrity after 2-page dirty limit reclamation");
        assert!(!final_stats.tables.contains_key("drop_me"));
    }

    #[test]
    fn decode_catalog_promotes_legacy_zero_temporal_fsp_for_fractional_default() {
        let legacy_entry = Arc::new(CatalogEntry {
            table_id: 42,
            root_page_id: 2,
            pk_index_root_page: 0,
            layout_mode: TableLayoutMode::Clustered,
            next_row_id: 1,
            next_auto_inc: 1,
            schema: Arc::new(TableSchema {
                name: "legacy_ts".to_owned(),
                columns: vec![
                    ColumnDef {
                        name: "id".to_owned(),
                        col_type: ColumnType::Int,
                        temporal_fsp: 0,
                        not_null: true,
                        primary_key: true,
                        auto_increment: false,
                        default_current_timestamp: false,
                        default_current_timestamp_fsp: 0,
                        collation: Collation::Binary,
                        zerofill: false,
                        display_width: None,
                        enum_values: Vec::new(),
                        extra: None,
                        generated: None,
                    },
                    ColumnDef {
                        name: "created_at".to_owned(),
                        col_type: ColumnType::DateTime,
                        // Simulate pre-fix catalog where `type_arg` was 0 while `flags` had fsp=3.
                        temporal_fsp: 0,
                        not_null: true,
                        primary_key: false,
                        auto_increment: false,
                        default_current_timestamp: true,
                        default_current_timestamp_fsp: 3,
                        collation: Collation::Binary,
                        zerofill: false,
                        display_width: None,
                        enum_values: Vec::new(),
                        extra: None,
                        generated: None,
                    },
                ],
                pk_index: Some(0),
                pk_columns: vec![0],
                indexes: Vec::new(),
                column_defaults: vec![None, None],
                foreign_keys: Vec::new(),
                check_constraints: Vec::new(),
                default_collation: Collation::Utf8mb4Bin,
                extra: None,
            }),
        });
        let mut entries = BTreeMap::new();
        entries.insert("legacy_ts".to_owned(), legacy_entry);
        let dbs = BTreeSet::from(["test".to_owned()]);
        let encoded = encode_catalog(
            &entries,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new(),
            Some("test"),
            &dbs,
            &BTreeMap::new(),
            true,
            &BTreeMap::new(),
        )
        .expect("encode legacy ts");
        let decoded =
            decode_catalog(&encoded, 16, 1).expect("decode legacy fractional default catalog");
        let col = &decoded.entries["legacy_ts"].schema.columns[1];
        assert_eq!(col.temporal_fsp, 3);
        assert_eq!(col.default_current_timestamp_fsp, 3);
        let ddl = decoded.entries["legacy_ts"]
            .schema
            .render_create_table_ddl_with_auto_inc(None);
        assert!(
            ddl.contains("`created_at` datetime(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"),
            "expected valid re-importable DDL, got:\n{ddl}"
        );
    }

    #[test]
    fn decode_catalog_accepts_legacy_physical_performance_schema_db() {
        let entries = BTreeMap::new();
        let dbs = BTreeSet::from(["app".to_owned(), "performance_schema".to_owned()]);
        let encoded = encode_catalog(
            &entries,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new(),
            Some("app"),
            &dbs,
            &BTreeMap::new(),
            true,
            &BTreeMap::new(),
        )
        .expect("encode legacy ps");
        let decoded = decode_catalog(&encoded, 16, 1)
            .expect("upgraded decoder must open legacy dir containing performance_schema");
        assert!(decoded.databases.contains("app"));
        assert!(decoded.databases.contains("performance_schema"));
        assert_eq!(decoded.default_db.as_deref(), Some("app"));

        // `information_schema` remains strictly rejected on disk.
        let bad_dbs = BTreeSet::from(["app".to_owned(), "information_schema".to_owned()]);
        let bad_encoded = encode_catalog(
            &entries,
            &[],
            &BTreeMap::new(),
            &BTreeMap::new(),
            Some("app"),
            &bad_dbs,
            &BTreeMap::new(),
            true,
            &BTreeMap::new(),
        )
        .expect("encode bad db");
        assert!(decode_catalog(&bad_encoded, 16, 1).is_err());
    }

    #[test]
    fn paths_overlap_resolved_handles_nonexistent_relative_dotdot_and_siblings() {
        let base_dir =
            std::env::temp_dir().join(format!("rustsql_overlap_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_dir);
        std::fs::create_dir_all(&base_dir).expect("create temp test root");

        let data = base_dir.join("data");
        let nested_new = data.join("sub").join("archive");
        let dotdot_same = base_dir.join("other").join("..").join("data");
        let dotdot_nested = data.join("ghost").join("..").join("wal_archive");
        let sibling_prefix = base_dir.join("data_archive");
        let sibling = base_dir.join("archive");

        assert!(paths_overlap_resolved(&data, &data));
        assert!(paths_overlap_resolved(&data, &nested_new));
        assert!(paths_overlap_resolved(&nested_new, &data));
        assert!(paths_overlap_resolved(&data, &dotdot_same));
        assert!(paths_overlap_resolved(&data, &dotdot_nested));
        assert!(!paths_overlap_resolved(&data, &sibling_prefix));
        assert!(!paths_overlap_resolved(&data, &sibling));

        // Relative paths normalize cleanly against cwd without needing either path to exist.
        assert!(paths_overlap_resolved(
            Path::new("rel_data_probe"),
            Path::new("./rel_data_probe/sub/../wal")
        ));
        assert!(!paths_overlap_resolved(
            Path::new("rel_data_probe"),
            Path::new("rel_data_probe_archive")
        ));

        // `PersistentStore::open_with_config` rejects overlapping archive BEFORE creating dirs.
        let fresh_data = base_dir.join("fresh_data");
        let nested_archive = fresh_data.join("wal_archive");
        let err = PersistentStore::open_with_config(
            &fresh_data,
            PersistentStoreConfig {
                wal_archive_dir: Some(nested_archive.clone()),
                ..PersistentStoreConfig::default()
            },
        )
        .expect_err("overlapping wal_archive_dir must fail");
        assert!(err.to_string().contains("must not overlap"), "{err}");
        assert!(!fresh_data.exists());
        assert!(!nested_archive.exists());

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn open_with_config_guards_needs_wal_init_against_existing_archive_and_mirrors_checkpoint_halt()
    {
        let root_dir =
            std::env::temp_dir().join(format!("rustsql_h3_h6_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).expect("create temp test root");
        let data_a = root_dir.join("data_a");
        let data_new = root_dir.join("data_new");
        let archive = root_dir.join("archive");

        // 1. Seed a real database with 2 archived WAL generations (gens 1 and 2).
        {
            let mut store = PersistentStore::open_with_config(
                &data_a,
                PersistentStoreConfig {
                    wal_archive_dir: Some(archive.clone()),
                    ..PersistentStoreConfig::default()
                },
            )
            .expect("open seed store");
            store
                .create_table(TableSchema {
                    name: "t".to_owned(),
                    columns: vec![ColumnDef {
                        name: "id".to_owned(),
                        col_type: ColumnType::Int,
                        temporal_fsp: 0,
                        not_null: true,
                        primary_key: true,
                        auto_increment: false,
                        default_current_timestamp: false,
                        default_current_timestamp_fsp: 0,
                        collation: Collation::Binary,
                        zerofill: false,
                        display_width: None,
                        enum_values: Vec::new(),
                        extra: None,
                        generated: None,
                    }],
                    pk_index: Some(0),
                    pk_columns: vec![0],
                    indexes: Vec::new(),
                    column_defaults: vec![None],
                    foreign_keys: Vec::new(),
                    check_constraints: Vec::new(),
                    default_collation: Collation::Utf8mb4Bin,
                    extra: None,
                })
                .expect("create table");
            store.checkpoint().expect("archive gen 1");
            store
                .insert_rows(
                    "t",
                    vec![(Some(encode_i32_key(1).to_vec()), vec![Value::Int(1)])],
                )
                .expect("insert");
            store.checkpoint().expect("archive gen 2");
        }

        // H6a: Initializing a brand-new DB (checkpoint_lsn == 0) against non-empty archive MUST fail.
        let err = PersistentStore::open_with_config(
            &data_new,
            PersistentStoreConfig {
                wal_archive_dir: Some(archive.clone()),
                ..PersistentStoreConfig::default()
            },
        )
        .expect_err("fresh DB against non-empty archive must fail");
        assert!(
            err.to_string().contains("non-empty WAL archive directory"),
            "{err}"
        );

        // H6b: Existing DB (checkpoint_lsn > 0) with missing live WAL is refused: nothing says that
        // it had no commits. An empty one gives them up and resumes at last_gen + 1 = 3.
        let live_wal = data_a.join(wal::WAL_FILE_NAME);
        std::fs::remove_file(&live_wal).expect("remove live wal");
        let err = PersistentStore::open_with_config(&data_a, PersistentStoreConfig::default())
            .expect_err("a database without its log must fail");
        assert!(err.to_string().contains("rustsql.wal is missing"), "{err}");
        std::fs::write(&live_wal, b"").expect("give the log up");
        let mut reopened = PersistentStore::open_with_config(
            &data_a,
            PersistentStoreConfig {
                wal_archive_dir: Some(archive.clone()),
                ..PersistentStoreConfig::default()
            },
        )
        .expect("existing DB with an empty WAL resumes at last_gen + 1");
        assert_eq!(reopened.wal_metrics().wal_generation, 3);

        // H3: Failing checkpoint recycle mirrors halt onto PersistentStore + halted_flag + reason.
        reopened
            .insert_rows(
                "t",
                vec![(Some(encode_i32_key(2).to_vec()), vec![Value::Int(2)])],
            )
            .expect("insert gen 3");
        std::fs::remove_dir_all(&archive).expect("remove archive dir");
        std::fs::write(&archive, b"blocker").expect("replace archive with file");
        let cp_err = reopened
            .checkpoint()
            .expect_err("checkpoint against blocked archive must fail");
        assert!(reopened.is_halted());
        assert!(reopened.halted_flag_handle().load(Ordering::Acquire));
        let ov_err = reopened
            .begin_overlay()
            .expect_err("begin_overlay after checkpoint halt must fail");
        assert!(
            matches!(ov_err, StorageError::WalHalted(ref msg) if msg == &cp_err.to_string()),
            "expected WalHalted with original error '{cp_err}', got {ov_err:?}"
        );
        assert!(matches!(
            reopened.checkpoint_flush_only(0),
            Err(StorageError::WalHalted(_))
        ));

        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn catalog_v11_tlv_oom_guard_and_semantic_validation() {
        fn make_entry(cols: Vec<ColumnDef>, idxs: Vec<IndexDef>) -> CatalogEntry {
            let col_len = cols.len();
            CatalogEntry {
                schema: Arc::new(TableSchema {
                    name: "t".to_owned(),
                    columns: cols,
                    pk_index: Some(0),
                    pk_columns: vec![0],
                    indexes: idxs,
                    column_defaults: vec![None; col_len],
                    foreign_keys: Vec::new(),
                    check_constraints: Vec::new(),
                    default_collation: Collation::Utf8mb40900AiCi,
                    extra: None,
                }),
                layout_mode: TableLayoutMode::Clustered,
                root_page_id: 2,
                pk_index_root_page: INVALID_PAGE_ID,
                next_auto_inc: 1,
                next_row_id: 1,
                table_id: 1,
            }
        }

        fn mk_col(name: &str, ct: ColumnType, pk: bool) -> ColumnDef {
            ColumnDef {
                name: name.to_owned(),
                col_type: ct,
                temporal_fsp: 0,
                not_null: pk,
                primary_key: pk,
                auto_increment: false,
                default_current_timestamp: false,
                default_current_timestamp_fsp: 0,
                collation: if ct.is_text_like() {
                    Collation::Utf8mb40900AiCi
                } else {
                    Collation::Binary
                },
                zerofill: false,
                display_width: None,
                enum_values: Vec::new(),
                generated: None,
                extra: None,
            }
        }

        fn wrap_tlv(tag: u16, payload: &[u8]) -> Vec<u8> {
            let mut buf = Vec::new();
            buf.extend_from_slice(&1u32.to_le_bytes()); // sec_count = 1
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(payload);
            buf
        }

        fn encode_gen_tlv(skey: &str, cidx: u16, skind: u8, expr: &str) -> Vec<u8> {
            let mut p = Vec::new();
            p.extend_from_slice(&1u32.to_le_bytes());
            p.extend_from_slice(&(skey.len() as u16).to_le_bytes());
            p.extend_from_slice(skey.as_bytes());
            p.extend_from_slice(&cidx.to_le_bytes());
            p.push(skind);
            p.extend_from_slice(&(expr.len() as u32).to_le_bytes());
            p.extend_from_slice(expr.as_bytes());
            wrap_tlv(CATALOG_EXT_GENERATED_COLUMNS, &p)
        }

        fn encode_idx_tlv(skey: &str, ipos: u16, kind: u8, pcnt: u16, parts_raw: &[u8]) -> Vec<u8> {
            let mut p = Vec::new();
            p.extend_from_slice(&1u32.to_le_bytes());
            p.extend_from_slice(&(skey.len() as u16).to_le_bytes());
            p.extend_from_slice(skey.as_bytes());
            p.extend_from_slice(&ipos.to_le_bytes());
            p.push(kind);
            p.extend_from_slice(&pcnt.to_le_bytes());
            p.extend_from_slice(parts_raw);
            wrap_tlv(CATALOG_EXT_INDEX_METADATA, &p)
        }

        // 1. Corrupt pcnt = 65535 with 0 trailing bytes must fail with CorruptPage (no OOM).
        let mut entries = BTreeMap::new();
        entries.insert(
            "t".to_owned(),
            Arc::new(make_entry(
                vec![
                    mk_col("id", ColumnType::Int, true),
                    mk_col("s", ColumnType::Text, false),
                ],
                vec![IndexDef::plain("ix".to_owned(), vec![1], false, 3)],
            )),
        );
        let oom_buf = encode_idx_tlv("t", 0, IndexKind::BTree as u8, u16::MAX, &[]);
        let mut pos = 0;
        let mut trigs_tmp = BTreeMap::new();
        let err = decode_catalog_ext_tlvs(
            &oom_buf,
            &mut pos,
            &mut entries,
            &mut trigs_tmp,
            CATALOG_FORMAT_VERSION_V12,
            None,
            1,
        )
        .unwrap_err();
        assert!(matches!(err, StorageError::CorruptPage { .. }), "{err:?}");

        // 2. TLV 0x0001 rejects empty expr, auto_increment, default_current_timestamp, default val, PK+Virtual.
        for bad_case in 0..5 {
            let mut col = mk_col("g", ColumnType::Int, bad_case == 4);
            let mut default_val = None;
            let mut skind = GeneratedStorage::Stored as u8;
            let mut expr = "id + 1";
            match bad_case {
                0 => expr = "   ",
                1 => col.auto_increment = true,
                2 => col.default_current_timestamp = true,
                3 => default_val = Some(Value::Int(1)),
                4 => skind = GeneratedStorage::Virtual as u8,
                _ => unreachable!(),
            }
            let mut ent = make_entry(
                vec![mk_col("id", ColumnType::Int, bad_case != 4), col],
                vec![],
            );
            Arc::make_mut(&mut ent.schema).column_defaults[1] = default_val;
            let mut map = BTreeMap::new();
            map.insert("t".to_owned(), Arc::new(ent));
            let buf = encode_gen_tlv("t", 1, skind, expr);
            let mut pos = 0;
            let mut trigs_tmp = BTreeMap::new();
            let err = decode_catalog_ext_tlvs(
                &buf,
                &mut pos,
                &mut map,
                &mut trigs_tmp,
                CATALOG_FORMAT_VERSION_V12,
                None,
                1,
            )
            .unwrap_err();
            assert!(
                matches!(err, StorageError::CorruptPage { .. }),
                "case {bad_case}: {err:?}"
            );
        }

        // 3. TLV 0x0002 semantic validation for FULLTEXT & BTree parts.
        let check_idx = |entry: CatalogEntry, kind: IndexKind, part: &[u8], label: &str| {
            let mut map = BTreeMap::new();
            map.insert("t".to_owned(), Arc::new(entry));
            let buf = encode_idx_tlv("t", 0, kind as u8, 1, part);
            let mut pos = 0;
            let mut trigs_tmp = BTreeMap::new();
            let err = decode_catalog_ext_tlvs(
                &buf,
                &mut pos,
                &mut map,
                &mut trigs_tmp,
                CATALOG_FORMAT_VERSION_V12,
                None,
                1,
            )
            .unwrap_err();
            assert!(
                matches!(err, StorageError::CorruptPage { .. }),
                "{label}: {err:?}"
            );
        };

        let col_part = |cidx: u16, pfx: u32| -> Vec<u8> {
            let mut b = vec![0u8];
            b.extend_from_slice(&cidx.to_le_bytes());
            b.extend_from_slice(&pfx.to_le_bytes());
            b
        };
        let expr_part = |expr: &str, ct: ColumnType| -> Vec<u8> {
            let mut b = vec![1u8];
            b.extend_from_slice(&(expr.len() as u32).to_le_bytes());
            b.extend_from_slice(expr.as_bytes());
            let (tag, arg) = encode_col_type_v8(ct, 0);
            b.push(tag);
            b.extend_from_slice(&arg.to_le_bytes());
            b.extend_from_slice(&Collation::Utf8mb4Bin.wire_id().to_le_bytes());
            b
        };

        let mut vcol = mk_col("v", ColumnType::Varchar(32), false);
        vcol.generated = Some(GeneratedColDef {
            expr_sql: "'x'".to_owned(),
            storage: GeneratedStorage::Virtual,
        });
        let base_cols = || {
            vec![
                mk_col("id", ColumnType::Int, true),
                mk_col("s", ColumnType::Varchar(32), false),
                vcol.clone(),
            ]
        };

        // FULLTEXT unique
        check_idx(
            make_entry(
                base_cols(),
                vec![IndexDef::plain("ft".to_owned(), vec![1], true, 3)],
            ),
            IndexKind::Fulltext,
            &col_part(1, 0),
            "fulltext unique",
        );
        // FULLTEXT expr
        check_idx(
            make_entry(
                base_cols(),
                vec![IndexDef::plain("ft".to_owned(), vec![1], false, 3)],
            ),
            IndexKind::Fulltext,
            &expr_part("LOWER(s)", ColumnType::Varchar(32)),
            "fulltext expr",
        );
        // FULLTEXT prefix
        check_idx(
            make_entry(
                base_cols(),
                vec![IndexDef::plain("ft".to_owned(), vec![1], false, 3)],
            ),
            IndexKind::Fulltext,
            &col_part(1, 4),
            "fulltext prefix",
        );
        // FULLTEXT non-string col
        check_idx(
            make_entry(
                base_cols(),
                vec![IndexDef::plain("ft".to_owned(), vec![0], false, 3)],
            ),
            IndexKind::Fulltext,
            &col_part(0, 0),
            "fulltext non-string",
        );
        // FULLTEXT virtual col (enforced post-TLV so tag ordering cannot bypass it)
        {
            let mut map = BTreeMap::new();
            map.insert(
                "t".to_owned(),
                Arc::new(make_entry(
                    base_cols(),
                    vec![IndexDef::plain("ft".to_owned(), vec![2], false, 3)],
                )),
            );
            let buf = encode_idx_tlv("t", 0, IndexKind::Fulltext as u8, 1, &col_part(2, 0));
            let mut pos = 0;
            let mut trigs_tmp = BTreeMap::new();
            decode_catalog_ext_tlvs(
                &buf,
                &mut pos,
                &mut map,
                &mut trigs_tmp,
                CATALOG_FORMAT_VERSION_V12,
                None,
                1,
            )
            .unwrap();
            let err = validate_catalog_post_tlvs(&map, 1).unwrap_err();
            assert!(
                matches!(err, StorageError::CorruptPage { .. }),
                "fulltext virtual: {err:?}"
            );
        }
        // BTree prefix on INT
        check_idx(
            make_entry(
                base_cols(),
                vec![IndexDef::plain("ix".to_owned(), vec![0], false, 3)],
            ),
            IndexKind::BTree,
            &col_part(0, 4),
            "btree prefix on int",
        );
        // BTree expr JSON / Blob / empty
        check_idx(
            make_entry(
                base_cols(),
                vec![IndexDef::plain("ix".to_owned(), vec![1], false, 3)],
            ),
            IndexKind::BTree,
            &expr_part("s", ColumnType::Json),
            "btree expr json",
        );
        check_idx(
            make_entry(
                base_cols(),
                vec![IndexDef::plain("ix".to_owned(), vec![1], false, 3)],
            ),
            IndexKind::BTree,
            &expr_part("s", ColumnType::Blob),
            "btree expr blob",
        );
        check_idx(
            make_entry(
                base_cols(),
                vec![IndexDef::plain("ix".to_owned(), vec![1], false, 3)],
            ),
            IndexKind::BTree,
            &expr_part("  ", ColumnType::Varchar(32)),
            "btree expr empty",
        );

        // 4. Full decode_catalog rejects reordered V11 TLV (0x0002 FULLTEXT before 0x0001 VIRTUAL).
        {
            let mut entries = BTreeMap::new();
            entries.insert(
                "t".to_owned(),
                Arc::new(make_entry(
                    vec![
                        mk_col("id", ColumnType::Int, true),
                        mk_col("s", ColumnType::Varchar(32), false),
                        mk_col("v", ColumnType::Varchar(32), false),
                    ],
                    vec![IndexDef::plain("ft".to_owned(), vec![2], false, 3)],
                )),
            );
            // The keys of other texts would have a section too.
            let t = Arc::make_mut(entries.get_mut("t").unwrap());
            for column in &mut Arc::make_mut(&mut t.schema).columns {
                column.collation = Collation::Utf8mb4Bin;
            }
            let mut payload = encode_catalog(
                &entries,
                &[],
                &BTreeMap::new(),
                &BTreeMap::new(),
                None,
                &BTreeSet::new(),
                &BTreeMap::new(),
                false,
                &BTreeMap::new(),
            )
            .unwrap();
            assert!(payload.ends_with(&0u32.to_le_bytes()));
            payload.truncate(payload.len() - 4);
            let idx_tlv = encode_idx_tlv("t", 0, IndexKind::Fulltext as u8, 1, &col_part(2, 0));
            let gen_tlv = encode_gen_tlv("t", 2, GeneratedStorage::Virtual as u8, "'x'");
            payload.extend_from_slice(&2u32.to_le_bytes()); // 2 sections: 0x0002 then 0x0001
            payload.extend_from_slice(&idx_tlv[4..]);
            payload.extend_from_slice(&gen_tlv[4..]);
            let err = match decode_catalog(&payload, 10, 1) {
                Ok(_) => panic!("expected CorruptPage for reordered FULLTEXT-on-VIRTUAL TLV"),
                Err(e) => e,
            };
            assert!(
                matches!(err, StorageError::CorruptPage { ref reason, .. } if reason.contains("VIRTUAL")),
                "expected CorruptPage for reordered FULLTEXT-on-VIRTUAL TLV, got {err:?}"
            );
        }
    }
}
