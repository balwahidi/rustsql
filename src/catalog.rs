use std::borrow::Cow;
use std::collections::btree_map::Keys;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Bound;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use crate::collation::Collation;
use crate::error::{Span, SqlError};
use crate::fulltext;
use crate::stats::TableStats;
use crate::storage::format::{
    DecodedLocator, PAGE_SIZE, StorageError, Superblock, decode_secondary_index_key_for_def,
    encode_u64_key, next_prefix_key, pack_row_id,
};
use crate::storage::lock_mgr::{
    ActiveLockSnapshot, LockManagerMetrics, LockWaitSnapshot, MetadataLocks, RowLockManager,
    SchemaLock, SchemaReadGuard, TableLockManager,
};
use crate::storage::mvcc::{
    BeforeImage, MvccMetrics, MvccVersionStore, RowMutation, TxWriteBuffer,
};
use crate::storage::pager::{PageFlush, PageRef, PageStore, PageVersions};
use crate::storage::tx::{
    BackupEndFence, StagedCommitTicket, WalCoordinator, WalMetrics, WalPublishAction, WriteGate,
    panic_text,
};
use crate::storage::{
    CatalogEntry, CheckpointFlush, KeyedRow, PersistentStore, PersistentStoreConfig, StoreStats,
    TableLayoutMode, build_secondary_index_key_for_def, encode_raw_pk, select_layout_mode,
};
use crate::types::{
    ColumnMeta, ColumnSource, ColumnType, SearchedColumn, Value, bit_to_be_bytes, format_date,
    format_datetime, format_time, format_time_fsp, lob_type_name,
};

mod charsets;
mod foreign_key_text;
mod key_order;
mod lock;
pub use lock::CatalogLock;
mod named_collation;
pub(crate) mod names;
mod table_extra;
pub use charsets::{charset_max_bytes, charsets, collations};
pub use named_collation::NamedCollation;
pub use table_extra::{
    IndexAlgorithm, IndexExtra, OLD_PRIMARY, RowMark, TableExtra, charset_has, legacy_charset,
    legacy_collation, legacy_max_bytes,
};

/// Mutable borrows of an in-memory catalog's table and view maps.
pub type InMemoryTablesAndViewsMut<'a> = (
    &'a mut BTreeMap<String, Table>,
    &'a mut BTreeMap<String, ViewDef>,
);

/// Storage mode for a generated column (`VIRTUAL` or `STORED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GeneratedStorage {
    Virtual = 0,
    Stored = 1,
}

impl GeneratedStorage {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Virtual),
            1 => Some(Self::Stored),
            _ => None,
        }
    }

    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Virtual => "VIRTUAL",
            Self::Stored => "STORED",
        }
    }
}

/// Persisted metadata for a generated column (`GENERATED ALWAYS AS (<expr_sql>) [VIRTUAL|STORED]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedColDef {
    pub expr_sql: String,
    pub storage: GeneratedStorage,
}

/// Definition of one column in a table schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: ColumnType,
    pub temporal_fsp: u8,
    pub not_null: bool,
    pub primary_key: bool,
    pub auto_increment: bool,
    pub default_current_timestamp: bool,
    pub default_current_timestamp_fsp: u8,
    pub collation: Collation,
    pub zerofill: bool,
    pub display_width: Option<u8>,
    pub enum_values: Vec<String>,
    pub generated: Option<GeneratedColDef>,
    /// Attributes few columns have (Catalog V11+).
    pub extra: Option<Box<ColumnExtra>>,
}

/// Column attributes that are only written to the catalog when a column has one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColumnExtra {
    /// `ON UPDATE CURRENT_TIMESTAMP`, with the column's precision.
    pub on_update_now: bool,
    /// The source of `DEFAULT (expr)`.
    pub default_expr: Option<String>,
    pub comment: String,
    /// `(M, D)` of `DOUBLE(M,D)` / `FLOAT(M,D)`: values are rounded to `D` decimals.
    pub float_scale: Option<(u8, u8)>,
    /// The collation of a column whose `CHARACTER SET` is not `utf8mb4` or `binary`.
    pub legacy_collation: Option<&'static str>,
    /// `UNSIGNED` on a `DECIMAL`, `FLOAT` or `DOUBLE`: negative values are out of range.
    pub unsigned: bool,
    /// `INVISIBLE`: neither `*` nor an `INSERT` without a column list includes the column.
    pub invisible: bool,
    /// The literal default of a `TIMESTAMP` is a moment, kept in UTC. Without it, as older versions
    /// wrote it, it is a time in the zone of whoever inserts.
    pub default_is_moment: bool,
    /// `ALTER COLUMN ... DROP DEFAULT` of a column that can be `NULL`: an `INSERT` has to name it.
    pub no_default: bool,
    /// How strong the collation of a column of a view, a derived table or a CTE is, if it is not that
    /// of a plain column. The catalog has no such columns.
    pub coercibility: Option<crate::collation::Coercibility>,
    /// What such a column is in a table with a full-text index.
    pub searched: Option<Arc<SearchedColumn>>,
}

impl ColumnSource {
    /// What there is to tell about `column`.
    pub fn of(column: &ColumnDef) -> Option<Arc<Self>> {
        let extra = column.extra.as_deref()?;
        (!extra.comment.is_empty() || extra.legacy_collation.is_some()).then(|| {
            Arc::new(Self {
                comment: extra.comment.clone(),
                legacy_collation: extra.legacy_collation,
                searched: None,
            })
        })
    }

    /// What is left for a value of the column that is not the column itself.
    pub fn of_value(&self) -> Option<Arc<Self>> {
        self.legacy_collation.is_some().then(|| {
            Arc::new(Self {
                comment: String::new(),
                legacy_collation: self.legacy_collation,
                searched: None,
            })
        })
    }

    /// The attributes of a column that is made from this one.
    pub fn to_extra(&self) -> ColumnExtra {
        ColumnExtra {
            comment: self.comment.clone(),
            legacy_collation: self.legacy_collation,
            ..ColumnExtra::default()
        }
    }
}

impl ColumnMeta {
    pub fn comment(&self) -> &str {
        self.source.as_ref().map_or("", |s| s.comment.as_str())
    }

    /// The character set and collation that MySQL names for a text column.
    pub fn charset_and_collation(&self) -> (&'static str, &'static str) {
        match self.source.as_ref().and_then(|s| s.legacy_collation) {
            Some(legacy) => (charset_of(legacy), legacy),
            None => {
                let collation =
                    Collation::from_wire_id(self.collation_id).unwrap_or(Collation::Utf8mb4Bin);
                (collation.charset_name(), collation.name())
            }
        }
    }
}

impl ColumnDef {
    pub fn set_legacy_collation(&mut self, legacy: Option<&'static str>) {
        if legacy.is_none() && self.extra.is_none() {
            return;
        }
        self.extra.get_or_insert_default().legacy_collation = legacy;
        if self.extra.as_deref() == Some(&ColumnExtra::default()) {
            self.extra = None;
        }
    }

    pub fn is_invisible(&self) -> bool {
        self.extra.as_ref().is_some_and(|e| e.invisible)
    }

    pub fn set_invisible(&mut self, invisible: bool) {
        self.set_flag(invisible, |extra| &mut extra.invisible);
    }

    pub fn default_is_moment(&self) -> bool {
        self.extra.as_ref().is_some_and(|e| e.default_is_moment)
    }

    pub(crate) fn set_default_is_moment(&mut self, moment: bool) {
        self.set_flag(moment, |extra| &mut extra.default_is_moment);
    }

    pub fn has_no_default(&self) -> bool {
        self.extra.as_ref().is_some_and(|e| e.no_default)
    }

    pub(crate) fn set_no_default(&mut self, none: bool) {
        self.set_flag(none, |extra| &mut extra.no_default);
    }

    fn set_flag(&mut self, value: bool, flag: impl FnOnce(&mut ColumnExtra) -> &mut bool) {
        if !value && self.extra.is_none() {
            return;
        }
        *flag(self.extra.get_or_insert_default()) = value;
        if self.extra.as_deref() == Some(&ColumnExtra::default()) {
            self.extra = None;
        }
    }

    pub(crate) fn set_default_expr(&mut self, expr: Option<String>) {
        if self.default_expr() != expr.as_deref() {
            self.extra.get_or_insert_default().default_expr = expr;
            if self.extra.as_deref() == Some(&ColumnExtra::default()) {
                self.extra = None;
            }
        }
    }

    pub fn on_update_now(&self) -> bool {
        self.extra.as_ref().is_some_and(|e| e.on_update_now)
    }

    pub fn default_expr(&self) -> Option<&str> {
        self.extra.as_ref()?.default_expr.as_deref()
    }

    pub fn comment(&self) -> &str {
        self.extra.as_ref().map_or("", |e| e.comment.as_str())
    }

    /// A type that is not an integer, with `(M,D)` and `unsigned`.
    fn render_number(&self, base: &str) -> String {
        let extra = self.extra.as_deref();
        let mut sql = base.to_owned();
        if let Some((m, d)) = extra.and_then(|e| e.float_scale) {
            sql.push_str(&format!("({m},{d})"));
        }
        if extra.is_some_and(|e| e.unsigned) {
            sql.push_str(" unsigned");
        }
        sql
    }

    /// The character set and collation that MySQL names for a text column.
    pub fn charset_and_collation(&self) -> (&'static str, &'static str) {
        match self.extra.as_deref().and_then(|e| e.legacy_collation) {
            Some(legacy) => (charset_of(legacy), legacy),
            None => (self.collation.charset_name(), self.collation.name()),
        }
    }

    /// The most bytes that a character of a text column takes.
    pub fn char_bytes(&self) -> u32 {
        charset_max_bytes(self.charset_and_collation().0)
    }

    /// Returns `true` when this column is a `VIRTUAL` or `STORED` generated column.
    #[inline]
    pub fn is_generated(&self) -> bool {
        self.generated.is_some()
    }

    /// Returns `true` when this column is a `VIRTUAL` generated column.
    #[inline]
    pub fn is_virtual(&self) -> bool {
        matches!(
            self.generated,
            Some(GeneratedColDef {
                storage: GeneratedStorage::Virtual,
                ..
            })
        )
    }

    /// Returns `true` when this column is a `STORED` generated column.
    #[inline]
    pub fn is_stored(&self) -> bool {
        matches!(
            self.generated,
            Some(GeneratedColDef {
                storage: GeneratedStorage::Stored,
                ..
            })
        )
    }

    /// Renders the SQL data type specification for this column (used by `SHOW CREATE TABLE`,
    /// `DESCRIBE`, and `INFORMATION_SCHEMA.COLUMNS`).
    pub fn render_type_sql(&self) -> String {
        let width_suffix = |w: Option<u8>| match w {
            Some(n) if self.zerofill => format!("({n})"),
            _ => String::new(),
        };
        let unsigned_zf = |base: &str, is_unsigned: bool| -> String {
            let mut s = base.to_owned();
            if self.zerofill {
                s.push_str(&width_suffix(self.display_width));
            }
            if is_unsigned {
                s.push_str(" unsigned");
            }
            if self.zerofill {
                s.push_str(" zerofill");
            }
            s
        };
        match self.col_type {
            // MySQL still shows the width that marks a boolean.
            ColumnType::TinyInt if self.display_width == Some(1) && !self.zerofill => {
                "tinyint(1)".to_owned()
            }
            ColumnType::TinyInt => "tinyint".to_owned(),
            ColumnType::TinyIntUnsigned => unsigned_zf("tinyint", true),
            ColumnType::SmallInt => "smallint".to_owned(),
            ColumnType::SmallIntUnsigned => unsigned_zf("smallint", true),
            ColumnType::MediumInt => "mediumint".to_owned(),
            ColumnType::MediumIntUnsigned => unsigned_zf("mediumint", true),
            ColumnType::Int => "int".to_owned(),
            ColumnType::IntUnsigned => unsigned_zf("int", true),
            ColumnType::BigInt => "bigint".to_owned(),
            ColumnType::BigIntUnsigned => unsigned_zf("bigint", true),
            ColumnType::Float => self.render_number("float"),
            ColumnType::Double => self.render_number("double"),
            ColumnType::Decimal { precision, scale } => {
                self.render_number(&format!("decimal({precision},{scale})"))
            }
            ColumnType::Date => "date".to_owned(),
            ColumnType::DateTime => {
                let fsp = if self.default_current_timestamp {
                    self.temporal_fsp.max(self.default_current_timestamp_fsp)
                } else {
                    self.temporal_fsp
                };
                if fsp > 0 {
                    format!("datetime({fsp})")
                } else {
                    "datetime".to_owned()
                }
            }
            ColumnType::Timestamp => {
                let fsp = if self.default_current_timestamp {
                    self.temporal_fsp.max(self.default_current_timestamp_fsp)
                } else {
                    self.temporal_fsp
                };
                if fsp > 0 {
                    format!("timestamp({fsp})")
                } else {
                    "timestamp".to_owned()
                }
            }
            ColumnType::Time => {
                let fsp = self.temporal_fsp.min(6);
                if fsp > 0 {
                    format!("time({fsp})")
                } else {
                    "time".to_owned()
                }
            }
            ColumnType::Year => "year".to_owned(),
            ColumnType::Bit(w) => format!("bit({w})"),
            ColumnType::Char(n) => format!("char({n})"),
            ColumnType::Varchar(n) => format!("varchar({n})"),
            ColumnType::Text => lob_type_name(self.col_type, self.display_width).to_owned(),
            ColumnType::Enum => {
                let members = self
                    .enum_values
                    .iter()
                    .map(|m| format!("'{}'", escape_enum_set_member(m)))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("enum({members})")
            }
            ColumnType::Set => {
                let members = self
                    .enum_values
                    .iter()
                    .map(|m| format!("'{}'", escape_enum_set_member(m)))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("set({members})")
            }
            ColumnType::Json => "json".to_owned(),
            ColumnType::Blob => lob_type_name(self.col_type, self.display_width).to_owned(),
            ColumnType::VarBinary(n) => format!("varbinary({n})"),
            ColumnType::Binary(n) => format!("binary({n})"),
        }
    }

    /// Formats a `Value` for display in the text wire protocol, applying `TIME(fsp)` and
    /// `ZEROFILL` formatting where declared on this column.
    /// A literal default as `SHOW CREATE TABLE` and `INFORMATION_SCHEMA` give it.
    pub(crate) fn default_text(&self, value: &Value) -> String {
        match value {
            Value::DateTime(_) | Value::Time(_) => {
                crate::exec::temporal_text(&crate::exec::value_to_eval(value), self.temporal_fsp)
            }
            _ => value.to_string(),
        }
    }

    pub fn format_value_text(&self, val: &Value) -> String {
        match val {
            Value::Time(us) => format_time_fsp(*us, self.temporal_fsp.min(6)),
            Value::UInt(u) if self.zerofill => {
                if let Some(w) = self.display_width {
                    format!("{u:0width$}", width = w as usize)
                } else {
                    u.to_string()
                }
            }
            Value::Bit { value, width } => {
                let bytes = bit_to_be_bytes(*value, *width);
                let mut out = String::with_capacity(2 + bytes.len() * 2);
                out.push_str("0x");
                for b in bytes {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{b:02X}");
                }
                out
            }
            _ => val.to_string(),
        }
    }
}

fn escape_enum_set_member(m: &str) -> String {
    let mut out = String::with_capacity(m.len());
    for ch in m.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("''"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            _ => out.push(ch),
        }
    }
    out
}

/// Storage / lookup kind of a secondary index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum IndexKind {
    #[default]
    BTree = 0,
    Fulltext = 1,
}

impl IndexKind {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::BTree),
            1 => Some(Self::Fulltext),
            _ => None,
        }
    }

    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::BTree => "BTREE",
            Self::Fulltext => "FULLTEXT",
        }
    }
}

/// One key part of a secondary/unique/functional/fulltext index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexKeyPart {
    Column {
        col_idx: usize,
        prefix_len: Option<u32>,
    },
    Expr {
        expr_sql: String,
        inferred_type: ColumnType,
        collation: Collation,
    },
}

/// Definition of a secondary or unique index on a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexDef {
    pub name: String,
    /// Column indices into `TableSchema::columns` in index key order (column parts only).
    pub columns: Vec<usize>,
    pub unique: bool,
    /// Persistent B+ tree root page ID (`0` for in-memory tables).
    pub root_page_id: u32,
    /// Index kind (`BTree` or reserved `Fulltext` for Block I2).
    pub kind: IndexKind,
    /// Ordered key parts (single source of truth for plain, prefix, and expression key parts).
    pub key_parts: Vec<IndexKeyPart>,
}

impl IndexDef {
    /// Constructs a plain B-tree index over full columns with `key_parts` kept in sync.
    pub fn plain(name: String, columns: Vec<usize>, unique: bool, root_page_id: u32) -> Self {
        let key_parts = columns
            .iter()
            .map(|&col_idx| IndexKeyPart::Column {
                col_idx,
                prefix_len: None,
            })
            .collect();
        Self {
            name,
            columns,
            unique,
            root_page_id,
            kind: IndexKind::BTree,
            key_parts,
        }
    }

    #[inline]
    pub fn is_fulltext(&self) -> bool {
        self.kind == IndexKind::Fulltext
    }

    /// Whether this is a primary key with a prefix of a column, see [`TableSchema::prefix_pk`].
    #[inline]
    pub fn is_primary(&self) -> bool {
        self.name == "PRIMARY"
    }

    #[inline]
    pub fn has_prefix_part(&self) -> bool {
        self.key_parts.iter().any(|p| {
            matches!(
                p,
                IndexKeyPart::Column {
                    prefix_len: Some(_),
                    ..
                }
            )
        })
    }

    #[inline]
    pub fn has_expr_part(&self) -> bool {
        self.key_parts
            .iter()
            .any(|p| matches!(p, IndexKeyPart::Expr { .. }))
    }

    #[inline]
    pub fn is_plain_col_index(&self) -> bool {
        self.kind == IndexKind::BTree && !self.has_prefix_part() && !self.has_expr_part()
    }

    /// Synchronizes `self.columns` with the `Column` parts inside `self.key_parts`.
    pub fn sync_columns_from_key_parts(&mut self) {
        self.columns = self
            .key_parts
            .iter()
            .filter_map(|p| match p {
                IndexKeyPart::Column { col_idx, .. } => Some(*col_idx),
                IndexKeyPart::Expr { .. } => None,
            })
            .collect();
    }

    /// Returns all column indices referenced by either `Column` parts or `Expr` parts.
    pub fn referenced_col_indices(&self, schema: &TableSchema) -> Vec<usize> {
        let mut out = Vec::new();
        for part in &self.key_parts {
            match part {
                IndexKeyPart::Column { col_idx, .. } => {
                    if !out.contains(col_idx) {
                        out.push(*col_idx);
                    }
                }
                IndexKeyPart::Expr { expr_sql, .. } => {
                    for c in crate::exec::expr_sql_referenced_columns(expr_sql, schema) {
                        if !out.contains(&c) {
                            out.push(c);
                        }
                    }
                }
            }
        }
        out
    }

    /// Renders the key parts for `SHOW CREATE TABLE` or `CREATE INDEX` DDL.
    pub fn render_key_parts_sql(&self, schema: &TableSchema) -> String {
        self.key_part_sql(schema).join(",")
    }

    /// The SQL of each key part.
    fn key_part_sql(&self, schema: &TableSchema) -> Vec<String> {
        if self.key_parts.is_empty() {
            return self
                .columns
                .iter()
                .map(|&c| quote_ident(&schema.columns[c].name))
                .collect();
        }
        self.key_parts
            .iter()
            .map(|part| match part {
                IndexKeyPart::Column {
                    col_idx,
                    prefix_len: None,
                } => quote_ident(&schema.columns[*col_idx].name),
                IndexKeyPart::Column {
                    col_idx,
                    prefix_len: Some(n),
                } => format!("{}({n})", quote_ident(&schema.columns[*col_idx].name)),
                IndexKeyPart::Expr { expr_sql, .. } => format!("({expr_sql})"),
            })
            .collect()
    }
}

/// Referential action executed when a referenced parent row is deleted or updated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OnDeleteAction {
    Restrict = 1,
    Cascade = 2,
    NoAction = 3,
    SetNull = 4,
    /// Does what `NoAction` does, as in `InnoDB`. Older builds refuse a catalog that has it.
    SetDefault = 5,
}

impl OnDeleteAction {
    /// Whether a change of the parent changes its children, where it is not refused.
    pub(crate) fn changes_children(self) -> bool {
        matches!(self, Self::Cascade | Self::SetNull)
    }

    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Restrict),
            2 => Some(Self::Cascade),
            3 => Some(Self::NoAction),
            4 => Some(Self::SetNull),
            5 => Some(Self::SetDefault),
            _ => None,
        }
    }

    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Restrict => "RESTRICT",
            Self::Cascade => "CASCADE",
            Self::NoAction => "NO ACTION",
            Self::SetNull => "SET NULL",
            Self::SetDefault => "SET DEFAULT",
        }
    }
}

/// Default database name used when no explicit database has been configured.
pub const DEFAULT_DATABASE: &str = "default";

/// Internal NUL delimiter separating non-default database name from table name in storage keys.
pub const TABLE_KEY_SEP: char = '\0';

/// Returns `true` for the virtual reserved `information_schema` or `performance_schema`
/// databases (case-insensitive). Reserved names cannot be created, dropped, or written to.
pub fn is_reserved_database_name(db: &str) -> bool {
    is_information_schema_name(db) || is_performance_schema_name(db)
}

/// Returns `true` iff `db` is the virtual `information_schema` database (case-insensitive).
pub fn is_information_schema_name(db: &str) -> bool {
    db.eq_ignore_ascii_case("information_schema")
}

/// Returns `true` iff `db` is the virtual `performance_schema` database (case-insensitive).
pub fn is_performance_schema_name(db: &str) -> bool {
    db.eq_ignore_ascii_case("performance_schema")
}

/// Validates a user database name (non-empty, `<= 64` bytes, no NUL byte).
pub fn validate_database_name(db: &str, span: Option<Span>) -> Result<(), SqlError> {
    if db.is_empty() || db.len() > 64 || db.contains(TABLE_KEY_SEP) {
        return Err(SqlError::wrong_db_name(db, span));
    }
    Ok(())
}

/// Encodes `(db, table_name)` into the canonical internal storage key given the catalog's
/// `effective_default_db` (`default_db.as_deref().unwrap_or(DEFAULT_DATABASE)`).
///
/// Tables in `effective_default_db` use unqualified keys (`"users"`) for 100% V1–V5 and
/// single-database backward compatibility; tables in any other database use `"<db>\0<table>"`.
pub fn encode_storage_table_key(db: &str, table: &str, effective_default_db: &str) -> String {
    if db.eq_ignore_ascii_case(effective_default_db) {
        table.to_owned()
    } else {
        let mut key = String::with_capacity(db.len() + 1 + table.len());
        key.push_str(db);
        key.push(TABLE_KEY_SEP);
        key.push_str(table);
        key
    }
}

/// Splits an internal storage key into `(db_name, display_table_name)`.
pub fn split_storage_table_key<'a>(
    storage_key: &'a str,
    effective_default_db: &'a str,
) -> (&'a str, &'a str) {
    match storage_key.split_once(TABLE_KEY_SEP) {
        Some((db, tbl)) => (db, tbl),
        None => (effective_default_db, storage_key),
    }
}

/// Validates a user-supplied table name (non-empty and free of internal NUL separators).
pub fn validate_table_name(table: &str, span: Option<Span>) -> Result<(), SqlError> {
    if table.is_empty() || table.contains(TABLE_KEY_SEP) {
        return Err(SqlError::new(
            crate::error::ErrorCategory::Syntax,
            1103,
            "42000",
            format!("Incorrect table name '{table}'"),
            span,
        ));
    }
    Ok(())
}

/// Formats an internal storage key into a reversible, collision-free key for stats,
/// integrity reports, and V3 backup manifests:
/// - Default-DB table without a leading backtick: `"users"` or `"sales.orders"`
/// - Default-DB table starting with a backtick: `` "`name`" `` (internal backticks doubled)
/// - Non-default DB table `(db, tbl)`: `` "`db`.`tbl`" `` (internal backticks doubled)
pub fn format_storage_key_for_stats(storage_key: &str) -> String {
    match storage_key.split_once(TABLE_KEY_SEP) {
        Some((db, tbl)) => format!("`{}`.`{}`", db.replace('`', "``"), tbl.replace('`', "``")),
        None => {
            if storage_key.starts_with('`') {
                format!("`{}`", storage_key.replace('`', "``"))
            } else {
                storage_key.to_owned()
            }
        }
    }
}

/// Returns `true` when the catalog state matches a completely empty default catalog (so
/// persistent storage can omit catalog pages and keep `catalog_pages == 0`).
#[allow(clippy::too_many_arguments)]
pub fn is_empty_default_catalog_state(
    entries_empty: bool,
    views_empty: bool,
    triggers_empty: bool,
    pending_drops_empty: bool,
    default_db: Option<&str>,
    databases: &BTreeSet<String>,
    database_collations_empty: bool,
    table_stats_empty: bool,
) -> bool {
    entries_empty
        && views_empty
        && triggers_empty
        && pending_drops_empty
        && default_db.is_none()
        && databases.len() == 1
        && databases.contains(DEFAULT_DATABASE)
        && database_collations_empty
        && table_stats_empty
}

/// Looks up `req_db` in `databases`, preferring an exact match and falling back to ASCII
/// case-insensitive matching.
pub fn resolve_database_in_set<'a>(
    databases: &'a BTreeSet<String>,
    req_db: &str,
) -> Option<&'a str> {
    if let Some(exact) = databases.get(req_db) {
        return Some(exact.as_str());
    }
    databases
        .iter()
        .find(|d| d.eq_ignore_ascii_case(req_db))
        .map(String::as_str)
}

/// Resolves an exact table storage key in `map` for canonical database `db` and `table`.
pub fn resolve_table_key_in_map<'a, V>(
    map: &'a BTreeMap<String, V>,
    db: &str,
    table: &str,
    effective_default_db: &str,
) -> Option<&'a str> {
    let key = encode_storage_table_key(db, table, effective_default_db);
    map.get_key_value(&key).map(|(k, _)| k.as_str())
}

/// Resolves a table storage key in `map` within `db`, trying exact match first and falling back
/// to ASCII case-insensitive table matching within the same database (used for FK references and views).
pub fn resolve_table_key_ci_in_map<'a, V>(
    map: &'a BTreeMap<String, V>,
    db: &str,
    table: &str,
    effective_default_db: &str,
) -> Option<&'a str> {
    if let Some(exact) = resolve_table_key_in_map(map, db, table, effective_default_db) {
        return Some(exact);
    }
    map.keys()
        .find(|k| {
            let (k_db, k_tbl) = split_storage_table_key(k, effective_default_db);
            k_db.eq_ignore_ascii_case(db) && k_tbl.eq_ignore_ascii_case(table)
        })
        .map(String::as_str)
}

/// Definition of a single-column or composite foreign key constraint on a child table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeyDef {
    pub name: String,
    /// Ordered child column indices into the child table's `TableSchema::columns` (non-empty).
    pub columns: Vec<usize>,
    /// Optional referenced parent database (`None` means same database as child table).
    pub ref_db: Option<String>,
    /// Referenced parent table display name (unqualified).
    pub ref_table: String,
    /// Ordered referenced parent column names (same length as `columns`).
    pub ref_columns: Vec<String>,
    pub on_delete: OnDeleteAction,
    pub on_update: OnDeleteAction,
}

impl ForeignKeyDef {
    pub fn format_col_list(&self, schema: &TableSchema) -> String {
        self.columns
            .iter()
            .map(|&c| schema.columns[c].name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn format_ref_col_list(&self) -> String {
        self.ref_columns.join(", ")
    }
}

/// Definition of a `CHECK (expr)` constraint persisted on a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckConstraintDef {
    pub name: String,
    /// Raw SQL predicate expression validated on DDL and evaluated on DML.
    pub expr_sql: String,
    /// `false` for `NOT ENFORCED`: rows may violate it.
    pub enforced: bool,
}

/// Definition of a SQL `TRIGGER` persisted in Catalog V12+ (`CATALOG_EXT_TRIGGERS = 0x0010`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerDef {
    pub name: String,
    pub table_name: String,
    pub timing: crate::ast::TriggerTiming,
    pub event: crate::ast::TriggerEvent,
    pub action_order: u32,
    pub body_sql: String,
    /// Canonical `'user'@'host'` definer string.
    pub definer: String,
    pub sql_mode: String,
    pub created_utc_us: i64,
    pub character_set_client: String,
    pub collation_connection: String,
    pub database_collation: String,
}

impl TriggerDef {
    /// Formats `(user, host)` into canonical single-quoted `'user'@'host'` form.
    pub fn format_definer(user: &str, host: &str) -> String {
        fn esc(s: &str) -> String {
            s.replace('\\', "\\\\").replace('\'', "''")
        }
        format!("'{}'@'{}'", esc(user), esc(host))
    }

    /// Parses canonical `'user'@'host'` back into `(user, host)`.
    pub fn parse_definer(definer: &str) -> (String, String) {
        fn read_quoted(s: &str) -> Option<(String, &str)> {
            let rest = s.strip_prefix('\'')?;
            let mut out = String::new();
            let mut chars = rest.char_indices();
            while let Some((idx, ch)) = chars.next() {
                if ch == '\\' {
                    let (_, next_ch) = chars.next()?;
                    out.push(next_ch);
                } else if ch == '\'' {
                    if let Some((_, '\'')) = chars.clone().next() {
                        out.push('\'');
                        let _ = chars.next();
                    } else {
                        return Some((out, &rest[idx + 1..]));
                    }
                } else {
                    out.push(ch);
                }
            }
            None
        }
        if definer.starts_with('\'') {
            if let Some((u, after_u)) = read_quoted(definer)
                && let Some(after_at) = after_u.strip_prefix('@')
                && let Some((h, after_h)) = read_quoted(after_at)
                && after_h.is_empty()
            {
                return (u, h);
            }
            // Reject malformed/trailing-junk quoted definers instead of falling through to
            // `split_once('@')`, so account lookup fails closed with 1449.
            return (definer.to_owned(), String::new());
        }
        if let Some((u, h)) = definer.split_once('@') {
            if h.starts_with('\'') {
                if let Some((hq, after_h)) = read_quoted(h)
                    && after_h.is_empty()
                {
                    return (u.trim_matches('`').to_owned(), hq);
                }
                return (definer.to_owned(), String::new());
            }
            return (
                u.trim_matches('\'').trim_matches('`').to_owned(),
                h.trim_matches('\'').trim_matches('`').to_owned(),
            );
        }
        (definer.to_owned(), "127.0.0.1".to_owned())
    }

    /// The definer as `SHOW TRIGGERS` and `INFORMATION_SCHEMA` print it: `user@host`.
    pub fn definer_account(&self) -> String {
        let (user, host) = Self::parse_definer(&self.definer);
        format!("{user}@{host}")
    }

    /// When the trigger was created, in the time zone of the session and to 1/100 second.
    pub fn created(&self) -> Value {
        const HUNDREDTH: i64 = 10_000;
        let local = self.created_utc_us + crate::stmt_env::tz_offset_us();
        Value::DateTime((local + HUNDREDTH / 2).div_euclid(HUNDREDTH) * HUNDREDTH)
    }

    /// Renders canonical `CREATE DEFINER=... TRIGGER ...` DDL.
    pub fn render_create_trigger_ddl(&self) -> String {
        let body_sep = if sql_ends_with_line_comment(&self.body_sql) {
            "\n"
        } else {
            ""
        };
        let (user, host) = Self::parse_definer(&self.definer);
        format!(
            "CREATE DEFINER={}@{} TRIGGER {} {} {} ON {} FOR EACH ROW {}{body_sep}",
            quote_ident(&user),
            quote_ident(&host),
            quote_ident(&self.name),
            self.timing.as_sql_str(),
            self.event.as_sql_str(),
            quote_ident(&self.table_name),
            self.body_sql,
        )
    }
}

/// Resolves a trigger storage key in `map` within `db` using ASCII case-insensitive matching.
pub fn resolve_trigger_key_in_map<'a>(
    map: &'a BTreeMap<String, TriggerDef>,
    db: &str,
    name: &str,
    effective_default_db: &str,
) -> Option<&'a str> {
    if let Some(exact) = resolve_table_key_in_map(map, db, name, effective_default_db) {
        return Some(exact);
    }
    map.iter()
        .find(|(k, t)| {
            let (k_db, _) = split_storage_table_key(k, effective_default_db);
            k_db.eq_ignore_ascii_case(db) && t.name.eq_ignore_ascii_case(name)
        })
        .map(|(k, _)| k.as_str())
}

/// Inserts a trigger into `triggers` with dense `1..=N` `action_order` placement honoring
/// optional `FOLLOWS` / `PRECEDES`. Returns `false` if `if_not_exists` skipped insertion.
pub fn insert_trigger_in_map(
    triggers: &mut BTreeMap<String, TriggerDef>,
    canonical_db: &str,
    eff_default: &str,
    mut trig: TriggerDef,
    order: Option<(bool /* is_follows */, &str /* other_name */)>,
    if_not_exists: bool,
    span: Option<Span>,
) -> Result<bool, SqlError> {
    if let Some(key) = resolve_trigger_key_in_map(triggers, canonical_db, &trig.name, eff_default) {
        if if_not_exists {
            if triggers[key].table_name != trig.table_name {
                return Err(SqlError::trigger_exists_on_other_table(
                    canonical_db,
                    &trig.name,
                    span,
                ));
            }
            return Ok(false);
        }
        return Err(SqlError::trigger_already_exists(span));
    }
    let mut group: Vec<(String, u32)> = triggers
        .iter()
        .filter(|(k, t)| {
            let (k_db, _) = split_storage_table_key(k, eff_default);
            k_db.eq_ignore_ascii_case(canonical_db)
                && t.table_name == trig.table_name
                && t.timing == trig.timing
                && t.event == trig.event
        })
        .map(|(k, t)| (k.clone(), t.action_order))
        .collect();
    group.sort_by_key(|(k, ord)| (*ord, k.clone()));

    let storage_key = encode_storage_table_key(canonical_db, &trig.name, eff_default);
    let insert_pos = match order {
        None => group.len(),
        Some((is_follows, other_name)) => {
            let Some(idx) = group.iter().position(|(k, _)| {
                triggers
                    .get(k)
                    .is_some_and(|t| t.name.eq_ignore_ascii_case(other_name))
            }) else {
                return Err(SqlError::referenced_trigger_does_not_exist(
                    other_name, span,
                ));
            };
            if is_follows { idx + 1 } else { idx }
        }
    };
    trig.action_order = (insert_pos + 1) as u32;
    triggers.insert(storage_key.clone(), trig);
    group.insert(insert_pos, (storage_key, 0));
    for (idx, (k, _)) in group.into_iter().enumerate() {
        if let Some(t) = triggers.get_mut(&k) {
            t.action_order = (idx + 1) as u32;
        }
    }
    Ok(true)
}

/// Removes a trigger from `triggers` and densely renumbers surviving sibling triggers `1..=N`.
pub fn drop_trigger_in_map(
    triggers: &mut BTreeMap<String, TriggerDef>,
    canonical_db: &str,
    eff_default: &str,
    name: &str,
) -> Option<TriggerDef> {
    let key = resolve_trigger_key_in_map(triggers, canonical_db, name, eff_default)?.to_owned();
    let removed = triggers.remove(&key)?;
    renumber_trigger_group_in_map(
        triggers,
        canonical_db,
        eff_default,
        &removed.table_name,
        removed.timing,
        removed.event,
    );
    Some(removed)
}

/// Densely renumbers `(db, table, timing, event)` triggers `1..=N`.
pub fn renumber_trigger_group_in_map(
    triggers: &mut BTreeMap<String, TriggerDef>,
    canonical_db: &str,
    eff_default: &str,
    table_name: &str,
    timing: crate::ast::TriggerTiming,
    event: crate::ast::TriggerEvent,
) {
    let mut group: Vec<(String, u32)> = triggers
        .iter()
        .filter(|(k, t)| {
            let (k_db, _) = split_storage_table_key(k, eff_default);
            k_db.eq_ignore_ascii_case(canonical_db)
                && t.table_name == table_name
                && t.timing == timing
                && t.event == event
        })
        .map(|(k, t)| (k.clone(), t.action_order))
        .collect();
    group.sort_by_key(|(k, ord)| (*ord, k.clone()));
    for (idx, (k, _)) in group.into_iter().enumerate() {
        if let Some(t) = triggers.get_mut(&k) {
            t.action_order = (idx + 1) as u32;
        }
    }
}

/// Drops all triggers attached to `(canonical_db, table_name)`.
pub fn drop_table_triggers_in_map(
    triggers: &mut BTreeMap<String, TriggerDef>,
    canonical_db: &str,
    eff_default: &str,
    table_name: &str,
) {
    let drop_keys: Vec<String> = triggers
        .iter()
        .filter(|(k, t)| {
            let (k_db, _) = split_storage_table_key(k, eff_default);
            k_db.eq_ignore_ascii_case(canonical_db) && t.table_name == table_name
        })
        .map(|(k, _)| k.clone())
        .collect();
    for k in drop_keys {
        triggers.remove(&k);
    }
}

/// Checks whether any trigger is attached to `(canonical_db, table_name)`.
pub fn table_has_triggers_in_map(
    triggers: &BTreeMap<String, TriggerDef>,
    canonical_db: &str,
    eff_default: &str,
    table_name: &str,
) -> bool {
    triggers.iter().any(|(k, t)| {
        let (k_db, _) = split_storage_table_key(k, eff_default);
        k_db.eq_ignore_ascii_case(canonical_db) && t.table_name == table_name
    })
}

/// Updates `table_name` for all triggers attached to `(canonical_db, old_table_name)` (same-DB rename).
pub fn rename_table_triggers_in_map(
    triggers: &mut BTreeMap<String, TriggerDef>,
    canonical_db: &str,
    eff_default: &str,
    old_table_name: &str,
    new_table_name: &str,
) {
    for (k, t) in triggers.iter_mut() {
        let (k_db, _) = split_storage_table_key(k, eff_default);
        if k_db.eq_ignore_ascii_case(canonical_db) && t.table_name == old_table_name {
            t.table_name = new_table_name.to_owned();
        }
    }
}

fn quote_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

/// Definition of a SQL `VIEW` persisted in the catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewDef {
    pub name: String,
    /// Raw SQL query body (`SELECT ...` / `WITH ...` / `UNION ...`).
    pub definition_sql: String,
    /// Optional explicit output column names from `CREATE VIEW v (c1, c2) AS ...`.
    pub columns: Vec<String>,
    /// Optional `WITH [LOCAL | CASCADED] CHECK OPTION` clause (Catalog V10+).
    pub check_option: crate::ast::ViewCheckOption,
    /// An explicitly materialized view is read-only.
    pub temptable: bool,
    /// `SQL SECURITY INVOKER`: it reads its tables with the rights of whoever uses it.
    pub invoker: bool,
}

impl ViewDef {
    /// The statement for a dump. It names no definer, so any account can load it.
    pub fn render_create_view_ddl(&self) -> String {
        let algorithm = if self.temptable {
            "ALGORITHM=TEMPTABLE "
        } else {
            ""
        };
        let security = if self.invoker {
            "SQL SECURITY INVOKER "
        } else {
            ""
        };
        self.create_view(&format!("{algorithm}{security}"))
    }

    /// The statement as `SHOW CREATE VIEW` prints it. Unless it is an `INVOKER` view, it reads its
    /// tables with the rights of the server's administrator, whoever created it.
    pub fn show_create_view_ddl(&self) -> String {
        self.create_view(&format!(
            "ALGORITHM={} DEFINER=`root`@`localhost` SQL SECURITY {} ",
            if self.temptable {
                "TEMPTABLE"
            } else {
                "UNDEFINED"
            },
            self.security_type()
        ))
    }

    pub fn security_type(&self) -> &'static str {
        if self.invoker { "INVOKER" } else { "DEFINER" }
    }

    fn create_view(&self, options: &str) -> String {
        let check_suffix = match self.check_option {
            crate::ast::ViewCheckOption::None => "",
            crate::ast::ViewCheckOption::Local => "WITH LOCAL CHECK OPTION",
            crate::ast::ViewCheckOption::Cascaded => "WITH CASCADED CHECK OPTION",
        };
        // After a line comment, the `;` of a dump needs a new line as much as the suffix does.
        let check_sep = if sql_ends_with_line_comment(&self.definition_sql) {
            "\n"
        } else if check_suffix.is_empty() {
            ""
        } else {
            " "
        };
        if self.columns.is_empty() {
            format!(
                "CREATE {options}VIEW {} AS {}{check_sep}{check_suffix}",
                quote_ident(&self.name),
                self.definition_sql
            )
        } else {
            let cols = self
                .columns
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "CREATE {options}VIEW {} ({cols}) AS {}{check_sep}{check_suffix}",
                quote_ident(&self.name),
                self.definition_sql
            )
        }
    }
}

/// Returns `true` if `sql` ends inside a `--` or `#` line comment (ignoring comments inside
/// string literals, backtick identifiers, or `/* ... */` block comments).
fn sql_ends_with_line_comment(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut in_line_comment = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' | b'`' => {
                let quote = b;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && quote != b'`' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        if i < bytes.len() && bytes[i] == quote {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                // Match Lexer: MySQL treats `--` followed by EOF or any byte <= 0x20 as a line comment.
                let next = bytes.get(i + 2).copied();
                if next.is_none_or(|c| c <= 0x20) {
                    in_line_comment = true;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'#' => {
                in_line_comment = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    in_line_comment
}

/// Formats a SQL `Value` as a MySQL-compatible literal string for DDL/DML export.
pub fn format_sql_literal(val: &Value) -> String {
    fn escape_sql_str(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 2);
        out.push('\'');
        for ch in s.chars() {
            match ch {
                '\'' => out.push_str("''"),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\0' => out.push_str("\\0"),
                c => out.push(c),
            }
        }
        out.push('\'');
        out
    }
    match val {
        Value::Null => "NULL".to_owned(),
        Value::TinyInt(v) => v.to_string(),
        Value::SmallInt(v) => v.to_string(),
        Value::Int(v) => v.to_string(),
        Value::BigInt(v) => v.to_string(),
        Value::UInt(v) => v.to_string(),
        // A `FLOAT` shows six digits; the literal needs all of them to read back unchanged.
        Value::Float32(v) => crate::types::format_f32_exact(*v),
        Value::Float(v) => crate::types::format_f64(*v),
        Value::Decimal(d) => d.to_string(),
        Value::Date(d) => format!("'{}'", format_date(*d)),
        Value::DateTime(us) => format!("'{}'", format_datetime(*us)),
        Value::Time(us) => format!("'{}'", format_time(*us)),
        Value::Year(y) => format!("{y:04}"),
        Value::Bit { value, .. } => format!("b'{value:b}'"),
        Value::Enum { label, .. } => escape_sql_str(label),
        Value::Set { label, .. } => escape_sql_str(label),
        Value::Text(s) => escape_sql_str(s),
        Value::Json(s) => escape_sql_str(s),
        Value::Bytes(b) => {
            use std::fmt::Write as _;
            let mut out = String::with_capacity(b.len() * 2 + 3);
            out.push_str("X'");
            for byte in b.iter() {
                let _ = write!(out, "{byte:02X}");
            }
            out.push('\'');
            out
        }
    }
}

/// Immutable schema of a table stored in the session catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<ColumnDef>,
    /// Single-column primary key index (`Some(c)` iff `pk_columns == [c]`, `None` for heap or
    /// composite-PK tables).
    pub pk_index: Option<usize>,
    /// Ordered primary key column indices (empty for heap tables, 1 for single-column PK,
    /// `>= 2` for composite `PRIMARY KEY (a, b, ...)`).
    pub pk_columns: Vec<usize>,
    pub indexes: Vec<IndexDef>,
    /// Optional literal DEFAULT values parallel to `columns`.
    pub column_defaults: Vec<Option<Value>>,
    /// Foreign key constraints referencing parent tables.
    pub foreign_keys: Vec<ForeignKeyDef>,
    /// Enforced `CHECK (expr)` constraints on this table.
    pub check_constraints: Vec<CheckConstraintDef>,
    /// Table-level default collation (`Collation::Utf8mb4Bin` for V1–V7 compat).
    pub default_collation: Collation,
    /// Table comment, legacy character set and index attributes (Catalog V12+).
    pub extra: Option<Box<TableExtra>>,
}

impl TableSchema {
    /// The columns that `*` and an `INSERT` without a column list stand for.
    pub fn visible_columns(&self) -> impl Iterator<Item = (usize, &ColumnDef)> {
        self.columns
            .iter()
            .enumerate()
            .filter(|(_, column)| !column.is_invisible())
    }

    pub fn comment(&self) -> &str {
        self.extra.as_ref().map_or("", |e| e.comment.as_str())
    }

    /// The secondary indexes in the order in which MySQL lists them, see [`Self::key_order`].
    pub fn indexes_as_listed(&self) -> Vec<&IndexDef> {
        let order = self.key_order();
        order.into_iter().map(|i| &self.indexes[i]).collect()
    }

    /// The attributes of the index called `name` (`PRIMARY` for the primary key).
    pub fn index_extra(&self, name: &str) -> Option<&IndexExtra> {
        self.extra
            .as_ref()?
            .indexes
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, e)| e)
    }

    /// Replaces the attributes of the index `name`; the default value removes them.
    pub fn set_index_extra(&mut self, name: &str, value: IndexExtra) {
        if value == IndexExtra::default() && self.extra.is_none() {
            return;
        }
        let extra = self.extra.get_or_insert_default();
        extra.indexes.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        if value != IndexExtra::default() {
            extra.indexes.push((name.to_owned(), value));
        }
        self.drop_empty_extra();
    }

    /// Forgets the attributes of indexes that are gone, and keeps `DESC` with its column when a
    /// key lost or moved columns since `before`. Returns whether anything changed.
    pub fn reconcile_index_extras(&mut self, before: &TableSchema) -> bool {
        fn key(schema: &TableSchema, name: &str) -> Option<Vec<String>> {
            if name.eq_ignore_ascii_case("PRIMARY") && schema.has_pk() {
                return Some(schema.column_names_sql(schema.pk_cols()));
            }
            Some(schema.find_index(name)?.1.key_part_sql(schema))
        }
        let Some(extra) = &before.extra else {
            return false;
        };
        let mut changed = false;
        for (name, old) in &extra.indexes {
            // A rename of the index has moved its attributes already.
            if self.index_extra(name) != Some(old) {
                continue;
            }
            let mut new = old.clone();
            match (key(before, name), key(self, name)) {
                (_, None) => new = IndexExtra::default(),
                (Some(was), Some(now)) if was.len() != now.len() => {
                    new.descending = now
                        .iter()
                        .enumerate()
                        .filter(|(_, column)| {
                            was.iter().enumerate().any(|(i, w)| {
                                w == *column && i < 64 && old.descending & (1 << i) != 0
                            })
                        })
                        .fold(0, |mask, (i, _)| mask | (1 << i.min(63)));
                }
                _ => continue,
            }
            if new != *old {
                self.set_index_extra(name, new);
                changed = true;
            }
        }
        changed
    }

    pub fn set_comment(&mut self, comment: &str) {
        if !comment.is_empty() || self.extra.is_some() {
            comment.clone_into(&mut self.extra.get_or_insert_default().comment);
            self.drop_empty_extra();
        }
    }

    /// The legacy character set that new columns of the table use.
    pub fn set_charset(&mut self, legacy: Option<&'static str>) {
        if legacy.is_none() && self.extra.is_none() {
            return;
        }
        self.extra.get_or_insert_default().charset = legacy;
        self.drop_empty_extra();
    }

    /// The rows with the primary key of another row, see [`TableExtra::repeated_rows`].
    #[inline]
    pub fn repeated_rows(&self) -> &[RowMark] {
        self.extra
            .as_ref()
            .map_or(&[], |extra| &extra.repeated_rows)
    }

    pub(crate) fn set_repeated_rows(&mut self, mut rows: Vec<RowMark>) {
        if !rows.is_empty() || self.extra.is_some() {
            rows.sort_unstable();
            self.extra.get_or_insert_default().repeated_rows = rows;
            self.drop_empty_extra();
        }
    }

    /// The indexes whose keys an older version made, see [`TableExtra::old_keys`].
    pub(crate) fn old_keys(&self) -> &[usize] {
        self.extra.as_ref().map_or(&[], |extra| &extra.old_keys)
    }

    pub(crate) fn set_old_keys(&mut self, old_keys: Vec<usize>) {
        if !old_keys.is_empty() || self.extra.is_some() {
            self.extra.get_or_insert_default().old_keys = old_keys;
            self.drop_empty_extra();
        }
    }

    /// Whether the primary key finds every row with a value.
    pub fn has_usable_pk(&self) -> bool {
        self.extra.as_ref().is_none_or(|extra| {
            extra.repeated_rows.is_empty() && !extra.old_keys.contains(&OLD_PRIMARY)
        })
    }

    fn drop_empty_extra(&mut self) {
        if self.extra.as_deref() == Some(&TableExtra::default()) {
            self.extra = None;
        }
    }

    /// Returns `true` when any column in this table is a `VIRTUAL` generated column.
    #[inline]
    pub fn has_virtual_column(&self) -> bool {
        self.columns.iter().any(ColumnDef::is_virtual)
    }

    /// Returns `true` when any column in this table is a `VIRTUAL` or `STORED` generated column.
    #[inline]
    pub fn has_generated_column(&self) -> bool {
        self.columns.iter().any(ColumnDef::is_generated)
    }

    /// Returns `true` when this table has either a single-column or composite `PRIMARY KEY`.
    #[inline]
    pub fn has_pk(&self) -> bool {
        !self.pk_columns.is_empty() || self.pk_index.is_some()
    }

    /// The primary key, if it has a prefix of a column. Such a table is a heap, and its primary key
    /// one of its unique indexes.
    pub fn prefix_pk(&self) -> Option<&IndexDef> {
        self.indexes.iter().find(|index| index.is_primary())
    }

    /// Whether the table has a primary key of either kind.
    pub fn has_primary_key(&self) -> bool {
        self.has_pk() || self.prefix_pk().is_some()
    }

    /// Whether the column is in the primary key of either kind.
    pub fn in_primary_key(&self, column: usize) -> bool {
        self.pk_cols().contains(&column)
            || self
                .prefix_pk()
                .is_some_and(|key| key.columns.contains(&column))
    }

    /// Returns the ordered primary key columns (`&[pk]` for legacy single-column schemas where
    /// `pk_columns` wasn't explicitly populated, or `&self.pk_columns` otherwise).
    pub fn pk_cols(&self) -> &[usize] {
        if !self.pk_columns.is_empty() {
            &self.pk_columns
        } else if let Some(ref pk) = self.pk_index {
            std::slice::from_ref(pk)
        } else {
            &[]
        }
    }
    /// Finds a column index and definition using ASCII case-insensitive matching.
    pub fn find_column(&self, name: &str) -> Option<(usize, &ColumnDef)> {
        self.columns
            .iter()
            .enumerate()
            .find(|(_, c)| c.name.eq_ignore_ascii_case(name))
    }

    /// Finds an index position and definition using ASCII case-insensitive matching.
    pub fn find_index(&self, name: &str) -> Option<(usize, &IndexDef)> {
        self.indexes
            .iter()
            .enumerate()
            .find(|(_, idx)| idx.name.eq_ignore_ascii_case(name))
    }

    /// Finds a foreign key position and definition using ASCII case-insensitive matching.
    pub fn find_foreign_key(&self, name: &str) -> Option<(usize, &ForeignKeyDef)> {
        self.foreign_keys
            .iter()
            .enumerate()
            .find(|(_, fk)| fk.name.eq_ignore_ascii_case(name))
    }

    /// Finds a `CHECK` constraint position and definition using ASCII case-insensitive matching.
    pub fn find_check_constraint(&self, name: &str) -> Option<(usize, &CheckConstraintDef)> {
        self.check_constraints
            .iter()
            .enumerate()
            .find(|(_, chk)| chk.name.eq_ignore_ascii_case(name))
    }

    /// Puts the checks in the order of their names, as MySQL shows and evaluates them.
    pub(crate) fn sort_checks(&mut self) {
        self.check_constraints
            .sort_by_cached_key(|check| check.name.to_lowercase());
    }

    /// The literal `DEFAULT` of column `idx`, if it has one, in the time zone of the session.
    pub fn column_default(&self, idx: usize) -> Option<Cow<'_, Value>> {
        let value = self.stored_default(idx)?;
        Some(match value {
            Value::DateTime(us) if self.columns[idx].default_is_moment() => Cow::Owned(
                Value::DateTime(us.saturating_add(crate::stmt_env::tz_offset_us())),
            ),
            _ => Cow::Borrowed(value),
        })
    }

    /// The literal `DEFAULT` of column `idx` as the catalog keeps it.
    pub(crate) fn stored_default(&self, idx: usize) -> Option<&Value> {
        self.column_defaults.get(idx).and_then(Option::as_ref)
    }

    /// Returns the column index of the table's `AUTO_INCREMENT` column, if any.
    pub fn auto_increment_index(&self) -> Option<usize> {
        self.columns.iter().position(|c| c.auto_increment)
    }

    /// Builds MySQL-compatible column metadata for column `idx`.
    pub fn column_meta(&self, idx: usize) -> ColumnMeta {
        let col = &self.columns[idx];
        let mut meta = ColumnMeta::new(
            col.name.clone(),
            self.name.clone(),
            col.col_type,
            col.not_null,
            col.primary_key || self.in_primary_key(idx),
        );
        if col.col_type.is_text_like() {
            meta.collation_id = col.collation.wire_id();
        } else if col.col_type == ColumnType::Json {
            meta.collation_id = Collation::Utf8mb4Bin.wire_id();
        }
        meta.unsigned = col.col_type.is_unsigned() || col.zerofill;
        meta.zerofill = col.zerofill;
        meta.display_width = col.display_width;
        meta.auto_increment = col.auto_increment;
        if matches!(
            col.col_type,
            ColumnType::DateTime | ColumnType::Timestamp | ColumnType::Time
        ) {
            let fsp = if col.default_current_timestamp {
                col.temporal_fsp.max(col.default_current_timestamp_fsp)
            } else {
                col.temporal_fsp
            };
            meta.decimals = fsp.min(6);
        }
        meta
    }

    /// Renders a valid MySQL `CREATE TABLE` DDL statement for `SHOW CREATE TABLE`.
    pub fn render_create_table_ddl(&self) -> String {
        self.render_create_table_ddl_with_auto_inc(None)
    }

    /// An index other than the primary key, as `CREATE TABLE` and `ALTER TABLE ... ADD` name it.
    pub(crate) fn index_ddl(&self, index: &IndexDef) -> String {
        let kind = if index.is_fulltext() {
            "FULLTEXT KEY"
        } else if index.unique {
            "UNIQUE KEY"
        } else {
            "KEY"
        };
        let parts = self.index_key_sql(index);
        format!("{kind} {} {parts}", quote_ident(&index.name))
    }

    /// Renders a valid `CREATE TABLE` DDL statement, optionally including an explicit
    /// `AUTO_INCREMENT=<n>` table option when the table has an `AUTO_INCREMENT` column and `n > 1`.
    pub fn render_create_table_ddl_with_auto_inc(&self, next_auto_inc: Option<u64>) -> String {
        let mut lines: Vec<String> = Vec::with_capacity(
            self.columns.len()
                + self.indexes.len()
                + self.foreign_keys.len()
                + self.check_constraints.len()
                + 1,
        );
        let (table_charset, table_collation) = self.charset_and_collation();
        // A column says its collation when the table's is not the one the character set implies.
        let implied = match legacy_charset(table_charset) {
            Some(default) => default == table_collation,
            None => self.default_collation.is_default_for_charset(),
        };
        for (idx, col) in self.columns.iter().enumerate() {
            let type_sql = col.render_type_sql();
            let (charset, collation) = col.charset_and_collation();
            let collate_sql = if !col.col_type.is_text_like() {
                String::new()
            } else if collation != table_collation {
                format!(" CHARACTER SET {charset} COLLATE {collation}")
            } else if !implied {
                format!(" COLLATE {collation}")
            } else {
                String::new()
            };
            let gen_sql = match &col.generated {
                Some(g) => format!(
                    " GENERATED ALWAYS AS ({}) {}",
                    g.expr_sql,
                    g.storage.as_sql()
                ),
                None => String::new(),
            };
            let null_sql = if col.not_null {
                " NOT NULL"
            } else if col.col_type == ColumnType::Timestamp {
                " NULL"
            } else {
                ""
            };
            let default_sql = if col.is_generated() {
                String::new()
            } else if col.default_current_timestamp {
                let eff_fsp = col.temporal_fsp.max(col.default_current_timestamp_fsp);
                if eff_fsp > 0 {
                    format!(" DEFAULT CURRENT_TIMESTAMP({eff_fsp})")
                } else {
                    " DEFAULT CURRENT_TIMESTAMP".to_owned()
                }
            } else if let Some(expr) = col.default_expr() {
                format!(" DEFAULT ({expr})")
            } else {
                match self.column_default(idx) {
                    Some(val) => format!(" DEFAULT {}", default_literal(col, &val)),
                    None if col.not_null
                        || col.has_no_default()
                        || col.auto_increment
                        || matches!(col.col_type, ColumnType::Text | ColumnType::Blob) =>
                    {
                        String::new()
                    }
                    None => " DEFAULT NULL".to_owned(),
                }
            };
            let auto_inc_sql = if col.auto_increment {
                " AUTO_INCREMENT"
            } else {
                ""
            };
            let on_update_sql = match (col.on_update_now(), col.temporal_fsp) {
                (false, _) => String::new(),
                (true, 0) => " ON UPDATE CURRENT_TIMESTAMP".to_owned(),
                (true, fsp) => format!(" ON UPDATE CURRENT_TIMESTAMP({fsp})"),
            };
            let invisible_sql = if col.is_invisible() {
                " /*!80023 INVISIBLE */"
            } else {
                ""
            };
            let comment_sql = if col.comment().is_empty() {
                String::new()
            } else {
                let comment = format_sql_literal(&Value::Text(col.comment().into()));
                format!(" COMMENT {comment}")
            };
            lines.push(format!(
                "  {} {type_sql}{collate_sql}{gen_sql}{null_sql}{default_sql}{on_update_sql}{auto_inc_sql}{invisible_sql}{comment_sql}",
                quote_ident(&col.name)
            ));
        }
        let pk_cols = self.pk_cols();
        if !pk_cols.is_empty() {
            let parts = self.index_parts_sql("PRIMARY", pk_cols);
            lines.push(format!("  PRIMARY KEY {parts}"));
        }
        if let Some(key) = self.prefix_pk() {
            lines.push(format!("  PRIMARY KEY {}", self.index_key_sql(key)));
        }
        for idx in self.indexes_as_listed() {
            if idx.is_primary() {
                continue;
            }
            lines.push(format!("  {}", self.index_ddl(idx)));
        }
        let mut foreign_keys: Vec<&ForeignKeyDef> = self.foreign_keys.iter().collect();
        foreign_keys.sort_by_cached_key(|fk| fk.name.to_lowercase());
        for fk in foreign_keys {
            let fk_cols = fk
                .columns
                .iter()
                .map(|&c| quote_ident(&self.columns[c].name))
                .collect::<Vec<_>>()
                .join(", ");
            let ref_cols = fk
                .ref_columns
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ");
            let ref_target = match &fk.ref_db {
                Some(db) => format!("{}.{}", quote_ident(db), quote_ident(&fk.ref_table)),
                None => quote_ident(&fk.ref_table),
            };
            let on_delete_sql = if fk.on_delete != OnDeleteAction::Restrict {
                format!(" ON DELETE {}", fk.on_delete.as_sql())
            } else {
                String::new()
            };
            let on_update_sql = if fk.on_update != OnDeleteAction::Restrict {
                format!(" ON UPDATE {}", fk.on_update.as_sql())
            } else {
                String::new()
            };
            lines.push(format!(
                "  CONSTRAINT {} FOREIGN KEY ({fk_cols}) REFERENCES {ref_target} ({ref_cols}){on_delete_sql}{on_update_sql}",
                quote_ident(&fk.name),
            ));
        }
        for chk in &self.check_constraints {
            // Expressions stored before comments were dropped may still hold one.
            lines.push(format!(
                "  CONSTRAINT {} CHECK ({}){}",
                quote_ident(&chk.name),
                crate::exec::canonicalize_check_constraint_sql(&chk.expr_sql, false),
                if chk.enforced {
                    ""
                } else {
                    " /*!80016 NOT ENFORCED */"
                }
            ));
        }
        let auto_inc_tail = if self.auto_increment_index().is_some()
            && let Some(next_id) = next_auto_inc
            && next_id > 1
        {
            format!(" AUTO_INCREMENT={next_id}")
        } else {
            String::new()
        };
        // Replaying this DDL may inherit a different database default, even for utf8mb4_bin.
        let mut tail = format!(" ENGINE=InnoDB{auto_inc_tail} DEFAULT CHARSET={table_charset}");
        if legacy_charset(table_charset) != Some(table_collation) {
            tail.push_str(" COLLATE=");
            tail.push_str(table_collation);
        }
        if !self.comment().is_empty() {
            let comment = format_sql_literal(&Value::Text(self.comment().into()));
            tail.push_str(" COMMENT=");
            tail.push_str(&comment);
        }
        format!(
            "CREATE TABLE {} (\n{}\n){tail}",
            quote_ident(&self.name),
            lines.join(",\n")
        )
    }

    /// The character set and collation that MySQL names for the table's default.
    pub fn charset_and_collation(&self) -> (&'static str, &'static str) {
        match self.extra.as_deref().and_then(|e| e.charset) {
            Some(legacy) => (charset_of(legacy), legacy),
            None => (
                self.default_collation.charset_name(),
                self.default_collation.name(),
            ),
        }
    }

    /// `(columns) [USING x] [COMMENT 'text']` of the index `name`.
    pub fn index_parts_sql(&self, name: &str, columns: &[usize]) -> String {
        self.key_parts_with_extra(name, self.column_names_sql(columns))
    }

    /// The key parts of `idx` in parentheses, with `DESC`, and its options.
    pub fn index_key_sql(&self, idx: &IndexDef) -> String {
        self.key_parts_with_extra(&idx.name, idx.key_part_sql(self))
    }

    fn column_names_sql(&self, columns: &[usize]) -> Vec<String> {
        let name = |&c: &usize| format!("`{}`", self.columns[c].name.replace('`', "``"));
        columns.iter().map(name).collect()
    }

    fn key_parts_with_extra(&self, name: &str, mut parts: Vec<String>) -> String {
        let extra = self.index_extra(name);
        for (position, part) in parts.iter_mut().enumerate() {
            if extra.is_some_and(|e| position < 64 && e.descending & (1 << position) != 0) {
                part.push_str(" DESC");
            }
        }
        let parts = parts.join(",");
        let mut sql = format!("({parts})");
        if let Some(extra) = extra {
            match extra.using {
                Some(IndexAlgorithm::BTree) => sql.push_str(" USING BTREE"),
                Some(IndexAlgorithm::Hash) => sql.push_str(" USING HASH"),
                None => {}
            }
            if !extra.comment.is_empty() {
                let comment = format_sql_literal(&Value::Text(extra.comment.clone()));
                sql.push_str(" COMMENT ");
                sql.push_str(&comment);
            }
            if extra.invisible {
                sql.push_str(" /*!80000 INVISIBLE */");
            }
        }
        sql
    }
}

/// The character set a legacy collation belongs to.
fn charset_of(collation: &'static str) -> &'static str {
    collation.split('_').next().unwrap_or(collation)
}

/// A literal `DEFAULT` as `SHOW CREATE TABLE` writes it: quoted, apart from bit and hex values.
fn default_literal(column: &ColumnDef, value: &Value) -> String {
    match value {
        Value::DateTime(_) | Value::Time(_) => format!("'{}'", column.default_text(value)),
        Value::TinyInt(_)
        | Value::SmallInt(_)
        | Value::Int(_)
        | Value::BigInt(_)
        | Value::UInt(_)
        | Value::Float32(_)
        | Value::Float(_)
        | Value::Decimal(_)
        | Value::Year(_) => format!("'{}'", format_sql_literal(value)),
        _ => format_sql_literal(value),
    }
}

/// Pre-validated per-row update tuple `(old_primary_key, old_row, new_row, changed)`.
pub type TableUpdateOp = (Vec<u8>, Vec<Value>, Vec<Value>, bool);

type PkInsertOp = (Vec<u8>, Vec<Value>, Option<[u8; 8]>);

/// In-memory storage tree for a secondary index (B-tree or FULLTEXT inverted index).
#[derive(Debug, Clone)]
pub enum InMemIndexTree {
    BTree(BTreeMap<Vec<u8>, ()>),
    Fulltext(BTreeMap<Vec<u8>, Vec<u8>>),
}

impl InMemIndexTree {
    #[inline]
    pub fn new_for_def(def: &IndexDef) -> Self {
        if def.is_fulltext() {
            Self::Fulltext(BTreeMap::new())
        } else {
            Self::BTree(BTreeMap::new())
        }
    }

    #[inline]
    pub fn as_btree(&self) -> Option<&BTreeMap<Vec<u8>, ()>> {
        match self {
            Self::BTree(m) => Some(m),
            Self::Fulltext(_) => None,
        }
    }

    #[inline]
    pub fn as_btree_mut(&mut self) -> Option<&mut BTreeMap<Vec<u8>, ()>> {
        match self {
            Self::BTree(m) => Some(m),
            Self::Fulltext(_) => None,
        }
    }

    #[inline]
    pub fn as_fulltext(&self) -> Option<&BTreeMap<Vec<u8>, Vec<u8>>> {
        match self {
            Self::Fulltext(m) => Some(m),
            Self::BTree(_) => None,
        }
    }

    #[inline]
    pub fn as_fulltext_mut(&mut self) -> Option<&mut BTreeMap<Vec<u8>, Vec<u8>>> {
        match self {
            Self::Fulltext(m) => Some(m),
            Self::BTree(_) => None,
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        match self {
            Self::BTree(m) => m.clear(),
            Self::Fulltext(m) => m.clear(),
        }
    }
}

/// Primary storage representation for an in-memory table, mirroring the exact E05 hybrid
/// Clustered vs RowID + PK-map layout used by `PersistentStore`.
#[derive(Debug, Clone)]
pub struct Table {
    pub table_id: u32,
    pub schema: TableSchema,
    pub layout_mode: TableLayoutMode,
    /// Primary rows keyed by encoded PK (`Clustered`) or 8-byte generation-tagged RowID (`RowId`).
    pub rows: BTreeMap<Vec<u8>, Vec<Value>>,
    /// Hidden unique PK -> 8-byte RowID map for `RowId` tables with a wide primary key.
    pub pk_map: Option<BTreeMap<Vec<u8>, [u8; 8]>>,
    /// Monotonic slot counter for `RowId` tables.
    pub next_row_id: u64,
    /// Next `AUTO_INCREMENT` value for tables with an `AUTO_INCREMENT` column.
    pub next_auto_inc: u64,
    /// Secondary/unique/fulltext index trees parallel to `schema.indexes`.
    pub secondary_indexes: Vec<InMemIndexTree>,
    /// The size of all rows that were ever written, so that what a table takes is measured again
    /// after many bytes and not only after many rows.
    pub(crate) written_bytes: usize,
}

impl Table {
    pub fn new(schema: TableSchema) -> Self {
        Self::with_id(0, schema)
    }

    pub fn with_id(table_id: u32, schema: TableSchema) -> Self {
        Self::with_id_and_auto_inc(table_id, schema, 1)
    }

    pub fn with_id_and_auto_inc(table_id: u32, schema: TableSchema, next_auto_inc: u64) -> Self {
        let layout_mode = select_layout_mode(&schema);
        let pk_map = if layout_mode == TableLayoutMode::RowId && schema.has_pk() {
            Some(BTreeMap::new())
        } else {
            None
        };
        let secondary_indexes = schema
            .indexes
            .iter()
            .map(InMemIndexTree::new_for_def)
            .collect();
        Self {
            table_id,
            schema,
            layout_mode,
            rows: BTreeMap::new(),
            pk_map,
            next_row_id: 1,
            next_auto_inc: next_auto_inc.max(1),
            secondary_indexes,
            written_bytes: 0,
        }
    }

    /// Evaluates a `FULLTEXT` index query against this in-memory table (optionally reconciled
    /// against an MVCC / local-write delta overlay), returning `(locator, visible_row, score)`.
    pub fn eval_fulltext(
        &self,
        idx_pos: usize,
        query: &fulltext::FulltextQuery,
        mvcc_overlay: Option<&fulltext::FtMvccOverlay<'_>>,
    ) -> Result<Vec<fulltext::FulltextHit>, StorageError> {
        self.eval_fulltext_with_cancel(idx_pos, query, mvcc_overlay, &mut || Ok(()))
    }

    pub fn eval_fulltext_with_cancel(
        &self,
        idx_pos: usize,
        query: &fulltext::FulltextQuery,
        mvcc_overlay: Option<&fulltext::FtMvccOverlay<'_>>,
        cancel_check: &mut dyn FnMut() -> Result<(), StorageError>,
    ) -> Result<Vec<fulltext::FulltextHit>, StorageError> {
        let Some(idx) = self.schema.indexes.get(idx_pos) else {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "missing FULLTEXT index pos {idx_pos} on '{}'",
                    self.schema.name
                ),
            });
        };
        let Some(ft_map) = self
            .secondary_indexes
            .get(idx_pos)
            .and_then(InMemIndexTree::as_fulltext)
        else {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: format!("index '{}' is not FULLTEXT", idx.name),
            });
        };
        let collation = fulltext::word_collation(&self.schema, idx);
        let mut reader = fulltext::BTreeMapFtReader(ft_map);
        let rows = &self.rows;
        let fetch_row =
            |_: &mut fulltext::BTreeMapFtReader<'_>, loc: &[u8]| Ok(rows.get(loc).cloned());
        let scores = fulltext::search(
            &mut reader,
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
                rows.get(&loc).cloned()
            };
            if let Some(row) = row_opt {
                out.push((loc, row, score));
            }
        }
        Ok(out)
    }

    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    pub fn contains_pk(&self, raw_pk: &[u8]) -> bool {
        match &self.pk_map {
            Some(map) => map.contains_key(raw_pk),
            None => self.rows.contains_key(raw_pk),
        }
    }

    pub fn get_by_pk(&self, raw_pk: &[u8]) -> Option<&Vec<Value>> {
        match &self.pk_map {
            Some(map) => {
                let rid_bytes = map.get(raw_pk)?;
                self.rows.get(rid_bytes.as_slice())
            }
            None => self.rows.get(raw_pk),
        }
    }

    pub fn get_keyed_by_pk(&self, raw_pk: &[u8]) -> Option<(Vec<u8>, Vec<Value>)> {
        match &self.pk_map {
            Some(map) => {
                let rid_bytes = map.get(raw_pk)?;
                let row = self.rows.get(rid_bytes.as_slice())?;
                Some((rid_bytes.to_vec(), row.clone()))
            }
            None => {
                let row = self.rows.get(raw_pk)?;
                Some((raw_pk.to_vec(), row.clone()))
            }
        }
    }

    /// Scans all `(primary_tree_key, row)` pairs in PK order (when table has PK) or RowID order.
    pub fn scan_all_keyed(&self) -> Vec<(Vec<u8>, Vec<Value>)> {
        if let Some(ref map) = self.pk_map {
            let mut out = Vec::with_capacity(map.len());
            for rid in map.values() {
                if let Some(row) = self.rows.get(rid.as_slice()) {
                    out.push((rid.to_vec(), row.clone()));
                }
            }
            out
        } else {
            self.rows
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }
    }

    /// Range-scans the primary key index (clustered tree or PK-map), optionally skipping primary
    /// row fetches when `covering_only` is true on a `RowId` table.
    pub fn scan_pk_range(
        &self,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
    ) -> Result<Vec<Vec<Value>>, StorageError> {
        let lo = match start {
            None => Bound::Unbounded,
            Some(k) if start_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        let hi = match end {
            None => Bound::Unbounded,
            Some(k) if end_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        if let (Some(s), Some(e)) = (start, end)
            && (s > e || (s == e && (!start_inc || !end_inc)))
        {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        if let Some(ref map) = self.pk_map {
            for (raw_pk, rid) in map.range::<[u8], _>((lo, hi)) {
                if covering_only && let Some(pk_col) = self.schema.pk_index {
                    let mut row = vec![Value::Null; self.schema.columns.len()];
                    row[pk_col] =
                        crate::storage::decode_raw_pk(&self.schema.columns[pk_col], raw_pk)?;
                    out.push(row);
                } else if let Some(row) = self.rows.get(rid.as_slice()) {
                    out.push(row.clone());
                }
            }
        } else {
            for (_, row) in self.rows.range::<[u8], _>((lo, hi)) {
                out.push(row.clone());
            }
        }
        Ok(out)
    }

    /// Range-scans secondary index `idx_pos`, reconstructing rows directly from keys when
    /// `covering_only` is true (`Using index`) or fetching primary rows otherwise.
    pub fn scan_secondary_index(
        &self,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
        covering_only: bool,
    ) -> Result<Vec<Vec<Value>>, StorageError> {
        let lo = match start {
            None => Bound::Unbounded,
            Some(k) if start_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        let hi = match end {
            None => Bound::Unbounded,
            Some(k) if end_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        if let (Some(s), Some(e)) = (start, end)
            && (s > e || (s == e && (!start_inc || !end_inc)))
        {
            return Ok(Vec::new());
        }
        let idx_def = &self.schema.indexes[idx_pos];
        let Some(tree) = self.secondary_indexes[idx_pos].as_btree() else {
            return Ok(Vec::new());
        };
        let clustered_pk_col = if self.layout_mode == TableLayoutMode::Clustered {
            self.schema.pk_index.map(|c| &self.schema.columns[c])
        } else {
            None
        };
        let mut out = Vec::new();
        for (key, ()) in tree.range::<[u8], _>((lo, hi)) {
            let (vals, loc) = decode_secondary_index_key_for_def(
                key,
                &self.schema.columns,
                idx_def,
                clustered_pk_col,
            )?;
            if covering_only && idx_def.is_plain_col_index() {
                let mut row = vec![Value::Null; self.schema.columns.len()];
                for (&col_idx, val) in idx_def.columns.iter().zip(vals) {
                    row[col_idx] = val;
                }
                if let (Some(pk_col), DecodedLocator::Clustered { pk_val, .. }) =
                    (self.schema.pk_index, loc)
                {
                    row[pk_col] = pk_val;
                }
                out.push(row);
            } else {
                let primary_key: &[u8] = match &loc {
                    DecodedLocator::Clustered { raw_pk, .. } => raw_pk.as_slice(),
                    DecodedLocator::RowId { raw_key, .. } => raw_key.as_slice(),
                };
                if let Some(row) = self.rows.get(primary_key) {
                    out.push(row.clone());
                }
            }
        }
        Ok(out)
    }

    /// Probes secondary index `idx_pos` for any entry beginning with `prefix` and returns its
    /// trailing locator bytes if present (used for O(log N) `UNIQUE` enforcement).
    pub fn unique_prefix_locator(&self, idx_pos: usize, prefix: &[u8]) -> Option<Vec<u8>> {
        let hi_owned = next_prefix_key(prefix);
        let lo = Bound::Included(prefix);
        let hi = match hi_owned.as_deref() {
            Some(k) => Bound::Excluded(k),
            None => Bound::Unbounded,
        };
        let tree = self.secondary_indexes[idx_pos].as_btree()?;
        tree.range::<[u8], _>((lo, hi))
            .next()
            .map(|(k, ())| k[prefix.len()..].to_vec())
    }

    /// Probes secondary index `idx_pos` for `prefix` and returns the matching row's canonical key
    /// (`raw_pk` if table has PK, else 8-byte `row_id`).
    pub fn unique_prefix_canonical_key(
        &self,
        idx_pos: usize,
        prefix: &[u8],
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let hi_owned = next_prefix_key(prefix);
        let lo = Bound::Included(prefix);
        let hi = match hi_owned.as_deref() {
            Some(k) => Bound::Excluded(k),
            None => Bound::Unbounded,
        };
        let Some((sec_key, ())) = self.secondary_indexes[idx_pos]
            .as_btree()
            .and_then(|t| t.range::<[u8], _>((lo, hi)).next())
        else {
            return Ok(None);
        };
        let idx_def = &self.schema.indexes[idx_pos];
        let clustered_pk_col = if self.layout_mode == TableLayoutMode::Clustered {
            self.schema.pk_index.map(|c| &self.schema.columns[c])
        } else {
            None
        };
        let (_, loc) = decode_secondary_index_key_for_def(
            sec_key,
            &self.schema.columns,
            idx_def,
            clustered_pk_col,
        )?;
        match loc {
            DecodedLocator::Clustered { raw_pk, .. } => Ok(Some(raw_pk)),
            DecodedLocator::RowId { raw_key, .. } => {
                if self.schema.has_pk() {
                    let Some(row) = self.rows.get(raw_key.as_slice()) else {
                        return Ok(None);
                    };
                    encode_raw_pk(&self.schema, row)
                } else {
                    Ok(Some(raw_key.to_vec()))
                }
            }
        }
    }

    /// Range-scans PK returning `(raw_pk, row)` pairs for MVCC snapshot merging.
    pub fn scan_pk_range_keyed(
        &self,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Vec<(Vec<u8>, Vec<Value>)> {
        let lo = match start {
            None => Bound::Unbounded,
            Some(k) if start_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        let hi = match end {
            None => Bound::Unbounded,
            Some(k) if end_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        if let (Some(s), Some(e)) = (start, end)
            && (s > e || (s == e && (!start_inc || !end_inc)))
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        if let Some(ref map) = self.pk_map {
            for (raw_pk, rid) in map.range::<[u8], _>((lo, hi)) {
                if let Some(row) = self.rows.get(rid.as_slice()) {
                    out.push((raw_pk.clone(), row.clone()));
                }
            }
        } else {
            for (k, row) in self.rows.range::<[u8], _>((lo, hi)) {
                out.push((k.clone(), row.clone()));
            }
        }
        out
    }

    /// Range-scans secondary index `idx_pos` returning `(canonical_key, full_row)` pairs for MVCC
    /// snapshot merging.
    pub fn scan_secondary_keyed(
        &self,
        idx_pos: usize,
        start: Option<&[u8]>,
        start_inc: bool,
        end: Option<&[u8]>,
        end_inc: bool,
    ) -> Result<Vec<KeyedRow>, StorageError> {
        let lo = match start {
            None => Bound::Unbounded,
            Some(k) if start_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        let hi = match end {
            None => Bound::Unbounded,
            Some(k) if end_inc => Bound::Included(k),
            Some(k) => Bound::Excluded(k),
        };
        if let (Some(s), Some(e)) = (start, end)
            && (s > e || (s == e && (!start_inc || !end_inc)))
        {
            return Ok(Vec::new());
        }
        let idx_def = &self.schema.indexes[idx_pos];
        let Some(tree) = self.secondary_indexes[idx_pos].as_btree() else {
            return Ok(Vec::new());
        };
        let clustered_pk_col = if self.layout_mode == TableLayoutMode::Clustered {
            self.schema.pk_index.map(|c| &self.schema.columns[c])
        } else {
            None
        };
        let mut out = Vec::new();
        for (key, ()) in tree.range::<[u8], _>((lo, hi)) {
            let (_, loc) = decode_secondary_index_key_for_def(
                key,
                &self.schema.columns,
                idx_def,
                clustered_pk_col,
            )?;
            let primary_key: &[u8] = match &loc {
                DecodedLocator::Clustered { raw_pk, .. } => raw_pk.as_slice(),
                DecodedLocator::RowId { raw_key, .. } => raw_key.as_slice(),
            };
            if let Some(row) = self.rows.get(primary_key) {
                let canonical_key = match loc {
                    DecodedLocator::Clustered { raw_pk, .. } => raw_pk,
                    DecodedLocator::RowId { raw_key, .. } => {
                        if self.schema.has_pk() {
                            encode_raw_pk(&self.schema, row)?.unwrap_or_else(|| raw_key.to_vec())
                        } else {
                            raw_key.to_vec()
                        }
                    }
                };
                out.push((canonical_key, row.clone()));
            }
        }
        Ok(out)
    }

    /// Inserts a pre-validated row into primary storage, optional PK map, and all secondary indexes.
    pub fn insert_row(&mut self, row: Vec<Value>) -> Result<(), StorageError> {
        self.written_bytes += crate::spill::estimate_row_bytes(&row);
        let maybe_pk = encode_raw_pk(&self.schema, &row)?;
        let observed_auto_inc = self
            .schema
            .auto_increment_index()
            .and_then(|ai_col| row.get(ai_col).and_then(Value::as_u64))
            .filter(|&v| v > 0);
        let row_id = if self.layout_mode == TableLayoutMode::RowId {
            let slot = self.next_row_id;
            self.next_row_id += 1;
            Some(pack_row_id(1, slot))
        } else {
            None
        };

        let mut sec_keys = Vec::with_capacity(self.schema.indexes.len());
        for idx in &self.schema.indexes {
            if idx.is_fulltext() {
                sec_keys.push(Vec::new());
                continue;
            }
            let (sec_key, _, _) = build_secondary_index_key_for_def(
                self.layout_mode,
                &self.schema,
                idx,
                &row,
                row_id,
            )?;
            sec_keys.push(sec_key);
        }

        let primary_locator = match self.layout_mode {
            TableLayoutMode::Clustered => {
                let pk = maybe_pk.expect("clustered table has PK");
                let loc = pk.clone();
                self.rows.insert(pk, row.clone());
                loc
            }
            TableLayoutMode::RowId => {
                let rid_bytes = encode_u64_key(row_id.expect("row_id allocated"));
                if let (Some(map), Some(pk)) = (&mut self.pk_map, maybe_pk) {
                    map.insert(pk, rid_bytes);
                }
                let loc = rid_bytes.to_vec();
                self.rows.insert(loc.clone(), row.clone());
                loc
            }
        };
        for ((idx, tree), key) in self
            .schema
            .indexes
            .iter()
            .zip(self.secondary_indexes.iter_mut())
            .zip(sec_keys)
        {
            match tree {
                InMemIndexTree::BTree(m) => {
                    m.insert(key, ());
                }
                InMemIndexTree::Fulltext(m) => {
                    fulltext::insert_doc(
                        m,
                        idx,
                        fulltext::word_collation(&self.schema, idx),
                        &primary_locator,
                        &row,
                    )?;
                }
            }
        }
        if let Some(val) = observed_auto_inc {
            self.next_auto_inc = self.next_auto_inc.max(val.saturating_add(1));
        }
        Ok(())
    }

    /// Applies pre-validated updates to primary storage, PK map, and affected secondary indexes.
    pub fn apply_updates(&mut self, updates: Vec<TableUpdateOp>) -> Result<(), StorageError> {
        // Compute all old and new secondary index keys first.
        let mut idx_deletes: Vec<Vec<Vec<u8>>> = vec![Vec::new(); self.schema.indexes.len()];
        let mut idx_inserts: Vec<Vec<Vec<u8>>> = vec![Vec::new(); self.schema.indexes.len()];
        let mut ft_deletes: Vec<Vec<(Vec<u8>, Vec<Value>)>> =
            vec![Vec::new(); self.schema.indexes.len()];
        let mut ft_inserts: Vec<Vec<(Vec<u8>, Vec<Value>)>> =
            vec![Vec::new(); self.schema.indexes.len()];
        let mut pk_deletes: Vec<Vec<u8>> = Vec::new();
        let mut pk_inserts: Vec<PkInsertOp> = Vec::new();
        let ai_col = self.schema.auto_increment_index();
        let mut max_observed_auto_inc: Option<u64> = None;

        for (old_primary_key, old_row, new_row, changed) in updates {
            if !changed {
                continue;
            }
            if let Some(col_idx) = ai_col
                && let Some(val) = new_row.get(col_idx).and_then(Value::as_u64)
                && val > 0
            {
                max_observed_auto_inc =
                    Some(max_observed_auto_inc.map_or(val, |prev| prev.max(val)));
            }
            let row_id = if self.layout_mode == TableLayoutMode::RowId {
                Some(crate::storage::format::decode_u64_key(&old_primary_key)?)
            } else {
                None
            };
            let new_primary_key = if self.layout_mode == TableLayoutMode::Clustered {
                encode_raw_pk(&self.schema, &new_row)?.expect("clustered PK")
            } else {
                old_primary_key.clone()
            };
            for (i, idx) in self.schema.indexes.iter().enumerate() {
                if idx.is_fulltext() {
                    if old_primary_key != new_primary_key
                        || !fulltext::fulltext_cols_equal(idx, &old_row, &new_row)
                    {
                        ft_deletes[i].push((old_primary_key.clone(), old_row.clone()));
                        ft_inserts[i].push((new_primary_key.clone(), new_row.clone()));
                    }
                    continue;
                }
                let (old_sk, _, _) = build_secondary_index_key_for_def(
                    self.layout_mode,
                    &self.schema,
                    idx,
                    &old_row,
                    row_id,
                )?;
                let (new_sk, _, _) = build_secondary_index_key_for_def(
                    self.layout_mode,
                    &self.schema,
                    idx,
                    &new_row,
                    row_id,
                )?;
                if old_sk != new_sk {
                    idx_deletes[i].push(old_sk);
                    idx_inserts[i].push(new_sk);
                }
            }
            self.written_bytes += crate::spill::estimate_row_bytes(&new_row);
            match self.layout_mode {
                TableLayoutMode::Clustered => {
                    if new_primary_key != old_primary_key {
                        pk_deletes.push(old_primary_key);
                    }
                    pk_inserts.push((new_primary_key, new_row, None));
                }
                TableLayoutMode::RowId => {
                    let mut rid_arr = [0u8; 8];
                    rid_arr.copy_from_slice(&old_primary_key);
                    if self.pk_map.is_some() {
                        let old_pk = encode_raw_pk(&self.schema, &old_row)?.expect("wide PK");
                        let new_pk = encode_raw_pk(&self.schema, &new_row)?.expect("wide PK");
                        if old_pk != new_pk {
                            pk_deletes.push(old_pk);
                            pk_inserts.push((new_pk, Vec::new(), Some(rid_arr)));
                        }
                    }
                    self.rows.insert(old_primary_key, new_row);
                }
            }
        }

        match self.layout_mode {
            TableLayoutMode::Clustered => {
                for old_pk in pk_deletes {
                    self.rows.remove(&old_pk);
                }
                for (new_pk, new_row, _) in pk_inserts {
                    self.rows.insert(new_pk, new_row);
                }
            }
            TableLayoutMode::RowId => {
                if let Some(ref mut map) = self.pk_map {
                    for old_pk in pk_deletes {
                        map.remove(&old_pk);
                    }
                    for (new_pk, _, rid_arr) in pk_inserts {
                        if let Some(rid) = rid_arr {
                            map.insert(new_pk, rid);
                        }
                    }
                }
            }
        }

        for (i, tree) in self.secondary_indexes.iter_mut().enumerate() {
            match tree {
                InMemIndexTree::BTree(m) => {
                    for old_k in &idx_deletes[i] {
                        m.remove(old_k);
                    }
                    for new_k in &idx_inserts[i] {
                        m.insert(new_k.clone(), ());
                    }
                }
                InMemIndexTree::Fulltext(m) => {
                    let idx_def = &self.schema.indexes[i];
                    for (old_loc, old_row) in &ft_deletes[i] {
                        fulltext::delete_doc(
                            m,
                            idx_def,
                            fulltext::word_collation(&self.schema, idx_def),
                            old_loc,
                            old_row,
                        )?;
                    }
                    for (new_loc, new_row) in &ft_inserts[i] {
                        fulltext::insert_doc(
                            m,
                            idx_def,
                            fulltext::word_collation(&self.schema, idx_def),
                            new_loc,
                            new_row,
                        )?;
                    }
                }
            }
        }
        if let Some(val) = max_observed_auto_inc {
            self.next_auto_inc = self.next_auto_inc.max(val.saturating_add(1));
        }
        Ok(())
    }

    /// Deletes matched `(primary_tree_key, old_row)` entries from primary storage, PK map, and all indexes.
    pub fn delete_rows(&mut self, rows: &[(Vec<u8>, Vec<Value>)]) -> Result<(), StorageError> {
        for (primary_key, old_row) in rows {
            let row_id = if self.layout_mode == TableLayoutMode::RowId {
                Some(crate::storage::format::decode_u64_key(primary_key)?)
            } else {
                None
            };
            for (i, idx) in self.schema.indexes.iter().enumerate() {
                if idx.is_fulltext() {
                    if let InMemIndexTree::Fulltext(m) = &mut self.secondary_indexes[i] {
                        fulltext::delete_doc(
                            m,
                            idx,
                            fulltext::word_collation(&self.schema, idx),
                            primary_key,
                            old_row,
                        )?;
                    }
                    continue;
                }
                let (sk, _, _) = build_secondary_index_key_for_def(
                    self.layout_mode,
                    &self.schema,
                    idx,
                    old_row,
                    row_id,
                )?;
                if let InMemIndexTree::BTree(m) = &mut self.secondary_indexes[i] {
                    m.remove(&sk);
                }
            }
            if let Some(ref mut map) = self.pk_map
                && let Some(old_pk) = encode_raw_pk(&self.schema, old_row)?
            {
                map.remove(&old_pk);
            }
            self.rows.remove(primary_key);
        }
        Ok(())
    }

    /// Builds and attaches a new secondary/unique/fulltext index on existing rows.
    pub fn add_index(&mut self, index: IndexDef) -> Result<(), StorageError> {
        let tree = if index.is_fulltext() {
            let mut m = BTreeMap::new();
            for (primary_key, row) in &self.rows {
                fulltext::insert_doc(
                    &mut m,
                    &index,
                    fulltext::word_collation(&self.schema, &index),
                    primary_key,
                    row,
                )?;
            }
            InMemIndexTree::Fulltext(m)
        } else {
            let mut m = BTreeMap::new();
            for (primary_key, row) in &self.rows {
                let row_id = if self.layout_mode == TableLayoutMode::RowId {
                    Some(crate::storage::format::decode_u64_key(primary_key)?)
                } else {
                    None
                };
                let (sk, _, _) = build_secondary_index_key_for_def(
                    self.layout_mode,
                    &self.schema,
                    &index,
                    row,
                    row_id,
                )?;
                m.insert(sk, ());
            }
            InMemIndexTree::BTree(m)
        };
        self.schema.indexes.push(index);
        self.secondary_indexes.push(tree);
        Ok(())
    }

    /// Removes every row and secondary index entry, resetting `next_row_id` and `next_auto_inc` to 1.
    pub fn truncate(&mut self) {
        self.rows.clear();
        if let Some(ref mut map) = self.pk_map {
            map.clear();
        }
        for tree in &mut self.secondary_indexes {
            tree.clear();
        }
        self.next_row_id = 1;
        self.next_auto_inc = 1;
    }

    /// Drops secondary index at position `idx_pos`.
    pub fn drop_index(&mut self, idx_pos: usize) {
        self.schema.indexes.remove(idx_pos);
        self.secondary_indexes.remove(idx_pos);
    }

    /// Appends a new column to this in-memory table, backfilling existing rows with `backfill`,
    /// and optionally attaching a unique secondary index atomically (leaving
    /// `self` untouched if index construction fails).
    pub fn add_column(
        &mut self,
        col: ColumnDef,
        default_val: Option<Value>,
        backfill: Value,
        unique_index: Option<IndexDef>,
    ) -> Result<(), StorageError> {
        let mut new_schema = self.schema.clone();
        new_schema.columns.push(col);
        new_schema.column_defaults.push(default_val);

        let built_index = if let Some(idx) = unique_index {
            let mut tree = BTreeMap::new();
            let mut scratch_row: Vec<Value> = Vec::new();
            for (primary_key, row) in &self.rows {
                let row_id = if self.layout_mode == TableLayoutMode::RowId {
                    Some(crate::storage::format::decode_u64_key(primary_key)?)
                } else {
                    None
                };
                scratch_row.clear();
                scratch_row.extend(row.iter().cloned());
                scratch_row.push(backfill.clone());
                let (sk, _, _) = build_secondary_index_key_for_def(
                    self.layout_mode,
                    &new_schema,
                    &idx,
                    &scratch_row,
                    row_id,
                )?;
                tree.insert(sk, ());
            }
            Some((idx, InMemIndexTree::BTree(tree)))
        } else {
            None
        };

        // Infallible commit phase: all validation and index building already succeeded.
        for row in self.rows.values_mut() {
            row.push(backfill.clone());
        }
        if let Some((idx, tree)) = built_index {
            new_schema.indexes.push(idx);
            self.secondary_indexes.push(tree);
        }
        self.schema = new_schema;
        Ok(())
    }

    /// Drops column `col_idx` from this in-memory table atomically without cloning the table rows
    /// or unaffected secondary indexes: stages only the remapped schema and any affected index
    /// trees using a reusable scratch row, then commits the column removal in place on success.
    pub fn drop_column(&mut self, col_idx: usize) -> Result<(), StorageError> {
        enum IndexPlan {
            Keep { old_pos: usize, def: IndexDef },
            Rebuilt { def: IndexDef, tree: InMemIndexTree },
        }

        let mut new_schema = self.schema.clone();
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
        new_schema.indexes.clear();

        let mut plans: Vec<IndexPlan> = Vec::with_capacity(self.schema.indexes.len());
        let mut scratch_row: Vec<Value> = Vec::new();
        for (old_pos, orig_idx) in self.schema.indexes.iter().enumerate() {
            let mut idx = orig_idx.clone();
            let contained = idx
                .key_parts
                .iter()
                .any(|p| matches!(p, IndexKeyPart::Column { col_idx: c, .. } if *c == col_idx))
                || idx.columns.contains(&col_idx);
            if !contained {
                for p in &mut idx.key_parts {
                    if let IndexKeyPart::Column { col_idx: c, .. } = p
                        && *c > col_idx
                    {
                        *c -= 1;
                    }
                }
                idx.sync_columns_from_key_parts();
                plans.push(IndexPlan::Keep { old_pos, def: idx });
            } else {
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
                    let tree = if idx.is_fulltext() {
                        let mut m = BTreeMap::new();
                        for (primary_key, row) in &self.rows {
                            scratch_row.clear();
                            for (i, val) in row.iter().enumerate() {
                                if i != col_idx {
                                    scratch_row.push(val.clone());
                                }
                            }
                            fulltext::insert_doc(
                                &mut m,
                                &idx,
                                fulltext::word_collation(&new_schema, &idx),
                                primary_key,
                                &scratch_row,
                            )?;
                        }
                        InMemIndexTree::Fulltext(m)
                    } else {
                        let mut m = BTreeMap::new();
                        for (primary_key, row) in &self.rows {
                            let row_id = if self.layout_mode == TableLayoutMode::RowId {
                                Some(crate::storage::format::decode_u64_key(primary_key)?)
                            } else {
                                None
                            };
                            scratch_row.clear();
                            for (i, val) in row.iter().enumerate() {
                                if i != col_idx {
                                    scratch_row.push(val.clone());
                                }
                            }
                            let (sk, _, _) = build_secondary_index_key_for_def(
                                self.layout_mode,
                                &new_schema,
                                &idx,
                                &scratch_row,
                                row_id,
                            )?;
                            m.insert(sk, ());
                        }
                        InMemIndexTree::BTree(m)
                    };
                    plans.push(IndexPlan::Rebuilt { def: idx, tree });
                }
            }
        }

        // Infallible commit phase: remove column in place and install kept/rebuilt index trees.
        for row in self.rows.values_mut() {
            row.remove(col_idx);
        }
        let mut old_trees: Vec<Option<InMemIndexTree>> =
            self.secondary_indexes.drain(..).map(Some).collect();
        let mut new_trees: Vec<InMemIndexTree> = Vec::with_capacity(plans.len());
        for plan in plans {
            match plan {
                IndexPlan::Keep { old_pos, def } => {
                    new_schema.indexes.push(def);
                    new_trees.push(old_trees[old_pos].take().expect("index tree present"));
                }
                IndexPlan::Rebuilt { def, tree } => {
                    new_schema.indexes.push(def);
                    new_trees.push(tree);
                }
            }
        }
        self.schema = new_schema;
        self.secondary_indexes = new_trees;
        Ok(())
    }

    /// Atomically replaces this table's schema and rows (used by `ALTER TABLE MODIFY/CHANGE COLUMN`
    /// and `ALTER TABLE DROP PRIMARY KEY`), rebuilding primary storage, optional PK map, and all
    /// secondary indexes in a staged `Table` before committing.
    pub fn rebuild_with_schema(
        &mut self,
        new_schema: TableSchema,
        rows: Vec<Vec<Value>>,
        new_next_auto_inc: u64,
    ) -> Result<(), StorageError> {
        let mut rebuilt =
            Table::with_id_and_auto_inc(self.table_id, new_schema, new_next_auto_inc.max(1));
        for row in rows {
            rebuilt.insert_row(row)?;
        }
        rebuilt.next_auto_inc = rebuilt.next_auto_inc.max(new_next_auto_inc.max(1));
        *self = rebuilt;
        Ok(())
    }

    /// Estimates heap bytes owned by this table's schema, rows, PK map, and secondary indexes.
    pub fn estimated_memory_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>() + self.schema.name.capacity();
        total += self.schema.columns.capacity() * std::mem::size_of::<ColumnDef>();
        for c in &self.schema.columns {
            total += c.name.capacity();
        }
        let add_row = |row: &Vec<Value>| -> usize {
            let mut b = row.capacity() * std::mem::size_of::<Value>();
            for v in row {
                match v {
                    Value::Text(s) => b += s.capacity(),
                    Value::Json(s) => b += s.len(),
                    Value::Bytes(bs) => b += bs.len(),
                    _ => {}
                }
            }
            b
        };
        for (k, row) in &self.rows {
            total += 32 + k.capacity() + std::mem::size_of::<Vec<Value>>() + add_row(row);
        }
        if let Some(ref map) = self.pk_map {
            for k in map.keys() {
                total += 32 + k.capacity() + 8;
            }
        }
        for tree in &self.secondary_indexes {
            match tree {
                InMemIndexTree::BTree(m) => {
                    for k in m.keys() {
                        total += 32 + k.capacity();
                    }
                }
                InMemIndexTree::Fulltext(m) => {
                    for (k, v) in m {
                        total += 32 + k.capacity() + v.capacity();
                    }
                }
            }
        }
        total
    }
}

#[derive(Debug)]
enum CatalogInner {
    InMemory {
        tables: BTreeMap<String, Table>,
        views: BTreeMap<String, ViewDef>,
        triggers: BTreeMap<String, TriggerDef>,
        databases: BTreeSet<String>,
        database_collations: BTreeMap<String, NamedCollation>,
        table_stats: BTreeMap<String, TableStats>,
        default_db: Option<String>,
        databases_explicit: bool,
        next_table_id: u32,
    },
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
    schema_version: u64,
    stats_version: u64,
}

impl Default for Catalog {
    fn default() -> Self {
        Self::new()
    }
}

/// Tables without a server around them: the temporary tables of a session.
#[derive(Debug, Clone)]
pub(crate) struct MemoryTables {
    /// By their storage keys for the default database [`DEFAULT_DATABASE`].
    pub(crate) tables: BTreeMap<String, Table>,
    pub(crate) databases: BTreeSet<String>,
    pub(crate) database_collations: BTreeMap<String, NamedCollation>,
    pub(crate) table_stats: BTreeMap<String, TableStats>,
    next_table_id: u32,
}

impl Default for MemoryTables {
    fn default() -> Self {
        Self {
            tables: BTreeMap::new(),
            databases: BTreeSet::new(),
            database_collations: BTreeMap::new(),
            table_stats: BTreeMap::new(),
            next_table_id: 1,
        }
    }
}

impl Catalog {
    /// A catalog of `stored` alone.
    pub(crate) fn from_memory(stored: MemoryTables) -> Self {
        Self {
            inner: CatalogInner::InMemory {
                tables: stored.tables,
                views: BTreeMap::new(),
                triggers: BTreeMap::new(),
                databases: stored.databases,
                database_collations: stored.database_collations,
                table_stats: stored.table_stats,
                default_db: None,
                databases_explicit: true,
                next_table_id: stored.next_table_id,
            },
            schema_version: 1,
            stats_version: 1,
        }
    }

    /// What [`Self::from_memory`] was given, with the changes since.
    pub(crate) fn into_memory(self) -> MemoryTables {
        match self.inner {
            CatalogInner::InMemory {
                tables,
                databases,
                database_collations,
                table_stats,
                next_table_id,
                ..
            } => MemoryTables {
                tables,
                databases,
                database_collations,
                table_stats,
                next_table_id,
            },
            CatalogInner::Persistent(_) => MemoryTables::default(),
        }
    }
}

impl Catalog {
    /// Creates an empty in-memory catalog.
    pub fn new() -> Self {
        let mut databases = BTreeSet::new();
        databases.insert(DEFAULT_DATABASE.to_owned());
        Self {
            inner: CatalogInner::InMemory {
                tables: BTreeMap::new(),
                views: BTreeMap::new(),
                triggers: BTreeMap::new(),
                databases,
                database_collations: BTreeMap::new(),
                table_stats: BTreeMap::new(),
                default_db: None,
                databases_explicit: false,
                next_table_id: 1,
            },
            schema_version: 1,
            stats_version: 1,
        }
    }

    /// Opens or initializes a persistent catalog stored inside `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, SqlError> {
        Self::open_storage(data_dir).map_err(SqlError::from)
    }

    /// Opens or initializes a persistent catalog with explicit storage configuration.
    pub fn open_with_config(
        data_dir: impl AsRef<Path>,
        config: PersistentStoreConfig,
    ) -> Result<Self, SqlError> {
        Ok(Self::from_persistent_store(
            PersistentStore::open_with_config(data_dir, config)?,
        ))
    }

    /// Opens or initializes a persistent catalog with explicit storage configuration, validating
    /// the resolved effective WAL archive directory while holding `rustsql.lock` and before
    /// opening the WAL, running recovery/checkpoints, or creating any archive directory.
    pub(crate) fn open_with_config_checked<F>(
        data_dir: impl AsRef<Path>,
        config: PersistentStoreConfig,
        validate_archive: F,
    ) -> Result<Self, SqlError>
    where
        F: FnOnce(Option<&Path>) -> Result<(), StorageError>,
    {
        Ok(Self::from_persistent_store(
            PersistentStore::open_with_config_checked(data_dir, config, validate_archive)?,
        ))
    }

    /// Opens or initializes a persistent catalog, preserving structured `StorageError` details.
    pub fn open_storage(data_dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        let store = PersistentStore::open(data_dir)?;
        Ok(Self::from_persistent_store(store))
    }

    /// Wraps an already-opened `PersistentStore` inside a `Catalog`.
    pub fn from_persistent_store(store: PersistentStore) -> Self {
        Self {
            inner: CatalogInner::Persistent(Box::new(store)),
            schema_version: 1,
            stats_version: 1,
        }
    }

    pub fn schema_version(&self) -> u64 {
        self.schema_version
    }

    pub fn stats_version(&self) -> u64 {
        self.stats_version
    }

    pub fn bump_schema_version(&mut self) {
        self.schema_version = self.schema_version.saturating_add(1);
    }

    pub fn bump_stats_version(&mut self) {
        self.stats_version = self.stats_version.saturating_add(1);
    }

    /// Returns a cloned snapshot of `TableStats` for canonical `table_key`, if analyzed.
    pub fn table_stats(&self, table_key: &str) -> Option<TableStats> {
        match &self.inner {
            CatalogInner::InMemory { table_stats, .. } => table_stats.get(table_key).cloned(),
            CatalogInner::Persistent(store) => store.table_stats_map().get(table_key).cloned(),
        }
    }

    /// Returns a borrowed reference to all in-memory table stats (if in-memory).
    pub fn in_memory_table_stats(&self) -> Option<&BTreeMap<String, TableStats>> {
        match &self.inner {
            CatalogInner::InMemory { table_stats, .. } => Some(table_stats),
            CatalogInner::Persistent(_) => None,
        }
    }

    /// Stores `stats` for `table_key` in an in-memory catalog and bumps `stats_version`.
    pub fn set_in_memory_table_stats(&mut self, table_key: String, stats: TableStats) {
        if let CatalogInner::InMemory { table_stats, .. } = &mut self.inner {
            table_stats.insert(table_key, stats);
            self.stats_version = self.stats_version.saturating_add(1);
        }
    }

    /// Removes stale `TableStats` for `table_key` from an in-memory catalog and bumps `stats_version`.
    pub fn remove_in_memory_table_stats(&mut self, table_key: &str) {
        if let CatalogInner::InMemory { table_stats, .. } = &mut self.inner
            && table_stats.remove(table_key).is_some()
        {
            self.stats_version = self.stats_version.saturating_add(1);
        }
    }

    /// Clears all `TableStats` from an in-memory catalog and bumps `stats_version`.
    pub fn clear_in_memory_table_stats(&mut self) {
        if let CatalogInner::InMemory { table_stats, .. } = &mut self.inner
            && !table_stats.is_empty()
        {
            table_stats.clear();
            self.stats_version = self.stats_version.saturating_add(1);
        }
    }

    /// Collects a snapshot map of all persisted/in-memory `TableStats` wrapped in `Arc`.
    pub fn all_table_stats_arc(&self) -> HashMap<String, Arc<TableStats>> {
        match &self.inner {
            CatalogInner::InMemory { table_stats, .. } => table_stats
                .iter()
                .map(|(k, v)| (k.clone(), Arc::new(v.clone())))
                .collect(),
            CatalogInner::Persistent(store) => store
                .table_stats_map()
                .iter()
                .map(|(k, v)| (k.clone(), Arc::new(v.clone())))
                .collect(),
        }
    }

    pub fn is_persistent(&self) -> bool {
        matches!(self.inner, CatalogInner::Persistent(_))
    }

    /// Returns the effective WAL archive directory bound to this catalog's persistent store, if any.
    pub fn effective_wal_archive_dir(&self) -> Option<&Path> {
        self.persistent_store()
            .and_then(PersistentStore::effective_wal_archive_dir)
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
            CatalogInner::InMemory { tables, .. } => Some(tables),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn in_memory_tables_mut(&mut self) -> Option<&mut BTreeMap<String, Table>> {
        match &mut self.inner {
            CatalogInner::InMemory { tables, .. } => Some(tables),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn in_memory_views(&self) -> Option<&BTreeMap<String, ViewDef>> {
        match &self.inner {
            CatalogInner::InMemory { views, .. } => Some(views),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn in_memory_views_mut(&mut self) -> Option<&mut BTreeMap<String, ViewDef>> {
        match &mut self.inner {
            CatalogInner::InMemory { views, .. } => Some(views),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn in_memory_triggers(&self) -> Option<&BTreeMap<String, TriggerDef>> {
        match &self.inner {
            CatalogInner::InMemory { triggers, .. } => Some(triggers),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn in_memory_triggers_mut(&mut self) -> Option<&mut BTreeMap<String, TriggerDef>> {
        match &mut self.inner {
            CatalogInner::InMemory { triggers, .. } => Some(triggers),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn triggers_entries_cloned(&self) -> Vec<(String, TriggerDef)> {
        match &self.inner {
            CatalogInner::InMemory { triggers, .. } => triggers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            CatalogInner::Persistent(store) => store
                .triggers()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    pub fn get_trigger_in_db(&self, db: &str, name: &str) -> Option<&TriggerDef> {
        let canonical_db = resolve_database_in_set(self.databases_set(), db)?;
        let eff_default = self.effective_default_db();
        match &self.inner {
            CatalogInner::InMemory { triggers, .. } => {
                let key = resolve_trigger_key_in_map(triggers, canonical_db, name, eff_default)?;
                triggers.get(key)
            }
            CatalogInner::Persistent(store) => store.get_trigger_in_db(canonical_db, name),
        }
    }

    pub fn table_triggers_ordered(&self, db: &str, table_name: &str) -> Vec<TriggerDef> {
        let eff_default = self.effective_default_db();
        let map = match &self.inner {
            CatalogInner::InMemory { triggers, .. } => triggers,
            CatalogInner::Persistent(store) => store.triggers(),
        };
        let mut out: Vec<TriggerDef> = map
            .iter()
            .filter(|(k, t)| {
                let (k_db, _) = split_storage_table_key(k, eff_default);
                k_db.eq_ignore_ascii_case(db) && t.table_name == table_name
            })
            .map(|(_, t)| t.clone())
            .collect();
        out.sort_by_key(|t| {
            (
                t.timing as u8,
                t.event as u8,
                t.action_order,
                t.name.clone(),
            )
        });
        out
    }

    pub fn table_has_triggers(&self, db: &str, table_name: &str) -> bool {
        let eff_default = self.effective_default_db();
        match &self.inner {
            CatalogInner::InMemory { triggers, .. } => {
                table_has_triggers_in_map(triggers, db, eff_default, table_name)
            }
            CatalogInner::Persistent(store) => {
                table_has_triggers_in_map(store.triggers(), db, eff_default, table_name)
            }
        }
    }

    pub fn create_trigger_in_db(
        &mut self,
        db: &str,
        trig: TriggerDef,
        order: Option<(bool, &str)>,
        if_not_exists: bool,
        span: Option<Span>,
    ) -> Result<bool, SqlError> {
        let canonical_db = self
            .resolve_database(db)
            .ok_or_else(|| SqlError::unknown_database(db, span))?;
        let eff_default = self.effective_default_db().to_owned();
        match &mut self.inner {
            CatalogInner::InMemory {
                triggers,
                databases_explicit,
                ..
            } => {
                let inserted = insert_trigger_in_map(
                    triggers,
                    &canonical_db,
                    &eff_default,
                    trig,
                    order,
                    if_not_exists,
                    span,
                )?;
                if inserted {
                    *databases_explicit = true;
                }
                Ok(inserted)
            }
            CatalogInner::Persistent(store) => {
                let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                let inserted = store.create_trigger_in_db_in_tx(
                    &mut overlay,
                    &canonical_db,
                    trig,
                    order,
                    if_not_exists,
                    span,
                )?;
                if inserted {
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                }
                Ok(inserted)
            }
        }
    }

    pub fn drop_trigger_in_db(
        &mut self,
        db: &str,
        name: &str,
    ) -> Result<Option<TriggerDef>, SqlError> {
        let Some(canonical_db) = self.resolve_database(db) else {
            return Ok(None);
        };
        let eff_default = self.effective_default_db().to_owned();
        match &mut self.inner {
            CatalogInner::InMemory { triggers, .. } => Ok(drop_trigger_in_map(
                triggers,
                &canonical_db,
                &eff_default,
                name,
            )),
            CatalogInner::Persistent(store) => {
                let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                let removed = store
                    .drop_trigger_in_db_in_tx(&mut overlay, &canonical_db, name)
                    .map_err(SqlError::from)?;
                if removed.is_some() {
                    store
                        .commit_overlay_owned(overlay)
                        .map_err(SqlError::from)?;
                }
                Ok(removed)
            }
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn in_memory_parts(
        &self,
    ) -> Option<(&BTreeMap<String, Table>, &BTreeSet<String>, Option<&str>)> {
        match &self.inner {
            CatalogInner::InMemory {
                tables,
                databases,
                default_db,
                ..
            } => Some((tables, databases, default_db.as_deref())),
            CatalogInner::Persistent(_) => None,
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn in_memory_parts_mut(
        &mut self,
    ) -> Option<(
        &mut BTreeMap<String, Table>,
        &BTreeSet<String>,
        Option<&str>,
    )> {
        match &mut self.inner {
            CatalogInner::InMemory {
                tables,
                databases,
                default_db,
                ..
            } => Some((tables, databases, default_db.as_deref())),
            CatalogInner::Persistent(_) => None,
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn in_memory_all_parts(
        &self,
    ) -> Option<(
        &BTreeMap<String, Table>,
        &BTreeMap<String, ViewDef>,
        &BTreeSet<String>,
        Option<&str>,
    )> {
        match &self.inner {
            CatalogInner::InMemory {
                tables,
                views,
                databases,
                default_db,
                ..
            } => Some((tables, views, databases, default_db.as_deref())),
            CatalogInner::Persistent(_) => None,
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn in_memory_all_parts_mut(
        &mut self,
    ) -> Option<(
        &mut BTreeMap<String, Table>,
        &mut BTreeMap<String, ViewDef>,
        &BTreeSet<String>,
        Option<&str>,
    )> {
        match &mut self.inner {
            CatalogInner::InMemory {
                tables,
                views,
                databases,
                default_db,
                ..
            } => Some((tables, views, databases, default_db.as_deref())),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn in_memory_tables_and_views_mut(&mut self) -> Option<InMemoryTablesAndViewsMut<'_>> {
        match &mut self.inner {
            CatalogInner::InMemory { tables, views, .. } => Some((tables, views)),
            CatalogInner::Persistent(_) => None,
        }
    }

    /// The tables, views and triggers.
    #[allow(clippy::type_complexity)]
    pub fn in_memory_names_mut(
        &mut self,
    ) -> Option<(
        &mut BTreeMap<String, Table>,
        &mut BTreeMap<String, ViewDef>,
        &mut BTreeMap<String, TriggerDef>,
    )> {
        match &mut self.inner {
            CatalogInner::InMemory {
                tables,
                views,
                triggers,
                ..
            } => Some((tables, views, triggers)),
            CatalogInner::Persistent(_) => None,
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn in_memory_parts_with_triggers_mut(
        &mut self,
    ) -> Option<(
        &mut BTreeMap<String, Table>,
        &mut BTreeMap<String, TriggerDef>,
        &BTreeSet<String>,
        Option<&str>,
    )> {
        match &mut self.inner {
            CatalogInner::InMemory {
                tables,
                triggers,
                databases,
                default_db,
                ..
            } => Some((tables, triggers, databases, default_db.as_deref())),
            CatalogInner::Persistent(_) => None,
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn in_memory_all_parts_with_triggers_mut(
        &mut self,
    ) -> Option<(
        &mut BTreeMap<String, Table>,
        &BTreeMap<String, ViewDef>,
        &mut BTreeMap<String, TriggerDef>,
        &BTreeSet<String>,
        Option<&str>,
    )> {
        match &mut self.inner {
            CatalogInner::InMemory {
                tables,
                views,
                triggers,
                databases,
                default_db,
                ..
            } => Some((tables, views, triggers, databases, default_db.as_deref())),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn has_view(&self, name: &str) -> bool {
        let def_db = self.effective_default_db().to_owned();
        self.has_view_in_db(&def_db, name)
    }

    pub fn has_view_in_db(&self, db: &str, name: &str) -> bool {
        self.get_view_in_db(db, name).is_some()
    }

    pub fn get_view(&self, name: &str) -> Option<&ViewDef> {
        let def_db = self.effective_default_db();
        self.get_view_in_db(def_db, name)
    }

    pub fn get_view_in_db(&self, db: &str, name: &str) -> Option<&ViewDef> {
        match &self.inner {
            CatalogInner::InMemory {
                views,
                databases,
                default_db,
                ..
            } => {
                let canonical_db = resolve_database_in_set(databases, db)?;
                let eff = default_db.as_deref().unwrap_or(DEFAULT_DATABASE);
                let key = resolve_table_key_in_map(views, canonical_db, name, eff)?;
                views.get(key)
            }
            CatalogInner::Persistent(store) => store.get_view_in_db(db, name),
        }
    }

    pub fn resolve_view_key(&self, db: &str, name: &str) -> Option<String> {
        let canonical_db = resolve_database_in_set(self.databases_set(), db)?;
        let eff_default = self.effective_default_db();
        match &self.inner {
            CatalogInner::InMemory { views, .. } => {
                resolve_table_key_in_map(views, canonical_db, name, eff_default).map(str::to_owned)
            }
            CatalogInner::Persistent(store) => {
                resolve_table_key_in_map(store.views(), canonical_db, name, eff_default)
                    .map(str::to_owned)
            }
        }
    }

    pub fn views_entries_cloned(&self) -> Vec<(String, ViewDef)> {
        match &self.inner {
            CatalogInner::InMemory { views, .. } => {
                views.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            }
            CatalogInner::Persistent(store) => store
                .views()
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    pub fn views_cloned(&self) -> Vec<ViewDef> {
        match &self.inner {
            CatalogInner::InMemory { views, .. } => views.values().cloned().collect(),
            CatalogInner::Persistent(store) => store.views().values().cloned().collect(),
        }
    }

    pub fn view_names(&self) -> Vec<String> {
        match &self.inner {
            CatalogInner::InMemory { views, .. } => views.keys().cloned().collect(),
            CatalogInner::Persistent(store) => store.views().keys().cloned().collect(),
        }
    }

    pub fn create_or_replace_view(&mut self, view: ViewDef) -> Result<(), SqlError> {
        let def_db = self.effective_default_db().to_owned();
        self.create_or_replace_view_in_db(&def_db, view)
    }

    pub fn create_or_replace_view_in_db(
        &mut self,
        db: &str,
        view: ViewDef,
    ) -> Result<(), SqlError> {
        let canonical_db = self
            .resolve_database(db)
            .ok_or_else(|| SqlError::unknown_database(db, None))?;
        let eff_default = self.effective_default_db().to_owned();
        let storage_key = encode_storage_table_key(&canonical_db, &view.name, &eff_default);
        match &mut self.inner {
            CatalogInner::InMemory {
                views,
                databases_explicit,
                ..
            } => {
                if let Some(existing_key) =
                    resolve_table_key_in_map(views, &canonical_db, &view.name, &eff_default)
                        .map(str::to_owned)
                {
                    views.remove(&existing_key);
                }
                views.insert(storage_key, view);
                *databases_explicit = true;
                Ok(())
            }
            CatalogInner::Persistent(store) => {
                let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                store
                    .create_or_replace_view_in_db_in_tx(&mut overlay, &canonical_db, view)
                    .map_err(SqlError::from)?;
                store.commit_overlay_owned(overlay).map_err(SqlError::from)
            }
        }
    }

    pub fn drop_view(&mut self, name: &str) -> Result<(), SqlError> {
        let def_db = self.effective_default_db().to_owned();
        self.drop_view_in_db(&def_db, name)
    }

    pub fn drop_view_in_db(&mut self, db: &str, name: &str) -> Result<(), SqlError> {
        let Some(canonical_db) = self.resolve_database(db) else {
            return Ok(());
        };
        let eff_default = self.effective_default_db().to_owned();
        match &mut self.inner {
            CatalogInner::InMemory { views, .. } => {
                if let Some(existing_key) =
                    resolve_table_key_in_map(views, &canonical_db, name, &eff_default)
                        .map(str::to_owned)
                {
                    views.remove(&existing_key);
                }
                Ok(())
            }
            CatalogInner::Persistent(store) => {
                let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                store
                    .drop_view_in_db_in_tx(&mut overlay, &canonical_db, name)
                    .map_err(SqlError::from)?;
                store.commit_overlay_owned(overlay).map_err(SqlError::from)
            }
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
            CatalogInner::InMemory {
                tables,
                views,
                triggers,
                databases,
                default_db,
                databases_explicit,
                ..
            } => {
                tables.clear();
                views.clear();
                triggers.clear();
                databases.clear();
                databases.insert(DEFAULT_DATABASE.to_owned());
                *default_db = None;
                *databases_explicit = false;
            }
            CatalogInner::Persistent(store) => {
                let _ = store.clear_all_tables();
            }
        }
    }

    /// Returns the set of user databases currently tracked by this catalog (sorted).
    pub fn databases_set(&self) -> &BTreeSet<String> {
        match &self.inner {
            CatalogInner::InMemory { databases, .. } => databases,
            CatalogInner::Persistent(store) => store.databases_set(),
        }
    }

    /// Returns all user database names in sorted order.
    pub fn databases(&self) -> Vec<String> {
        self.databases_set().iter().cloned().collect()
    }

    /// Returns the explicit default database name if configured (`None` means `DEFAULT_DATABASE`).
    pub fn default_database(&self) -> Option<&str> {
        match &self.inner {
            CatalogInner::InMemory { default_db, .. } => default_db.as_deref(),
            CatalogInner::Persistent(store) => store.default_database(),
        }
    }

    /// Returns the effective default database name whose tables use unqualified storage keys.
    pub fn effective_default_db(&self) -> &str {
        self.default_database().unwrap_or(DEFAULT_DATABASE)
    }

    /// Returns whether databases have been explicitly seeded or loaded from a V6 catalog.
    pub fn databases_explicit(&self) -> bool {
        match &self.inner {
            CatalogInner::InMemory {
                databases_explicit, ..
            } => *databases_explicit,
            CatalogInner::Persistent(store) => store.databases_explicit(),
        }
    }

    /// Resolves `db` (case-insensitively) to its canonical stored database name.
    pub fn resolve_database(&self, db: &str) -> Option<String> {
        resolve_database_in_set(self.databases_set(), db).map(str::to_owned)
    }

    /// Returns `true` if a user database matching `db` (case-insensitively) exists.
    pub fn has_database(&self, db: &str) -> bool {
        resolve_database_in_set(self.databases_set(), db).is_some()
    }

    /// Resolves `(db, table)` to its canonical storage key if `db` and `table` exist.
    pub fn resolve_table_key(&self, db: &str, table: &str) -> Option<String> {
        let canonical_db = resolve_database_in_set(self.databases_set(), db)?;
        let eff_default = self.effective_default_db();
        let key = encode_storage_table_key(canonical_db, table, eff_default);
        self.has_table(&key).then_some(key)
    }

    /// Seeds or ensures a startup database exists (used by `LoopbackServer --database` and
    /// single-DB `Session` initialization on pristine or legacy V1–V5 catalogs).
    pub fn ensure_startup_database(
        &mut self,
        db: &str,
        persist_if_new: bool,
    ) -> Result<(), SqlError> {
        if db.is_empty() || is_reserved_database_name(db) {
            return Ok(());
        }
        match &mut self.inner {
            CatalogInner::InMemory {
                databases,
                default_db,
                databases_explicit,
                ..
            } => {
                if !*databases_explicit {
                    if db.eq_ignore_ascii_case(DEFAULT_DATABASE) && !persist_if_new {
                        return Ok(());
                    }
                    databases.clear();
                    databases.insert(db.to_owned());
                    *default_db = Some(db.to_owned());
                    *databases_explicit = true;
                    return Ok(());
                }
                if persist_if_new && resolve_database_in_set(databases, db).is_none() {
                    databases.insert(db.to_owned());
                }
                Ok(())
            }
            CatalogInner::Persistent(store) => store
                .ensure_startup_database(db, persist_if_new)
                .map_err(SqlError::from),
        }
    }

    pub fn in_memory_database_collations(&self) -> Option<&BTreeMap<String, NamedCollation>> {
        match &self.inner {
            CatalogInner::InMemory {
                database_collations,
                ..
            } => Some(database_collations),
            CatalogInner::Persistent(_) => None,
        }
    }

    /// Returns the default collation for `db` (`Collation::Utf8mb4Bin` if unspecified).
    pub fn database_collation(&self, db: &str) -> NamedCollation {
        match &self.inner {
            CatalogInner::InMemory {
                databases,
                database_collations,
                ..
            } => {
                let key = resolve_database_in_set(databases, db).unwrap_or(db);
                database_collations
                    .get(key)
                    .copied()
                    .or_else(|| {
                        database_collations
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(db))
                            .map(|(_, &c)| c)
                    })
                    .unwrap_or(NamedCollation::DEFAULT)
            }
            CatalogInner::Persistent(store) => store.database_collation(db),
        }
    }

    /// Updates the default collation for an existing database.
    pub fn set_database_collation(
        &mut self,
        db: &str,
        collation: NamedCollation,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        match &mut self.inner {
            CatalogInner::InMemory {
                databases,
                database_collations,
                databases_explicit,
                ..
            } => {
                let canonical = resolve_database_in_set(databases, db)
                    .map(str::to_owned)
                    .ok_or_else(|| SqlError::unknown_database(db, span))?;
                if collation == NamedCollation::DEFAULT {
                    database_collations.remove(&canonical);
                } else {
                    database_collations.insert(canonical, collation);
                }
                *databases_explicit = true;
                Ok(())
            }
            CatalogInner::Persistent(store) => store
                .set_database_collation(db, collation)
                .map_err(SqlError::from),
        }
    }

    /// Creates a new database in an in-memory or persistent owned catalog with default collation.
    pub fn create_database(
        &mut self,
        db: &str,
        if_not_exists: bool,
        span: Option<Span>,
    ) -> Result<bool, SqlError> {
        self.create_database_with_collation(db, if_not_exists, NamedCollation::DEFAULT, span)
    }

    /// Creates a new database with an explicit default collation.
    /// Returns `Ok(true)` if created, `Ok(false)` if it already existed and `if_not_exists` is true.
    pub fn create_database_with_collation(
        &mut self,
        db: &str,
        if_not_exists: bool,
        collation: NamedCollation,
        span: Option<Span>,
    ) -> Result<bool, SqlError> {
        validate_database_name(db, span)?;
        match &mut self.inner {
            CatalogInner::InMemory {
                databases,
                database_collations,
                databases_explicit,
                ..
            } => {
                if resolve_database_in_set(databases, db).is_some() {
                    if if_not_exists {
                        return Ok(false);
                    }
                    return Err(SqlError::database_exists(db, span));
                }
                databases.insert(db.to_owned());
                if collation != NamedCollation::DEFAULT {
                    database_collations.insert(db.to_owned(), collation);
                }
                *databases_explicit = true;
                Ok(true)
            }
            CatalogInner::Persistent(store) => {
                if resolve_database_in_set(store.databases_set(), db).is_some() {
                    if if_not_exists {
                        return Ok(false);
                    }
                    return Err(SqlError::database_exists(db, span));
                }
                store
                    .create_database_with_collation(db, collation)
                    .map_err(SqlError::from)?;
                Ok(true)
            }
        }
    }

    /// Drops a database and all of its tables from an in-memory catalog, validating that no
    /// surviving table in another database has a foreign key referencing a table in `db`.
    /// Returns `(Some(canonical_db), dropped_table_ids)` if dropped, or `(None, Vec::new())` if
    /// missing with `if_exists`.
    pub fn drop_database_in_memory(
        &mut self,
        db: &str,
        if_exists: bool,
        span: Option<Span>,
    ) -> Result<(Option<String>, Vec<u32>), SqlError> {
        let CatalogInner::InMemory {
            tables,
            views,
            triggers,
            databases,
            database_collations,
            table_stats,
            default_db,
            databases_explicit,
            ..
        } = &mut self.inner
        else {
            return Err(SqlError::unsupported(
                "drop_database_in_memory called on persistent catalog",
                span,
            ));
        };
        let Some(canonical_db) = resolve_database_in_set(databases, db).map(str::to_owned) else {
            if if_exists {
                return Ok((None, Vec::new()));
            }
            return Err(SqlError::cant_drop_database(db, span));
        };
        let eff_default = default_db.as_deref().unwrap_or(DEFAULT_DATABASE);
        validate_drop_database_fk_safety(
            &canonical_db,
            eff_default,
            tables.iter().map(|(k, t)| (k.as_str(), &t.schema)),
        )?;

        let keys_to_drop: Vec<String> = tables
            .keys()
            .filter(|k| {
                split_storage_table_key(k, eff_default)
                    .0
                    .eq_ignore_ascii_case(&canonical_db)
            })
            .cloned()
            .collect();
        let mut dropped_tids = Vec::with_capacity(keys_to_drop.len());
        let mut removed_stats = false;
        for k in keys_to_drop {
            if let Some(t) = tables.remove(&k) {
                dropped_tids.push(t.table_id);
            }
            if table_stats.remove(&k).is_some() {
                removed_stats = true;
            }
        }
        let view_keys_to_drop: Vec<String> = views
            .keys()
            .filter(|k| {
                split_storage_table_key(k, eff_default)
                    .0
                    .eq_ignore_ascii_case(&canonical_db)
            })
            .cloned()
            .collect();
        for vk in view_keys_to_drop {
            views.remove(&vk);
        }
        let trig_keys_to_drop: Vec<String> = triggers
            .keys()
            .filter(|k| {
                split_storage_table_key(k, eff_default)
                    .0
                    .eq_ignore_ascii_case(&canonical_db)
            })
            .cloned()
            .collect();
        for tk in trig_keys_to_drop {
            triggers.remove(&tk);
        }
        databases.remove(&canonical_db);
        database_collations.remove(&canonical_db);
        *databases_explicit = true;
        self.schema_version = self.schema_version.wrapping_add(1);
        if removed_stats {
            self.stats_version = self.stats_version.wrapping_add(1);
        }
        Ok((Some(canonical_db), dropped_tids))
    }

    pub fn create_table_in_db_with_auto_inc(
        &mut self,
        db: &str,
        schema: TableSchema,
        initial_auto_inc: u64,
    ) -> Result<u32, SqlError> {
        let canonical_db = self
            .resolve_database(db)
            .ok_or_else(|| SqlError::unknown_database(db, None))?;
        let eff_default = self.effective_default_db().to_owned();
        let storage_key = encode_storage_table_key(&canonical_db, &schema.name, &eff_default);
        if self.has_table(&storage_key) {
            return Err(SqlError::duplicate_table(&schema.name, None));
        }
        let start = initial_auto_inc.max(1);
        match &mut self.inner {
            CatalogInner::InMemory {
                tables,
                next_table_id,
                databases_explicit,
                ..
            } => {
                let tid = *next_table_id;
                *next_table_id = next_table_id.saturating_add(1);
                tables.insert(storage_key, Table::with_id_and_auto_inc(tid, schema, start));
                *databases_explicit = true;
                Ok(tid)
            }
            CatalogInner::Persistent(store) => {
                let entry = store
                    .create_table_keyed_with_auto_inc(storage_key, schema, start)
                    .map_err(SqlError::from)?;
                Ok(entry.table_id)
            }
        }
    }

    pub fn table_count(&self) -> usize {
        match &self.inner {
            CatalogInner::InMemory { tables, .. } => tables.len(),
            CatalogInner::Persistent(store) => store.table_count(),
        }
    }

    pub fn table_names(&self) -> impl Iterator<Item = &str> {
        match &self.inner {
            CatalogInner::InMemory { tables, .. } => TableNamesIter::InMemory(tables.keys()),
            CatalogInner::Persistent(store) => {
                TableNamesIter::Persistent(store.table_names().collect(), 0)
            }
        }
    }

    pub fn has_table(&self, name: &str) -> bool {
        match &self.inner {
            CatalogInner::InMemory { tables, .. } => tables.contains_key(name),
            CatalogInner::Persistent(store) => store.get_entry(name).is_some(),
        }
    }

    pub fn get_schema(&self, name: &str) -> Result<&TableSchema, SqlError> {
        match &self.inner {
            CatalogInner::InMemory { tables, .. } => tables
                .get(name)
                .map(|t| &t.schema)
                .ok_or_else(|| SqlError::unknown_table(name, None)),
            CatalogInner::Persistent(store) => store
                .get_entry(name)
                .map(|e| e.schema.as_ref())
                .ok_or_else(|| SqlError::unknown_table(name, None)),
        }
    }

    pub fn get_catalog_entry(&self, name: &str) -> Option<&CatalogEntry> {
        match &self.inner {
            CatalogInner::InMemory { .. } => None,
            CatalogInner::Persistent(store) => store.get_entry(name),
        }
    }

    pub fn get_table_id(&self, name: &str) -> Option<u32> {
        match &self.inner {
            CatalogInner::InMemory { tables, .. } => tables.get(name).map(|t| t.table_id),
            CatalogInner::Persistent(store) => store.get_entry(name).map(|e| e.table_id),
        }
    }

    pub fn get_table_next_auto_inc(&self, name: &str) -> Option<u64> {
        match &self.inner {
            CatalogInner::InMemory { tables, .. } => tables.get(name).map(|t| t.next_auto_inc),
            CatalogInner::Persistent(store) => store.get_entry(name).map(|e| e.next_auto_inc),
        }
    }

    pub fn create_table(&mut self, schema: TableSchema) -> Result<(), SqlError> {
        self.create_table_with_auto_inc(schema, 1).map(|_| ())
    }

    pub fn create_table_with_auto_inc(
        &mut self,
        schema: TableSchema,
        initial_auto_inc: u64,
    ) -> Result<u32, SqlError> {
        let default_db = self.effective_default_db().to_owned();
        if self.has_database(&default_db) {
            self.create_table_in_db_with_auto_inc(&default_db, schema, initial_auto_inc)
        } else {
            // Direct low-level Catalog::create_table fallback when default DB was dropped.
            if self.has_table(&schema.name) {
                return Err(SqlError::duplicate_table(&schema.name, None));
            }
            let start = initial_auto_inc.max(1);
            match &mut self.inner {
                CatalogInner::InMemory {
                    tables,
                    next_table_id,
                    ..
                } => {
                    let tid = *next_table_id;
                    *next_table_id = next_table_id.saturating_add(1);
                    let name = schema.name.clone();
                    tables.insert(name, Table::with_id_and_auto_inc(tid, schema, start));
                    Ok(tid)
                }
                CatalogInner::Persistent(store) => {
                    let entry = store
                        .create_table_with_auto_inc(schema, start)
                        .map_err(SqlError::from)?;
                    Ok(entry.table_id)
                }
            }
        }
    }

    /// Materializes a Stage 6 logical `TxWriteBuffer` into in-memory tables, capturing exact
    /// pre-mutation `BeforeImage`s for `MvccVersionStore`.
    pub fn apply_logical_write_buffer_in_memory(
        &mut self,
        write_buf: &TxWriteBuffer,
    ) -> Result<Vec<BeforeImage>, StorageError> {
        let CatalogInner::InMemory { tables, .. } = &mut self.inner else {
            return Err(StorageError::CorruptPage {
                page_id: 0,
                reason: "in-memory write buffer apply called on persistent catalog".to_owned(),
            });
        };
        let mut before_images = Vec::new();
        for (&table_id, key_muts) in write_buf.tables() {
            if key_muts.is_empty() {
                continue;
            }
            let Some(table) = tables.values_mut().find(|t| t.table_id == table_id) else {
                return Err(StorageError::CorruptPage {
                    page_id: 0,
                    reason: format!("missing in-memory table for table_id {table_id}"),
                });
            };
            let has_pk = table.schema.has_pk();

            let mut deletes: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
            let mut updates: Vec<TableUpdateOp> = Vec::new();
            let mut inserts: Vec<Vec<Value>> = Vec::new();
            let mut heap_inserts: Vec<Vec<Value>> = Vec::new();

            for (canonical_key, mutation) in key_muts {
                if has_pk {
                    let existing = table.get_keyed_by_pk(canonical_key);
                    match (mutation, existing) {
                        (RowMutation::Delete, Some((primary_key, old_row))) => {
                            before_images.push(BeforeImage {
                                table_id,
                                key: canonical_key.clone(),
                                prev_row: Some(old_row.clone()),
                            });
                            deletes.push((primary_key, old_row));
                        }
                        (RowMutation::Delete, None) => {}
                        (RowMutation::Upsert { row, .. }, Some((primary_key, old_row))) => {
                            if old_row != *row {
                                before_images.push(BeforeImage {
                                    table_id,
                                    key: canonical_key.clone(),
                                    prev_row: Some(old_row.clone()),
                                });
                                updates.push((primary_key, old_row, row.clone(), true));
                            }
                        }
                        (RowMutation::Upsert { row, .. }, None) => {
                            before_images.push(BeforeImage {
                                table_id,
                                key: canonical_key.clone(),
                                prev_row: None,
                            });
                            inserts.push(row.clone());
                        }
                    }
                } else {
                    match mutation {
                        RowMutation::Upsert {
                            row,
                            is_synthetic_heap: true,
                            ..
                        } => {
                            heap_inserts.push(row.clone());
                        }
                        RowMutation::Upsert {
                            row,
                            is_synthetic_heap: false,
                            ..
                        } => {
                            if let Some(old_row) = table.rows.get(canonical_key).cloned()
                                && old_row != *row
                            {
                                before_images.push(BeforeImage {
                                    table_id,
                                    key: canonical_key.clone(),
                                    prev_row: Some(old_row.clone()),
                                });
                                updates.push((canonical_key.clone(), old_row, row.clone(), true));
                            }
                        }
                        RowMutation::Delete => {
                            if let Some(old_row) = table.rows.get(canonical_key).cloned() {
                                before_images.push(BeforeImage {
                                    table_id,
                                    key: canonical_key.clone(),
                                    prev_row: Some(old_row.clone()),
                                });
                                deletes.push((canonical_key.clone(), old_row));
                            }
                        }
                    }
                }
            }

            if !deletes.is_empty() {
                table.delete_rows(&deletes)?;
            }
            if !updates.is_empty() {
                table.apply_updates(updates)?;
            }
            for row in inserts {
                table.insert_row(row)?;
            }
            if !heap_inserts.is_empty() {
                let start_slot = table.next_row_id;
                for (i, row) in heap_inserts.into_iter().enumerate() {
                    let rid = pack_row_id(1, start_slot + i as u64);
                    before_images.push(BeforeImage {
                        table_id,
                        key: encode_u64_key(rid).to_vec(),
                        prev_row: None,
                    });
                    table.insert_row(row)?;
                }
            }
        }
        Ok(before_images)
    }

    pub fn get_table(&self, name: &str) -> Result<&Table, SqlError> {
        match &self.inner {
            CatalogInner::InMemory { tables, .. } => tables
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
            CatalogInner::InMemory { tables, .. } => tables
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
            CatalogInner::InMemory { tables, .. } => {
                tables.values().map(Table::estimated_memory_bytes).sum()
            }
            CatalogInner::Persistent(store) => store.estimated_memory_bytes(),
        }
    }
}

/// Combined live MVCC + RowLockManager concurrency diagnostics exposed by `SharedCatalog::mvcc_metrics()`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConcurrencyMetrics {
    pub visible_seq: u64,
    pub next_commit_seq: u64,
    pub active_snapshots: usize,
    pub retained_chains: usize,
    pub retained_undo_entries: usize,
    pub retained_undo_bytes: usize,
    pub staged_commits: usize,
    pub active_locks: usize,
    pub active_waiters: usize,
    pub deadlocks_detected: u64,
    pub lock_timeouts: u64,
    pub total_lock_waits: u64,
}

/// Thread-safe handle to a shared `Catalog` (in-memory or persistent) across concurrent sessions.
///
/// Obeys the strict Stage 6 + Block R2 + Block N2 global lock hierarchy:
/// `L_backup (hot_backup_lock) -> L_table (table_lock_mgr) -> metadata_locks -> L0 (schema_lock) -> L1 (lock_mgr) -> L1.5 (checkpoint_gate) -> L2 (inner) -> L2.5 (mvcc) / L3 (wal::state) -> L4 (wal::io; BackupWalTap::inner is a leaf under L4)`.
///
/// `L0` is held only while a statement runs, never by an idle transaction. What an open
/// transaction keeps is a shared metadata lock on every table it used.
///
/// Foreign keys are enforced with L1 locks: a child write holds a shared lock on the referenced
/// primary or unique key entry until its transaction ends, and a statement that removes such an
/// entry locks it exclusively. Both wait with L2 released and check the constraint after the grant;
/// under L2 the lock manager is only asked questions that cannot block.
#[derive(Debug, Clone)]
pub struct SharedCatalog {
    inner: Arc<Mutex<Catalog>>,
    jobs: Arc<lock::Jobs>,
    /// The names of the last generation that a session asked for (leaf lock).
    names: Arc<Mutex<Option<names::CatalogNames>>>,
    metadata_locks: Arc<MetadataLocks>,
    table_lock_mgr: Arc<TableLockManager>,
    schema_lock: Arc<SchemaLock>,
    checkpoint_gate: Arc<SchemaLock>,
    /// Held for a whole checkpoint, also the part before it takes `checkpoint_gate`.
    checkpoint_running: Arc<Mutex<()>>,
    /// When the disk was too full for a checkpoint the last time, if none has succeeded since.
    disk_full_at: Arc<Mutex<Option<Instant>>>,
    write_gate: Arc<WriteGate>,
    lock_mgr: Arc<RowLockManager>,
    mvcc: Arc<MvccVersionStore>,
    wal: Option<Arc<WalCoordinator>>,
    /// The most bytes one transaction may change (`--max-transaction-bytes`).
    max_transaction_bytes: Arc<AtomicUsize>,
    schema_version: Arc<AtomicU64>,
    stats_version: Arc<AtomicU64>,
    /// The values `SET GLOBAL` changed, for every session of this server.
    pub(crate) globals: crate::session::sysvars::Globals,
    /// Leaf lock caching `Arc<TableStats>` per canonical storage key. Never acquire another lock
    /// while holding this `RwLock`.
    stats_cache: Arc<RwLock<HashMap<String, Arc<TableStats>>>>,
    auto_inc: Arc<Mutex<HashMap<u32, u128>>>,
    /// A mark in `auto_inc` has advanced since [`SharedCatalog::persist_auto_inc`] last looked.
    auto_inc_dirty: Arc<AtomicBool>,
    /// Block O: lock-free pager stats handle captured at open time (no `L2` needed to read).
    pager_stats: Option<Arc<crate::storage::pager::PagerStats>>,
    /// Block O: immutable recovery telemetry captured at open time.
    recovery_metrics: Option<Arc<crate::storage::RecoveryMetrics>>,
    /// Block O: lock-free WAL/store halt mirror for `/readyz` (no `L2` needed to read).
    halted_flag: Option<Arc<AtomicBool>>,
    /// Block R2: cached persistent data directory path (`None` for in-memory catalogs).
    data_dir: Option<PathBuf>,
    /// Block R2: top-level mutex (`L_backup`) serializing overlapping online hot backups.
    hot_backup_lock: Arc<Mutex<()>>,
    /// Block R3: lock-free replication metrics handle (never acquires `L2` on read).
    replication_metrics: Arc<crate::replication::ReplicationMetrics>,
    /// The server's `GET_LOCK` locks.
    user_locks: Arc<crate::exec::UserLocks>,
}

impl Default for SharedCatalog {
    fn default() -> Self {
        Self::from_catalog(Catalog::new())
    }
}

impl SharedCatalog {
    pub(crate) fn has_data_directory(&self) -> bool {
        self.wal.is_some()
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// Opens or initializes a persistent `SharedCatalog` stored inside `data_dir`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, SqlError> {
        Ok(Self::from_catalog(Catalog::open(data_dir)?))
    }

    pub fn from_catalog(catalog: Catalog) -> Self {
        let initial_stats = catalog.all_table_stats_arc();
        let (write_gate, wal, pager_stats, recovery_metrics, halted_flag, data_dir) =
            match catalog.persistent_store() {
                Some(store) => (
                    store.write_gate(),
                    Some(store.wal_coordinator()),
                    Some(store.pager_stats_handle()),
                    Some(store.recovery_metrics_handle()),
                    Some(store.halted_flag_handle()),
                    store.data_dir().map(Path::to_path_buf),
                ),
                None => (Arc::new(WriteGate::new()), None, None, None, None, None),
            };
        Self {
            inner: Arc::new(Mutex::new(catalog)),
            metadata_locks: Arc::new(MetadataLocks::default()),
            table_lock_mgr: Arc::new(TableLockManager::new()),
            schema_lock: Arc::new(SchemaLock::new()),
            checkpoint_gate: Arc::new(SchemaLock::new()),
            checkpoint_running: Arc::default(),
            jobs: Arc::default(),
            names: Arc::default(),
            disk_full_at: Arc::default(),
            write_gate,
            lock_mgr: Arc::new(RowLockManager::new()),
            mvcc: Arc::new(MvccVersionStore::new()),
            wal,
            max_transaction_bytes: Arc::new(AtomicUsize::new(
                crate::storage::tx::DEFAULT_MAX_TRANSACTION_BYTES,
            )),
            schema_version: Arc::new(AtomicU64::new(1)),
            stats_version: Arc::new(AtomicU64::new(1)),
            stats_cache: Arc::new(RwLock::new(initial_stats)),
            auto_inc: Arc::new(Mutex::new(HashMap::new())),
            auto_inc_dirty: Arc::new(AtomicBool::new(false)),
            pager_stats,
            recovery_metrics,
            halted_flag,
            data_dir,
            hot_backup_lock: Arc::new(Mutex::new(())),
            replication_metrics: Arc::new(crate::replication::ReplicationMetrics::new()),
            user_locks: Arc::default(),
            globals: Default::default(),
        }
    }

    pub(crate) fn user_locks(&self) -> Arc<crate::exec::UserLocks> {
        Arc::clone(&self.user_locks)
    }

    /// Atomically reserves `count` consecutive `AUTO_INCREMENT` IDs for `table_id`, ensuring the
    /// allocated range starts at least at `floor.max(1)`. Returns the first reserved ID.
    pub fn reserve_auto_inc(&self, table_id: u32, floor: u64, count: u64) -> u64 {
        let mut map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(table_id).or_insert(1);
        let start = (*entry).max(u128::from(floor.max(1)));
        *entry = start.saturating_add(u128::from(count));
        self.auto_inc_dirty.store(true, Ordering::Release);
        start.min(u128::from(u64::MAX)) as u64
    }

    /// Atomically reserves `count` consecutive `AUTO_INCREMENT` IDs for `table_id`, ensuring the
    /// allocated range starts at least at `floor.max(1)` and its last ID does not exceed
    /// `max_allowed`. Returns `None` without mutating the tracked counter if the reservation would
    /// overflow `max_allowed`.
    pub fn try_reserve_auto_inc(
        &self,
        table_id: u32,
        floor: u64,
        count: u64,
        max_allowed: u64,
    ) -> Option<u64> {
        let mut map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(table_id).or_insert(1);
        let start = (*entry).max(u128::from(floor.max(1)));
        if count == 0 {
            return u64::try_from(start).ok();
        }
        let start = crate::stmt_env::align_auto_inc(start);
        let end = start.checked_add(u128::from(count - 1))?;
        if end > u128::from(max_allowed) {
            return None;
        }
        *entry = end + 1;
        self.auto_inc_dirty.store(true, Ordering::Release);
        Some(start as u64)
    }

    /// Returns the currently tracked in-memory `AUTO_INCREMENT` high-water mark for `table_id`
    /// (`>= 1`), including IDs reserved by rolled-back transactions.
    pub fn current_auto_inc(&self, table_id: u32) -> u64 {
        let map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&table_id)
            .copied()
            .unwrap_or(1)
            .min(u128::from(u64::MAX)) as u64
    }

    /// Makes `next` the next `AUTO_INCREMENT` value of `table_id`.
    pub fn set_auto_inc(&self, table_id: u32, next: u64) {
        let mut map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(table_id, u128::from(next.max(1)));
        self.auto_inc_dirty.store(true, Ordering::Release);
    }

    /// Advances the tracked `AUTO_INCREMENT` high-water mark for `table_id` past `val`.
    pub fn observe_auto_inc(&self, table_id: u32, val: u64) {
        let mut map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(table_id).or_insert(1);
        *entry = (*entry).max(u128::from(val) + 1);
        self.auto_inc_dirty.store(true, Ordering::Release);
    }

    /// Saves the `AUTO_INCREMENT` marks that are ahead of the catalog: values of rows that were
    /// rolled back, or not committed yet, are then not handed out again after a restart. Cheap
    /// when nothing was reserved since the last call. While DDL holds or waits for the schema it
    /// does nothing, and the next call tries again.
    pub fn persist_auto_inc(&self) -> Result<(), SqlError> {
        if self.wal.is_none() || !self.auto_inc_dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let Some(_schema_read) = self.schema_lock.try_read() else {
            self.auto_inc_dirty.store(true, Ordering::Release);
            return Ok(());
        };
        let maybe_ticket = {
            let (_cp_read, mut cat) = self.lock_to_commit().map_err(SqlError::from)?;
            let marks: HashMap<u32, u64> = self
                .auto_inc
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(|(&table_id, &mark)| (table_id, mark.min(u128::from(u64::MAX)) as u64))
                .collect();
            match cat.persistent_store_mut() {
                Some(store) => store
                    .raise_auto_inc_staged(&marks)
                    .map_err(SqlError::from)?,
                None => None,
            }
        };
        if let Some(ticket) = maybe_ticket
            && self
                .commit_staged_ticket_no_checkpoint(ticket)
                .map_err(SqlError::from)?
        {
            self.try_checkpoint().map_err(SqlError::from)?;
        }
        Ok(())
    }

    /// Resets the tracked `AUTO_INCREMENT` counter for `table_id` back to 1 (used by `TRUNCATE TABLE`).
    pub fn reset_auto_inc(&self, table_id: u32) {
        let mut map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.insert(table_id, 1);
    }

    /// Removes the tracked `AUTO_INCREMENT` counter for a dropped table.
    pub fn remove_auto_inc(&self, table_id: u32) {
        let mut map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.remove(&table_id);
    }

    /// Block R3: clears all cached in-memory `AUTO_INCREMENT` high-water marks (used after
    /// replicated catalog reload and promotion so promoted primary recomputes from durable state).
    pub fn clear_auto_inc(&self) {
        self.auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Opens a consistent view of the committed state for one read statement.
    ///
    /// Persistent catalogs hand out a frozen private reader and release `L2` at once, so a slow
    /// query never blocks other sessions. In-memory catalogs keep `L2` until the view is dropped.
    /// Never call `lock()` or open a second view on the same thread while a view is open.
    pub fn open_read_view(&self) -> SharedReadView<'_> {
        let guard = self.lock();
        // Pages and `visible_seq` are published together under `L2`.
        let visible_seq = self.mvcc.visible_seq();
        let state = match self.frozen_pages(&guard) {
            Some(pages) => SharedReadState::Frozen(Box::new(pages)),
            None => SharedReadState::Locked(guard),
        };
        SharedReadView { state, visible_seq }
    }

    /// The committed pages of this moment, or `None` for a catalog in memory.
    pub(crate) fn open_frozen_pages(&self) -> Option<Catalog> {
        self.frozen_pages(&self.lock())
    }

    fn frozen_pages(&self, catalog: &Catalog) -> Option<Catalog> {
        let store = catalog.persistent_store()?;
        let (epoch, versions) = store.pager().register_read_view();
        let pages = ReadViewPages {
            catalog: self.clone(),
            epoch,
            versions,
        };
        let reader = store.frozen_reader(Box::new(pages));
        Some(Catalog::from_persistent_store(reader))
    }

    /// Per-table metadata locks. Taken before `L0`, never while holding any other lock.
    pub fn metadata_locks(&self) -> &Arc<MetadataLocks> {
        &self.metadata_locks
    }

    pub fn table_lock_mgr(&self) -> &Arc<TableLockManager> {
        &self.table_lock_mgr
    }

    pub fn schema_lock(&self) -> &Arc<SchemaLock> {
        &self.schema_lock
    }

    pub fn schema_version(&self) -> u64 {
        self.schema_version.load(Ordering::Acquire)
    }

    pub fn bump_schema_version(&self) {
        self.schema_version.fetch_add(1, Ordering::Release);
    }

    /// Builds indexes again whose keys an older build computed. No statement may write meanwhile.
    pub(crate) fn rebuild_old_indexes(&self) -> Result<(), SqlError> {
        let _schema = self.schema_lock.write();
        let _checkpoint = self.checkpoint_gate.write();
        let _gate = self.write_gate.acquire();
        let mut catalog = self.lock();
        if let Some(store) = catalog.persistent_store_mut()
            && store.has_old_index_keys()
        {
            store.rebuild_old_indexes()?;
            catalog.bump_schema_version();
            self.bump_schema_version();
        }
        Ok(())
    }

    pub fn stats_version(&self) -> u64 {
        self.stats_version.load(Ordering::Acquire)
    }

    pub fn bump_stats_version(&self) {
        self.stats_version.fetch_add(1, Ordering::Release);
    }

    /// Reads cached `TableStats` for `table_key` via the leaf `stats_cache` lock.
    pub fn cached_table_stats(&self, table_key: &str) -> Option<Arc<TableStats>> {
        self.stats_cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(table_key)
            .cloned()
    }

    /// Updates or removes one entry in `stats_cache` (leaf lock) and bumps `stats_version`.
    pub fn set_cached_table_stats(&self, table_key: &str, stats: Option<Arc<TableStats>>) {
        let mut cache = self
            .stats_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        match stats {
            Some(s) => {
                cache.insert(table_key.to_owned(), s);
            }
            None => {
                cache.remove(table_key);
            }
        }
        drop(cache);
        self.bump_stats_version();
    }

    /// Invalidates cached `TableStats` for `table_keys` (leaf lock) and bumps `stats_version`
    /// if any key was present.
    pub fn invalidate_cached_table_stats(&self, table_keys: &[&str]) {
        let mut removed = false;
        let mut cache = self
            .stats_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        for &k in table_keys {
            if cache.remove(k).is_some() {
                removed = true;
            }
        }
        drop(cache);
        if removed {
            self.bump_stats_version();
        }
    }

    /// Replaces the entire `stats_cache` snapshot (leaf lock) and bumps `stats_version`.
    pub fn replace_stats_cache(&self, map: HashMap<String, Arc<TableStats>>) {
        let mut cache = self
            .stats_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *cache = map;
        drop(cache);
        self.bump_stats_version();
    }

    /// Clears `stats_cache` (leaf lock) and bumps `stats_version`.
    pub fn clear_stats_cache(&self) {
        let mut cache = self
            .stats_cache
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if !cache.is_empty() {
            cache.clear();
            drop(cache);
            self.bump_stats_version();
        }
    }

    pub fn checkpoint_gate(&self) -> &Arc<SchemaLock> {
        &self.checkpoint_gate
    }

    pub fn write_gate(&self) -> &Arc<WriteGate> {
        &self.write_gate
    }

    pub fn lock_mgr(&self) -> &Arc<RowLockManager> {
        &self.lock_mgr
    }

    pub fn mvcc(&self) -> &Arc<MvccVersionStore> {
        &self.mvcc
    }

    pub fn max_transaction_bytes(&self) -> usize {
        self.max_transaction_bytes.load(Ordering::Relaxed)
    }

    /// Changes how many bytes of replaced pages are kept for running statements.
    pub(crate) fn set_max_page_history_bytes(&self, bytes: usize) {
        if let Some(store) = self.lock().persistent_store_mut() {
            store.pager_mut().set_max_page_history_bytes(bytes);
        }
    }

    /// Whether the commits that wait for their log hold as many pages as one transaction may
    /// change (`--max-transaction-bytes`). Another one would add its pages to theirs.
    ///
    /// Every commit that can come in numbers is staged only when this is `false` under the lock
    /// of the catalog. A change of a definition holds the schema lock until its commit is
    /// published, so there is never more than one of those on top.
    pub(crate) fn commit_room_is_full(&self) -> bool {
        let pages = self.wal.as_ref().map_or(0, |wal| wal.unpublished_pages());
        pages > 0 && pages.saturating_mul(PAGE_SIZE) >= self.max_transaction_bytes()
    }

    /// Waits while [`Self::commit_room_is_full`]. The caller holds neither the lock of the catalog
    /// nor the checkpoint gate, which a publisher and a checkpoint need; row locks, the schema
    /// lock to read and a writer slot are theirs to wait with. Fails when the log is halted, as
    /// nothing is published any more then.
    pub(crate) fn wait_for_commit_room(&self) -> Result<(), StorageError> {
        /// Commits that nobody waits for are led after this long.
        const LEFT_OVER: Duration = Duration::from_millis(100);
        let Some(wal) = self.wal.as_ref() else {
            return Ok(());
        };
        while self.commit_room_is_full() {
            if wal.is_halted() {
                let reason = wal.halted_reason().unwrap_or_default();
                return Err(StorageError::WalHalted(reason));
            }
            let has_room = || !self.commit_room_is_full() || wal.is_halted();
            if !self.mvcc.await_publication(LEFT_OVER, has_room) {
                wal.wait_until_quiescent(|action| self.apply_wal_action(action))?;
            }
        }
        Ok(())
    }

    /// The checkpoint gate and the catalog, for a commit that is made and staged under them, once
    /// there is room for its pages.
    pub(crate) fn lock_to_commit(
        &self,
    ) -> Result<(SchemaReadGuard, CatalogLock<'_>), StorageError> {
        loop {
            let gate = self.checkpoint_gate.read();
            let catalog = self.lock();
            if !self.commit_room_is_full() {
                return Ok((gate, catalog));
            }
            drop(catalog);
            drop(gate);
            self.wait_for_commit_room()?;
        }
    }

    /// Changes how much one transaction may change (`--max-transaction-bytes`).
    pub fn set_max_transaction_bytes(&self, bytes: usize) {
        let max = usize::try_from(crate::storage::tx::MAX_TRANSACTION_BYTES).unwrap_or(usize::MAX);
        let bytes = bytes.clamp(64 * 1024, max);
        self.max_transaction_bytes.store(bytes, Ordering::Relaxed);
        if let Some(store) = self.lock().persistent_store_mut() {
            store.set_max_tx_dirty_pages(bytes / crate::storage::format::PAGE_SIZE);
        }
    }

    pub fn wal_coordinator(&self) -> Option<&Arc<WalCoordinator>> {
        self.wal.as_ref()
    }

    /// Block R2 alias for [`Self::wal_coordinator`].
    pub fn wal(&self) -> Option<&Arc<WalCoordinator>> {
        self.wal.as_ref()
    }

    /// Block R2: cached data directory path (`None` for in-memory catalogs).
    pub fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    /// Block R2: effective WAL archive directory bound to this persistent store, if any.
    pub fn wal_archive_dir(&self) -> Option<PathBuf> {
        self.lock()
            .effective_wal_archive_dir()
            .map(Path::to_path_buf)
    }

    /// Returns `true` if dropped/truncated B+ tree roots are currently queued for reclamation.
    #[doc(hidden)]
    pub fn has_pending_drops(&self) -> bool {
        self.lock()
            .persistent_store()
            .is_some_and(PersistentStore::has_pending_drops)
    }

    /// Block R2: top-level mutex (`L_backup`) serializing overlapping online hot backups.
    pub fn hot_backup_lock(&self) -> &Mutex<()> {
        &self.hot_backup_lock
    }

    /// Block R2 Phase 1: captures a clean untorn Page 0 snapshot and effective WAL archive path
    /// under a brief `L2` acquisition (zero disk I/O).
    #[allow(clippy::type_complexity)]
    pub fn backup_start_snapshot(
        &self,
    ) -> Result<(Superblock, Box<[u8; PAGE_SIZE]>, Option<PathBuf>), StorageError> {
        let cat = self.lock();
        let store = cat.persistent_store().ok_or_else(|| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "online hot backup requires a persistent data directory",
            ))
        })?;
        if store.is_halted() {
            return Err(StorageError::WalHalted(
                self.wal
                    .as_ref()
                    .and_then(|w| w.halted_reason())
                    .unwrap_or_else(|| "storage engine halted".to_owned()),
            ));
        }
        let (sb, page0) = store.superblock_snapshot_page0();
        let arch = store.effective_wal_archive_dir().map(Path::to_path_buf);
        Ok((sb, page0, arch))
    }

    /// Block R2 Phase 3: atomically resets FPI tracking under `L2` and captures the end-of-backup
    /// WAL fence under `L3` (strict `L2 -> L3` order, zero disk I/O).
    pub fn backup_end_fence(&self) -> Result<BackupEndFence, StorageError> {
        let mut cat = self.lock();
        let store = cat.persistent_store_mut().ok_or_else(|| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "online hot backup requires a persistent data directory",
            ))
        })?;
        if store.is_halted() {
            return Err(StorageError::WalHalted(
                self.wal
                    .as_ref()
                    .and_then(|w| w.halted_reason())
                    .unwrap_or_else(|| "storage engine halted".to_owned()),
            ));
        }
        store.force_fpi_barrier();
        let wal = self.wal.as_ref().ok_or_else(|| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "online hot backup requires a WAL coordinator",
            ))
        })?;
        wal.backup_end_fence()
    }

    pub fn wal_metrics(&self) -> Option<WalMetrics> {
        self.wal.as_ref().map(|w| w.metrics())
    }

    pub fn lock_metrics(&self) -> LockManagerMetrics {
        self.lock_mgr.metrics()
    }

    /// Block O: bounded snapshot of granted + waiting locks for `performance_schema.data_locks`.
    pub fn snapshot_active_locks(&self, limit: usize) -> Vec<ActiveLockSnapshot> {
        self.lock_mgr.snapshot_active_locks(limit)
    }

    /// Block O: bounded snapshot of wait-for edges for `performance_schema.data_lock_waits`.
    pub fn snapshot_lock_waits(&self, limit: usize) -> Vec<LockWaitSnapshot> {
        self.lock_mgr.snapshot_lock_waits(limit)
    }

    /// Block O: lock-free pager metrics snapshot; `None` for in-memory catalogs. Never takes `L2`.
    pub fn pager_metrics(&self) -> Option<crate::storage::pager::PagerMetrics> {
        self.pager_stats.as_ref().map(|s| s.metrics())
    }

    /// Block O: immutable crash-recovery telemetry; `None` for in-memory catalogs. Never takes `L2`.
    pub fn recovery_metrics(&self) -> Option<crate::storage::RecoveryMetrics> {
        self.recovery_metrics.as_deref().copied()
    }

    /// Block R3: shared lock-free replication metrics handle. Never takes `L2`.
    pub fn replication_metrics(&self) -> Arc<crate::replication::ReplicationMetrics> {
        Arc::clone(&self.replication_metrics)
    }

    /// Block R3: point-in-time lock-free replication metrics snapshot. Never takes `L2`.
    pub fn replication_metrics_snapshot(&self) -> crate::replication::ReplicationMetricsSnapshot {
        self.replication_metrics.snapshot()
    }

    /// Block O: lock-free halt check for `/readyz`; never takes `L2` or `L3`.
    /// Returns `true` if the store or WAL has fault-halted.
    pub fn is_halted(&self) -> bool {
        let store_halted = self
            .halted_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire));
        let wal_halted = self.wal.as_ref().is_some_and(|w| w.is_halted());
        store_halted || wal_halted
    }

    pub fn mvcc_store_metrics(&self) -> MvccMetrics {
        self.mvcc.metrics()
    }

    /// Returns unified MVCC undo-retention and row-lock diagnostics for observability & tests.
    pub fn mvcc_metrics(&self) -> ConcurrencyMetrics {
        let m = self.mvcc.metrics();
        let l = self.lock_mgr.metrics();
        ConcurrencyMetrics {
            visible_seq: m.visible_seq,
            next_commit_seq: m.next_commit_seq,
            active_snapshots: m.active_snapshots,
            retained_chains: m.retained_chains,
            retained_undo_entries: m.retained_undo_entries,
            retained_undo_bytes: m.retained_undo_bytes,
            staged_commits: m.staged_commits,
            active_locks: l.active_locks,
            active_waiters: l.active_waiters,
            deadlocks_detected: l.deadlocks_detected,
            lock_timeouts: l.lock_wait_timeouts,
            total_lock_waits: l.total_lock_waits,
        }
    }

    /// Publishes staged commits, or gives them up, once the log was written or could not be.
    fn apply_wal_action(&self, action: WalPublishAction) -> Result<bool, StorageError> {
        // The next batches wait for this one.
        self.run_locked(true, move |shared, cat| {
            let store = cat
                .persistent_store_mut()
                .expect("staged ticket implies persistent catalog");
            match action {
                WalPublishAction::Publish { commit_lsns, batch } => {
                    let dirty = store.apply_wal_action(WalPublishAction::Publish {
                        commit_lsns: commit_lsns.clone(),
                        batch: Arc::clone(&batch),
                    })?;
                    shared.mvcc.publish_synced_lsns(&commit_lsns);
                    // The thread that wrote the batch may take long to wake up.
                    let waiters =
                        (shared.wal.as_ref()).and_then(|wal| wal.finish_batch(&batch, dirty));
                    if let Some(waiters) = waiters {
                        shared.after_unlock(move || waiters.wake());
                    }
                    Ok(dirty)
                }
                WalPublishAction::AbortDiskFull { .. } | WalPublishAction::Halt { .. } => {
                    let r = store.apply_wal_action(action)?;
                    shared.mvcc.rollback_all_staged();
                    Ok(r)
                }
            }
        })
    }

    /// Completes a staged commit through `WalCoordinator` WITHOUT holding `SharedCatalog::lock()`,
    /// `CheckpointGate`, or row locks during `wal.sync_data()`, atomically advancing
    /// `MvccVersionStore::visible_seq` (or unwinding staged undo on `AbortDiskFull`/`Halt`) under
    /// `L2 -> L2.5`. Returns `Ok(needs_checkpoint)` so callers can drop `L0` before checkpointing.
    pub fn commit_staged_ticket_no_checkpoint(
        &self,
        ticket: StagedCommitTicket,
    ) -> Result<bool, StorageError> {
        let wal = Arc::clone(&ticket.wal);
        let res = wal.wait_or_lead(ticket, |action| self.apply_wal_action(action))?;
        Ok(res.needs_checkpoint)
    }

    /// Commits a change of a definition, if there is a log to write it to, and raises the schema
    /// version. The version goes last: what a session reads before the commit is shown is old, and
    /// it would keep that for as long as the version stays the same.
    pub(crate) fn commit_schema_change(
        &self,
        ticket: Option<StagedCommitTicket>,
    ) -> Result<bool, SqlError> {
        let committed = ticket.map(|ticket| self.commit_staged_ticket_no_checkpoint(ticket));
        self.bump_schema_version();
        Ok(committed.transpose()?.unwrap_or(false))
    }

    /// Completes a staged commit through `WalCoordinator` WITHOUT holding `SharedCatalog::lock()`
    /// or `WriteGate` during `wal.sync_data()`, enabling full multi-writer group-commit batching.
    pub fn commit_staged_ticket(&self, ticket: StagedCommitTicket) -> Result<(), StorageError> {
        let needs_checkpoint = self.commit_staged_ticket_no_checkpoint(ticket)?;
        if needs_checkpoint {
            self.try_checkpoint()?;
        }
        Ok(())
    }

    /// Best-effort non-overlapping auto-checkpoint triggered when WAL crosses threshold or cache
    /// dirty pressure exceeds 75%.
    pub fn try_checkpoint(&self) -> Result<(), StorageError> {
        /// Not every commit has to find out that the disk is still full.
        const RETRY_AFTER: Duration = Duration::from_secs(5);
        let Some(wal) = self.wal.as_ref() else {
            return Ok(());
        };
        if self
            .disk_full_at()
            .is_some_and(|at| at.elapsed() < RETRY_AFTER)
        {
            return Ok(());
        }
        let Some(_cp_guard) = wal.try_begin_checkpoint() else {
            return Ok(());
        };
        // If the automatic post-commit checkpoint fails, `run_checkpoint` has already
        // recorded the halt in both `PersistentStore` and `WalCoordinator` so `/readyz` flips to
        // 503 and all future writes fail with `WalHalted`. The triggering write is already durably
        // synced in WAL and visible in Pager, so do not misreport it as failed.
        let _ = self.run_checkpoint(wal).inspect_err(log_checkpoint_failure);
        Ok(())
    }

    /// Runs a synchronized 2-sync checkpoint (`rustsql.db` flush + sync -> WAL `Checkpoint` +
    /// recycle) obeying the strict global lock order `L1.5 (CheckpointGate) -> L2 (Catalog) -> L3 -> L4`.
    pub fn checkpoint(&self) -> Result<(), StorageError> {
        let Some(wal) = self.wal.as_ref() else {
            return Ok(());
        };
        let _cp_guard = wal.try_begin_checkpoint();
        self.run_checkpoint(wal).inspect_err(log_checkpoint_failure)
    }

    fn disk_full_at(&self) -> MutexGuard<'_, Option<Instant>> {
        self.disk_full_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A checkpoint that fails or panics half-way leaves the store halted, unless the disk was full
    /// before anything depended on it: the log goes on, and a later checkpoint writes the same pages.
    fn run_checkpoint(&self, wal: &Arc<WalCoordinator>) -> Result<(), StorageError> {
        let _running = self
            .checkpoint_running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ran = catch_unwind(AssertUnwindSafe(|| self.run_checkpoint_inner(wal)));
        let err = match ran {
            Ok(Ok(())) => {
                *self.disk_full_at() = None;
                return Ok(());
            }
            Ok(Err(err @ StorageError::DiskFull(_))) => {
                *self.disk_full_at() = Some(Instant::now());
                return Err(err);
            }
            Ok(Err(err)) => err,
            Err(panic) => StorageError::Io(std::io::Error::other(format!(
                "the checkpoint panicked: {}",
                panic_text(panic.as_ref())
            ))),
        };
        if matches!(err, StorageError::WalHalted(_)) {
            // It was before.
            return Err(err);
        }
        let reason = err.to_string();
        if let Some(store) = self.lock().persistent_store_mut() {
            store.mark_halted(reason.clone());
        }
        if !wal.is_halted() {
            wal.complete_halt(Vec::new(), reason);
        }
        Err(err)
    }

    fn run_checkpoint_inner(&self, wal: &Arc<WalCoordinator>) -> Result<(), StorageError> {
        /// Commits go on during these; what they change is written in the next one.
        const EARLY_ROUNDS: usize = 3;
        for _ in 0..EARLY_ROUNDS {
            let flush = match self.lock().persistent_store_mut() {
                Some(store) => store.start_early_flush()?,
                None => None,
            };
            let Some(flush) = flush else { break };
            self.write_flush(flush)?;
        }

        let _cp_write = self.checkpoint_gate.write();
        let _write_guard = self.write_gate.acquire();
        wal.wait_until_quiescent(|action| self.apply_wal_action(action))?;

        let synced_lsn = wal.synced_lsn();
        let flush = match self.lock().persistent_store_mut() {
            Some(store) => store.start_checkpoint_flush(synced_lsn)?,
            None => CheckpointFlush::Clean,
        };
        match flush {
            CheckpointFlush::Clean => return Ok(()),
            CheckpointFlush::Written => {}
            CheckpointFlush::Write(flush) => self.write_flush(flush)?,
        }

        let prep = wal.append_checkpoint_frame_and_sync(synced_lsn)?;
        // Persist `cp_frame_lsn` onto Page 0 BEFORE recycling `rustsql.wal` so restarts while the
        // new WAL generation is empty never reuse `cp_frame_lsn`.
        let flush = match self.lock().persistent_store_mut() {
            Some(store) => store.start_page0_flush(prep.cp_frame_lsn, prep.new_gen)?,
            None => CheckpointFlush::Clean,
        };
        if let CheckpointFlush::Write(flush) = flush {
            self.write_flush(flush).map_err(|err| match err {
                // The log already says that there was a checkpoint.
                StorageError::DiskFull(reason) => StorageError::Io(std::io::Error::other(reason)),
                err => err,
            })?;
        }
        wal.finish_checkpoint_recycle(prep)?;
        if let Some(store) = self.lock().persistent_store_mut() {
            store.mark_wal_recycled();
        }
        Ok(())
    }

    /// Writes and syncs pages while other sessions read, and commit if they may.
    fn write_flush(&self, mut flush: PageFlush) -> Result<(), StorageError> {
        let written = flush.write();
        if let Some(store) = self.lock().persistent_store_mut() {
            match &written {
                Ok(()) => store.finish_flush(&flush),
                Err(StorageError::DiskFull(_)) => store.cancel_flush(&flush),
                Err(_) => {}
            }
        }
        written
    }

    pub fn flush(&self) -> Result<(), SqlError> {
        if self.wal.is_some() {
            self.checkpoint().map_err(SqlError::from)
        } else {
            self.lock().flush()
        }
    }

    pub fn clear(&self) {
        let _schema_guard = self.schema_lock.write();
        let _cp_read = self.checkpoint_gate.read();
        let _guard = self.write_gate.acquire();
        self.lock().clear();
        self.mvcc.clear();
        self.auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.bump_schema_version();
    }

    pub fn table_count(&self) -> usize {
        self.lock().table_count()
    }

    pub fn databases(&self) -> Vec<String> {
        self.lock().databases()
    }

    pub fn resolve_database(&self, db: &str) -> Option<String> {
        self.lock().resolve_database(db)
    }

    pub fn has_database(&self, db: &str) -> bool {
        self.lock().has_database(db)
    }

    /// Whether the database has had a file with accounts.
    pub fn has_accounts(&self) -> bool {
        (self.lock().persistent_store()).is_some_and(PersistentStore::has_accounts)
    }

    /// Records in the database that there is a file with its accounts.
    pub fn note_accounts(&self) -> Result<(), StorageError> {
        match self.lock().persistent_store_mut() {
            Some(store) => store.note_accounts(),
            None => Ok(()),
        }
    }

    /// Seeds or ensures a startup database exists obeying the strict lock hierarchy
    /// (`L0 -> L1.5 -> L2`) when persisting to WAL.
    pub fn ensure_startup_database(&self, db: &str, persist_if_new: bool) -> Result<(), SqlError> {
        if db.is_empty() || is_reserved_database_name(db) {
            return Ok(());
        }
        // Fast path: check under L2 without acquiring L0 write lock if no catalog mutation is
        // needed. Taking L0 write on every `Session::with_shared_catalog` would stall behind
        // active concurrent transactions holding L0 read locks.
        {
            let cat = self.lock();
            let needs_change = if !cat.databases_explicit() {
                persist_if_new || !db.eq_ignore_ascii_case(DEFAULT_DATABASE)
            } else {
                persist_if_new && !cat.has_database(db)
            };
            if !needs_change {
                return Ok(());
            }
        }
        let schema_write = self.schema_lock.write();
        let (changed, maybe_ticket) = {
            let _cp_read = self.checkpoint_gate.read();
            let mut cat = self.lock();
            if let Some(store) = cat.persistent_store_mut() {
                store
                    .ensure_startup_database_staged(db, persist_if_new)
                    .map_err(SqlError::from)?
            } else {
                let had_db = cat.has_database(db);
                let was_explicit = cat.databases_explicit();
                cat.ensure_startup_database(db, persist_if_new)?;
                (
                    had_db != cat.has_database(db) || was_explicit != cat.databases_explicit(),
                    None,
                )
            }
        };
        let needs_cp = if let Some(ticket) = maybe_ticket {
            self.commit_staged_ticket_no_checkpoint(ticket)
                .map_err(SqlError::from)?
        } else {
            false
        };
        if changed {
            self.bump_schema_version();
        }
        drop(schema_write);
        if needs_cp {
            self.try_checkpoint().map_err(SqlError::from)?;
        }
        Ok(())
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        self.lock().estimated_memory_bytes()
    }
}

#[derive(Debug)]
enum SharedReadState<'a> {
    Frozen(Box<Catalog>),
    Locked(CatalogLock<'a>),
}

/// Committed state seen by one read statement. See [`SharedCatalog::open_read_view`].
#[derive(Debug)]
pub struct SharedReadView<'a> {
    state: SharedReadState<'a>,
    visible_seq: u64,
}

impl SharedReadView<'_> {
    /// Commit sequence whose effects are exactly the ones this view contains.
    pub fn visible_seq(&self) -> u64 {
        self.visible_seq
    }
}

impl std::ops::Deref for SharedReadView<'_> {
    type Target = Catalog;

    fn deref(&self) -> &Catalog {
        match &self.state {
            SharedReadState::Frozen(cat) => cat,
            SharedReadState::Locked(guard) => guard,
        }
    }
}

impl std::ops::DerefMut for SharedReadView<'_> {
    fn deref_mut(&mut self) -> &mut Catalog {
        match &mut self.state {
            SharedReadState::Frozen(cat) => cat,
            SharedReadState::Locked(guard) => guard,
        }
    }
}

/// Serves the pages of a read view from the shared page cache, one short `L2` hold per page.
struct ReadViewPages {
    catalog: SharedCatalog,
    epoch: u64,
    versions: Arc<PageVersions>,
}

impl ReadViewPages {
    fn read_only<T>() -> Result<T, StorageError> {
        Err(StorageError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "read views cannot modify the database",
        )))
    }
}

impl Drop for ReadViewPages {
    fn drop(&mut self) {
        self.versions.release(self.epoch);
    }
}

impl PageStore for ReadViewPages {
    fn page_count(&self) -> Result<u32, StorageError> {
        let cat = self.catalog.lock();
        Ok(cat
            .persistent_store()
            .map_or(0, PersistentStore::total_pages))
    }

    fn read_page(&mut self, page_id: u32, buf: &mut [u8; PAGE_SIZE]) -> Result<(), StorageError> {
        let mut cat = self.catalog.lock();
        let store = cat
            .persistent_store_mut()
            .expect("read views with pages come from persistent catalogs");
        let page = store.pager_mut().read_page_at(page_id, self.epoch)?;
        drop(cat);
        buf.copy_from_slice(page.as_slice());
        Ok(())
    }

    fn write_page(&mut self, _: u32, _: &[u8; PAGE_SIZE]) -> Result<(), StorageError> {
        Self::read_only()
    }

    fn sync_all(&mut self) -> Result<(), StorageError> {
        Self::read_only()
    }

    fn truncate_pages(&mut self, _: u32) -> Result<(), StorageError> {
        Self::read_only()
    }

    fn read_page_shared(&mut self, page_id: u32) -> Option<Result<PageRef, StorageError>> {
        let mut cat = self.catalog.lock();
        let store = cat.persistent_store_mut()?;
        Some(store.pager_mut().read_page_at(page_id, self.epoch))
    }
}

fn log_checkpoint_failure(err: &StorageError) {
    crate::log::write(
        crate::log::LogLevel::Error,
        &format!("checkpoint failed: {err}"),
    );
}

/// Validates that dropping `target_db` will not break any foreign key on a table in ANOTHER
/// database referencing a table inside `target_db`.
pub fn validate_drop_database_fk_safety<'a>(
    target_db: &str,
    effective_default_db: &str,
    tables: impl IntoIterator<Item = (&'a str, &'a TableSchema)>,
) -> Result<(), SqlError> {
    let all: Vec<(&'a str, &'a TableSchema)> = tables.into_iter().collect();
    let mut dropped_exact: std::collections::HashSet<&'a str> = std::collections::HashSet::new();
    for &(storage_key, schema) in &all {
        let (db, _) = split_storage_table_key(storage_key, effective_default_db);
        if db.eq_ignore_ascii_case(target_db) {
            dropped_exact.insert(schema.name.as_str());
        }
    }
    if dropped_exact.is_empty() {
        return Ok(());
    }
    for &(storage_key, child_schema) in &all {
        let (child_db, _) = split_storage_table_key(storage_key, effective_default_db);
        if child_db.eq_ignore_ascii_case(target_db) {
            continue;
        }
        for fk in &child_schema.foreign_keys {
            let parent_db = fk.ref_db.as_deref().unwrap_or(child_db);
            if parent_db.eq_ignore_ascii_case(target_db)
                && dropped_exact.contains(fk.ref_table.as_str())
            {
                return Err(SqlError::cannot_drop_fk_parent(
                    &fk.ref_table,
                    &fk.name,
                    &child_schema.name,
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_create_table_ddl_preserves_current_timestamp_fsp() {
        let schema = TableSchema {
            name: "events".to_owned(),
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
                    name: "ts0".to_owned(),
                    col_type: ColumnType::Timestamp,
                    temporal_fsp: 0,
                    not_null: true,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: true,
                    default_current_timestamp_fsp: 0,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "ts3".to_owned(),
                    col_type: ColumnType::DateTime,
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
                    name: "ts6".to_owned(),
                    col_type: ColumnType::Timestamp,
                    temporal_fsp: 6,
                    not_null: true,
                    primary_key: false,
                    auto_increment: false,
                    default_current_timestamp: true,
                    default_current_timestamp_fsp: 6,
                    collation: Collation::Binary,
                    zerofill: false,
                    display_width: None,
                    enum_values: Vec::new(),
                    extra: None,
                    generated: None,
                },
                ColumnDef {
                    name: "plain_dt3".to_owned(),
                    col_type: ColumnType::DateTime,
                    temporal_fsp: 3,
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
            column_defaults: vec![None, None, None, None, None],
            foreign_keys: Vec::new(),
            check_constraints: Vec::new(),
            default_collation: Collation::Utf8mb4Bin,
            extra: None,
        };
        let ddl = schema.render_create_table_ddl_with_auto_inc(None);
        assert!(
            ddl.contains("`ts0` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP\n")
                || ddl.contains("`ts0` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,"),
            "unexpected ddl:\n{ddl}"
        );
        assert!(
            ddl.contains("`ts3` datetime(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"),
            "unexpected ddl:\n{ddl}"
        );
        assert!(
            ddl.contains("`ts6` timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)"),
            "unexpected ddl:\n{ddl}"
        );
        assert!(
            ddl.contains("`plain_dt3` datetime(3) DEFAULT NULL"),
            "unexpected ddl:\n{ddl}"
        );
    }

    /// A store in memory in which commits may keep 8 pages, of which 7 are taken.
    fn nearly_full() -> SharedCatalog {
        let (store, _) = PersistentStore::open_with_stores(
            Box::new(crate::storage::pager::MemPageStore::new()),
            Box::new(crate::storage::wal::MemWalStore::new()),
            PersistentStoreConfig::default(),
        )
        .unwrap();
        let shared = SharedCatalog::from_catalog(Catalog::from_persistent_store(store));
        let mut session = crate::session::Session::with_shared_catalog(
            crate::session::SessionConfig::default(),
            shared.clone(),
        );
        session
            .execute_one("CREATE TABLE t (i INT AUTO_INCREMENT PRIMARY KEY)")
            .unwrap();
        shared.set_max_transaction_bytes(8 * PAGE_SIZE);
        let wal = shared.wal_coordinator().unwrap();
        wal.add_unpublished_pages(7);
        shared
    }

    /// Stages a commit and hands back what to wait for it with.
    fn stage(shared: &SharedCatalog) -> StagedCommitTicket {
        let mut catalog = shared.lock();
        let store = catalog.persistent_store_mut().unwrap();
        let mut overlay = store.begin_overlay().unwrap();
        let row = vec![Value::Int(1)];
        let key = encode_raw_pk(&store.get_entry("t").unwrap().schema, &row).unwrap();
        store
            .insert_rows_in_tx(&mut overlay, "t", vec![(key, row)])
            .unwrap();
        store.stage_commit(overlay).unwrap().unwrap()
    }

    #[test]
    fn a_wait_for_room_ends_when_the_log_is_halted() {
        let shared = nearly_full();
        let ticket = stage(&shared);
        let seq = shared.mvcc().stage_commit(ticket.commit_lsn, Vec::new());
        assert!(shared.commit_room_is_full());
        let wal = Arc::clone(shared.wal_coordinator().unwrap());
        std::thread::scope(|scope| {
            let room = scope.spawn(|| shared.wait_for_commit_room());
            let seen = scope.spawn(|| {
                let halted = || wal.is_halted();
                shared.mvcc().wait_published_unless(seq, halted);
            });
            std::thread::sleep(Duration::from_millis(30));
            assert!(!seen.is_finished());
            // As a checkpoint does that fails: nothing is published or rolled back.
            wal.complete_halt(Vec::new(), "of this test".to_owned());
            let err = room.join().unwrap().unwrap_err();
            assert!(matches!(err, StorageError::WalHalted(_)), "{err}");
            seen.join().unwrap();
        });
        drop(ticket);
    }

    /// A commit whose thread does not wait for it is written by one that waits for its room.
    #[test]
    fn a_wait_for_room_writes_what_nobody_waits_for() {
        let shared = nearly_full();
        drop(stage(&shared));
        assert!(shared.commit_room_is_full());
        shared.wait_for_commit_room().unwrap();
        assert!(!shared.commit_room_is_full());
    }
}
