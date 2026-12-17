use std::collections::btree_map::Keys;
use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::error::SqlError;
use crate::storage::format::{
    DecodedLocator, StorageError, decode_secondary_index_key, encode_u64_key, next_prefix_key,
    pack_row_id,
};
use crate::storage::lock_mgr::{LockManagerMetrics, RowLockManager, SchemaLock};
use crate::storage::mvcc::{
    BeforeImage, MvccMetrics, MvccVersionStore, RowMutation, TxWriteBuffer,
};
use crate::storage::tx::{
    StagedCommitTicket, WalCoordinator, WalMetrics, WalPublishAction, WriteGate,
};
use crate::storage::{
    CatalogEntry, KeyedRow, PersistentStore, StoreStats, TableLayoutMode,
    build_secondary_index_key, encode_raw_pk, select_layout_mode,
};
use crate::types::{ColumnMeta, ColumnType, Value, format_date, format_datetime};

/// Mutable borrows of an in-memory catalog's table and view maps.
pub type InMemoryTablesAndViewsMut<'a> = (
    &'a mut BTreeMap<String, Table>,
    &'a mut BTreeMap<String, ViewDef>,
);

/// Definition of one column in a table schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnDef {
    pub name: String,
    pub col_type: ColumnType,
    pub not_null: bool,
    pub primary_key: bool,
    pub auto_increment: bool,
    pub default_current_timestamp: bool,
}

/// Definition of a secondary or unique index on a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexDef {
    pub name: String,
    /// Column indices into `TableSchema::columns` in index key order.
    pub columns: Vec<usize>,
    pub unique: bool,
    /// Persistent B+ tree root page ID (`0` for in-memory tables).
    pub root_page_id: u32,
}

/// Referential action executed when a referenced parent row is deleted or updated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OnDeleteAction {
    Restrict = 1,
    Cascade = 2,
    NoAction = 3,
    SetNull = 4,
}

impl OnDeleteAction {
    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Restrict),
            2 => Some(Self::Cascade),
            3 => Some(Self::NoAction),
            4 => Some(Self::SetNull),
            _ => None,
        }
    }

    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Restrict => "RESTRICT",
            Self::Cascade => "CASCADE",
            Self::NoAction => "NO ACTION",
            Self::SetNull => "SET NULL",
        }
    }
}

/// Definition of a single-column or composite foreign key constraint on a child table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeyDef {
    pub name: String,
    /// Ordered child column indices into the child table's `TableSchema::columns` (non-empty).
    pub columns: Vec<usize>,
    /// Referenced parent table name.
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
}

/// Definition of a SQL `VIEW` persisted in the catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewDef {
    pub name: String,
    /// Raw SQL query body (`SELECT ...` / `WITH ...` / `UNION ...`).
    pub definition_sql: String,
    /// Optional explicit output column names from `CREATE VIEW v (c1, c2) AS ...`.
    pub columns: Vec<String>,
}

impl ViewDef {
    pub fn render_create_view_ddl(&self) -> String {
        fn quote_ident(name: &str) -> String {
            format!("`{}`", name.replace('`', "``"))
        }
        if self.columns.is_empty() {
            format!(
                "CREATE VIEW {} AS {}",
                quote_ident(&self.name),
                self.definition_sql
            )
        } else {
            let cols = self
                .columns
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "CREATE VIEW {} ({cols}) AS {}",
                quote_ident(&self.name),
                self.definition_sql
            )
        }
    }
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
        Value::Int(v) => v.to_string(),
        Value::BigInt(v) => v.to_string(),
        Value::Float(v) => format!("{}", crate::types::normalize_f64(*v)),
        Value::Decimal(d) => d.to_string(),
        Value::Date(d) => format!("'{}'", format_date(*d)),
        Value::DateTime(us) => format!("'{}'", format_datetime(*us)),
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
}

impl TableSchema {
    /// Returns `true` when this table has either a single-column or composite `PRIMARY KEY`.
    #[inline]
    pub fn has_pk(&self) -> bool {
        !self.pk_columns.is_empty() || self.pk_index.is_some()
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

    /// Returns the explicit literal DEFAULT value for column `idx`, if defined.
    pub fn column_default(&self, idx: usize) -> Option<&Value> {
        self.column_defaults.get(idx).and_then(Option::as_ref)
    }

    /// Returns the column index of the table's `AUTO_INCREMENT` column, if any.
    pub fn auto_increment_index(&self) -> Option<usize> {
        self.columns.iter().position(|c| c.auto_increment)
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
        self.render_create_table_ddl_with_options(true)
    }

    /// Renders a valid `CREATE TABLE` DDL statement, optionally omitting secondary indexes
    /// (for logical SQL dumps that emit separate `CREATE [UNIQUE] INDEX` statements).
    pub fn render_create_table_ddl_with_options(&self, include_secondary_indexes: bool) -> String {
        self.render_create_table_ddl_with_auto_inc(include_secondary_indexes, None)
    }

    /// Renders a valid `CREATE TABLE` DDL statement, optionally including an explicit
    /// `AUTO_INCREMENT=<n>` table option when the table has an `AUTO_INCREMENT` column and `n > 1`.
    pub fn render_create_table_ddl_with_auto_inc(
        &self,
        include_secondary_indexes: bool,
        next_auto_inc: Option<u64>,
    ) -> String {
        fn quote_ident(name: &str) -> String {
            format!("`{}`", name.replace('`', "``"))
        }

        let mut lines: Vec<String> = Vec::with_capacity(
            self.columns.len()
                + self.indexes.len()
                + self.foreign_keys.len()
                + self.check_constraints.len()
                + 1,
        );
        for (idx, col) in self.columns.iter().enumerate() {
            let type_sql = match col.col_type {
                ColumnType::TinyInt => "tinyint".to_owned(),
                ColumnType::Int => "int".to_owned(),
                ColumnType::BigInt => "bigint".to_owned(),
                ColumnType::Double => "double".to_owned(),
                ColumnType::Decimal { precision, scale } => format!("decimal({precision},{scale})"),
                ColumnType::Date => "date".to_owned(),
                ColumnType::DateTime => "datetime".to_owned(),
                ColumnType::Timestamp => "timestamp".to_owned(),
                ColumnType::Varchar(n) => format!("varchar({n})"),
                ColumnType::Text => "text".to_owned(),
                ColumnType::Json => "json".to_owned(),
                ColumnType::Blob => "blob".to_owned(),
                ColumnType::VarBinary(n) => format!("varbinary({n})"),
                ColumnType::Binary(n) => format!("binary({n})"),
            };
            let null_sql = if col.not_null { " NOT NULL" } else { "" };
            let default_sql = if col.default_current_timestamp {
                " DEFAULT CURRENT_TIMESTAMP".to_owned()
            } else {
                match self.column_default(idx) {
                    Some(val) => format!(" DEFAULT {}", format_sql_literal(val)),
                    None => String::new(),
                }
            };
            let auto_inc_sql = if col.auto_increment {
                " AUTO_INCREMENT"
            } else {
                ""
            };
            lines.push(format!(
                "  {} {type_sql}{null_sql}{default_sql}{auto_inc_sql}",
                quote_ident(&col.name)
            ));
        }
        let pk_cols = self.pk_cols();
        if !pk_cols.is_empty() {
            let pk_list = pk_cols
                .iter()
                .map(|&c| quote_ident(&self.columns[c].name))
                .collect::<Vec<_>>()
                .join(",");
            lines.push(format!("  PRIMARY KEY ({pk_list})"));
        }
        if include_secondary_indexes {
            for idx in &self.indexes {
                let col_list = idx
                    .columns
                    .iter()
                    .map(|&c| quote_ident(&self.columns[c].name))
                    .collect::<Vec<_>>()
                    .join(",");
                if idx.unique {
                    lines.push(format!(
                        "  UNIQUE KEY {} ({col_list})",
                        quote_ident(&idx.name)
                    ));
                } else {
                    lines.push(format!("  KEY {} ({col_list})", quote_ident(&idx.name)));
                }
            }
        }
        for fk in &self.foreign_keys {
            let fk_cols = fk
                .columns
                .iter()
                .map(|&c| quote_ident(&self.columns[c].name))
                .collect::<Vec<_>>()
                .join(",");
            let ref_cols = fk
                .ref_columns
                .iter()
                .map(|c| quote_ident(c))
                .collect::<Vec<_>>()
                .join(",");
            let on_update_sql = if fk.on_update != OnDeleteAction::Restrict {
                format!(" ON UPDATE {}", fk.on_update.as_sql())
            } else {
                String::new()
            };
            lines.push(format!(
                "  CONSTRAINT {} FOREIGN KEY ({fk_cols}) REFERENCES {} ({ref_cols}) ON DELETE {}{on_update_sql}",
                quote_ident(&fk.name),
                quote_ident(&fk.ref_table),
                fk.on_delete.as_sql(),
            ));
        }
        for chk in &self.check_constraints {
            lines.push(format!(
                "  CONSTRAINT {} CHECK ({})",
                quote_ident(&chk.name),
                chk.expr_sql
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
        format!(
            "CREATE TABLE {} (\n{}\n){auto_inc_tail}",
            quote_ident(&self.name),
            lines.join(",\n")
        )
    }
}

/// Pre-validated per-row update tuple `(old_primary_key, old_row, new_row, changed)`.
pub type TableUpdateOp = (Vec<u8>, Vec<Value>, Vec<Value>, bool);

type PkInsertOp = (Vec<u8>, Vec<Value>, Option<[u8; 8]>);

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
    /// Secondary/unique index trees parallel to `schema.indexes`.
    pub secondary_indexes: Vec<BTreeMap<Vec<u8>, ()>>,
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
        let secondary_indexes = vec![BTreeMap::new(); schema.indexes.len()];
        Self {
            table_id,
            schema,
            layout_mode,
            rows: BTreeMap::new(),
            pk_map,
            next_row_id: 1,
            next_auto_inc: next_auto_inc.max(1),
            secondary_indexes,
        }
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
                    row[pk_col] = crate::storage::decode_raw_pk(
                        self.schema.columns[pk_col].col_type,
                        raw_pk,
                    )?;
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
        let tree = &self.secondary_indexes[idx_pos];
        let clustered_pk_type = if self.layout_mode == TableLayoutMode::Clustered {
            self.schema
                .pk_index
                .map(|c| self.schema.columns[c].col_type)
        } else {
            None
        };
        let mut out = Vec::new();
        for (key, ()) in tree.range::<[u8], _>((lo, hi)) {
            let (vals, loc) = decode_secondary_index_key(
                key,
                &self.schema.columns,
                &idx_def.columns,
                clustered_pk_type,
            )?;
            if covering_only {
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
        let tree = &self.secondary_indexes[idx_pos];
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
            .range::<[u8], _>((lo, hi))
            .next()
        else {
            return Ok(None);
        };
        let idx_def = &self.schema.indexes[idx_pos];
        let clustered_pk_type = if self.layout_mode == TableLayoutMode::Clustered {
            self.schema
                .pk_index
                .map(|c| self.schema.columns[c].col_type)
        } else {
            None
        };
        let (_, loc) = decode_secondary_index_key(
            sec_key,
            &self.schema.columns,
            &idx_def.columns,
            clustered_pk_type,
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
        let tree = &self.secondary_indexes[idx_pos];
        let clustered_pk_type = if self.layout_mode == TableLayoutMode::Clustered {
            self.schema
                .pk_index
                .map(|c| self.schema.columns[c].col_type)
        } else {
            None
        };
        let mut out = Vec::new();
        for (key, ()) in tree.range::<[u8], _>((lo, hi)) {
            let (_, loc) = decode_secondary_index_key(
                key,
                &self.schema.columns,
                &idx_def.columns,
                clustered_pk_type,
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
        let maybe_pk = encode_raw_pk(&self.schema, &row)?;
        let observed_auto_inc = self
            .schema
            .auto_increment_index()
            .and_then(|ai_col| row.get(ai_col).and_then(Value::as_i64))
            .filter(|&v| v > 0)
            .map(|v| v as u64);
        let row_id = if self.layout_mode == TableLayoutMode::RowId {
            let slot = self.next_row_id;
            self.next_row_id += 1;
            Some(pack_row_id(1, slot))
        } else {
            None
        };

        let mut sec_keys = Vec::with_capacity(self.schema.indexes.len());
        for idx in &self.schema.indexes {
            let (sec_key, _, _) = build_secondary_index_key(
                self.layout_mode,
                &self.schema,
                &idx.columns,
                &row,
                row_id,
            )?;
            sec_keys.push(sec_key);
        }

        match self.layout_mode {
            TableLayoutMode::Clustered => {
                let pk = maybe_pk.expect("clustered table has PK");
                self.rows.insert(pk, row);
            }
            TableLayoutMode::RowId => {
                let rid_bytes = encode_u64_key(row_id.expect("row_id allocated"));
                if let (Some(map), Some(pk)) = (&mut self.pk_map, maybe_pk) {
                    map.insert(pk, rid_bytes);
                }
                self.rows.insert(rid_bytes.to_vec(), row);
            }
        }
        for (tree, key) in self.secondary_indexes.iter_mut().zip(sec_keys) {
            tree.insert(key, ());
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
        let mut pk_deletes: Vec<Vec<u8>> = Vec::new();
        let mut pk_inserts: Vec<PkInsertOp> = Vec::new();
        let ai_col = self.schema.auto_increment_index();
        let mut max_observed_auto_inc: Option<u64> = None;

        for (old_primary_key, old_row, new_row, changed) in updates {
            if !changed {
                continue;
            }
            if let Some(col_idx) = ai_col
                && let Some(val) = new_row.get(col_idx).and_then(Value::as_i64)
                && val > 0
            {
                let v = val as u64;
                max_observed_auto_inc = Some(max_observed_auto_inc.map_or(v, |prev| prev.max(v)));
            }
            let row_id = if self.layout_mode == TableLayoutMode::RowId {
                Some(crate::storage::format::decode_u64_key(&old_primary_key)?)
            } else {
                None
            };
            for (i, idx) in self.schema.indexes.iter().enumerate() {
                let (old_sk, _, _) = build_secondary_index_key(
                    self.layout_mode,
                    &self.schema,
                    &idx.columns,
                    &old_row,
                    row_id,
                )?;
                let (new_sk, _, _) = build_secondary_index_key(
                    self.layout_mode,
                    &self.schema,
                    &idx.columns,
                    &new_row,
                    row_id,
                )?;
                if old_sk != new_sk {
                    idx_deletes[i].push(old_sk);
                    idx_inserts[i].push(new_sk);
                }
            }
            match self.layout_mode {
                TableLayoutMode::Clustered => {
                    let new_pk = encode_raw_pk(&self.schema, &new_row)?.expect("clustered PK");
                    if new_pk != old_primary_key {
                        pk_deletes.push(old_primary_key);
                    }
                    pk_inserts.push((new_pk, new_row, None));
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
            for old_k in &idx_deletes[i] {
                tree.remove(old_k);
            }
            for new_k in &idx_inserts[i] {
                tree.insert(new_k.clone(), ());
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
                let (sk, _, _) = build_secondary_index_key(
                    self.layout_mode,
                    &self.schema,
                    &idx.columns,
                    old_row,
                    row_id,
                )?;
                self.secondary_indexes[i].remove(&sk);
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

    /// Builds and attaches a new secondary/unique index on existing rows.
    pub fn add_index(&mut self, index: IndexDef) -> Result<(), StorageError> {
        let mut tree = BTreeMap::new();
        for (primary_key, row) in &self.rows {
            let row_id = if self.layout_mode == TableLayoutMode::RowId {
                Some(crate::storage::format::decode_u64_key(primary_key)?)
            } else {
                None
            };
            let (sk, _, _) = build_secondary_index_key(
                self.layout_mode,
                &self.schema,
                &index.columns,
                row,
                row_id,
            )?;
            tree.insert(sk, ());
        }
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
    /// and optionally attaching a unique secondary index and/or foreign key atomically (leaving
    /// `self` untouched if index construction fails).
    pub fn add_column(
        &mut self,
        col: ColumnDef,
        default_val: Option<Value>,
        backfill: Value,
        unique_index: Option<IndexDef>,
        foreign_key: Option<ForeignKeyDef>,
    ) -> Result<(), StorageError> {
        let mut new_schema = self.schema.clone();
        new_schema.columns.push(col);
        new_schema.column_defaults.push(default_val);
        if let Some(fk) = foreign_key {
            new_schema.foreign_keys.push(fk);
        }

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
                let (sk, _, _) = build_secondary_index_key(
                    self.layout_mode,
                    &new_schema,
                    &idx.columns,
                    &scratch_row,
                    row_id,
                )?;
                tree.insert(sk, ());
            }
            Some((idx, tree))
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
            Keep {
                old_pos: usize,
                def: IndexDef,
            },
            Rebuilt {
                def: IndexDef,
                tree: BTreeMap<Vec<u8>, ()>,
            },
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
            let contained = idx.columns.contains(&col_idx);
            if !contained {
                for c in &mut idx.columns {
                    if *c > col_idx {
                        *c -= 1;
                    }
                }
                plans.push(IndexPlan::Keep { old_pos, def: idx });
            } else {
                idx.columns.retain(|&c| c != col_idx);
                for c in &mut idx.columns {
                    if *c > col_idx {
                        *c -= 1;
                    }
                }
                if !idx.columns.is_empty() {
                    let mut tree = BTreeMap::new();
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
                        let (sk, _, _) = build_secondary_index_key(
                            self.layout_mode,
                            &new_schema,
                            &idx.columns,
                            &scratch_row,
                            row_id,
                        )?;
                        tree.insert(sk, ());
                    }
                    plans.push(IndexPlan::Rebuilt { def: idx, tree });
                }
            }
        }

        // Infallible commit phase: remove column in place and install kept/rebuilt index trees.
        for row in self.rows.values_mut() {
            row.remove(col_idx);
        }
        let mut old_trees: Vec<Option<BTreeMap<Vec<u8>, ()>>> =
            self.secondary_indexes.drain(..).map(Some).collect();
        let mut new_trees: Vec<BTreeMap<Vec<u8>, ()>> = Vec::with_capacity(plans.len());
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
            for k in tree.keys() {
                total += 32 + k.capacity();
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
                views: BTreeMap::new(),
                next_table_id: 1,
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

    pub fn in_memory_tables_and_views_mut(&mut self) -> Option<InMemoryTablesAndViewsMut<'_>> {
        match &mut self.inner {
            CatalogInner::InMemory { tables, views, .. } => Some((tables, views)),
            CatalogInner::Persistent(_) => None,
        }
    }

    pub fn has_view(&self, name: &str) -> bool {
        match &self.inner {
            CatalogInner::InMemory { views, .. } => {
                views.keys().any(|k| k.eq_ignore_ascii_case(name))
            }
            CatalogInner::Persistent(store) => store.get_view(name).is_some(),
        }
    }

    pub fn get_view(&self, name: &str) -> Option<&ViewDef> {
        match &self.inner {
            CatalogInner::InMemory { views, .. } => views.get(name).or_else(|| {
                views
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v)
            }),
            CatalogInner::Persistent(store) => store.get_view(name),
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
        match &mut self.inner {
            CatalogInner::InMemory { views, .. } => {
                if let Some(existing_key) = views
                    .keys()
                    .find(|k| k.eq_ignore_ascii_case(&view.name))
                    .cloned()
                {
                    views.remove(&existing_key);
                }
                views.insert(view.name.clone(), view);
                Ok(())
            }
            CatalogInner::Persistent(store) => {
                let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                store
                    .create_or_replace_view_in_tx(&mut overlay, view)
                    .map_err(SqlError::from)?;
                store.commit_overlay_owned(overlay).map_err(SqlError::from)
            }
        }
    }

    pub fn drop_view(&mut self, name: &str) -> Result<(), SqlError> {
        match &mut self.inner {
            CatalogInner::InMemory { views, .. } => {
                if let Some(existing_key) =
                    views.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned()
                {
                    views.remove(&existing_key);
                }
                Ok(())
            }
            CatalogInner::Persistent(store) => {
                let mut overlay = store.begin_overlay().map_err(SqlError::from)?;
                store
                    .drop_view_in_tx(&mut overlay, name)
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
            CatalogInner::InMemory { tables, views, .. } => {
                tables.clear();
                views.clear();
            }
            CatalogInner::Persistent(store) => {
                let _ = store.clear_all_tables();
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
                        } => {
                            heap_inserts.push(row.clone());
                        }
                        RowMutation::Upsert {
                            row,
                            is_synthetic_heap: false,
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
/// Obeys the strict Stage 6 global lock hierarchy:
/// `L0 (schema_lock) -> L1 (lock_mgr) -> L1.5 (checkpoint_gate) -> L2 (inner) -> L2.5 (mvcc) / L3 (wal::state) -> L4 (wal::io standalone)`.
#[derive(Debug, Clone)]
pub struct SharedCatalog {
    inner: Arc<Mutex<Catalog>>,
    schema_lock: Arc<SchemaLock>,
    checkpoint_gate: Arc<SchemaLock>,
    write_gate: Arc<WriteGate>,
    lock_mgr: Arc<RowLockManager>,
    mvcc: Arc<MvccVersionStore>,
    wal: Option<Arc<WalCoordinator>>,
    schema_version: Arc<AtomicU64>,
    auto_inc: Arc<Mutex<HashMap<u32, u64>>>,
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
            schema_lock: Arc::new(SchemaLock::new()),
            checkpoint_gate: Arc::new(SchemaLock::new()),
            write_gate,
            lock_mgr: Arc::new(RowLockManager::new()),
            mvcc: Arc::new(MvccVersionStore::new()),
            wal,
            schema_version: Arc::new(AtomicU64::new(1)),
            auto_inc: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Atomically reserves `count` consecutive `AUTO_INCREMENT` IDs for `table_id`, ensuring the
    /// allocated range starts at least at `floor.max(1)`. Returns the first reserved ID.
    pub fn reserve_auto_inc(&self, table_id: u32, floor: u64, count: u64) -> u64 {
        let mut map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(table_id).or_insert(1);
        let start = (*entry).max(floor.max(1));
        *entry = start.saturating_add(count);
        start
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
        let start = (*entry).max(floor.max(1));
        if count == 0 {
            return Some(start);
        }
        let end = start.checked_add(count - 1)?;
        if end > max_allowed {
            return None;
        }
        *entry = end.saturating_add(1);
        Some(start)
    }

    /// Returns the currently tracked in-memory `AUTO_INCREMENT` high-water mark for `table_id`
    /// (`>= 1`), including IDs reserved by rolled-back transactions.
    pub fn current_auto_inc(&self, table_id: u32) -> u64 {
        let map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get(&table_id).copied().unwrap_or(1)
    }

    /// Advances the tracked `AUTO_INCREMENT` high-water mark for `table_id` past `val`.
    pub fn observe_auto_inc(&self, table_id: u32, val: u64) {
        let mut map = self
            .auto_inc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = map.entry(table_id).or_insert(1);
        *entry = (*entry).max(val.saturating_add(1));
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

    pub fn lock(&self) -> MutexGuard<'_, Catalog> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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

    pub fn wal_coordinator(&self) -> Option<&Arc<WalCoordinator>> {
        self.wal.as_ref()
    }

    pub fn wal_metrics(&self) -> Option<WalMetrics> {
        self.wal.as_ref().map(|w| w.metrics())
    }

    pub fn lock_metrics(&self) -> LockManagerMetrics {
        self.lock_mgr.metrics()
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

    /// Completes a staged commit through `WalCoordinator` WITHOUT holding `SharedCatalog::lock()`,
    /// `CheckpointGate`, or row locks during `wal.sync_data()`, atomically advancing
    /// `MvccVersionStore::visible_seq` (or unwinding staged undo on `AbortDiskFull`/`Halt`) under
    /// `L2 -> L2.5`. Returns `Ok(needs_checkpoint)` so callers can drop `L0` before checkpointing.
    pub fn commit_staged_ticket_no_checkpoint(
        &self,
        ticket: StagedCommitTicket,
    ) -> Result<bool, StorageError> {
        let wal = Arc::clone(&ticket.wal);
        let res = wal.wait_or_lead(ticket, |action| {
            let mut cat = self.lock();
            let store = cat
                .persistent_store_mut()
                .expect("staged ticket implies persistent catalog");
            match action {
                WalPublishAction::Publish { commit_lsns } => {
                    let dirty = store.apply_wal_action(WalPublishAction::Publish {
                        commit_lsns: commit_lsns.clone(),
                    })?;
                    self.mvcc.publish_synced_lsns(&commit_lsns);
                    Ok(dirty)
                }
                WalPublishAction::AbortDiskFull { ticket_ids, reason } => {
                    let r = store
                        .apply_wal_action(WalPublishAction::AbortDiskFull { ticket_ids, reason })?;
                    self.mvcc.rollback_all_staged();
                    Ok(r)
                }
                WalPublishAction::Halt { ticket_ids, reason } => {
                    let r =
                        store.apply_wal_action(WalPublishAction::Halt { ticket_ids, reason })?;
                    self.mvcc.rollback_all_staged();
                    Ok(r)
                }
            }
        })?;
        Ok(res.needs_checkpoint)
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
        let Some(wal) = self.wal.as_ref() else {
            return Ok(());
        };
        let Some(_cp_guard) = wal.try_begin_checkpoint() else {
            return Ok(());
        };
        self.run_checkpoint_inner(wal)
    }

    /// Runs a synchronized 2-sync checkpoint (`rustsql.db` flush + sync -> WAL `Checkpoint` +
    /// recycle) obeying the strict global lock order `L1.5 (CheckpointGate) -> L2 (Catalog) -> L3 -> L4`.
    pub fn checkpoint(&self) -> Result<(), StorageError> {
        let Some(wal) = self.wal.as_ref() else {
            return Ok(());
        };
        let _cp_guard = wal.try_begin_checkpoint();
        self.run_checkpoint_inner(wal)
    }

    fn run_checkpoint_inner(&self, wal: &Arc<WalCoordinator>) -> Result<(), StorageError> {
        let _cp_write = self.checkpoint_gate.write();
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

    pub fn estimated_memory_bytes(&self) -> usize {
        self.lock().estimated_memory_bytes()
    }
}
