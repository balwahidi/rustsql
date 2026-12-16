use std::collections::BTreeMap;

use crate::error::SqlError;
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

/// In-memory catalog owned by a `Session`.
#[derive(Debug, Default, Clone)]
pub struct Catalog {
    tables: BTreeMap<String, Table>,
}

impl Catalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&mut self) {
        self.tables.clear();
    }

    pub fn table_count(&self) -> usize {
        self.tables.len()
    }

    pub fn table_names(&self) -> impl Iterator<Item = &str> {
        self.tables.keys().map(String::as_str)
    }

    pub fn create_table(&mut self, schema: TableSchema) -> Result<(), SqlError> {
        if self.tables.contains_key(&schema.name) {
            return Err(SqlError::duplicate_table(&schema.name, None));
        }
        let name = schema.name.clone();
        self.tables.insert(name, Table::new(schema));
        Ok(())
    }

    pub fn get_table(&self, name: &str) -> Result<&Table, SqlError> {
        self.tables
            .get(name)
            .ok_or_else(|| SqlError::unknown_table(name, None))
    }

    pub fn get_table_mut(&mut self, name: &str) -> Result<&mut Table, SqlError> {
        self.tables
            .get_mut(name)
            .ok_or_else(|| SqlError::unknown_table(name, None))
    }

    pub fn estimated_memory_bytes(&self) -> usize {
        self.tables
            .values()
            .map(Table::estimated_memory_bytes)
            .sum()
    }
}
