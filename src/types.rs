use std::fmt;

/// MySQL classic protocol field type codes verified against MySQL 8.4.9 in Wave A E01.
pub const MYSQL_TYPE_LONG: u8 = 3;
pub const MYSQL_TYPE_LONGLONG: u8 = 8;
pub const MYSQL_TYPE_VAR_STRING: u8 = 253;

/// Supported column and result expression data types in Stage 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    BigInt,
    Int,
    Varchar(u32),
}

impl ColumnType {
    /// Returns the MySQL 8.4 wire protocol field type code.
    pub const fn mysql_type(self) -> u8 {
        match self {
            Self::BigInt => MYSQL_TYPE_LONGLONG,
            Self::Int => MYSQL_TYPE_LONG,
            Self::Varchar(_) => MYSQL_TYPE_VAR_STRING,
        }
    }
}

/// Column metadata returned alongside row sets (preserved even on empty results).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnMeta {
    pub name: String,
    pub table: String,
    pub col_type: ColumnType,
    pub mysql_type: u8,
    pub not_null: bool,
    pub primary_key: bool,
}

impl ColumnMeta {
    pub fn new(
        name: impl Into<String>,
        table: impl Into<String>,
        col_type: ColumnType,
        not_null: bool,
        primary_key: bool,
    ) -> Self {
        Self {
            name: name.into(),
            table: table.into(),
            col_type,
            mysql_type: col_type.mysql_type(),
            not_null,
            primary_key,
        }
    }
}

/// Strongly typed runtime cell value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    Null,
    Int(i32),
    BigInt(i64),
    Text(String),
}

impl Value {
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(i64::from(v)),
            Self::BigInt(v) => Some(v),
            Self::Null | Self::Text(_) => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        match *self {
            Self::Int(v) => Some(v),
            Self::BigInt(v) => i32::try_from(v).ok(),
            Self::Null | Self::Text(_) => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            Self::Null | Self::Int(_) | Self::BigInt(_) => None,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::Int(v) => write!(f, "{v}"),
            Self::BigInt(v) => write!(f, "{v}"),
            Self::Text(s) => f.write_str(s),
        }
    }
}

/// Typed output of executing one SQL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryOutput {
    /// Result set from `SELECT` (column metadata is preserved even when `rows` is empty).
    Rows {
        columns: Vec<ColumnMeta>,
        rows: Vec<Vec<Value>>,
    },
    /// Status counts from DDL/DML statements.
    ///
    /// `affected_rows` equals `matched_rows` when `SessionConfig::found_rows` is true
    /// (matching `mysql2`'s `CLIENT_FOUND_ROWS`) and `changed_rows` when false
    /// (matching the MySQL CLI default).
    Exec {
        matched_rows: u64,
        changed_rows: u64,
        affected_rows: u64,
    },
}
