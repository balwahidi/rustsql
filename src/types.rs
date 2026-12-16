use std::cmp::Ordering;
use std::fmt;

/// MySQL classic protocol field type codes verified against MySQL 8.4.9 in Wave A E01.
pub const MYSQL_TYPE_LONG: u8 = 3;
pub const MYSQL_TYPE_DOUBLE: u8 = 5;
pub const MYSQL_TYPE_LONGLONG: u8 = 8;
pub const MYSQL_TYPE_VAR_STRING: u8 = 253;

/// Supported column and result expression data types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    BigInt,
    Int,
    Double,
    Varchar(u32),
}

impl ColumnType {
    /// Returns the MySQL 8.4 wire protocol field type code.
    pub const fn mysql_type(self) -> u8 {
        match self {
            Self::BigInt => MYSQL_TYPE_LONGLONG,
            Self::Int => MYSQL_TYPE_LONG,
            Self::Double => MYSQL_TYPE_DOUBLE,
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

#[inline]
pub fn normalize_f64(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

/// Strongly typed runtime cell value.
#[derive(Debug, Clone)]
pub enum Value {
    Null,
    Int(i32),
    BigInt(i64),
    Float(f64),
    Text(String),
}

impl PartialEq for Value {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::BigInt(a), Self::BigInt(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => {
                let na = normalize_f64(*a);
                let nb = normalize_f64(*b);
                if na.is_nan() && nb.is_nan() {
                    true
                } else {
                    na.to_bits() == nb.to_bits()
                }
            }
            (Self::Text(a), Self::Text(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for Value {}

impl PartialOrd for Value {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Value {
    fn cmp(&self, other: &Self) -> Ordering {
        fn rank(v: &Value) -> u8 {
            match v {
                Value::Null => 0,
                Value::Int(_) => 1,
                Value::BigInt(_) => 2,
                Value::Float(_) => 3,
                Value::Text(_) => 4,
            }
        }
        match (self, other) {
            (Self::Null, Self::Null) => Ordering::Equal,
            (Self::Int(a), Self::Int(b)) => a.cmp(b),
            (Self::BigInt(a), Self::BigInt(b)) => a.cmp(b),
            (Self::Float(a), Self::Float(b)) => normalize_f64(*a).total_cmp(&normalize_f64(*b)),
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
            _ => rank(self).cmp(&rank(other)),
        }
    }
}

/// Compares two SQL `Value`s with MySQL `ORDER BY` semantics:
/// - `NULL` equals `NULL` and sorts before all non-NULL values (`ASC` = first, `DESC` = last).
/// - Numeric values (`Int`, `BigInt`, `Float`) compare numerically across variants.
/// - Text values compare lexicographically (UTF-8 / `utf8mb4_bin`).
pub fn sql_cmp_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Int(x), Value::BigInt(y)) => i64::from(*x).cmp(y),
        (Value::BigInt(x), Value::Int(y)) => x.cmp(&i64::from(*y)),
        (Value::BigInt(x), Value::BigInt(y)) => x.cmp(y),
        (Value::Float(x), Value::Float(y)) => normalize_f64(*x).total_cmp(&normalize_f64(*y)),
        (Value::Int(x), Value::Float(y)) => {
            normalize_f64(f64::from(*x)).total_cmp(&normalize_f64(*y))
        }
        (Value::Float(x), Value::Int(y)) => {
            normalize_f64(*x).total_cmp(&normalize_f64(f64::from(*y)))
        }
        (Value::BigInt(x), Value::Float(y)) => compare_i64_f64(*x, *y),
        (Value::Float(x), Value::BigInt(y)) => compare_i64_f64(*y, *x).reverse(),
        (Value::Text(x), Value::Text(y)) => x.cmp(y),
        _ => a.cmp(b),
    }
}

/// Exact comparison between a signed `i64` and an `f64` without precision loss near `i64::MAX`.
fn compare_i64_f64(i: i64, f: f64) -> Ordering {
    if f.is_nan() {
        return Ordering::Less;
    }
    // 2^63 as f64 is exact (`9223372036854775808.0`), strictly greater than i64::MAX.
    const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
    if f >= TWO_POW_63 {
        return Ordering::Less;
    }
    if f < -TWO_POW_63 {
        return Ordering::Greater;
    }
    let trunc = f.trunc();
    let fi = trunc as i64;
    match i.cmp(&fi) {
        Ordering::Less => Ordering::Less,
        Ordering::Greater => Ordering::Greater,
        Ordering::Equal => {
            let frac = f - trunc;
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
    }
}

/// SQL 3-valued logic truth value (`TRUE`, `FALSE`, `UNKNOWN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriBool {
    True,
    False,
    Unknown,
}

impl TriBool {
    pub const fn from_bool(b: bool) -> Self {
        if b { Self::True } else { Self::False }
    }

    pub const fn is_true(self) -> bool {
        matches!(self, Self::True)
    }

    pub const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    pub const fn and(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    pub const fn or(self, rhs: Self) -> Self {
        match (self, rhs) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

impl Value {
    pub fn float(v: f64) -> Self {
        Self::Float(normalize_f64(v))
    }

    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(i64::from(v)),
            Self::BigInt(v) => Some(v),
            Self::Null | Self::Float(_) | Self::Text(_) => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        match *self {
            Self::Int(v) => Some(v),
            Self::BigInt(v) => i32::try_from(v).ok(),
            Self::Null | Self::Float(_) | Self::Text(_) => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Int(v) => Some(f64::from(v)),
            Self::BigInt(v) => Some(v as f64),
            Self::Float(v) => Some(v),
            Self::Null | Self::Text(_) => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            Self::Null | Self::Int(_) | Self::BigInt(_) | Self::Float(_) => None,
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL"),
            Self::Int(v) => write!(f, "{v}"),
            Self::BigInt(v) => write!(f, "{v}"),
            Self::Float(v) => write!(f, "{}", normalize_f64(*v)),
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
