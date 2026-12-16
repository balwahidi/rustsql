use std::fmt;

/// Source byte offset and 1-based line/column span for a token or diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub column: usize,
}

impl Span {
    pub const fn new(start: usize, end: usize, line: usize, column: usize) -> Self {
        Self {
            start,
            end,
            line,
            column,
        }
    }
}

/// High-level semantic category for structured SQL errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCategory {
    Syntax,
    Constraint,
    RangeOverflow,
    UnknownColumn,
    UnknownTable,
    DuplicateTable,
    DuplicateColumn,
    TypeError,
    Unsupported,
    LimitExceeded,
}

/// Structured SQL error carrying MySQL-compatible `errno` and `SQLSTATE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlError {
    pub category: ErrorCategory,
    pub errno: u16,
    pub sqlstate: &'static str,
    pub message: String,
    pub span: Option<Span>,
}

impl SqlError {
    pub fn new(
        category: ErrorCategory,
        errno: u16,
        sqlstate: &'static str,
        message: impl Into<String>,
        span: Option<Span>,
    ) -> Self {
        Self {
            category,
            errno,
            sqlstate,
            message: message.into(),
            span,
        }
    }

    pub fn syntax(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::Syntax, 1064, "42000", message, span)
    }

    pub fn limit_exceeded(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::LimitExceeded, 1064, "42000", message, span)
    }

    pub fn unsupported(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::Unsupported, 1235, "42000", message, span)
    }

    pub fn unbound_placeholder(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1210,
            "HY000",
            "Unbound parameter placeholder '?'",
            span,
        )
    }

    pub fn duplicate_primary_key(table: &str, key_display: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1062,
            "23000",
            format!("Duplicate entry '{key_display}' for key '{table}.PRIMARY'"),
            None,
        )
    }

    pub fn out_of_range(column: &str, row_num: usize) -> Self {
        Self::new(
            ErrorCategory::RangeOverflow,
            1264,
            "22003",
            format!("Out of range value for column '{column}' at row {row_num}"),
            None,
        )
    }

    pub fn scalar_out_of_range(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::RangeOverflow, 1264, "22003", message, span)
    }

    pub fn data_too_long(column: &str, row_num: usize) -> Self {
        Self::new(
            ErrorCategory::RangeOverflow,
            1406,
            "22001",
            format!("Data too long for column '{column}' at row {row_num}"),
            None,
        )
    }

    pub fn unknown_column(column: &str, context: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownColumn,
            1054,
            "42S22",
            format!("Unknown column '{column}' in '{context}'"),
            span,
        )
    }

    pub fn unknown_table(table: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownTable,
            1146,
            "42S02",
            format!("Table '{table}' doesn't exist"),
            span,
        )
    }

    pub fn duplicate_table(table: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::DuplicateTable,
            1050,
            "42S01",
            format!("Table '{table}' already exists"),
            span,
        )
    }

    pub fn duplicate_column(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::DuplicateColumn,
            1060,
            "42S21",
            format!("Duplicate column name '{column}'"),
            span,
        )
    }

    pub fn duplicate_insert_column(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::DuplicateColumn,
            1110,
            "42000",
            format!("Column '{column}' specified twice"),
            span,
        )
    }

    pub fn column_count_mismatch(row_num: usize) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1136,
            "21S01",
            format!("Column count doesn't match value count at row {row_num}"),
            None,
        )
    }

    pub fn missing_required_field(column: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1364,
            "HY000",
            format!("Field '{column}' doesn't have a default value"),
            None,
        )
    }

    pub fn multiple_primary_keys(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1068,
            "42000",
            "Multiple primary key defined",
            span,
        )
    }

    pub fn type_error(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::TypeError, 1366, "HY000", message, span)
    }
}

impl fmt::Display for SqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ERROR {} ({}): {}",
            self.errno, self.sqlstate, self.message
        )
    }
}

impl std::error::Error for SqlError {}
