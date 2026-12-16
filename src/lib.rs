#![forbid(unsafe_code)]

pub mod ast;
pub mod catalog;
pub mod error;
pub mod lexer;
pub mod parser;
pub mod session;
pub mod types;

pub use catalog::{Catalog, ColumnDef, Table, TableSchema};
pub use error::{ErrorCategory, Span, SqlError};
pub use lexer::split_statements;
pub use parser::parse_statement;
pub use session::{Session, SessionConfig};
pub use types::{
    ColumnMeta, ColumnType, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_VAR_STRING,
    QueryOutput, Value,
};
