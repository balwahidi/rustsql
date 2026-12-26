mod keys;

use std::borrow::Cow;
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
    UnknownDatabase,
    DuplicateDatabase,
    DuplicateTable,
    DuplicateColumn,
    TypeError,
    InvalidSetting,
    Auth,
    Protocol,
    Unsupported,
    LimitExceeded,
    Storage,
    Deadlock,
    LockTimeout,
    // Stage 7:
    QueryInterrupted,
}

/// Structured SQL error carrying MySQL-compatible `errno` and `SQLSTATE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlError {
    pub category: ErrorCategory,
    pub errno: u16,
    pub sqlstate: Cow<'static, str>,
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
            sqlstate: Cow::Borrowed(sqlstate),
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

    /// MySQL `ER_STACK_OVERRUN_NEED_MORE`: the statement nests deeper than a thread stack allows.
    pub fn stack_overrun(limit: usize, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::LimitExceeded,
            1436,
            "HY000",
            format!("Thread stack overrun: statement nests deeper than {limit} levels"),
            span,
        )
    }

    /// MySQL `ER_TOO_MANY_TABLES`.
    pub fn too_many_tables(limit: usize, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::LimitExceeded,
            1116,
            "HY000",
            format!("Too many tables; MySQL can only use {limit} tables in a join"),
            span,
        )
    }

    /// MySQL `ER_TOO_HIGH_LEVEL_OF_NESTING_FOR_SELECT`.
    pub fn select_nesting(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::LimitExceeded,
            1473,
            "HY000",
            "Too high level of nesting for select",
            span,
        )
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

    pub fn invalid_limit_arg(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1210,
            "HY000",
            "Incorrect arguments to mysqld_stmt_execute",
            span,
        )
    }

    pub fn negative_limit(span: Span) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1690,
            "22003",
            "signed integer value is out of range in 'mysqld_stmt_execute'",
            Some(span),
        )
    }

    pub fn duplicate_primary_key(table: &str, key_display: &str) -> Self {
        Self::duplicate_key(table, "PRIMARY", key_display)
    }

    pub fn duplicate_key(table: &str, key_name: &str, key_display: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1062,
            "23000",
            format!("Duplicate entry '{key_display}' for key '{table}.{key_name}'"),
            None,
        )
    }

    pub fn cannot_be_null(column: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1048,
            "23000",
            format!("Column '{column}' cannot be null"),
            None,
        )
    }

    pub fn duplicate_key_name(index_name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1061,
            "42000",
            format!("Duplicate key name '{index_name}'"),
            span,
        )
    }

    pub fn unknown_index(index_name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1091,
            "42000",
            format!("Can't DROP '{index_name}'; check that column/key exists"),
            span,
        )
    }

    /// `ORDER BY SUM(a)` in a query that is not aggregated otherwise.
    #[must_use]
    pub fn aggregate_in_order(position: usize, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            3029,
            "HY000",
            format!(
                "Expression #{position} of ORDER BY contains aggregate function and applies to the \
                 result of a non-aggregated query"
            ),
            span,
        )
    }

    /// `HAVING` with the alias of an item that has a window function.
    #[must_use]
    pub fn alias_of_window(alias: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            3594,
            "HY000",
            format!(
                "You cannot use the alias '{alias}' of an expression containing a window function in \
                 this context.'"
            ),
            span,
        )
    }

    #[must_use]
    pub fn cannot_group_on(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1056,
            "42000",
            format!("Can't group on '{name}'"),
            span,
        )
    }

    #[must_use]
    pub fn positional_window_order(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            3592,
            "HY000",
            "Window '<unnamed window>': ORDER BY or PARTITION BY uses legacy position indication which is not supported, use expression.",
            span,
        )
    }

    pub fn ambiguous_column(column: &str, context: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownColumn,
            1052,
            "23000",
            format!("Column '{column}' in {context} is ambiguous"),
            span,
        )
    }

    /// A command that is not allowed under `LOCK TABLES`.
    pub fn lock_or_active_transaction() -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1192,
            "HY000",
            "Can't execute the given command because you have active locked tables or an active \
             transaction",
            None,
        )
    }

    pub fn non_unique_table_alias(alias: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::DuplicateTable,
            1066,
            "42000",
            format!("Not unique table/alias: '{alias}'"),
            span,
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

    pub fn illegal_double(literal: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::RangeOverflow,
            1367,
            "22007",
            format!("Illegal double '{literal}' value found during parsing"),
            span,
        )
    }

    pub fn unsigned_out_of_range(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::RangeOverflow, 1690, "22003", message, span)
    }

    pub fn auto_inc_read_failed(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1467,
            "HY000",
            "Failed to read auto-increment value from storage engine",
            span,
        )
    }

    /// An upsert gave a row a value that is reserved for another new row.
    pub fn auto_inc_conflict() -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1869,
            "HY000",
            "Auto-increment value in UPDATE conflicts with internally generated values",
            None,
        )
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

    /// The table of a statement, which MySQL names together with its database.
    pub fn unknown_table_in(db: &str, table: &str, span: Option<Span>) -> Self {
        Self::unknown_table(&format!("{db}.{table}"), span)
    }

    pub fn unknown_table_drop(table: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownTable,
            1051,
            "42S02",
            format!("Unknown table '{table}'"),
            span,
        )
    }

    pub fn cannot_drop_fk_parent(table: &str, constraint: &str, child_table: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3730,
            "HY000",
            format!(
                "Cannot drop table '{table}' referenced by a foreign key constraint '{constraint}' on table '{child_table}'."
            ),
            None,
        )
    }

    pub fn cannot_truncate_fk_parent(table: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1701,
            "42000",
            format!("Cannot truncate a table referenced in a foreign key constraint (`{table}`)"),
            None,
        )
    }

    pub fn union_column_count_mismatch(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1222,
            "21000",
            "The used SELECT statements have a different number of columns",
            span,
        )
    }

    pub fn cte_column_count_mismatch(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1353,
            "HY000",
            "In definition of view, derived table or common table expression, SELECT list and column names list have different column counts",
            span,
        )
    }

    pub fn savepoint_does_not_exist(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1305,
            "42000",
            format!("SAVEPOINT {name} does not exist"),
            span,
        )
    }

    pub fn window_not_allowed(context: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            3593,
            "HY000",
            format!("You cannot use the window function in this context ('{context}')"),
            span,
        )
    }

    pub fn window_frame_error(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::Syntax, 3586, "HY000", message, span)
    }

    pub fn window_range_order_type_error(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::TypeError, 3587, "HY000", message, span)
    }

    pub fn window_range_temporal_type_error(
        message: impl Into<String>,
        span: Option<Span>,
    ) -> Self {
        Self::new(ErrorCategory::TypeError, 3588, "HY000", message, span)
    }

    pub fn window_range_numeric_type_error(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::TypeError, 3589, "HY000", message, span)
    }

    pub fn view_check_option_not_updatable(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1368,
            "HY000",
            format!("CHECK OPTION on non-updatable view '{name}'"),
            span,
        )
    }

    pub fn view_check_option_failed(db: &str, name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1369,
            "HY000",
            format!("CHECK OPTION failed '{db}.{name}'"),
            span,
        )
    }

    pub fn view_column_not_updatable(col: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1348,
            "HY000",
            format!("Column '{col}' is not updatable"),
            span,
        )
    }

    pub fn view_not_insertable(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1471,
            "HY000",
            format!("The target table {name} of the INSERT is not insertable-into"),
            span,
        )
    }

    /// `REPLACE` through a view whose `WHERE` does not let a row through that is in the way.
    pub fn replaces_hidden_row() -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3059,
            "HY000",
            "REPLACE cannot be executed as it requires deleting rows that are not in the view",
            None,
        )
    }

    pub fn view_field_no_default(db: &str, name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1423,
            "HY000",
            format!("Field of view '{db}.{name}' underlying table doesn't have a default value"),
            span,
        )
    }

    pub fn derived_table_must_have_alias(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1248,
            "42000",
            "Every derived table must have its own alias",
            span,
        )
    }

    pub fn subquery_operand_columns(expected: usize, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1241,
            "21000",
            format!("Operand should contain {expected} column(s)"),
            span,
        )
    }

    pub fn subquery_more_than_one_row(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1242,
            "21000",
            "Subquery returns more than 1 row",
            span,
        )
    }

    pub fn invalid_cast_value(target: &str, val: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1292,
            "22007",
            format!("Truncated incorrect {target} value: '{val}'"),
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

    /// `SELECT ... INTO` with another number of variables than columns.
    pub fn subquery_column_count(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1222,
            "21000",
            "The used SELECT statements have a different number of columns",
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

    pub fn access_denied(user: &str, using_password: bool) -> Self {
        Self::access_denied_for_host(user, "127.0.0.1", using_password)
    }

    pub fn access_denied_for_host(user: &str, host: &str, using_password: bool) -> Self {
        let pw_flag = if using_password { "YES" } else { "NO" };
        Self::new(
            ErrorCategory::Auth,
            1045,
            "28000",
            format!("Access denied for user '{user}'@'{host}' (using password: {pw_flag})"),
            None,
        )
    }

    pub fn secure_transport_required() -> Self {
        Self::new(
            ErrorCategory::Auth,
            3159,
            "HY000",
            "Connections using insecure transport are prohibited while --require_secure_transport=ON.",
            None,
        )
    }

    pub fn option_prevents_statement(option: &str) -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1290,
            "HY000",
            format!(
                "The RustSQL server is running with the {option} option so it cannot execute this statement"
            ),
            None,
        )
    }

    pub fn unknown_database(db: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownDatabase,
            1049,
            "42000",
            format!("Unknown database '{db}'"),
            span,
        )
    }

    pub fn database_exists(db: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::DuplicateDatabase,
            1007,
            "HY000",
            format!("Can't create database '{db}'; database exists"),
            span,
        )
    }

    pub fn cant_drop_database(db: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownDatabase,
            1008,
            "HY000",
            format!("Can't drop database '{db}'; database doesn't exist"),
            span,
        )
    }

    pub fn no_database_selected(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownDatabase,
            1046,
            "3D000",
            "No database selected",
            span,
        )
    }

    pub fn db_access_denied(user: &str, host: &str, db: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1044,
            "42000",
            format!("Access denied for user '{user}'@'{host}' to database '{db}'"),
            span,
        )
    }

    pub fn wrong_db_name(db: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1102,
            "42000",
            format!("Incorrect database name '{db}'"),
            span,
        )
    }

    pub fn division_by_zero() -> Self {
        Self::new(
            ErrorCategory::RangeOverflow,
            1365,
            "22012",
            "Division by 0",
            None,
        )
    }

    pub fn unknown_system_variable(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1193,
            "HY000",
            format!("Unknown system variable '{name}'"),
            span,
        )
    }

    /// MySQL 8.4 `1227 / 42000` — SET GLOBAL without the SUPER privilege.
    pub fn super_privilege_required(span: Option<Span>) -> Self {
        Self::privilege_required("SUPER", span)
    }

    /// `SET GLOBAL` and `SET PERSIST`
    pub fn system_variables_admin_required(span: Option<Span>) -> Self {
        Self::privilege_required("SUPER or SYSTEM_VARIABLES_ADMIN", span)
    }

    pub fn privilege_required(privileges: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1227,
            "42000",
            format!(
                "Access denied; you need (at least one of) the {privileges} privilege(s) for this operation"
            ),
            span,
        )
    }

    pub fn plugin_not_loaded(plugin: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1524,
            "HY000",
            format!("Plugin '{plugin}' is not loaded"),
            span,
        )
    }

    pub fn wrong_value(kind: &str, value: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1525,
            "HY000",
            format!("Incorrect {kind} value: '{value}'"),
            span,
        )
    }

    /// `EXPLAIN` or `SHOW` of a view whose definition or tables the account may not see.
    pub fn view_not_explainable() -> Self {
        Self::new(
            ErrorCategory::Auth,
            1345,
            "HY000",
            "EXPLAIN/SHOW can not be issued; lacking privileges for underlying table",
            None,
        )
    }

    pub fn must_change_password() -> Self {
        Self::new(
            ErrorCategory::Auth,
            1820,
            "HY000",
            "You must reset your password using ALTER USER statement before executing this statement.",
            None,
        )
    }

    /// MySQL 8.4 `1227 / 42000` — replication status inspection without `REPLICATION CLIENT` or `SUPER`.
    pub fn replication_client_privilege_required(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1227,
            "42000",
            "Access denied; you need (at least one of) the SUPER, REPLICATION CLIENT privilege(s) for this operation",
            span,
        )
    }

    /// MySQL 8.4 `1232 / 42000` — incorrect argument type for a variable.
    pub fn incorrect_value_type(var: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1232,
            "42000",
            format!("Incorrect argument type to variable '{var}'"),
            span,
        )
    }

    /// MySQL 8.4 `1229 / HY000` — `SET SESSION` of a variable that only has a global value.
    pub fn variable_is_global(var: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1229,
            "HY000",
            format!("Variable '{var}' is a GLOBAL variable and should be set with SET GLOBAL"),
            span,
        )
    }

    /// MySQL 8.4 `1238 / HY000` — assigning to a read-only variable.
    pub fn variable_is_readonly(var: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1238,
            "HY000",
            format!("Variable '{var}' is a read only variable"),
            span,
        )
    }

    /// MySQL 8.4 `1228 / HY000` — SET GLOBAL on a session-only variable.
    pub fn variable_is_session_only(var: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1228,
            "HY000",
            format!("Variable '{var}' is a SESSION variable and can't be used with SET GLOBAL"),
            span,
        )
    }

    pub fn invalid_setting(var: &str, val: &str, detail: &str, span: Option<Span>) -> Self {
        let msg = if detail.is_empty() {
            format!("Variable '{var}' can't be set to the value of '{val}'")
        } else {
            format!("Variable '{var}' can't be set to the value of '{val}': {detail}")
        };
        Self::new(ErrorCategory::InvalidSetting, 1231, "42000", msg, span)
    }

    pub fn packet_too_large(max_bytes: usize) -> Self {
        Self::new(
            ErrorCategory::Protocol,
            1153,
            "08S01",
            format!("Got a packet bigger than 'max_allowed_packet' bytes ({max_bytes})"),
            None,
        )
    }

    pub fn packets_out_of_order() -> Self {
        Self::new(
            ErrorCategory::Protocol,
            1156,
            "08S01",
            "Got packets out of order",
            None,
        )
    }

    pub fn corrupted_compressed_packet() -> Self {
        Self::new(
            ErrorCategory::Protocol,
            1157,
            "08S01",
            "Couldn't uncompress communication packet",
            None,
        )
    }

    pub fn too_many_connections() -> Self {
        Self::new(
            ErrorCategory::Protocol,
            1040,
            "08004",
            "Too many connections",
            None,
        )
    }

    pub fn storage(message: impl Into<String>) -> Self {
        Self::new(ErrorCategory::Storage, 1030, "HY000", message, None)
    }

    pub fn deadlock() -> Self {
        Self::new(
            ErrorCategory::Deadlock,
            1213,
            "40001",
            "Deadlock found when trying to get lock; try restarting transaction",
            None,
        )
    }

    pub fn lock_wait_timeout() -> Self {
        Self::new(
            ErrorCategory::LockTimeout,
            1205,
            "HY000",
            "Lock wait timeout exceeded; try restarting transaction",
            None,
        )
    }

    /// A definition changed after a statement was planned. The session plans it again, so no client
    /// sees this error.
    pub(crate) fn outdated_plan() -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            Self::OUTDATED_PLAN,
            "HY000",
            "The definition of a table has changed",
            None,
        )
    }

    const OUTDATED_PLAN: u16 = 1615;

    pub(crate) fn is_outdated_plan(&self) -> bool {
        self.errno == Self::OUTDATED_PLAN
    }

    /// A consistent read cannot reach back before a DDL statement on the table.
    pub fn table_definition_changed() -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1412,
            "HY000",
            "Table definition has changed, please retry transaction",
            None,
        )
    }

    pub fn lock_table_full() -> Self {
        Self::new(
            ErrorCategory::LimitExceeded,
            1206,
            "HY000",
            "The total number of locks exceeds the lock table size",
            None,
        )
    }

    /// The history a transaction's snapshot needs was given up to make room for writers. MySQL
    /// reports `1412` when a consistent snapshot can no longer be read; the message says why.
    pub fn snapshot_expired() -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1412,
            "HY000",
            "Snapshot too old: undo memory is full, so this read view was discarded; please retry transaction",
            None,
        )
    }

    // Stage 7: privilege / prepared statement / cancellation / account errors.
    pub fn command_denied(command: &str, user: &str, target: &str) -> Self {
        Self::command_denied_for_host(command, user, "127.0.0.1", target)
    }

    pub fn command_denied_for_host(command: &str, user: &str, host: &str, target: &str) -> Self {
        let message = if target.is_empty() {
            format!("{command} command denied to user '{user}'@'{host}'")
        } else {
            format!("{command} command denied to user '{user}'@'{host}' for table '{target}'")
        };
        Self::new(ErrorCategory::Auth, 1142, "42000", message, None)
    }

    pub fn column_denied(command: &str, user: &str, host: &str, column: &str, table: &str) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1143,
            "42000",
            format!(
                "{command} command denied to user '{user}'@'{host}' for column '{column}' in table '{table}'"
            ),
            None,
        )
    }

    pub fn table_locked_read_only(table: &str) -> Self {
        Self::new(
            ErrorCategory::LockTimeout,
            1099,
            "HY000",
            format!("Table '{table}' was locked with a READ lock and can't be updated"),
            None,
        )
    }

    pub fn table_not_locked(table: &str) -> Self {
        Self::new(
            ErrorCategory::LockTimeout,
            1100,
            "HY000",
            format!("Table '{table}' was not locked with LOCK TABLES"),
            None,
        )
    }

    pub fn unknown_stmt_handler(stmt_id: u32) -> Self {
        Self::new(
            ErrorCategory::Protocol,
            1243,
            "HY000",
            format!("Unknown prepared statement handler ({stmt_id}) given to mysqld_stmt_execute"),
            None,
        )
    }

    pub fn prepared_statements_out_of_memory(max_bytes: usize) -> Self {
        Self::new(
            ErrorCategory::Storage,
            1037,
            "HY001",
            format!(
                "Out of memory for prepared statements: their text would exceed {max_bytes} bytes; close some"
            ),
            None,
        )
    }

    pub fn max_prepared_stmts_exceeded(limit: usize) -> Self {
        Self::new(
            ErrorCategory::LimitExceeded,
            1461,
            "42000",
            format!(
                "Can't create more than max_prepared_stmt_count statements (current value: {limit})"
            ),
            None,
        )
    }

    pub fn invalid_stmt_args(detail: impl Into<String>) -> Self {
        Self::new(ErrorCategory::Protocol, 1210, "HY000", detail, None)
    }

    pub fn unknown_thread_id(conn_id: u32) -> Self {
        Self::new(
            ErrorCategory::Protocol,
            1094,
            "HY000",
            format!("Unknown thread id: {conn_id}"),
            None,
        )
    }

    pub fn not_thread_owner(conn_id: u32) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1095,
            "HY000",
            format!("You are not owner of thread {conn_id}"),
            None,
        )
    }

    pub fn lock_nowait() -> Self {
        Self::new(
            ErrorCategory::LockTimeout,
            3572,
            "HY000",
            "Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.",
            None,
        )
    }

    pub fn cte_recursive_requires_union(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            3573,
            "HY000",
            format!("Recursive Common Table Expression '{name}' should contain a UNION"),
            span,
        )
    }

    pub fn cte_recursive_requires_nonrecursive_first(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            3574,
            "HY000",
            format!(
                "Recursive Common Table Expression '{name}' should have one or more non-recursive query blocks followed by one or more recursive ones"
            ),
            span,
        )
    }

    pub fn cte_recursive_forbids_aggregation(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            3575,
            "HY000",
            format!(
                "Recursive Common Table Expression '{name}' can contain neither aggregation nor window functions in recursive query block"
            ),
            span,
        )
    }

    pub fn cte_recursive_forbidden_join_order(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            3576,
            "HY000",
            format!(
                "In recursive query block of Recursive Common Table Expression '{name}', the recursive table must neither be in the right argument of a LEFT JOIN, nor be forced to be non-first with join order hints"
            ),
            span,
        )
    }

    pub fn cte_recursive_requires_single_reference(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            3577,
            "HY000",
            format!(
                "In recursive query block of Recursive Common Table Expression '{name}', the recursive table must be referenced only once, and not in any subquery"
            ),
            span,
        )
    }

    pub fn cte_max_recursion_depth_exceeded(iterations: usize, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::LimitExceeded,
            3636,
            "HY000",
            format!(
                "Recursive query aborted after {iterations} iterations. Try increasing @@cte_max_recursion_depth to a larger value."
            ),
            span,
        )
    }

    /// MySQL 8.4 answers 3687 from the 100th nested group on.
    pub fn regex_too_deep(limit: usize, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::LimitExceeded,
            3687,
            "HY000",
            format!(
                "Internal error in the regular expression library: groups nest deeper than {limit}"
            ),
            span,
        )
    }

    pub fn invalid_regex(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::Syntax, 3685, "HY000", message, span)
    }

    pub fn unknown_multi_delete_table(table: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownTable,
            1109,
            "42S02",
            format!("Unknown table '{table}' in MULTI DELETE"),
            span,
        )
    }

    pub fn target_table_not_updatable(table: &str, op: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1288,
            "HY000",
            format!("The target table {table} of the {op} is not updatable"),
            span,
        )
    }

    /// MySQL error 1144.
    pub fn illegal_grant(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1144,
            "42000",
            "Illegal GRANT/REVOKE command; please consult the manual to see which privileges can be used",
            span,
        )
    }

    pub fn incorrect_usage(lhs: &str, rhs: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1221,
            "HY000",
            format!("Incorrect usage of {lhs} and {rhs}"),
            span,
        )
    }

    pub fn query_interrupted() -> Self {
        Self::new(
            ErrorCategory::QueryInterrupted,
            1317,
            "70100",
            "Query execution was interrupted",
            None,
        )
    }

    pub fn account_operation_failed(op: &str, user: &str, host: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1396,
            "HY000",
            format!("Operation {op} failed for '{user}'@'{host}'"),
            span,
        )
    }

    pub fn empty_password_rejected(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1819,
            "HY000",
            "Your password does not satisfy the current policy requirements: password must not be empty",
            span,
        )
    }

    // Stage 8: ALTER TABLE / DEFAULT / FOREIGN KEY constraint errors.
    pub fn invalid_use_of_null(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::Constraint, 1138, "22004", message, span)
    }

    pub fn invalid_default(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1067,
            "42000",
            format!("Invalid default value for '{column}'"),
            span,
        )
    }

    pub fn cannot_drop_all_columns(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1090,
            "42000",
            "You can't delete all columns with ALTER TABLE; use DROP TABLE instead",
            span,
        )
    }

    pub fn foreign_key_parent_missing(parent_table: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1824,
            "HY000",
            format!("Failed to open the referenced table '{parent_table}'"),
            span,
        )
    }

    /// `constraint` tells the table and its foreign key.
    pub fn no_referenced_row(constraint: &str) -> Self {
        let message = "Cannot add or update a child row: a foreign key constraint fails";
        let message = format!("{message} ({constraint})");
        Self::new(ErrorCategory::Constraint, 1452, "23000", message, None)
    }

    pub fn row_is_referenced(constraint: &str) -> Self {
        let message = "Cannot delete or update a parent row: a foreign key constraint fails";
        let message = format!("{message} ({constraint})");
        Self::new(ErrorCategory::Constraint, 1451, "23000", message, None)
    }

    pub fn fk_depth_exceeded() -> Self {
        let message = "Foreign key cascade delete/update exceeds max depth of 15.";
        Self::new(ErrorCategory::Constraint, 3008, "HY000", message, None)
    }

    // Block B5: JSON, BLOB/VARBINARY, CHECK constraints, extended FKs, Views, and ORM DDL errors.
    pub fn invalid_json_text(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::TypeError, 3140, "22032", message, span)
    }

    pub fn invalid_json_text_in_param(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::TypeError, 3141, "22032", message, span)
    }

    pub fn invalid_json_path(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::TypeError, 3143, "42000", message, span)
    }

    /// `argument` is its number and the function: `1 to function json_length`.
    pub fn invalid_json_data_type(argument: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            3146,
            "22032",
            format!(
                "Invalid data type for JSON data in argument {argument}; a JSON string or JSON type is required."
            ),
            span,
        )
    }

    pub fn json_from_binary(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            3144,
            "22032",
            "Cannot create a JSON value from a string with CHARACTER SET 'binary'.",
            span,
        )
    }

    pub fn json_column_in_key(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3152,
            "42000",
            format!(
                "JSON column '{column}' supports indexing only via generated columns on a specified JSON path."
            ),
            span,
        )
    }

    pub fn blob_column_in_key(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1170,
            "42000",
            format!("BLOB/TEXT column '{column}' used in key specification without a key length"),
            span,
        )
    }

    pub fn functional_index_truncated(name: &str) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            3751,
            "01000",
            format!("Data truncated for functional index '{name}' at row 1"),
            None,
        )
    }

    pub fn functional_index_out_of_range(name: &str) -> Self {
        Self::new(
            ErrorCategory::RangeOverflow,
            3752,
            "22003",
            format!("Value is out of range for functional index '{name}' at row 1"),
            None,
        )
    }

    pub fn check_constraint_violated(name: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3819,
            "HY000",
            format!("Check constraint '{name}' is violated."),
            None,
        )
    }

    pub fn duplicate_check_constraint(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3822,
            "HY000",
            format!("Duplicate check constraint name '{name}'."),
            span,
        )
    }

    pub fn duplicate_foreign_key_name(name: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1826,
            "HY000",
            format!("Duplicate foreign key constraint name '{name}'"),
            None,
        )
    }

    pub fn constraint_does_not_exist(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3940,
            "HY000",
            format!("Constraint '{name}' does not exist."),
            span,
        )
    }

    pub fn check_constraint_uses_column(
        check_name: &str,
        column: &str,
        span: Option<Span>,
    ) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3959,
            "HY000",
            format!(
                "Check constraint '{check_name}' uses column '{column}', hence column cannot be dropped or renamed."
            ),
            span,
        )
    }

    pub fn column_check_references_other(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3813,
            "HY000",
            format!("Column check constraint '{name}' references other column."),
            span,
        )
    }

    pub fn fk_set_null_not_null(column: &str, fk_name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1830,
            "HY000",
            format!(
                "Column '{column}' cannot be NOT NULL: needed in a foreign key constraint '{fk_name}' SET NULL"
            ),
            span,
        )
    }

    pub fn cannot_drop_index_needed_by_fk(index_name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1553,
            "HY000",
            format!("Cannot drop index '{index_name}': needed in a foreign key constraint"),
            span,
        )
    }

    pub fn pk_part_cannot_be_null(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1171,
            "42000",
            "All parts of a PRIMARY KEY must be NOT NULL; if you need NULL in a key, use UNIQUE instead",
            span,
        )
    }

    pub fn wrong_object_type(name: &str, expected: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1347,
            "HY000",
            format!("'{name}' is not {expected}"),
            span,
        )
    }

    pub fn view_invalid(view_name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1356,
            "HY000",
            format!(
                "View '{view_name}' references invalid table(s) or column(s) or function(s) or definer/invoker of view lack rights to use them"
            ),
            span,
        )
    }

    pub fn view_select_variable(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1351,
            "HY000",
            "View's SELECT contains a variable or parameter",
            span,
        )
    }

    /// `DELETE` through a view that joins tables; `view` has its database.
    pub fn delete_from_join_view(view: &str) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1395,
            "HY000",
            format!("Can not delete from join view '{view}'"),
            None,
        )
    }

    pub fn non_updatable_view(view_name: &str, op: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1288,
            "HY000",
            format!("The target table {view_name} of the {op} is not updatable"),
            span,
        )
    }

    pub fn unknown_explain_format(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1791,
            "HY000",
            format!("Unknown EXPLAIN format name: '{name}'"),
            span,
        )
    }

    pub fn incorrect_param_count(func: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1582,
            "42000",
            format!("Incorrect parameter count in the call to native function '{func}'"),
            span,
        )
    }

    // Block T: empty query and JSON aggregate errors.
    pub fn empty_query(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1065,
            "42000",
            "Query was empty",
            span,
        )
    }

    pub fn json_null_member_name(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            3158,
            "22032",
            "JSON documents may not contain NULL member names.",
            span,
        )
    }

    // Block C: collations & remaining MySQL 8.4 column types.
    pub fn unknown_collation(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1273,
            "HY000",
            format!("Unknown collation: '{name}'"),
            span,
        )
    }

    pub fn unknown_charset(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1115,
            "42000",
            format!("Unknown character set: '{name}'"),
            span,
        )
    }

    pub fn conflicting_charsets(first: &str, second: &str, span: Span) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1302,
            "HY000",
            format!(
                "Conflicting declarations: 'CHARACTER SET {first}' and 'CHARACTER SET {second}'"
            ),
            Some(span),
        )
    }

    pub fn collation_charset_mismatch(collation: &str, charset: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            1253,
            "42000",
            format!("COLLATION '{collation}' is not valid for CHARACTER SET '{charset}'"),
            span,
        )
    }

    pub fn illegal_mix_of_collations(
        left_coll: &str,
        left_coerc: &str,
        right_coll: &str,
        right_coerc: &str,
        span: Option<Span>,
    ) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1267,
            "HY000",
            format!(
                "Illegal mix of collations ({left_coll},{left_coerc}) and ({right_coll},{right_coerc}) for operation"
            ),
            span,
        )
    }

    pub fn datetime_overflow() -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1441,
            "22008",
            "Datetime function: datetime field overflow".to_owned(),
            None,
        )
    }

    pub fn data_truncated(column: &str, row_num: usize) -> Self {
        Self::new(
            ErrorCategory::TypeError,
            1265,
            "01000",
            format!("Data truncated for column '{column}' at row {row_num}"),
            None,
        )
    }

    pub fn duplicate_value_in_enum_or_set(
        column: &str,
        value: &str,
        type_name: &str,
        span: Option<Span>,
    ) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1291,
            "HY000",
            format!("Column '{column}' has duplicated value '{value}' in {type_name}"),
            span,
        )
    }

    // Block N1: LOAD DATA [LOCAL] INFILE, RESET PERSIST, and prepared-statement rejection.
    pub fn local_infile_disabled() -> Self {
        Self::new(
            ErrorCategory::Protocol,
            3948,
            "42000",
            "Loading local data is disabled; this must be enabled on both the client and server sides",
            None,
        )
    }

    pub fn secure_file_priv_error(message: impl Into<String>) -> Self {
        Self::new(ErrorCategory::Auth, 1290, "HY000", message, None)
    }

    pub fn invalid_field_separator(message: impl Into<String>, span: Option<Span>) -> Self {
        Self::new(ErrorCategory::Syntax, 1083, "42000", message, span)
    }

    pub fn unsupported_prepared_stmt() -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1295,
            "HY000",
            "This command is not supported in the prepared statement protocol yet",
            None,
        )
    }

    pub fn variable_does_not_exist(name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::InvalidSetting,
            3615,
            "HY000",
            format!("Variable {name} does not exist in persisted config file"),
            span,
        )
    }

    pub fn load_data_file_error(message: impl Into<String>) -> Self {
        Self::new(ErrorCategory::Storage, 29, "HY000", message, None)
    }

    /// Binary data that has to be text in an expression. As in MySQL, the message has the first six
    /// bytes.
    pub fn not_convertible(bytes: &[u8]) -> Self {
        let mut shown = String::new();
        for &b in &bytes[..bytes.len().min(6)] {
            match b {
                0x20..=0x7E => shown.push(b.into()),
                b => shown.push_str(&format!("\\x{b:02X}")),
            }
        }
        if bytes.len() > 6 {
            shown.push_str("...");
        }
        Self::new(
            ErrorCategory::TypeError,
            3854,
            "HY000",
            format!("Cannot convert string '{shown}' from binary to utf8mb4"),
            None,
        )
    }

    pub fn invalid_utf8_string(message: impl Into<String>) -> Self {
        Self::new(ErrorCategory::TypeError, 1300, "HY000", message, None)
    }

    // Block I1 / I2: generated columns, prefix/functional indexes, and FULLTEXT errors.
    pub fn key_too_long(max_bytes: usize, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1071,
            "42000",
            format!("Specified key was too long; max key length is {max_bytes} bytes"),
            span,
        )
    }

    pub fn wrong_sub_part_key(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1089,
            "HY000",
            "Incorrect prefix key; the used key part isn't a string, the used length is longer than the key part, or the storage engine doesn't support unique prefix keys",
            span,
        )
    }

    pub fn no_fulltext_index(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1191,
            "HY000",
            "Can't find FULLTEXT index matching the column list",
            span,
        )
    }

    pub fn fulltext_bad_column(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1283,
            "HY000",
            format!("Column '{column}' cannot be part of FULLTEXT index"),
            span,
        )
    }

    pub fn generated_col_value_not_allowed(column: &str, table: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3105,
            "HY000",
            format!(
                "The value specified for generated column '{column}' in table '{table}' is not allowed."
            ),
            span,
        )
    }

    pub fn generated_col_unsupported(feature: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3106,
            "HY000",
            format!("'{feature}' is not supported for generated columns."),
            span,
        )
    }

    pub fn generated_col_defined_later(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3107,
            "HY000",
            "Generated column can refer only to generated columns defined prior to it.",
            span,
        )
    }

    pub fn generated_col_drop_dep(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3108,
            "HY000",
            format!("Column '{column}' has a generated column dependency."),
            span,
        )
    }

    pub fn generated_col_auto_inc(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3109,
            "HY000",
            format!("Generated column '{column}' cannot refer to auto-increment column."),
            span,
        )
    }

    pub fn functional_index_auto_inc(index: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3754,
            "HY000",
            format!("Functional index '{index}' cannot refer to an auto-increment column."),
            span,
        )
    }

    pub fn functional_index_on_column(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3762,
            "HY000",
            "Functional index on a column is not supported. Consider using a regular index \
             instead.",
            span,
        )
    }

    pub fn functional_index_on_json(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3753,
            "42000",
            "Cannot create a functional index on a function that returns a JSON or GEOMETRY value.",
            span,
        )
    }

    pub fn functional_index_on_blob(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3757,
            "HY000",
            "Cannot create a functional index on an expression that returns a BLOB or TEXT. \
             Please consider using CAST.",
            span,
        )
    }

    pub fn drop_column_used_by_functional_index(column: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            3837,
            "HY000",
            format!(
                "Column '{column}' has a functional index dependency and cannot be dropped or renamed."
            ),
            span,
        )
    }

    pub fn sql_error_with_state(
        errno: u16,
        sqlstate: impl Into<Cow<'static, str>>,
        message: impl Into<String>,
        span: Option<Span>,
    ) -> Self {
        Self {
            category: ErrorCategory::Constraint,
            errno,
            sqlstate: sqlstate.into(),
            message: message.into(),
            span,
        }
    }

    pub fn trigger_already_exists(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1359,
            "HY000",
            "Trigger already exists",
            span,
        )
    }

    pub fn trigger_exists_on_other_table(db: &str, name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            4100,
            "HY000",
            format!(
                "Trigger '{db}'.'{name}' already exists on a different table. The 'IF NOT EXISTS' \
                 clause is only supported for triggers associated with the same table."
            ),
            span,
        )
    }

    pub fn trigger_does_not_exist(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownTable,
            1360,
            "HY000",
            "Trigger does not exist",
            span,
        )
    }

    pub fn trigger_update_row_disallowed(which: &str, is_after: bool, span: Option<Span>) -> Self {
        let msg = if is_after {
            format!("Updating of {which} row is not allowed in after trigger")
        } else {
            format!("Updating of {which} row is not allowed in trigger")
        };
        Self::new(ErrorCategory::Syntax, 1362, "HY000", msg, span)
    }

    pub fn trigger_no_row(which: &str, event: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1363,
            "HY000",
            format!("There is no {which} row in on {event} trigger"),
            span,
        )
    }

    pub fn commit_not_allowed_in_trigger(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1422,
            "HY000",
            "Explicit or implicit commit is not allowed in stored function or trigger.",
            span,
        )
    }

    pub fn result_set_in_trigger(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            1415,
            "0A000",
            "Not allowed to return a result set from a trigger",
            span,
        )
    }

    pub fn trigger_wrong_schema(span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1435,
            "HY000",
            "Trigger in wrong schema",
            span,
        )
    }

    pub fn cant_update_used_table_in_trigger(table: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Constraint,
            1442,
            "HY000",
            format!(
                "Can't update table '{table}' in stored function/trigger because it is already used by statement which invoked this stored function/trigger."
            ),
            span,
        )
    }

    pub fn definer_does_not_exist(user: &str, host: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1449,
            "HY000",
            format!("The user specified as a definer ('{user}'@'{host}') does not exist"),
            span,
        )
    }

    pub fn referenced_trigger_does_not_exist(other: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::UnknownTable,
            3011,
            "HY000",
            format!(
                "Referenced trigger '{other}' for the given action time and event type does not exist."
            ),
            span,
        )
    }

    pub fn bad_sqlstate(state: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1407,
            "42000",
            format!("Bad SQLSTATE: '{state}'"),
            span,
        )
    }

    pub fn duplicate_condition_item(item: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Syntax,
            1641,
            "42000",
            format!("Duplicate condition information item '{item}'"),
            span,
        )
    }

    pub fn condition_item_too_long(item: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::RangeOverflow,
            1648,
            "HY000",
            format!("Data too long for condition item '{item}'"),
            span,
        )
    }

    pub fn specific_access_denied(priv_name: &str, span: Option<Span>) -> Self {
        Self::new(
            ErrorCategory::Auth,
            1227,
            "42000",
            format!(
                "Access denied; you need (at least one of) the {priv_name} privilege(s) for this operation"
            ),
            span,
        )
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
