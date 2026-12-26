//! What the running statement takes from session variables, for code that has no session at
//! hand: value conversion, the storage codecs and arithmetic. It is set for one statement on
//! the thread that runs it; every other thread (recovery, replication, backup) sees the
//! defaults.

use std::cell::{Cell, RefCell};

use crate::catalog::{ColumnDef, TableSchema};
use crate::error::SqlError;
use crate::types::ColumnType;
use crate::types::Value;

/// Most warnings kept per statement (`@@max_error_count`).
const MAX_WARNINGS: usize = 1024;

#[derive(Debug, Clone, Copy)]
pub struct StmtEnv {
    /// Offset of `@@time_zone` from UTC in microseconds. `TIMESTAMP` values are stored in UTC.
    pub tz_offset_us: i64,
    /// `ERROR_FOR_DIVISION_BY_ZERO`: division by zero warns.
    pub zero_div_warn: bool,
    /// The same mode with a strict mode, in a statement that writes: it fails instead.
    pub zero_div_error: bool,
    /// `@@div_precision_increment`.
    pub div_increment: u8,
    /// `@@default_week_format`.
    pub week_format: u8,
    /// `@@auto_increment_increment` and `@@auto_increment_offset`.
    pub auto_inc_step: u64,
    pub auto_inc_offset: u64,
    /// `NOW()` in the session's time zone, for a `TIME` that becomes a date.
    pub now_us: i64,
    /// `TIME_TRUNCATE_FRACTIONAL`: fraction digits that do not fit are cut, not rounded.
    pub time_truncate: bool,
    /// `NO_ZERO_DATE` and `NO_ZERO_IN_DATE`.
    pub no_zero_date: bool,
    pub no_zero_in_date: bool,
    /// `@@group_concat_max_len`.
    pub group_concat_max_len: usize,
    /// `use_invisible_indexes` of `@@optimizer_switch`.
    pub invisible_indexes: bool,
    /// A generated column or an index key is computed.
    pub stored_expression: bool,
    /// A query runs, or a change of several tables. Not set while an `UPDATE` or `DELETE` of one
    /// table evaluates its own clauses.
    pub in_query: bool,
    /// The query of a new view is checked.
    pub new_view: bool,
}

impl StmtEnv {
    pub const DEFAULT: Self = Self {
        tz_offset_us: 0,
        zero_div_warn: false,
        zero_div_error: false,
        div_increment: 4,
        week_format: 0,
        auto_inc_step: 1,
        auto_inc_offset: 1,
        now_us: 0,
        time_truncate: false,
        no_zero_date: false,
        no_zero_in_date: false,
        group_concat_max_len: 1024,
        invisible_indexes: false,
        stored_expression: false,
        in_query: false,
        new_view: false,
    };
}

thread_local! {
    static ENV: Cell<StmtEnv> = const { Cell::new(StmtEnv::DEFAULT) };
    static WARNINGS: RefCell<Vec<(&'static str, u16, String)>> = const { RefCell::new(Vec::new()) };
}

/// Restores the previous environment of the thread when dropped.
pub struct EnvGuard(StmtEnv);

impl Drop for EnvGuard {
    fn drop(&mut self) {
        ENV.set(self.0);
    }
}

#[must_use]
pub fn enter(env: StmtEnv) -> EnvGuard {
    EnvGuard(ENV.replace(env))
}

/// Notes that a query runs, until the guard is dropped.
#[must_use]
pub fn enter_query() -> EnvGuard {
    enter(StmtEnv {
        in_query: true,
        ..get()
    })
}

/// Notes that the values of a `SET` clause are computed, until the guard is dropped.
#[must_use]
pub fn enter_set() -> EnvGuard {
    enter(StmtEnv {
        in_query: false,
        ..get()
    })
}

#[inline]
pub fn get() -> StmtEnv {
    ENV.get()
}

#[inline]
pub fn tz_offset_us() -> i64 {
    ENV.get().tz_offset_us
}

pub fn warn(code: u16, message: impl Into<String>) {
    raise("Warning", code, message.into());
}

/// A warning of level `Note`.
pub fn note(code: u16, message: impl Into<String>) {
    raise("Note", code, message.into());
}

fn raise(level: &'static str, code: u16, message: String) {
    WARNINGS.with_borrow_mut(|w| {
        if w.len() < MAX_WARNINGS {
            w.push((level, code, message));
        }
    });
}

/// A warning that a statement gives once, whatever the number of its rows.
pub fn warn_once(code: u16, message: String) {
    let known = |w: &(&'static str, u16, String)| w.1 == code && w.2 == message;
    if !WARNINGS.with_borrow(|warnings| warnings.iter().any(known)) {
        warn(code, message);
    }
}

/// How many warnings the statement has given so far.
pub fn warning_count() -> usize {
    WARNINGS.with_borrow(Vec::len)
}

/// Forgets all warnings but the first `count`.
pub fn keep_warnings(count: usize) {
    WARNINGS.with_borrow_mut(|w| w.truncate(count));
}

/// The level, code and text of each warning.
pub fn take_warnings() -> Vec<(&'static str, u16, String)> {
    WARNINGS.with_borrow_mut(std::mem::take)
}

/// A division or modulo by zero was evaluated; the result is `NULL` unless this fails.
pub fn division_by_zero() -> Result<(), SqlError> {
    let env = ENV.get();
    if env.zero_div_error {
        return Err(SqlError::division_by_zero());
    }
    if env.zero_div_warn {
        warn(1365, "Division by 0");
    }
    Ok(())
}

fn shifted(v: &Value, by_us: i64) -> Option<Value> {
    match v {
        Value::DateTime(us) => Some(Value::DateTime(us.saturating_add(by_us))),
        _ => None,
    }
}

pub(crate) fn has_timestamp(columns: &[ColumnDef]) -> bool {
    columns.iter().any(|c| c.col_type == ColumnType::Timestamp)
}

/// Whether the primary key has a `TIMESTAMP`. Its value in the key is the one that the session which
/// wrote the row saw, not the one that is stored.
pub(crate) fn timestamp_in_primary_key(schema: &TableSchema) -> bool {
    let mut columns = schema.pk_cols().iter().map(|&col| &schema.columns[col]);
    columns.any(|c| c.col_type == ColumnType::Timestamp)
}

/// Moves the `TIMESTAMP` values of a row by `by_us` microseconds.
pub(crate) fn shift_timestamps(columns: &[ColumnDef], row: &mut [Value], by_us: i64) {
    for (col, v) in columns.iter().zip(row) {
        if col.col_type == ColumnType::Timestamp
            && let Some(new) = shifted(v, by_us)
        {
            *v = new;
        }
    }
}

/// Converts a whole row of session values to stored values, in place.
pub fn row_to_storage(columns: &[ColumnDef], row: &mut [Value]) {
    let off = tz_offset_us();
    if off != 0 {
        shift_timestamps(columns, row, -off);
    }
}

/// Converts a whole row of stored values to session values, in place.
pub fn row_to_session(columns: &[ColumnDef], row: &mut [Value]) {
    let off = tz_offset_us();
    if off != 0 {
        shift_timestamps(columns, row, off);
    }
}

/// Whether stored bytes of this table may be used as they are.
#[inline]
pub fn stored_bytes_are_session_values(columns: &[ColumnDef]) -> bool {
    tz_offset_us() == 0 || !has_timestamp(columns)
}

/// The next `AUTO_INCREMENT` id from `start` on that `auto_increment_offset` and
/// `auto_increment_increment` allow.
pub(crate) fn align_auto_inc(start: u128) -> u128 {
    let env = get();
    let step = u128::from(env.auto_inc_step.max(1));
    if step == 1 {
        return start;
    }
    // MySQL ignores an offset larger than the increment.
    let offset = u128::from(env.auto_inc_offset);
    let offset = if offset > step { 1 } else { offset.max(1) };
    if start <= offset {
        offset
    } else {
        offset + (start - offset).div_ceil(step) * step
    }
}
