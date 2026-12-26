//! The expressions that a table definition holds: generated columns and functional index parts.
//!
//! They are parsed once per thread. The value of one can depend on the session: on its time zone,
//! as a `TIMESTAMP` is a different local time in each, on `div_precision_increment` and on
//! `default_week_format`. A session sees its own values in virtual columns, as in MySQL. The keys of
//! an index have to be the same whoever writes, updates or deletes the row, so they are computed
//! with the default settings, in UTC. A session with other settings does not read such an index.
//! (MySQL 8.4 writes the session's values into the index and corrupts it.)
//!
//! It can also depend on the current day ([`day_keys`]): the keys are then made with one fixed day,
//! and the index is not read.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::*;
use crate::stmt_env::{self, EnvGuard, StmtEnv};
use crate::storage::format::StorageError;

/// Parsed expressions that a thread keeps.
const MAX_CACHED: usize = 1024;

/// Tables whose [`row_scope`] a thread keeps.
const MAX_SCOPES: usize = 4;

#[derive(Default)]
struct Cache {
    config: Option<Rc<SessionConfig>>,
    parsed: HashMap<Box<str>, Rc<Expr<'static>>>,
    /// The tables whose rows were read or written last, the latest one first.
    scopes: Vec<Rc<QueryScope>>,
}

thread_local! {
    static CACHE: RefCell<Cache> = RefCell::default();
}

/// The settings that stored expressions are computed with.
pub(super) fn config() -> Rc<SessionConfig> {
    CACHE.with_borrow_mut(|cache| {
        let config = cache.config.get_or_insert_with(|| {
            Rc::new(SessionConfig {
                no_backslash_escapes: false,
                ..SessionConfig::default()
            })
        });
        Rc::clone(config)
    })
}

/// The expression with the text `sql`, which is stored in standard escaping.
pub(super) fn parsed(sql: &str) -> Result<Rc<Expr<'static>>, SqlError> {
    if let Some(expr) = CACHE.with_borrow(|cache| cache.parsed.get(sql).cloned()) {
        return Ok(expr);
    }
    let expr = Rc::new(parse_expr_standalone(sql, &config())?.into_owned());
    CACHE.with_borrow_mut(|cache| {
        if cache.parsed.len() >= MAX_CACHED {
            cache.parsed.clear();
        }
        cache.parsed.insert(sql.into(), Rc::clone(&expr));
    });
    Ok(expr)
}

/// The scope of a statement or stored expression over the rows of one table. It is kept for the next
/// row, as making one copies the table definition.
pub(super) fn row_scope(
    db_name: Option<&str>,
    schema: &TableSchema,
    alias: Option<&str>,
) -> Rc<QueryScope> {
    let is_wanted = |scope: &Rc<QueryScope>| {
        let table = &scope.tables[0];
        table.db_name.as_deref() == db_name
            && table.has_explicit_alias == alias.is_some()
            && alias.is_none_or(|alias| table.alias == alias)
            && *table.schema == *schema
    };
    CACHE.with_borrow_mut(|cache| {
        if let Some(at) = cache.scopes.iter().position(is_wanted) {
            cache.scopes.swap(0, at);
            return Rc::clone(&cache.scopes[0]);
        }
        let scope = Rc::new(QueryScope::single_table_in_db_with_alias(
            db_name.map(str::to_owned),
            schema.clone(),
            alias,
            TableLayoutMode::Clustered,
            false,
        ));
        cache.scopes.truncate(MAX_SCOPES - 1);
        cache.scopes.insert(0, Rc::clone(&scope));
        scope
    })
}

fn scope_of(schema: &TableSchema) -> Rc<QueryScope> {
    row_scope(None, schema, None)
}

fn eval(
    scope: &QueryScope,
    row: &[Value],
    sql: &str,
    label: &str,
) -> Result<EvalValue<'static>, SqlError> {
    let expr = parsed(sql)?;
    let _guard = stmt_env::enter(StmtEnv {
        stored_expression: true,
        in_query: false,
        ..stmt_env::get()
    });
    let value = eval_expr_inner(
        &expr,
        Some(scope),
        EvalSource::Row(row),
        None,
        context(&config()),
        &[],
        label,
    )?;
    Ok(value.into_owned())
}

/// Evaluates for a row that is written: with `strict`, a value that is read only in part is an
/// error. Otherwise the session gets the warnings.
fn eval_for_write(
    scope: &QueryScope,
    row: &[Value],
    sql: &str,
    label: &str,
    strict: bool,
) -> (Result<EvalValue<'static>, SqlError>, Vec<(u16, String)>) {
    let functions = &config().functions;
    functions.take_warnings();
    functions.set_strict_writes(strict);
    let value = eval(scope, row, sql, label);
    functions.set_strict_writes(false);
    (value, functions.take_warnings())
}

pub(super) fn context(config: &SessionConfig) -> EvalCtx<'_> {
    EvalCtx {
        config,
        autocommit: true,
        cancel_flag: None,
        deadline: None,
        last_insert_id: 0,
        now_utc_us: stmt_env::get().now_us,
        active_views: &[],
        string_wire_params: &[],
        user_vars: None,
        dml_target_db: None,
        live_database: None,
        database_collation: Collation::Utf8mb40900AiCi.into(),
        spill_arena: None,
        trigger_rows: None,
        text_rows: None,
    }
}

fn is_strict(config: &SessionConfig) -> bool {
    config.strict_mode && !config.functions.ignores_errors()
}

/// The type and collation that the keys of an index on `expr_sql` have after a change of the table,
/// where they had `collation` before. As in MySQL, a text that no column gives its collation has
/// that of the connection that created the index.
pub(crate) fn index_expr_type(
    schema: &TableSchema,
    expr_sql: &str,
    collation: Collation,
) -> Result<(ColumnType, Collation), SqlError> {
    let _guard = stmt_env::enter(StmtEnv {
        stored_expression: true,
        ..stmt_env::get()
    });
    let connection = match collation {
        Collation::Binary => &config().collation_connection,
        collation => collation.name(),
    };
    infer_functional_index_expr_type(schema, &*parsed(expr_sql)?, connection)
}

/// The collation that the text `expr` has on a connection with the collation `connection`.
pub(super) fn key_collation(
    schema: &TableSchema,
    expr: &Expr<'_>,
    connection: &str,
) -> Result<Collation, SqlError> {
    let config = SessionConfig {
        collation_connection: connection.to_owned(),
        ..SessionConfig::default()
    };
    let ctx = context(&config);
    let found = infer_expr_collation(expr, Some(&scope_of(schema)), None, ctx)?;
    Ok(text_collation(found, ctx).compares)
}

/// Evaluates a functional index expression against a table row and coerces to `inferred_type`.
pub(crate) fn eval_index_expr_value(
    schema: &TableSchema,
    row: &[Value],
    expr_sql: &str,
    inferred_type: ColumnType,
) -> Result<Value, SqlError> {
    let raw = eval(&scope_of(schema), row, expr_sql, "functional index")?;
    match raw {
        EvalValue::Null => return Ok(Value::Null),
        EvalValue::Enum { idx, label } if inferred_type == ColumnType::Enum => {
            return Ok(Value::Enum {
                idx,
                label: label.into_owned().into_boxed_str(),
            });
        }
        EvalValue::Set { bits, label } if inferred_type == ColumnType::Set => {
            return Ok(Value::Set {
                bits,
                label: label.into_owned().into_boxed_str(),
            });
        }
        _ => {}
    }
    let synth = ColumnDef {
        name: expr_sql.to_owned(),
        col_type: inferred_type,
        // Evaluation already applied declared column or CAST precision.
        temporal_fsp: 6,
        not_null: false,
        primary_key: false,
        auto_increment: false,
        default_current_timestamp: false,
        default_current_timestamp_fsp: 0,
        collation: Collation::Utf8mb4Bin,
        zerofill: false,
        display_width: None,
        enum_values: Vec::new(),
        generated: None,
        extra: None,
    };
    coerce_for_column(raw, &synth, 1, true)
}

/// Where the row comes from whose generated columns are computed.
#[derive(Clone, Copy)]
enum Origin<'r> {
    /// `INSERT`, also where it changes a duplicate.
    Inserted,
    /// The row was `old`. A generated column that reads nothing of what changes keeps its value,
    /// even if the value did not fit when it was stored: this gives neither an error nor a warning.
    Updated {
        old: &'r [Value],
        /// Whether `UPDATE` gives a column a value, which can be the one that it has.
        is_set: Option<&'r dyn Fn(usize) -> bool>,
    },
    /// Another call writes the row and reports what is wrong with it.
    Previewed,
    /// `ALTER TABLE`, which computes the columns again only if MySQL copies the rows for it.
    Altered { copies: bool },
    /// `ALTER TABLE` adds the last column; the others are as they were. It does not look at the
    /// values of a `VIRTUAL` column.
    Added,
}

impl Origin<'_> {
    /// Whether MySQL does not compute column `at` of `row`, so that it cannot fail or warn.
    fn keeps(self, schema: &TableSchema, row: &[Value], at: usize) -> bool {
        let is_virtual = schema.columns[at].is_virtual();
        match self {
            Self::Updated { old, is_set } => {
                let is_changed =
                    |c: usize| is_set.is_some_and(|is_set| is_set(c)) || old.get(c) != row.get(c);
                let is_indexed = || {
                    let mut indexes = schema.indexes.iter();
                    indexes.any(|index| index.columns.contains(&at))
                };
                // `UPDATE` computes the virtual columns of the indexes for the keys of the old row.
                !(is_set.is_some() && is_virtual && is_indexed())
                    && !reads_changed(schema, at, is_changed)
            }
            Self::Altered { copies } => !copies,
            Self::Added => is_virtual,
            Self::Inserted | Self::Previewed => false,
        }
    }
}

/// Whether the generated column `at` depends on a column that is not generated and `is_changed`.
fn reads_changed(schema: &TableSchema, at: usize, is_changed: impl Fn(usize) -> bool) -> bool {
    // The columns that `at` depends on through others, each looked at once.
    let mut is_read = vec![false; schema.columns.len()];
    is_read[at] = true;
    // An expression only uses generated columns before its own.
    for reader in (0..=at).rev() {
        let Some(generated) =
            (schema.columns[reader].generated.as_ref()).filter(|_| is_read[reader])
        else {
            continue;
        };
        let Ok(expr) = parsed(&generated.expr_sql) else {
            return true;
        };
        for (c, column) in schema.columns.iter().enumerate() {
            is_read[c] |= (c < reader || !column.is_generated())
                && expr_references_column(&expr, &column.name);
        }
    }
    (schema.columns.iter().enumerate())
        .any(|(c, column)| is_read[c] && !column.is_generated() && is_changed(c))
}

/// Computes all generated columns (`VIRTUAL` and `STORED`) of a row that was `old`, in ascending
/// column order so later generated columns observe earlier computed generated columns.
pub(crate) fn compute_generated_columns(
    schema: &TableSchema,
    old: &[Value],
    row: &mut [Value],
    config: &SessionConfig,
) -> Result<(), SqlError> {
    let is_set = None;
    compute(schema, row, config, Origin::Updated { old, is_set })
}

/// The same for `UPDATE`, which gives the columns a value for which `is_set` holds.
pub(crate) fn compute_updated_columns(
    schema: &TableSchema,
    old: &[Value],
    row: &mut [Value],
    is_set: &dyn Fn(usize) -> bool,
    config: &SessionConfig,
) -> Result<(), SqlError> {
    let is_set = Some(is_set);
    compute(schema, row, config, Origin::Updated { old, is_set })
}

pub(crate) fn compute_inserted_columns(
    schema: &TableSchema,
    row: &mut [Value],
    config: &SessionConfig,
) -> Result<(), SqlError> {
    compute(schema, row, config, Origin::Inserted)
}

/// `copies` tells whether MySQL copies the rows of the table.
pub(crate) fn compute_altered_columns(
    schema: &TableSchema,
    row: &mut [Value],
    copies: bool,
    config: &SessionConfig,
) -> Result<(), SqlError> {
    compute(schema, row, config, Origin::Altered { copies })
}

pub(crate) fn compute_added_column(
    schema: &TableSchema,
    row: &mut [Value],
    config: &SessionConfig,
) -> Result<(), SqlError> {
    compute(schema, row, config, Origin::Added)
}

fn compute(
    schema: &TableSchema,
    row: &mut [Value],
    config: &SessionConfig,
    origin: Origin<'_>,
) -> Result<(), SqlError> {
    if !schema.has_generated_column() {
        return Ok(());
    }
    let functions = &config.functions;
    let label = "generated column function";
    let scope = scope_of(schema);
    for (i, col) in schema.columns.iter().enumerate() {
        let Some(generated) = &col.generated else {
            continue;
        };
        if matches!(origin, Origin::Added) && i + 1 < schema.columns.len() {
            continue;
        }
        let sql = &generated.expr_sql;
        // A `STORED` value that reads a `TIME` as a date keeps its day while what it reads stays.
        if let Origin::Updated { old, .. } = origin
            && !col.is_virtual()
            && day_keys::column_reads_today(schema, i)
            && !reads_changed(schema, i, |c| old.get(c) != row.get(c))
        {
            row[i] = old[i].clone();
            continue;
        }
        let store = |raw| coerce_dml(raw, col, 1, config.strict_mode, context(config));
        let unseen = col.is_virtual() && matches!(origin, Origin::Altered { .. } | Origin::Added);
        let strict = is_strict(config) && !unseen;
        let seen = functions.warning_count();
        let (raw, warnings) = eval_for_write(&scope, row, sql, label, strict);
        let failed = match raw.map(store) {
            Ok(Ok(value)) if warnings.is_empty() && functions.warning_count() == seen => {
                row[i] = value;
                continue;
            }
            failed => failed,
        };
        if origin.keeps(schema, row, i) {
            functions.truncate_warnings(seen);
            if col.is_virtual() {
                row[i] = virtual_value(&scope, row, col, sql)?;
            } else if let Origin::Updated { old, .. } = origin {
                row[i] = old[i].clone();
            }
            continue;
        }
        let (value, error) = match failed {
            Ok(value) => (value?, None),
            Err(error) => {
                let value = eval(&scope, row, sql, label).and_then(store)?;
                (value, Some(error))
            }
        };
        let kept = matches!(origin, Origin::Previewed | Origin::Altered { .. }) && value == row[i];
        if !unseen && !kept {
            if let Some(error) = error {
                return Err(error);
            }
            for (code, message) in warnings {
                functions.warn(code, message);
            }
        }
        row[i] = value;
    }
    Ok(())
}

/// The value of a `VIRTUAL` column as a query reads it: what does not fit is cut, and nothing
/// warns. `NULL` in a `NOT NULL` column, which only `INSERT IGNORE` leaves there, is the zero value
/// that the statement stored in MySQL.
fn virtual_value(
    scope: &QueryScope,
    row: &[Value],
    col: &ColumnDef,
    sql: &str,
) -> Result<Value, SqlError> {
    let raw = eval(scope, row, sql, "generated column function")?;
    if col.not_null
        && matches!(raw, EvalValue::Null)
        && let Some(value) = ignored_default(col)
    {
        return Ok(value);
    }
    let seen = stmt_env::warning_count();
    let value = coerce_for_column(raw, col, 1, false);
    stmt_env::keep_warnings(seen);
    value
}

/// The same for a row that another call writes, which gives the warnings. `old` is the row before
/// an `UPDATE`.
pub(crate) fn preview_generated_columns(
    schema: &TableSchema,
    old: Option<&[Value]>,
    row: &mut [Value],
    config: &SessionConfig,
) -> Result<(), SqlError> {
    let seen = config.functions.warning_count();
    let is_set = None;
    let origin = old.map_or(Origin::Previewed, |old| Origin::Updated { old, is_set });
    let result = compute(schema, row, config, origin);
    config.functions.truncate_warnings(seen);
    result
}

/// Whether the functional indexes can hold the row: a value that the expression reads only in part
/// is an error in strict mode and a warning otherwise. A row that is already there can be deleted.
pub(crate) fn check_index_parts(
    schema: &TableSchema,
    row: &[Value],
    config: &SessionConfig,
) -> Result<(), SqlError> {
    for index in &schema.indexes {
        day_keys::check_unique_day_key(schema, index)?;
        if index.is_plain_col_index() || index.is_fulltext() {
            continue;
        }
        for part in &index.key_parts {
            let IndexKeyPart::Expr { expr_sql, .. } = part else {
                continue;
            };
            let (value, _) =
                eval_for_write(&scope_of(schema), row, expr_sql, "functional index", true);
            if let Err(error) = value
                && matches!(error.errno, 1264 | 1292 | 3155 | 3156)
            {
                let error = SqlError::functional_index_truncated(&index.name);
                if is_strict(config) {
                    return Err(error);
                }
                config.functions.warn(error.errno, error.message);
            }
        }
    }
    Ok(())
}

/// Materializes `VIRTUAL` generated columns on read (only those set in `needed_mask` when provided).
/// Skips `not_null` check during partial projection when base columns aren't requested.
pub(crate) fn materialize_virtual_columns_storage(
    schema: &TableSchema,
    row: &mut [Value],
    needed_mask: Option<u64>,
) -> Result<(), StorageError> {
    let scope = scope_of(schema);
    for (i, col) in schema.columns.iter().enumerate() {
        let Some(generated) = &col.generated else {
            continue;
        };
        if !col.is_virtual() || needed_mask.is_some_and(|mask| i >= 64 || ((mask >> i) & 1) == 0) {
            continue;
        }
        row[i] = virtual_value(&scope, row, col, &generated.expr_sql).map_err(|err| {
            StorageError::CorruptPage {
                page_id: 0,
                reason: format!(
                    "failed to compute virtual column '{}.{}' as '{}': {err}",
                    schema.name, col.name, generated.expr_sql
                ),
            }
        })?;
    }
    Ok(())
}

/// Whether the session's settings are those that index keys are computed with.
fn is_default(env: StmtEnv) -> bool {
    env.tz_offset_us == 0
        && env.div_increment == StmtEnv::DEFAULT.div_increment
        && env.week_format == StmtEnv::DEFAULT.week_format
}

/// Whether the expression can have another value than the one that index keys are made of.
fn varies(schema: &TableSchema, sql: &str, env: StmtEnv) -> bool {
    if day_keys::reads_today(schema, sql) {
        return true;
    }
    if is_default(env) {
        return false;
    }
    if env.div_increment != StmtEnv::DEFAULT.div_increment && sql.contains('/') {
        return true;
    }
    let Ok(expr) = parsed(sql) else {
        return true;
    };
    if env.week_format != StmtEnv::DEFAULT.week_format && uses_week_format(&expr) {
        return true;
    }
    schema
        .columns
        .iter()
        .filter(|col| expr_references_column(&expr, &col.name))
        .any(|col| {
            (env.tz_offset_us != 0 && col.col_type == ColumnType::Timestamp)
                || column_varies(schema, col, env)
        })
}

/// `EXTRACT(WEEK FROM d)`, and a `WEEK(d)` that was stored without a mode: the parser adds one.
fn uses_week_format(expr: &Expr<'_>) -> bool {
    let mut found = match &expr.kind {
        ExprKind::FuncCall { name, args } => match args.as_slice() {
            [_] => name.eq_ignore_ascii_case("WEEK"),
            [unit, _] => {
                name.eq_ignore_ascii_case("EXTRACT")
                    && matches!(&unit.kind, ExprKind::StrLit(unit) if unit == "WEEK")
            }
            _ => false,
        },
        _ => false,
    };
    scan::for_each_operand(expr, &mut |e| found = found || uses_week_format(e));
    found
}

/// Whether `col` is computed when it is read, with another value than with the default settings.
fn column_varies(schema: &TableSchema, col: &ColumnDef, env: StmtEnv) -> bool {
    // An expression only uses generated columns before its own.
    let reads_today = || {
        let at = schema.columns.iter().position(|c| c.name == col.name);
        at.is_some_and(|at| day_keys::column_reads_today(schema, at))
    };
    col.is_virtual()
        && col
            .generated
            .as_ref()
            .is_some_and(|generated| varies(schema, &generated.expr_sql, env) || reads_today())
}

/// Whether this session computes other keys for the index than the ones it holds.
pub(super) fn index_varies(schema: &TableSchema, index: &IndexDef) -> bool {
    let env = stmt_env::get();
    index.key_parts.iter().any(|part| match part {
        IndexKeyPart::Column { col_idx, .. } => {
            column_varies(schema, &schema.columns[*col_idx], env)
        }
        IndexKeyPart::Expr {
            expr_sql,
            inferred_type,
            ..
        } => {
            varies(schema, expr_sql, env)
                || day_keys::stored_reads_today(schema, expr_sql, *inferred_type)
        }
    })
}

/// Whether a key of the index is made from the text of a time with a fraction. Keys keep the form
/// that they always had, `05.120000` and `05` for a `DATETIME(3)`, so that the indexes of existing
/// databases stay valid. A query computes `05.120` and `05.000` and cannot look for them there.
pub(super) fn index_prints_times(schema: &TableSchema, index: &IndexDef) -> bool {
    let has_fraction = |c: &ColumnDef| c.temporal_fsp > 0;
    index.key_parts.iter().any(|part| match part {
        IndexKeyPart::Column { .. } => false,
        IndexKeyPart::Expr { expr_sql, .. } => {
            schema.columns.iter().any(has_fraction)
                && parsed(expr_sql).map_or(true, |expr| prints_times(&expr, &scope_of(schema)))
        }
    })
}

fn prints_times(expr: &Expr<'_>, scope: &QueryScope) -> bool {
    let config = config();
    let ctx = context(&config);
    let is_time = |e: &Expr<'_>| {
        infer_expr_type(e, Some(scope), None, None, None, ctx, &[], 0).is_ok_and(|(t, _)| {
            matches!(
                t,
                ColumnType::DateTime | ColumnType::Timestamp | ColumnType::Time
            )
        })
    };
    let has_fraction = |e: &Expr<'_>| {
        infer_expr_temporal_fsp(e, Some(scope), None, None, None, None, Some(ctx), &[], 0) > 0
    };
    let reads_text = match &expr.kind {
        ExprKind::FuncCall { name, .. } => !functions::datetime::is_time_function(name),
        ExprKind::Case { .. } | ExprKind::Like { .. } | ExprKind::Regexp { .. } => true,
        _ => reads_a_string(expr),
    };
    let reads_text = reads_text && !is_time(expr);
    let mut found = false;
    scan::for_each_operand(expr, &mut |e| {
        found = found || (reads_text && is_time(e) && has_fraction(e)) || prints_times(e, scope);
    });
    found
}

/// For an index that [varies](index_varies), `row` as the index sees it, and the settings to
/// compute the key with, which apply until the guard is dropped.
pub(crate) fn index_row(
    schema: &TableSchema,
    index: &IndexDef,
    row: &[Value],
) -> Result<Option<(Vec<Value>, EnvGuard)>, StorageError> {
    if !index_varies(schema, index) {
        return Ok(None);
    }
    let mut row = row.to_vec();
    row_to_storage(schema, &mut row)?;
    Ok(Some((row, stmt_env::enter(default_settings()))))
}

fn default_settings() -> StmtEnv {
    StmtEnv {
        tz_offset_us: 0,
        div_increment: StmtEnv::DEFAULT.div_increment,
        week_format: StmtEnv::DEFAULT.week_format,
        now_us: day_keys::KEY_NOW_US,
        ..stmt_env::get()
    }
}

/// The virtual columns of which this session sees other values than the default ones.
fn varying_columns(schema: &TableSchema) -> Option<u64> {
    let env = stmt_env::get();
    if !schema.has_virtual_column() {
        return None;
    }
    let columns = schema.columns.iter().take(64).enumerate();
    let mask = columns
        .filter(|(_, col)| column_varies(schema, col, env))
        .fold(0, |mask, (i, _)| mask | 1 << i);
    (mask != 0).then_some(mask)
}

/// The settings that decide which values a session sees in stored rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RowSettings {
    tz_offset_us: i64,
    div_increment: u8,
    week_format: u8,
}

impl RowSettings {
    pub(crate) fn of(env: StmtEnv) -> Self {
        Self {
            tz_offset_us: env.tz_offset_us,
            div_increment: env.div_increment,
            week_format: env.week_format,
        }
    }

    /// Puts them in force until the guard is dropped.
    pub(crate) fn enter(self) -> EnvGuard {
        stmt_env::enter(StmtEnv {
            tz_offset_us: self.tz_offset_us,
            div_increment: self.div_increment,
            week_format: self.week_format,
            ..stmt_env::get()
        })
    }

    /// The values of `row`, seen with these settings, as the running statement sees them.
    pub(crate) fn convert(
        self,
        schema: &TableSchema,
        row: &[Value],
    ) -> Result<Vec<Value>, StorageError> {
        let mut row = row.to_vec();
        let guard = self.enter();
        row_to_storage(schema, &mut row)?;
        drop(guard);
        session_row(Some(schema), row)
    }
}

/// Whether [`row_to_storage`] leaves the rows of this table as they are.
pub(crate) fn rows_are_in_stored_form(schema: &TableSchema) -> bool {
    stmt_env::stored_bytes_are_session_values(&schema.columns) && varying_columns(schema).is_none()
}

/// Converts a whole row of session values to the form that is kept for all sessions, in place.
pub(crate) fn row_to_storage(schema: &TableSchema, row: &mut [Value]) -> Result<(), StorageError> {
    let varying = varying_columns(schema);
    stmt_env::row_to_storage(&schema.columns, row);
    if varying.is_some() {
        let _guard = stmt_env::enter(default_settings());
        materialize_virtual_columns_storage(schema, row, varying)?;
    }
    Ok(())
}

/// A row from the version store as the session sees it.
pub(crate) fn session_row(
    schema: Option<&TableSchema>,
    mut row: Vec<Value>,
) -> Result<Vec<Value>, StorageError> {
    if let Some(schema) = schema {
        stmt_env::row_to_session(&schema.columns, &mut row);
        if let Some(varying) = varying_columns(schema) {
            materialize_virtual_columns_storage(schema, &mut row, Some(varying))?;
        }
    }
    Ok(row)
}

/// Whether rows of `schema` from the version store can look different in this session.
pub(super) fn needs_session_row(schema: &TableSchema) -> bool {
    !is_default(stmt_env::get()) || schema.has_virtual_column()
}
