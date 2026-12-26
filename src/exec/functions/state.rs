//! What registry functions need to know about their session, shared by the clones of its
//! `SessionConfig`.

use crate::types::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::locks::{Owner, UserLocks};
use crate::auth::CancelRegistry;
use crate::auto_values;
use crate::error::{ErrorCategory, Span, SqlError};
use crate::exec::ParamType;

/// Most warnings kept for one statement.
const MAX_WARNINGS: usize = 1024;

/// How a statement ended, for `ROW_COUNT()` and `FOUND_ROWS()`.
pub(crate) enum StatementOutcome {
    Rows(u64),
    Affected(u64),
    Failed,
}

/// What a finished statement leaves for the session.
pub(crate) struct StatementEnd {
    pub warnings: Vec<(u16, String)>,
    /// How many there were, also those that were not kept.
    pub warning_count: usize,
    /// The argument of the last `LAST_INSERT_ID(x)`.
    pub last_insert_id: Option<u64>,
    /// Whether the statement made an `AUTO_INCREMENT` value, which `LAST_INSERT_ID()` then gives.
    pub made_insert_id: bool,
}

/// See [`SessionFunctions::set_aside_insert_ids`].
pub(crate) struct InsertIdsAside {
    auto_values: auto_values::Statement,
    last_insert_id: Option<u64>,
}

/// MySQL's generator for `RAND(seed)`.
pub(super) struct Rand {
    seed1: u64,
    seed2: u64,
}

impl Rand {
    const MAX: u64 = 0x3FFF_FFFF;

    pub(super) fn seeded(seed: u32) -> Self {
        let seed = u64::from(seed);
        let first = (seed.wrapping_mul(0x1_0001).wrapping_add(55_555_555)) as u32;
        let second = seed.wrapping_mul(0x1000_0001) as u32;
        Self {
            seed1: u64::from(first) % Self::MAX,
            seed2: u64::from(second) % Self::MAX,
        }
    }

    pub(super) fn draw(&mut self) -> f64 {
        self.seed1 = (self.seed1 * 3 + self.seed2) % Self::MAX;
        self.seed2 = (self.seed1 + self.seed2 + 33) % Self::MAX;
        self.seed1 as f64 / Self::MAX as f64
    }
}

#[derive(Default)]
struct Data {
    /// Statements run inside statements.
    depth: u32,
    /// The UTC time of the outermost statement, once something has read it.
    clock: Option<i64>,
    row_count: i64,
    found_rows: u64,
    keep_found_rows: bool,
    is_stopped: bool,
    next_row_error: Option<SqlError>,
    last_insert_id: Option<u64>,
    /// `LAST_INSERT_ID(x)` was evaluated, with no trigger since.
    shows_argument: bool,
    /// What the statement has made of `AUTO_INCREMENT`.
    auto_values: auto_values::Statement,
    warnings: Vec<(u16, String)>,
    /// Warnings beyond the most that are kept.
    lost_warnings: usize,
    /// The statement has `IGNORE`.
    ignores_errors: bool,
    /// Per source row, the values its `ON DUPLICATE KEY UPDATE` reads.
    row_params: Vec<Vec<Value>>,
    /// Rows the `INSERT` of this statement handled, for its info text.
    records: u64,
    /// Rows of a file that were handled before the ones at hand.
    rows_before: u64,
    /// The statement writes rows in strict mode: a value read only in part is an error.
    strict_writes: bool,
    /// The first warning of such a statement that is an error there.
    failure: Option<(u16, String)>,
    /// Constants of this statement that are compared with a column.
    constants: Vec<ConstantNote>,
    /// Parts of its conditions that another part makes irrelevant.
    folded_away: Vec<Span>,
    /// See [`SessionFunctions::set_semijoins`].
    semijoins: Vec<Span>,
    null_rule: NullRule,
    /// The types of the parameters of the statement that was prepared last.
    param_types: Vec<Option<ParamType>>,
    /// `RAND(constant)` generators of this statement, one per call in it.
    seeded: HashMap<usize, Rand>,
    /// The rows that each `GROUP_CONCAT` has put together so far.
    concat_rows: HashMap<usize, u64>,
    /// The host the client connected from, for `USER()`.
    client_host: Option<String>,
    /// State of `RAND()`.
    random: u64,
}

/// What is known of a constant before rows are read.
struct ConstantNote {
    /// The comparison that it is in.
    span: Span,
    /// The constant as warnings show it, or a whole warning.
    shown: String,
    is_reported: bool,
}

/// A statement can compare very many constants: more than these are reported for each row.
const MAX_CONSTANT_NOTES: usize = 256;

fn is_within(span: Span, outer: Span) -> bool {
    outer.start <= span.start && span.end <= outer.end
}

#[derive(Default)]
struct Inner {
    data: Mutex<Data>,
    /// Counts evaluations of volatile functions, so that a result that used one is not cached.
    volatile_calls: AtomicU64,
    /// Whether a statement is being prepared, so that its parameters get types.
    preparing: AtomicBool,
    /// Whether `failure` is set, for a look without the lock.
    failed: AtomicBool,
    links: Mutex<Links>,
}

/// What the session is connected to.
#[derive(Default)]
struct Links {
    /// The server's user-level locks; a session without a server gets its own.
    locks: Option<Arc<UserLocks>>,
    /// This session's key in them, set on first use.
    owner: u64,
    /// The server's list of connections and this one's id, to see a client that went away.
    connection: Option<(CancelRegistry, u32)>,
}

/// A session that ends releases its locks.
impl Drop for Inner {
    fn drop(&mut self) {
        let links = self.links.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let Some(locks) = &links.locks {
            locks.release_all(links.owner);
        }
    }
}

#[derive(Clone, Default)]
pub struct SessionFunctions(Arc<Inner>);

/// The SQLSTATE of a warning about a value that is an error for a statement that writes rows in
/// strict mode.
fn strict_state(code: u16) -> Option<&'static str> {
    match code {
        1264 | 3155 => Some("22003"),
        1292 => Some("22007"),
        1260 | 1301 | 1411 => Some("HY000"),
        1441 => Some("22008"),
        3020 => Some("2201E"),
        3156 => Some("22018"),
        _ => None,
    }
}

/// What a `NULL` for a `NOT NULL` column does in the statement that runs. By default it fails.
#[derive(Clone, Copy, Default)]
pub(crate) struct NullRule {
    /// The column gets its implicit default, with a warning.
    pub(crate) stores_default: bool,
    /// An `INSERT` warns once for each column, an `UPDATE` once for each row.
    pub(crate) warns_once: bool,
    /// See [`SessionFunctions::keep_nulls`].
    pub(crate) kept: bool,
    /// See [`SessionFunctions::assign_nulls`].
    pub(crate) fails_in_upsert: bool,
}

pub(crate) struct KeptNulls {
    functions: SessionFunctions,
    before: NullRule,
}

impl Drop for KeptNulls {
    fn drop(&mut self) {
        self.functions.set_null_rule(self.before);
    }
}

impl std::fmt::Debug for SessionFunctions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionFunctions")
    }
}

/// Session state is not part of a configuration's value.
impl PartialEq for SessionFunctions {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for SessionFunctions {}

impl SessionFunctions {
    fn links(&self) -> MutexGuard<'_, Links> {
        self.0.links.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Uses the user-level locks of a server, shared with its other sessions.
    pub(crate) fn share_locks(&self, locks: Arc<UserLocks>) {
        self.links().locks = Some(locks);
    }

    pub(super) fn locks(&self, connection_id: u32) -> (Arc<UserLocks>, Owner) {
        static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);
        let mut links = self.links();
        if links.owner == 0 {
            links.owner = NEXT_OWNER.fetch_add(1, Ordering::Relaxed);
        }
        let owner = Owner {
            key: links.owner,
            connection_id,
        };
        (links.locks.get_or_insert_default().clone(), owner)
    }

    fn release_locks(&self) {
        let links = self.links();
        if let Some(locks) = &links.locks {
            locks.release_all(links.owner);
        }
    }

    pub(crate) fn watch_connection(&self, registry: CancelRegistry, connection_id: u32) {
        self.links().connection = Some((registry, connection_id));
    }

    /// Whether the client of a waiting statement has closed its connection.
    pub(super) fn client_gone(&self) -> bool {
        let links = self.links();
        links
            .connection
            .as_ref()
            .is_some_and(|(registry, id)| registry.client_gone(*id))
    }

    /// Whether the server has a connection with this number.
    pub(super) fn has_connection(&self, id: u32) -> bool {
        let links = self.links();
        let registry = links.connection.as_ref().map(|(registry, _)| registry);
        registry.is_some_and(|registry| registry.has_connection(id))
    }

    fn data(&self) -> MutexGuard<'_, Data> {
        self.0.data.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn begin_statement(&self) {
        let mut data = self.data();
        data.depth += 1;
        if data.depth == 1 {
            data.clock = None;
            data.last_insert_id = None;
            data.shows_argument = false;
            data.auto_values = auto_values::Statement::default();
            data.warnings.clear();
            data.lost_warnings = 0;
            data.ignores_errors = false;
            data.records = 0;
            data.rows_before = 0;
            data.row_params.clear();
            data.strict_writes = false;
            data.failure = None;
            data.constants.clear();
            data.folded_away.clear();
            data.semijoins.clear();
            self.0.failed.store(false, Ordering::Relaxed);
            data.null_rule = NullRule::default();
            data.seeded.clear();
            data.concat_rows.clear();
            data.keep_found_rows = false;
            data.is_stopped = false;
            data.next_row_error = None;
        }
    }

    /// The UTC time in microseconds that the statement runs at, also for the triggers it fires.
    pub(crate) fn clock_us(&self) -> i64 {
        let mut data = self.data();
        if data.depth == 0 {
            return crate::types::current_utc_datetime_us_precise();
        }
        *(data.clock).get_or_insert_with(crate::types::current_utc_datetime_us_precise)
    }

    /// `None` while an outer statement still runs.
    pub(crate) fn end_statement(&self, outcome: StatementOutcome) -> Option<StatementEnd> {
        let mut data = self.data();
        data.depth = data.depth.saturating_sub(1);
        if data.depth > 0 {
            return None;
        }
        match outcome {
            StatementOutcome::Rows(n) => {
                data.row_count = -1;
                if !data.keep_found_rows {
                    data.found_rows = n;
                }
            }
            StatementOutcome::Affected(n) => data.row_count = n.min(i64::MAX as u64) as i64,
            StatementOutcome::Failed => data.row_count = -1,
        }
        Some(StatementEnd {
            warning_count: data.warnings.len() + data.lost_warnings,
            warnings: std::mem::take(&mut data.warnings),
            last_insert_id: data.last_insert_id,
            made_insert_id: data.auto_values.first_written.is_some(),
        })
    }

    pub(crate) fn reset(&self) {
        self.release_locks();
        let mut data = self.data();
        *data = Data {
            client_host: data.client_host.take(),
            ..Data::default()
        };
    }

    /// Records where the client connected from, as `ip:port`; a loopback address is shown as
    /// `localhost`.
    pub(crate) fn set_client_address(&self, address: &str) {
        let host = match address.parse::<std::net::SocketAddr>() {
            Ok(a) if a.ip().is_loopback() => "localhost".to_owned(),
            Ok(a) => a.ip().to_string(),
            Err(_) => address.to_owned(),
        };
        self.data().client_host = Some(host);
    }

    pub(super) fn client_host(&self) -> Option<String> {
        self.data().client_host.clone()
    }

    /// Keeps `FOUND_ROWS()` as it was: the statement is one, such as `SHOW WARNINGS`, that does
    /// not count.
    pub(crate) fn keep_found_rows(&self) {
        self.data().keep_found_rows = true;
    }

    /// The row of an `INSERT` after those that it got as values could not be evaluated.
    pub(crate) fn set_next_row_error(&self, err: SqlError) {
        self.data().next_row_error = Some(err);
    }

    pub(crate) fn take_next_row_error(&self) -> Option<SqlError> {
        self.data().next_row_error.take()
    }

    /// The statement has ended before its end. MySQL then sends neither its info text nor the
    /// number of its warnings.
    pub(crate) fn stop(&self) {
        self.data().is_stopped = true;
    }

    pub(crate) fn is_stopped(&self) -> bool {
        self.data().is_stopped
    }

    /// For `SQL_CALC_FOUND_ROWS`, whose count is not the number of rows it returns.
    pub(crate) fn set_found_rows(&self, rows: u64) {
        let mut data = self.data();
        data.found_rows = rows;
        data.keep_found_rows = true;
    }

    pub(crate) fn set_row_params(&self, rows: Vec<Vec<Value>>) {
        self.data().row_params = rows;
    }

    /// The values of the source row `row_num`, counted from 1.
    pub(crate) fn row_params(&self, row_num: usize) -> Option<Vec<Value>> {
        self.data().row_params.get(row_num.wrapping_sub(1)).cloned()
    }

    pub(crate) fn ignore_errors(&self) {
        self.data().ignores_errors = true;
    }

    pub(crate) fn ignores_errors(&self) -> bool {
        self.data().ignores_errors
    }

    pub(crate) fn set_records(&self, records: u64) {
        self.data().records = records;
    }

    /// The next rows to insert are not the first ones of their file.
    pub(crate) fn set_rows_before(&self, rows: u64) {
        self.data().rows_before = rows;
    }

    /// What to add to the number of a row in messages. Statements inside this one count anew.
    pub(crate) fn take_rows_before(&self) -> usize {
        std::mem::take(&mut self.data().rows_before) as usize
    }

    pub(crate) fn records(&self) -> u64 {
        self.data().records
    }

    pub(crate) fn set_strict_writes(&self, strict: bool) {
        self.data().strict_writes = strict;
    }

    /// Notes the `IN (subquery)` that MySQL runs as joins: a string that is no number then fails in a
    /// comparison, and is not looked up among the results.
    pub(crate) fn set_semijoins(&self, spans: Vec<Span>) {
        self.data().semijoins = spans;
    }

    pub(in crate::exec) fn is_semijoin(&self, span: Span) -> bool {
        self.data().semijoins.contains(&span)
    }

    /// Whether bad values fail and whether `IGNORE` turns such errors into warnings.
    pub(crate) fn write_rules(&self) -> (bool, bool) {
        let data = self.data();
        (data.strict_writes, data.ignores_errors)
    }

    /// The statements of a trigger have rules of their own.
    pub(crate) fn set_write_rules(&self, (strict, ignores): (bool, bool)) {
        let mut data = self.data();
        data.strict_writes = strict;
        data.ignores_errors = ignores;
    }

    pub(crate) fn strict_writes(&self) -> bool {
        // `IGNORE` turns these errors into warnings.
        let data = self.data();
        data.strict_writes && !data.ignores_errors
    }

    /// Returns the rule of the statement around this one.
    pub(crate) fn set_null_rule(&self, rule: NullRule) -> NullRule {
        std::mem::replace(&mut self.data().null_rule, rule)
    }

    /// Gives types to the parameters that `validate` comes across.
    pub(crate) fn collect_param_types<R>(&self, count: usize, validate: impl FnOnce() -> R) -> R {
        self.data().param_types = vec![None; count];
        self.0.preparing.store(true, Ordering::Relaxed);
        let result = validate();
        self.0.preparing.store(false, Ordering::Relaxed);
        result
    }

    pub(in crate::exec) fn collects_param_types(&self) -> bool {
        self.0.preparing.load(Ordering::Relaxed)
    }

    /// The type stays what it was, unless `replace` is set.
    pub(in crate::exec) fn set_param_type(
        &self,
        index: usize,
        param_type: ParamType,
        replace: bool,
    ) {
        if let Some(slot) = self.data().param_types.get_mut(index)
            && (replace || slot.is_none())
        {
            *slot = Some(param_type);
        }
    }

    pub(crate) fn take_param_types(&self) -> Vec<Option<ParamType>> {
        std::mem::take(&mut self.data().param_types)
    }

    pub(crate) fn null_rule(&self) -> NullRule {
        self.data().null_rule
    }

    /// Until the result is dropped, `NULL` stays in `NOT NULL` columns: a `BEFORE` trigger sees
    /// it and may still replace it.
    pub(crate) fn keep_nulls(&self) -> KeptNulls {
        let rule = self.null_rule();
        KeptNulls {
            functions: self.clone(),
            before: self.set_null_rule(NullRule { kept: true, ..rule }),
        }
    }

    /// Until the result is dropped, `NULL` does what it does in the assignments of an upsert: they
    /// fail also without strict mode if the rows come from a query.
    pub(crate) fn assign_nulls(&self) -> KeptNulls {
        let rule = self.null_rule();
        let stores_default = rule.stores_default && !rule.fails_in_upsert;
        KeptNulls {
            functions: self.clone(),
            before: self.set_null_rule(NullRule {
                stores_default,
                ..rule
            }),
        }
    }

    /// Warns that a `NOT NULL` column was given `NULL` and stores its implicit default.
    pub(crate) fn warn_null(&self, code: u16, message: String) {
        let mut data = self.data();
        let known = |w: &(u16, String)| w.0 == code && w.1 == message;
        if data.null_rule.warns_once && data.warnings.iter().any(known) {
            return;
        }
        if data.warnings.len() < MAX_WARNINGS {
            data.warnings.push((code, message));
        } else {
            data.lost_warnings += 1;
        }
    }

    /// In a statement that writes rows in strict mode, [`Self::check_failure`] fails on some codes.
    pub(crate) fn warn(&self, code: u16, message: String) {
        let mut data = self.data();
        if data.strict_writes && !data.ignores_errors && strict_state(code).is_some() {
            data.failure.get_or_insert((code, message));
            self.0.failed.store(true, Ordering::Relaxed);
            return;
        }
        if data.warnings.len() < MAX_WARNINGS {
            data.warnings.push((code, message));
        } else {
            data.lost_warnings += 1;
        }
    }

    /// A warning that a statement gives once, whatever the number of its rows.
    pub(crate) fn warn_once(&self, code: u16, message: String) {
        let known = (code, message);
        if !self.data().warnings.contains(&known) {
            self.warn(known.0, known.1);
        }
    }

    /// After the evaluation of something that can [`Self::warn`].
    pub(crate) fn check_failure(&self, span: Span) -> Result<(), SqlError> {
        if !self.0.failed.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.0.failed.store(false, Ordering::Relaxed);
        let Some((code, message)) = self.data().failure.take() else {
            return Ok(());
        };
        let state = strict_state(code).unwrap_or("HY000");
        let category = ErrorCategory::TypeError;
        Err(SqlError::new(category, code, state, message, Some(span)))
    }

    /// Notes a constant in the comparison at `span` whose warnings are to be reported once, or have
    /// been. Returns whether it is new.
    pub(crate) fn note_constant(&self, span: Span, shown: &str, is_reported: bool) -> bool {
        let mut data = self.data();
        let known = data
            .constants
            .iter_mut()
            .find(|note| note.span == span && note.shown == shown);
        if let Some(note) = known {
            let is_news = is_reported && !note.is_reported;
            note.is_reported |= is_reported;
            return is_news;
        }
        if data.constants.len() >= MAX_CONSTANT_NOTES {
            return false;
        }
        data.constants.push(ConstantNote {
            span,
            shown: shown.to_owned(),
            is_reported,
        });
        true
    }

    /// Notes that the warnings after the first `known` need not be repeated for `span`.
    pub(crate) fn note_warnings(&self, span: Span, known: usize) {
        let mut data = self.data();
        let new: Vec<String> = data
            .warnings
            .iter()
            .skip(known)
            .map(|(_, message)| message.clone())
            .collect();
        for shown in new {
            data.constants.push(ConstantNote {
                span,
                shown,
                is_reported: true,
            });
        }
    }

    /// Whether a warning about a constant in the comparison at `span` has been reported already.
    /// The next one like it will have been.
    pub(crate) fn repeats_constant(&self, span: Span, message: &str) -> bool {
        let mut data = self.data();
        let is_about = |shown: &str| {
            let quoted = message
                .strip_suffix('\'')
                .and_then(|rest| rest.strip_suffix(shown))
                .is_some_and(|rest| rest.ends_with('\''));
            quoted || message == shown
        };
        let note = data
            .constants
            .iter_mut()
            .find(|note| is_within(span, note.span) && is_about(&note.shown));
        note.is_some_and(|note| std::mem::replace(&mut note.is_reported, true))
    }

    pub(crate) fn fold_away(&self, span: Span) {
        let mut data = self.data();
        if !data.folded_away.contains(&span) && data.folded_away.len() < MAX_CONSTANT_NOTES {
            data.folded_away.push(span);
        }
    }

    pub(crate) fn is_folded_away(&self, span: Span) -> bool {
        let data = self.data();
        data.folded_away.iter().any(|part| is_within(span, *part))
    }

    pub(crate) fn warning_count(&self) -> usize {
        self.data().warnings.len()
    }

    pub(crate) fn take_warnings(&self) -> Vec<(u16, String)> {
        std::mem::take(&mut self.data().warnings)
    }

    /// Drops the warnings after the first `count`.
    pub(crate) fn truncate_warnings(&self, count: usize) {
        let mut data = self.data();
        data.warnings.truncate(count);
        data.concat_rows.clear();
    }

    /// How many warnings are kept and how many were too many.
    pub(crate) fn warnings_so_far(&self) -> (usize, usize) {
        let data = self.data();
        (data.warnings.len(), data.lost_warnings)
    }

    /// Drops the warnings since [`Self::warnings_so_far`] gave `before`.
    pub(crate) fn keep_warnings(&self, before: (usize, usize)) {
        let mut data = self.data();
        data.warnings.truncate(before.0);
        data.lost_warnings = before.1;
    }

    pub(super) fn row_count(&self) -> i64 {
        self.data().row_count
    }

    pub(crate) fn found_rows(&self) -> u64 {
        self.data().found_rows
    }

    pub(super) fn set_last_insert_id(&self, id: u64) {
        let mut data = self.data();
        data.last_insert_id = Some(id);
        data.shows_argument = true;
    }

    /// The argument of `LAST_INSERT_ID(x)`, if the OK packet shows it.
    pub(crate) fn shown_argument(&self) -> Option<u64> {
        let data = self.data();
        data.last_insert_id.filter(|_| data.shows_argument)
    }

    pub(crate) fn auto_values<R>(&self, f: impl FnOnce(&mut auto_values::Statement) -> R) -> R {
        f(&mut self.data().auto_values)
    }

    /// Sets aside what a statement has made of `AUTO_INCREMENT` and of `LAST_INSERT_ID(x)` while
    /// a trigger runs its own statements.
    pub(crate) fn set_aside_insert_ids(&self) -> InsertIdsAside {
        let mut data = self.data();
        InsertIdsAside {
            auto_values: std::mem::take(&mut data.auto_values),
            last_insert_id: data.last_insert_id,
        }
    }

    pub(crate) fn bring_back_insert_ids(&self, aside: InsertIdsAside) {
        let mut data = self.data();
        let of_trigger = std::mem::replace(&mut data.auto_values, aside.auto_values);
        data.auto_values.after_trigger(&of_trigger);
        data.last_insert_id = aside.last_insert_id;
        data.shows_argument = false;
    }

    pub(super) fn new_last_insert_id(&self) -> Option<u64> {
        self.data().last_insert_id
    }

    /// Adds to the rows that the `GROUP_CONCAT` at `call` has put together, and returns their
    /// number.
    pub(crate) fn count_concat_rows(&self, call: usize, rows: u64) -> u64 {
        let mut data = self.data();
        let total = data.concat_rows.entry(call).or_default();
        *total += rows;
        *total
    }

    /// The next number of the `RAND(constant)` call at `call`, seeded on its first use.
    pub(super) fn seeded_rand(&self, call: usize, seed: impl FnOnce() -> u32) -> f64 {
        if let Some(rand) = self.data().seeded.get_mut(&call) {
            return rand.draw();
        }
        let mut rand = Rand::seeded(seed());
        let out = rand.draw();
        self.data().seeded.insert(call, rand);
        out
    }

    /// A number in `[0, 1)` for `RAND()`.
    pub(super) fn random(&self) -> f64 {
        let mut data = self.data();
        if data.random == 0 {
            let mut seed = [0u8; 8];
            // Without the OS source the sequence is still different for each session object.
            data.random = match getrandom::getrandom(&mut seed) {
                Ok(()) => u64::from_le_bytes(seed) | 1,
                Err(_) => Arc::as_ptr(&self.0) as u64 | 1,
            };
        }
        // xorshift64*
        let mut x = data.random;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        data.random = x;
        (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 * (1.0 / (1u64 << 53) as f64)
    }

    pub(crate) fn count_volatile_call(&self) {
        self.0.volatile_calls.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn volatile_calls(&self) -> u64 {
        self.0.volatile_calls.load(Ordering::Relaxed)
    }
}
