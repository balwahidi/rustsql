//! How long a statement waits for locks, and what its transaction keeps of them, as in MySQL.

use super::*;

/// What the limits of the running statement depend on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatementLimit {
    /// `n` of the `MAX_EXECUTION_TIME(n)` hint of the statement that is about to start.
    pub(super) hint_ms: Option<u64>,
    /// When a `SELECT` stops waiting. Other statements wait on.
    pub(super) select_deadline: Option<Instant>,
    /// `max_execution_time` leaves `INSERT`, `UPDATE` and `DELETE` alone.
    pub(super) changes_rows: bool,
}

/// `limit`, but no longer than until `max_execution_time` ends the `SELECT`.
pub(super) fn within_deadline(config: &SessionConfig, limit: Duration) -> Duration {
    config.statement.select_deadline.map_or(limit, |end| {
        limit.min(end.saturating_duration_since(Instant::now()))
    })
}

fn is_killed(cancel_flag: Option<&AtomicBool>) -> bool {
    cancel_flag.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed))
}

/// Gives a `SELECT` whose wait `max_execution_time` ended the error for that.
pub(super) fn past_deadline(
    err: SqlError,
    config: &SessionConfig,
    cancel_flag: Option<&AtomicBool>,
) -> SqlError {
    let ended = config.statement.select_deadline;
    if matches!(err.errno, 1205 | 1317)
        && !is_killed(cancel_flag)
        && ended.is_some_and(|end| Instant::now() >= end)
    {
        SqlError::query_timeout()
    } else {
        err
    }
}

/// What ends a wait for metadata locks: `KILL`, `max_execution_time`, `lock_wait_timeout` or a
/// deadlock.
pub(super) fn definition_wait<'a>(
    sc: &'a SharedCatalog,
    config: &'a SessionConfig,
    cancel_flag: Option<&'a AtomicBool>,
) -> impl Fn() -> Result<(), SqlError> + 'a {
    let until = Instant::now() + Duration::from_secs(config.metadata_lock_wait_timeout_secs);
    move || {
        if is_killed(cancel_flag) {
            return Err(SqlError::query_interrupted());
        }
        let now = Instant::now();
        if (config.statement.select_deadline).is_some_and(|end| now >= end) {
            return Err(SqlError::query_timeout());
        }
        if now >= until {
            return Err(SqlError::lock_wait_timeout());
        }
        sc.table_lock_mgr().check_metadata_wait(config.lock_owner)
    }
}

/// `n` of a `MAX_EXECUTION_TIME(n)` hint. As in MySQL, only one right after the first `SELECT` of
/// the statement itself counts: not one of a subquery, of a `WITH` clause or of a later part of a
/// `UNION`.
fn max_execution_time_hint(sql: &str) -> Option<u64> {
    let mut rest = sql;
    let (mut depth, mut outer) = (0usize, None);
    loop {
        rest = rest.trim_start();
        let c = rest.chars().next()?;
        let skip = if let Some(comment) = rest.strip_prefix("/*") {
            comment.find("*/")? + 4
        } else if c == '#' || rest.starts_with("-- ") {
            rest.find('\n')?
        } else if matches!(c, '\'' | '"' | '`') {
            rest[1..].find(c)? + 2
        } else if c.is_ascii_alphabetic() {
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            if depth == *outer.get_or_insert(depth) && rest[..end].eq_ignore_ascii_case("SELECT") {
                let hints = rest[end..].trim_start().strip_prefix("/*+")?;
                let hints = hints[..hints.find("*/")?].to_ascii_uppercase();
                let value = hints.split_once("MAX_EXECUTION_TIME")?.1;
                let value = value.trim_start().strip_prefix('(')?;
                return value[..value.find(')')?].trim().parse().ok();
            }
            end
        } else {
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
            c.len_utf8()
        };
        rest = &rest[skip..];
    }
}

/// The locks that a transaction had at a savepoint.
#[derive(Debug, Clone)]
pub(super) struct Definitions {
    tables: Vec<(TableLockKey, TableLockMode)>,
    names: Vec<String>,
}

impl ConcurrentTx {
    pub(super) fn definitions(&self) -> Definitions {
        let tables = self.table_leases.iter().flat_map(|leases| {
            (leases.keys.iter()).filter_map(|key| {
                let mode = leases.mgr.held_mode(leases.owner_id, key)?;
                Some((key.clone(), mode))
            })
        });
        Definitions {
            tables: tables.collect(),
            names: self.metadata_locks.names(),
        }
    }

    /// Gives back what was locked since `then`. As in MySQL, only a transaction that has no locks
    /// in the storage engine does that, not even one on a table that it wrote no row of.
    pub(super) fn release_definitions_since(&mut self, then: &Definitions, sc: &SharedCatalog) {
        if self.locked_rows
            || !self.written_tables.is_empty()
            || sc.lock_mgr().held_locks(self.tx_id) > 0
        {
            return;
        }
        if let Some(leases) = &mut self.table_leases {
            let (mgr, owner) = (&leases.mgr, leases.owner_id);
            leases.keys.retain(|key| {
                match then.tables.iter().find(|(then, _)| then == key) {
                    Some((_, mode)) => mgr.downgrade(owner, key, *mode),
                    None => mgr.release_keys(owner, std::slice::from_ref(key)),
                }
                then.tables.iter().any(|(then, _)| then == key)
            });
        }
        self.metadata_locks.release_except(&then.names);
    }
}

impl Session {
    /// Reads the hints that count from the text of the statement that is about to start.
    pub(super) fn note_optimizer_hints(&mut self, sql: &str) {
        self.config.statement.hint_ms = (sql.contains("/*+"))
            .then(|| max_execution_time_hint(sql))
            .flatten();
    }

    /// Sets the limit of a statement that starts and returns that of the one around it.
    pub(super) fn begin_statement_limit(&mut self, stmt: StatementKindFlags) -> StatementLimit {
        let outer = self.config.statement.clone();
        let hint = self.config.statement.hint_ms.take();
        if self.trigger_stack.depth == 0 {
            let limit = (hint.filter(|&ms| ms > 0))
                .or(self.config.max_execution_time_ms)
                .filter(|&ms| ms > 0 && stmt.query);
            self.config.statement.select_deadline =
                limit.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
            self.config.statement.changes_rows = stmt.changes_rows;
        }
        outer
    }

    /// Starts the transaction that keeps what a statement has locked, where `autocommit` is off.
    pub(super) fn begin_if_autocommit_is_off(&mut self) {
        if let CatalogBackend::Shared(sc) = &self.catalog
            && self.active_tx.is_none()
            && !self.autocommit
        {
            self.active_tx = Some(ActiveTx::concurrent(sc));
        }
    }

    /// As in MySQL, a transaction keeps the definitions of the tables of a statement that fails
    /// after it has locked them, before it reads anything.
    pub(super) fn keep_definitions(
        &mut self,
        locks: &mut StmtTableLockGuard,
    ) -> Result<(), SqlError> {
        let CatalogBackend::Shared(sc) = &self.catalog else {
            return Ok(());
        };
        let sc = sc.clone();
        self.begin_if_autocommit_is_off();
        if let Some(ActiveTx {
            state: ActiveTxState::Concurrent(tx),
            ..
        }) = self.active_tx.as_mut()
        {
            let tables: Vec<(Option<&str>, &str)> = (locks.lease_keys.iter())
                .map(|(db, table)| (Some(db.as_str()), table.as_str()))
                .collect();
            let (config, cancel_flag) = (&self.config, self.cancel_flag.as_deref());
            let find = |cache: &mut SessionSchemaCache, holds_l0| {
                let access = TableAccess::Direct;
                cache.metadata_lock_names(&sc, &tables, None, access, config, holds_l0)
            };
            tx.lock_definitions(&sc, &mut self.schema_cache, find, config, cancel_flag)?;
            tx.end_table_access();
        }
        locks.retain(self.active_tx.as_mut(), &Ok::<(), SqlError>(()));
        Ok(())
    }
}
