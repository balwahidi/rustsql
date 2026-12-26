//! Locks on the rows that a statement which writes reads from other tables.
//!
//! As InnoDB does under `REPEATABLE READ` and `SERIALIZABLE`, `INSERT ... SELECT`, the subqueries
//! of `INSERT`, `UPDATE` and `DELETE`, and `CREATE TABLE ... SELECT` keep shared locks on what they
//! read until the transaction ends, so that the order in which statements commit is one in which
//! they give the same result. The rows are locked after they were read, because nobody may wait
//! for a row lock while reading. A row that a commit changed in between is then read again, and
//! this time it is locked already.

use super::*;
use crate::exec::read_log::{ReadLog, record};
use crate::fast_hash::FastSet;

/// After this many attempts the tables are locked instead of their rows.
const MAX_ROW_ROUNDS: u32 = 3;

pub(super) fn locks_reads(isolation: IsolationLevel) -> bool {
    isolation == IsolationLevel::RepeatableRead
}

/// The locks of one statement, or of a part of it, that may have to run more than once.
#[derive(Default)]
pub(super) struct ReadLocks {
    /// When a `SELECT` stops waiting (`max_execution_time`). Writes wait on, as in MySQL.
    until: Option<Instant>,
    rounds: u32,
    /// Every commit up to this one is in what the current attempt reads.
    seen: u64,
    /// Locked before the current attempt: this cannot have changed.
    held: FastSet<LockKey>,
    /// Locked by the current attempt. Mostly there is no other one.
    locked: Vec<LockKey>,
}

/// How long a statement may wait for one lock: `innodb_lock_wait_timeout`, and no longer than
/// until `until`.
pub(super) fn wait_limit(config: &SessionConfig, until: Option<Instant>) -> Duration {
    let limit = Duration::from_millis(config.lock_wait_timeout_ms);
    until.map_or(limit, |end| {
        limit.min(end.saturating_duration_since(Instant::now()))
    })
}

impl ReadLocks {
    pub(super) fn until(until: Option<Instant>) -> Self {
        Self {
            until,
            ..Self::default()
        }
    }

    /// Starts an attempt to read. `L2` must not be held.
    pub(super) fn begin_attempt(&mut self, tx: &ConcurrentTx, sc: &SharedCatalog) {
        tx.await_seen_commits(sc);
        self.seen = sc.mvcc().visible_seq();
        self.rounds += 1;
        self.held.extend(self.locked.drain(..));
    }

    /// Locks what the attempt read. Returns whether that is still what it was then: otherwise it
    /// has to be read again. `L2` must not be held.
    pub(super) fn lock(
        &mut self,
        tx: &mut ConcurrentTx,
        sc: &SharedCatalog,
        config: &SessionConfig,
        cancel_flag: Option<&AtomicBool>,
        log: ReadLog,
    ) -> Result<bool, SqlError> {
        if log.tables.is_empty() {
            return Ok(true);
        }
        let by_table = self.rounds >= MAX_ROW_ROUNDS;
        let mut keys = Vec::new();
        {
            let cat = sc.lock();
            for (name, reads) in log.tables {
                let Some(table_id) = table_id_of(&cat, &name) else {
                    continue;
                };
                let table = LockKey::Table { table_id };
                if self.held.contains(&table) {
                    continue;
                }
                if reads.whole || by_table {
                    keys.push(table);
                } else {
                    let rows = reads.keys.into_sorted().into_iter();
                    keys.extend(rows.map(|key| LockKey::PrimaryRow {
                        table_id,
                        key: key.into(),
                    }));
                }
            }
        }
        if !self.held.is_empty() {
            keys.retain(|key| !self.held.contains(key));
        }
        let timeout = wait_limit(config, self.until);
        let mut unchanged = true;
        for key in &keys {
            acquire_tx_lock_mode(tx, sc, key.clone(), LockMode::Shared, timeout, cancel_flag)?;
            unchanged &= sc.lock_mgr().released_by_commit(key) <= self.seen;
        }
        self.locked = keys;
        Ok(unchanged)
    }
}

/// Runs `read`, which reads tables for a statement that writes, and locks the rows that it read if
/// the isolation level asks for that.
pub(super) fn read_and_lock<R>(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    ctx: EvalCtx<'_>,
    read: impl FnMut(&mut ConcurrentTx) -> Result<R, SqlError>,
) -> Result<R, SqlError> {
    read_and_lock_with(ReadLocks::default(), tx, sc, ctx, read)
}

/// [`read_and_lock`] with locks that may have a time limit.
pub(super) fn read_and_lock_with<R>(
    mut locks: ReadLocks,
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    ctx: EvalCtx<'_>,
    mut read: impl FnMut(&mut ConcurrentTx) -> Result<R, SqlError>,
) -> Result<R, SqlError> {
    if !locks_reads(ctx.config.isolation_level) {
        return read(tx);
    }
    let before = StateBefore::of(ctx.config, ctx.user_vars);
    loop {
        locks.begin_attempt(tx, sc);
        let (result, log) = record(|| read(tx));
        if locks.lock(tx, sc, ctx.config, ctx.cancel_flag, log)? {
            return result;
        }
        before.restore(ctx.config, ctx.user_vars);
    }
}

/// What a statement leaves in the session besides its result.
pub(super) struct StateBefore {
    user_vars: Option<UserVars>,
    warnings: usize,
}

impl StateBefore {
    pub(super) fn of(config: &SessionConfig, user_vars: Option<&RefCell<UserVars>>) -> Self {
        Self {
            user_vars: user_vars.map(|vars| vars.borrow().clone()),
            warnings: config.functions.warning_count(),
        }
    }

    pub(super) fn restore(&self, config: &SessionConfig, user_vars: Option<&RefCell<UserVars>>) {
        if let (Some(vars), Some(before)) = (user_vars, &self.user_vars) {
            vars.borrow_mut().clone_from(before);
        }
        config.functions.truncate_warnings(self.warnings);
    }
}

fn table_id_of(cat: &Catalog, storage_key: &str) -> Option<u32> {
    match cat.persistent_store() {
        Some(store) => store.get_latest_entry(storage_key).map(|e| e.table_id),
        None => (cat.in_memory_tables()?.get(storage_key)).map(|t| t.table_id),
    }
}

/// Announces that the transaction is going to change rows of the table, which waits for whoever
/// has locked all of it.
pub(super) fn lock_table_for_write(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
    timeout: Duration,
    cancel_flag: Option<&AtomicBool>,
) -> Result<(), SqlError> {
    if tx.written_tables.contains(&table_id) {
        return Ok(());
    }
    let key = LockKey::Table { table_id };
    let mode = LockMode::IntentExclusive;
    acquire_tx_lock_mode(tx, sc, key, mode, timeout, cancel_flag)?;
    note_written(tx, table_id);
    Ok(())
}

/// [`lock_table_for_write`] without waiting. Returns whether the lock is there.
pub(super) fn try_lock_table_for_write(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    table_id: u32,
) -> Result<bool, SqlError> {
    if tx.written_tables.contains(&table_id) {
        return Ok(true);
    }
    let key = LockKey::Table { table_id };
    let got = try_acquire_tx_lock_mode(tx, sc, key, LockMode::IntentExclusive)?;
    if got == TryLockResult::Contended {
        return Ok(false);
    }
    note_written(tx, table_id);
    Ok(true)
}

fn note_written(tx: &mut ConcurrentTx, table_id: u32) {
    tx.written_tables.push(table_id);
    // It stays when the statement fails: a later one would not ask for it again.
    (tx.write_buf).unrecord_stmt_lock(&LockKey::Table { table_id });
}

impl Session {
    /// [`read_and_lock`] for a part of a statement that runs in the open transaction.
    pub(super) fn read_and_lock<R>(
        &mut self,
        mut read: impl FnMut(&mut Self) -> Result<R, SqlError>,
    ) -> Result<R, SqlError> {
        let sc = match &self.catalog {
            CatalogBackend::Shared(sc) if locks_reads(self.config.isolation_level) => sc.clone(),
            _ => return read(self),
        };
        let before = StateBefore::of(&self.config, Some(&self.user_vars));
        let mut locks = ReadLocks::default();
        loop {
            let Some(ActiveTxState::Concurrent(tx)) = self.active_tx.as_ref().map(|t| &t.state)
            else {
                return read(self);
            };
            locks.begin_attempt(tx, &sc);
            let (result, log) = record(|| read(self));
            let Some(ActiveTxState::Concurrent(tx)) = self.active_tx.as_mut().map(|t| &mut t.state)
            else {
                return result;
            };
            if locks.lock(tx, &sc, &self.config, self.cancel_flag.as_deref(), log)? {
                return result;
            }
            before.restore(&self.config, Some(&self.user_vars));
        }
    }
}
