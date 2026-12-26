//! The session rules that clients set up with `SET` and `START TRANSACTION`: transaction
//! characteristics, `sql_select_limit`, safe updates and the statement environment.

use super::sysvars;
use super::{
    CatalogBackend, IsolationLevel, Session, StatementKindFlags, WarningEntry, parse_isolation,
};
use crate::ast::{
    BinaryOp, Expr, ExprKind, InsertMode, LimitClause, LimitParam, SelectLockClause,
    SelectLockMode, SelectLockWait, SetScope, Statement,
};
use crate::catalog::TableSchema;
use crate::error::Span;
use crate::error::{ErrorCategory, SqlError};
use crate::exec::lock_clauses;
use crate::stmt_env;

/// Transaction characteristics of a session.
#[derive(Debug, Default)]
pub(super) struct TxOptions {
    /// The running transaction is `READ ONLY`.
    read_only: bool,
    /// Set without a scope: for the next transaction only.
    next_read_only: Option<bool>,
    next_isolation: Option<(IsolationLevel, Option<&'static str>)>,
    /// The session's level while a transaction runs with another one.
    restore_isolation: Option<(IsolationLevel, Option<&'static str>)>,
    /// `COMMIT RELEASE`: the server closes the connection after the reply.
    release: bool,
}

fn client_error(errno: u16, sqlstate: &'static str, message: &str) -> SqlError {
    SqlError::new(ErrorCategory::Unsupported, errno, sqlstate, message, None)
}

/// The statements that start a transaction, or are one by themselves.
fn starts_transaction(stmt: &Statement<'_>) -> bool {
    // A query without a table starts no transaction.
    if let Statement::Select(s) = stmt {
        return s.from.is_some();
    }
    matches!(
        stmt,
        Statement::Union(_)
            | Statement::Insert(_)
            | Statement::Update(_)
            | Statement::MultiUpdate(_)
            | Statement::Delete(_)
            | Statement::MultiDelete(_)
            | Statement::LoadData(_)
            | Statement::Begin
            | Statement::BeginConsistentSnapshot
    )
}

fn writes_rows(stmt: &Statement<'_>) -> bool {
    matches!(
        stmt,
        Statement::Insert(_)
            | Statement::Update(_)
            | Statement::MultiUpdate(_)
            | Statement::Delete(_)
            | Statement::MultiDelete(_)
            | Statement::LoadData(_)
    )
}

impl Session {
    /// Whether the client asked to be disconnected (`COMMIT RELEASE`).
    pub(crate) fn release_requested(&self) -> bool {
        self.tx_options.release
    }

    pub(super) fn reset_tx_options(&mut self) {
        self.tx_options = TxOptions::default();
    }

    /// Sets the statement's environment, runs it and collects its warnings.
    pub(super) fn with_stmt_env<T>(
        &mut self,
        stmt: StatementKindFlags,
        run: impl FnOnce(&mut Self) -> Result<T, SqlError>,
    ) -> Result<T, SqlError> {
        let mut env = self.config.stmt_env(stmt.writes);
        let outer_limit = self.begin_statement_limit(stmt);
        // Statements that rewrite a table keep stored values as they are.
        if stmt.rewrites_table {
            env.tz_offset_us = 0;
        }
        let guard = stmt_env::enter(env);
        let memory = self.config.memory.clone();
        let _memory = crate::memory::enter(&memory, self.config.max_spill_bytes);
        // The client has the last one, or does not want it any more.
        memory.result_is_gone();
        let result = self.enter_temporary().and_then(|_temporary| {
            stmt_env::take_warnings();
            if stmt.rewrites_table {
                run(self)
            } else {
                self.convert_buffered_rows().and_then(|()| run(self))
            }
        });
        self.config.statement = outer_limit;
        // A deadlock ends the whole transaction, wherever it was found.
        if result.as_ref().is_err_and(|err| err.errno == 1213) && self.trigger_stack.depth == 0 {
            self.active_tx = None;
        }
        drop(guard);
        let variables = self.user_vars.borrow().memory_bytes();
        if variables != memory.variable_bytes() {
            // Big ones have been counted when they were set.
            let _ = memory.hold_variables(variables);
        }
        self.collect_env_warnings();
        result
    }

    pub(super) fn collect_env_warnings(&mut self) {
        let warnings = &mut self.last_warnings;
        // The error that ended the statement comes last.
        let has_failed = warnings.last().is_some_and(|last| last.level == "Error");
        let end = warnings.len() - usize::from(has_failed);
        warnings.splice(
            end..end,
            stmt_env::take_warnings()
                .into_iter()
                .map(|(level, code, message)| WarningEntry {
                    level,
                    code,
                    message,
                }),
        );
    }

    /// Applies the transaction characteristics in force and refuses writes in a `READ ONLY`
    /// transaction.
    pub(super) fn apply_tx_rules(&mut self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        if self.config.has_mode(sysvars::MODE_ONLY_FULL_GROUP_BY) {
            self.check_full_group_by(stmt)?;
        }
        let idle = self.active_tx.is_none();
        if idle && let Some((level, alias)) = self.tx_options.restore_isolation.take() {
            self.config.set_isolation(level, alias);
        }
        let explicit = match stmt {
            Statement::StartTransaction { read_only, .. } => Some(*read_only),
            _ => None,
        };
        if explicit.is_some() || starts_transaction(stmt) {
            // `START TRANSACTION` ends a running transaction before the next one begins.
            let begins = idle
                || matches!(
                    stmt,
                    Statement::Begin
                        | Statement::BeginConsistentSnapshot
                        | Statement::StartTransaction { .. }
                );
            if begins {
                let session = self.config.var_bool("transaction_read_only");
                let next = self.tx_options.next_read_only.take();
                self.tx_options.read_only = explicit.or(next).unwrap_or(session);
                if let Some((level, alias)) = self.tx_options.next_isolation.take() {
                    let before = self.config.isolation_level;
                    let before_alias = self.config.isolation_alias();
                    self.tx_options.restore_isolation = Some((before, before_alias));
                    self.config.set_isolation(level, alias);
                }
            }
        }
        let locks_for_write = matches!(
            stmt,
            Statement::Select(s) if lock_clauses::locks_for_update(s)
        );
        let read_only = if writes_rows(stmt) || (locks_for_write && !idle) {
            self.tx_options.read_only && !self.changes_only_temporary(stmt)
        } else if is_temporary_ddl(stmt) {
            // These do not commit first.
            self.tx_options.read_only
        } else if Self::is_mutating_stmt(stmt) || matches!(stmt, Statement::LockTables(_)) {
            // A data definition statement commits first, so only the session's mode counts.
            Self::is_mutating_stmt(stmt) && self.config.var_bool("transaction_read_only")
        } else {
            false
        };
        if read_only {
            return Err(client_error(
                1792,
                "25006",
                "Cannot execute statement in a READ ONLY transaction.",
            ));
        }
        Ok(())
    }

    pub(super) fn exec_set_transaction(
        &mut self,
        scope: Option<SetScope>,
        isolation: Option<&str>,
        read_only: Option<bool>,
        span: Span,
    ) -> Result<(), SqlError> {
        let isolation = isolation.and_then(parse_isolation);
        match scope {
            None => {
                if self.active_tx.is_some() {
                    return Err(client_error(
                        1568,
                        "25001",
                        "Transaction characteristics can't be changed while a transaction is in progress",
                    ));
                }
                if let Some((level, alias)) = isolation {
                    self.check_replica_isolation(level)?;
                    self.tx_options.next_isolation = Some((level, alias));
                }
                if read_only.is_some() {
                    self.tx_options.next_read_only = read_only;
                }
            }
            Some(SetScope::Session) => {
                if let Some((level, alias)) = isolation {
                    self.check_replica_isolation(level)?;
                    self.config.set_isolation(level, alias);
                    self.tx_options.next_isolation = None;
                    self.tx_options.restore_isolation = None;
                }
                if let Some(read_only) = read_only {
                    self.config
                        .vars
                        .insert("transaction_read_only", u8::from(read_only).to_string());
                    self.tx_options.next_read_only = None;
                }
            }
            Some(SetScope::Global) => {
                if !self.caller_is_super_or_admin() {
                    return Err(SqlError::system_variables_admin_required(Some(span)));
                }
                if let Some((level, alias)) = isolation {
                    let name = alias.unwrap_or(level.sysvar_str());
                    self.config
                        .globals
                        .set("transaction_isolation", Some(name.to_owned()));
                }
                if let Some(read_only) = read_only {
                    self.config.globals.set(
                        "transaction_read_only",
                        Some(u8::from(read_only).to_string()),
                    );
                }
            }
            Some(SetScope::Persist | SetScope::PersistOnly) => {
                return Err(SqlError::unsupported(
                    "SET PERSIST TRANSACTION is not supported",
                    Some(span),
                ));
            }
        }
        Ok(())
    }

    /// `COMMIT` or `ROLLBACK` with its `CHAIN` and `RELEASE` clauses, or `completion_type`.
    pub(super) fn end_transaction(
        &mut self,
        commit: bool,
        chain: Option<bool>,
        release: Option<bool>,
    ) -> Result<(), SqlError> {
        let completion = self.config.var("completion_type").into_owned();
        let chain = chain.unwrap_or(completion == "CHAIN" && release != Some(true));
        let release = release.unwrap_or(completion == "RELEASE" && !chain);
        if commit {
            self.commit_active_tx()?;
        } else {
            self.active_tx = None;
            self.end_temporary(false);
        }
        if chain {
            // The next transaction has the characteristics of this one.
            self.begin_transaction(false)?;
        }
        self.tx_options.release |= release;
        Ok(())
    }

    /// The `LIMIT` that `sql_select_limit` puts on a top-level query without one.
    pub(super) fn select_limit(&self) -> Option<LimitClause> {
        let limit = self.config.vars.get("sql_select_limit")?;
        let count = usize::try_from(limit.parse::<u64>().ok()?).ok()?;
        (count != usize::MAX).then_some(LimitClause {
            count: LimitParam::Lit(count),
            offset: LimitParam::Lit(0),
        })
    }

    /// `sql_safe_updates`: an `UPDATE` or `DELETE` needs a `LIMIT` or a condition on a key.
    pub(super) fn check_safe_update(&mut self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        if !self.config.var_bool("sql_safe_updates") {
            return Ok(());
        }
        let (table, condition, limited) = match stmt {
            Statement::Update(u) => (&u.table, u.where_clause.as_ref(), u.limit.is_some()),
            Statement::Delete(d) => (&d.table, d.where_clause.as_ref(), d.limit.is_some()),
            _ => return Ok(()),
        };
        if limited {
            return Ok(());
        }
        let (_, _, schema) = self.lookup_table_schema(table, false)?;
        if condition.is_some_and(|c| uses_key(c, &schema)) {
            return Ok(());
        }
        Err(client_error(
            1175,
            "HY000",
            "You are using safe update mode and you tried to update a table without a WHERE that uses a KEY column. ",
        ))
    }

    /// `sql_require_primary_key`.
    pub(super) fn check_required_key(&self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        if let Statement::CreateTable(c) = stmt
            && c.like.is_none()
            && c.table_pk.is_empty()
            && !c.columns.iter().any(|col| col.primary_key)
            && self.config.var_bool("sql_require_primary_key")
        {
            return Err(client_error(
                3750,
                "HY000",
                "Unable to create or change a table without a primary key, when the system variable 'sql_require_primary_key' is set. Add a primary key to the table or unset this variable to avoid this message. Note that tables without a primary key can cause performance problems in row-based replication, so please consult your DBA before changing this setting.",
            ));
        }
        Ok(())
    }

    /// Offsets from UTC need the stored form of rows to be separate from the values.
    pub(super) fn check_time_zone_backend(&self, offset_us: i64) -> Result<(), SqlError> {
        let persistent = match &self.catalog {
            CatalogBackend::Shared(sc) => sc.has_data_directory(),
            CatalogBackend::Owned(cat) => cat.persistent_store().is_some(),
        };
        if offset_us != 0 && !persistent {
            return Err(SqlError::unsupported(
                "A time_zone other than UTC needs a data directory",
                None,
            ));
        }
        Ok(())
    }
}

/// `CREATE TEMPORARY TABLE` and `DROP TEMPORARY TABLE`.
fn is_temporary_ddl(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::CreateTable(create) => create.temporary,
        Statement::DropTable { temporary, .. } => *temporary,
        _ => false,
    }
}

/// What [`Session::with_stmt_env`] needs to know about a statement.
pub(super) fn flags(stmt: &Statement<'_>) -> StatementKindFlags {
    StatementKindFlags {
        query: matches!(
            stmt,
            Statement::Select(_) | Statement::Union(_) | Statement::Explain { .. }
        ),
        changes_rows: writes_rows(stmt) && !matches!(stmt, Statement::LoadData(_)),
        writes: match stmt {
            Statement::Insert(i) => i.mode != InsertMode::Ignore,
            _ => writes_rows(stmt),
        },
        rewrites_table: matches!(
            stmt,
            Statement::AlterTable(_)
                | Statement::CreateIndex(_)
                | Statement::DropIndex(_)
                | Statement::AnalyzeTable { .. }
                | Statement::BackupDatabase { .. }
        ),
    }
}

/// [`flags`] of `LOAD DATA LOCAL`.
pub(super) fn load_flags() -> StatementKindFlags {
    StatementKindFlags {
        query: false,
        changes_rows: false,
        writes: true,
        rewrites_table: false,
    }
}

/// The clause that a table without one gets under `SERIALIZABLE`.
pub(super) fn share_lock() -> SelectLockClause {
    SelectLockClause {
        mode: SelectLockMode::Share,
        wait: SelectLockWait::Wait,
        span: Span::new(0, 0, 1, 1),
    }
}

/// Whether `condition` restricts the first column of an index.
fn uses_key(condition: &Expr<'_>, schema: &TableSchema) -> bool {
    let is_key = |e: &Expr<'_>| {
        let ExprKind::Column { column, .. } = &e.kind else {
            return false;
        };
        let Some(i) = schema
            .columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(column.name.as_ref()))
        else {
            return false;
        };
        schema.pk_cols().first() == Some(&i)
            || schema.indexes.iter().any(|x| x.columns.first() == Some(&i))
    };
    let is_value = |e: &Expr<'_>| !matches!(e.kind, ExprKind::Column { .. });
    match &condition.kind {
        ExprKind::Binary { op, left, right } => match op {
            BinaryOp::And => uses_key(left, schema) || uses_key(right, schema),
            BinaryOp::Or => uses_key(left, schema) && uses_key(right, schema),
            BinaryOp::Eq
            | BinaryOp::NullSafeEq
            | BinaryOp::Lt
            | BinaryOp::LtEq
            | BinaryOp::Gt
            | BinaryOp::GtEq => {
                (is_key(left) && is_value(right)) || (is_key(right) && is_value(left))
            }
            _ => false,
        },
        ExprKind::Between {
            expr,
            negated: false,
            ..
        }
        | ExprKind::InList {
            expr,
            negated: false,
            ..
        } => is_key(expr),
        _ => false,
    }
}
