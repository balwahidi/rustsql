//! What an account may do. A session asks with the user and the host of its account.

use std::net::{IpAddr, Ipv4Addr};

use super::changes::Name;
use super::{Account, AccountMap, AccountStore, DEFAULT_ACCOUNT_HOST, Privilege};
use crate::error::{Span, SqlError};

fn needs(privileges: &str, span: Option<Span>) -> SqlError {
    SqlError::privilege_required(privileges, span)
}

impl Account {
    fn has(&self, db: Option<&str>, table: Option<&str>, required: Privilege) -> bool {
        self.effective_privs(db, table).contains(required)
    }
}

impl AccountStore {
    /// The account whose privileges a session of `username@host` has: that very account or, in a
    /// session that did not log in, the one that a login from `host` would get.
    fn session_account<'a>(
        &self,
        accounts: &'a AccountMap,
        username: &str,
        host: &str,
    ) -> Option<&'a Account> {
        let exact = self.exact_account(accounts, username, host);
        if exact.is_some() || self.login.is_some() {
            return exact;
        }
        let peer = if host.eq_ignore_ascii_case("localhost") {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            host.parse().ok()?
        };
        accounts.get(&Self::find_best_matching_key(accounts, username, peer)?)
    }

    /// The account with this very host, unless the session has to set a new password first.
    fn exact_account<'a>(
        &self,
        accounts: &'a AccountMap,
        username: &str,
        host: &str,
    ) -> Option<&'a Account> {
        if self.must_change_password() {
            return None;
        }
        // Old trigger definers may have the host in another case.
        accounts.get(&(username.to_owned(), host.to_ascii_lowercase()))
    }

    /// The privileges of a session on `(db, table)`, with those of the levels above.
    pub(crate) fn privileges_on(
        &self,
        username: &str,
        host: &str,
        db: Option<&str>,
        table: Option<&str>,
    ) -> Privilege {
        let inner = self.lock();
        (self.session_account(&inner.accounts, username, host))
            .map_or(Privilege::NONE, |a| a.effective_privs(db, table))
    }

    /// The columns of a table on which a session has privileges of their own.
    pub(crate) fn column_privileges(
        &self,
        username: &str,
        host: &str,
        db: &str,
        table: &str,
    ) -> Vec<(String, Privilege)> {
        let inner = self.lock();
        let Some(acct) = self.session_account(&inner.accounts, username, host) else {
            return Vec::new();
        };
        (acct.columns_of(db, table))
            .map(|(name, privs)| (name.to_owned(), privs))
            .collect()
    }

    /// The host that messages about a table or a column name: where the client is.
    pub(crate) fn client_host<'a>(&'a self, username: &str, host: &'a str) -> &'a str {
        (self.login.as_ref())
            .filter(|login| login.user.username == username && login.user.host == host)
            .map_or(host, |login| &login.client_host)
    }

    /// `... command denied to user ...` (1142)
    pub(crate) fn command_denied(
        &self,
        command: &str,
        username: &str,
        host: &str,
        table: &str,
    ) -> SqlError {
        SqlError::command_denied_for_host(
            command,
            username,
            self.client_host(username, host),
            table,
        )
    }

    /// Checks whether `user@host` holds `required` privilege on `(db, table)`.
    /// Returns MySQL `1142 / 42000` (`... command denied to user '...'@'127.0.0.1'`) on failure.
    pub fn check_privilege(
        &self,
        username: &str,
        host: &str,
        db: Option<&str>,
        table: Option<&str>,
        required: Privilege,
        command: &str,
    ) -> Result<(), SqlError> {
        if (self.privileges_on(username, host, db, table)).contains(required) {
            Ok(())
        } else {
            Err(self.command_denied(command, username, host, table.unwrap_or("")))
        }
    }

    /// Checks that a session has all of `needed` on a table or, where a column can have it, on some
    /// column of the table. The error names what is missing.
    pub(crate) fn check_table(
        &self,
        username: &str,
        host: &str,
        (db, table): (&str, &str),
        needed: Privilege,
    ) -> Result<(), SqlError> {
        let missing = {
            let inner = self.lock();
            let held = (self.session_account(&inner.accounts, username, host)).map_or(
                Privilege::NONE,
                |a| {
                    (a.columns_of(db, table)).fold(
                        a.effective_privs(Some(db), Some(table)),
                        |held, (_, privs)| held | privs,
                    )
                },
            );
            needed.difference(held)
        };
        if missing.is_empty() {
            return Ok(());
        }
        Err(self.command_denied(&missing.names(), username, host, table))
    }

    /// `UPDATE` of a column in a statement with several tables: 1143 even if the table has no
    /// column that the session may change.
    pub(crate) fn check_column_update(
        &self,
        username: &str,
        host: &str,
        (db, table): (&str, &str),
        column: &str,
    ) -> Result<(), SqlError> {
        let on_table = self.privileges_on(username, host, Some(db), Some(table));
        let on_columns = self.column_privileges(username, host, db, table);
        if on_table.contains(Privilege::UPDATE)
            || (on_columns.iter()).any(|(name, privs)| {
                name.eq_ignore_ascii_case(column) && privs.contains(Privilege::UPDATE)
            })
        {
            return Ok(());
        }
        let host = self.client_host(username, host);
        Err(SqlError::column_denied(
            "UPDATE", username, host, column, table,
        ))
    }

    /// Whether the exact account may lock rows of a table for a change (`SELECT ... FOR UPDATE`).
    pub(crate) fn may_lock_rows(
        &self,
        username: &str,
        host: &str,
        (db, table): (&str, &str),
    ) -> bool {
        const CHANGES: Privilege =
            Privilege(Privilege::UPDATE.0 | Privilege::DELETE.0 | Privilege::LOCK_TABLES.0);
        let inner = self.lock();
        (self.exact_account(&inner.accounts, username, host)).is_some_and(|a| {
            (a.effective_privs(Some(db), Some(table))).intersects(CHANGES)
                || (a.columns_of(db, table)).any(|(_, privs)| privs.contains(Privilege::UPDATE))
        })
    }

    /// Whether a session has rights on single columns of some table.
    pub(crate) fn has_column_privileges(&self, username: &str, host: &str) -> bool {
        let inner = self.lock();
        (self.session_account(&inner.accounts, username, host))
            .is_some_and(|a| !a.column_privs.is_empty())
    }

    /// `LOCK TABLES`: `Ok(false)` if `SELECT` on the table is missing, an error if `LOCK TABLES` on
    /// the database is.
    pub(crate) fn may_lock_table(
        &self,
        username: &str,
        host: &str,
        (db, table): (&str, &str),
        write: bool,
        span: Option<Span>,
    ) -> Result<bool, SqlError> {
        let inner = self.lock();
        let Some(acct) = self.session_account(&inner.accounts, username, host) else {
            return Err(SqlError::db_access_denied(username, host, db, span));
        };
        let on_table = acct.effective_privs(Some(db), Some(table));
        if acct.state.granted_before_v4
            && on_table.contains(match write {
                true => Privilege::SELECT | Privilege::UPDATE,
                false => Privilege::SELECT,
            })
        {
            return Ok(true);
        }
        if !acct.has(Some(db), None, Privilege::LOCK_TABLES) {
            return Err(SqlError::db_access_denied(username, host, db, span));
        }
        Ok(on_table.contains(Privilege::SELECT))
    }

    /// Returns true if `user@host` holds `GRANT_OPTION` on `(db, table)` (or globally).
    pub fn has_grant_option(
        &self,
        username: &str,
        host: &str,
        db: Option<&str>,
        table: Option<&str>,
    ) -> bool {
        (self.privileges_on(username, host, db, table)).contains(Privilege::GRANT_OPTION)
    }

    /// Fails unless `user@host` may grant or revoke `privs` on `(db, table)` and `columns` of it:
    /// that takes `GRANT OPTION` and the privileges themselves. `SUPER` has its own rule.
    pub(crate) fn check_delegation(
        &self,
        username: &str,
        host: &str,
        (db, table): (Option<&str>, Option<&str>),
        privs: Privilege,
        columns: &[(&str, Privilege)],
    ) -> Result<(), SqlError> {
        let inner = self.lock();
        let acct = self.session_account(&inner.accounts, username, host);
        let held = acct.map_or(Privilege::NONE, |a| a.effective_privs(db, table));
        let mut missing = (privs | Privilege::GRANT_OPTION)
            .difference(held)
            .difference(Privilege::SUPER);
        for (column, wanted) in columns {
            let (mut own, mut of_others) = (held, held);
            for (name, privs) in (acct.into_iter())
                .flat_map(|a| a.columns_of(db.unwrap_or_default(), table.unwrap_or_default()))
            {
                of_others |= privs;
                if name.eq_ignore_ascii_case(column) {
                    own |= privs;
                }
            }
            let lacks = wanted.difference(own);
            if missing.is_empty() && !lacks.is_empty() && of_others.contains(lacks) {
                return Err(SqlError::column_denied(
                    &lacks.names(),
                    username,
                    self.client_host(username, host),
                    column,
                    table.unwrap_or_default(),
                ));
            }
            missing |= lacks;
        }
        if missing.is_empty() {
            return Ok(());
        }
        Err(match (db, table) {
            (None, _) => SqlError::access_denied_for_host(username, host, true),
            (Some(db), None) => SqlError::db_access_denied(username, host, db, None),
            (Some(_), Some(table)) => {
                let mut names = missing.names();
                if missing.contains(Privilege::GRANT_OPTION) {
                    if !names.is_empty() {
                        names.push_str(", ");
                    }
                    names.push_str("GRANT");
                }
                self.command_denied(&names, username, host, table)
            }
        })
    }

    /// Fails unless `user@host` may change the account `target`: an account that can do more than
    /// others is changed only by one that can do the same.
    pub(crate) fn check_may_change(
        &self,
        username: &str,
        host: &str,
        target: Name<'_>,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        let inner = self.lock();
        let is_bootstrap = |user: &str, host: &str| {
            matches!(host, DEFAULT_ACCOUNT_HOST | "::1")
                && inner.bootstrap_user.as_deref() == Some(user)
        };
        let holder = (self.exact_account(&inner.accounts, username, host))
            .map_or(Privilege::NONE, |a| a.global_privs);
        let of_target = (inner
            .accounts
            .get(&(target.0.to_owned(), target.1.to_owned())))
        .map_or(Privilege::NONE, |a| a.global_privs);
        if holder.contains(Privilege::SUPER) || is_bootstrap(username, host) {
            return Ok(());
        }
        if of_target.contains(Privilege::SUPER) || is_bootstrap(target.0, target.1) {
            return Err(SqlError::super_privilege_required(span));
        }
        if of_target.contains(Privilege::SYSTEM_USER) && !holder.contains(Privilege::SYSTEM_USER) {
            return Err(needs("SYSTEM_USER", span));
        }
        Ok(())
    }

    /// Fails with 1227 unless `user@host` holds `privilege` on `*.*`.
    pub(crate) fn check_global(
        &self,
        username: &str,
        host: &str,
        privilege: Privilege,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        if (self.privileges_on(username, host, None, None)).contains(privilege) {
            Ok(())
        } else {
            Err(needs(&privilege.names(), span))
        }
    }

    /// Whether the exact account `(username, host)` holds all of `required` on `*.*`.
    pub(crate) fn has_global(&self, username: &str, host: &str, required: Privilege) -> bool {
        let inner = self.lock();
        (self.exact_account(&inner.accounts, username, host))
            .is_some_and(|a| a.global_privs.contains(required))
    }

    /// Returns true if the exact `(username, host)` account exists and holds `required` privilege
    /// on `(db, table)`.
    pub fn has_privilege(
        &self,
        username: &str,
        host: &str,
        db: Option<&str>,
        table: Option<&str>,
        required: Privilege,
    ) -> bool {
        let inner = self.lock();
        (self.exact_account(&inner.accounts, username, host))
            .is_some_and(|a| a.has(db, table, required))
    }

    /// Returns true if the exact `(username, host)` account exists in this store.
    pub fn account_exists(&self, username: &str, host: &str) -> bool {
        (self.lock().accounts).contains_key(&(username.to_owned(), host.to_ascii_lowercase()))
    }

    /// Returns true if `(username, host)` holds `required` on at least one table in `db`.
    pub fn has_privilege_on_any_table_in_db(
        &self,
        username: &str,
        host: &str,
        db: &str,
        required: Privilege,
    ) -> bool {
        let inner = self.lock();
        (self.exact_account(&inner.accounts, username, host)).is_some_and(|a| {
            (a.table_privs.iter())
                .any(|((tdb, _), p)| tdb.eq_ignore_ascii_case(db) && p.contains(required))
        })
    }

    /// Only the configured bootstrap account can delegate SUPER before it has been granted.
    pub(crate) fn is_bootstrap(&self, user: &str, host: &str) -> bool {
        matches!(host, DEFAULT_ACCOUNT_HOST | "::1")
            && self.lock().bootstrap_user.as_deref() == Some(user)
    }

    /// Returns true if the exact `(username, host)` account holds global `Privilege::SUPER`
    /// (NOT merely `GRANT_OPTION`). Never falls back to another host's account if the connection's
    /// account was dropped.
    pub fn has_super(&self, username: &str, host: &str) -> bool {
        self.has_global(username, host, Privilege::SUPER)
    }

    /// Returns true if the exact `(username, host)` account may run `SHUTDOWN`.
    pub fn has_shutdown(&self, username: &str, host: &str) -> bool {
        self.has_global(username, host, Privilege::SHUTDOWN)
    }

    /// Whether the exact account may change the settings of the server and see its statistics:
    /// `SUPER` or `SYSTEM_VARIABLES_ADMIN`.
    pub fn has_super_or_admin(&self, username: &str, host: &str) -> bool {
        self.has_super(username, host)
            || self.has_global(username, host, Privilege::SYSTEM_VARIABLES_ADMIN)
    }

    /// Whether the exact account may connect when `max_connections` are reached.
    pub(crate) fn has_connection_admin(&self, username: &str, host: &str) -> bool {
        self.has_super(username, host)
            || self.has_global(username, host, Privilege::CONNECTION_ADMIN)
    }

    /// Whether the exact account may see what the threads of others do.
    pub(crate) fn sees_all_threads(&self, username: &str, host: &str) -> bool {
        self.has_super(username, host) || self.has_global(username, host, Privilege::PROCESS)
    }

    /// Whether the exact account may end the threads of the account `target`.
    pub(crate) fn may_kill_threads_of(&self, username: &str, host: &str, target: Name<'_>) -> bool {
        self.has_super(username, host)
            || self.has_global(username, host, Privilege::CONNECTION_ADMIN)
                && (self.has_global(username, host, Privilege::SYSTEM_USER)
                    || !self.has_global(target.0, target.1, Privilege::SYSTEM_USER)
                        && !self.has_super(target.0, target.1))
    }

    /// Returns true if `user@host` has any privilege visible on `(db, table)` (used for `SHOW TABLES`).
    pub fn has_any_table_privilege(
        &self,
        username: &str,
        host: &str,
        db: &str,
        table: &str,
    ) -> bool {
        self.has_any_privilege_on_table(username, host, db, table)
            || !self.column_privileges(username, host, db, table).is_empty()
    }

    /// The same without those that are only on columns of it, as `SHOW CREATE TABLE` needs.
    pub(crate) fn has_any_privilege_on_table(
        &self,
        username: &str,
        host: &str,
        db: &str,
        table: &str,
    ) -> bool {
        const OF_TABLES: Privilege =
            Privilege(Privilege::ALL_TABLE.0 | Privilege::GRANT_OPTION.0 | Privilege::SUPER.0);
        (self.privileges_on(username, host, Some(db), Some(table))).intersects(OF_TABLES)
    }

    /// Returns true if `user@host` has any privilege on database `db` (global, DB-level, or on
    /// any table inside `db`). Used for `SHOW DATABASES`, `USE db`, `COM_INIT_DB`, and
    /// `INFORMATION_SCHEMA.SCHEMATA`.
    pub fn has_any_database_privilege(&self, username: &str, host: &str, db: &str) -> bool {
        let inner = self.lock();
        (self.session_account(&inner.accounts, username, host))
            .is_some_and(|a| a.has_any_database_priv(db))
    }

    /// Checks whether `user@host` holds `required` database-level (or global) privilege on `db`.
    /// Returns MySQL `1044 / 42000` (`Access denied for user '...'@'...' to database '...'`) on failure.
    pub fn check_database_privilege(
        &self,
        username: &str,
        host: &str,
        db: &str,
        required: Privilege,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        if (self.privileges_on(username, host, Some(db), None)).contains(required) {
            Ok(())
        } else {
            Err(SqlError::db_access_denied(username, host, db, span))
        }
    }
}
