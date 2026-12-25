//! `CREATE USER`, `ALTER USER`, `DROP USER`, `GRANT` and `REVOKE`: every change is made on a copy
//! of the accounts, which takes their place only once the file has it. So a statement about several
//! accounts changes all of them or none, and a change that cannot be saved does not take effect.

use std::collections::BTreeMap;
use std::io;

use super::file::{persist_accounts_atomic_versioned, version_to_write};
use super::privileges::GrantLevel;
use super::{
    Account, AccountMap, AccountStore, Credential, PasswordLifetime, Privilege, RequireTls,
    compute_password_stage2, unix_now,
};
use crate::ast::{AccountOptions, PasswordExpiry};
use crate::error::{ErrorCategory, Span, SqlError};

/// The host of an account that is named without one, as in MySQL.
pub(crate) const ANY_HOST: &str = "%";

/// An account in a statement, with its host.
pub(crate) type Name<'a> = (&'a str, &'a str);

/// The new password of an account.
#[derive(Clone, Copy)]
pub(crate) struct NewPassword<'a> {
    pub name: Name<'a>,
    pub password: Option<&'a str>,
    /// `REPLACE 'current password'`
    pub current: Option<&'a str>,
    pub span: Option<Span>,
}

fn key((user, host): Name<'_>) -> (String, String) {
    (user.to_owned(), host.to_owned())
}

/// `Operation CREATE USER failed for 'a'@'%','b'@'%'`
fn operation_failed(operation: &str, names: &[Name<'_>], span: Option<Span>) -> SqlError {
    let list: Vec<String> = (names.iter())
        .map(|(user, host)| format!("'{user}'@'{host}'"))
        .collect();
    SqlError::new(
        ErrorCategory::Auth,
        1396,
        "HY000",
        format!("Operation {operation} failed for {}", list.join(",")),
        span,
    )
}

fn no_such_grant((user, host): Name<'_>, table: Option<&str>, span: Option<Span>) -> SqlError {
    let base = format!("There is no such grant defined for user '{user}' on host '{host}'");
    let (errno, message) = match table {
        Some(table) => (1147, format!("{base} on table '{table}'")),
        None => (1141, base),
    };
    SqlError::new(ErrorCategory::Auth, errno, "42000", message, span)
}

fn check_name((user, host): Name<'_>, span: Option<Span>) -> Result<(), SqlError> {
    for (text, what, max) in [(user, "user name", 32), (host, "host name", 255)] {
        if text.chars().count() > max {
            return Err(SqlError::new(
                ErrorCategory::Syntax,
                1470,
                "HY000",
                format!("String '{text}' is too long for {what} (should be no longer than {max})"),
                span,
            ));
        }
    }
    super::validate_host_pattern(host).map_err(|msg| SqlError::syntax(msg, span))
}

fn no_random(err: String) -> SqlError {
    SqlError::storage(format!("cannot store a password: {err}"))
}

impl Account {
    /// Sets the password, or the requirement on TLS that decides how it is stored.
    fn set_password_and_tls(
        &mut self,
        fast: Option<[u8; 32]>,
        require_tls: Option<&RequireTls>,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        let require = require_tls.unwrap_or(&self.require_tls).clone();
        let salted = !require.is_none();
        match (fast, self.credential.fast()) {
            (Some(fast), _) => {
                self.credential = Credential::new(fast, salted).map_err(no_random)?;
                self.state.password_changed = unix_now();
                self.state.expired = false;
            }
            (None, Some(stored)) if salted => {
                self.credential = Credential::new(*stored, true).map_err(no_random)?;
            }
            (None, None) if !salted => {
                return Err(SqlError::unsupported(
                    "The stored password of this account can only be checked over TLS; \
                     REQUIRE NONE needs a new password (IDENTIFIED BY)",
                    span,
                ));
            }
            _ => {}
        }
        self.require_tls = require;
        Ok(())
    }

    fn apply_options(&mut self, options: &AccountOptions) {
        if let Some(locked) = options.locked {
            self.state.locked = locked;
        }
        let lifetime = match options.expiry {
            None => return,
            Some(PasswordExpiry::Now) => {
                self.state.expired = true;
                return;
            }
            Some(PasswordExpiry::Default) => PasswordLifetime::Default,
            Some(PasswordExpiry::Never) => PasswordLifetime::Never,
            Some(PasswordExpiry::Days(days)) => PasswordLifetime::Days(days),
        };
        self.state.lifetime = lifetime;
        if self.state.password_changed == 0 {
            // Set before the time was recorded: the interval starts now.
            self.state.password_changed = unix_now();
        }
    }
}

impl AccountStore {
    /// Runs `change` on a copy of the accounts and puts the copy in place once it is saved.
    /// `failed` makes the error for a file that cannot be written.
    pub(super) fn change<T, E>(
        &self,
        failed: impl Fn(io::Error) -> E,
        change: impl FnOnce(&mut AccountMap) -> Result<T, E>,
    ) -> Result<T, E> {
        // Sessions ask for their rights all the time, so they do not wait for the disk.
        let _one_at_a_time =
            (self.changes.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let (mut accounts, path, version) = {
            let inner = self.lock();
            (
                inner.accounts.clone(),
                inner.persist_path.clone(),
                version_to_write(inner.format_version),
            )
        };
        let result = change(&mut accounts)?;
        if self.lock().accounts == accounts {
            return Ok(result);
        }
        if let Some(path) = &path {
            persist_accounts_atomic_versioned(path, &accounts, version).map_err(failed)?;
        }
        let mut inner = self.lock();
        inner.accounts = accounts;
        inner.format_version = version;
        Ok(result)
    }

    fn change_sql<T>(
        &self,
        change: impl FnOnce(&mut AccountMap) -> Result<T, SqlError>,
    ) -> Result<T, SqlError> {
        self.change(
            |err| {
                SqlError::storage(format!(
                    "The accounts were not changed, because rustsql.auth cannot be written: {err}"
                ))
            },
            change,
        )
    }

    /// `CREATE USER`. Returns the accounts that `IF NOT EXISTS` left as they are.
    pub(crate) fn create_users<'a>(
        &self,
        users: &[NewPassword<'a>],
        options: &AccountOptions,
        if_not_exists: bool,
    ) -> Result<Vec<Name<'a>>, SqlError> {
        for user in users {
            check_name(user.name, user.span)?;
            if user.password.is_none_or(str::is_empty) {
                return Err(SqlError::empty_password_rejected(user.span));
            }
        }
        let result = self.change_sql(|accounts| {
            let mut existing = Vec::new();
            for user in users {
                if accounts.contains_key(&key(user.name)) {
                    existing.push(user.name);
                    continue;
                }
                let mut acct = Account::new_with_require_tls(
                    user.name.0,
                    user.name.1,
                    user.password.unwrap_or_default(),
                    Privilege::NONE,
                    options.require_tls.clone().unwrap_or_default(),
                )
                .map_err(|msg| SqlError::syntax(msg, user.span))?;
                acct.apply_options(options);
                accounts.insert(key(user.name), acct);
            }
            if existing.is_empty() || if_not_exists {
                Ok(existing)
            } else {
                Err(operation_failed("CREATE USER", &existing, users[0].span))
            }
        })?;
        self.remember_fast_hashes(users);
        Ok(result)
    }

    /// The server has just seen these passwords, so the next login needs no second step.
    fn remember_fast_hashes(&self, users: &[NewPassword<'_>]) {
        for user in users {
            if let Some(password) = user.password {
                self.remember_fast_hash(&key(user.name), &compute_password_stage2(password));
            }
        }
    }

    /// `ALTER USER`. Returns the accounts that `IF EXISTS` did not find.
    pub(crate) fn alter_users<'a>(
        &self,
        users: &[NewPassword<'a>],
        options: &AccountOptions,
        if_exists: bool,
    ) -> Result<Vec<Name<'a>>, SqlError> {
        for user in users {
            if user.password.is_some_and(str::is_empty) {
                return Err(SqlError::empty_password_rejected(user.span));
            }
        }
        let missing = self.change_sql(|accounts| {
            let mut missing = Vec::new();
            for user in users {
                let Some(acct) = accounts.get_mut(&key(user.name)) else {
                    missing.push(user.name);
                    continue;
                };
                if let Some(current) = user.current
                    && !acct.credential.matches(&compute_password_stage2(current))
                {
                    return Err(SqlError::new(
                        ErrorCategory::Auth,
                        3891,
                        "HY000",
                        "Incorrect current password. Specify the correct password which has to be \
                         replaced.",
                        user.span,
                    ));
                }
                acct.set_password_and_tls(
                    user.password.map(compute_password_stage2),
                    options.require_tls.as_ref(),
                    user.span,
                )?;
                acct.apply_options(options);
            }
            if missing.is_empty() || if_exists {
                Ok(missing)
            } else {
                Err(operation_failed("ALTER USER", &missing, users[0].span))
            }
        })?;
        self.remember_fast_hashes(users);
        Ok(missing)
    }

    /// `DROP USER`. Returns the accounts that `IF EXISTS` did not find.
    pub(crate) fn drop_users<'a>(
        &self,
        users: &[Name<'a>],
        if_exists: bool,
        span: Option<Span>,
    ) -> Result<Vec<Name<'a>>, SqlError> {
        self.change_sql(|accounts| {
            let missing: Vec<_> = (users.iter().copied())
                .filter(|name| accounts.remove(&key(*name)).is_none())
                .collect();
            if missing.is_empty() || if_exists {
                Ok(missing)
            } else {
                Err(operation_failed("DROP USER", &missing, span))
            }
        })
    }

    /// `RENAME USER`
    pub(crate) fn rename_users(
        &self,
        pairs: &[(Name<'_>, Name<'_>)],
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        for (_, to) in pairs {
            check_name(*to, span)?;
        }
        self.change_sql(|accounts| {
            let mut failed = Vec::new();
            for &(from, to) in pairs {
                let taken = accounts.contains_key(&key(to));
                match accounts.remove(&key(from)) {
                    Some(mut acct) if !taken => {
                        (acct.username, acct.host) = key(to);
                        accounts.insert(key(to), acct);
                    }
                    _ => failed.push(from),
                }
            }
            if failed.is_empty() {
                Ok(())
            } else {
                Err(operation_failed("RENAME USER", &failed, span))
            }
        })
    }

    /// `GRANT`. `db` and `table` say the level; `columns` are privileges on columns of the table.
    pub(crate) fn grant_to(
        &self,
        users: &[Name<'_>],
        (db, table): (Option<&str>, Option<&str>),
        privs: Privilege,
        columns: &[(&str, Privilege)],
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        self.change_sql(|accounts| {
            for &name in users {
                let acct = accounts.get_mut(&key(name)).ok_or_else(|| {
                    SqlError::new(
                        ErrorCategory::Auth,
                        1410,
                        "42000",
                        "You are not allowed to create a user with GRANT",
                        span,
                    )
                })?;
                match (db, table) {
                    (None, _) => acct.global_privs |= privs,
                    (Some(db), None) => {
                        let known = acct.db_privs.keys().find(|k| k.eq_ignore_ascii_case(db));
                        let entry = known.cloned().unwrap_or_else(|| db.to_owned());
                        *acct.db_privs.entry(entry).or_default() |= privs;
                    }
                    (Some(db), Some(table)) => {
                        let object = acct.table_entry(db, table);
                        if !privs.is_empty() {
                            *acct.table_privs.entry(object.clone()).or_default() |= privs;
                        }
                        for &(column, privs) in columns {
                            let of_table = acct.column_privs.entry(object.clone()).or_default();
                            let known = of_table
                                .keys()
                                .find(|name| name.eq_ignore_ascii_case(column));
                            let name = known.cloned().unwrap_or_else(|| column.to_owned());
                            *of_table.entry(name).or_default() |= privs;
                        }
                    }
                }
                acct.remove_empty_entries();
            }
            Ok(())
        })
    }

    /// `REVOKE`. Returns what `if_exists` (no such grant) or `ignore_unknown` (no such account)
    /// turned from an error into a warning.
    pub(crate) fn revoke_from(
        &self,
        users: &[Name<'_>],
        (db, table): (Option<&str>, Option<&str>),
        privs: Privilege,
        columns: &[(&str, Privilege)],
        (if_exists, ignore_unknown): (bool, bool),
        span: Option<Span>,
    ) -> Result<Vec<SqlError>, SqlError> {
        self.change_sql(|accounts| {
            let mut warnings = Vec::new();
            for &name in users {
                let Some(acct) = accounts.get_mut(&key(name)) else {
                    if !ignore_unknown {
                        return Err(no_such_grant(name, table, span));
                    }
                    warnings.push(unknown_account(name));
                    continue;
                };
                let gone = match acct.state.granted_before_v4 {
                    true => privs.with_what_v4_made_of_it(),
                    false => privs,
                };
                if privs.contains(Privilege::LOCK_TABLES) {
                    acct.state.granted_before_v4 = false;
                }
                let found = match (db, table) {
                    (None, _) => {
                        // `REVOKE ALL ON *.*` takes `GRANT OPTION` too; on a database or a table it
                        // leaves it.
                        let option = match privs.contains(Privilege::ALL) {
                            true => Privilege::GRANT_OPTION,
                            false => Privilege::NONE,
                        };
                        acct.global_privs = acct.global_privs.difference(gone | option);
                        true
                    }
                    (Some(db), None) => {
                        let mut found = false;
                        for (name, privs) in &mut acct.db_privs {
                            if name.eq_ignore_ascii_case(db) {
                                *privs = privs.difference(gone);
                                found = true;
                            }
                        }
                        found
                    }
                    (Some(db), Some(table)) => {
                        let object = acct.table_entry(db, table);
                        // What is revoked from a column has to be there; from a table, anything.
                        let held = (columns.iter()).all(|(column, gone)| {
                            (acct.columns_of(db, table)).any(|(name, privs)| {
                                name.eq_ignore_ascii_case(column) && privs.contains(*gone)
                            })
                        });
                        let on_table = acct.table_privs.get_mut(&object);
                        let on_columns = acct.column_privs.get_mut(&object);
                        let found = held && (on_table.is_some() || on_columns.is_some());
                        if let Some(privs) = on_table.filter(|_| found) {
                            *privs = privs.difference(gone);
                        }
                        for (name, privs) in on_columns.filter(|_| found).into_iter().flatten() {
                            // Revoking a privilege on the table takes it from the columns too.
                            *privs = privs.difference(gone);
                            for (column, gone) in columns {
                                if column.eq_ignore_ascii_case(name) {
                                    *privs = privs.difference(*gone);
                                }
                            }
                        }
                        found
                    }
                };
                acct.remove_empty_entries();
                if !found {
                    let err = no_such_grant(name, table, span);
                    if !if_exists {
                        return Err(err);
                    }
                    warnings.push(err);
                }
            }
            Ok(warnings)
        })
    }

    /// `REVOKE ALL PRIVILEGES, GRANT OPTION FROM ...`
    pub(crate) fn revoke_everything(
        &self,
        users: &[Name<'_>],
        ignore_unknown: bool,
        span: Option<Span>,
    ) -> Result<Vec<SqlError>, SqlError> {
        self.change_sql(|accounts| {
            let mut warnings = Vec::new();
            for &name in users {
                let Some(acct) = accounts.get_mut(&key(name)) else {
                    if !ignore_unknown {
                        return Err(SqlError::new(
                            ErrorCategory::Auth,
                            1269,
                            "HY000",
                            "Can't revoke all privileges for one or more of the requested users",
                            span,
                        ));
                    }
                    warnings.push(unknown_account(name));
                    continue;
                };
                acct.global_privs = Privilege::NONE;
                acct.db_privs = BTreeMap::new();
                acct.table_privs = BTreeMap::new();
                acct.column_privs = BTreeMap::new();
                acct.state.granted_before_v4 = false;
            }
            Ok(warnings)
        })
    }

    /// `SHOW GRANTS`: the heading and the lines.
    pub(crate) fn grants_of(
        &self,
        name: Name<'_>,
        span: Option<Span>,
    ) -> Result<(String, Vec<String>), SqlError> {
        let inner = self.lock();
        let acct =
            (inner.accounts.get(&key(name))).ok_or_else(|| no_such_grant(name, None, span))?;
        let header = format!("Grants for {}@{}", acct.username, acct.host);
        Ok((header, acct.render_grants()))
    }

    /// `SHOW CREATE USER`: the heading and the statement, without the hash of the password.
    pub(crate) fn create_statement_of(
        &self,
        name: Name<'_>,
        span: Option<Span>,
    ) -> Result<(String, String), SqlError> {
        let inner = self.lock();
        let acct = (inner.accounts.get(&key(name)))
            .ok_or_else(|| operation_failed("SHOW CREATE USER", &[name], span))?;
        let header = format!("CREATE USER for {}@{}", acct.username, acct.host);
        Ok((header, acct.render_create_user()))
    }

    // One account at a time, for programs that use the library.

    /// `CREATE USER [IF NOT EXISTS] 'user'[@'host'] IDENTIFIED BY 'password'`.
    pub fn create_user(
        &self,
        username: &str,
        host: Option<&str>,
        password: &str,
        if_not_exists: bool,
        span: Option<Span>,
        password_span: Option<Span>,
    ) -> Result<(), SqlError> {
        let require = RequireTls::None;
        self.create_user_with_require_tls(
            username,
            host,
            password,
            &require,
            if_not_exists,
            span,
            password_span,
        )
    }

    /// The same with a `REQUIRE` clause.
    #[allow(clippy::too_many_arguments)]
    pub fn create_user_with_require_tls(
        &self,
        username: &str,
        host: Option<&str>,
        password: &str,
        require_tls: &RequireTls,
        if_not_exists: bool,
        span: Option<Span>,
        _password_span: Option<Span>,
    ) -> Result<(), SqlError> {
        let user = NewPassword {
            name: (username, host.unwrap_or(ANY_HOST)),
            password: Some(password),
            current: None,
            span,
        };
        let options = AccountOptions {
            require_tls: Some(require_tls.clone()),
            ..AccountOptions::default()
        };
        (self.create_users(&[user], &options, if_not_exists)).map(drop)
    }

    /// `ALTER USER [IF EXISTS] 'user'[@'host'] IDENTIFIED BY 'password'`.
    pub fn alter_user(
        &self,
        username: &str,
        host: Option<&str>,
        password: &str,
        if_exists: bool,
        span: Option<Span>,
        _password_span: Option<Span>,
    ) -> Result<(), SqlError> {
        let user = NewPassword {
            name: (username, host.unwrap_or(ANY_HOST)),
            password: Some(password),
            current: None,
            span,
        };
        self.alter_users(&[user], &AccountOptions::default(), if_exists)
            .map(drop)
    }

    /// `DROP USER [IF EXISTS] 'user'[@'host']`.
    pub fn drop_user(
        &self,
        username: &str,
        host: Option<&str>,
        if_exists: bool,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        self.drop_users(&[(username, host.unwrap_or(ANY_HOST))], if_exists, span)
            .map(drop)
    }

    /// `GRANT <privs> ON <scope> TO 'user'[@'host']`.
    pub fn grant(
        &self,
        username: &str,
        host: Option<&str>,
        db: Option<&str>,
        table: Option<&str>,
        privs: Privilege,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        let privs = Self::privileges_at(GrantLevel::of(db, table), privs, span)?;
        let user = (username, host.unwrap_or(ANY_HOST));
        self.grant_to(&[user], (db, table), privs, &[], span)
    }

    /// `REVOKE <privs> ON <scope> FROM 'user'[@'host']`.
    pub fn revoke(
        &self,
        username: &str,
        host: Option<&str>,
        db: Option<&str>,
        table: Option<&str>,
        privs: Privilege,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        let privs = Self::privileges_at(GrantLevel::of(db, table), privs, span)?;
        let user = (username, host.unwrap_or(ANY_HOST));
        self.revoke_from(&[user], (db, table), privs, &[], (false, false), span)
            .map(drop)
    }

    /// `ALL` of a narrower level, or an error for a privilege that does not exist there.
    fn privileges_at(
        level: GrantLevel,
        privs: Privilege,
        span: Option<Span>,
    ) -> Result<Privilege, SqlError> {
        let allowed = level.all() | Privilege::GRANT_OPTION;
        if level == GrantLevel::Global || allowed.contains(privs) {
            Ok(privs)
        } else if privs.contains(Privilege::ALL) && !privs.contains(Privilege::SUPER) {
            Ok(privs & allowed)
        } else {
            Err(SqlError::incorrect_usage(
                "DB GRANT",
                "GLOBAL PRIVILEGES",
                span,
            ))
        }
    }

    /// Returns `(column_header, grant_lines)` for `SHOW GRANTS [FOR 'user'[@'host']]`.
    pub fn show_grants(
        &self,
        username: &str,
        host: Option<&str>,
        span: Option<Span>,
    ) -> Result<(String, Vec<String>), SqlError> {
        self.grants_of((username, host.unwrap_or(ANY_HOST)), span)
    }
}

fn unknown_account((user, _): Name<'_>) -> SqlError {
    SqlError::new(
        ErrorCategory::Auth,
        3162,
        "HY000",
        format!("Authorization ID {user} does not exist."),
        None,
    )
}
