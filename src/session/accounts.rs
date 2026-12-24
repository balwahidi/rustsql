//! Statements about accounts, and the privileges on views.

use super::*;
use crate::ast::{AccountOptions, AccountStmt, GrantTarget, PrivilegeItem, UserAuth, UserSpec};
use crate::auth::{ANY_HOST, GrantLevel, Name, NewPassword};

/// What a `GRANT` or `REVOKE` is about: the privileges on `(db, table)` and on columns of it.
struct Scope<'s> {
    object: (Option<&'s str>, Option<&'s str>),
    privs: Privilege,
    columns: Vec<(&'s str, Privilege)>,
}

const DONE: QueryOutput = QueryOutput::Exec {
    matched_rows: 0,
    changed_rows: 0,
    affected_rows: 0,
};

fn one_column(header: String, rows: Vec<String>) -> QueryOutput {
    QueryOutput::Rows {
        columns: vec![text_column(header)],
        rows: (rows.into_iter())
            .map(|line| vec![Value::Text(line)])
            .collect(),
    }
}

fn text_column(header: String) -> ColumnMeta {
    ColumnMeta::new(header, "", ColumnType::Varchar(512), true, false)
}

/// The warnings of a statement about accounts of which some were not there (3162) or were there
/// already (3163).
fn notes(names: &[Name<'_>], code: u16, what: &str) -> Vec<WarningEntry> {
    (names.iter())
        .map(|(user, host)| WarningEntry {
            level: "Note",
            code,
            message: format!("Authorization ID '{user}'@'{host}' {what}"),
        })
        .collect()
}

fn warnings(errors: Vec<SqlError>) -> Vec<WarningEntry> {
    (errors.into_iter())
        .map(|err| WarningEntry {
            level: "Warning",
            code: err.errno,
            message: err.message,
        })
        .collect()
}

impl Session {
    /// The account that a statement names.
    pub(super) fn account_name<'s>(&'s self, spec: &'s UserSpec<'_>) -> Name<'s> {
        if spec.current {
            return self.own_account();
        }
        (&spec.username, spec.host.as_deref().unwrap_or(ANY_HOST))
    }

    fn own_account(&self) -> Name<'_> {
        (
            self.config.current_user.as_deref().unwrap_or("root"),
            &self.config.current_host,
        )
    }

    fn grant_scope<'s>(
        &'s self,
        privileges: &'s [PrivilegeItem<'_>],
        with_grant_option: bool,
        target: &'s GrantTarget<'_>,
    ) -> Result<Scope<'s>, SqlError> {
        let span = Some(target.span);
        let table = target.table.as_deref();
        let db = match target.database.as_deref() {
            None if table.is_some() => Some(
                (self.config.database.as_deref())
                    .ok_or_else(|| SqlError::no_database_selected(span))?,
            ),
            db => db,
        };
        let level = GrantLevel::of(db, table);
        let (privs, columns) = Privilege::from_items(privileges, with_grant_option, level, span)?;
        Ok(Scope {
            object: (db, table),
            privs,
            columns,
        })
    }

    /// What a statement about accounts needs.
    pub(super) fn check_account_stmt(&self, stmt: &AccountStmt<'_>) -> Result<(), SqlError> {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return Ok(());
        };
        let host = self.config.current_host.as_str();
        let own = (user, host);
        let needs_create_user =
            |span| store.check_global(user, host, Privilege::CREATE_USER, Some(span));
        let may_change = |spec: &UserSpec<'_>| {
            store.check_may_change(user, host, self.account_name(spec), Some(spec.span))
        };
        match stmt {
            AccountStmt::CreateUser { users, .. } => {
                for auth in users {
                    needs_create_user(auth.user.span)?;
                    may_change(&auth.user)?;
                }
            }
            AccountStmt::AlterUser { users, options, .. } => {
                for auth in users {
                    // Everybody may change their own password.
                    let is_own = self.account_name(&auth.user) == own;
                    if !(is_own && auth.password.is_some() && options.is_empty()) {
                        needs_create_user(auth.user.span)?;
                    }
                    if !is_own {
                        may_change(&auth.user)?;
                        no_current_password(auth)?;
                    }
                }
            }
            AccountStmt::SetPassword(auth) => {
                if self.account_name(&auth.user) != own {
                    needs_create_user(auth.user.span)?;
                    may_change(&auth.user)?;
                    no_current_password(auth)?;
                }
            }
            AccountStmt::DropUser { users, .. } => {
                for spec in users {
                    needs_create_user(spec.span)?;
                    may_change(spec)?;
                }
            }
            AccountStmt::RenameUser(pairs) => {
                for (from, to) in pairs {
                    needs_create_user(from.span)?;
                    may_change(from)?;
                    may_change(to)?;
                }
            }
            AccountStmt::Grant {
                privileges,
                target,
                users,
                with_grant_option,
            } => {
                let scope = self.grant_scope(privileges, *with_grant_option, target)?;
                self.check_delegated(store, &scope, users, target.span)?;
                for spec in users {
                    may_change(spec)?;
                }
            }
            AccountStmt::Revoke {
                privileges,
                target,
                users,
                ..
            } => {
                let scope = self.grant_scope(privileges, false, target)?;
                self.check_delegated(store, &scope, users, target.span)?;
                for spec in users {
                    may_change(spec)?;
                }
            }
            AccountStmt::RevokeAll { users, .. } => {
                for spec in users {
                    needs_create_user(spec.span)?;
                    may_change(spec)?;
                }
            }
            AccountStmt::ShowGrants { for_user: None } => {}
            AccountStmt::ShowGrants {
                for_user: Some(spec),
            } => {
                if self.account_name(spec) != own
                    && store
                        .check_global(user, host, Privilege::CREATE_USER, None)
                        .is_err()
                {
                    return Err(store.command_denied("SELECT", user, host, "user"));
                }
            }
            AccountStmt::ShowCreateUser(spec) => {
                if self.account_name(spec) != own
                    && store
                        .check_global(user, host, Privilege::CREATE_USER, None)
                        .is_err()
                {
                    return Err(SqlError::db_access_denied(
                        user,
                        host,
                        "mysql",
                        Some(spec.span),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Nobody grants or revokes what they do not have.
    fn check_delegated(
        &self,
        store: &AccountStore,
        scope: &Scope<'_>,
        users: &[UserSpec<'_>],
        span: Span,
    ) -> Result<(), SqlError> {
        let (user, host) = self.own_account();
        for named in [Privilege::SUPER, Privilege::SHUTDOWN] {
            let by_name = scope.privs.contains(named) && !scope.privs.contains(Privilege::ALL);
            if (by_name || named == Privilege::SUPER && scope.privs.contains(named))
                && !store.has_global(user, host, named)
                && !(named == Privilege::SUPER && store.is_bootstrap(user, host))
            {
                return Err(match named {
                    Privilege::SUPER => SqlError::super_privilege_required(Some(span)),
                    _ => shutdown_privilege_required(),
                });
            }
        }
        // To take a privilege from nobody needs none.
        if users.is_empty() {
            return Ok(());
        }
        store.check_delegation(user, host, scope.object, scope.privs, &scope.columns)
    }

    /// A privilege on a table is for one that exists, unless it is there to create it.
    fn check_granted_object(
        &mut self,
        (db, table): (&str, &str),
        columns: &[String],
        span: Span,
    ) -> Result<(), SqlError> {
        if !self.table_or_view_exists_in_db(db, table) {
            return Err(SqlError::unknown_table(
                &format!("{db}.{table}"),
                Some(span),
            ));
        }
        if columns.is_empty() {
            return Ok(());
        }
        let known = self.column_names_of(db, table, span)?;
        for column in columns {
            if !known.iter().any(|name| name.eq_ignore_ascii_case(column)) {
                return Err(SqlError::unknown_column(column, table, Some(span)));
            }
        }
        Ok(())
    }

    pub(super) fn exec_account_stmt(
        &mut self,
        stmt: &AccountStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        let Some(store) = self.account_store.clone() else {
            if let AccountStmt::ShowGrants { for_user: None } = stmt {
                let user = self.config.current_user_display();
                let (name, host) = self.own_account();
                let grant =
                    format!("GRANT ALL PRIVILEGES ON *.* TO `{name}`@`{host}` WITH GRANT OPTION");
                return Ok(one_column(format!("Grants for {user}"), vec![grant]));
            }
            return Err(SqlError::unsupported(
                "User management requires server AccountStore",
                None,
            ));
        };
        let new_warnings = match stmt {
            AccountStmt::CreateUser {
                if_not_exists,
                users,
                options,
            } => {
                let users = self.new_passwords(users);
                let existing = store.create_users(&users, options, *if_not_exists)?;
                notes(&existing, 3163, "already exists.")
            }
            AccountStmt::AlterUser {
                if_exists,
                users,
                options,
            } => {
                let missing = self.alter_users(&store, users, options, *if_exists)?;
                notes(&missing, 3162, "does not exist.")
            }
            AccountStmt::SetPassword(auth) => {
                let user = std::slice::from_ref(auth);
                (self.alter_users(&store, user, &AccountOptions::default(), false)).map_err(
                    |err| match err.errno {
                        1396 => SqlError::new(
                            ErrorCategory::Auth,
                            1133,
                            "42000",
                            "Can't find any matching row in the user table",
                            Some(auth.user.span),
                        ),
                        _ => err,
                    },
                )?;
                Vec::new()
            }
            AccountStmt::DropUser { if_exists, users } => {
                let span = users.first().map(|spec| spec.span);
                let users: Vec<_> = users.iter().map(|spec| self.account_name(spec)).collect();
                let missing = store.drop_users(&users, *if_exists, span)?;
                notes(&missing, 3162, "does not exist.")
            }
            AccountStmt::RenameUser(pairs) => {
                let span = pairs.first().map(|(from, _)| from.span);
                let pairs: Vec<_> = (pairs.iter())
                    .map(|(from, to)| (self.account_name(from), self.account_name(to)))
                    .collect();
                store.rename_users(&pairs, span)?;
                Vec::new()
            }
            AccountStmt::Grant {
                privileges,
                target,
                users,
                with_grant_option,
            } => {
                let scope = self.grant_scope(privileges, *with_grant_option, target)?;
                if let (Some(db), Some(table)) = scope.object
                    && !is_reserved_database_name(db)
                    && !scope.privs.contains(Privilege::CREATE)
                {
                    let object = (db.to_owned(), table.to_owned());
                    let columns: Vec<_> = scope
                        .columns
                        .iter()
                        .map(|(name, _)| (*name).to_owned())
                        .collect();
                    self.check_granted_object((&object.0, &object.1), &columns, target.span)?;
                }
                let scope = self.grant_scope(privileges, *with_grant_option, target)?;
                let users: Vec<_> = users.iter().map(|spec| self.account_name(spec)).collect();
                let span = Some(target.span);
                store.grant_to(&users, scope.object, scope.privs, &scope.columns, span)?;
                Vec::new()
            }
            AccountStmt::Revoke {
                if_exists,
                privileges,
                target,
                users,
                ignore_unknown,
            } => {
                let scope = self.grant_scope(privileges, false, target)?;
                let users: Vec<_> = users.iter().map(|spec| self.account_name(spec)).collect();
                warnings(store.revoke_from(
                    &users,
                    scope.object,
                    scope.privs,
                    &scope.columns,
                    (*if_exists, *ignore_unknown),
                    Some(target.span),
                )?)
            }
            AccountStmt::RevokeAll {
                users,
                ignore_unknown,
                ..
            } => {
                let span = users.first().map(|spec| spec.span);
                let users: Vec<_> = users.iter().map(|spec| self.account_name(spec)).collect();
                warnings(store.revoke_everything(&users, *ignore_unknown, span)?)
            }
            AccountStmt::ShowGrants { for_user } => {
                let name = match for_user {
                    Some(spec) => self.account_name(spec),
                    None => self.own_account(),
                };
                let span = for_user.as_ref().map(|spec| spec.span);
                let (header, lines) = store.grants_of(name, span)?;
                return Ok(one_column(header, lines));
            }
            AccountStmt::ShowCreateUser(spec) => {
                let (header, line) =
                    store.create_statement_of(self.account_name(spec), Some(spec.span))?;
                return Ok(one_column(header, vec![line]));
            }
        };
        self.last_warnings.extend(new_warnings);
        Ok(DONE)
    }

    /// The columns of `SHOW GRANTS` and `SHOW CREATE USER`, for a prepared statement.
    pub(super) fn account_stmt_columns(&self, stmt: &AccountStmt<'_>) -> Vec<ColumnMeta> {
        let (heading, (user, host)) = match stmt {
            AccountStmt::ShowGrants { for_user } => (
                "Grants",
                (for_user.as_ref()).map_or_else(|| self.own_account(), |s| self.account_name(s)),
            ),
            AccountStmt::ShowCreateUser(spec) => ("CREATE USER", self.account_name(spec)),
            _ => return Vec::new(),
        };
        vec![text_column(format!("{heading} for {user}@{host}"))]
    }

    fn new_passwords<'s>(&'s self, users: &'s [UserAuth<'_>]) -> Vec<NewPassword<'s>> {
        (users.iter())
            .map(|auth| NewPassword {
                name: self.account_name(&auth.user),
                password: auth
                    .password
                    .as_ref()
                    .map(|(password, _)| password.as_ref()),
                current: auth.current_password.as_deref(),
                span: Some(
                    auth.password
                        .as_ref()
                        .map_or(auth.user.span, |(_, span)| *span),
                ),
            })
            .collect()
    }

    /// Returns the accounts that are not there, if `if_exists`.
    fn alter_users<'s>(
        &'s self,
        store: &AccountStore,
        users: &'s [UserAuth<'_>],
        options: &AccountOptions,
        if_exists: bool,
    ) -> Result<Vec<Name<'s>>, SqlError> {
        let users = self.new_passwords(users);
        let missing = store.alter_users(&users, options, if_exists)?;
        let own = self.own_account();
        if (users.iter()).any(|user| user.name == own && user.password.is_some())
            && options.expiry != Some(crate::ast::PasswordExpiry::Now)
        {
            // Not `store`, which is a copy for this statement; both have the same flag.
            store.password_was_changed();
        }
        Ok(missing)
    }

    /// With an expired password, a session may only set a new one.
    pub(super) fn check_password_is_set(&self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        let must_change =
            (self.account_store.as_ref()).is_some_and(AccountStore::must_change_password);
        if !must_change {
            return Ok(());
        }
        let own = self.own_account();
        let sets_own =
            |auth: &UserAuth<'_>| auth.password.is_some() && self.account_name(&auth.user) == own;
        let allowed = match stmt {
            Statement::Account(stmt) => match &**stmt {
                AccountStmt::SetPassword(auth) => sets_own(auth),
                AccountStmt::AlterUser { users, options, .. } => {
                    options.is_empty() && users.iter().all(sets_own)
                }
                _ => false,
            },
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(SqlError::must_change_password())
        }
    }

    /// The names of the columns of a table or a view.
    pub(super) fn column_names_of(
        &mut self,
        db: &str,
        table: &str,
        span: Span,
    ) -> Result<Vec<String>, SqlError> {
        let ident = |name: &str| Ident {
            name: name.to_owned().into(),
            quoted: true,
            span,
        };
        let target = QualifiedTable {
            schema: Some(ident(db)),
            table: ident(table),
        };
        match self.lookup_table_schema(&target, false) {
            Ok((_, _, schema)) => Ok(schema.columns.into_iter().map(|c| c.name).collect()),
            Err(err) => match self.lookup_view_def_qualified(&target)? {
                Some((view_db, view)) => Ok((self
                    .infer_view_columns_in_session(&view_db, &view)?)
                .into_iter()
                .map(|c| c.name)
                .collect()),
                None => Err(err),
            },
        }
    }
}

/// The current password is only asked of the account itself.
fn no_current_password(auth: &UserAuth<'_>) -> Result<(), SqlError> {
    if auth.current_password.is_none() {
        return Ok(());
    }
    Err(SqlError::new(
        ErrorCategory::Auth,
        3893,
        "HY000",
        "Do not specify the current password while changing it for other users.",
        Some(auth.user.span),
    ))
}
