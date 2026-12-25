//! Statements about accounts and their rights.

use std::borrow::Cow;

use super::{Ident, cow_into_owned, opt_cow_into_owned};
use crate::error::Span;

/// An account: `'user'[@'host']`, or the one of the session (`USER()`, `CURRENT_USER`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSpec<'a> {
    pub username: Cow<'a, str>,
    pub host: Option<Cow<'a, str>>,
    /// The account of the session; `username` is empty and `host` is `None`.
    pub current: bool,
    pub span: Span,
}

/// What a `GRANT` or `REVOKE` is about: `*.*`, `db.*`, `db.table`, or `table`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantTarget<'a> {
    pub database: Option<Cow<'a, str>>,
    pub table: Option<Cow<'a, str>>,
    pub span: Span,
}

/// What an account requires of its connections.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RequireTls {
    #[default]
    None,
    Ssl,
    X509 {
        issuer: Option<String>,
        subject: Option<String>,
    },
}

/// A privilege named in `GRANT` or `REVOKE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegeKind {
    Select,
    Insert,
    Update,
    Delete,
    Create,
    Alter,
    Drop,
    Index,
    References,
    CreateView,
    ShowView,
    LockTables,
    CreateTemporaryTables,
    GrantOption,
    Usage,
    Super,
    Shutdown,
    Process,
    CreateUser,
    Trigger,
    ReplicationSlave,
    ReplicationClient,
    SystemUser,
    ConnectionAdmin,
    SystemVariablesAdmin,
    All,
}

/// A privilege with the columns it is limited to; none means the whole table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeItem<'a> {
    pub kind: PrivilegeKind,
    pub columns: Vec<Ident<'a>>,
}

/// `PASSWORD EXPIRE ...`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordExpiry {
    Now,
    Default,
    Never,
    Days(u16),
}

/// The account options that follow the names; `None` leaves an option as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountOptions {
    pub require_tls: Option<RequireTls>,
    pub expiry: Option<PasswordExpiry>,
    pub locked: Option<bool>,
}

impl AccountOptions {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// An account and the password it gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAuth<'a> {
    pub user: UserSpec<'a>,
    pub password: Option<(Cow<'a, str>, Span)>,
    /// `REPLACE 'current password'`
    pub current_password: Option<Cow<'a, str>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountStmt<'a> {
    CreateUser {
        if_not_exists: bool,
        users: Vec<UserAuth<'a>>,
        options: AccountOptions,
    },
    AlterUser {
        if_exists: bool,
        users: Vec<UserAuth<'a>>,
        options: AccountOptions,
    },
    DropUser {
        if_exists: bool,
        users: Vec<UserSpec<'a>>,
    },
    RenameUser(Vec<(UserSpec<'a>, UserSpec<'a>)>),
    SetPassword(UserAuth<'a>),
    Grant {
        privileges: Vec<PrivilegeItem<'a>>,
        target: GrantTarget<'a>,
        users: Vec<UserSpec<'a>>,
        with_grant_option: bool,
    },
    Revoke {
        /// `REVOKE IF EXISTS`
        if_exists: bool,
        privileges: Vec<PrivilegeItem<'a>>,
        target: GrantTarget<'a>,
        users: Vec<UserSpec<'a>>,
        /// `IGNORE UNKNOWN USER`
        ignore_unknown: bool,
    },
    /// `REVOKE ALL PRIVILEGES, GRANT OPTION FROM ...`: every right at every level.
    RevokeAll {
        if_exists: bool,
        users: Vec<UserSpec<'a>>,
        ignore_unknown: bool,
    },
    ShowGrants {
        for_user: Option<UserSpec<'a>>,
    },
    ShowCreateUser(UserSpec<'a>),
}

impl AccountStmt<'_> {
    /// Whether it changes accounts.
    pub fn changes_accounts(&self) -> bool {
        !matches!(self, Self::ShowGrants { .. } | Self::ShowCreateUser(_))
    }

    pub fn into_owned(self) -> AccountStmt<'static> {
        fn specs(users: Vec<UserSpec<'_>>) -> Vec<UserSpec<'static>> {
            users.into_iter().map(UserSpec::into_owned).collect()
        }
        fn auths(users: Vec<UserAuth<'_>>) -> Vec<UserAuth<'static>> {
            users.into_iter().map(UserAuth::into_owned).collect()
        }
        fn items(list: Vec<PrivilegeItem<'_>>) -> Vec<PrivilegeItem<'static>> {
            list.into_iter().map(PrivilegeItem::into_owned).collect()
        }
        match self {
            Self::CreateUser {
                if_not_exists,
                users,
                options,
            } => AccountStmt::CreateUser {
                if_not_exists,
                users: auths(users),
                options,
            },
            Self::AlterUser {
                if_exists,
                users,
                options,
            } => AccountStmt::AlterUser {
                if_exists,
                users: auths(users),
                options,
            },
            Self::DropUser { if_exists, users } => AccountStmt::DropUser {
                if_exists,
                users: specs(users),
            },
            Self::RenameUser(pairs) => AccountStmt::RenameUser(
                (pairs.into_iter())
                    .map(|(from, to)| (from.into_owned(), to.into_owned()))
                    .collect(),
            ),
            Self::SetPassword(auth) => AccountStmt::SetPassword(auth.into_owned()),
            Self::Grant {
                privileges,
                target,
                users,
                with_grant_option,
            } => AccountStmt::Grant {
                privileges: items(privileges),
                target: target.into_owned(),
                users: specs(users),
                with_grant_option,
            },
            Self::Revoke {
                if_exists,
                privileges,
                target,
                users,
                ignore_unknown,
            } => AccountStmt::Revoke {
                if_exists,
                privileges: items(privileges),
                target: target.into_owned(),
                users: specs(users),
                ignore_unknown,
            },
            Self::RevokeAll {
                if_exists,
                users,
                ignore_unknown,
            } => AccountStmt::RevokeAll {
                if_exists,
                users: specs(users),
                ignore_unknown,
            },
            Self::ShowGrants { for_user } => AccountStmt::ShowGrants {
                for_user: for_user.map(UserSpec::into_owned),
            },
            Self::ShowCreateUser(user) => AccountStmt::ShowCreateUser(user.into_owned()),
        }
    }
}

impl UserSpec<'_> {
    pub fn into_owned(self) -> UserSpec<'static> {
        UserSpec {
            username: cow_into_owned(self.username),
            host: opt_cow_into_owned(self.host),
            current: self.current,
            span: self.span,
        }
    }
}

impl GrantTarget<'_> {
    pub fn into_owned(self) -> GrantTarget<'static> {
        GrantTarget {
            database: opt_cow_into_owned(self.database),
            table: opt_cow_into_owned(self.table),
            span: self.span,
        }
    }
}

impl PrivilegeItem<'_> {
    fn into_owned(self) -> PrivilegeItem<'static> {
        PrivilegeItem {
            kind: self.kind,
            columns: self.columns.into_iter().map(Ident::into_owned).collect(),
        }
    }
}

impl UserAuth<'_> {
    fn into_owned(self) -> UserAuth<'static> {
        UserAuth {
            user: self.user.into_owned(),
            password: self.password.map(|(pw, span)| (cow_into_owned(pw), span)),
            current_password: opt_cow_into_owned(self.current_password),
        }
    }
}
