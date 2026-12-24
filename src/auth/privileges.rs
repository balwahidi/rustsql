//! What an account may do, as one bit per privilege.

use std::fmt;
use std::ops::{BitAnd, BitOr, BitOrAssign};

use crate::ast::{PrivilegeItem, PrivilegeKind};
use crate::error::{ErrorCategory, Span, SqlError};

/// Privileges of one account at one level (`*.*`, `db.*`, a table or a column).
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Privilege(pub(super) u32);

/// The level a `GRANT` or `REVOKE` is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantLevel {
    Global,
    Database,
    Table,
}

/// What a list of privileges gives on single columns.
pub(crate) type ColumnPrivileges<'s> = Vec<(&'s str, Privilege)>;

impl GrantLevel {
    pub fn of(db: Option<&str>, table: Option<&str>) -> Self {
        match (db, table) {
            (None, None) => Self::Global,
            (Some(_), None) => Self::Database,
            _ => Self::Table,
        }
    }

    /// Everything that `ALL PRIVILEGES` stands for at this level.
    pub(super) fn all(self) -> Privilege {
        match self {
            Self::Global => Privilege::ALL,
            Self::Database => Privilege::ALL_OBJECT,
            Self::Table => Privilege::ALL_TABLE,
        }
    }
}

/// Privileges, the parsed name and the printed name, in the order in which MySQL prints them.
const PRIVILEGES: &[(Privilege, PrivilegeKind, &str)] = &[
    (Privilege::SELECT, PrivilegeKind::Select, "SELECT"),
    (Privilege::INSERT, PrivilegeKind::Insert, "INSERT"),
    (Privilege::UPDATE, PrivilegeKind::Update, "UPDATE"),
    (Privilege::DELETE, PrivilegeKind::Delete, "DELETE"),
    (Privilege::CREATE, PrivilegeKind::Create, "CREATE"),
    (Privilege::DROP, PrivilegeKind::Drop, "DROP"),
    (Privilege::SHUTDOWN, PrivilegeKind::Shutdown, "SHUTDOWN"),
    (Privilege::PROCESS, PrivilegeKind::Process, "PROCESS"),
    (
        Privilege::REFERENCES,
        PrivilegeKind::References,
        "REFERENCES",
    ),
    (Privilege::INDEX, PrivilegeKind::Index, "INDEX"),
    (Privilege::ALTER, PrivilegeKind::Alter, "ALTER"),
    (Privilege::SUPER, PrivilegeKind::Super, "SUPER"),
    (
        Privilege::CREATE_TEMPORARY_TABLES,
        PrivilegeKind::CreateTemporaryTables,
        "CREATE TEMPORARY TABLES",
    ),
    (
        Privilege::LOCK_TABLES,
        PrivilegeKind::LockTables,
        "LOCK TABLES",
    ),
    (
        Privilege::REPLICATION_SLAVE,
        PrivilegeKind::ReplicationSlave,
        "REPLICATION SLAVE",
    ),
    (
        Privilege::REPLICATION_CLIENT,
        PrivilegeKind::ReplicationClient,
        "REPLICATION CLIENT",
    ),
    (
        Privilege::CREATE_VIEW,
        PrivilegeKind::CreateView,
        "CREATE VIEW",
    ),
    (Privilege::SHOW_VIEW, PrivilegeKind::ShowView, "SHOW VIEW"),
    (
        Privilege::CREATE_USER,
        PrivilegeKind::CreateUser,
        "CREATE USER",
    ),
    (Privilege::TRIGGER, PrivilegeKind::Trigger, "TRIGGER"),
];

/// The privileges that MySQL calls dynamic; `SHOW GRANTS` prints them on a line of their own.
const DYNAMIC: &[(Privilege, PrivilegeKind, &str)] = &[
    (
        Privilege::CONNECTION_ADMIN,
        PrivilegeKind::ConnectionAdmin,
        "CONNECTION_ADMIN",
    ),
    (
        Privilege::SYSTEM_USER,
        PrivilegeKind::SystemUser,
        "SYSTEM_USER",
    ),
    (
        Privilege::SYSTEM_VARIABLES_ADMIN,
        PrivilegeKind::SystemVariablesAdmin,
        "SYSTEM_VARIABLES_ADMIN",
    ),
];

impl Privilege {
    pub const NONE: Self = Self(0);
    pub const SELECT: Self = Self(1 << 0);
    pub const INSERT: Self = Self(1 << 1);
    pub const UPDATE: Self = Self(1 << 2);
    pub const DELETE: Self = Self(1 << 3);
    pub const CREATE: Self = Self(1 << 4);
    pub const ALTER: Self = Self(1 << 5);
    pub const DROP: Self = Self(1 << 6);
    pub const INDEX: Self = Self(1 << 7);
    pub const GRANT_OPTION: Self = Self(1 << 8);
    /// Not part of `ALL PRIVILEGES`: it is only ever granted by name.
    pub const SUPER: Self = Self(1 << 9);
    pub const TRIGGER: Self = Self(1 << 10);
    pub const REPLICATION_SLAVE: Self = Self(1 << 11);
    pub const REPLICATION_CLIENT: Self = Self(1 << 12);
    pub const SHUTDOWN: Self = Self(1 << 13);
    // The bits from here on exist since version 4 of the file.
    pub const CREATE_VIEW: Self = Self(1 << 14);
    pub const SHOW_VIEW: Self = Self(1 << 15);
    pub const REFERENCES: Self = Self(1 << 16);
    pub const LOCK_TABLES: Self = Self(1 << 17);
    pub const CREATE_TEMPORARY_TABLES: Self = Self(1 << 18);
    pub const CREATE_USER: Self = Self(1 << 19);
    /// Sees the threads of other accounts.
    pub const PROCESS: Self = Self(1 << 20);
    /// An account that has it is changed only by one that has it too.
    pub const SYSTEM_USER: Self = Self(1 << 21);
    /// Ends the threads of others, and may connect when no other account can.
    pub const CONNECTION_ADMIN: Self = Self(1 << 22);
    /// Sets global variables.
    pub const SYSTEM_VARIABLES_ADMIN: Self = Self(1 << 23);

    /// What a column can have.
    pub const COLUMN: Self =
        Self(Self::SELECT.0 | Self::INSERT.0 | Self::UPDATE.0 | Self::REFERENCES.0);

    /// `ALL PRIVILEGES` on a table.
    pub const ALL_TABLE: Self = Self(
        Self::ALL_OBJECT_BEFORE_V4.0 | Self::CREATE_VIEW.0 | Self::SHOW_VIEW.0 | Self::REFERENCES.0,
    );

    /// `ALL PRIVILEGES` on a database.
    pub const ALL_OBJECT: Self =
        Self(Self::ALL_TABLE.0 | Self::LOCK_TABLES.0 | Self::CREATE_TEMPORARY_TABLES.0);

    /// Privileges that exist only on `*.*`.
    pub const GLOBAL_ONLY: Self = Self(
        Self::SUPER.0
            | Self::REPLICATION_SLAVE.0
            | Self::REPLICATION_CLIENT.0
            | Self::SHUTDOWN.0
            | Self::CREATE_USER.0
            | Self::PROCESS.0
            | Self::DYNAMIC.0,
    );

    const DYNAMIC: Self =
        Self(Self::SYSTEM_USER.0 | Self::CONNECTION_ADMIN.0 | Self::SYSTEM_VARIABLES_ADMIN.0);

    /// `ALL PRIVILEGES` on `*.*`: everything but `SUPER`.
    pub const ALL: Self = Self(Self::ALL_OBJECT.0 | Self::GLOBAL_ONLY.0 & !Self::SUPER.0);

    /// What the administrator that the server creates has.
    pub const ALL_WITH_GRANT: Self = Self(Self::ALL.0 | Self::GRANT_OPTION.0);

    /// `ALL PRIVILEGES` on a table or a database up to version 3 of the file.
    const ALL_OBJECT_BEFORE_V4: Self = Self(
        Self::SELECT.0
            | Self::INSERT.0
            | Self::UPDATE.0
            | Self::DELETE.0
            | Self::CREATE.0
            | Self::ALTER.0
            | Self::DROP.0
            | Self::INDEX.0
            | Self::TRIGGER.0,
    );

    /// All bits up to version 3 of the file.
    pub(super) const KNOWN_BEFORE_V4: Self = Self((1 << 14) - 1);

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & (Self::ALL_WITH_GRANT.0 | Self::SUPER.0))
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    pub const fn intersects(self, any: Self) -> bool {
        self.0 & any.0 != 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// The privileges of a list on `*.*`.
    pub fn from_kinds(kinds: &[PrivilegeKind], with_grant_option: bool) -> Self {
        let mut mask = match with_grant_option {
            true => Self::GRANT_OPTION,
            false => Self::NONE,
        };
        for &kind in kinds {
            mask |= Self::from_kind(kind, GrantLevel::Global);
        }
        mask
    }

    fn from_kind(kind: PrivilegeKind, level: GrantLevel) -> Self {
        match kind {
            PrivilegeKind::All => level.all(),
            PrivilegeKind::Usage => Self::NONE,
            PrivilegeKind::GrantOption => Self::GRANT_OPTION,
            _ => (PRIVILEGES.iter().chain(DYNAMIC))
                .find(|(_, named, _)| *named == kind)
                .map_or(Self::NONE, |(bit, _, _)| *bit),
        }
    }

    /// The privileges that a list gives on the whole object, and those it gives on columns. A
    /// privilege that does not exist at `level` is an error.
    pub(crate) fn from_items<'s>(
        items: &'s [PrivilegeItem<'_>],
        with_grant_option: bool,
        level: GrantLevel,
        span: Option<Span>,
    ) -> Result<(Self, ColumnPrivileges<'s>), SqlError> {
        let mut mask = match with_grant_option {
            true => Self::GRANT_OPTION,
            false => Self::NONE,
        };
        let mut columns = ColumnPrivileges::new();
        for item in items {
            let bits = Self::from_kind(item.kind, level);
            let allowed = level.all() | Self::GRANT_OPTION;
            if level != GrantLevel::Global && !allowed.contains(bits) {
                return Err(match DYNAMIC.iter().find(|(bit, _, _)| *bit == bits) {
                    Some((_, _, name)) => illegal_level(name, span),
                    None if level == GrantLevel::Database => global_privilege_scope_error(span),
                    None => illegal_grant(span),
                });
            }
            if item.columns.is_empty() {
                mask |= bits;
            } else if level != GrantLevel::Table {
                return Err(illegal_grant(span));
            }
            for column in &item.columns {
                let known = (columns.iter_mut())
                    .find(|(name, _)| name.eq_ignore_ascii_case(column.name.as_ref()));
                match known {
                    Some((_, privs)) => *privs |= bits,
                    None => columns.push((column.name.as_ref(), bits)),
                }
            }
        }
        Ok((mask, columns))
    }

    /// The privileges without `GRANT OPTION` as `GRANT ... ON *.*` lists them.
    pub fn format_grant_list(self) -> String {
        self.format_grant_list_at(GrantLevel::Global)
    }

    pub(super) fn format_grant_list_at(self, level: GrantLevel) -> String {
        let own = self.difference(Self::GRANT_OPTION);
        let listed = match level {
            GrantLevel::Global if !own.contains(level.all()) => own.difference(Self::DYNAMIC),
            _ => own,
        };
        if listed.is_empty() {
            return "USAGE".to_owned();
        }
        if listed.contains(level.all()) {
            let rest = listed.difference(level.all()).names();
            return match rest.is_empty() {
                true => "ALL PRIVILEGES".to_owned(),
                false => format!("ALL PRIVILEGES, {rest}"),
            };
        }
        listed.names()
    }

    /// The dynamic privileges, unless `ALL PRIVILEGES` stands for them.
    pub(super) fn format_dynamic_list(self) -> Option<String> {
        if self.contains(Self::ALL) || !self.intersects(Self::DYNAMIC) {
            return None;
        }
        let names: Vec<&str> = (DYNAMIC.iter())
            .filter(|(bit, _, _)| self.contains(*bit))
            .map(|(_, _, name)| *name)
            .collect();
        Some(names.join(","))
    }

    /// The names of the privileges other than `GRANT OPTION`.
    pub(super) fn names(self) -> String {
        let names: Vec<&str> = (PRIVILEGES.iter().chain(DYNAMIC))
            .filter(|(bit, _, _)| self.contains(*bit))
            .map(|(_, _, name)| *name)
            .collect();
        names.join(", ")
    }

    /// The privileges on a table as `SHOW GRANTS` lists them: each one for the whole table, and
    /// for the columns that `columns_with` knows.
    pub(super) fn format_table_list(self, columns_with: impl Fn(Self) -> Vec<String>) -> String {
        let all = self.contains(Self::ALL_TABLE);
        let mut list: Vec<String> = match all {
            true => vec![self.format_grant_list_at(GrantLevel::Table)],
            false => Vec::new(),
        };
        for &(bit, _, name) in PRIVILEGES {
            if !all && self.contains(bit) && bit != Self::GRANT_OPTION {
                list.push(name.to_owned());
            }
            if Self::COLUMN.contains(bit) {
                let columns = columns_with(bit);
                if !columns.is_empty() {
                    list.push(format!("{name} ({})", columns.join(", ")));
                }
            }
        }
        match list.is_empty() {
            true => "USAGE".to_owned(),
            false => list.join(", "),
        }
    }

    /// What `self`, granted before version 4 at `level`, gives under today's names. `wider` are
    /// the privileges of the levels above. Only what the account could do before is added:
    /// - `CREATE` was enough to create a view.
    /// - `SELECT` showed the definition of a view and was enough to refer to a table.
    /// - `SELECT` and `UPDATE` were enough to lock the tables of others for writing. What only
    ///   `SELECT` allowed is kept by [`super::AccountState::granted_before_v4`].
    /// - `GRANT OPTION` on `*.*` stood for the rights of an administrator.
    pub(super) fn with_rights_before_v4(self, wider: Self, level: GrantLevel) -> Self {
        let mut privs = self;
        let effective = self | wider;
        if self.contains(Self::CREATE) {
            privs |= Self::CREATE_VIEW;
        }
        if self.contains(Self::SELECT) {
            privs |= Self::SHOW_VIEW | Self::REFERENCES;
        }
        if level != GrantLevel::Table {
            if self.intersects(Self::SELECT | Self::UPDATE)
                && effective.contains(Self::SELECT | Self::UPDATE)
            {
                privs |= Self::LOCK_TABLES;
            }
            if self.contains(Self::ALL_OBJECT_BEFORE_V4) {
                privs |= Self::CREATE_TEMPORARY_TABLES;
            }
        }
        if level == GrantLevel::Global {
            if self.contains(Self::GRANT_OPTION) {
                privs |= Self::CREATE_USER
                    | Self::PROCESS
                    | Self::CONNECTION_ADMIN
                    | Self::SYSTEM_VARIABLES_ADMIN;
            }
            if self.contains(Self::SUPER) {
                privs |= Self::PROCESS;
            }
            // Protects the account; on its own it allows nothing.
            if self.contains(Self::ALL_OBJECT_BEFORE_V4) {
                privs |= Self::SYSTEM_USER;
            }
        }
        privs
    }
}

impl Privilege {
    /// Revoked from an account that got its privileges before version 4: with them goes what
    /// [`Self::with_rights_before_v4`] made of them.
    pub(super) fn with_what_v4_made_of_it(self) -> Self {
        let mut gone = self;
        if self.contains(Self::CREATE) {
            gone |= Self::CREATE_VIEW;
        }
        if self.contains(Self::SELECT) {
            gone |= Self::SHOW_VIEW | Self::REFERENCES;
        }
        if self.intersects(Self::SELECT | Self::UPDATE) {
            gone |= Self::LOCK_TABLES;
        }
        if self.contains(Self::GRANT_OPTION) {
            gone |= Self::CREATE_USER
                | Self::PROCESS
                | Self::CONNECTION_ADMIN
                | Self::SYSTEM_VARIABLES_ADMIN;
        }
        gone
    }
}

impl BitOr for Privilege {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for Privilege {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for Privilege {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl fmt::Debug for Privilege {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Privilege(0x{:03X}: {}", self.0, self.names())?;
        if self.contains(Self::GRANT_OPTION) {
            f.write_str(" + GRANT OPTION")?;
        }
        f.write_str(")")
    }
}

fn global_privilege_scope_error(span: Option<Span>) -> SqlError {
    SqlError::incorrect_usage("DB GRANT", "GLOBAL PRIVILEGES", span)
}

/// A privilege that a table or a column cannot have.
fn illegal_grant(span: Option<Span>) -> SqlError {
    SqlError::new(
        ErrorCategory::InvalidSetting,
        1144,
        "42000",
        "Illegal GRANT/REVOKE command; please consult the manual to see which privileges can be used",
        span,
    )
}

fn illegal_level(privilege: &str, span: Option<Span>) -> SqlError {
    SqlError::new(
        ErrorCategory::InvalidSetting,
        3619,
        "HY000",
        format!("Illegal privilege level specified for {privilege}"),
        span,
    )
}
