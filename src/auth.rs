//! Stage 7: Multi-account authentication (`caching_sha2_password` verified purely from `stage2`),
//! per-global / per-database / per-table privilege bitmasks, atomic `rustsql.auth` persistence,
//! and connection-level query cancellation (`CancelRegistry`).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::net::{Shutdown, TcpStream};
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crc32fast::Hasher as Crc32Hasher;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::ast::PrivilegeKind;
use crate::catalog::{Catalog, split_storage_table_key};
use crate::error::{Span, SqlError};

const AUTH_FILE_MAGIC: &[u8; 8] = b"RSQLAUTH";
/// Legacy auth file format version where table-level grants were folded case-insensitively.
pub const AUTH_FILE_VERSION_V1: u32 = 1;
/// Current auth file format version with exact-case table-level grant semantics.
pub const AUTH_FILE_VERSION: u32 = 2;

/// Default loopback host used when `@'host'` is omitted in account DDL.
pub const DEFAULT_ACCOUNT_HOST: &str = "127.0.0.1";

/// Per-scope MySQL privilege bitmask.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Privilege(u32);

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
    pub const SUPER: Self = Self(1 << 9);
    /// Global only. `ALL PRIVILEGES` on `*.*` includes it.
    pub const SHUTDOWN: Self = Self(1 << 10);

    /// All 8 core data/DDL privileges (`SELECT` through `INDEX`).
    pub const ALL: Self = Self(
        Self::SELECT.0
            | Self::INSERT.0
            | Self::UPDATE.0
            | Self::DELETE.0
            | Self::CREATE.0
            | Self::ALTER.0
            | Self::DROP.0
            | Self::INDEX.0,
    );

    /// Full administrative privileges (`ALL | GRANT_OPTION`).
    pub const ALL_WITH_GRANT: Self = Self(Self::ALL.0 | Self::GRANT_OPTION.0);

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & (Self::ALL_WITH_GRANT.0 | Self::SUPER.0 | Self::SHUTDOWN.0))
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    /// Converts parsed SQL `PrivilegeKind` tokens + optional `WITH GRANT OPTION` into a bitmask.
    pub fn from_kinds(kinds: &[PrivilegeKind], with_grant_option: bool) -> Self {
        let mut mask = Self::NONE;
        for kind in kinds {
            mask |= match kind {
                PrivilegeKind::Select => Self::SELECT,
                PrivilegeKind::Insert => Self::INSERT,
                PrivilegeKind::Update => Self::UPDATE,
                PrivilegeKind::Delete => Self::DELETE,
                PrivilegeKind::Create => Self::CREATE,
                PrivilegeKind::Alter => Self::ALTER,
                PrivilegeKind::Drop => Self::DROP,
                PrivilegeKind::Index => Self::INDEX,
                PrivilegeKind::GrantOption => Self::GRANT_OPTION,
                PrivilegeKind::Usage => Self::NONE,
                PrivilegeKind::Super => Self::SUPER,
                PrivilegeKind::Shutdown => Self::SHUTDOWN,
                PrivilegeKind::All => Self::ALL,
            };
        }
        if with_grant_option {
            mask |= Self::GRANT_OPTION;
        }
        mask
    }

    /// Formats the non-`GRANT_OPTION` privileges for `SHOW GRANTS` output.
    pub fn format_grant_list(self) -> String {
        let core = Self(self.0 & Self::ALL.0);
        let has_super = self.contains(Self::SUPER);
        if core.is_empty() && !has_super && !self.contains(Self::SHUTDOWN) {
            return "USAGE".to_owned();
        }
        if core == Self::ALL {
            return if has_super {
                "ALL PRIVILEGES, SUPER".to_owned()
            } else {
                "ALL PRIVILEGES".to_owned()
            };
        }
        const NAMES: &[(Privilege, &str)] = &[
            (Privilege::SELECT, "SELECT"),
            (Privilege::INSERT, "INSERT"),
            (Privilege::UPDATE, "UPDATE"),
            (Privilege::DELETE, "DELETE"),
            (Privilege::CREATE, "CREATE"),
            (Privilege::ALTER, "ALTER"),
            (Privilege::DROP, "DROP"),
            (Privilege::INDEX, "INDEX"),
            (Privilege::SHUTDOWN, "SHUTDOWN"),
            (Privilege::SUPER, "SUPER"),
        ];
        let mut parts = Vec::new();
        for &(bit, name) in NAMES {
            if self.contains(bit) {
                parts.push(name);
            }
        }
        parts.join(", ")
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
        write!(
            f,
            "Privilege(0x{:03X}: {}{})",
            self.0,
            self.format_grant_list(),
            if self.contains(Self::GRANT_OPTION) {
                " + GRANT OPTION"
            } else {
                ""
            }
        )
    }
}

fn global_privilege_scope_error(span: Option<Span>) -> SqlError {
    SqlError::new(
        crate::error::ErrorCategory::InvalidSetting,
        1221,
        "HY000",
        "Incorrect usage of DB GRANT and GLOBAL PRIVILEGES",
        span,
    )
}

/// Computes MySQL `caching_sha2_password` stage2 hash `SHA256(SHA256(password))`.
/// Plaintext passwords and `stage1` are NEVER persisted.
pub fn compute_password_stage2(password: &str) -> [u8; 32] {
    let stage1: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    Sha256::digest(stage1).into()
}

/// Verifies a 32-byte `caching_sha2_password` fast-auth scramble using ONLY stored `stage2`.
///
/// Client computes: `token = XOR(stage1, SHA256(stage2 || nonce))`.
/// Server recovers `candidate_stage1 = XOR(token, SHA256(stage2 || nonce))` and checks
/// `SHA256(candidate_stage1) == stage2` in constant time.
pub fn verify_stage2_scramble(stage2: &[u8; 32], nonce: &[u8; 20], response: &[u8]) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(stage2);
    hasher.update(nonce);
    let stage3: [u8; 32] = hasher.finalize().into();

    if response.len() != 32 {
        let _ = [0u8; 32].ct_eq(stage2);
        return false;
    }

    let mut candidate_stage1 = [0u8; 32];
    for i in 0..32 {
        candidate_stage1[i] = response[i] ^ stage3[i];
    }
    let candidate_stage2: [u8; 32] = Sha256::digest(candidate_stage1).into();
    bool::from(candidate_stage2.ct_eq(stage2))
}

/// Resolved identity returned by `AccountStore::authenticate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub username: String,
    pub host: String,
}

/// One user account stored in `AccountStore` (stores ONLY `stage2`, never plaintext).
#[derive(Clone)]
pub struct Account {
    pub username: String,
    pub host: String,
    stage2: [u8; 32],
    pub global_privs: Privilege,
    pub db_privs: BTreeMap<String, Privilege>,
    pub table_privs: BTreeMap<(String, String), Privilege>,
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("username", &self.username)
            .field("host", &self.host)
            .field("stage2", &"<redacted>")
            .field("global_privs", &self.global_privs)
            .field("db_privs", &self.db_privs)
            .field("table_privs", &self.table_privs)
            .finish()
    }
}

impl Account {
    pub fn new(
        username: impl Into<String>,
        host: impl Into<String>,
        password: &str,
        global_privs: Privilege,
    ) -> Result<Self, String> {
        let username = username.into();
        let host = host.into();
        if username.is_empty() {
            return Err("Username must not be empty".to_owned());
        }
        if host.is_empty() {
            return Err("Host must not be empty".to_owned());
        }
        if password.is_empty() {
            return Err("Password must not be empty (no default password is permitted)".to_owned());
        }
        Ok(Self {
            username,
            host,
            stage2: compute_password_stage2(password),
            global_privs,
            db_privs: BTreeMap::new(),
            table_privs: BTreeMap::new(),
        })
    }

    pub fn stage2(&self) -> &[u8; 32] {
        &self.stage2
    }

    pub fn effective_privs(&self, db: Option<&str>, table: Option<&str>) -> Privilege {
        let mut mask = self.global_privs;
        if let Some(d) = db {
            for (k_db, &p) in &self.db_privs {
                if k_db.eq_ignore_ascii_case(d) {
                    mask |= p;
                }
            }
            if let Some(t) = table {
                for ((k_db, k_tbl), &p) in &self.table_privs {
                    if k_db.eq_ignore_ascii_case(d) && k_tbl == t {
                        mask |= p;
                    }
                }
            }
        }
        mask
    }

    pub fn has_any_database_priv(&self, db: &str) -> bool {
        if !self.global_privs.is_empty() {
            return true;
        }
        if self
            .db_privs
            .iter()
            .any(|(k_db, &p)| k_db.eq_ignore_ascii_case(db) && !p.is_empty())
        {
            return true;
        }
        self.table_privs
            .iter()
            .any(|((k_db, _), &p)| k_db.eq_ignore_ascii_case(db) && !p.is_empty())
    }

    pub fn render_grants(&self) -> Vec<String> {
        let mut out = Vec::new();
        let user_spec = format!("'{}'@'{}'", self.username, self.host);

        let global_list = self.global_privs.format_grant_list();
        let global_grant_opt = if self.global_privs.contains(Privilege::GRANT_OPTION) {
            " WITH GRANT OPTION"
        } else {
            ""
        };
        out.push(format!(
            "GRANT {global_list} ON *.* TO {user_spec}{global_grant_opt}"
        ));

        for (db, &privs) in &self.db_privs {
            if privs.is_empty() {
                continue;
            }
            let list = privs.format_grant_list();
            let opt = if privs.contains(Privilege::GRANT_OPTION) {
                " WITH GRANT OPTION"
            } else {
                ""
            };
            out.push(format!("GRANT {list} ON `{db}`.* TO {user_spec}{opt}"));
        }

        for ((db, tbl), &privs) in &self.table_privs {
            if privs.is_empty() {
                continue;
            }
            let list = privs.format_grant_list();
            let opt = if privs.contains(Privilege::GRANT_OPTION) {
                " WITH GRANT OPTION"
            } else {
                ""
            };
            out.push(format!(
                "GRANT {list} ON `{db}`.`{tbl}` TO {user_spec}{opt}"
            ));
        }

        out
    }
}

/// A legacy V1 `rustsql.auth` table-level grant that conflicts with V2 exact-case table grants.
///
/// Flagged when a legacy V1 grant either matches multiple case-distinct catalog objects
/// (tables and/or views) or matches a single catalog object whose exact casing differs from the
/// stored V1 grant spelling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyTableGrantConflict {
    pub username: String,
    pub host: String,
    pub grant_db: String,
    pub grant_table: String,
    pub privileges: Privilege,
    pub matching_objects: Vec<(String, String)>,
}

impl fmt::Display for LegacyTableGrantConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let objects = self
            .matching_objects
            .iter()
            .map(|(db, obj)| format!("`{db}`.`{obj}`"))
            .collect::<Vec<_>>()
            .join(", ");
        write!(
            f,
            "'{}'@'{}': legacy grant {} ON `{}`.`{}` matches catalog object(s): {}",
            self.username,
            self.host,
            self.privileges.format_grant_list(),
            self.grant_db,
            self.grant_table,
            objects
        )
    }
}

#[derive(Debug)]
struct AccountStoreInner {
    bootstrap_user: Option<String>,
    accounts: BTreeMap<(String, String), Account>,
    persist_path: Option<PathBuf>,
    format_version: u32,
}

/// Thread-safe multi-account & privilege store with optional atomic persistence to `rustsql.auth`.
#[derive(Debug, Clone)]
pub struct AccountStore {
    inner: Arc<Mutex<AccountStoreInner>>,
}

impl AccountStore {
    /// Creates an in-memory `AccountStore` seeded with the bootstrap admin (`ALL | GRANT_OPTION`).
    pub fn new_in_memory(bootstrap_user: &str, bootstrap_password: &str) -> Result<Self, String> {
        let admin = Account::new(
            bootstrap_user,
            DEFAULT_ACCOUNT_HOST,
            bootstrap_password,
            Privilege::ALL_WITH_GRANT,
        )?;
        let mut accounts = BTreeMap::new();
        accounts.insert((admin.username.clone(), admin.host.clone()), admin);
        Ok(Self {
            inner: Arc::new(Mutex::new(AccountStoreInner {
                bootstrap_user: Some(bootstrap_user.to_owned()),
                accounts,
                persist_path: None,
                format_version: AUTH_FILE_VERSION,
            })),
        })
    }

    /// Opens an existing `<data_dir>/rustsql.auth` file without seeding accounts or modifying disk.
    pub fn open_existing(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let bytes = fs::read(&path)?;
        let (accounts, format_version) = decode_accounts(&bytes)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(AccountStoreInner {
                bootstrap_user: None,
                accounts,
                persist_path: Some(path),
                format_version,
            })),
        })
    }

    /// Opens an existing `<data_dir>/rustsql.auth` file or initializes a new one seeded with the
    /// configured bootstrap admin account (`ALL | GRANT_OPTION`).
    pub fn open_or_init(
        path: impl Into<PathBuf>,
        bootstrap_user: &str,
        bootstrap_password: &str,
    ) -> io::Result<Self> {
        let path = path.into();
        let admin = Account::new(
            bootstrap_user,
            DEFAULT_ACCOUNT_HOST,
            bootstrap_password,
            Privilege::ALL_WITH_GRANT,
        )
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

        let existed = path.exists();
        let (mut accounts, format_version) = if existed {
            let bytes = fs::read(&path)?;
            decode_accounts(&bytes)?
        } else {
            (BTreeMap::new(), AUTH_FILE_VERSION)
        };

        let key = (admin.username.clone(), admin.host.clone());
        let seeded = !accounts.contains_key(&key);
        if seeded {
            accounts.insert(key, admin);
        }

        if seeded || !existed {
            persist_accounts_atomic_versioned(&path, &accounts, format_version)?;
        }

        Ok(Self {
            inner: Arc::new(Mutex::new(AccountStoreInner {
                bootstrap_user: Some(bootstrap_user.to_owned()),
                accounts,
                persist_path: Some(path),
                format_version,
            })),
        })
    }

    /// Ensures the configured bootstrap admin account exists, seeding and persisting it if absent.
    pub fn ensure_bootstrap_admin(
        &self,
        bootstrap_user: &str,
        bootstrap_password: &str,
    ) -> io::Result<()> {
        let admin = Account::new(
            bootstrap_user,
            DEFAULT_ACCOUNT_HOST,
            bootstrap_password,
            Privilege::ALL_WITH_GRANT,
        )
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.bootstrap_user = Some(bootstrap_user.to_owned());
        let key = (admin.username.clone(), admin.host.clone());
        if let std::collections::btree_map::Entry::Vacant(e) = guard.accounts.entry(key) {
            e.insert(admin);
            if let Some(ref path) = guard.persist_path {
                persist_accounts_atomic_versioned(path, &guard.accounts, guard.format_version)?;
            }
        }
        Ok(())
    }

    /// Returns the on-disk `rustsql.auth` format version currently tracked by this store.
    pub fn format_version(&self) -> u32 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.format_version
    }

    fn find_legacy_table_grant_conflicts_locked(
        guard: &AccountStoreInner,
        catalog: &Catalog,
    ) -> Vec<LegacyTableGrantConflict> {
        if guard.format_version >= AUTH_FILE_VERSION {
            return Vec::new();
        }
        let legacy_single_db = !catalog.databases_explicit();
        let eff_default = catalog.effective_default_db();
        let mut objects: Vec<(String, String)> = catalog
            .table_names()
            .map(|k| {
                let (db, tbl) = split_storage_table_key(k, eff_default);
                (db.to_owned(), tbl.to_owned())
            })
            .collect();
        for (k, view) in catalog.views_entries_cloned() {
            let (db, _) = split_storage_table_key(&k, eff_default);
            objects.push((db.to_owned(), view.name));
        }
        objects.sort();
        objects.dedup();

        let mut conflicts = Vec::new();
        for acct in guard.accounts.values() {
            for ((g_db, g_tbl), &privs) in &acct.table_privs {
                if privs.is_empty() {
                    continue;
                }
                let matching_objects: Vec<(String, String)> = objects
                    .iter()
                    .filter(|(c_db, c_name)| {
                        (legacy_single_db || c_db.eq_ignore_ascii_case(g_db))
                            && c_name.eq_ignore_ascii_case(g_tbl)
                    })
                    .cloned()
                    .collect();
                let is_conflict = matching_objects.len() > 1
                    || (matching_objects.len() == 1 && matching_objects[0].1 != *g_tbl);
                if is_conflict {
                    conflicts.push(LegacyTableGrantConflict {
                        username: acct.username.clone(),
                        host: acct.host.clone(),
                        grant_db: g_db.clone(),
                        grant_table: g_tbl.clone(),
                        privileges: privs,
                        matching_objects,
                    });
                }
            }
        }
        conflicts
    }

    /// Detects legacy V1 table-level grants that conflict with V2 exact-case table matching.
    /// Returns an empty list if the auth store is already on V2 (`AUTH_FILE_VERSION`) or newer.
    pub fn find_legacy_table_grant_conflicts(
        &self,
        catalog: &Catalog,
    ) -> Vec<LegacyTableGrantConflict> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::find_legacy_table_grant_conflicts_locked(&guard, catalog)
    }

    /// Validates a legacy V1 `rustsql.auth` file against `catalog` and upgrades it to V2 if clean.
    ///
    /// Refuses startup with `io::ErrorKind::InvalidData` if any legacy V1 table grant matches
    /// multiple case-distinct catalog objects or has a case-mismatched spelling against a catalog
    /// object. Never copies combined privileges to matching objects.
    pub fn validate_or_upgrade_legacy_table_grants(&self, catalog: &Catalog) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.format_version >= AUTH_FILE_VERSION {
            return Ok(());
        }
        let conflicts = Self::find_legacy_table_grant_conflicts_locked(&guard, catalog);
        if !conflicts.is_empty() {
            let mut details = String::from(
                "Legacy rustsql.auth v1 contains table-level grant(s) incompatible with exact-case table grants (v2):\n",
            );
            for conflict in &conflicts {
                details.push_str("  - ");
                details.push_str(&conflict.to_string());
                details.push('\n');
            }
            details.push_str(
                "Run `rustsql auth-upgrade --data-dir <DIR> --clear-conflicting-grants` to remove only these conflicting legacy grants and upgrade rustsql.auth to v2, then reapply the intended exact-case GRANT statements.",
            );
            return Err(io::Error::new(io::ErrorKind::InvalidData, details));
        }
        guard.format_version = AUTH_FILE_VERSION;
        if let Some(ref path) = guard.persist_path {
            persist_accounts_atomic_versioned(path, &guard.accounts, guard.format_version)?;
        }
        Ok(())
    }

    /// Removes ONLY conflicting legacy V1 table-level grants (never copying privileges to any
    /// catalog object), upgrades `rustsql.auth` to V2, persists atomically, and returns the
    /// cleared conflicts so an administrator can reapply the intended exact-case `GRANT`s.
    pub fn clear_conflicting_legacy_table_grants(
        &self,
        catalog: &Catalog,
    ) -> io::Result<Vec<LegacyTableGrantConflict>> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.format_version >= AUTH_FILE_VERSION {
            return Ok(Vec::new());
        }
        let conflicts = Self::find_legacy_table_grant_conflicts_locked(&guard, catalog);
        for c in &conflicts {
            let key = (c.username.clone(), c.host.clone());
            if let Some(acct) = guard.accounts.get_mut(&key) {
                acct.table_privs
                    .remove(&(c.grant_db.clone(), c.grant_table.clone()));
            }
        }
        guard.format_version = AUTH_FILE_VERSION;
        if let Some(ref path) = guard.persist_path {
            persist_accounts_atomic_versioned(path, &guard.accounts, guard.format_version)?;
        }
        Ok(conflicts)
    }

    /// Constant-time `caching_sha2_password` fast-auth verification over loopback hosts
    /// (`127.0.0.1`, `localhost`, `%`).
    pub fn authenticate(
        &self,
        username: &str,
        nonce: &[u8; 20],
        response: &[u8],
    ) -> Option<AuthenticatedUser> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let candidate_key = ["127.0.0.1", "localhost", "%"].into_iter().find_map(|h| {
            let key = (username.to_owned(), h.to_owned());
            guard.accounts.contains_key(&key).then_some(key)
        });

        let Some(key) = candidate_key else {
            // Dummy constant-time work so unknown usernames do not create a timing oracle.
            let dummy = [0u8; 32];
            let _ = verify_stage2_scramble(&dummy, nonce, response);
            return None;
        };

        let acct = &guard.accounts[&key];
        if verify_stage2_scramble(&acct.stage2, nonce, response) {
            Some(AuthenticatedUser {
                username: acct.username.clone(),
                host: acct.host.clone(),
            })
        } else {
            None
        }
    }

    fn find_account_key(
        accounts: &BTreeMap<(String, String), Account>,
        username: &str,
        host: Option<&str>,
    ) -> Option<(String, String)> {
        if let Some(h) = host {
            let key = (username.to_owned(), h.to_owned());
            return accounts.contains_key(&key).then_some(key);
        }
        for h in [DEFAULT_ACCOUNT_HOST, "localhost", "%"] {
            let key = (username.to_owned(), h.to_owned());
            if accounts.contains_key(&key) {
                return Some(key);
            }
        }
        accounts.keys().find(|(u, _)| u == username).cloned()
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
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        let acct = guard.accounts.get(&key).or_else(|| {
            Self::find_account_key(&guard.accounts, username, None)
                .and_then(|k| guard.accounts.get(&k))
        });
        let allowed = acct.is_some_and(|a| a.effective_privs(db, table).contains(required));
        if allowed {
            Ok(())
        } else {
            Err(SqlError::command_denied(
                command,
                username,
                table.unwrap_or(""),
            ))
        }
    }

    /// Returns true if `user@host` holds `GRANT_OPTION` on `(db, table)` (or globally).
    pub fn has_grant_option(
        &self,
        username: &str,
        host: &str,
        db: Option<&str>,
        table: Option<&str>,
    ) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        let acct = guard.accounts.get(&key).or_else(|| {
            Self::find_account_key(&guard.accounts, username, None)
                .and_then(|k| guard.accounts.get(&k))
        });
        acct.is_some_and(|a| {
            a.effective_privs(db, table)
                .contains(Privilege::GRANT_OPTION)
        })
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
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        guard
            .accounts
            .get(&key)
            .is_some_and(|a| a.effective_privs(db, table).contains(required))
    }

    /// Only the configured bootstrap account can delegate SUPER before it has been granted.
    pub(crate) fn is_bootstrap(&self, user: &str, host: &str) -> bool {
        host == DEFAULT_ACCOUNT_HOST
            && self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .bootstrap_user
                .as_deref()
                == Some(user)
    }

    pub(crate) fn protected_account(&self, username: &str, host: Option<&str>) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = Self::find_account_key(&guard.accounts, username, host).unwrap_or_else(|| {
            (
                username.to_owned(),
                host.unwrap_or(DEFAULT_ACCOUNT_HOST).to_owned(),
            )
        });
        (guard.bootstrap_user.as_deref() == Some(username) && key.1 == DEFAULT_ACCOUNT_HOST)
            || guard
                .accounts
                .get(&key)
                .is_some_and(|a| a.global_privs.contains(Privilege::SUPER))
    }

    pub(crate) fn persistent_path(&self) -> Option<PathBuf> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .persist_path
            .clone()
    }

    /// Returns true if the exact `(username, host)` account holds global `Privilege::SUPER`
    /// (NOT merely `GRANT_OPTION`). Never falls back to another host's account if the connection's
    /// account was dropped.
    pub fn has_super(&self, username: &str, host: &str) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        guard
            .accounts
            .get(&key)
            .is_some_and(|a| a.global_privs.contains(Privilege::SUPER))
    }

    /// Authenticates `(username, nonce, response)` and verifies global `Privilege::SUPER` under a
    /// single lock acquisition, returning `(AuthenticatedUser, stage2)` with no TOCTOU window.
    ///
    /// Distinguishes bad credentials (`Err(false)`) from valid credentials lacking global `SUPER`
    /// (`Err(true)`).
    pub fn authenticate_super_with_stage2(
        &self,
        username: &str,
        nonce: &[u8; 20],
        response: &[u8],
    ) -> Result<(AuthenticatedUser, [u8; 32]), bool> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let candidate_key = ["127.0.0.1", "localhost", "%"].into_iter().find_map(|h| {
            let key = (username.to_owned(), h.to_owned());
            guard.accounts.contains_key(&key).then_some(key)
        });

        let Some(key) = candidate_key else {
            let dummy = [0u8; 32];
            let _ = verify_stage2_scramble(&dummy, nonce, response);
            return Err(false);
        };

        let acct = &guard.accounts[&key];
        if !verify_stage2_scramble(&acct.stage2, nonce, response) {
            return Err(false);
        }
        if !acct.global_privs.contains(Privilege::SUPER) {
            return Err(true);
        }
        Ok((
            AuthenticatedUser {
                username: acct.username.clone(),
                host: acct.host.clone(),
            },
            acct.stage2,
        ))
    }

    /// Returns the `stage2` credential digest for the exact `(username, host)` account if it
    /// exists and holds global `Privilege::SUPER`.
    pub fn super_stage2_if_authorized(&self, username: &str, host: &str) -> Option<[u8; 32]> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        guard
            .accounts
            .get(&key)
            .filter(|a| a.global_privs.contains(Privilege::SUPER))
            .map(|a| a.stage2)
    }

    /// Returns true if the exact `(username, host)` account still exists, still holds global
    /// `Privilege::SUPER`, and still has the exact same `stage2` credential digest (constant-time).
    pub fn verify_super_unchanged(
        &self,
        username: &str,
        host: &str,
        expected_stage2: &[u8; 32],
    ) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        guard.accounts.get(&key).is_some_and(|a| {
            a.global_privs.contains(Privilege::SUPER) && bool::from(a.stage2.ct_eq(expected_stage2))
        })
    }

    /// Returns true if the exact `(username, host)` account may run `SHUTDOWN`.
    pub fn has_shutdown(&self, username: &str, host: &str) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        guard.accounts.get(&key).is_some_and(|a| {
            a.global_privs.contains(Privilege::SHUTDOWN) || a.global_privs.contains(Privilege::ALL)
        })
    }

    /// Returns true if the exact `(username, host)` account holds global administrative/SUPER
    /// privileges (used for `SHOW PROCESSLIST` visibility of all threads and `KILL` of other
    /// users' threads). Never falls back to another host's account if the connection's account
    /// was dropped.
    pub fn has_super_or_admin(&self, username: &str, host: &str) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        guard.accounts.get(&key).is_some_and(|a| {
            a.global_privs.contains(Privilege::GRANT_OPTION)
                || a.global_privs.contains(Privilege::SUPER)
        })
    }

    /// Returns true if `user@host` has any privilege visible on `(db, table)` (used for `SHOW TABLES`).
    pub fn has_any_table_privilege(
        &self,
        username: &str,
        host: &str,
        db: &str,
        table: &str,
    ) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        let acct = guard.accounts.get(&key).or_else(|| {
            Self::find_account_key(&guard.accounts, username, None)
                .and_then(|k| guard.accounts.get(&k))
        });
        acct.is_some_and(|a| !a.effective_privs(Some(db), Some(table)).is_empty())
    }

    /// Returns true if `user@host` has any privilege on database `db` (global, DB-level, or on
    /// any table inside `db`). Used for `SHOW DATABASES`, `USE db`, `COM_INIT_DB`, and
    /// `INFORMATION_SCHEMA.SCHEMATA`.
    pub fn has_any_database_privilege(&self, username: &str, host: &str, db: &str) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        let acct = guard.accounts.get(&key).or_else(|| {
            Self::find_account_key(&guard.accounts, username, None)
                .and_then(|k| guard.accounts.get(&k))
        });
        acct.is_some_and(|a| a.has_any_database_priv(db))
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
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        let acct = guard.accounts.get(&key).or_else(|| {
            Self::find_account_key(&guard.accounts, username, None)
                .and_then(|k| guard.accounts.get(&k))
        });
        let allowed = acct.is_some_and(|a| a.effective_privs(Some(db), None).contains(required));
        if allowed {
            Ok(())
        } else {
            Err(SqlError::db_access_denied(username, host, db, span))
        }
    }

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
        if password.is_empty() {
            return Err(SqlError::empty_password_rejected(password_span));
        }
        let resolved_host = host.unwrap_or(DEFAULT_ACCOUNT_HOST);
        let acct = Account::new(username, resolved_host, password, Privilege::NONE)
            .map_err(|msg| SqlError::syntax(msg, span))?;

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (acct.username.clone(), acct.host.clone());
        if guard.accounts.contains_key(&key) {
            if if_not_exists {
                return Ok(());
            }
            return Err(SqlError::account_operation_failed(
                "CREATE USER",
                username,
                resolved_host,
                span,
            ));
        }

        guard.accounts.insert(key, acct);
        Self::persist_locked(&guard)
    }

    /// `ALTER USER [IF EXISTS] 'user'[@'host'] IDENTIFIED BY 'password'`.
    pub fn alter_user(
        &self,
        username: &str,
        host: Option<&str>,
        password: &str,
        if_exists: bool,
        span: Option<Span>,
        password_span: Option<Span>,
    ) -> Result<(), SqlError> {
        if password.is_empty() {
            return Err(SqlError::empty_password_rejected(password_span));
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(key) = Self::find_account_key(&guard.accounts, username, host) else {
            if if_exists {
                return Ok(());
            }
            return Err(SqlError::account_operation_failed(
                "ALTER USER",
                username,
                host.unwrap_or(DEFAULT_ACCOUNT_HOST),
                span,
            ));
        };
        let new_stage2 = compute_password_stage2(password);
        if let Some(acct) = guard.accounts.get_mut(&key) {
            acct.stage2 = new_stage2;
        }
        Self::persist_locked(&guard)
    }

    /// `DROP USER [IF EXISTS] 'user'[@'host']`.
    pub fn drop_user(
        &self,
        username: &str,
        host: Option<&str>,
        if_exists: bool,
        span: Option<Span>,
    ) -> Result<(), SqlError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(key) = Self::find_account_key(&guard.accounts, username, host) else {
            if if_exists {
                return Ok(());
            }
            return Err(SqlError::account_operation_failed(
                "DROP USER",
                username,
                host.unwrap_or(DEFAULT_ACCOUNT_HOST),
                span,
            ));
        };
        guard.accounts.remove(&key);
        Self::persist_locked(&guard)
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
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(key) = Self::find_account_key(&guard.accounts, username, host) else {
            return Err(SqlError::account_operation_failed(
                "GRANT",
                username,
                host.unwrap_or(DEFAULT_ACCOUNT_HOST),
                span,
            ));
        };
        if privs.contains(Privilege::SHUTDOWN) && db.is_some() {
            return Err(global_privilege_scope_error(span));
        }
        if let Some(acct) = guard.accounts.get_mut(&key) {
            match (db, table) {
                (None, None) => {
                    acct.global_privs |= privs;
                }
                (Some(d), None) => {
                    let existing_key = acct
                        .db_privs
                        .keys()
                        .find(|k| k.eq_ignore_ascii_case(d))
                        .cloned()
                        .unwrap_or_else(|| d.to_owned());
                    let entry = acct.db_privs.entry(existing_key).or_default();
                    *entry |= privs;
                }
                (Some(d), Some(t)) => {
                    let existing_key = acct
                        .table_privs
                        .keys()
                        .find(|(kd, kt)| kd.eq_ignore_ascii_case(d) && kt == t)
                        .cloned()
                        .unwrap_or_else(|| (d.to_owned(), t.to_owned()));
                    let entry = acct.table_privs.entry(existing_key).or_default();
                    *entry |= privs;
                }
                (None, Some(_)) => {
                    return Err(SqlError::syntax(
                        "No database selected for table-level GRANT",
                        span,
                    ));
                }
            }
        }
        Self::persist_locked(&guard)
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
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(key) = Self::find_account_key(&guard.accounts, username, host) else {
            return Err(SqlError::account_operation_failed(
                "REVOKE",
                username,
                host.unwrap_or(DEFAULT_ACCOUNT_HOST),
                span,
            ));
        };
        // `REVOKE ALL [PRIVILEGES]` clears both data/DDL bits and GRANT_OPTION at that scope.
        let effective_revoke = if privs.contains(Privilege::ALL) {
            privs | Privilege::GRANT_OPTION | Privilege::SHUTDOWN
        } else {
            privs
        };
        if privs.contains(Privilege::SHUTDOWN) {
            if db.is_some() {
                return Err(global_privilege_scope_error(span));
            }
            // `ALL PRIVILEGES` includes it and cannot be stored with one privilege missing.
            if !privs.contains(Privilege::ALL)
                && guard
                    .accounts
                    .get(&key)
                    .is_some_and(|a| a.global_privs.contains(Privilege::ALL))
            {
                return Err(SqlError::unsupported(
                    "Revoking only SHUTDOWN from an account with ALL PRIVILEGES is not supported; revoke ALL PRIVILEGES and grant the privileges to keep",
                    span,
                ));
            }
        }
        if let Some(acct) = guard.accounts.get_mut(&key) {
            match (db, table) {
                (None, None) => {
                    acct.global_privs = acct.global_privs.difference(effective_revoke);
                }
                (Some(d), None) => {
                    if let Some(existing_key) = acct
                        .db_privs
                        .keys()
                        .find(|k| k.eq_ignore_ascii_case(d))
                        .cloned()
                        && let Some(entry) = acct.db_privs.get_mut(&existing_key)
                    {
                        *entry = entry.difference(effective_revoke);
                        if entry.is_empty() {
                            acct.db_privs.remove(&existing_key);
                        }
                    }
                }
                (Some(d), Some(t)) => {
                    if let Some(existing_key) = acct
                        .table_privs
                        .keys()
                        .find(|(kd, kt)| kd.eq_ignore_ascii_case(d) && kt == t)
                        .cloned()
                        && let Some(entry) = acct.table_privs.get_mut(&existing_key)
                    {
                        *entry = entry.difference(effective_revoke);
                        if entry.is_empty() {
                            acct.table_privs.remove(&existing_key);
                        }
                    }
                }
                (None, Some(_)) => {
                    return Err(SqlError::syntax(
                        "No database selected for table-level REVOKE",
                        span,
                    ));
                }
            }
        }
        Self::persist_locked(&guard)
    }

    /// Returns `(column_header, grant_lines)` for `SHOW GRANTS [FOR 'user'[@'host']]`.
    pub fn show_grants(
        &self,
        username: &str,
        host: Option<&str>,
        span: Option<Span>,
    ) -> Result<(String, Vec<String>), SqlError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(key) = Self::find_account_key(&guard.accounts, username, host) else {
            return Err(SqlError::account_operation_failed(
                "SHOW GRANTS",
                username,
                host.unwrap_or(DEFAULT_ACCOUNT_HOST),
                span,
            ));
        };
        let acct = &guard.accounts[&key];
        let header = format!("Grants for {}@{}", acct.username, acct.host);
        Ok((header, acct.render_grants()))
    }

    fn persist_locked(guard: &AccountStoreInner) -> Result<(), SqlError> {
        if let Some(ref path) = guard.persist_path {
            persist_accounts_atomic_versioned(path, &guard.accounts, guard.format_version)
                .map_err(|err| {
                    SqlError::storage(format!("Failed to persist rustsql.auth: {err}"))
                })?;
        }
        Ok(())
    }

    /// Encodes the current persisted `rustsql.auth` payload directly from memory without doing
    /// disk I/O under the mutex, avoiding Windows sharing-violation races with concurrent
    /// `CREATE USER` / `GRANT` atomic renames during online hot backups.
    ///
    /// Returns `Ok(None)` for pure in-memory account stores (`persist_path.is_none()`).
    pub fn snapshot_encoded_bytes(
        &self,
    ) -> Result<Option<Vec<u8>>, crate::storage::format::StorageError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.persist_path.is_none() {
            return Ok(None);
        }
        Ok(Some(encode_accounts_versioned(
            &guard.accounts,
            guard.format_version,
        )))
    }
}

fn write_len_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn read_u32(data: &[u8], pos: &mut usize) -> io::Result<u32> {
    if *pos + 4 > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated u32 in rustsql.auth",
        ));
    }
    let val = u32::from_le_bytes(data[*pos..*pos + 4].try_into().expect("4 bytes"));
    *pos += 4;
    Ok(val)
}

fn read_len_str(data: &[u8], pos: &mut usize) -> io::Result<String> {
    let len = read_u32(data, pos)? as usize;
    if *pos + len > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated string in rustsql.auth",
        ));
    }
    let s = std::str::from_utf8(&data[*pos..*pos + len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in rustsql.auth"))?
        .to_owned();
    *pos += len;
    Ok(s)
}

fn encode_accounts_versioned(
    accounts: &BTreeMap<(String, String), Account>,
    version: u32,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(accounts.len() as u32).to_le_bytes());
    for acct in accounts.values() {
        write_len_str(&mut body, &acct.username);
        write_len_str(&mut body, &acct.host);
        body.extend_from_slice(&acct.stage2);
        body.extend_from_slice(&acct.global_privs.bits().to_le_bytes());

        body.extend_from_slice(&(acct.db_privs.len() as u32).to_le_bytes());
        for (db, privs) in &acct.db_privs {
            write_len_str(&mut body, db);
            body.extend_from_slice(&privs.bits().to_le_bytes());
        }

        body.extend_from_slice(&(acct.table_privs.len() as u32).to_le_bytes());
        for ((db, tbl), privs) in &acct.table_privs {
            write_len_str(&mut body, db);
            write_len_str(&mut body, tbl);
            body.extend_from_slice(&privs.bits().to_le_bytes());
        }
    }

    let mut crc = Crc32Hasher::new();
    crc.update(&body);
    let checksum = crc.finalize();

    let mut file_bytes = Vec::with_capacity(20 + body.len());
    file_bytes.extend_from_slice(AUTH_FILE_MAGIC);
    file_bytes.extend_from_slice(&version.to_le_bytes());
    file_bytes.extend_from_slice(&checksum.to_le_bytes());
    file_bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
    file_bytes.extend_from_slice(&body);
    file_bytes
}

type AccountMap = BTreeMap<(String, String), Account>;

fn decode_accounts(bytes: &[u8]) -> io::Result<(AccountMap, u32)> {
    if bytes.len() < 20 || &bytes[0..8] != AUTH_FILE_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt rustsql.auth header",
        ));
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
    if version != AUTH_FILE_VERSION_V1 && version != AUTH_FILE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported rustsql.auth version {version}"),
        ));
    }
    let expected_crc = u32::from_le_bytes(bytes[12..16].try_into().expect("4 bytes"));
    let body_len = u32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes")) as usize;
    if 20 + body_len != bytes.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated rustsql.auth body",
        ));
    }
    let body = &bytes[20..];
    let mut crc = Crc32Hasher::new();
    crc.update(body);
    if crc.finalize() != expected_crc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "checksum mismatch in rustsql.auth",
        ));
    }

    let mut pos = 0usize;
    let count = read_u32(body, &mut pos)? as usize;
    let mut accounts = BTreeMap::new();
    for _ in 0..count {
        let username = read_len_str(body, &mut pos)?;
        let host = read_len_str(body, &mut pos)?;
        if pos + 32 > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated stage2 hash in rustsql.auth",
            ));
        }
        let mut stage2 = [0u8; 32];
        stage2.copy_from_slice(&body[pos..pos + 32]);
        pos += 32;
        let global_privs = Privilege::from_bits(read_u32(body, &mut pos)?);

        let db_count = read_u32(body, &mut pos)? as usize;
        let mut db_privs = BTreeMap::new();
        for _ in 0..db_count {
            let db = read_len_str(body, &mut pos)?;
            let p = Privilege::from_bits(read_u32(body, &mut pos)?);
            db_privs.insert(db, p);
        }

        let tbl_count = read_u32(body, &mut pos)? as usize;
        let mut table_privs = BTreeMap::new();
        for _ in 0..tbl_count {
            let db = read_len_str(body, &mut pos)?;
            let tbl = read_len_str(body, &mut pos)?;
            let p = Privilege::from_bits(read_u32(body, &mut pos)?);
            table_privs.insert((db, tbl), p);
        }

        let key = (username.clone(), host.clone());
        accounts.insert(
            key,
            Account {
                username,
                host,
                stage2,
                global_privs,
                db_privs,
                table_privs,
            },
        );
    }

    Ok((accounts, version))
}

fn persist_accounts_atomic_versioned(
    path: &Path,
    accounts: &BTreeMap<(String, String), Account>,
    version: u32,
) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("auth.tmp");
    let encoded = encode_accounts_versioned(accounts, version);
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(&encoded)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        fs::File::open(dir_path)?.sync_all()?;
    }
    Ok(())
}

// ============================================================================
// Query Cancellation & Processlist Registry (`SHOW PROCESSLIST`, `KILL [CONNECTION|QUERY]`)
// ============================================================================

/// Point-in-time snapshot of one active connection returned by `SHOW [FULL] PROCESSLIST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub id: u32,
    pub user: String,
    pub host: String,
    pub db: Option<String>,
    pub command: String,
    pub time_sec: i64,
    pub state: String,
    pub info: Option<String>,
}

/// Redacts plaintext credentials from account-management SQL before publishing to the live
/// processlist (`SHOW [FULL] PROCESSLIST`), preventing even `SUPER` users from reading
/// plaintext passwords in `CREATE USER`, `ALTER USER`, `GRANT ... IDENTIFIED BY/WITH`, or
/// `SET PASSWORD`.
pub fn sanitize_sql_for_processlist(sql: &str) -> std::borrow::Cow<'_, str> {
    sanitize_sql_for_processlist_with_mode(sql, false)
}

/// Longest statement text the process list keeps (MySQL's `PROCESSLIST.INFO` is as long).
const MAX_PROCESSLIST_INFO_BYTES: usize = 65_535;
/// Longest statement that is redacted token by token rather than as a whole.
const MAX_REDACTABLE_SQL_BYTES: usize = 2 * 1024 * 1024;

/// The first `max` bytes of `text`, not splitting a character.
pub(crate) fn clip_text(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Mode-aware variant of [`sanitize_sql_for_processlist`] honoring the session's
/// `NO_BACKSLASH_ESCAPES` SQL mode so string boundaries match the SQL parser identically.
pub fn sanitize_sql_for_processlist_with_mode(
    sql: &str,
    no_backslash_escapes: bool,
) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;

    use crate::lexer::{Lexer, TokenKind};

    let might_have_secret = sql
        .as_bytes()
        .windows(8)
        .any(|w| w.eq_ignore_ascii_case(b"identifi") || w.eq_ignore_ascii_case(b"password"));
    if !might_have_secret {
        return Cow::Borrowed(sql);
    }
    // Redacting needs all tokens at once, which for a huge statement is many times its size.
    if sql.len() > MAX_REDACTABLE_SQL_BYTES {
        return Cow::Borrowed("<redacted>");
    }

    let mut lexer = Lexer::new(sql, no_backslash_escapes);
    let mut tokens = Vec::new();
    loop {
        match lexer.next_token() {
            Ok(tok) => {
                let is_eof = matches!(tok.kind, TokenKind::Eof);
                tokens.push(tok);
                if is_eof {
                    break;
                }
            }
            Err(_) => {
                // Fail-closed: lexing failed on a statement mentioning IDENTIFIED/PASSWORD.
                return Cow::Borrowed("<redacted>");
            }
        }
    }

    let is_secret_lit =
        |kind: &TokenKind<'_>| matches!(kind, TokenKind::StrLit(_) | TokenKind::HexLit(_));
    let mut redact_ranges: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        match &tokens[i].kind {
            // `SET PASSWORD [FOR user] = <secret> [REPLACE <old>] ...` anywhere in the token
            // stream (including multi-statement batches like `SELECT 1; SET PASSWORD = 'secret'`).
            TokenKind::Word(w)
                if w.eq_ignore_ascii_case("SET")
                    && tokens.get(i + 1).is_some_and(|t| {
                        matches!(t.kind, TokenKind::Word(p) if p.eq_ignore_ascii_case("PASSWORD"))
                    }) =>
            {
                let mut j = i + 2;
                let mut saw_eq = false;
                while j < tokens.len() {
                    match &tokens[j].kind {
                        TokenKind::Semicolon | TokenKind::Eof => break,
                        TokenKind::Word(kw) if kw.eq_ignore_ascii_case("WHERE") && saw_eq => break,
                        TokenKind::Eq => {
                            saw_eq = true;
                            if let Some(val) = tokens.get(j + 1)
                                && is_secret_lit(&val.kind)
                            {
                                redact_ranges.push((val.span.start, val.span.end));
                                j += 2;
                                // Also redact adjacent concatenated string/hex literals (`'a' 'b'`).
                                while let Some(extra) = tokens.get(j)
                                    && is_secret_lit(&extra.kind)
                                {
                                    redact_ranges.push((extra.span.start, extra.span.end));
                                    j += 1;
                                }
                                continue;
                            }
                            return Cow::Borrowed("<redacted>");
                        }
                        TokenKind::Word(kw) if kw.eq_ignore_ascii_case("REPLACE") => {
                            if let Some(val) = tokens.get(j + 1)
                                && is_secret_lit(&val.kind)
                            {
                                redact_ranges.push((val.span.start, val.span.end));
                                j += 2;
                                while let Some(extra) = tokens.get(j)
                                    && is_secret_lit(&extra.kind)
                                {
                                    redact_ranges.push((extra.span.start, extra.span.end));
                                    j += 1;
                                }
                                continue;
                            }
                            return Cow::Borrowed("<redacted>");
                        }
                        kind if saw_eq && is_secret_lit(kind) => {
                            redact_ranges.push((tokens[j].span.start, tokens[j].span.end));
                            j += 1;
                        }
                        _ => j += 1,
                    }
                }
                if !saw_eq {
                    return Cow::Borrowed("<redacted>");
                }
                i = j;
                continue;
            }
            // `IDENTIFIED BY <secret>`, `IDENTIFIED WITH <plugin> [BY|AS <secret>]`, plus
            // optional `REPLACE <old_secret>` within the same user specification.
            TokenKind::Word(w) if w.eq_ignore_ascii_case("IDENTIFIED") => {
                let next_kind = tokens.get(i + 1).map(|t| &t.kind);
                let is_identified_clause = matches!(
                    next_kind,
                    Some(TokenKind::Word(kw))
                        if kw.eq_ignore_ascii_case("BY") || kw.eq_ignore_ascii_case("WITH")
                );
                if !is_identified_clause {
                    // Fail closed on malformed password clauses like `IDENTIFIED 'secret'` or
                    // `IDENTIFIED = 'secret'`.
                    if matches!(
                        next_kind,
                        Some(TokenKind::StrLit(_) | TokenKind::HexLit(_) | TokenKind::Eq)
                    ) || matches!(
                        next_kind,
                        Some(TokenKind::Word(kw))
                            if kw.eq_ignore_ascii_case("AS") || kw.eq_ignore_ascii_case("REPLACE")
                    ) {
                        return Cow::Borrowed("<redacted>");
                    }
                    i += 1;
                    continue;
                }

                let mut j = i + 1;
                let mut saw_handled_clause = false;
                while j < tokens.len() {
                    match &tokens[j].kind {
                        TokenKind::Semicolon | TokenKind::Comma | TokenKind::Eof => break,
                        TokenKind::Word(kw) if kw.eq_ignore_ascii_case("IDENTIFIED") => break,
                        TokenKind::Word(kw) if kw.eq_ignore_ascii_case("BY") => {
                            if let Some(val) = tokens.get(j + 1)
                                && is_secret_lit(&val.kind)
                            {
                                redact_ranges.push((val.span.start, val.span.end));
                                saw_handled_clause = true;
                                j += 2;
                                while let Some(extra) = tokens.get(j)
                                    && is_secret_lit(&extra.kind)
                                {
                                    redact_ranges.push((extra.span.start, extra.span.end));
                                    j += 1;
                                }
                                continue;
                            }
                            // `IDENTIFIED BY RANDOM PASSWORD` contains no plaintext secret.
                            if tokens.get(j + 1).is_some_and(|t| {
                                matches!(t.kind, TokenKind::Word(r) if r.eq_ignore_ascii_case("RANDOM"))
                            }) && tokens.get(j + 2).is_some_and(|t| {
                                matches!(t.kind, TokenKind::Word(p) if p.eq_ignore_ascii_case("PASSWORD"))
                            }) {
                                saw_handled_clause = true;
                                j += 3;
                                continue;
                            }
                            return Cow::Borrowed("<redacted>");
                        }
                        TokenKind::Word(kw) if kw.eq_ignore_ascii_case("AS") => {
                            if let Some(val) = tokens.get(j + 1)
                                && is_secret_lit(&val.kind)
                            {
                                redact_ranges.push((val.span.start, val.span.end));
                                saw_handled_clause = true;
                                j += 2;
                                while let Some(extra) = tokens.get(j)
                                    && is_secret_lit(&extra.kind)
                                {
                                    redact_ranges.push((extra.span.start, extra.span.end));
                                    j += 1;
                                }
                                continue;
                            }
                            return Cow::Borrowed("<redacted>");
                        }
                        TokenKind::Word(kw) if kw.eq_ignore_ascii_case("REPLACE") => {
                            if let Some(val) = tokens.get(j + 1)
                                && is_secret_lit(&val.kind)
                            {
                                redact_ranges.push((val.span.start, val.span.end));
                                saw_handled_clause = true;
                                j += 2;
                                while let Some(extra) = tokens.get(j)
                                    && is_secret_lit(&extra.kind)
                                {
                                    redact_ranges.push((extra.span.start, extra.span.end));
                                    j += 1;
                                }
                                continue;
                            }
                            return Cow::Borrowed("<redacted>");
                        }
                        TokenKind::Word(kw) if j == i + 1 && kw.eq_ignore_ascii_case("WITH") => {
                            // `IDENTIFIED WITH <plugin>` is valid even without `BY`/`AS`.
                            if tokens.get(j + 1).is_some_and(|t| {
                                matches!(t.kind, TokenKind::Word(_) | TokenKind::StrLit(_))
                            }) {
                                saw_handled_clause = true;
                                j += 2;
                            } else {
                                return Cow::Borrowed("<redacted>");
                            }
                        }
                        // Safety net: redact any remaining string/hex literal inside an
                        // `IDENTIFIED` clause so malformed variants never leak a secret.
                        kind if is_secret_lit(kind) => {
                            redact_ranges.push((tokens[j].span.start, tokens[j].span.end));
                            j += 1;
                        }
                        TokenKind::Eq => {
                            return Cow::Borrowed("<redacted>");
                        }
                        _ => j += 1,
                    }
                }
                if !saw_handled_clause {
                    return Cow::Borrowed("<redacted>");
                }
                i = j;
                continue;
            }
            // Legacy `PASSWORD(<secret>)` function call anywhere in the query.
            TokenKind::Word(w)
                if w.eq_ignore_ascii_case("PASSWORD")
                    && tokens
                        .get(i + 1)
                        .is_some_and(|t| matches!(t.kind, TokenKind::LParen)) =>
            {
                if let Some(arg) = tokens.get(i + 2) {
                    if matches!(arg.kind, TokenKind::RParen) {
                        i += 3;
                        continue;
                    }
                    if is_secret_lit(&arg.kind)
                        && tokens
                            .get(i + 3)
                            .is_some_and(|t| matches!(t.kind, TokenKind::RParen))
                    {
                        redact_ranges.push((arg.span.start, arg.span.end));
                        i += 4;
                        continue;
                    }
                }
                return Cow::Borrowed("<redacted>");
            }
            _ => {}
        }
        i += 1;
    }

    if redact_ranges.is_empty() {
        return Cow::Borrowed(sql);
    }

    redact_ranges.sort_by_key(|&(s, _)| s);
    let mut out = String::with_capacity(sql.len());
    let mut cursor = 0usize;
    for (start, end) in redact_ranges {
        if start >= cursor
            && end <= sql.len()
            && sql.is_char_boundary(start)
            && sql.is_char_boundary(end)
        {
            out.push_str(&sql[cursor..start]);
            out.push_str("'<redacted>'");
            cursor = end;
        }
    }
    if cursor <= sql.len() {
        out.push_str(&sql[cursor..]);
    }
    Cow::Owned(out)
}

struct CancelEntry {
    flag: Arc<AtomicBool>,
    kill_conn_flag: Arc<AtomicBool>,
    peer_tcp: Option<TcpStream>,
    username: String,
    account_host: String,
    host: String,
    db: Option<String>,
    command: String,
    state: String,
    info: Option<String>,
    state_since: Instant,
}

impl fmt::Debug for CancelEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelEntry")
            .field("username", &self.username)
            .field("account_host", &self.account_host)
            .field("host", &self.host)
            .field("db", &self.db)
            .field("command", &self.command)
            .field("state", &self.state)
            .finish()
    }
}

/// Thread-safe registry mapping active `connection_id`s to their cancellation flags, disconnect
/// handles, and live `SHOW PROCESSLIST` metadata.
#[derive(Debug, Default, Clone)]
pub struct CancelRegistry {
    inner: Arc<Mutex<HashMap<u32, CancelEntry>>>,
    /// Who asked the server to stop, once someone has.
    shutdown_request: Arc<Mutex<Option<String>>>,
}

/// RAII guard unregistering a connection's cancellation/processlist entry on disconnect.
#[derive(Debug)]
pub struct CancelGuard {
    registry: CancelRegistry,
    connection_id: u32,
    flag: Arc<AtomicBool>,
    kill_conn_flag: Arc<AtomicBool>,
}

impl CancelGuard {
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }

    pub fn is_killed(&self) -> bool {
        self.kill_conn_flag.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        if !self.is_killed() {
            self.flag.store(false, Ordering::Release);
        }
    }

    pub fn set_command(&self, command: &str, state: &str, info: Option<&str>) {
        self.set_command_with_mode(command, state, info, false);
    }

    pub fn set_command_with_mode(
        &self,
        command: &str,
        state: &str,
        info: Option<&str>,
        no_backslash_escapes: bool,
    ) {
        let sanitized = info.map(|sql| {
            let text = sanitize_sql_for_processlist_with_mode(sql, no_backslash_escapes);
            clip_text(&text, MAX_PROCESSLIST_INFO_BYTES).to_owned()
        });
        let mut guard = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(&self.connection_id) {
            entry.command.clear();
            entry.command.push_str(command);
            entry.state.clear();
            entry.state.push_str(state);
            entry.info = sanitized;
            entry.state_since = Instant::now();
        }
    }

    pub fn set_idle(&self) {
        self.set_command("Sleep", "", None);
    }

    pub fn set_db(&self, db: Option<String>) {
        let mut guard = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(&self.connection_id) {
            entry.db = db;
        }
    }
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let mut guard = self
            .registry
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&self.connection_id);
    }
}

impl CancelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `connection_id` with minimal metadata and returns an RAII `CancelGuard`.
    pub fn register(&self, connection_id: u32, username: impl Into<String>) -> CancelGuard {
        self.register_connection(
            connection_id,
            username,
            DEFAULT_ACCOUNT_HOST,
            DEFAULT_ACCOUNT_HOST,
            None,
            None,
        )
    }

    /// Registers a live TCP connection with authenticated `(username, account_host)`, peer display
    /// host, database, and cloned socket handle for `SHOW [FULL] PROCESSLIST` and `KILL`.
    pub fn register_connection(
        &self,
        connection_id: u32,
        username: impl Into<String>,
        account_host: impl Into<String>,
        peer_host: impl Into<String>,
        db: Option<String>,
        peer_tcp: Option<TcpStream>,
    ) -> CancelGuard {
        let flag = Arc::new(AtomicBool::new(false));
        let kill_conn_flag = Arc::new(AtomicBool::new(false));
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            connection_id,
            CancelEntry {
                flag: Arc::clone(&flag),
                kill_conn_flag: Arc::clone(&kill_conn_flag),
                peer_tcp,
                username: username.into(),
                account_host: account_host.into(),
                host: peer_host.into(),
                db,
                command: "Sleep".to_owned(),
                state: String::new(),
                info: None,
                state_since: Instant::now(),
            },
        );
        CancelGuard {
            registry: self.clone(),
            connection_id,
            flag,
            kill_conn_flag,
        }
    }

    /// Asks the server to stop (`SHUTDOWN`).
    pub fn request_shutdown(&self, requested_by: String) {
        self.shutdown_request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert(requested_by);
    }

    pub fn shutdown_requested(&self) -> Option<String> {
        self.shutdown_request
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Interrupts the statements that are running and returns how many connections run one.
    pub fn interrupt_running(&self) -> usize {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut running = 0;
        for entry in guard.values().filter(|entry| entry.command != "Sleep") {
            entry.flag.store(true, Ordering::Release);
            running += 1;
        }
        running
    }

    /// Interrupts every running statement and marks every connection to be closed, for shutdown.
    pub fn interrupt_all(&self) {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in guard.values() {
            entry.flag.store(true, Ordering::Release);
            entry.kill_conn_flag.store(true, Ordering::Release);
        }
    }

    /// Closes the sockets of the connections that are left, to end a blocked read or write.
    pub fn close_all(&self) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in guard.values_mut() {
            if let Some(tcp) = entry.peer_tcp.take() {
                let _ = tcp.shutdown(Shutdown::Both);
            }
        }
    }

    /// Signals query cancellation (`KILL QUERY <id>`) enforcing exact `(user, account_host)`
    /// ownership or SUPER/admin privilege. Returns `1094 / HY000` if missing, or `1095 / HY000`
    /// if not owner of thread.
    /// Whether the client of a connection has closed it. Only the thread that serves the
    /// connection may ask, while it isn't reading: the socket is briefly made non-blocking.
    pub(crate) fn client_gone(&self, connection_id: u32) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(tcp) = guard.get(&connection_id).and_then(|e| e.peer_tcp.as_ref()) else {
            return false;
        };
        if tcp.set_nonblocking(true).is_err() {
            return false;
        }
        let gone = match tcp.peek(&mut [0]) {
            Ok(n) => n == 0,
            Err(e) => e.kind() != std::io::ErrorKind::WouldBlock,
        };
        // A socket left non-blocking would fail its next read.
        let restored = tcp.set_nonblocking(false).is_ok();
        gone || !restored
    }

    pub fn cancel_query(
        &self,
        target_conn_id: u32,
        caller_user: Option<&str>,
        caller_host: &str,
        caller_is_admin: bool,
    ) -> Result<(), SqlError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(entry) = guard.get(&target_conn_id) else {
            return Err(SqlError::unknown_thread_id(target_conn_id));
        };
        if !caller_is_admin
            && let Some(caller) = caller_user
            && (caller != entry.username || caller_host != entry.account_host)
        {
            return Err(SqlError::not_thread_owner(target_conn_id));
        }
        entry.flag.store(true, Ordering::Release);
        Ok(())
    }

    /// Cancels any active query AND disconnects `target_conn_id` (`KILL [CONNECTION] <id>`),
    /// enforcing exact `(user, account_host)` ownership or SUPER/admin privilege (`1094` if
    /// missing, `1095` if unauthorized).
    pub fn kill_connection(
        &self,
        target_conn_id: u32,
        caller_conn_id: u32,
        caller_user: Option<&str>,
        caller_host: &str,
        caller_is_admin: bool,
    ) -> Result<(), SqlError> {
        let tcp_to_shutdown = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.get_mut(&target_conn_id) else {
                return Err(SqlError::unknown_thread_id(target_conn_id));
            };
            if !caller_is_admin
                && let Some(caller) = caller_user
                && (caller != entry.username || caller_host != entry.account_host)
            {
                return Err(SqlError::not_thread_owner(target_conn_id));
            }
            entry.flag.store(true, Ordering::Release);
            entry.kill_conn_flag.store(true, Ordering::Release);
            if target_conn_id != caller_conn_id {
                entry.peer_tcp.take()
            } else {
                None
            }
        };
        if let Some(tcp) = tcp_to_shutdown {
            let _ = tcp.shutdown(Shutdown::Both);
        }
        Ok(())
    }

    /// Captures a sorted snapshot of live connections visible to the caller for
    /// `SHOW [FULL] PROCESSLIST`, enforcing exact `(user, account_host)` matching for non-admin
    /// callers.
    pub fn snapshot_processlist(
        &self,
        caller_user: Option<&str>,
        caller_host: &str,
        caller_is_admin: bool,
        full: bool,
    ) -> Vec<ProcessInfo> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut rows: Vec<ProcessInfo> = guard
            .iter()
            .filter(|(_, entry)| {
                caller_is_admin
                    || caller_user
                        .is_none_or(|u| u == entry.username && caller_host == entry.account_host)
            })
            .map(|(&id, entry)| {
                let info = entry.info.as_ref().map(|sql| {
                    if full {
                        sql.clone()
                    } else {
                        sql.chars().take(100).collect()
                    }
                });
                ProcessInfo {
                    id,
                    user: entry.username.clone(),
                    host: entry.host.clone(),
                    db: entry.db.clone(),
                    command: entry.command.clone(),
                    time_sec: entry.state_since.elapsed().as_secs() as i64,
                    state: entry.state.clone(),
                    info,
                }
            })
            .collect();
        rows.sort_by_key(|r| r.id);
        rows
    }

    /// Directly signals cancellation for `target_conn_id` without user authorization checks.
    pub fn cancel_direct(&self, target_conn_id: u32) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get(&target_conn_id) {
            entry.flag.store(true, Ordering::Release);
            true
        } else {
            false
        }
    }

    pub fn active_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{compute_caching_sha2_scramble, generate_nonce};

    #[test]
    fn stage2_only_scramble_verification_works_without_plaintext_or_stage1() {
        let store = AccountStore::new_in_memory("admin", "very-secret-pw").unwrap();
        let nonce = generate_nonce().unwrap();
        let good = compute_caching_sha2_scramble("very-secret-pw", &nonce);
        let bad = compute_caching_sha2_scramble("wrong-pw", &nonce);

        let ok = store.authenticate("admin", &nonce, &good).unwrap();
        assert_eq!(ok.username, "admin");
        assert_eq!(ok.host, "127.0.0.1");
        assert!(store.authenticate("admin", &nonce, &bad).is_none());
        assert!(store.authenticate("ghost", &nonce, &good).is_none());
        assert!(store.authenticate("admin", &nonce, &[]).is_none());
    }

    #[test]
    fn auth_file_contains_no_plaintext_password_and_roundtrips() {
        let dir = std::env::temp_dir().join(format!(
            "rustsql_auth_unit_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("rustsql.auth");
        let secret = "SuperSecretBootstrap999!";
        let alice_pw = "AliceSecretPassword777!";

        let store = AccountStore::open_or_init(&path, "admin", secret).unwrap();
        store
            .create_user("alice", None, alice_pw, false, None, None)
            .unwrap();
        store
            .grant("alice", None, Some("appdb"), None, Privilege::SELECT, None)
            .unwrap();

        let raw_bytes = fs::read(&path).unwrap();
        let raw_lossy = String::from_utf8_lossy(&raw_bytes);
        assert!(!raw_lossy.contains(secret));
        assert!(!raw_lossy.contains(alice_pw));

        // Reopen and verify auth + privileges survived.
        let reopened = AccountStore::open_or_init(&path, "admin", secret).unwrap();
        let nonce = generate_nonce().unwrap();
        let tok = compute_caching_sha2_scramble(alice_pw, &nonce);
        assert!(reopened.authenticate("alice", &nonce, &tok).is_some());
        assert!(
            reopened
                .check_privilege(
                    "alice",
                    "127.0.0.1",
                    Some("appdb"),
                    Some("items"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .is_ok()
        );
        assert_eq!(
            reopened
                .check_privilege(
                    "alice",
                    "127.0.0.1",
                    Some("appdb"),
                    Some("items"),
                    Privilege::INSERT,
                    "INSERT"
                )
                .unwrap_err()
                .errno,
            1142
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn auth_file_created_and_persisted_with_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "rustsql_auth_mode_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("rustsql.auth");

        let store = AccountStore::open_or_init(&path, "admin", "BootstrapSecret999!").unwrap();
        let mode_after_init = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_init, 0o600);

        // Even if a stale .auth.tmp exists with permissive mode, atomic persist enforces 0600.
        let tmp_path = path.with_extension("auth.tmp");
        fs::write(&tmp_path, b"stale").unwrap();
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644)).unwrap();

        store
            .create_user("bob", None, "BobSecretPassword777!", false, None, None)
            .unwrap();
        let mode_after_create = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_create, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dropped_account_does_not_inherit_super_from_another_host() {
        let store = AccountStore::new_in_memory("root", "RootSecret123!").unwrap();
        store
            .create_user("alice", Some("%"), "WildcardPw!", false, None, None)
            .unwrap();
        store
            .grant("alice", Some("%"), None, None, Privilege::SUPER, None)
            .unwrap();
        store
            .create_user("alice", Some("127.0.0.1"), "LocalPw!", false, None, None)
            .unwrap();

        assert!(store.has_super_or_admin("alice", "%"));
        assert!(!store.has_super_or_admin("alice", "127.0.0.1"));

        // Drop `'alice'@'127.0.0.1'`: an existing connection authenticated as `'alice'@'127.0.0.1'`
        // MUST NOT fall back to `'alice'@'%'` and inherit SUPER privileges!
        store
            .drop_user("alice", Some("127.0.0.1"), false, None)
            .unwrap();
        assert!(!store.has_super_or_admin("alice", "127.0.0.1"));
        assert!(store.has_super_or_admin("alice", "%"));
    }

    #[test]
    fn processlist_ownership_enforces_exact_user_and_account_host() {
        let reg = CancelRegistry::new();
        let _g_local =
            reg.register_connection(10, "alice", "127.0.0.1", "127.0.0.1:40010", None, None);
        let _g_wild = reg.register_connection(11, "alice", "%", "10.0.0.5:40011", None, None);

        // Non-admin `'alice'@'127.0.0.1'` sees ONLY conn 10, not conn 11 (`'alice'@'%'`).
        let local_view = reg.snapshot_processlist(Some("alice"), "127.0.0.1", false, true);
        assert_eq!(
            local_view.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![10]
        );

        let wild_view = reg.snapshot_processlist(Some("alice"), "%", false, true);
        assert_eq!(wild_view.iter().map(|p| p.id).collect::<Vec<_>>(), vec![11]);

        // Cross-host KILL QUERY / KILL CONNECTION with same username must fail with 1095!
        let err_q = reg
            .cancel_query(11, Some("alice"), "127.0.0.1", false)
            .unwrap_err();
        assert_eq!(err_q.errno, 1095);
        let err_c = reg
            .kill_connection(11, 10, Some("alice"), "127.0.0.1", false)
            .unwrap_err();
        assert_eq!(err_c.errno, 1095);

        // Exact matching `(user, account_host)` succeeds; admin sees & can cancel both.
        assert!(
            reg.cancel_query(10, Some("alice"), "127.0.0.1", false)
                .is_ok()
        );
        assert!(reg.cancel_query(11, Some("alice"), "%", false).is_ok());
        let admin_view = reg.snapshot_processlist(Some("root"), "127.0.0.1", true, true);
        assert_eq!(
            admin_view.iter().map(|p| p.id).collect::<Vec<_>>(),
            vec![10, 11]
        );
    }

    #[test]
    fn processlist_redacts_plaintext_account_passwords() {
        let cases = [
            (
                "CREATE USER 'alice'@'127.0.0.1' IDENTIFIED BY 'TopSecret123!'",
                "TopSecret123!",
            ),
            (
                "ALTER USER 'alice'@'127.0.0.1' IDENTIFIED BY 'NewSecret456!'",
                "NewSecret456!",
            ),
            (
                "CREATE USER 'bob' /*!80000 IDENTIFIED BY 'ExecCommentPw!' */",
                "ExecCommentPw!",
            ),
            (
                "CREATE USER 'bob' IDENTIFIED /* trick */ BY 'Esc''Secret!'",
                "Secret!",
            ),
            (
                "SET PASSWORD FOR 'alice'@'127.0.0.1' = 'SetPwSecret!'",
                "SetPwSecret!",
            ),
            (
                "CREATE USER 'alice' IDENTIFIED BY 'UnterminatedSecret!",
                "UnterminatedSecret!",
            ),
        ];
        for (sql, secret) in cases {
            let redacted = sanitize_sql_for_processlist(sql);
            assert!(
                !redacted.contains(secret),
                "secret {secret:?} leaked in sanitized SQL: {redacted:?}"
            );
            assert!(
                redacted.contains("<redacted>"),
                "expected <redacted> marker in {redacted:?}"
            );
        }

        // Normal SELECT referencing a column named `password` is preserved untouched.
        let benign = "SELECT id, password FROM accounts WHERE id = 1";
        assert_eq!(sanitize_sql_for_processlist(benign), benign);

        // Verify CancelGuard::set_command redacts automatically before storing in ProcessInfo!
        let reg = CancelRegistry::new();
        let g = reg.register_connection(42, "root", "127.0.0.1", "127.0.0.1:50042", None, None);
        g.set_command(
            "Query",
            "executing",
            Some("ALTER USER 'u'@'127.0.0.1' IDENTIFIED BY 'LiveWireSecret99!'"),
        );
        let snap = reg.snapshot_processlist(Some("root"), "127.0.0.1", true, true);
        let info = snap[0].info.as_deref().unwrap_or("");
        assert!(!info.contains("LiveWireSecret99!"), "leaked info: {info:?}");
        assert!(info.contains("<redacted>"), "missing redaction: {info:?}");
    }

    #[test]
    fn processlist_redacts_bypass_variants_and_no_backslash_escapes() {
        // 1. NO_BACKSLASH_ESCAPES desync bypass: `'a\'` closes the string literal under
        //    NO_BACKSLASH_ESCAPES so `IDENTIFIED BY 'RealSecret123'` is real SQL!
        let nbe_sql = r"CREATE USER 'a\' IDENTIFIED BY 'RealSecret123' /* ' */";
        let redacted_nbe = sanitize_sql_for_processlist_with_mode(nbe_sql, true);
        assert!(
            !redacted_nbe.contains("RealSecret123"),
            "NO_BACKSLASH_ESCAPES secret leaked: {redacted_nbe:?}"
        );
        assert!(redacted_nbe.contains("<redacted>"));

        // 2. ALTER USER ... IDENTIFIED BY 'new' REPLACE 'old' redacts BOTH secrets.
        let replace_sql = "ALTER USER 'u'@'127.0.0.1' IDENTIFIED BY 'NewPw#1' REPLACE 'OldPw#0'";
        let redacted_rep = sanitize_sql_for_processlist(replace_sql);
        assert!(
            !redacted_rep.contains("NewPw#1"),
            "leaked new pw: {redacted_rep:?}"
        );
        assert!(
            !redacted_rep.contains("OldPw#0"),
            "leaked old pw: {redacted_rep:?}"
        );
        assert_eq!(redacted_rep.matches("<redacted>").count(), 2);

        // 3. IDENTIFIED WITH <plugin> AS <lit> and BY <lit>.
        let with_as = "CREATE USER 'u' IDENTIFIED WITH caching_sha2_password AS 'HashSecret99'";
        let redacted_as = sanitize_sql_for_processlist(with_as);
        assert!(
            !redacted_as.contains("HashSecret99"),
            "leaked AS secret: {redacted_as:?}"
        );
        assert!(redacted_as.contains("<redacted>"));

        let with_by =
            "ALTER USER 'u' IDENTIFIED WITH caching_sha2_password BY 'BySecret88' REPLACE 'Old88'";
        let redacted_by = sanitize_sql_for_processlist(with_by);
        assert!(!redacted_by.contains("BySecret88"));
        assert!(!redacted_by.contains("Old88"));

        // 4. Hex literals (0x... and X'...') and uppercase 0X... (fail-closed).
        for (sql, secret) in [
            (
                "CREATE USER 'u' IDENTIFIED BY 0x736563726574",
                "736563726574",
            ),
            (
                "CREATE USER 'u' IDENTIFIED BY X'736563726574'",
                "736563726574",
            ),
            (
                "CREATE USER 'u' IDENTIFIED BY 0X736563726574",
                "736563726574",
            ),
        ] {
            let r = sanitize_sql_for_processlist(sql);
            assert!(!r.contains(secret), "hex secret leaked in {r:?}");
            assert!(r.contains("<redacted>"));
        }

        // 5. Multi-statement batch with SET PASSWORD not at token 0.
        let multi = "SELECT 1; SET PASSWORD = 'BatchSecret!'";
        let redacted_multi = sanitize_sql_for_processlist(multi);
        assert!(
            !redacted_multi.contains("BatchSecret!"),
            "multi-stmt SET PASSWORD leaked: {redacted_multi:?}"
        );
        assert!(redacted_multi.contains("<redacted>"));
        assert!(redacted_multi.starts_with("SELECT 1;"));

        // 6. Adjacent concatenated string literals + fail-closed unrecognized expressions.
        let concat_lit = "CREATE USER 'u' IDENTIFIED BY 'PartOne' 'PartTwo'";
        let redacted_concat = sanitize_sql_for_processlist(concat_lit);
        assert!(!redacted_concat.contains("PartOne"));
        assert!(!redacted_concat.contains("PartTwo"));

        let expr_pw = "SET PASSWORD FOR 'u'@'127.0.0.1' = PASSWORD('LegacySecret!')";
        let redacted_expr = sanitize_sql_for_processlist(expr_pw);
        assert!(!redacted_expr.contains("LegacySecret!"));
        assert_eq!(redacted_expr, "<redacted>");

        // 7. Benign queries remain untouched.
        let benign = "SELECT id, password FROM accounts WHERE id = 1";
        assert_eq!(sanitize_sql_for_processlist(benign), benign);
    }

    #[test]
    fn table_grants_and_revokes_are_exact_case_while_db_is_case_insensitive() {
        let store = AccountStore::new_in_memory("root", "rootpw").unwrap();
        store
            .create_user("reader", Some("%"), "rpw", false, None, None)
            .unwrap();

        // Grant SELECT on app.caseitems and INSERT on APP.CaseItems (DB is case-insensitive,
        // table name is exact-case matching RustSQL's lower_case_table_names = 0 tables/views).
        store
            .grant(
                "reader",
                Some("%"),
                Some("app"),
                Some("caseitems"),
                Privilege::SELECT,
                None,
            )
            .unwrap();
        store
            .grant(
                "reader",
                Some("%"),
                Some("APP"),
                Some("CaseItems"),
                Privilege::INSERT,
                None,
            )
            .unwrap();

        assert!(
            store
                .check_privilege(
                    "reader",
                    "%",
                    Some("APP"),
                    Some("caseitems"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .is_ok()
        );
        assert_eq!(
            store
                .check_privilege(
                    "reader",
                    "%",
                    Some("app"),
                    Some("CaseItems"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .unwrap_err()
                .errno,
            1142
        );
        assert!(
            store
                .check_privilege(
                    "reader",
                    "%",
                    Some("app"),
                    Some("CaseItems"),
                    Privilege::INSERT,
                    "INSERT"
                )
                .is_ok()
        );
        assert_eq!(
            store
                .check_privilege(
                    "reader",
                    "%",
                    Some("app"),
                    Some("caseitems"),
                    Privilege::INSERT,
                    "INSERT"
                )
                .unwrap_err()
                .errno,
            1142
        );
        assert!(store.has_any_table_privilege("reader", "%", "app", "caseitems"));
        assert!(store.has_any_table_privilege("reader", "%", "app", "CaseItems"));
        assert!(!store.has_any_table_privilege("reader", "%", "app", "CASEITEMS"));

        // Revoking SELECT on CaseItems does NOT affect caseitems.
        store
            .revoke(
                "reader",
                Some("%"),
                Some("app"),
                Some("CaseItems"),
                Privilege::SELECT,
                None,
            )
            .unwrap();
        assert!(
            store
                .check_privilege(
                    "reader",
                    "%",
                    Some("app"),
                    Some("caseitems"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .is_ok()
        );

        // Revoking SELECT on APP.caseitems revokes caseitems (DB case-insensitive) while leaving CaseItems INSERT intact.
        store
            .revoke(
                "reader",
                Some("%"),
                Some("APP"),
                Some("caseitems"),
                Privilege::SELECT,
                None,
            )
            .unwrap();
        assert!(!store.has_any_table_privilege("reader", "%", "app", "caseitems"));
        assert!(
            store
                .check_privilege(
                    "reader",
                    "%",
                    Some("app"),
                    Some("CaseItems"),
                    Privilege::INSERT,
                    "INSERT"
                )
                .is_ok()
        );
    }

    #[test]
    fn v1_legacy_table_grant_upgrade_preflight_and_clear() {
        let dir =
            std::env::temp_dir().join(format!("rustsql_auth_v1_upgrade_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let auth_path = dir.join("rustsql.auth");

        // Build an in-memory catalog with explicit database `app` containing:
        // - case-distinct base tables `Items` and `items`
        // - base table `CaseObj` and view `caseobj`
        // - single table `onlylower`
        // - exact-match table `orders`
        // Plus a separate database `other` with `other.ORDERS` to prove explicit-DB isolation!
        let mut s = crate::session::Session::new();
        s.execute_one("CREATE DATABASE app;").unwrap();
        s.execute_one("CREATE DATABASE other;").unwrap();
        s.execute_one("USE app;").unwrap();
        s.execute_one("CREATE TABLE Items (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE items (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE CaseObj (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE VIEW caseobj AS SELECT 1 AS id;")
            .unwrap();
        s.execute_one("CREATE TABLE onlylower (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE orders (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE other.ORDERS (id INT PRIMARY KEY);")
            .unwrap();
        let cat = s.catalog();

        // Create a store and persist it as legacy V1 on disk.
        let seed = AccountStore::open_or_init(&auth_path, "root", "rootpw").unwrap();
        seed.create_user("alice", Some("%"), "apw", false, None, None)
            .unwrap();
        seed.grant(
            "alice",
            Some("%"),
            Some("app"),
            Some("Items"),
            Privilege::SELECT | Privilege::INSERT,
            None,
        )
        .unwrap();
        seed.grant(
            "alice",
            Some("%"),
            Some("app"),
            Some("CaseObj"),
            Privilege::SELECT,
            None,
        )
        .unwrap();
        seed.grant(
            "alice",
            Some("%"),
            Some("app"),
            Some("ONLYLOWER"),
            Privilege::SELECT,
            None,
        )
        .unwrap();
        seed.grant(
            "alice",
            Some("%"),
            Some("app"),
            Some("orders"),
            Privilege::SELECT,
            None,
        )
        .unwrap();

        // Re-encode the persisted accounts with AUTH_FILE_VERSION_V1.
        {
            let guard = seed.inner.lock().unwrap();
            persist_accounts_atomic_versioned(&auth_path, &guard.accounts, AUTH_FILE_VERSION_V1)
                .unwrap();
        }
        let v1_bytes_before = fs::read(&auth_path).unwrap();

        // Reopen as legacy V1 and run preflight validation -> MUST refuse with InvalidData!
        let loaded = AccountStore::open_existing(&auth_path).unwrap();
        assert_eq!(loaded.format_version(), AUTH_FILE_VERSION_V1);
        let conflicts = loaded.find_legacy_table_grant_conflicts(&cat);
        assert_eq!(conflicts.len(), 3);
        let err = loaded
            .validate_or_upgrade_legacy_table_grants(&cat)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("auth-upgrade"));
        assert_eq!(loaded.format_version(), AUTH_FILE_VERSION_V1);
        assert_eq!(fs::read(&auth_path).unwrap(), v1_bytes_before);

        // Clearing conflicting grants removes ONLY the 3 conflicting entries, never copies
        // privileges to either table, preserves `orders`, and upgrades on-disk file to V2.
        let cleared = loaded.clear_conflicting_legacy_table_grants(&cat).unwrap();
        assert_eq!(cleared.len(), 3);
        assert_eq!(loaded.format_version(), AUTH_FILE_VERSION);

        let reloaded = AccountStore::open_existing(&auth_path).unwrap();
        assert_eq!(reloaded.format_version(), AUTH_FILE_VERSION);
        assert!(reloaded.find_legacy_table_grant_conflicts(&cat).is_empty());
        assert!(
            reloaded
                .validate_or_upgrade_legacy_table_grants(&cat)
                .is_ok()
        );

        // Conflicting grants were cleared (NOT copied to any case variant).
        assert!(!reloaded.has_any_table_privilege("alice", "%", "app", "Items"));
        assert!(!reloaded.has_any_table_privilege("alice", "%", "app", "items"));
        assert!(!reloaded.has_any_table_privilege("alice", "%", "app", "CaseObj"));
        assert!(!reloaded.has_any_table_privilege("alice", "%", "app", "caseobj"));
        assert!(!reloaded.has_any_table_privilege("alice", "%", "app", "onlylower"));
        assert!(!reloaded.has_any_table_privilege("alice", "%", "app", "ONLYLOWER"));
        // Non-conflicting exact-case grant on `orders` is preserved intact!
        assert!(
            reloaded
                .check_privilege(
                    "alice",
                    "%",
                    Some("app"),
                    Some("orders"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .is_ok()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
