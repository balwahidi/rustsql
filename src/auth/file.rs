//! The account file `rustsql.auth`: a header (magic, version, checksum, length) and the accounts.
//!
//! Version 4 adds, after what version 3 has: the state of each account, its privileges on columns,
//! and how its password is stored. Builds before it refuse the file. A file of an older version is
//! read with the names that its privileges have now (`Privilege::with_rights_before_v4`) and is
//! written as version 4 with the first change of an account.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use crc32fast::Hasher as Crc32Hasher;

use super::privileges::GrantLevel;
use super::{
    Account, AccountMap, AccountState, Credential, PasswordLifetime, Privilege, RequireTls,
};

pub(super) const AUTH_FILE_MAGIC: &[u8; 8] = b"RSQLAUTH";
/// Legacy auth file format version where table-level grants were folded case-insensitively.
pub const AUTH_FILE_VERSION_V1: u32 = 1;
/// Auth file format version with exact-case table-level grants (no per-account `RequireTls`).
pub const AUTH_FILE_VERSION_V2: u32 = 2;
/// Auth file format version with trailing `RequireTls`.
pub const AUTH_FILE_VERSION_V3: u32 = 3;
/// Current version of the account file.
pub const AUTH_FILE_VERSION: u32 = 4;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

pub(super) fn write_len_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

/// Reads the body of the file front to back.
struct Reader<'b> {
    rest: &'b [u8],
}

impl<'b> Reader<'b> {
    fn bytes(&mut self, len: usize, what: &str) -> io::Result<&'b [u8]> {
        let (head, tail) = (self.rest.split_at_checked(len))
            .ok_or_else(|| invalid(format!("truncated {what} in rustsql.auth")))?;
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self, what: &str) -> io::Result<[u8; N]> {
        Ok(self.bytes(N, what)?.try_into().expect("length was checked"))
    }

    fn u8(&mut self, what: &str) -> io::Result<u8> {
        Ok(self.array::<1>(what)?[0])
    }

    fn u16(&mut self, what: &str) -> io::Result<u16> {
        self.array(what).map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> io::Result<u32> {
        self.array("u32").map(u32::from_le_bytes)
    }

    fn u64(&mut self, what: &str) -> io::Result<u64> {
        self.array(what).map(u64::from_le_bytes)
    }

    fn str(&mut self) -> io::Result<String> {
        let len = self.u32()? as usize;
        let bytes = self.bytes(len, "string")?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| invalid("invalid UTF-8 in rustsql.auth"))
    }

    /// A number of entries of at least `min_bytes` each, which must fit into what is left.
    fn count(&mut self, min_bytes: usize, what: &str) -> io::Result<usize> {
        let count = self.u32()? as usize;
        if count > self.rest.len() / min_bytes {
            return Err(invalid(format!(
                "{what} count exceeds rustsql.auth body size"
            )));
        }
        Ok(count)
    }

    fn privileges(&mut self, version: u32) -> io::Result<Privilege> {
        let raw = self.u32()?;
        let valid = match version {
            AUTH_FILE_VERSION => Privilege::ALL_WITH_GRANT | Privilege::SUPER,
            _ => Privilege::KNOWN_BEFORE_V4,
        };
        if version >= AUTH_FILE_VERSION_V3 && raw & !valid.bits() != 0 {
            return Err(invalid(format!(
                "unknown privilege bits 0x{raw:08X} in rustsql.auth"
            )));
        }
        Ok(Privilege::from_bits(raw & valid.bits()))
    }
}

/// The bits `ALL PRIVILEGES` had up to auth file V2 (`SELECT` to `INDEX`).
const ALL_BEFORE_V3: u32 = 0xff;

/// Gives an account that was written before version 4 what it could do then.
fn upgrade_rights(acct: &mut Account, version: u32) {
    // `ALL PRIVILEGES` on `*.*` has always allowed `SHUTDOWN`.
    if version < AUTH_FILE_VERSION_V3 && acct.global_privs.bits() & ALL_BEFORE_V3 == ALL_BEFORE_V3 {
        acct.global_privs |= Privilege::SHUTDOWN;
    }
    let global = acct.global_privs;
    let of_db = |db_privs: &BTreeMap<String, Privilege>, db: &str| {
        (db_privs.iter())
            .filter(|(name, _)| name.eq_ignore_ascii_case(db))
            .fold(global, |all, (_, privs)| all | *privs)
    };
    let before = acct.db_privs.clone();
    acct.global_privs = global.with_rights_before_v4(Privilege::NONE, GrantLevel::Global);
    for (db, privs) in &mut acct.db_privs {
        *privs = privs.with_rights_before_v4(of_db(&before, db), GrantLevel::Database);
    }
    for ((db, _), privs) in &mut acct.table_privs {
        *privs = privs.with_rights_before_v4(of_db(&before, db), GrantLevel::Table);
    }
    acct.state.granted_before_v4 = (std::iter::once(&acct.global_privs))
        .chain(acct.db_privs.values())
        .chain(acct.table_privs.values())
        .any(|privs| privs.contains(Privilege::SELECT));
}

const LOCKED: u8 = 1;
const EXPIRED: u8 = 2;
const GRANTED_BEFORE_V4: u8 = 4;

fn write_state(out: &mut Vec<u8>, acct: &Account) {
    let state = &acct.state;
    let mut flags = 0;
    for (set, flag) in [
        (state.locked, LOCKED),
        (state.expired, EXPIRED),
        (state.granted_before_v4, GRANTED_BEFORE_V4),
    ] {
        if set {
            flags |= flag;
        }
    }
    out.push(flags);
    let (tag, days) = match state.lifetime {
        PasswordLifetime::Default => (0, 0),
        PasswordLifetime::Never => (1, 0),
        PasswordLifetime::Days(days) => (2, days),
    };
    out.push(tag);
    out.extend_from_slice(&days.to_le_bytes());
    out.extend_from_slice(&state.password_changed.to_le_bytes());

    match &acct.credential {
        Credential::Fast(_) => out.push(0),
        Credential::Salted {
            salt, iterations, ..
        } => {
            out.push(1);
            out.extend_from_slice(salt);
            out.extend_from_slice(&iterations.to_le_bytes());
        }
    }

    let columns: usize = acct.column_privs.values().map(BTreeMap::len).sum();
    out.extend_from_slice(&(columns as u32).to_le_bytes());
    for ((db, table), privs) in &acct.column_privs {
        for (column, privs) in privs {
            write_len_str(out, db);
            write_len_str(out, table);
            write_len_str(out, column);
            out.extend_from_slice(&privs.bits().to_le_bytes());
        }
    }
}

fn read_state(body: &mut Reader<'_>, acct: &mut Account) -> io::Result<()> {
    let flags = body.u8("account state")?;
    if flags & !(LOCKED | EXPIRED | GRANTED_BEFORE_V4) != 0 {
        return Err(invalid("unknown account state in rustsql.auth"));
    }
    let tag = body.u8("account state")?;
    let days = body.u16("account state")?;
    acct.state = AccountState {
        locked: flags & LOCKED != 0,
        expired: flags & EXPIRED != 0,
        granted_before_v4: flags & GRANTED_BEFORE_V4 != 0,
        lifetime: match (tag, days) {
            (0, 0) => PasswordLifetime::Default,
            (1, 0) => PasswordLifetime::Never,
            (2, 1..) => PasswordLifetime::Days(days),
            _ => return Err(invalid("invalid password lifetime in rustsql.auth")),
        },
        password_changed: body.u64("account state")?,
    };
    match body.u8("password format")? {
        0 => {}
        1 => {
            let salt = body.array("password salt")?;
            let iterations = std::num::NonZeroU32::new(body.u32()?)
                .ok_or_else(|| invalid("invalid password format in rustsql.auth"))?;
            acct.credential = Credential::Salted {
                salt,
                iterations: iterations.get(),
                digest: *acct.credential.stored(),
            };
        }
        _ => return Err(invalid("invalid password format in rustsql.auth")),
    }
    for _ in 0..body.count(16, "column privilege")? {
        let object = (body.str()?, body.str()?);
        let column = body.str()?;
        let privs = body.privileges(AUTH_FILE_VERSION)?;
        if privs.is_empty() || !Privilege::COLUMN.contains(privs) {
            return Err(invalid("invalid column privilege in rustsql.auth"));
        }
        let columns = acct.column_privs.entry(object).or_default();
        if columns.insert(column, privs).is_some() {
            return Err(invalid("duplicate column privilege in rustsql.auth"));
        }
    }
    Ok(())
}

fn write_require_tls(out: &mut Vec<u8>, require: &RequireTls) {
    match require {
        RequireTls::None => out.push(0),
        RequireTls::Ssl => out.push(1),
        RequireTls::X509 { issuer, subject } => {
            out.push(2);
            out.push(u8::from(issuer.is_some()) | u8::from(subject.is_some()) << 1);
            for dn in [issuer, subject].into_iter().flatten() {
                write_len_str(out, dn);
            }
        }
    }
}

fn read_require_tls(body: &mut Reader<'_>) -> io::Result<RequireTls> {
    let flags = match body.u8("RequireTls tag")? {
        0 => return Ok(RequireTls::None),
        1 => return Ok(RequireTls::Ssl),
        2 => body.u8("RequireTls X509 flags")?,
        other => {
            return Err(invalid(format!(
                "invalid RequireTls tag {other} in rustsql.auth"
            )));
        }
    };
    if flags & !0x03 != 0 {
        return Err(invalid("invalid RequireTls X509 flags in rustsql.auth"));
    }
    let mut dn = |flag: u8, label: &str| {
        if flags & flag == 0 {
            return Ok(None);
        }
        let name = body.str()?;
        super::validate_dn_string(&name, label)
            .map_err(|msg| invalid(format!("{msg} in rustsql.auth")))?;
        Ok::<_, io::Error>(Some(name))
    };
    Ok(RequireTls::X509 {
        issuer: dn(1, "RequireTls issuer")?,
        subject: dn(2, "RequireTls subject")?,
    })
}

/// The file for `accounts`. A version before the current one loses what that version cannot hold.
pub(super) fn encode_accounts_versioned(accounts: &AccountMap, version: u32) -> Vec<u8> {
    let known = |privs: Privilege| match version {
        AUTH_FILE_VERSION => privs,
        _ => privs & Privilege::KNOWN_BEFORE_V4,
    };
    let mut body = Vec::new();
    body.extend_from_slice(&(accounts.len() as u32).to_le_bytes());
    for acct in accounts.values() {
        write_len_str(&mut body, &acct.username);
        write_len_str(&mut body, &acct.host);
        body.extend_from_slice(acct.credential.stored());
        body.extend_from_slice(&known(acct.global_privs).bits().to_le_bytes());
        body.extend_from_slice(&(acct.db_privs.len() as u32).to_le_bytes());
        for (db, privs) in &acct.db_privs {
            write_len_str(&mut body, db);
            body.extend_from_slice(&known(*privs).bits().to_le_bytes());
        }
        body.extend_from_slice(&(acct.table_privs.len() as u32).to_le_bytes());
        for ((db, tbl), privs) in &acct.table_privs {
            write_len_str(&mut body, db);
            write_len_str(&mut body, tbl);
            body.extend_from_slice(&known(*privs).bits().to_le_bytes());
        }
    }
    // The array above is the same in all versions, so an older build can check it.
    if version >= AUTH_FILE_VERSION_V3 {
        body.extend_from_slice(&(accounts.len() as u32).to_le_bytes());
        for acct in accounts.values() {
            write_require_tls(&mut body, &acct.require_tls);
        }
    }
    if version >= AUTH_FILE_VERSION {
        for acct in accounts.values() {
            write_state(&mut body, acct);
        }
    }

    let mut crc = Crc32Hasher::new();
    crc.update(&body);
    let mut file = Vec::with_capacity(20 + body.len());
    file.extend_from_slice(AUTH_FILE_MAGIC);
    file.extend_from_slice(&version.to_le_bytes());
    file.extend_from_slice(&crc.finalize().to_le_bytes());
    file.extend_from_slice(&(body.len() as u32).to_le_bytes());
    file.extend_from_slice(&body);
    file
}

/// The accounts of a file and its version.
pub(super) fn decode_accounts(bytes: &[u8]) -> io::Result<(AccountMap, u32)> {
    let Some((header, body)) = bytes.split_at_checked(20) else {
        return Err(invalid("corrupt rustsql.auth header"));
    };
    if &header[..8] != AUTH_FILE_MAGIC {
        return Err(invalid("corrupt rustsql.auth header"));
    }
    let field = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().expect("4 bytes"));
    let version = field(8);
    if !(AUTH_FILE_VERSION_V1..=AUTH_FILE_VERSION).contains(&version) {
        return Err(invalid(format!(
            "unsupported rustsql.auth version {version}; this build reads up to {AUTH_FILE_VERSION}"
        )));
    }
    if field(16) as usize != body.len() {
        return Err(invalid("truncated rustsql.auth body"));
    }
    let mut crc = Crc32Hasher::new();
    crc.update(body);
    if crc.finalize() != field(12) {
        return Err(invalid("checksum mismatch in rustsql.auth"));
    }

    let mut body = Reader { rest: body };
    let mut accounts = AccountMap::new();
    let mut keys = Vec::new();
    // Every account has two lengths, the password hash, the privileges and two counts.
    for _ in 0..body.count(52, "account")? {
        let (username, host) = (body.str()?, body.str()?);
        let credential = Credential::Fast(body.array("password hash")?);
        let global_privs = body.privileges(version)?;
        let mut db_privs = BTreeMap::new();
        for _ in 0..body.count(8, "db_privs")? {
            let (db, privs) = (body.str()?, body.privileges(version)?);
            if db_privs.insert(db, privs).is_some() && version >= AUTH_FILE_VERSION_V3 {
                return Err(invalid("duplicate db_privs key in rustsql.auth"));
            }
        }
        let mut table_privs = BTreeMap::new();
        for _ in 0..body.count(12, "table_privs")? {
            let object = (body.str()?, body.str()?);
            let privs = body.privileges(version)?;
            if table_privs.insert(object, privs).is_some() && version >= AUTH_FILE_VERSION_V3 {
                return Err(invalid("duplicate table_privs key in rustsql.auth"));
            }
        }
        let key = (username.clone(), host.clone());
        if version >= AUTH_FILE_VERSION_V2 && accounts.contains_key(&key) {
            return Err(invalid("duplicate account key in rustsql.auth"));
        }
        keys.push(key.clone());
        accounts.insert(
            key,
            Account {
                username,
                host,
                credential,
                global_privs,
                db_privs,
                table_privs,
                column_privs: BTreeMap::new(),
                require_tls: RequireTls::None,
                state: AccountState::default(),
            },
        );
    }
    if version >= AUTH_FILE_VERSION_V3 {
        if body.u32()? as usize != keys.len() {
            return Err(invalid("mismatched RequireTls entry count in rustsql.auth"));
        }
        for key in &keys {
            let require = read_require_tls(&mut body)?;
            if let Some(acct) = accounts.get_mut(key) {
                acct.require_tls = require;
            }
        }
    }
    if version >= AUTH_FILE_VERSION {
        for key in &keys {
            if let Some(acct) = accounts.get_mut(key) {
                read_state(&mut body, acct)?;
            }
        }
    } else {
        for acct in accounts.values_mut() {
            upgrade_rights(acct, version);
        }
        // Hosts are in lower case since version 4. Of two accounts that differ in the case of the
        // host only, the last one was the one that could log in.
        accounts = (accounts.into_values())
            .map(|mut acct| {
                acct.host.make_ascii_lowercase();
                ((acct.username.clone(), acct.host.clone()), acct)
            })
            .collect();
    }
    if version >= AUTH_FILE_VERSION_V2 && !body.rest.is_empty() {
        return Err(invalid(format!(
            "trailing bytes in rustsql.auth v{version}"
        )));
    }
    Ok((accounts, version))
}

/// The version in which `accounts` read as `version` are written. Table names of version 1 must be
/// checked against the catalog first (`validate_or_upgrade_legacy_table_grants`).
pub(super) const fn version_to_write(version: u32) -> u32 {
    if version == AUTH_FILE_VERSION_V1 {
        AUTH_FILE_VERSION_V1
    } else {
        AUTH_FILE_VERSION
    }
}

fn sync_dir_of(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir = match parent.as_os_str().is_empty() {
            true => Path::new("."),
            false => parent,
        };
        fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Replaces the file at `path`: a power failure leaves the old one or the new one.
fn replace_file(path: &Path, content: &[u8]) -> io::Result<()> {
    let tmp_path = path.with_extension("auth.tmp");
    let write = || {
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
        f.write_all(content)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)
    };
    write().inspect_err(|_| {
        let _ = fs::remove_file(&tmp_path);
    })?;
    sync_dir_of(path)
}

/// Writes the accounts in the given version.
pub(super) fn persist_accounts_atomic_versioned(
    path: &Path,
    accounts: &AccountMap,
    version: u32,
) -> io::Result<()> {
    let previous = fs::read(path).ok();
    let result = replace_file(path, &encode_accounts_versioned(accounts, version));
    if result.is_err()
        && let Some(previous) = previous
        && fs::read(path).ok().as_ref() != Some(&previous)
    {
        // The new file is in place, but may not be there after a power failure. The caller goes
        // back to the old accounts, and so must the file.
        let _ = replace_file(path, &previous);
    }
    result
}
