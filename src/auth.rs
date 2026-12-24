//! Stage 7: Multi-account authentication (`caching_sha2_password` verified purely from `stage2`),
//! per-global / per-database / per-table privilege bitmasks, atomic `rustsql.auth` persistence,
//! and connection-level query cancellation (`CancelRegistry`).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, TcpStream};
use std::ops::{BitAnd, BitOr, BitOrAssign};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crc32fast::Hasher as Crc32Hasher;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::ast::PrivilegeKind;
pub use crate::ast::RequireTls;
use crate::catalog::{Catalog, split_storage_table_key};
use crate::error::{Span, SqlError};

const AUTH_FILE_MAGIC: &[u8; 8] = b"RSQLAUTH";
/// Legacy auth file format version where table-level grants were folded case-insensitively.
pub const AUTH_FILE_VERSION_V1: u32 = 1;
/// Auth file format version with exact-case table-level grants (no per-account `RequireTls`).
pub const AUTH_FILE_VERSION_V2: u32 = 2;
/// Current auth file format version with exact-case table-level grants and trailing `RequireTls`.
pub const AUTH_FILE_VERSION: u32 = 3;

/// Maximum permitted byte length of an X.509 `REQUIRE ISSUER` / `REQUIRE SUBJECT` DN string.
pub const MAX_DN_LEN: usize = 1024;

/// Validates an X.509 DN string for `REQUIRE ISSUER` / `REQUIRE SUBJECT` and `rustsql.auth` V3.
pub fn validate_dn_string(s: &str, label: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err(format!("{label} value must not be empty"));
    }
    if s.len() > MAX_DN_LEN {
        return Err(format!(
            "{label} value exceeds maximum length of {MAX_DN_LEN} bytes"
        ));
    }
    if s.chars().any(char::is_control) {
        return Err(format!("{label} value must not contain control characters"));
    }
    Ok(())
}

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
    pub const SHUTDOWN: Self = Self(1 << 13);
    pub const TRIGGER: Self = Self(1 << 10);
    pub const CREATE_TEMPORARY_TABLES: Self = Self(1 << 20);
    pub const REPLICATION_SLAVE: Self = Self(1 << 11);
    pub const REPLICATION_CLIENT: Self = Self(1 << 12);

    /// All object-level data, DDL and trigger privileges.
    pub const ALL_OBJECT: Self = Self(
        Self::SELECT.0
            | Self::INSERT.0
            | Self::UPDATE.0
            | Self::DELETE.0
            | Self::CREATE.0
            | Self::ALTER.0
            | Self::DROP.0
            | Self::INDEX.0
            | Self::TRIGGER.0
            | Self::CREATE_TEMPORARY_TABLES.0,
    );

    /// Global-only privileges that cannot be granted on `db.*` or `db.tbl`.
    pub const GLOBAL_ONLY: Self = Self(
        Self::SUPER.0 | Self::REPLICATION_SLAVE.0 | Self::REPLICATION_CLIENT.0 | Self::SHUTDOWN.0,
    );

    /// All global privileges granted by `GRANT ALL [PRIVILEGES] ON *.*`
    /// (`ALL_OBJECT | REPLICATION_SLAVE | REPLICATION_CLIENT | SHUTDOWN`).
    pub const ALL: Self = Self(
        Self::ALL_OBJECT.0
            | Self::REPLICATION_SLAVE.0
            | Self::REPLICATION_CLIENT.0
            | Self::SHUTDOWN.0,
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

    /// Converts parsed SQL `PrivilegeKind` tokens + optional `WITH GRANT OPTION` into a bitmask
    /// (global scope semantics).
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
                PrivilegeKind::Trigger => Self::TRIGGER,
                PrivilegeKind::CreateTemporaryTables => Self::CREATE_TEMPORARY_TABLES,
                PrivilegeKind::ReplicationSlave => Self::REPLICATION_SLAVE,
                PrivilegeKind::ReplicationClient => Self::REPLICATION_CLIENT,
                PrivilegeKind::All => Self::ALL,
            };
        }
        if with_grant_option {
            mask |= Self::GRANT_OPTION;
        }
        mask
    }

    /// Refuses the privileges that MySQL has only for databases when `table` is one.
    pub(crate) fn check_table_scope(
        kinds: &[PrivilegeKind],
        table: Option<&str>,
    ) -> Result<(), SqlError> {
        if table.is_some() && kinds.contains(&PrivilegeKind::CreateTemporaryTables) {
            return Err(SqlError::illegal_grant(None));
        }
        Ok(())
    }

    /// Scope-aware conversion of parsed SQL `PrivilegeKind` tokens, rejecting global-only
    /// privileges on non-`*.*` targets with `1221 / HY000` and masking `ALL` to `ALL_OBJECT` on
    /// database/table scopes.
    pub fn from_kinds_for_scope(
        kinds: &[PrivilegeKind],
        with_grant_option: bool,
        is_global: bool,
        op: &str,
        span: Option<Span>,
    ) -> Result<Self, SqlError> {
        let mut mask = Self::NONE;
        for kind in kinds {
            let bit = match kind {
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
                PrivilegeKind::Trigger => Self::TRIGGER,
                PrivilegeKind::CreateTemporaryTables => Self::CREATE_TEMPORARY_TABLES,
                PrivilegeKind::Shutdown => {
                    if !is_global {
                        return Err(global_privilege_scope_error(span));
                    }
                    Self::SHUTDOWN
                }
                PrivilegeKind::Super => {
                    if !is_global {
                        return Err(SqlError::incorrect_usage(
                            op,
                            "global privilege SUPER on non-global target",
                            span,
                        ));
                    }
                    Self::SUPER
                }
                PrivilegeKind::ReplicationSlave => {
                    if !is_global {
                        return Err(SqlError::incorrect_usage(
                            op,
                            "global privilege REPLICATION SLAVE on non-global target",
                            span,
                        ));
                    }
                    Self::REPLICATION_SLAVE
                }
                PrivilegeKind::ReplicationClient => {
                    if !is_global {
                        return Err(SqlError::incorrect_usage(
                            op,
                            "global privilege REPLICATION CLIENT on non-global target",
                            span,
                        ));
                    }
                    Self::REPLICATION_CLIENT
                }
                PrivilegeKind::All => {
                    if is_global {
                        Self::ALL
                    } else {
                        Self::ALL_OBJECT
                    }
                }
            };
            mask |= bit;
        }
        if with_grant_option {
            mask |= Self::GRANT_OPTION;
        }
        Ok(mask)
    }

    /// Formats the non-`GRANT_OPTION` privileges using global scope semantics (consistent with
    /// `format_grant_list_for_scope(true)`).
    pub fn format_grant_list(self) -> String {
        self.format_grant_list_for_scope(true)
    }

    /// Scope-aware formatter distinguishing object `ALL_OBJECT` from global `ALL`.
    pub fn format_grant_list_for_scope(self, is_global: bool) -> String {
        let has_super = self.contains(Self::SUPER);
        if is_global {
            let core = Self(self.0 & Self::ALL.0);
            if core.is_empty() && !has_super {
                return "USAGE".to_owned();
            }
            if core == Self::ALL {
                return if has_super {
                    "ALL PRIVILEGES, SUPER".to_owned()
                } else {
                    "ALL PRIVILEGES".to_owned()
                };
            }
        } else {
            let core = Self(self.0 & Self::ALL_OBJECT.0);
            if core.is_empty() && !has_super {
                return "USAGE".to_owned();
            }
            if core == Self::ALL_OBJECT {
                return if has_super {
                    "ALL PRIVILEGES, SUPER".to_owned()
                } else {
                    "ALL PRIVILEGES".to_owned()
                };
            }
        }
        self.names()
    }

    /// The names of the privileges other than `GRANT OPTION`.
    fn names(self) -> String {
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
            (
                Privilege::CREATE_TEMPORARY_TABLES,
                "CREATE TEMPORARY TABLES",
            ),
            (Privilege::TRIGGER, "TRIGGER"),
            (Privilege::REPLICATION_SLAVE, "REPLICATION SLAVE"),
            (Privilege::REPLICATION_CLIENT, "REPLICATION CLIENT"),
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

fn account_has_privilege(
    acct: &Account,
    db: Option<&str>,
    table: Option<&str>,
    required: Privilege,
) -> bool {
    acct.effective_privs(db, table).contains(required)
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

/// Verified client certificate distinguished names formatted in OpenSSL/MySQL slash notation
/// (for example `"/C=US/CN=replica-1"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertInfo {
    pub issuer: String,
    pub subject: String,
}

impl RequireTls {
    /// Returns `true` when the account imposes no TLS/client-certificate restriction.
    pub const fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Checks whether a connection's TLS state and verified peer leaf certificate satisfy this
    /// account's `REQUIRE` clause.
    pub fn satisfied_by(&self, tls_active: bool, client_cert: Option<&ClientCertInfo>) -> bool {
        match self {
            Self::None => true,
            Self::Ssl => tls_active,
            Self::X509 { issuer, subject } => {
                if !tls_active {
                    return false;
                }
                let Some(cert) = client_cert else {
                    return false;
                };
                if let Some(exp_issuer) = issuer
                    && cert.issuer != *exp_issuer
                {
                    return false;
                }
                if let Some(exp_subject) = subject
                    && cert.subject != *exp_subject
                {
                    return false;
                }
                true
            }
        }
    }

    /// Formats the trailing `REQUIRE ...` clause for `SHOW GRANTS` (empty for `RequireTls::None`).
    pub fn format_sql_clause(&self) -> String {
        match self {
            Self::None => String::new(),
            Self::Ssl => " REQUIRE SSL".to_owned(),
            Self::X509 {
                issuer: None,
                subject: None,
            } => " REQUIRE X509".to_owned(),
            Self::X509 {
                issuer: Some(i),
                subject: None,
            } => format!(" REQUIRE ISSUER '{}'", escape_sql_single_quoted(i)),
            Self::X509 {
                issuer: None,
                subject: Some(s),
            } => format!(" REQUIRE SUBJECT '{}'", escape_sql_single_quoted(s)),
            Self::X509 {
                issuer: Some(i),
                subject: Some(s),
            } => format!(
                " REQUIRE ISSUER '{}' AND SUBJECT '{}'",
                escape_sql_single_quoted(i),
                escape_sql_single_quoted(s)
            ),
        }
    }
}

fn escape_sql_single_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\0' => out.push_str("\\0"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_sql_backtick(s: &str) -> String {
    s.replace('`', "``")
}

/// Strictly bounded pure-Rust ASN.1 DER TLV reader (rejects BER indefinite lengths and truncation).
fn read_der_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*pos)?;
    *pos += 1;
    let first_len = *data.get(*pos)?;
    *pos += 1;
    let len = if (first_len & 0x80) == 0 {
        usize::from(first_len)
    } else {
        let num_octets = usize::from(first_len & 0x7F);
        if num_octets == 0 || num_octets > 4 || num_octets > std::mem::size_of::<usize>() {
            return None;
        }
        let len_start = *pos;
        let len_end = len_start.checked_add(num_octets)?;
        if len_end > data.len() {
            return None;
        }
        if data[len_start] == 0 {
            return None;
        }
        let mut acc = 0usize;
        for &b in &data[len_start..len_end] {
            acc = acc.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        if acc < 128 {
            return None;
        }
        *pos = len_end;
        acc
    };
    let val_end = (*pos).checked_add(len)?;
    if val_end > data.len() {
        return None;
    }
    let val = &data[*pos..val_end];
    *pos = val_end;
    Some((tag, val))
}

fn decode_oid_subid(bytes: &[u8], pos: &mut usize) -> Option<u128> {
    let first = *bytes.get(*pos)?;
    // Reject non-minimal leading 0x80 continuation byte (X.690 §8.19.2).
    if first == 0x80 {
        return None;
    }
    let mut val: u128 = 0;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        val = val.checked_mul(128)?.checked_add(u128::from(byte & 0x7F))?;
        if (byte & 0x80) == 0 {
            return Some(val);
        }
    }
}

fn format_der_oid(oid: &[u8]) -> Option<String> {
    match oid {
        [0x55, 0x04, 0x06] => Some("C".to_owned()),
        [0x55, 0x04, 0x08] => Some("ST".to_owned()),
        [0x55, 0x04, 0x07] => Some("L".to_owned()),
        [0x55, 0x04, 0x0A] => Some("O".to_owned()),
        [0x55, 0x04, 0x0B] => Some("OU".to_owned()),
        [0x55, 0x04, 0x03] => Some("CN".to_owned()),
        [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01] => Some("emailAddress".to_owned()),
        _ => {
            if oid.is_empty() {
                return None;
            }
            let mut pos = 0usize;
            let first = decode_oid_subid(oid, &mut pos)?;
            let (a, b) = if first < 40 {
                (0u128, first)
            } else if first < 80 {
                (1u128, first - 40)
            } else {
                (2u128, first - 80)
            };
            let mut parts = vec![a.to_string(), b.to_string()];
            while pos < oid.len() {
                parts.push(decode_oid_subid(oid, &mut pos)?.to_string());
            }
            Some(parts.join("."))
        }
    }
}

fn decode_x509_attr_value(tag: u8, val: &[u8]) -> Option<String> {
    let s = match tag {
        // UTF8String, PrintableString, IA5String
        0x0C | 0x13 | 0x16 => std::str::from_utf8(val).ok()?.to_owned(),
        // TeletexString (accept ASCII bytes strictly)
        0x14 => {
            if !val.is_ascii() {
                return None;
            }
            std::str::from_utf8(val).ok()?.to_owned()
        }
        // BMPString (UTF-16BE)
        0x1E => {
            if !val.len().is_multiple_of(2) {
                return None;
            }
            let units: Vec<u16> = val
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16(&units).ok()?
        }
        _ => return None,
    };
    if s.chars().any(char::is_control) {
        return None;
    }
    Some(s)
}

fn escape_dn_attr_value(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '\\' | '/' | '=' | '+' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
}

fn parse_x509_name_slash(name_der: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let mut out = String::new();
    while pos < name_der.len() {
        let (rdn_tag, rdn_val) = read_der_tlv(name_der, &mut pos)?;
        if rdn_tag != 0x31 || rdn_val.is_empty() {
            return None;
        }
        let mut rpos = 0usize;
        let mut first_in_rdn = true;
        while rpos < rdn_val.len() {
            let (atv_tag, atv_val) = read_der_tlv(rdn_val, &mut rpos)?;
            if atv_tag != 0x30 {
                return None;
            }
            let mut apos = 0usize;
            let (oid_tag, oid_val) = read_der_tlv(atv_val, &mut apos)?;
            if oid_tag != 0x06 {
                return None;
            }
            let (str_tag, str_val) = read_der_tlv(atv_val, &mut apos)?;
            if apos != atv_val.len() {
                return None;
            }
            let key = format_der_oid(oid_val)?;
            let value = decode_x509_attr_value(str_tag, str_val)?;
            out.push(if first_in_rdn { '/' } else { '+' });
            first_in_rdn = false;
            out.push_str(&key);
            out.push('=');
            escape_dn_attr_value(&value, &mut out);
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Parses an X.509 DER-encoded certificate and returns its `issuer` and `subject` DNs in
/// OpenSSL/MySQL slash format (`"/C=.../CN=..."`). Fails closed (`None`) on any malformed DER.
pub fn parse_x509_cert_dn_info(cert_der: &[u8]) -> Option<ClientCertInfo> {
    let mut outer_pos = 0usize;
    let (cert_tag, cert_val) = read_der_tlv(cert_der, &mut outer_pos)?;
    if cert_tag != 0x30 || outer_pos != cert_der.len() {
        return None;
    }

    let mut cert_pos = 0usize;
    let (tbs_tag, tbs_val) = read_der_tlv(cert_val, &mut cert_pos)?;
    if tbs_tag != 0x30 {
        return None;
    }

    let mut tbs_pos = 0usize;
    let (mut tag, mut val) = read_der_tlv(tbs_val, &mut tbs_pos)?;
    // Optional explicit [0] version tag (RFC 5280: v2 = 1, v3 = 2; v1 = 0 must be omitted).
    if tag == 0xA0 {
        let mut vpos = 0usize;
        let (ver_tag, ver_val) = read_der_tlv(val, &mut vpos)?;
        if ver_tag != 0x02 || vpos != val.len() || ver_val.len() != 1 {
            return None;
        }
        if !matches!(ver_val[0], 1 | 2) {
            return None;
        }
        (tag, val) = read_der_tlv(tbs_val, &mut tbs_pos)?;
    }
    // serialNumber INTEGER
    if tag != 0x02 || val.is_empty() {
        return None;
    }
    // signature AlgorithmIdentifier SEQUENCE
    let (sig_tag, _) = read_der_tlv(tbs_val, &mut tbs_pos)?;
    if sig_tag != 0x30 {
        return None;
    }
    // issuer Name SEQUENCE
    let (issuer_tag, issuer_der) = read_der_tlv(tbs_val, &mut tbs_pos)?;
    if issuer_tag != 0x30 {
        return None;
    }
    // validity Validity SEQUENCE
    let (validity_tag, _) = read_der_tlv(tbs_val, &mut tbs_pos)?;
    if validity_tag != 0x30 {
        return None;
    }
    // subject Name SEQUENCE
    let (subject_tag, subject_der) = read_der_tlv(tbs_val, &mut tbs_pos)?;
    if subject_tag != 0x30 {
        return None;
    }
    // subjectPublicKeyInfo SubjectPublicKeyInfo SEQUENCE
    let (spki_tag, _) = read_der_tlv(tbs_val, &mut tbs_pos)?;
    if spki_tag != 0x30 {
        return None;
    }
    // Optional trailing TBSCertificate fields in strict tag order:
    // [1] issuerUniqueID (0x81), [2] subjectUniqueID (0x82), [3] extensions (0xA3).
    let mut min_next_order = 0u8;
    while tbs_pos < tbs_val.len() {
        let (opt_tag, _) = read_der_tlv(tbs_val, &mut tbs_pos)?;
        let order = match opt_tag {
            0x81 => 1u8,
            0x82 => 2u8,
            0xA3 => 3u8,
            _ => return None,
        };
        if order <= min_next_order {
            return None;
        }
        min_next_order = order;
    }
    // Certificate signatureAlgorithm AlgorithmIdentifier SEQUENCE
    let (cert_sig_alg_tag, _) = read_der_tlv(cert_val, &mut cert_pos)?;
    if cert_sig_alg_tag != 0x30 {
        return None;
    }
    // Certificate signatureValue BIT STRING (DER X.690 §8.6.2 / §11.2.1)
    let (cert_sig_val_tag, cert_sig_val) = read_der_tlv(cert_val, &mut cert_pos)?;
    if cert_sig_val_tag != 0x03 || cert_sig_val.is_empty() {
        return None;
    }
    let unused = cert_sig_val[0];
    if unused > 7
        || (cert_sig_val.len() == 1 && unused != 0)
        || (unused > 0
            && cert_sig_val.len() > 1
            && (cert_sig_val[cert_sig_val.len() - 1] & ((1u8 << unused) - 1)) != 0)
    {
        return None;
    }
    if cert_pos != cert_val.len() {
        return None;
    }

    Some(ClientCertInfo {
        issuer: parse_x509_name_slash(issuer_der)?,
        subject: parse_x509_name_slash(subject_der)?,
    })
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4(a.b.c.d)`.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

fn parse_cidr_pattern(pattern: &str) -> Result<(IpAddr, u8), String> {
    let mut parts = pattern.split('/');
    let ip_part = parts
        .next()
        .ok_or_else(|| format!("invalid CIDR host pattern '{pattern}'"))?;
    let mask_part = parts
        .next()
        .ok_or_else(|| format!("invalid CIDR host pattern '{pattern}'"))?;
    if parts.next().is_some() || ip_part.is_empty() || mask_part.is_empty() {
        return Err(format!("invalid CIDR host pattern '{pattern}'"));
    }
    if ip_part.contains('%') || ip_part.contains('_') {
        return Err(format!(
            "wildcards cannot be combined with CIDR notation in host pattern '{pattern}'"
        ));
    }
    let addr: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("invalid IP address '{ip_part}' in host pattern '{pattern}'"))?;
    match addr {
        IpAddr::V4(_) => {
            if mask_part.bytes().all(|b| b.is_ascii_digit()) {
                if mask_part.len() > 1 && mask_part.starts_with('0') {
                    return Err(format!(
                        "leading zero in IPv4 prefix length '{mask_part}' in '{pattern}'"
                    ));
                }
                let prefix: u8 = mask_part.parse().map_err(|_| {
                    format!("invalid IPv4 prefix length '{mask_part}' in '{pattern}'")
                })?;
                if prefix > 32 {
                    return Err(format!(
                        "IPv4 prefix length /{prefix} out of range (0..=32) in '{pattern}'"
                    ));
                }
                Ok((addr, prefix))
            } else {
                let mask: Ipv4Addr = mask_part
                    .parse()
                    .map_err(|_| format!("invalid IPv4 netmask '{mask_part}' in '{pattern}'"))?;
                let bits = u32::from(mask);
                let inv = !bits;
                if (inv & inv.wrapping_add(1)) != 0 {
                    return Err(format!(
                        "non-contiguous IPv4 netmask '{mask_part}' in '{pattern}'"
                    ));
                }
                Ok((addr, bits.leading_ones() as u8))
            }
        }
        IpAddr::V6(_) => {
            if !mask_part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "invalid IPv6 prefix length '{mask_part}' in '{pattern}'"
                ));
            }
            if mask_part.len() > 1 && mask_part.starts_with('0') {
                return Err(format!(
                    "leading zero in IPv6 prefix length '{mask_part}' in '{pattern}'"
                ));
            }
            let prefix: u8 = mask_part
                .parse()
                .map_err(|_| format!("invalid IPv6 prefix length '{mask_part}' in '{pattern}'"))?;
            if prefix > 128 {
                return Err(format!(
                    "IPv6 prefix length /{prefix} out of range (0..=128) in '{pattern}'"
                ));
            }
            Ok((addr, prefix))
        }
    }
}

/// Validates an account `@'host'` ACL pattern (`CREATE USER` rejects invalid CIDR/netmasks).
pub fn validate_host_pattern(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("Host must not be empty".to_owned());
    }
    if host.contains('\0') || host.chars().any(char::is_whitespace) {
        return Err(format!("invalid host pattern '{host}'"));
    }
    if host.contains('/') {
        let _ = parse_cidr_pattern(host)?;
    }
    Ok(())
}

/// Iterative ASCII case-insensitive SQL LIKE matcher (`%` = 0+ chars, `_` = 1 char).
fn like_match_host(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'_' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'%' {
        pi += 1;
    }
    pi == p.len()
}

/// Evaluates whether account host pattern `pattern` matches `peer_ip`, returning its MySQL-style
/// specificity precedence tuple `(tier, specificity_bits_or_prefix, total_literal_chars, host)`.
/// Higher tuples take strict precedence.
pub fn host_match_precedence(pattern: &str, peer_ip: IpAddr) -> Option<(u8, u32, usize, &str)> {
    let norm_peer = normalize_ip(peer_ip);

    // Tier 4: exact IP match (normalizing IPv4-mapped IPv6).
    if let Ok(pat_ip) = pattern.parse::<IpAddr>() {
        let norm_pat = normalize_ip(pat_ip);
        if norm_pat == norm_peer {
            let bits = match norm_peer {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            return Some((4, bits, pattern.len(), pattern));
        }
        return None;
    }

    // Tier 3: "localhost" (matches 127.0.0.1 or ::1).
    if pattern.eq_ignore_ascii_case("localhost") {
        if norm_peer == IpAddr::V4(Ipv4Addr::LOCALHOST)
            || norm_peer == IpAddr::V6(Ipv6Addr::LOCALHOST)
        {
            return Some((3, 0, pattern.len(), pattern));
        }
        return None;
    }

    // Tier 2: CIDR / IPv4 netmask (`/32 > /24 > ... > /0`).
    if pattern.contains('/') {
        let (net_ip, prefix) = parse_cidr_pattern(pattern).ok()?;
        let (matched, effective_prefix) = match (net_ip, norm_peer) {
            (IpAddr::V4(net_v4), IpAddr::V4(peer_v4)) => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                (
                    (u32::from(peer_v4) & mask) == (u32::from(net_v4) & mask),
                    u32::from(prefix),
                )
            }
            (IpAddr::V6(net_v6), IpAddr::V4(peer_v4)) => {
                if let Some(net_mapped) = net_v6.to_ipv4_mapped()
                    && prefix >= 96
                {
                    let v4_prefix = prefix - 96;
                    let mask = if v4_prefix == 0 {
                        0u32
                    } else {
                        u32::MAX << (32 - v4_prefix)
                    };
                    (
                        (u32::from(peer_v4) & mask) == (u32::from(net_mapped) & mask),
                        u32::from(v4_prefix),
                    )
                } else {
                    (false, 0)
                }
            }
            (IpAddr::V6(net_v6), IpAddr::V6(peer_v6)) => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                (
                    (u128::from(peer_v6) & mask) == (u128::from(net_v6) & mask),
                    u32::from(prefix),
                )
            }
            (IpAddr::V4(_), IpAddr::V6(_)) => (false, 0),
        };
        return matched.then_some((2, effective_prefix, pattern.len(), pattern));
    }

    // Tier 0: "%" catch-all (including repeated "%%").
    if !pattern.is_empty() && pattern.bytes().all(|b| b == b'%') {
        return Some((0, 0, 0, pattern));
    }

    // Tier 1: non-catchall LIKE wildcard (`%`, `_`).
    if pattern.contains('%') || pattern.contains('_') {
        let peer_str = norm_peer.to_string();
        if like_match_host(pattern, &peer_str) {
            let non_pct = pattern.chars().filter(|&c| c != '%').count() as u32;
            let literals = pattern.chars().filter(|&c| c != '%' && c != '_').count();
            return Some((1, non_pct, literals, pattern));
        }
        return None;
    }

    None
}

/// Failure category returned by [`AccountStore::authenticate_replication_connection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationAuthError {
    BadCredentials,
    TlsRequired,
    MissingPrivilege,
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
    pub require_tls: RequireTls,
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
            .field("require_tls", &self.require_tls)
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
        Self::new_with_require_tls(username, host, password, global_privs, RequireTls::None)
    }

    pub fn new_with_require_tls(
        username: impl Into<String>,
        host: impl Into<String>,
        password: &str,
        global_privs: Privilege,
        require_tls: RequireTls,
    ) -> Result<Self, String> {
        let username = username.into();
        let host = host.into();
        if username.is_empty() {
            return Err("Username must not be empty".to_owned());
        }
        validate_host_pattern(&host)?;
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
            require_tls,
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
        let user_spec = format!(
            "'{}'@'{}'",
            escape_sql_single_quoted(&self.username),
            escape_sql_single_quoted(&self.host)
        );

        let global_list = self.global_privs.format_grant_list_for_scope(true);
        let global_grant_opt = if self.global_privs.contains(Privilege::GRANT_OPTION) {
            " WITH GRANT OPTION"
        } else {
            ""
        };
        let require_clause = self.require_tls.format_sql_clause();
        out.push(format!(
            "GRANT {global_list} ON *.* TO {user_spec}{global_grant_opt}{require_clause}"
        ));

        for (db, &privs) in &self.db_privs {
            if privs.is_empty() {
                continue;
            }
            let list = privs.format_grant_list_for_scope(false);
            let opt = if privs.contains(Privilege::GRANT_OPTION) {
                " WITH GRANT OPTION"
            } else {
                ""
            };
            out.push(format!(
                "GRANT {list} ON `{}`.* TO {user_spec}{opt}",
                escape_sql_backtick(db)
            ));
        }

        for ((db, tbl), &privs) in &self.table_privs {
            if privs.is_empty() {
                continue;
            }
            let list = privs.format_grant_list_for_scope(false);
            let opt = if privs.contains(Privilege::GRANT_OPTION) {
                " WITH GRANT OPTION"
            } else {
                ""
            };
            out.push(format!(
                "GRANT {list} ON `{}`.`{}` TO {user_spec}{opt}",
                escape_sql_backtick(db),
                escape_sql_backtick(tbl)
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
            self.privileges.format_grant_list_for_scope(false),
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
    /// See [`Self::for_logged_in`].
    logged_in: bool,
}

impl AccountStore {
    /// Creates an in-memory `AccountStore` seeded with the bootstrap admin (`ALL | TRIGGER | GRANT_OPTION`).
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
            logged_in: false,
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
            logged_in: false,
        })
    }

    /// Opens an existing `<data_dir>/rustsql.auth` file or initializes a new one seeded with the
    /// configured bootstrap admin account (`ALL | TRIGGER | GRANT_OPTION`).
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
        let (mut accounts, mut format_version) = if existed {
            let bytes = fs::read(&path)?;
            decode_accounts(&bytes)?
        } else {
            (BTreeMap::new(), AUTH_FILE_VERSION)
        };

        let key = (admin.username.clone(), admin.host.clone());
        let seeded = !accounts.contains_key(&key);
        if seeded {
            accounts.insert(key, admin);
            if format_version == AUTH_FILE_VERSION_V2 {
                format_version = AUTH_FILE_VERSION;
            }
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
            logged_in: false,
        })
    }

    /// Ensures the configured bootstrap admin account exists, seeding and persisting it if absent.
    pub fn ensure_bootstrap_admin(
        &self,
        bootstrap_user: &str,
        bootstrap_password: &str,
    ) -> io::Result<()> {
        self.ensure_bootstrap_loopback(bootstrap_user, bootstrap_password, DEFAULT_ACCOUNT_HOST)
    }

    pub(crate) fn ensure_bootstrap_loopback(
        &self,
        bootstrap_user: &str,
        bootstrap_password: &str,
        host: &str,
    ) -> io::Result<()> {
        if !matches!(host, DEFAULT_ACCOUNT_HOST | "::1") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bootstrap requires a loopback host",
            ));
        }
        let admin = Account::new(
            bootstrap_user,
            host,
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
            if guard.format_version == AUTH_FILE_VERSION_V2 {
                guard.format_version = AUTH_FILE_VERSION;
            }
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
        if guard.format_version >= AUTH_FILE_VERSION_V2 {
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
    /// Returns an empty list if the auth store is already on V2 (`AUTH_FILE_VERSION_V2`) or newer.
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

    /// Validates a legacy V1 `rustsql.auth` file against `catalog` and upgrades it to V3 if clean.
    ///
    /// Refuses startup with `io::ErrorKind::InvalidData` if any legacy V1 table grant matches
    /// multiple case-distinct catalog objects or has a case-mismatched spelling against a catalog
    /// object. Never copies combined privileges to matching objects.
    pub fn validate_or_upgrade_legacy_table_grants(&self, catalog: &Catalog) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.format_version >= AUTH_FILE_VERSION_V2 {
            return Ok(());
        }
        let conflicts = Self::find_legacy_table_grant_conflicts_locked(&guard, catalog);
        if !conflicts.is_empty() {
            let mut details = String::from(
                "Legacy rustsql.auth v1 contains table-level grant(s) incompatible with exact-case table grants (v3):\n",
            );
            for conflict in &conflicts {
                details.push_str("  - ");
                details.push_str(&conflict.to_string());
                details.push('\n');
            }
            details.push_str(
                "Run `rustsql auth-upgrade --data-dir <DIR> --clear-conflicting-grants` to remove only these conflicting legacy grants and upgrade rustsql.auth to v3, then reapply the intended exact-case GRANT statements.",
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
    /// catalog object), upgrades `rustsql.auth` to V3, persists atomically, and returns the
    /// cleared conflicts so an administrator can reapply the intended exact-case `GRANT`s.
    pub fn clear_conflicting_legacy_table_grants(
        &self,
        catalog: &Catalog,
    ) -> io::Result<Vec<LegacyTableGrantConflict>> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.format_version >= AUTH_FILE_VERSION_V2 {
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

    /// The same accounts for the session of a connection that has logged in. Its host is the one of
    /// its account, so if that account is dropped, the session is left without privileges and does
    /// not act as another account of the same name.
    #[must_use]
    pub(crate) fn for_logged_in(mut self) -> Self {
        self.logged_in = true;
        self
    }

    /// The account whose privileges a session of `username@host` has: that very account or, in a
    /// session that did not log in, the one that a login from `host` would get.
    fn session_account<'a>(
        &self,
        accounts: &'a BTreeMap<(String, String), Account>,
        username: &str,
        host: &str,
    ) -> Option<&'a Account> {
        let exact = accounts.get(&(username.to_owned(), host.to_owned()));
        if exact.is_some() || self.logged_in {
            return exact;
        }
        let peer = if host.eq_ignore_ascii_case("localhost") {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            host.parse().ok()?
        };
        accounts.get(&Self::find_best_matching_key(accounts, username, peer)?)
    }

    fn find_best_matching_key(
        accounts: &BTreeMap<(String, String), Account>,
        username: &str,
        peer_ip: IpAddr,
    ) -> Option<(String, String)> {
        type MatchScore<'a> = (u8, u32, usize, &'a str);
        let mut best: Option<(MatchScore<'_>, &(String, String))> = None;
        for (key, acct) in accounts {
            if acct.username != username {
                continue;
            }
            if let Some(score) = host_match_precedence(&acct.host, peer_ip)
                && best.is_none_or(|(best_score, _)| score > best_score)
            {
                best = Some((score, key));
            }
        }
        best.map(|(_, k)| k.clone())
    }

    /// Constant-time `caching_sha2_password` fast-auth verification over loopback hosts
    /// (`127.0.0.1`, `localhost`, `%`) with no TLS.
    pub fn authenticate(
        &self,
        username: &str,
        nonce: &[u8; 20],
        response: &[u8],
    ) -> Option<AuthenticatedUser> {
        self.authenticate_connection(
            username,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            nonce,
            response,
            false,
            None,
        )
    }

    /// Context-aware constant-time authentication enforcing host ACL / CIDR specificity precedence
    /// (with NO fallback to lower-precedence accounts) and per-account `RequireTls`.
    pub fn authenticate_connection(
        &self,
        username: &str,
        peer_ip: IpAddr,
        nonce: &[u8; 20],
        response: &[u8],
        tls_active: bool,
        client_cert: Option<&ClientCertInfo>,
    ) -> Option<AuthenticatedUser> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(key) = Self::find_best_matching_key(&guard.accounts, username, peer_ip) else {
            // Dummy constant-time work so unknown usernames/hosts do not create a timing oracle.
            let dummy = [0u8; 32];
            let _ = verify_stage2_scramble(&dummy, nonce, response);
            return None;
        };

        let acct = &guard.accounts[&key];
        if !verify_stage2_scramble(&acct.stage2, nonce, response) {
            return None;
        }
        if !acct.require_tls.satisfied_by(tls_active, client_cert) {
            return None;
        }
        Some(AuthenticatedUser {
            username: acct.username.clone(),
            host: acct.host.clone(),
        })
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
        let acct = self.session_account(&guard.accounts, username, host);
        let allowed = acct.is_some_and(|a| account_has_privilege(a, db, table, required));
        if allowed {
            Ok(())
        } else {
            Err(SqlError::command_denied_for_host(
                command,
                username,
                host,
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
        let acct = self.session_account(&guard.accounts, username, host);
        acct.is_some_and(|a| {
            a.effective_privs(db, table)
                .contains(Privilege::GRANT_OPTION)
        })
    }

    /// Fails unless `user@host` holds all of `privs` on `(db, table)`: nobody grants or revokes
    /// what they do not have. `SUPER` has its own rule.
    pub(crate) fn check_delegation(
        &self,
        username: &str,
        host: &str,
        db: Option<&str>,
        table: Option<&str>,
        privs: Privilege,
    ) -> Result<(), SqlError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = self
            .session_account(&guard.accounts, username, host)
            .map_or(Privilege::NONE, |a| a.effective_privs(db, table));
        let missing = privs.difference(held).difference(Privilege::SUPER);
        if missing.is_empty() {
            return Ok(());
        }
        Err(match (db, table) {
            (None, _) => SqlError::access_denied_for_host(username, host, true),
            (Some(db), None) => SqlError::db_access_denied(username, host, db, None),
            (Some(_), Some(table)) => {
                SqlError::command_denied_for_host(&missing.names(), username, host, table)
            }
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
            .is_some_and(|a| account_has_privilege(a, db, table, required))
    }

    /// Returns true if the exact `(username, host)` account exists in this store.
    pub fn account_exists(&self, username: &str, host: &str) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .accounts
            .contains_key(&(username.to_owned(), host.to_owned()))
    }

    /// Returns true if `(username, host)` holds `required` on at least one table in `db`.
    pub fn has_privilege_on_any_table_in_db(
        &self,
        username: &str,
        host: &str,
        db: &str,
        required: Privilege,
    ) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        guard.accounts.get(&key).is_some_and(|a| {
            a.table_privs
                .iter()
                .any(|((tdb, _), p)| tdb.eq_ignore_ascii_case(db) && p.contains(required))
        })
    }

    /// Only the configured bootstrap account can delegate SUPER before it has been granted.
    pub(crate) fn is_bootstrap(&self, user: &str, host: &str) -> bool {
        matches!(host, DEFAULT_ACCOUNT_HOST | "::1")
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
        (guard.bootstrap_user.as_deref() == Some(username)
            && matches!(key.1.as_str(), DEFAULT_ACCOUNT_HOST | "::1"))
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

    /// Authenticates `(username, nonce, response)` over loopback with no TLS and verifies global
    /// `Privilege::SUPER`. Thin delegator kept for API compatibility.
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

        let Some(key) = Self::find_best_matching_key(
            &guard.accounts,
            username,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ) else {
            let dummy = [0u8; 32];
            let _ = verify_stage2_scramble(&dummy, nonce, response);
            return Err(false);
        };

        let acct = &guard.accounts[&key];
        if !verify_stage2_scramble(&acct.stage2, nonce, response) {
            return Err(false);
        }
        if !acct.require_tls.satisfied_by(false, None) {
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

    /// Context-aware replication stream authentication enforcing host ACL precedence (no fallback),
    /// password digest, per-account `RequireTls`, and global `REPLICATION SLAVE | SUPER`.
    pub fn authenticate_replication_connection(
        &self,
        username: &str,
        peer_ip: IpAddr,
        nonce: &[u8; 20],
        response: &[u8],
        tls_active: bool,
        client_cert: Option<&ClientCertInfo>,
    ) -> Result<(AuthenticatedUser, [u8; 32]), ReplicationAuthError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let Some(key) = Self::find_best_matching_key(&guard.accounts, username, peer_ip) else {
            let dummy = [0u8; 32];
            let _ = verify_stage2_scramble(&dummy, nonce, response);
            return Err(ReplicationAuthError::BadCredentials);
        };

        let acct = &guard.accounts[&key];
        if !verify_stage2_scramble(&acct.stage2, nonce, response) {
            return Err(ReplicationAuthError::BadCredentials);
        }
        if !acct.require_tls.satisfied_by(tls_active, client_cert) {
            return Err(ReplicationAuthError::TlsRequired);
        }
        if !(acct.global_privs.contains(Privilege::REPLICATION_SLAVE)
            || acct.global_privs.contains(Privilege::SUPER))
        {
            return Err(ReplicationAuthError::MissingPrivilege);
        }
        Ok((
            AuthenticatedUser {
                username: acct.username.clone(),
                host: acct.host.clone(),
            },
            acct.stage2,
        ))
    }

    /// Returns true if the exact `(username, host)` account still exists, still holds global
    /// `REPLICATION SLAVE` or `SUPER`, still has the exact same `stage2` credential digest,
    /// still satisfies `RequireTls` for the active transport/certificate, and (when `peer_ip` is
    /// provided) is still the highest-precedence host ACL match for that peer.
    pub fn verify_replication_unchanged(
        &self,
        username: &str,
        host: &str,
        peer_ip: Option<IpAddr>,
        expected_stage2: &[u8; 32],
        tls_active: bool,
        client_cert: Option<&ClientCertInfo>,
    ) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (username.to_owned(), host.to_owned());
        if let Some(ip) = peer_ip
            && Self::find_best_matching_key(&guard.accounts, username, ip).as_ref() != Some(&key)
        {
            return false;
        }
        guard.accounts.get(&key).is_some_and(|a| {
            (a.global_privs.contains(Privilege::REPLICATION_SLAVE)
                || a.global_privs.contains(Privilege::SUPER))
                && bool::from(a.stage2.ct_eq(expected_stage2))
                && a.require_tls.satisfied_by(tls_active, client_cert)
        })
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
        guard
            .accounts
            .get(&key)
            .is_some_and(|a| a.global_privs.contains(Privilege::SHUTDOWN))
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
        let acct = self.session_account(&guard.accounts, username, host);
        acct.is_some_and(|a| {
            let privs = a.effective_privs(Some(db), Some(table));
            // The right to create temporary tables shows no other tables.
            !privs
                .difference(Privilege::CREATE_TEMPORARY_TABLES)
                .is_empty()
        })
    }

    /// Returns true if `user@host` has any privilege on database `db` (global, DB-level, or on
    /// any table inside `db`). Used for `SHOW DATABASES`, `USE db`, `COM_INIT_DB`, and
    /// `INFORMATION_SCHEMA.SCHEMATA`.
    pub fn has_any_database_privilege(&self, username: &str, host: &str, db: &str) -> bool {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let acct = self.session_account(&guard.accounts, username, host);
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
        let acct = self.session_account(&guard.accounts, username, host);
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
        self.create_user_with_require_tls(
            username,
            host,
            password,
            &RequireTls::None,
            if_not_exists,
            span,
            password_span,
        )
    }

    /// `CREATE USER [IF NOT EXISTS] 'user'[@'host'] IDENTIFIED BY 'password' [REQUIRE ...]`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_user_with_require_tls(
        &self,
        username: &str,
        host: Option<&str>,
        password: &str,
        require_tls: &RequireTls,
        if_not_exists: bool,
        span: Option<Span>,
        password_span: Option<Span>,
    ) -> Result<(), SqlError> {
        if password.is_empty() {
            return Err(SqlError::empty_password_rejected(password_span));
        }
        let resolved_host = host.unwrap_or(DEFAULT_ACCOUNT_HOST);
        let acct = Account::new_with_require_tls(
            username,
            resolved_host,
            password,
            Privilege::NONE,
            require_tls.clone(),
        )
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
        Self::persist_locked(&mut guard)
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
        self.alter_user_options(
            username,
            host,
            Some(password),
            None,
            if_exists,
            span,
            password_span,
        )
    }

    /// `ALTER USER [IF EXISTS] 'user'[@'host'] [IDENTIFIED BY 'password'] [REQUIRE ...]`.
    #[allow(clippy::too_many_arguments)]
    pub fn alter_user_options(
        &self,
        username: &str,
        host: Option<&str>,
        password: Option<&str>,
        require_tls: Option<&RequireTls>,
        if_exists: bool,
        span: Option<Span>,
        password_span: Option<Span>,
    ) -> Result<(), SqlError> {
        if let Some(pw) = password
            && pw.is_empty()
        {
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
        let new_stage2 = password.map(compute_password_stage2);
        if let Some(acct) = guard.accounts.get_mut(&key) {
            if let Some(stage2) = new_stage2 {
                acct.stage2 = stage2;
            }
            if let Some(req) = require_tls {
                acct.require_tls = req.clone();
            }
        }
        Self::persist_locked(&mut guard)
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
        Self::persist_locked(&mut guard)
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
        if privs.contains(Privilege::SHUTDOWN) && !privs.contains(Privilege::ALL) && db.is_some() {
            return Err(global_privilege_scope_error(span));
        }
        if let Some(acct) = guard.accounts.get_mut(&key) {
            match (db, table) {
                (None, None) => {
                    acct.global_privs |= privs;
                }
                (Some(d), None) => {
                    let obj_privs = Self::mask_or_reject_object_privs(privs, "GRANT", span)?;
                    let existing_key = acct
                        .db_privs
                        .keys()
                        .find(|k| k.eq_ignore_ascii_case(d))
                        .cloned()
                        .unwrap_or_else(|| d.to_owned());
                    let entry = acct.db_privs.entry(existing_key).or_default();
                    *entry |= obj_privs;
                }
                (Some(d), Some(t)) => {
                    let obj_privs = Self::mask_or_reject_object_privs(privs, "GRANT", span)?;
                    let existing_key = acct
                        .table_privs
                        .keys()
                        .find(|(kd, kt)| kd.eq_ignore_ascii_case(d) && kt == t)
                        .cloned()
                        .unwrap_or_else(|| (d.to_owned(), t.to_owned()));
                    let entry = acct.table_privs.entry(existing_key).or_default();
                    *entry |= obj_privs;
                }
                (None, Some(_)) => {
                    return Err(SqlError::syntax(
                        "No database selected for table-level GRANT",
                        span,
                    ));
                }
            }
        }
        Self::persist_locked(&mut guard)
    }

    fn mask_or_reject_object_privs(
        privs: Privilege,
        op: &str,
        span: Option<Span>,
    ) -> Result<Privilege, SqlError> {
        if privs.contains(Privilege::SUPER) {
            return Err(SqlError::incorrect_usage(
                op,
                "global privilege SUPER on non-global target",
                span,
            ));
        }
        if privs.contains(Privilege::SHUTDOWN) && !privs.contains(Privilege::ALL) {
            return Err(global_privilege_scope_error(span));
        }
        let has_repl = privs.contains(Privilege::REPLICATION_SLAVE)
            || privs.contains(Privilege::REPLICATION_CLIENT);
        if has_repl && !privs.contains(Privilege::ALL) {
            return Err(SqlError::incorrect_usage(
                op,
                "global REPLICATION privilege on non-global target",
                span,
            ));
        }
        Ok(Privilege(
            privs.bits() & (Privilege::ALL_OBJECT.bits() | Privilege::GRANT_OPTION.bits()),
        ))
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
        if let Some(acct) = guard.accounts.get_mut(&key) {
            match (db, table) {
                (None, None) => {
                    // `REVOKE ALL [PRIVILEGES]` clears all global bits in `privs` (object + REPLICATION)
                    // plus GRANT_OPTION; `SUPER` must be revoked explicitly.
                    let effective_revoke = if privs.contains(Privilege::ALL) {
                        privs | Privilege::GRANT_OPTION
                    } else {
                        privs
                    };
                    acct.global_privs = acct.global_privs.difference(effective_revoke);
                }
                (Some(d), None) => {
                    let obj_privs = Self::mask_or_reject_object_privs(privs, "REVOKE", span)?;
                    let effective_revoke = if obj_privs.contains(Privilege::ALL_OBJECT) {
                        obj_privs | Privilege::GRANT_OPTION
                    } else {
                        obj_privs
                    };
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
                    let obj_privs = Self::mask_or_reject_object_privs(privs, "REVOKE", span)?;
                    let effective_revoke = if obj_privs.contains(Privilege::ALL_OBJECT) {
                        obj_privs | Privilege::GRANT_OPTION
                    } else {
                        obj_privs
                    };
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
        Self::persist_locked(&mut guard)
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

    fn persist_locked(guard: &mut AccountStoreInner) -> Result<(), SqlError> {
        if guard.format_version == AUTH_FILE_VERSION_V2 {
            guard.format_version = AUTH_FILE_VERSION;
        }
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
    let end = (*pos).checked_add(4).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "truncated u32 in rustsql.auth")
    })?;
    if end > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated u32 in rustsql.auth",
        ));
    }
    let val = u32::from_le_bytes(data[*pos..end].try_into().expect("4 bytes"));
    *pos = end;
    Ok(val)
}

fn read_len_str(data: &[u8], pos: &mut usize) -> io::Result<String> {
    let len = read_u32(data, pos)? as usize;
    let end = (*pos).checked_add(len).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated string in rustsql.auth",
        )
    })?;
    if end > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated string in rustsql.auth",
        ));
    }
    let s = std::str::from_utf8(&data[*pos..end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in rustsql.auth"))?
        .to_owned();
    *pos = end;
    Ok(s)
}

/// The bits `ALL PRIVILEGES` had up to auth file V2 (`SELECT` to `INDEX`).
const ALL_BEFORE_V3: u32 = 0xff;

/// Ends a V3 file whose writer knew `CREATE TEMPORARY TABLES`. Older builds refuse it.
const TEMPORARY_TABLES_TAG: u8 = 4;

/// `ALL PRIVILEGES` of a file without [`TEMPORARY_TABLES_TAG`] includes the later privilege.
fn with_temporary_tables(accounts: &mut AccountMap) {
    let new = Privilege::CREATE_TEMPORARY_TABLES;
    let all_before = Privilege::ALL_OBJECT.difference(new);
    for account in accounts.values_mut() {
        let masks = std::iter::once(&mut account.global_privs)
            .chain(account.db_privs.values_mut())
            .chain(account.table_privs.values_mut());
        for mask in masks.filter(|mask| mask.contains(all_before)) {
            *mask |= new;
        }
    }
}

fn decode_privilege_bits(raw: u32, version: u32, global: bool) -> io::Result<Privilege> {
    let valid_mask = Privilege::ALL_WITH_GRANT.bits() | Privilege::SUPER.bits();
    if version >= AUTH_FILE_VERSION && (raw & !valid_mask) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown privilege bits 0x{raw:08X} in rustsql.auth v3"),
        ));
    }
    let mut privs = Privilege::from_bits(raw);
    // Accounts written before V3 keep their least-privilege mask, except that `ALL PRIVILEGES`
    // on `*.*` has always allowed `SHUTDOWN`.
    if global && version < AUTH_FILE_VERSION && (raw & ALL_BEFORE_V3) == ALL_BEFORE_V3 {
        privs |= Privilege::SHUTDOWN;
    }
    Ok(privs)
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

    // V3 trailing section: per-account `RequireTls` in `BTreeMap` order. Keeping the V1/V2 array
    // byte-for-byte identical at the start preserves legacy version-byte-only downgrade tests.
    if version >= AUTH_FILE_VERSION {
        body.extend_from_slice(&(accounts.len() as u32).to_le_bytes());
        for acct in accounts.values() {
            match &acct.require_tls {
                RequireTls::None => body.push(0),
                RequireTls::Ssl => body.push(1),
                RequireTls::X509 { issuer, subject } => {
                    body.push(2);
                    let flags = u8::from(issuer.is_some()) | (u8::from(subject.is_some()) << 1);
                    body.push(flags);
                    if let Some(i) = issuer {
                        write_len_str(&mut body, i);
                    }
                    if let Some(s) = subject {
                        write_len_str(&mut body, s);
                    }
                }
            }
        }
        body.push(TEMPORARY_TABLES_TAG);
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
    if version != AUTH_FILE_VERSION_V1
        && version != AUTH_FILE_VERSION_V2
        && version != AUTH_FILE_VERSION
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported rustsql.auth version {version}"),
        ));
    }
    let expected_crc = u32::from_le_bytes(bytes[12..16].try_into().expect("4 bytes"));
    let body_len = u32::from_le_bytes(bytes[16..20].try_into().expect("4 bytes")) as usize;
    if 20usize.checked_add(body_len) != Some(bytes.len()) {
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

    const MIN_ACCOUNT_BYTES: usize = 52; // 4 user + 4 host + 32 stage2 + 4 privs + 4 db_cnt + 4 tbl_cnt
    const MIN_DB_PRIV_BYTES: usize = 8; // 4 db_len + 4 privs
    const MIN_TBL_PRIV_BYTES: usize = 12; // 4 db_len + 4 tbl_len + 4 privs

    let mut pos = 0usize;
    let count = read_u32(body, &mut pos)? as usize;
    let max_accounts = body.len().saturating_sub(pos) / MIN_ACCOUNT_BYTES;
    if count > max_accounts {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "account count exceeds rustsql.auth body size",
        ));
    }
    let mut accounts = BTreeMap::new();
    let mut ordered_keys = Vec::new();
    for _ in 0..count {
        let username = read_len_str(body, &mut pos)?;
        let host = read_len_str(body, &mut pos)?;
        let stage2_end = pos.checked_add(32).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated stage2 hash in rustsql.auth",
            )
        })?;
        if stage2_end > body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated stage2 hash in rustsql.auth",
            ));
        }
        let mut stage2 = [0u8; 32];
        stage2.copy_from_slice(&body[pos..stage2_end]);
        pos = stage2_end;
        let global_privs = decode_privilege_bits(read_u32(body, &mut pos)?, version, true)?;

        let db_count = read_u32(body, &mut pos)? as usize;
        let max_dbs = body.len().saturating_sub(pos) / MIN_DB_PRIV_BYTES;
        if db_count > max_dbs {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "db_privs count exceeds rustsql.auth body size",
            ));
        }
        let mut db_privs = BTreeMap::new();
        for _ in 0..db_count {
            let db = read_len_str(body, &mut pos)?;
            let p = decode_privilege_bits(read_u32(body, &mut pos)?, version, false)?;
            if db_privs.insert(db, p).is_some() && version >= AUTH_FILE_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate db_privs key in rustsql.auth v3",
                ));
            }
        }

        let tbl_count = read_u32(body, &mut pos)? as usize;
        let max_tbls = body.len().saturating_sub(pos) / MIN_TBL_PRIV_BYTES;
        if tbl_count > max_tbls {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "table_privs count exceeds rustsql.auth body size",
            ));
        }
        let mut table_privs = BTreeMap::new();
        for _ in 0..tbl_count {
            let db = read_len_str(body, &mut pos)?;
            let tbl = read_len_str(body, &mut pos)?;
            let p = decode_privilege_bits(read_u32(body, &mut pos)?, version, false)?;
            if table_privs.insert((db, tbl), p).is_some() && version >= AUTH_FILE_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate table_privs key in rustsql.auth v3",
                ));
            }
        }

        let key = (username.clone(), host.clone());
        if version >= AUTH_FILE_VERSION_V2 && accounts.contains_key(&key) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "duplicate account key in rustsql.auth",
            ));
        }
        ordered_keys.push(key.clone());
        accounts.insert(
            key,
            Account {
                username,
                host,
                stage2,
                global_privs,
                db_privs,
                table_privs,
                require_tls: RequireTls::None,
            },
        );
    }

    if version == AUTH_FILE_VERSION_V2 && pos != body.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in rustsql.auth v2",
        ));
    }

    if version >= AUTH_FILE_VERSION {
        let tls_count = read_u32(body, &mut pos)? as usize;
        if tls_count != ordered_keys.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mismatched RequireTls entry count in rustsql.auth v3",
            ));
        }
        for key in ordered_keys {
            let Some(&tag) = body.get(pos) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated RequireTls tag in rustsql.auth v3",
                ));
            };
            pos += 1;
            let req = match tag {
                0 => RequireTls::None,
                1 => RequireTls::Ssl,
                2 => {
                    let Some(&flags) = body.get(pos) else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "truncated RequireTls X509 flags in rustsql.auth v3",
                        ));
                    };
                    pos += 1;
                    if (flags & !0x03) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid RequireTls X509 flags in rustsql.auth v3",
                        ));
                    }
                    let issuer = if (flags & 0x01) != 0 {
                        let s = read_len_str(body, &mut pos)?;
                        validate_dn_string(&s, "RequireTls issuer").map_err(|msg| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("{msg} in rustsql.auth v3"),
                            )
                        })?;
                        Some(s)
                    } else {
                        None
                    };
                    let subject = if (flags & 0x02) != 0 {
                        let s = read_len_str(body, &mut pos)?;
                        validate_dn_string(&s, "RequireTls subject").map_err(|msg| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("{msg} in rustsql.auth v3"),
                            )
                        })?;
                        Some(s)
                    } else {
                        None
                    };
                    RequireTls::X509 { issuer, subject }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid RequireTls tag {other} in rustsql.auth v3"),
                    ));
                }
            };
            if let Some(acct) = accounts.get_mut(&key) {
                acct.require_tls = req;
            }
        }
        if body[pos..] == [TEMPORARY_TABLES_TAG] {
            return Ok((accounts, version));
        }
        if pos != body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing bytes in rustsql.auth v3",
            ));
        }
    }

    with_temporary_tables(&mut accounts);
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

    let might_have_secret = |text: &str| {
        text.as_bytes()
            .windows(8)
            .any(|w| w.eq_ignore_ascii_case(b"identifi") || w.eq_ignore_ascii_case(b"password"))
    };
    if !might_have_secret(sql) {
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
            // `PREPARE <name> FROM '<statement with a password>'`.
            TokenKind::Word(w)
                if w.eq_ignore_ascii_case("PREPARE")
                    && tokens.get(i + 3).is_some_and(
                        |t| matches!(&t.kind, TokenKind::StrLit(text) if might_have_secret(text)),
                    ) =>
            {
                let source = tokens[i + 3].span;
                redact_ranges.push((source.start, source.end));
                i += 4;
                continue;
            }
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
                        TokenKind::Word(kw)
                            if saw_handled_clause && kw.eq_ignore_ascii_case("REQUIRE") =>
                        {
                            break;
                        }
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

        // The text of a PREPARE is kept too, unless it may hold a password.
        let benign = "PREPARE s FROM 'SELECT 1 /* pass */'";
        assert_eq!(sanitize_sql_for_processlist(benign), benign);
        for sql in [
            "PREPARE s FROM 'CREATE USER u IDENTIFIED BY ''Hidden#1'''",
            "SELECT 1; prepare s from 'SET PASSWORD = ''Hidden#1'''; EXECUTE s",
        ] {
            let redacted = sanitize_sql_for_processlist(sql);
            assert!(!redacted.contains("Hidden#1"), "leaked: {redacted:?}");
        }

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
        // privileges to either table, preserves `orders`, and upgrades on-disk file to V3.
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

    #[test]
    fn trigger_privilege_revoke_and_format_grant_list() {
        let store = AccountStore::new_in_memory("root", "Root#1234").unwrap();
        assert!(store.has_privilege("root", DEFAULT_ACCOUNT_HOST, None, None, Privilege::TRIGGER));
        assert_eq!(
            (Privilege::ALL_WITH_GRANT).format_grant_list(),
            "ALL PRIVILEGES"
        );
        assert_eq!(
            (Privilege::ALL_WITH_GRANT | Privilege::SUPER).format_grant_list(),
            "ALL PRIVILEGES, SUPER"
        );
        // Removing TRIGGER from ALL stops printing "ALL PRIVILEGES".
        let without_trig =
            (Privilege::from_bits(Privilege::ALL.bits() & !Privilege::TRIGGER.bits()))
                .format_grant_list();
        assert!(
            !without_trig.contains("ALL PRIVILEGES"),
            "unexpected ALL PRIVILEGES: {without_trig}"
        );
        assert!(
            !without_trig.contains("TRIGGER"),
            "unexpected TRIGGER: {without_trig}"
        );
        // SUPER and ALL_WITH_GRANT without TRIGGER bit do not implicitly grant TRIGGER.
        store
            .create_user("sup", Some("%"), "Pass#1234", false, None, None)
            .unwrap();
        store
            .grant(
                "sup",
                Some("%"),
                None,
                None,
                Privilege::from_bits(
                    (Privilege::ALL_WITH_GRANT | Privilege::SUPER).bits()
                        & !Privilege::TRIGGER.bits(),
                ),
                None,
            )
            .unwrap();
        assert!(!store.has_privilege("sup", "%", None, None, Privilege::TRIGGER));
        // Grant ALL via SQL PrivilegeKind::All includes TRIGGER; revoking TRIGGER clears it cleanly.
        let all_kind = Privilege::from_kinds(&[PrivilegeKind::All], true);
        assert!(all_kind.contains(Privilege::TRIGGER));
        store
            .grant("sup", Some("%"), None, None, all_kind, None)
            .unwrap();
        assert!(store.has_privilege("sup", "%", None, None, Privilege::TRIGGER));
        store
            .revoke("sup", Some("%"), None, None, Privilege::TRIGGER, None)
            .unwrap();
        assert!(!store.has_privilege("sup", "%", None, None, Privilege::TRIGGER));
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else {
            let len_bytes = val.len().to_be_bytes();
            let first = len_bytes.iter().position(|&b| b != 0).unwrap();
            let n = len_bytes.len() - first;
            out.push(0x80 | (n as u8));
            out.extend_from_slice(&len_bytes[first..]);
        }
        out.extend_from_slice(val);
        out
    }

    fn der_atv(oid: &[u8], tag: u8, val: &[u8]) -> Vec<u8> {
        let mut inner = der_tlv(0x06, oid);
        inner.extend(der_tlv(tag, val));
        der_tlv(0x30, &inner)
    }

    fn der_cert_with_names(
        version: Option<u8>,
        issuer_der: &[u8],
        subject_der: &[u8],
        sig_unused_bits: u8,
        extra_tbs: &[u8],
    ) -> Vec<u8> {
        let mut tbs = Vec::new();
        if let Some(v) = version {
            tbs.extend(der_tlv(0xA0, &der_tlv(0x02, &[v])));
        }
        tbs.extend(der_tlv(0x02, &[1])); // serial
        tbs.extend(der_tlv(0x30, &[])); // sig alg
        tbs.extend(der_tlv(0x30, issuer_der));
        tbs.extend(der_tlv(0x30, &[])); // validity
        tbs.extend(der_tlv(0x30, subject_der));
        tbs.extend(der_tlv(0x30, &[])); // SPKI
        tbs.extend_from_slice(extra_tbs);
        let mut cert = der_tlv(0x30, &tbs);
        cert.extend(der_tlv(0x30, &[])); // cert sig alg
        cert.extend(der_tlv(0x03, &[sig_unused_bits, 0x00])); // sig value
        der_tlv(0x30, &cert)
    }

    #[test]
    fn round1_audit_x509_dn_injection_multivalued_rdn_and_strict_der() {
        let oid_o = [0x55, 0x04, 0x0A];
        let oid_ou = [0x55, 0x04, 0x0B];
        let oid_cn = [0x55, 0x04, 0x03];

        // 1. Slash/equals/plus/backslash injection in attribute value is escaped, never spoofed!
        let rdn_inj = der_tlv(0x31, &der_atv(&oid_o, 0x0C, b"Acme/CN=primary+x\\y"));
        let cert_inj = der_cert_with_names(Some(2), &rdn_inj, &rdn_inj, 0, &[]);
        let parsed = parse_x509_cert_dn_info(&cert_inj).unwrap();
        assert_eq!(parsed.subject, "/O=Acme\\/CN\\=primary\\+x\\\\y");
        assert_ne!(parsed.subject, "/O=Acme/CN=primary");

        // 2. Multi-valued RDN SET uses `+`, never flattened to `/`.
        let mut multi_inner = der_atv(&oid_cn, 0x0C, b"alice");
        multi_inner.extend(der_atv(&oid_ou, 0x0C, b"eng"));
        let rdn_multi = der_tlv(0x31, &multi_inner);
        let cert_multi = der_cert_with_names(Some(2), &rdn_inj, &rdn_multi, 0, &[]);
        let parsed_multi = parse_x509_cert_dn_info(&cert_multi).unwrap();
        assert_eq!(parsed_multi.subject, "/CN=alice+OU=eng");
        assert_ne!(parsed_multi.subject, "/CN=alice/OU=eng");

        // 3. Empty RDN SET rejected.
        let rdn_empty = der_tlv(0x31, &[]);
        assert!(
            parse_x509_cert_dn_info(&der_cert_with_names(Some(2), &rdn_empty, &rdn_inj, 0, &[]))
                .is_none()
        );

        // 4. Control characters (\r, \n, \0) rejected.
        for bad in [&b"a\rb"[..], &b"a\nb"[..], &b"a\0b"[..]] {
            let rdn_bad = der_tlv(0x31, &der_atv(&oid_cn, 0x0C, bad));
            assert!(
                parse_x509_cert_dn_info(&der_cert_with_names(Some(2), &rdn_inj, &rdn_bad, 0, &[]))
                    .is_none()
            );
        }

        // 5. Invalid [0] version integers (v1 explicit 0 or v4 = 3) rejected; omitted v1 accepted.
        assert!(
            parse_x509_cert_dn_info(&der_cert_with_names(Some(0), &rdn_inj, &rdn_inj, 0, &[]))
                .is_none()
        );
        assert!(
            parse_x509_cert_dn_info(&der_cert_with_names(Some(3), &rdn_inj, &rdn_inj, 0, &[]))
                .is_none()
        );
        assert!(
            parse_x509_cert_dn_info(&der_cert_with_names(None, &rdn_inj, &rdn_inj, 0, &[]))
                .is_some()
        );

        // 6. Invalid signature unused-bits byte (> 7) and junk trailing TBS field rejected.
        assert!(
            parse_x509_cert_dn_info(&der_cert_with_names(Some(2), &rdn_inj, &rdn_inj, 8, &[]))
                .is_none()
        );
        assert!(
            parse_x509_cert_dn_info(&der_cert_with_names(
                Some(2),
                &rdn_inj,
                &rdn_inj,
                0,
                &der_tlv(0x05, &[])
            ))
            .is_none()
        );

        // 7. Base-128 OID decoding accepts 2.999.1 and u128::MAX, and rejects leading 0x80 and >u128::MAX.
        assert_eq!(
            format_der_oid(&[0x88, 0x37, 0x01]).as_deref(),
            Some("2.999.1")
        );
        assert!(format_der_oid(&[0x80, 0x01]).is_none());
        assert!(format_der_oid(&[0x55, 0x80, 0x01]).is_none());
        let mut max_u128_subid = vec![0x83u8];
        max_u128_subid.extend(std::iter::repeat_n(0xFFu8, 17));
        max_u128_subid.push(0x7F);
        let mut pos = 0usize;
        assert_eq!(decode_oid_subid(&max_u128_subid, &mut pos), Some(u128::MAX));
        assert_eq!(pos, max_u128_subid.len());
        let mut over_u128_subid = vec![0x84u8];
        over_u128_subid.extend(std::iter::repeat_n(0x80u8, 17));
        over_u128_subid.push(0x00);
        assert!(decode_oid_subid(&over_u128_subid, &mut 0).is_none());
        assert!(format_der_oid(&over_u128_subid).is_none());
        let mut over_second = vec![0x55u8];
        over_second.extend(std::iter::repeat_n(0x81u8, 19));
        over_second.push(0x00);
        assert!(format_der_oid(&over_second).is_none());

        // 8. signatureValue BIT STRING unused-bits validation (DER X.690 §8.6.2 / §11.2.1).
        let der_cert_with_sig = |sig_val: &[u8]| -> Vec<u8> {
            let mut tbs = der_tlv(0xA0, &der_tlv(0x02, &[2]));
            tbs.extend(der_tlv(0x02, &[1]));
            tbs.extend(der_tlv(0x30, &[]));
            tbs.extend(der_tlv(0x30, &rdn_inj));
            tbs.extend(der_tlv(0x30, &[]));
            tbs.extend(der_tlv(0x30, &rdn_inj));
            tbs.extend(der_tlv(0x30, &[]));
            let mut cert = der_tlv(0x30, &tbs);
            cert.extend(der_tlv(0x30, &[]));
            cert.extend(der_tlv(0x03, sig_val));
            der_tlv(0x30, &cert)
        };
        assert!(parse_x509_cert_dn_info(&der_cert_with_sig(&[])).is_none());
        assert!(parse_x509_cert_dn_info(&der_cert_with_sig(&[1])).is_none());
        assert!(parse_x509_cert_dn_info(&der_cert_with_sig(&[0])).is_some());
        assert!(parse_x509_cert_dn_info(&der_cert_with_sig(&[3, 0x01])).is_none());
        assert!(parse_x509_cert_dn_info(&der_cert_with_sig(&[3, 0xF8])).is_some());
        assert!(parse_x509_cert_dn_info(&der_cert_with_sig(&[7, 0x40])).is_none());
        assert!(parse_x509_cert_dn_info(&der_cert_with_sig(&[7, 0x80])).is_some());
    }

    #[test]
    fn round1_audit_auth_v3_validation_downgrade_cidr_escaping_and_repl_ip() {
        fn wrap_auth_frame(version: u32, body: &[u8]) -> Vec<u8> {
            let mut crc = Crc32Hasher::new();
            crc.update(body);
            let mut out = Vec::with_capacity(20 + body.len());
            out.extend_from_slice(AUTH_FILE_MAGIC);
            out.extend_from_slice(&version.to_le_bytes());
            out.extend_from_slice(&crc.finalize().to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(body);
            out
        }

        // 1. V3 -> V2 header rewrite fails closed (trailing RequireTls rejected in V2).
        let mut accts = BTreeMap::new();
        let a = Account::new_with_require_tls(
            "tls",
            "10.0.0.0/8",
            "pw",
            Privilege::REPLICATION_SLAVE,
            RequireTls::Ssl,
        )
        .unwrap();
        accts.insert((a.username.clone(), a.host.clone()), a);
        let mut v3_bytes = encode_accounts_versioned(&accts, AUTH_FILE_VERSION);
        assert!(decode_accounts(&v3_bytes).is_ok());
        v3_bytes[8..12].copy_from_slice(&AUTH_FILE_VERSION_V2.to_le_bytes());
        assert_eq!(
            decode_accounts(&v3_bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // 2. Untrusted count = u32::MAX rejected without OOM.
        let huge = wrap_auth_frame(AUTH_FILE_VERSION, &u32::MAX.to_le_bytes());
        assert_eq!(
            decode_accounts(&huge).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // 3. Unknown privilege bit (bit 14) rejected in V3. Bit 13 is `SHUTDOWN`.
        let mut bad_priv_body = Vec::new();
        bad_priv_body.extend_from_slice(&1u32.to_le_bytes());
        write_len_str(&mut bad_priv_body, "u");
        write_len_str(&mut bad_priv_body, "%");
        bad_priv_body.extend_from_slice(&[0u8; 32]);
        bad_priv_body.extend_from_slice(&(1u32 << 14).to_le_bytes());
        bad_priv_body.extend_from_slice(&0u32.to_le_bytes()); // db_count
        bad_priv_body.extend_from_slice(&0u32.to_le_bytes()); // tbl_count
        bad_priv_body.extend_from_slice(&1u32.to_le_bytes()); // tls_count
        bad_priv_body.push(0); // None
        assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION, &bad_priv_body)).is_err());

        // 4. Duplicate account key rejected in V2/V3; duplicate db_privs & table_privs rejected in V3.
        let mut dup_acct = Vec::new();
        dup_acct.extend_from_slice(&2u32.to_le_bytes());
        for _ in 0..2 {
            write_len_str(&mut dup_acct, "u");
            write_len_str(&mut dup_acct, "%");
            dup_acct.extend_from_slice(&[0u8; 32]);
            dup_acct.extend_from_slice(&0u32.to_le_bytes());
            dup_acct.extend_from_slice(&0u32.to_le_bytes());
            dup_acct.extend_from_slice(&0u32.to_le_bytes());
        }
        assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION_V2, &dup_acct)).is_err());
        dup_acct.extend_from_slice(&2u32.to_le_bytes());
        dup_acct.extend_from_slice(&[0, 0]);
        assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION, &dup_acct)).is_err());

        let mut dup_db = Vec::new();
        dup_db.extend_from_slice(&1u32.to_le_bytes());
        write_len_str(&mut dup_db, "u");
        write_len_str(&mut dup_db, "%");
        dup_db.extend_from_slice(&[0u8; 32]);
        dup_db.extend_from_slice(&0u32.to_le_bytes());
        dup_db.extend_from_slice(&2u32.to_le_bytes());
        for _ in 0..2 {
            write_len_str(&mut dup_db, "app");
            dup_db.extend_from_slice(&1u32.to_le_bytes());
        }
        dup_db.extend_from_slice(&0u32.to_le_bytes());
        dup_db.extend_from_slice(&1u32.to_le_bytes());
        dup_db.push(0);
        assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION, &dup_db)).is_err());

        // 5. Empty, control-char, and >MAX_DN_LEN DNs rejected in V3.
        for bad_dn in [
            "",
            "/CN=a\rb",
            "/CN=a\nb",
            "/CN=a\0b",
            &"x".repeat(MAX_DN_LEN + 1),
        ] {
            let mut b = Vec::new();
            b.extend_from_slice(&1u32.to_le_bytes());
            write_len_str(&mut b, "u");
            write_len_str(&mut b, "%");
            b.extend_from_slice(&[0u8; 32]);
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&0u32.to_le_bytes());
            b.extend_from_slice(&1u32.to_le_bytes());
            b.push(2); // X509
            b.push(0x01); // issuer only
            write_len_str(&mut b, bad_dn);
            assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION, &b)).is_err());
        }

        // 6. open_or_init seeding bootstrap admin upgrades a genuine V2 file to V3.
        let dir = std::env::temp_dir().join(format!(
            "rustsql_auth_v2_seed_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rustsql.auth");
        let v2_bytes = encode_accounts_versioned(&accts, AUTH_FILE_VERSION_V2);
        fs::write(&path, &v2_bytes).unwrap();
        let upgraded = AccountStore::open_or_init(&path, "root", "rootpw").unwrap();
        assert_eq!(upgraded.format_version(), AUTH_FILE_VERSION);
        assert_eq!(
            AccountStore::open_existing(&path).unwrap().format_version(),
            AUTH_FILE_VERSION
        );
        let _ = fs::remove_dir_all(&dir);

        // 7. IPv4-mapped IPv6 CIDR uses effective IPv4 prefix (0..=32) and leading-zero CIDRs fail.
        let peer_v4: IpAddr = "10.0.0.5".parse().unwrap();
        let p_v4 = host_match_precedence("10.0.0.5/32", peer_v4).unwrap();
        let p_mapped = host_match_precedence("::ffff:0.0.0.0/96", peer_v4).unwrap();
        assert!(
            p_v4 > p_mapped,
            "10.0.0.5/32 ({p_v4:?}) must beat ::ffff:0.0.0.0/96 ({p_mapped:?})"
        );
        assert!(validate_host_pattern("10.0.0.0/08").is_err());
        assert!(validate_host_pattern("::1/064").is_err());
        assert!(validate_host_pattern("10.0.0.0/0").is_ok());

        // 8. format_grant_list() consistent with format_grant_list_for_scope(true) for 0xFF / 0x1FF.
        for bits in [0xFFu32, 0x1FFu32] {
            let p = Privilege::from_bits(bits);
            assert_eq!(p.format_grant_list(), p.format_grant_list_for_scope(true));
            assert!(!p.format_grant_list().contains("ALL PRIVILEGES"));
        }

        // 9. SHOW GRANTS escapes single quotes, backslashes, CR/LF, and backticks.
        let mut esc_acct = Account::new_with_require_tls(
            "a'b\\c\nd",
            "127.0.0.1",
            "pw",
            Privilege::NONE,
            RequireTls::X509 {
                issuer: Some("/CN=i'\\\r\n".to_owned()),
                subject: None,
            },
        )
        .unwrap();
        esc_acct
            .table_privs
            .insert(("d`b".to_owned(), "t`1".to_owned()), Privilege::SELECT);
        let rendered = esc_acct.render_grants();
        assert_eq!(
            rendered[0],
            "GRANT USAGE ON *.* TO 'a\\'b\\\\c\\nd'@'127.0.0.1' REQUIRE ISSUER '/CN=i\\'\\\\\\r\\n'"
        );
        assert_eq!(
            rendered[1],
            "GRANT SELECT ON `d``b`.`t``1` TO 'a\\'b\\\\c\\nd'@'127.0.0.1'"
        );

        // 10. verify_replication_unchanged kicks active replica when a more-specific denying account is added.
        let store = AccountStore::new_in_memory("root", "rootpw").unwrap();
        store
            .create_user("repl", Some("10.0.0.0/8"), "rpw", false, None, None)
            .unwrap();
        store
            .grant(
                "repl",
                Some("10.0.0.0/8"),
                None,
                None,
                Privilege::REPLICATION_SLAVE,
                None,
            )
            .unwrap();
        let s2 = compute_password_stage2("rpw");
        assert!(store.verify_replication_unchanged(
            "repl",
            "10.0.0.0/8",
            Some(peer_v4),
            &s2,
            false,
            None
        ));
        store
            .create_user("repl", Some("10.0.0.5"), "otherpw", false, None, None)
            .unwrap();
        assert!(!store.verify_replication_unchanged(
            "repl",
            "10.0.0.0/8",
            Some(peer_v4),
            &s2,
            false,
            None
        ));
    }
}
