//! Stage 7: Multi-account authentication (`caching_sha2_password` verified purely from `stage2`),
//! per-global / per-database / per-table privilege bitmasks, atomic `rustsql.auth` persistence,
//! and connection-level query cancellation (`CancelRegistry`).

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

pub use crate::ast::RequireTls;
use crate::catalog::{Catalog, split_storage_table_key};
use crate::error::SqlError;

mod changes;
mod checks;
mod credential;
mod file;
mod login;
mod privileges;

pub(crate) use changes::{ANY_HOST, Name, NewPassword};
use credential::Credential;
pub use credential::{compute_password_stage2, verify_stage2_scramble};
pub use file::{
    AUTH_FILE_VERSION, AUTH_FILE_VERSION_V1, AUTH_FILE_VERSION_V2, AUTH_FILE_VERSION_V3,
};
use file::{decode_accounts, encode_accounts_versioned};
pub(crate) use login::{LoginRequest, LoginStep};
pub use privileges::{GrantLevel, Privilege};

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

/// The loopback host of the administrator that the server creates.
pub const DEFAULT_ACCOUNT_HOST: &str = "127.0.0.1";

/// Verified client certificate distinguished names formatted in OpenSSL/MySQL slash notation
/// (for example `"/C=US/CN=replica-1"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertInfo {
    pub issuer: String,
    pub subject: String,
    /// The same names in the [`OTHER_FORMS`].
    other_issuers: Vec<String>,
    other_subjects: Vec<String>,
}

impl ClientCertInfo {
    fn is_issued_by(&self, name: &str) -> bool {
        self.issuer == name || self.other_issuers.iter().any(|other| other == name)
    }

    fn is_for(&self, name: &str) -> bool {
        self.subject == name || self.other_subjects.iter().any(|other| other == name)
    }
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
                (issuer.as_deref()).is_none_or(|name| cert.is_issued_by(name))
                    && (subject.as_deref()).is_none_or(|name| cert.is_for(name))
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

/// How a distinguished name is written. No name looks in one form like another name in another form.
#[derive(Clone, Copy)]
enum NameForm {
    /// With the attribute names of OpenSSL, and the values as [`append_dn_attr_value`] writes them.
    Own,
    /// Like OpenSSL's `X509_NAME_oneline`; see [`append_openssl_value`].
    OpenSsl,
    /// As older versions wrote it: they knew fewer attribute names and used the numbers.
    Numbers,
}

/// The forms besides [`NameForm::Own`] in which `REQUIRE` may give a name.
const OTHER_FORMS: [NameForm; 2] = [NameForm::OpenSsl, NameForm::Numbers];

impl NameForm {
    /// The name of an attribute with this dotted number.
    fn attribute(self, number: String) -> String {
        const ALWAYS_NAMED: [&str; 7] = ["C", "ST", "L", "O", "OU", "CN", "emailAddress"];
        match x509_attribute_name(&number) {
            Some(name) if !matches!(self, Self::Numbers) || ALWAYS_NAMED.contains(&name) => {
                name.to_owned()
            }
            _ => number,
        }
    }

    fn append_value(self, tag: u8, value: &[u8], out: &mut String) -> Option<()> {
        match self {
            Self::Own | Self::Numbers => append_dn_attr_value(tag, value, out),
            Self::OpenSsl => append_openssl_value(value, out),
        }
    }
}

/// The name that OpenSSL has for an attribute of a distinguished name, by its dotted number.
fn x509_attribute_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.13" => "description",
        "2.5.4.15" => "businessCategory",
        "2.5.4.17" => "postalCode",
        "2.5.4.41" => "name",
        "2.5.4.42" => "GN",
        "2.5.4.43" => "initials",
        "2.5.4.44" => "generationQualifier",
        "2.5.4.45" => "x500UniqueIdentifier",
        "2.5.4.46" => "dnQualifier",
        "2.5.4.65" => "pseudonym",
        "2.5.4.97" => "organizationIdentifier",
        "0.9.2342.19200300.100.1.1" => "UID",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "1.2.840.113549.1.9.2" => "unstructuredName",
        "1.2.840.113549.1.9.8" => "unstructuredAddress",
        "1.3.6.1.4.1.311.60.2.1.1" => "jurisdictionL",
        "1.3.6.1.4.1.311.60.2.1.2" => "jurisdictionST",
        "1.3.6.1.4.1.311.60.2.1.3" => "jurisdictionC",
        _ => return None,
    })
}

fn format_der_oid(oid: &[u8]) -> Option<String> {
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

fn decode_x509_attr_value(tag: u8, val: &[u8]) -> Option<String> {
    let s = match tag {
        // UTF8String, PrintableString, IA5String
        0x0C | 0x13 | 0x16 => std::str::from_utf8(val).ok()?.to_owned(),
        // NumericString, TeletexString, VisibleString (accept ASCII bytes strictly)
        0x12 | 0x14 | 0x1A => {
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

fn append_dn_attr_value(tag: u8, value: &[u8], out: &mut String) -> Option<()> {
    for ch in decode_x509_attr_value(tag, value)?.chars() {
        if matches!(ch, '\\' | '/' | '=' | '+') {
            out.push('\\');
        }
        out.push(ch);
    }
    Some(())
}

/// Writes a value like OpenSSL's `X509_NAME_oneline`, whose text MySQL compares with that of the
/// account: the stored bytes, those that are not printable ASCII as `\xC3`, and a backslash before
/// `/` and `+`, but not before `=` or another backslash. `None` if a backslash of the value could
/// be taken for one that is added, here or in our own form: `/O=a\/CN=b` is both one attribute and
/// two.
fn append_openssl_value(value: &[u8], out: &mut String) -> Option<()> {
    let mut bytes = value.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\'
                if (bytes.peek()).is_none_or(|next| {
                    !matches!(next, b' '..=b'~') || br"/+=\x".contains(next)
                }) =>
            {
                return None;
            }
            b'/' | b'+' => out.extend(['\\', char::from(byte)]),
            b' '..=b'~' => out.push(char::from(byte)),
            _ => out.push_str(&format!("\\x{byte:02X}")),
        }
    }
    Some(())
}

/// The name in slash notation.
fn parse_x509_name_slash(name_der: &[u8], form: NameForm) -> Option<String> {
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
            let key = form.attribute(format_der_oid(oid_val)?);
            out.push(if first_in_rdn { '/' } else { '+' });
            first_in_rdn = false;
            out.push_str(&key);
            out.push('=');
            form.append_value(str_tag, str_val, &mut out)?;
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

    let other_forms = |name| {
        Vec::from_iter((OTHER_FORMS.iter()).filter_map(|form| parse_x509_name_slash(name, *form)))
    };
    Some(ClientCertInfo {
        issuer: parse_x509_name_slash(issuer_der, NameForm::Own)?,
        // A certificate can name its holder in the alternative names alone.
        subject: match subject_der {
            [] => String::new(),
            name => parse_x509_name_slash(name, NameForm::Own)?,
        },
        other_issuers: other_forms(issuer_der),
        other_subjects: other_forms(subject_der),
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

/// Why a replica was refused.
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

/// `PASSWORD EXPIRE DEFAULT | NEVER | INTERVAL n DAY`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PasswordLifetime {
    /// Passwords do not expire by themselves, as with MySQL's default settings.
    #[default]
    Default,
    Never,
    Days(u16),
}

/// What an account is besides its password and its privileges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountState {
    /// `ACCOUNT LOCK`
    pub locked: bool,
    /// `PASSWORD EXPIRE`
    pub expired: bool,
    pub lifetime: PasswordLifetime,
    /// In seconds since 1970; 0 if the password is older than the record.
    pub password_changed: u64,
    /// The privileges are older than version 4 of the file. So `SELECT` is still enough to lock a
    /// table for reading, and `SELECT` with `UPDATE` for writing, and to revoke a privilege also
    /// revokes what the upgrade made of it. Ends when `LOCK TABLES` or everything is revoked.
    pub granted_before_v4: bool,
}

/// One user account stored in `AccountStore` (never holds the password itself).
#[derive(Clone, PartialEq, Eq)]
pub struct Account {
    pub username: String,
    pub host: String,
    credential: Credential,
    pub global_privs: Privilege,
    pub db_privs: BTreeMap<String, Privilege>,
    pub table_privs: BTreeMap<(String, String), Privilege>,
    /// By table, then by column.
    pub column_privs: BTreeMap<(String, String), BTreeMap<String, Privilege>>,
    pub require_tls: RequireTls,
    pub state: AccountState,
}

type AccountMap = BTreeMap<(String, String), Account>;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("username", &self.username)
            .field("host", &self.host)
            .field("credential", &"<redacted>")
            .field("global_privs", &self.global_privs)
            .field("db_privs", &self.db_privs)
            .field("table_privs", &self.table_privs)
            .field("column_privs", &self.column_privs)
            .field("require_tls", &self.require_tls)
            .field("state", &self.state)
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
            credential: Credential::new(compute_password_stage2(password), !require_tls.is_none())?,
            global_privs,
            db_privs: BTreeMap::new(),
            table_privs: BTreeMap::new(),
            column_privs: BTreeMap::new(),
            require_tls,
            state: AccountState {
                password_changed: unix_now(),
                ..AccountState::default()
            },
        })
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

    /// The columns of `db.table` with a privilege of their own.
    fn columns_of<'s>(
        &'s self,
        db: &'s str,
        table: &'s str,
    ) -> impl Iterator<Item = (&'s str, Privilege)> {
        (self.column_privs.iter())
            .filter(move |((k_db, k_tbl), _)| k_db.eq_ignore_ascii_case(db) && k_tbl == table)
            .flat_map(|(_, columns)| columns.iter())
            .map(|(name, privs)| (name.as_str(), *privs))
    }

    /// Whether the account may use `db` at all: `CREATE USER` or `PROCESS` do not count.
    pub fn has_any_database_priv(&self, db: &str) -> bool {
        const OF_DATA: Privilege =
            Privilege(Privilege::ALL_OBJECT.0 | Privilege::GRANT_OPTION.0 | Privilege::SUPER.0);
        self.global_privs.intersects(OF_DATA)
            || (self.db_privs.iter())
                .any(|(k_db, p)| k_db.eq_ignore_ascii_case(db) && !p.is_empty())
            || (self.table_privs.iter())
                .any(|((k_db, _), p)| k_db.eq_ignore_ascii_case(db) && !p.is_empty())
            || (self.column_privs.keys()).any(|(k_db, _)| k_db.eq_ignore_ascii_case(db))
    }

    /// The key under which privileges on `db.table` are stored.
    fn table_entry(&self, db: &str, table: &str) -> (String, String) {
        (self.table_privs.keys().chain(self.column_privs.keys()))
            .find(|(k_db, k_tbl)| k_db.eq_ignore_ascii_case(db) && k_tbl == table)
            .cloned()
            .unwrap_or_else(|| (db.to_owned(), table.to_owned()))
    }

    fn remove_empty_entries(&mut self) {
        self.db_privs.retain(|_, privs| !privs.is_empty());
        self.table_privs.retain(|_, privs| !privs.is_empty());
        self.column_privs.retain(|_, columns| {
            columns.retain(|_, privs| !privs.is_empty());
            !columns.is_empty()
        });
    }

    fn quoted_name(&self) -> String {
        format!(
            "`{}`@`{}`",
            escape_sql_backtick(&self.username),
            escape_sql_backtick(&self.host)
        )
    }

    pub fn render_grants(&self) -> Vec<String> {
        let user_spec = self.quoted_name();
        let option = |privs: Privilege| match privs.contains(Privilege::GRANT_OPTION) {
            true => " WITH GRANT OPTION",
            false => "",
        };
        let mut out = vec![format!(
            "GRANT {} ON *.* TO {user_spec}{}{}",
            self.global_privs.format_grant_list(),
            option(self.global_privs),
            self.require_tls.format_sql_clause()
        )];
        if let Some(list) = self.global_privs.format_dynamic_list() {
            out.push(format!("GRANT {list} ON *.* TO {user_spec}"));
        }
        for (db, &privs) in &self.db_privs {
            out.push(format!(
                "GRANT {} ON `{}`.* TO {user_spec}{}",
                privs.format_grant_list_at(GrantLevel::Database),
                escape_sql_backtick(db),
                option(privs)
            ));
        }
        let objects: std::collections::BTreeSet<_> =
            (self.table_privs.keys().chain(self.column_privs.keys())).collect();
        for object in objects {
            let privs = self.table_privs.get(object).copied().unwrap_or_default();
            let list = privs.format_table_list(|bit| {
                (self.column_privs.get(object).into_iter().flatten())
                    .filter(|(_, privs)| privs.contains(bit))
                    .map(|(column, _)| format!("`{}`", escape_sql_backtick(column)))
                    .collect()
            });
            out.push(format!(
                "GRANT {list} ON `{}`.`{}` TO {user_spec}{}",
                escape_sql_backtick(&object.0),
                escape_sql_backtick(&object.1),
                option(privs)
            ));
        }
        out
    }

    /// `SHOW CREATE USER`, with `<secret>` in place of the password hash.
    fn render_create_user(&self) -> String {
        let require = match self.require_tls.format_sql_clause() {
            clause if clause.is_empty() => " REQUIRE NONE".to_owned(),
            clause => clause,
        };
        let expire = match (self.state.expired, self.state.lifetime) {
            (true, _) => String::new(),
            (false, PasswordLifetime::Default) => " DEFAULT".to_owned(),
            (false, PasswordLifetime::Never) => " NEVER".to_owned(),
            (false, PasswordLifetime::Days(days)) => format!(" INTERVAL {days} DAY"),
        };
        let lock = match self.state.locked {
            true => "LOCK",
            false => "UNLOCK",
        };
        format!(
            "CREATE USER {} IDENTIFIED WITH 'caching_sha2_password' AS <secret>{require} \
             PASSWORD EXPIRE{expire} ACCOUNT {lock} PASSWORD HISTORY DEFAULT PASSWORD REUSE \
             INTERVAL DEFAULT PASSWORD REQUIRE CURRENT DEFAULT",
            self.quoted_name()
        )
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
            self.privileges.names(),
            self.grant_db,
            self.grant_table,
            objects
        )
    }
}

struct AccountStoreInner {
    bootstrap_user: Option<String>,
    /// The host of the administrator that the server creates, besides the loopback ones.
    bootstrap_host: Option<String>,
    accounts: AccountMap,
    persist_path: Option<PathBuf>,
    /// The version of the file as it is on disk.
    format_version: u32,
    /// The stored and the fast hash of accounts with a salted password that have logged in.
    fast_hashes: HashMap<(String, String), ([u8; 32], [u8; 32])>,
}

impl AccountStoreInner {
    fn new(accounts: AccountMap, persist_path: Option<PathBuf>, format_version: u32) -> Self {
        Self {
            bootstrap_user: None,
            bootstrap_host: None,
            accounts,
            persist_path,
            format_version,
            fast_hashes: HashMap::new(),
        }
    }

    /// Whether the server has created this account for its administrator.
    fn is_bootstrap(&self, user: &str, host: &str) -> bool {
        self.bootstrap_user.as_deref() == Some(user)
            && (matches!(host, DEFAULT_ACCOUNT_HOST | "::1")
                || self.bootstrap_host.as_deref() == Some(host))
    }

    /// `SHA256(SHA256(password))` of an account, if it is known.
    fn fast_hash(&self, acct: &Account) -> Option<[u8; 32]> {
        if let Some(fast) = acct.credential.fast() {
            return Some(*fast);
        }
        let key = (acct.username.clone(), acct.host.clone());
        (self.fast_hashes.get(&key))
            .filter(|(stored, _)| stored == acct.credential.stored())
            .map(|(_, fast)| *fast)
    }
}

/// Thread-safe multi-account & privilege store with optional atomic persistence to `rustsql.auth`.
#[derive(Clone)]
pub struct AccountStore {
    inner: Arc<Mutex<AccountStoreInner>>,
    /// Held while a change of the accounts is made and saved.
    changes: Arc<Mutex<()>>,
    login: Option<login::Login>,
}

impl fmt::Debug for AccountStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountStore").finish_non_exhaustive()
    }
}

impl AccountStore {
    fn from_inner(inner: AccountStoreInner) -> Self {
        Self {
            inner: Arc::new(Mutex::new(inner)),
            changes: Arc::default(),
            login: None,
        }
    }

    fn lock(&self) -> MutexGuard<'_, AccountStoreInner> {
        (self.inner.lock()).unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Creates an in-memory `AccountStore` with the administrator `bootstrap_user`.
    pub fn new_in_memory(bootstrap_user: &str, bootstrap_password: &str) -> Result<Self, String> {
        let admin = Account::new(
            bootstrap_user,
            DEFAULT_ACCOUNT_HOST,
            bootstrap_password,
            Privilege::ALL_WITH_GRANT,
        )?;
        let accounts = AccountMap::from([((admin.username.clone(), admin.host.clone()), admin)]);
        let mut inner = AccountStoreInner::new(accounts, None, AUTH_FILE_VERSION);
        inner.bootstrap_user = Some(bootstrap_user.to_owned());
        Ok(Self::from_inner(inner))
    }

    /// Opens an existing `<data_dir>/rustsql.auth` file without seeding accounts or modifying disk.
    pub fn open_existing(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let (accounts, version) = decode_accounts(&fs::read(&path)?)?;
        Ok(Self::from_inner(AccountStoreInner::new(
            accounts,
            Some(path),
            version,
        )))
    }

    /// Opens an existing `<data_dir>/rustsql.auth` file or creates one with the administrator
    /// `bootstrap_user`.
    pub fn open_or_init(
        path: impl Into<PathBuf>,
        bootstrap_user: &str,
        bootstrap_password: &str,
    ) -> io::Result<Self> {
        let path = path.into();
        let store = match path.exists() {
            true => Self::open_existing(path)?,
            false => Self::new_file(path)?,
        };
        store.ensure_bootstrap_admin(bootstrap_user, bootstrap_password)?;
        Ok(store)
    }

    /// A store without accounts. The file is written with the first one.
    pub(crate) fn new_file(path: PathBuf) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            crate::storage::disk::DirBuilder::new()
                .recursive(true)
                .create(dir)?;
        }
        Ok(Self::from_inner(AccountStoreInner::new(
            AccountMap::new(),
            Some(path),
            AUTH_FILE_VERSION,
        )))
    }

    /// Ensures the configured bootstrap admin account exists, seeding and persisting it if absent.
    pub fn ensure_bootstrap_admin(
        &self,
        bootstrap_user: &str,
        bootstrap_password: &str,
    ) -> io::Result<()> {
        self.ensure_bootstrap_host(
            bootstrap_user,
            bootstrap_password,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Privilege::ALL_WITH_GRANT,
        )?;
        Ok(())
    }

    /// Lets the administrator of the command line log in from `address`. Returns whether an account
    /// was created for that. The ones for loopback addresses are there after every start. For
    /// another address there is a new one only if none of the administrator's accounts is used
    /// there; one that is there stays as it is, also if it can do less.
    pub(crate) fn ensure_bootstrap_host(
        &self,
        bootstrap_user: &str,
        bootstrap_password: &str,
        address: IpAddr,
        privileges: Privilege,
    ) -> io::Result<bool> {
        let address = normalize_ip(address);
        let admin = Account::new(
            bootstrap_user,
            address.to_string(),
            bootstrap_password,
            privileges,
        )
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        let key = (admin.username.clone(), admin.host.clone());
        let created = self.change(std::convert::identity, |accounts| {
            let found = match address.is_loopback() {
                true => accounts.contains_key(&key),
                false => Self::find_best_matching_key(accounts, bootstrap_user, address).is_some(),
            };
            if !found {
                accounts.insert(key.clone(), admin);
            }
            Ok::<_, io::Error>(!found)
        })?;
        let mut inner = self.lock();
        inner.bootstrap_user = Some(bootstrap_user.to_owned());
        // One that somebody else has made with fewer rights must not gain any by its name.
        if !address.is_loopback()
            && (inner.accounts.get(&key))
                .is_some_and(|admin| admin.global_privs.contains(Privilege::ALL_WITH_GRANT))
        {
            inner.bootstrap_host = Some(key.1);
        }
        Ok(created)
    }

    /// The file as a build that writes `version` would leave it, without what that build does not
    /// know. For tests of an upgrade.
    #[doc(hidden)]
    pub fn encode_as_version(&self, version: u32) -> Vec<u8> {
        encode_accounts_versioned(&self.lock().accounts, version)
    }

    /// The version of `rustsql.auth` as it is on disk.
    pub fn format_version(&self) -> u32 {
        self.lock().format_version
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
        let guard = self.lock();
        Self::find_legacy_table_grant_conflicts_locked(&guard, catalog)
    }

    /// Validates a legacy V1 `rustsql.auth` file against `catalog` and upgrades it to V3 if clean.
    ///
    /// Refuses startup with `io::ErrorKind::InvalidData` if any legacy V1 table grant matches
    /// multiple case-distinct catalog objects or has a case-mismatched spelling against a catalog
    /// object. Never copies combined privileges to matching objects.
    pub fn validate_or_upgrade_legacy_table_grants(&self, catalog: &Catalog) -> io::Result<()> {
        let guard = self.lock();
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
        drop(guard);
        self.write_current_version(&[])?;
        Ok(())
    }

    /// Removes ONLY conflicting legacy V1 table-level grants (never copying privileges to any
    /// catalog object), upgrades `rustsql.auth` to V3, persists atomically, and returns the
    /// cleared conflicts so an administrator can reapply the intended exact-case `GRANT`s.
    pub fn clear_conflicting_legacy_table_grants(
        &self,
        catalog: &Catalog,
    ) -> io::Result<Vec<LegacyTableGrantConflict>> {
        let guard = self.lock();
        if guard.format_version >= AUTH_FILE_VERSION_V2 {
            return Ok(Vec::new());
        }
        let conflicts = Self::find_legacy_table_grant_conflicts_locked(&guard, catalog);
        drop(guard);
        self.write_current_version(&conflicts)?;
        Ok(conflicts)
    }

    /// Leaves out the grants of version 1 that conflict with the catalog and writes the file in the
    /// current version.
    fn write_current_version(&self, without: &[LegacyTableGrantConflict]) -> io::Result<()> {
        let mut inner = self.lock();
        let mut accounts = inner.accounts.clone();
        for c in without {
            if let Some(acct) = accounts.get_mut(&(c.username.clone(), c.host.clone())) {
                (acct.table_privs).remove(&(c.grant_db.clone(), c.grant_table.clone()));
            }
        }
        if let Some(path) = &inner.persist_path {
            file::persist_accounts_atomic_versioned(path, &accounts, AUTH_FILE_VERSION)?;
        }
        inner.accounts = accounts;
        inner.format_version = AUTH_FILE_VERSION;
        Ok(())
    }

    pub(crate) fn persistent_path(&self) -> Option<PathBuf> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .persist_path
            .clone()
    }

    /// Encodes the current persisted `rustsql.auth` payload directly from memory without doing
    /// disk I/O under the mutex, avoiding Windows sharing-violation races with concurrent
    /// `CREATE USER` / `GRANT` atomic renames during online hot backups.
    ///
    /// Returns `Ok(None)` for pure in-memory account stores (`persist_path.is_none()`).
    pub fn snapshot_encoded_bytes(
        &self,
    ) -> Result<Option<Vec<u8>>, crate::storage::format::StorageError> {
        let guard = self.lock();
        if guard.persist_path.is_none() {
            return Ok(None);
        }
        Ok(Some(encode_accounts_versioned(
            &guard.accounts,
            guard.format_version,
        )))
    }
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
        // This looks at every byte of every statement.
        let bytes = text.as_bytes();
        bytes.iter().enumerate().any(|(at, &first)| {
            matches!(first, b'i' | b'I' | b'p' | b'P')
                && bytes[at..].first_chunk::<8>().is_some_and(|word| {
                    word.eq_ignore_ascii_case(b"identifi") || word.eq_ignore_ascii_case(b"password")
                })
        })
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
    /// Waiting for the next command: there is nothing that `KILL QUERY` could interrupt.
    is_waiting: bool,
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

impl CancelEntry {
    /// Sets what `SHOW PROCESSLIST` shows.
    fn show_command(&mut self, command: &str, state: &str, info: Option<String>) {
        self.command.clear();
        self.command.push_str(command);
        self.state.clear();
        self.state.push_str(state);
        self.info = info;
        self.state_since = Instant::now();
    }

    /// `KILL QUERY`. As in MySQL, nothing happens to a connection that runs no command.
    fn interrupt_command(&self) {
        if !self.is_waiting {
            self.flag.store(true, Ordering::Release);
        }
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
    /// Whether a command runs, which only the thread of the connection changes.
    in_command: Cell<bool>,
}

impl CancelGuard {
    pub fn flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.flag)
    }

    pub fn is_killed(&self) -> bool {
        self.kill_conn_flag.load(Ordering::Acquire)
    }

    /// The next command has arrived. From now on `KILL QUERY` interrupts it.
    pub fn begin_command(&self) {
        self.in_command.set(true);
        let mut entries = (self.registry.inner.lock()).unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&self.connection_id) {
            entry.is_waiting = false;
        }
    }

    /// The command is over, and the current database is `db`. A `KILL QUERY` that comes from now
    /// on, or that came too late to interrupt it, does not hit the next command.
    pub fn end_command(&self, db: Option<String>) {
        self.in_command.set(false);
        let mut entries = (self.registry.inner.lock()).unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&self.connection_id) {
            entry.show_command("Sleep", "", None);
            entry.db = db;
            entry.is_waiting = true;
            if !self.is_killed() {
                entry.flag.store(false, Ordering::Release);
            }
        }
    }

    pub fn is_in_command(&self) -> bool {
        self.in_command.get()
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
            entry.show_command(command, state, sanitized);
        }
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

    pub(crate) fn has_connection(&self, connection_id: u32) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(&connection_id)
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
                is_waiting: false,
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
            in_command: Cell::new(true),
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

    /// The user and the host of the account of a connection.
    pub(crate) fn account_of(&self, connection_id: u32) -> Option<(String, String)> {
        let entries = (self.inner.lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = entries.get(&connection_id)?;
        Some((entry.username.clone(), entry.account_host.clone()))
    }

    /// Signals query cancellation (`KILL QUERY <id>`) enforcing exact `(user, account_host)`
    /// ownership or SUPER/admin privilege. Returns `1094 / HY000` if missing, or `1095 / HY000`
    /// if not owner of thread.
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
        entry.interrupt_command();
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
            entry.interrupt_command();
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
    use crc32fast::Hasher as Crc32Hasher;

    use super::file::{AUTH_FILE_MAGIC, persist_accounts_atomic_versioned, write_len_str};
    use super::*;
    use crate::ast::PrivilegeKind;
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
    fn certificates_without_a_subject_and_with_other_attributes_are_read() {
        let name = |parts: &[(&[u8], u8, &[u8])]| -> Vec<u8> {
            (parts.iter())
                .flat_map(|(oid, tag, value)| der_tlv(0x31, &der_atv(oid, *tag, value)))
                .collect()
        };
        let domain_component = [0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x19];
        let issuer = name(&[
            (&domain_component, 0x16, b"example"),
            (&[0x55, 0x04, 0x05], 0x13, b"42"),
            (&[0x55, 0x04, 0x04], 0x0C, b"Lee"),
            (&[0x2A, 0x03, 0x04], 0x1A, b"own"),
        ]);
        let parsed =
            parse_x509_cert_dn_info(&der_cert_with_names(Some(2), &issuer, &[], 0, &[])).unwrap();
        // The names that `openssl x509 -subject -nameopt compat` shows.
        assert_eq!(
            parsed.issuer,
            "/DC=example/serialNumber=42/SN=Lee/1.2.3.4=own"
        );
        // Its holder is named in the alternative names alone: a certificate all the same.
        assert_eq!(parsed.subject, "");
        let any = RequireTls::X509 {
            issuer: None,
            subject: None,
        };
        assert!(any.satisfied_by(true, Some(&parsed)));
        let named = RequireTls::X509 {
            issuer: None,
            subject: Some("/CN=app".to_owned()),
        };
        assert!(!named.satisfied_by(true, Some(&parsed)));
    }

    /// Whether an account that requires `name` lets in who has this certificate, whose issuer and
    /// subject are the same.
    fn lets_in(cert: &[u8], name: &str) -> bool {
        let of_cert = parse_x509_cert_dn_info(cert).unwrap();
        let [issuer, subject] = [(Some(name), None), (None, Some(name))].map(|(i, s)| {
            RequireTls::X509 {
                issuer: i.map(str::to_owned),
                subject: s.map(str::to_owned),
            }
            .satisfied_by(true, Some(&of_cert))
        });
        assert_eq!(issuer, subject, "{name}");
        subject
    }

    /// Before RustSQL knew the names of these attributes, accounts were made with their numbers.
    #[test]
    fn names_of_certificates_may_be_required_with_numbers_as_before() {
        let domain_component = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xF2, 0x2C, 0x64, 0x01, 0x19][..];
        let email = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01][..];
        let cert_of = |parts: &[(&[u8], &str)]| {
            let name: Vec<u8> = (parts.iter())
                .flat_map(|(oid, value)| der_tlv(0x31, &der_atv(oid, 0x0C, value.as_bytes())))
                .collect();
            der_cert_with_names(Some(2), &name, &name, 0, &[])
        };
        let cert = cert_of(&[
            (domain_component, "a/b=ü"),
            (&[0x55, 0x04, 0x05], "77"),
            (&[0x55, 0x04, 0x0A], "o"),
            (email, "x@y"),
            (&[0x55, 0x04, 0x03], "app"),
        ]);
        for name in [
            r"/0.9.2342.19200300.100.1.25=a\/b\=ü/2.5.4.5=77/O=o/emailAddress=x@y/CN=app",
            r"/DC=a\/b\=ü/serialNumber=77/O=o/emailAddress=x@y/CN=app",
            r"/DC=a\/b=\xC3\xBC/serialNumber=77/O=o/emailAddress=x@y/CN=app",
        ] {
            assert!(lets_in(&cert, name), "{name}");
        }
        for name in [
            // No version has written these.
            r"/0.9.2342.19200300.100.1.25=a\/b=\xC3\xBC/2.5.4.5=77/O=o/emailAddress=x@y/CN=app",
            r"/DC=a\/b\=ü/2.5.4.5=77/O=o/emailAddress=x@y/CN=app",
            r"/0.9.2342.19200300.100.1.25=a\/b\=ü/2.5.4.5=77/2.5.4.10=o/emailAddress=x@y/2.5.4.3=app",
            r"/0.9.2342.19200300.100.1.25=a\/b\=ü/2.5.4.5=78/O=o/emailAddress=x@y/CN=app",
            r"/2.5.4.5=77/O=o/emailAddress=x@y/CN=app",
        ] {
            assert!(!lets_in(&cert, name), "{name}");
        }
        // A value cannot pass for the number of an attribute.
        let common_name = cert_of(&[(&[0x55, 0x04, 0x03], "app/2.5.4.5=77")]);
        assert!(!lets_in(&common_name, "/CN=app/2.5.4.5=77"));
        assert!(!lets_in(&common_name, "/CN=app/serialNumber=77"));
        assert!(lets_in(&common_name, r"/CN=app\/2.5.4.5\=77"));
    }

    /// MySQL 8.4.10 compares with what OpenSSL's `X509_NAME_oneline` writes, which is also what
    /// `openssl x509 -subject -nameopt compat` shows. The expected names come from there.
    #[test]
    fn names_of_certificates_may_be_required_as_openssl_writes_them() {
        let bmp: Vec<u8> = "Mü Ā".encode_utf16().flat_map(u16::to_be_bytes).collect();
        for (tag, value, openssl, ours) in [
            (0x0C, "Müller".as_bytes(), r"M\xC3\xBCller", "Müller"),
            (0x0C, "Ф €~".as_bytes(), r"\xD0\xA4 \xE2\x82\xAC~", "Ф €~"),
            (0x1E, &bmp, r"\x00M\x00\xFC\x00 \x01\x00", "Mü Ā"),
            (0x0C, b"a=b", "a=b", r"a\=b"),
            (0x13, b"a/b+c", r"a\/b\+c", r"a\/b\+c"),
            (0x0C, br"a\b", r"a\b", r"a\\b"),
        ] {
            let mut name = der_tlv(0x31, &der_atv(&[0x55, 0x04, 0x0A], tag, value));
            name.extend(der_tlv(0x31, &der_atv(&[0x55, 0x04, 0x03], 0x0C, b"app")));
            let cert = der_cert_with_names(Some(2), &name, &name, 0, &[]);
            for value in [openssl, ours] {
                assert!(lets_in(&cert, &format!("/O={value}/CN=app")), "{value}");
            }
            assert!(!lets_in(&cert, "/O=Muller/CN=app"));
            assert!(!lets_in(&cert, "/O=a/b+c/CN=app"));
            assert!(!lets_in(&cert, r"/O=M\xc3\xbcller/CN=app"));
        }

        // These would look like other names: O=a/CN=app, O=ü, O=a=b and O=\xC3 with a byte more.
        for (value, openssl, ours) in [
            (&br"a\"[..], r"/O=a\/CN=app", r"/O=a\\/CN=app"),
            (br"\xC3\xBC", r"/O=\xC3\xBC/CN=app", r"/O=\\xC3\\xBC/CN=app"),
            (br"a\=b", r"/O=a\=b/CN=app", r"/O=a\\\=b/CN=app"),
            (r"\ü".as_bytes(), r"/O=\\xC3\xBC/CN=app", r"/O=\\ü/CN=app"),
        ] {
            let mut name = der_tlv(0x31, &der_atv(&[0x55, 0x04, 0x0A], 0x0C, value));
            name.extend(der_tlv(0x31, &der_atv(&[0x55, 0x04, 0x03], 0x0C, b"app")));
            let cert = der_cert_with_names(Some(2), &name, &name, 0, &[]);
            assert!(!lets_in(&cert, openssl), "{openssl}");
            assert!(lets_in(&cert, ours), "{ours}");
        }
    }

    #[test]
    fn kill_query_interrupts_one_command_and_nothing_between_two() {
        let registry = CancelRegistry::new();
        let guard = registry.register(7, "app");
        let kill = || {
            (registry.cancel_query(7, Some("app"), DEFAULT_ACCOUNT_HOST, false)).unwrap();
            assert!(registry.cancel_direct(7));
            guard.flag().load(Ordering::Acquire)
        };
        // Whoever does not say when a command begins and ends can always be interrupted.
        assert!(kill());
        guard.end_command(None);
        assert!(
            !guard.flag().load(Ordering::Acquire),
            "it was for the last command"
        );
        assert!(!kill());
        guard.begin_command();
        assert!(!guard.flag().load(Ordering::Acquire));
        assert!(kill());
        guard.set_command("Query", "executing", Some("SELECT 1"));
        assert!(
            guard.flag().load(Ordering::Acquire),
            "it came while the command began"
        );
        guard.end_command(Some("app".to_owned()));
        assert!(!kill());

        // The end of the connection is not forgotten.
        (registry.kill_connection(7, 8, None, "", true)).unwrap();
        guard.end_command(None);
        assert!(guard.is_killed() && guard.flag().load(Ordering::Acquire));
    }

    /// The time of a login must not tell which names exist or how their passwords are stored.
    #[test]
    fn a_wrong_password_takes_as_long_for_any_name() {
        let store = AccountStore::new_in_memory("root", "pw").unwrap();
        store
            .create_user_with_require_tls("salted", None, "pw", &RequireTls::Ssl, false, None, None)
            .unwrap();
        let time = |username: &str| {
            let request = LoginRequest {
                username,
                peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                nonce: &[7; 20],
                response: &[1; 32],
                tls_active: true,
                client_cert: None,
            };
            let start = Instant::now();
            let LoginStep::SendPassword(login) = store.check_login(&request) else {
                panic!("{username}: not asked for the password");
            };
            assert!(store.check_password(&login, &request, "bad").is_none());
            start.elapsed()
        };
        // The fastest of some runs is hardly disturbed by what else the machine does.
        let mut fastest = [std::time::Duration::MAX; 3];
        for _ in 0..5 {
            for (best, name) in fastest.iter_mut().zip(["salted", "root", "nobody"]) {
                *best = time(name).min(*best);
            }
        }
        let (low, high) = (fastest.iter().min().unwrap(), fastest.iter().max().unwrap());
        assert!(*high < *low * 2, "{fastest:?}");
    }

    #[test]
    fn the_first_account_is_also_made_for_the_address_of_the_server() {
        let create = |store: &AccountStore, address: &str| {
            let address = address.parse().unwrap();
            store
                .ensure_bootstrap_host("root", "pw", address, Privilege::ALL_WITH_GRANT)
                .unwrap()
        };
        let store = AccountStore::new_in_memory("root", "pw").unwrap();
        for (address, host) in [
            ("::1", "::1"),
            ("::ffff:192.0.2.7", "192.0.2.7"),
            ("2001:DB8:0::5", "2001:db8::5"),
        ] {
            assert!(create(&store, address));
            assert!(!create(&store, address), "it is there now");
            assert!(store.has_privilege("root", host, None, None, Privilege::ALL_WITH_GRANT));
            assert!(store.is_bootstrap("root", host));
        }
        assert!(!create(&store, "127.0.0.1"));
        assert!(!store.is_bootstrap("root", "192.0.2.8"));

        // Whoever fits already is enough, and gains nothing.
        for host in [
            "%",
            "192.0.2.%",
            "192.0.2.0/24",
            "192.0.2.7",
            "::ffff:192.0.2.7",
        ] {
            let store = AccountStore::new_in_memory("root", "pw").unwrap();
            (store.create_user("root", Some(host), "own", false, None, None)).unwrap();
            assert!(!create(&store, "192.0.2.7"), "{host}");
            assert!(!store.is_bootstrap("root", host), "{host}");
            assert!(!store.has_privilege("root", host, None, None, Privilege::SELECT));
            assert!(create(&store, "198.51.100.1") != (host == "%"), "{host}");
        }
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
        let mut v3_bytes = encode_accounts_versioned(&accts, AUTH_FILE_VERSION_V3);
        assert!(decode_accounts(&v3_bytes).is_ok());
        v3_bytes[8..12].copy_from_slice(&AUTH_FILE_VERSION_V2.to_le_bytes());
        assert_eq!(
            decode_accounts(&v3_bytes).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // 2. Untrusted count = u32::MAX rejected without OOM.
        let huge = wrap_auth_frame(AUTH_FILE_VERSION_V3, &u32::MAX.to_le_bytes());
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
        assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION_V3, &bad_priv_body)).is_err());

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
        assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION_V3, &dup_acct)).is_err());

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
        assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION_V3, &dup_db)).is_err());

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
            assert!(decode_accounts(&wrap_auth_frame(AUTH_FILE_VERSION_V3, &b)).is_err());
        }

        // 6. open_or_init seeding bootstrap admin upgrades a genuine V2 file.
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

        // 8. format_grant_list() is the list for `*.*` for 0xFF / 0x1FF.
        for bits in [0xFFu32, 0x1FFu32] {
            let p = Privilege::from_bits(bits);
            assert_eq!(
                p.format_grant_list(),
                p.format_grant_list_at(GrantLevel::Global)
            );
            assert!(!p.format_grant_list().contains("ALL PRIVILEGES"));
        }

        // 9. SHOW GRANTS escapes backticks in names, and the strings of REQUIRE.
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
            "GRANT USAGE ON *.* TO `a'b\\c\nd`@`127.0.0.1` REQUIRE ISSUER '/CN=i\\'\\\\\\r\\n'"
        );
        assert_eq!(
            rendered[1],
            "GRANT SELECT ON `d``b`.`t``1` TO `a'b\\c\nd`@`127.0.0.1`"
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
