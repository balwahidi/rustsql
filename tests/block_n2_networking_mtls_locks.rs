//! Block N2 integration tests: production networking & non-loopback guardrails, Windows-safe
//! wildcard shutdown, host ACLs / CIDR precedence, `rustsql.auth` V1/V2/V3 compatibility,
//! pure-Rust X.509 DER DN parsing, mTLS + `REQUIRE SSL/X509/ISSUER/SUBJECT` on SQL and
//! replication listeners, `REPLICATION SLAVE`/`CLIENT` privilege scoping + live revocation/TLS
//! tightening, and cross-session `LOCK TABLES` / `UNLOCK TABLES` across all 4 entry points.

use std::fs;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName};
use rustsql::auth::{
    AUTH_FILE_VERSION, AUTH_FILE_VERSION_V1, AUTH_FILE_VERSION_V2, AUTH_FILE_VERSION_V3,
    AccountStore, Privilege, RequireTls, host_match_precedence, normalize_ip,
    parse_x509_cert_dn_info, sanitize_sql_for_processlist, validate_host_pattern,
};
use rustsql::binary_proto::{COM_RESET_CONNECTION, COM_STMT_EXECUTE, COM_STMT_PREPARE};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LOCAL_FILES, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD,
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_SSL, compute_caching_sha2_scramble,
    generate_nonce, read_lenenc_int, read_packet, write_packet,
};
use rustsql::replication::{
    REPL_MAGIC, REPL_PROTO_VERSION, ReplErrorCode, ReplicaConfig, ReplicationServer,
};
use rustsql::server::{LoopbackServer, ServerConfig};
use rustsql::session::{Session, SessionConfig};
use rustsql::types::{QueryOutput, Value};

#[path = "support/waits.rs"]
mod waits;
use waits::HANG;

// Ephemeral test PKI generated for Block N2 (valid 2026-12-19 .. 2036-12-16).
// Issuer:  /C=US/O=RustSQL Test CA/CN=rustsql-test-ca
// Server:  /C=US/O=RustSQL/CN=localhost  (SAN: DNS:localhost, IP:127.0.0.1, IP:::1)
// Client1: /C=US/O=RustSQL Client/CN=client-one
// Client2: /C=US/O=RustSQL Client/CN=client-two
// Rogue:   /C=US/O=RustSQL Client/CN=client-one signed by /C=US/O=Rogue CA/CN=rogue-test-ca
const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBxzCCAWygAwIBAgIUeQ+5LhmtA0TGFuJaaBG/jeGuiIAwCgYIKoZIzj0EAwIw
QTELMAkGA1UEBhMCVVMxGDAWBgNVBAoMD1J1c3RTUUwgVGVzdCBDQTEYMBYGA1UE
AwwPcnVzdHNxbC10ZXN0LWNhMB4XDTI2MTIxOTE3MDA1N1oXDTM2MTIxNjE3MDA1
N1owQTELMAkGA1UEBhMCVVMxGDAWBgNVBAoMD1J1c3RTUUwgVGVzdCBDQTEYMBYG
A1UEAwwPcnVzdHNxbC10ZXN0LWNhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
f3a7kkA94rDOZPI05X0Olb8S6MfxeFM0JsPloFWj7S6nuNQGcqz7iq1POkyTJIC/
bzMBbsnQqpIV5uRIS7uxaaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8E
BAMCAQYwHQYDVR0OBBYEFLnL9HW7rhEmjT3UPyPZPxUS4dF7MAoGCCqGSM49BAMC
A0kAMEYCIQCllx+v6+2IbBYPt+IwXQDHCxnr3WqYcHPck6p8fLAr/QIhALae0/d6
f3G6L3pp/vV5Ot2vZ6ulgm9ys5KybrlK7e9y
-----END CERTIFICATE-----
";

const TEST_SERVER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIICGDCCAb6gAwIBAgIUR2Wm50Z6jtYt+CRTT/bBvldsgLQwCgYIKoZIzj0EAwIw
QTELMAkGA1UEBhMCVVMxGDAWBgNVBAoMD1J1c3RTUUwgVGVzdCBDQTEYMBYGA1UE
AwwPcnVzdHNxbC10ZXN0LWNhMB4XDTI2MTIxOTE3MDA1N1oXDTM2MTIxNjE3MDA1
N1owMzELMAkGA1UEBhMCVVMxEDAOBgNVBAoMB1J1c3RTUUwxEjAQBgNVBAMMCWxv
Y2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABI4PclzGqmESmEGP38D3
RMTBU3fsfE/SZ1T2mRZbdzuHYa0bg0GtCrT23Qz3Yvj3XPpw3dOTTDdJNosvulXG
M8KjgaEwgZ4wCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYI
KwYBBQUHAwEwLAYDVR0RBCUwI4IJbG9jYWxob3N0hwR/AAABhxAAAAAAAAAAAAAA
AAAAAAABMB0GA1UdDgQWBBQkTEurDaVdT5rDrFRwStlIedPZkTAfBgNVHSMEGDAW
gBS5y/R1u64RJo091D8j2T8VEuHRezAKBggqhkjOPQQDAgNIADBFAiAdCfuCegZg
bSSp8WquP+Z7tlN6XAw1RUW/WdyuCdMF3gIhALJymWWIgv8uBOgvOcafvwIFmfm3
lX6Ur1ncc5TJ0cld
-----END CERTIFICATE-----
";

const TEST_SERVER_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIKOYNJjTkhtArhQy84f4h1G1ptTPnPcgVET8NDt8JOVroAoGCCqGSM49
AwEHoUQDQgAEjg9yXMaqYRKYQY/fwPdExMFTd+x8T9JnVPaZFlt3O4dhrRuDQa0K
tPbdDPdi+Pdc+nDd05NMN0k2iy+6VcYzwg==
-----END EC PRIVATE KEY-----
";

const TEST_CLIENT1_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIB8TCCAZagAwIBAgIUR2Wm50Z6jtYt+CRTT/bBvldsgLUwCgYIKoZIzj0EAwIw
QTELMAkGA1UEBhMCVVMxGDAWBgNVBAoMD1J1c3RTUUwgVGVzdCBDQTEYMBYGA1UE
AwwPcnVzdHNxbC10ZXN0LWNhMB4XDTI2MTIxOTE3MDA1N1oXDTM2MTIxNjE3MDA1
N1owOzELMAkGA1UEBhMCVVMxFzAVBgNVBAoMDlJ1c3RTUUwgQ2xpZW50MRMwEQYD
VQQDDApjbGllbnQtb25lMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEzg1iHWVW
5mfcJZVUYhJ1FrP3BHWmA8I7GAsgcAWHeztzVpSCJ5kdUWAfqtPuTsfFUmBBnOQG
6n+CqqnRrH4W6qNyMHAwCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0l
BAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFKRGy2yqj5vccjVTN6OlQszrA2fDMB8G
A1UdIwQYMBaAFLnL9HW7rhEmjT3UPyPZPxUS4dF7MAoGCCqGSM49BAMCA0kAMEYC
IQDongKjz6rOPDFiLafNDkO5mKhvItSuwmRJ6VTfzOo6WQIhAIP2Z2BRu78t8M0A
D4hxm+Odxm83sL/sCkwJuDjFOD4i
-----END CERTIFICATE-----
";

const TEST_CLIENT1_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIH8kbBp5SzQgLw+/jKpzjE+vbI0+g0PQYAFrr04h5VUroAoGCCqGSM49
AwEHoUQDQgAEzg1iHWVW5mfcJZVUYhJ1FrP3BHWmA8I7GAsgcAWHeztzVpSCJ5kd
UWAfqtPuTsfFUmBBnOQG6n+CqqnRrH4W6g==
-----END EC PRIVATE KEY-----
";

const TEST_CLIENT2_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIB8DCCAZagAwIBAgIUR2Wm50Z6jtYt+CRTT/bBvldsgLYwCgYIKoZIzj0EAwIw
QTELMAkGA1UEBhMCVVMxGDAWBgNVBAoMD1J1c3RTUUwgVGVzdCBDQTEYMBYGA1UE
AwwPcnVzdHNxbC10ZXN0LWNhMB4XDTI2MTIxOTE3MDA1N1oXDTM2MTIxNjE3MDA1
N1owOzELMAkGA1UEBhMCVVMxFzAVBgNVBAoMDlJ1c3RTUUwgQ2xpZW50MRMwEQYD
VQQDDApjbGllbnQtdHdvMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEuwJ7XKF0
zszfCprDp1YqnCvyA7SGNqS5wzlUTTVxOPHiZXc56STpbq8xMUgBc05fjrtYT5Vb
chsWg2TXJ/IntaNyMHAwCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0l
BAwwCgYIKwYBBQUHAwIwHQYDVR0OBBYEFOHeVQYAGyQOuQvk0sDELaz5MeQeMB8G
A1UdIwQYMBaAFLnL9HW7rhEmjT3UPyPZPxUS4dF7MAoGCCqGSM49BAMCA0gAMEUC
ICtJvd3Vx1TSaZFJDo8pkoE5EebyxeI2G8fWs1megWPXAiEA8djdp1IevbBj8Y5L
AJNPZT0ZpGeUOcqiCDxpDS2wjUI=
-----END CERTIFICATE-----
";

const TEST_CLIENT2_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIKMP3IRzB24j0rOFCyDUQH9zlUkGu6c3LBnQob91iGEfoAoGCCqGSM49
AwEHoUQDQgAEuwJ7XKF0zszfCprDp1YqnCvyA7SGNqS5wzlUTTVxOPHiZXc56STp
bq8xMUgBc05fjrtYT5VbchsWg2TXJ/IntQ==
-----END EC PRIVATE KEY-----
";

const TEST_ROGUE_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBtTCCAVqgAwIBAgIUQ/YxFFFTYdDjm9M93lf15vXKjOswCgYIKoZIzj0EAwIw
ODELMAkGA1UEBhMCVVMxETAPBgNVBAoMCFJvZ3VlIENBMRYwFAYDVQQDDA1yb2d1
ZS10ZXN0LWNhMB4XDTI2MTIxOTE3MDA1N1oXDTM2MTIxNjE3MDA1N1owODELMAkG
A1UEBhMCVVMxETAPBgNVBAoMCFJvZ3VlIENBMRYwFAYDVQQDDA1yb2d1ZS10ZXN0
LWNhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0q/roYrcW3OCNFlUTQtn2gsW
fHdz4lAmjP5yoH3LpeSF1GwZbl/zg/TsKO9/1Ba8KcG2TgNRIj1pR619uNyO3qNC
MEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFCXM
gCveobxv8broDnqfLE/qw0zeMAoGCCqGSM49BAMCA0kAMEYCIQDzQjpGqZ1jVvYt
sVi6dHROpt7npDctN1ovc5uZA0KtxgIhALGrAMAql1YePSO9hKqCT1zWdlqH/YFc
GpOUmbremtSv
-----END CERTIFICATE-----
";

const TEST_ROGUE_CLIENT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIB5jCCAY2gAwIBAgIUBtq/7LHRDbsAHR9QkxX0/BjAiUMwCgYIKoZIzj0EAwIw
ODELMAkGA1UEBhMCVVMxETAPBgNVBAoMCFJvZ3VlIENBMRYwFAYDVQQDDA1yb2d1
ZS10ZXN0LWNhMB4XDTI2MTIxOTE3MDA1N1oXDTM2MTIxNjE3MDA1N1owOzELMAkG
A1UEBhMCVVMxFzAVBgNVBAoMDlJ1c3RTUUwgQ2xpZW50MRMwEQYDVQQDDApjbGll
bnQtb25lMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWj/RU7Xjhwrs7eHh2yCY
NIMRT3/nH3lpk8JBcGowIPiJUN4mVkuI7DdDIOyI3l+wKwPky5otHIq0eyx0icx5
AaNyMHAwCQYDVR0TBAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYB
BQUHAwIwHQYDVR0OBBYEFKjfY5WhzGnjHifC1+zskgPL9JL8MB8GA1UdIwQYMBaA
FCXMgCveobxv8broDnqfLE/qw0zeMAoGCCqGSM49BAMCA0cAMEQCICkbzJ9gJLSN
OSC3naOgGZCWZzo5/dlKwkkUO2tiOdUiAiA3Fb/Pv8miVEmeAynfFh3OcxVmkLkr
kyj0/MzpVnOFHQ==
-----END CERTIFICATE-----
";

const TEST_ROGUE_CLIENT_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIPjT8jqwf6adexDOa+J//6axotVeSr/4v1eTqGhfs5LqoAoGCCqGSM49
AwEHoUQDQgAEWj/RU7Xjhwrs7eHh2yCYNIMRT3/nH3lpk8JBcGowIPiJUN4mVkuI
7DdDIOyI3l+wKwPky5otHIq0eyx0icx5AQ==
-----END EC PRIVATE KEY-----
";

const EXPECTED_ISSUER: &str = "/C=US/O=RustSQL Test CA/CN=rustsql-test-ca";
const CLIENT1_SUBJECT: &str = "/C=US/O=RustSQL Client/CN=client-one";
const CLIENT2_SUBJECT: &str = "/C=US/O=RustSQL Client/CN=client-two";

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("rustsql_n2_{tag}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(tag: &str) -> Self {
        Self(temp_dir(tag))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_test_pki(
    dir: &Path,
) -> (
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
    PathBuf,
) {
    let ca = dir.join("ca.crt");
    let srv_crt = dir.join("server.crt");
    let srv_key = dir.join("server.key");
    let c1_crt = dir.join("client1.crt");
    let c1_key = dir.join("client1.key");
    let c2_crt = dir.join("client2.crt");
    let c2_key = dir.join("client2.key");
    fs::write(&ca, TEST_CA_CERT_PEM).unwrap();
    fs::write(&srv_crt, TEST_SERVER_CERT_PEM).unwrap();
    fs::write(&srv_key, TEST_SERVER_KEY_PEM).unwrap();
    fs::write(&c1_crt, TEST_CLIENT1_CERT_PEM).unwrap();
    fs::write(&c1_key, TEST_CLIENT1_KEY_PEM).unwrap();
    fs::write(&c2_crt, TEST_CLIENT2_CERT_PEM).unwrap();
    fs::write(&c2_key, TEST_CLIENT2_KEY_PEM).unwrap();
    (ca, srv_crt, srv_key, c1_crt, c1_key, c2_crt, c2_key)
}

fn load_first_cert_der(pem: &str) -> Vec<u8> {
    let mut r = Cursor::new(pem.as_bytes());
    while let Some(item) = rustls_pemfile::read_one(&mut r).unwrap() {
        if let rustls_pemfile::Item::X509Certificate(der) = item {
            return der;
        }
    }
    panic!("no cert in PEM");
}

fn make_client_tls_cfg(ca_pem: &str, client_pair: Option<(&str, &str)>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let mut cur = Cursor::new(ca_pem.as_bytes());
    while let Some(item) = rustls_pemfile::read_one(&mut cur).unwrap() {
        if let rustls_pemfile::Item::X509Certificate(der) = item {
            roots.add(CertificateDer::from(der)).unwrap();
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let b = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let cfg = match client_pair {
        Some((cert_pem, key_pem)) => {
            let mut certs = Vec::new();
            let mut cr = Cursor::new(cert_pem.as_bytes());
            while let Some(item) = rustls_pemfile::read_one(&mut cr).unwrap() {
                if let rustls_pemfile::Item::X509Certificate(der) = item {
                    certs.push(CertificateDer::from(der));
                }
            }
            let mut kr = Cursor::new(key_pem.as_bytes());
            let mut key = None;
            while let Some(item) = rustls_pemfile::read_one(&mut kr).unwrap() {
                match item {
                    rustls_pemfile::Item::ECKey(d) => {
                        key = Some(rustls_pki_types::PrivateKeyDer::Sec1(d.into()));
                        break;
                    }
                    rustls_pemfile::Item::PKCS8Key(d) => {
                        key = Some(rustls_pki_types::PrivateKeyDer::Pkcs8(d.into()));
                        break;
                    }
                    _ => {}
                }
            }
            b.with_client_auth_cert(certs, key.unwrap()).unwrap()
        }
        None => b.with_no_client_auth(),
    };
    Arc::new(cfg)
}

enum ClientStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for ClientStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

enum WireReply {
    Ok,
    Err { errno: u16, msg: String },
    Rows(Vec<Vec<Option<String>>>),
    LocalInfileRequest,
}

/// With this a server asks for the password itself.
const SEND_PASSWORD: &[u8] = &[0x01, 0x04];

fn login_error(packet: &[u8]) -> String {
    let errno = u16::from_le_bytes([packet[1], packet[2]]);
    let msg = String::from_utf8_lossy(&packet[9..]);
    format!("ERR {errno}: {msg}")
}

struct WireClient {
    stream: ClientStream,
    deprecate_eof: bool,
}

impl WireClient {
    fn read_greeting_nonce(pkt: &[u8]) -> ([u8; 20], u32) {
        let nul = pkt[1..].iter().position(|&b| b == 0).unwrap() + 1;
        let mut p = nul + 1 + 4;
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&pkt[p..p + 8]);
        p += 8 + 1;
        let cap_low = u16::from_le_bytes([pkt[p], pkt[p + 1]]);
        p += 2 + 1 + 2;
        let cap_high = u16::from_le_bytes([pkt[p], pkt[p + 1]]);
        p += 2 + 1 + 10;
        nonce[8..20].copy_from_slice(&pkt[p..p + 12]);
        (nonce, u32::from(cap_low) | (u32::from(cap_high) << 16))
    }

    fn build_handshake_resp(
        caps: u32,
        user: &str,
        password: &str,
        nonce: &[u8; 20],
        db: &str,
    ) -> Vec<u8> {
        let scramble = match password {
            "" => Vec::new(),
            _ => compute_caching_sha2_scramble(password, nonce).to_vec(),
        };
        let mut pkt = Vec::with_capacity(128);
        pkt.extend_from_slice(&caps.to_le_bytes());
        pkt.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        pkt.push(45);
        pkt.extend_from_slice(&[0u8; 23]);
        pkt.extend_from_slice(user.as_bytes());
        pkt.push(0);
        pkt.push(scramble.len() as u8);
        pkt.extend_from_slice(&scramble);
        if !db.is_empty() {
            pkt.extend_from_slice(db.as_bytes());
            pkt.push(0);
        }
        pkt.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        pkt.push(0);
        pkt
    }

    fn connect(
        port: u16,
        user: &str,
        password: &str,
        db: &str,
        tls: Option<Arc<ClientConfig>>,
        local_infile: bool,
    ) -> Result<Self, String> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        Self::connect_addr(addr, user, password, db, tls, local_infile)
    }

    fn connect_addr(
        addr: SocketAddr,
        user: &str,
        password: &str,
        db: &str,
        tls: Option<Arc<ClientConfig>>,
        local_infile: bool,
    ) -> Result<Self, String> {
        let (stream, answers) = Self::login(addr, user, password, db, tls, local_infile)?;
        let last = answers.last().unwrap();
        if last.first() == Some(&0xFF) {
            return Err(login_error(last));
        }
        Ok(Self {
            stream,
            deprecate_eof: true,
        })
    }

    /// Logs in as MySQL's clients do. Returns all that the server answers to the login, up to the
    /// OK or the error.
    fn login(
        addr: SocketAddr,
        user: &str,
        password: &str,
        db: &str,
        tls: Option<Arc<ClientConfig>>,
        local_infile: bool,
    ) -> Result<(ClientStream, Vec<Vec<u8>>), String> {
        let mut tcp = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let (_, greeting) = read_packet(&mut tcp, 1024 * 1024)
            .map_err(|e| format!("{e:?}"))?
            .ok_or_else(|| "EOF reading greeting".to_owned())?;
        let (nonce, srv_caps) = Self::read_greeting_nonce(&greeting);

        let mut caps = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_DEPRECATE_EOF;
        if !db.is_empty() {
            caps |= CLIENT_CONNECT_WITH_DB;
        }
        if local_infile {
            caps |= CLIENT_LOCAL_FILES;
        }

        let mut stream = if let Some(tls_cfg) = tls {
            if (srv_caps & CLIENT_SSL) == 0 {
                return Err("server did not advertise CLIENT_SSL".to_owned());
            }
            caps |= CLIENT_SSL;
            let mut ssl_req = Vec::with_capacity(32);
            ssl_req.extend_from_slice(&caps.to_le_bytes());
            ssl_req.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
            ssl_req.push(45);
            ssl_req.extend_from_slice(&[0u8; 23]);
            write_packet(&mut tcp, 1, &ssl_req).map_err(|e| e.to_string())?;
            tcp.flush().map_err(|e| e.to_string())?;
            let server_name = ServerName::try_from("localhost".to_owned()).unwrap();
            let conn = ClientConnection::new(tls_cfg, server_name).map_err(|e| e.to_string())?;
            let mut ts = StreamOwned::new(conn, tcp);
            let resp = Self::build_handshake_resp(caps, user, password, &nonce, db);
            write_packet(&mut ts, 2, &resp).map_err(|e| e.to_string())?;
            ts.flush().map_err(|e| e.to_string())?;
            ClientStream::Tls(Box::new(ts))
        } else {
            let resp = Self::build_handshake_resp(caps, user, password, &nonce, db);
            write_packet(&mut tcp, 1, &resp).map_err(|e| e.to_string())?;
            tcp.flush().map_err(|e| e.to_string())?;
            ClientStream::Plain(tcp)
        };

        let mut answers = Vec::new();
        loop {
            let (seq, answer) = read_packet(&mut stream, 1024 * 1024)
                .map_err(|e| format!("{e:?}"))?
                .ok_or_else(|| "EOF reading auth result".to_owned())?;
            answers.push(answer);
            match answers.last().unwrap().as_slice() {
                SEND_PASSWORD => {
                    assert!(matches!(stream, ClientStream::Tls(_)), "asked without TLS");
                    let mut reply = password.as_bytes().to_vec();
                    reply.push(0);
                    write_packet(&mut stream, seq + 1, &reply).map_err(|e| e.to_string())?;
                    stream.flush().map_err(|e| e.to_string())?;
                }
                [0x01, ..] => {}
                _ => return Ok((stream, answers)),
            }
        }
    }

    fn read_reply(&mut self) -> WireReply {
        let (_, first) = read_packet(&mut self.stream, 16 * 1024 * 1024)
            .unwrap()
            .expect("reply packet");
        match first[0] {
            0x00 => WireReply::Ok,
            0xFB => WireReply::LocalInfileRequest,
            0xFF => {
                let errno = u16::from_le_bytes([first[1], first[2]]);
                let msg = String::from_utf8_lossy(&first[9..]).into_owned();
                WireReply::Err { errno, msg }
            }
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
                for _ in 0..col_count {
                    let _ = read_packet(&mut self.stream, 16 * 1024 * 1024)
                        .unwrap()
                        .unwrap();
                }
                if !self.deprecate_eof {
                    let _ = read_packet(&mut self.stream, 16 * 1024 * 1024)
                        .unwrap()
                        .unwrap();
                }
                let mut rows = Vec::new();
                loop {
                    let (_, r) = read_packet(&mut self.stream, 16 * 1024 * 1024)
                        .unwrap()
                        .unwrap();
                    if r[0] == 0xFE && r.len() < 9 {
                        break;
                    }
                    let mut p = 0;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if r[p] == 0xFB {
                            p += 1;
                            row.push(None);
                        } else {
                            let len = read_lenenc_int(&r, &mut p).unwrap() as usize;
                            row.push(Some(String::from_utf8_lossy(&r[p..p + len]).into_owned()));
                            p += len;
                        }
                    }
                    rows.push(row);
                }
                WireReply::Rows(rows)
            }
        }
    }

    fn query(&mut self, sql: &str) -> WireReply {
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(0x03);
        cmd.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &cmd).unwrap();
        self.stream.flush().unwrap();
        self.read_reply()
    }

    fn exec_ok(&mut self, sql: &str) {
        match self.query(sql) {
            WireReply::Ok => {}
            WireReply::Err { errno, msg } => panic!("SQL `{sql}` failed {errno}: {msg}"),
            WireReply::Rows(_) => panic!("expected OK for `{sql}`, got rows"),
            WireReply::LocalInfileRequest => panic!("unexpected 0xFB for `{sql}`"),
        }
    }

    fn query_rows(&mut self, sql: &str) -> Vec<Vec<Option<String>>> {
        match self.query(sql) {
            WireReply::Rows(r) => r,
            WireReply::Err { errno, msg } => panic!("SQL `{sql}` failed {errno}: {msg}"),
            _ => panic!("expected rows for `{sql}`"),
        }
    }

    fn expect_err(&mut self, sql: &str, expected_errno: u16) {
        match self.query(sql) {
            WireReply::Err { errno, msg } => {
                assert_eq!(errno, expected_errno, "SQL `{sql}` err msg: {msg}");
            }
            _ => panic!("expected error {expected_errno} for `{sql}`"),
        }
    }

    fn prepare(&mut self, sql: &str) -> u32 {
        let mut cmd = Vec::with_capacity(1 + sql.len());
        cmd.push(COM_STMT_PREPARE);
        cmd.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &cmd).unwrap();
        self.stream.flush().unwrap();
        let (_, ok) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(ok[0], 0x00, "prepare failed: {ok:?}");
        let stmt_id = u32::from_le_bytes([ok[1], ok[2], ok[3], ok[4]]);
        let num_cols = u16::from_le_bytes([ok[5], ok[6]]);
        let num_params = u16::from_le_bytes([ok[7], ok[8]]);
        for _ in 0..(num_params + num_cols) {
            let _ = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        }
        stmt_id
    }

    fn exec_prepared_no_params(&mut self, stmt_id: u32) -> WireReply {
        let mut cmd = Vec::with_capacity(10);
        cmd.push(COM_STMT_EXECUTE);
        cmd.extend_from_slice(&stmt_id.to_le_bytes());
        cmd.push(0);
        cmd.extend_from_slice(&1u32.to_le_bytes());
        write_packet(&mut self.stream, 0, &cmd).unwrap();
        self.stream.flush().unwrap();
        self.read_reply()
    }

    fn reset_connection(&mut self) {
        write_packet(&mut self.stream, 0, &[COM_RESET_CONNECTION]).unwrap();
        self.stream.flush().unwrap();
        assert!(matches!(self.read_reply(), WireReply::Ok));
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[0x01]);
        let _ = self.stream.flush();
    }
}

#[test]
fn host_acls_cidr_precedence_no_fallback_and_auth_v1_v2_v3() {
    // 1. Validate CIDR / netmask rules and reject malformed patterns.
    for valid in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "localhost",
        "192.168.1.0/24",
        "10.0.0.0/255.0.0.0",
        "0.0.0.0/0",
        "::/0",
        "2001:db8::/32",
        "192.168.1.%",
        "10.0.0._",
        "%",
    ] {
        assert!(
            validate_host_pattern(valid).is_ok(),
            "expected valid host: {valid}"
        );
    }
    for invalid in [
        "",
        "10.0.0.0/33",
        "2001:db8::/129",
        "10.0.0.0/255.0.255.0",
        "10.0.0.0/+24",
        "10.0.0.0/24/8",
        "192.168.%.0/24",
        "10.0.0.0/",
        "/24",
    ] {
        assert!(
            validate_host_pattern(invalid).is_err(),
            "expected invalid host: {invalid}"
        );
    }

    // 2. IPv4-mapped IPv6 normalization and specificity ordering.
    let mapped = normalize_ip(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()));
    assert_eq!(mapped, IpAddr::V4(Ipv4Addr::LOCALHOST));
    let ip_v4 = IpAddr::V4("192.168.1.42".parse().unwrap());
    let s_exact = host_match_precedence("192.168.1.42", ip_v4).unwrap();
    let s_c32 = host_match_precedence("192.168.1.42/32", ip_v4).unwrap();
    let s_c24 = host_match_precedence("192.168.1.0/24", ip_v4).unwrap();
    let s_c0 = host_match_precedence("0.0.0.0/0", ip_v4).unwrap();
    let s_wild = host_match_precedence("192.168.1.%", ip_v4).unwrap();
    let s_any = host_match_precedence("%", ip_v4).unwrap();
    assert!(s_exact > s_c32 && s_c32 > s_c24 && s_c24 > s_c0 && s_c0 > s_wild && s_wild > s_any);
    assert!(
        host_match_precedence("127.0.0.1", IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap()
            > host_match_precedence("localhost", IpAddr::V4(Ipv4Addr::LOCALHOST)).unwrap()
    );
    assert!(host_match_precedence("localhost", IpAddr::V6(Ipv6Addr::LOCALHOST)).is_some());
    assert!(host_match_precedence("localhost", IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))).is_none());
    assert!(host_match_precedence("::/0", IpAddr::V6("2001:db8::1".parse().unwrap())).is_some());
    assert!(
        host_match_precedence(
            "::ffff:192.168.1.0/120",
            IpAddr::V4("192.168.1.5".parse().unwrap())
        )
        .is_some()
    );

    // 3. No fallback to lower-precedence account on wrong password or failed RequireTls.
    let dir = TempDirGuard::new("auth_v3");
    let auth_path = dir.path().join("rustsql.auth");
    let store = AccountStore::open_or_init(&auth_path, "root", "rootpw").unwrap();
    store
        .create_user("app", Some("%"), "wild-pw", false, None, None)
        .unwrap();
    store
        .create_user_with_require_tls(
            "app",
            Some("192.168.1.0/24"),
            "cidr-pw",
            &RequireTls::Ssl,
            false,
            None,
            None,
        )
        .unwrap();
    store
        .create_user_with_require_tls(
            "app",
            Some("192.168.1.10"),
            "exact-pw",
            &RequireTls::X509 {
                issuer: Some(EXPECTED_ISSUER.to_owned()),
                subject: Some(CLIENT1_SUBJECT.to_owned()),
            },
            false,
            None,
            None,
        )
        .unwrap();

    let nonce = generate_nonce().unwrap();
    let wild_tok = compute_caching_sha2_scramble("wild-pw", &nonce);
    let cidr_tok = compute_caching_sha2_scramble("cidr-pw", &nonce);
    let exact_tok = compute_caching_sha2_scramble("exact-pw", &nonce);
    let peer_exact = IpAddr::V4("192.168.1.10".parse().unwrap());
    let peer_cidr = IpAddr::V4("192.168.1.55".parse().unwrap());
    let peer_other = IpAddr::V4("10.20.30.40".parse().unwrap());

    // Exact match fails if password is wild-pw OR if TLS/cert is missing (no fallback!).
    assert!(
        store
            .authenticate_connection("app", peer_exact, &nonce, &wild_tok, true, None)
            .is_none()
    );
    assert!(
        store
            .authenticate_connection("app", peer_exact, &nonce, &exact_tok, true, None)
            .is_none()
    );
    let c1_dn = parse_x509_cert_dn_info(&load_first_cert_der(TEST_CLIENT1_CERT_PEM)).unwrap();
    assert_eq!(
        store
            .authenticate_connection("app", peer_exact, &nonce, &exact_tok, true, Some(&c1_dn))
            .unwrap()
            .host,
        "192.168.1.10"
    );
    // CIDR match requires SSL and never falls back to `%`.
    assert!(
        store
            .authenticate_connection("app", peer_cidr, &nonce, &cidr_tok, false, None)
            .is_none()
    );
    assert_eq!(
        store
            .authenticate_connection("app", peer_cidr, &nonce, &cidr_tok, true, None)
            .unwrap()
            .host,
        "192.168.1.0/24"
    );
    // Unmatched IP falls through to `%`.
    assert_eq!(
        store
            .authenticate_connection("app", peer_other, &nonce, &wild_tok, false, None)
            .unwrap()
            .host,
        "%"
    );
    // Completely unknown user hits dummy constant-time verify path.
    assert!(
        store
            .authenticate_connection("nobody", peer_other, &nonce, &wild_tok, false, None)
            .is_none()
    );

    // 4. Trigger and replication privileges keep their assigned bits.
    assert_eq!(Privilege::TRIGGER.bits(), 1 << 10);
    assert_eq!(Privilege::from_bits(1 << 31).bits(), 0);
    assert!(Privilege::SHUTDOWN.bits() == (1 << 13));
    assert!(Privilege::REPLICATION_SLAVE.bits() == (1 << 11));
    assert!(Privilege::REPLICATION_CLIENT.bits() == (1 << 12));

    // 5. V3 reload preserves RequireTls and SHOW GRANTS formatting.
    let reloaded = AccountStore::open_existing(&auth_path).unwrap();
    assert_eq!(reloaded.format_version(), AUTH_FILE_VERSION);
    let (_, lines) = reloaded
        .show_grants("app", Some("192.168.1.10"), None)
        .unwrap();
    assert!(
        lines[0].contains(&format!(
            "REQUIRE ISSUER '{EXPECTED_ISSUER}' AND SUBJECT '{CLIENT1_SUBJECT}'"
        )),
        "unexpected SHOW GRANTS: {lines:?}"
    );
    let (_, cidr_lines) = reloaded
        .show_grants("app", Some("192.168.1.0/24"), None)
        .unwrap();
    assert!(cidr_lines[0].ends_with(" REQUIRE SSL"));
    let (_, wild_lines) = reloaded.show_grants("app", Some("%"), None).unwrap();
    assert!(!wild_lines[0].contains("REQUIRE"));

    // 6. Real V2 file (no trailing RequireTls section) skips legacy V1 conflict checks and upgrades
    //    to V3 on write, while raw V3 -> V2 header rewrite fails closed!
    let v2_dir = TempDirGuard::new("auth_v2");
    let v2_path = v2_dir.path().join("rustsql.auth");
    let mut sess = Session::new();
    sess.execute_one("CREATE DATABASE appdb;").unwrap();
    sess.execute_one("USE appdb;").unwrap();
    sess.execute_one("CREATE TABLE Items (id INT PRIMARY KEY);")
        .unwrap();
    sess.execute_one("CREATE TABLE items (id INT PRIMARY KEY);")
        .unwrap();
    let v2_store = AccountStore::open_or_init(&v2_path, "root", "rootpw").unwrap();
    v2_store
        .grant(
            "root",
            Some("127.0.0.1"),
            Some("appdb"),
            Some("items"),
            Privilege::SELECT,
            None,
        )
        .unwrap();
    // Raw V4 -> V2 and V3 -> V2 version rewrites MUST fail closed (trailing bytes rejected in V2).
    for newer in [
        fs::read(&v2_path).unwrap(),
        v2_store.encode_as_version(AUTH_FILE_VERSION_V3),
    ] {
        let mut downgraded_v2 = newer;
        downgraded_v2[8..12].copy_from_slice(&AUTH_FILE_VERSION_V2.to_le_bytes());
        let bad_v2_path = v2_dir.path().join("bad_v2.auth");
        fs::write(&bad_v2_path, &downgraded_v2).unwrap();
        assert!(AccountStore::open_existing(&bad_v2_path).is_err());
    }

    // The genuine V2 file ends after the accounts.
    fs::write(&v2_path, v2_store.encode_as_version(AUTH_FILE_VERSION_V2)).unwrap();
    let opened_v2 = AccountStore::open_existing(&v2_path).unwrap();
    assert_eq!(opened_v2.format_version(), AUTH_FILE_VERSION_V2);
    assert!(
        opened_v2
            .find_legacy_table_grant_conflicts(&sess.catalog())
            .is_empty()
    );
    assert!(
        opened_v2
            .validate_or_upgrade_legacy_table_grants(&sess.catalog())
            .is_ok()
    );
    assert_eq!(opened_v2.format_version(), AUTH_FILE_VERSION_V2);
    opened_v2
        .create_user("newu", Some("%"), "newpw", false, None, None)
        .unwrap();
    assert_eq!(opened_v2.format_version(), AUTH_FILE_VERSION);

    // 7. Pitfall A: overwriting only version bytes from V3 -> V1 still decodes cleanly!
    let mut v1_bytes = fs::read(&auth_path).unwrap();
    v1_bytes[8..12].copy_from_slice(&AUTH_FILE_VERSION_V1.to_le_bytes());
    let v1_path = dir.path().join("downgraded.auth");
    fs::write(&v1_path, &v1_bytes).unwrap();
    let opened_v1 = AccountStore::open_existing(&v1_path).unwrap();
    assert_eq!(opened_v1.format_version(), AUTH_FILE_VERSION_V1);

    // 8. Processlist sanitization redacts password while preserving REQUIRE ISSUER / SUBJECT.
    let sql = "CREATE USER 'tls'@'%' IDENTIFIED BY 'SuperSecret99!' REQUIRE ISSUER '/C=US/CN=CA' AND SUBJECT '/C=US/CN=c1'";
    let sanitized = sanitize_sql_for_processlist(sql);
    assert!(!sanitized.contains("SuperSecret99!"));
    assert!(sanitized.contains("REQUIRE ISSUER '/C=US/CN=CA' AND SUBJECT '/C=US/CN=c1'"));
}

#[test]
fn x509_der_parser_handles_real_certs_and_fails_closed_on_malformed() {
    let c1 = parse_x509_cert_dn_info(&load_first_cert_der(TEST_CLIENT1_CERT_PEM)).unwrap();
    assert_eq!(c1.issuer, EXPECTED_ISSUER);
    assert_eq!(c1.subject, CLIENT1_SUBJECT);

    let raw = load_first_cert_der(TEST_CLIENT1_CERT_PEM);
    assert!(parse_x509_cert_dn_info(&[]).is_none());
    assert!(parse_x509_cert_dn_info(&raw[..raw.len() / 2]).is_none());
    let mut trailing = raw.clone();
    trailing.push(0x00);
    assert!(parse_x509_cert_dn_info(&trailing).is_none());
    let mut bad_tag = raw.clone();
    bad_tag[0] = 0x31;
    assert!(parse_x509_cert_dn_info(&bad_tag).is_none());
    // Indefinite BER length must be rejected.
    assert!(parse_x509_cert_dn_info(&[0x30, 0x80, 0x00, 0x00]).is_none());
}

#[test]
fn non_loopback_guardrails_fail_before_side_effects_and_wildcard_shutdown_works() {
    let dir = TempDirGuard::new("guardrails");
    let data = dir.path().join("data");

    // 1. Non-loopback bind without TLS and without override fails BEFORE creating data_dir / rustsql.auth.
    let err = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_data_dir(&data)
            .with_bind_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    )
    .err()
    .expect("non-loopback bind without TLS must fail");
    assert!(err.to_string().contains("non-loopback"));
    assert!(!data.exists());

    // 2. Non-loopback replication bind without TLS fails cleanly.
    let err_r = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_data_dir(&data)
            .with_replication_port(0)
            .with_replication_bind_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    )
    .err()
    .expect("non-loopback replication bind without TLS must fail");
    assert!(err_r.to_string().contains("replication-bind-address"));
    assert!(!data.exists());

    // 3. --tls-ca without cert/key and --tls-require-client-cert without --tls-ca fail cleanly.
    let (ca, srv_crt, srv_key, c1_crt, c1_key, _, _) = write_test_pki(dir.path());
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "root", "pw", "appdb")
                .with_data_dir(&data)
                .with_tls_ca(&ca)
        )
        .is_err()
    );
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "root", "pw", "appdb")
                .with_data_dir(&data)
                .with_tls_files(&srv_crt, &srv_key)
                .with_tls_require_client_cert(true)
        )
        .is_err()
    );
    // --replica-tls-cert/--replica-tls-key without --replica-tls-ca fails cleanly before side effects.
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "root", "pw", "appdb")
                .with_data_dir(&data)
                .with_replica_of("127.0.0.1:9999", "r", "pw")
                .with_replica_tls_client_cert(&c1_crt, &c1_key)
        )
        .is_err()
    );
    assert!(!data.exists());
    // --replica-tls-cert without --replica-tls-key fails cleanly.
    let mut bad_pair = ServerConfig::new(0, "root", "pw", "appdb")
        .with_data_dir(&data)
        .with_replica_of("127.0.0.1:9999", "r", "pw")
        .with_replica_tls_ca(&ca);
    bad_pair.replica_tls_cert = Some(c1_crt);
    let _ = c1_key;
    assert!(LoopbackServer::bind(bad_pair).is_err());
    assert!(!data.exists());

    let missing_cert = dir.path().join("missing.pem");
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "root", "pw", "appdb")
                .with_data_dir(&data)
                .with_tls_files(&missing_cert, &srv_key)
        )
        .is_err()
    );
    assert!(!data.exists());

    // 4. Plaintext 0.0.0.0 succeeds with allow_insecure_non_loopback and shuts down promptly on Windows!
    let mut srv = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_bind_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            .with_allow_insecure_non_loopback(true),
    )
    .expect("0.0.0.0 with allow_insecure_non_loopback");
    assert_eq!(srv.local_addr().ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let t0 = Instant::now();
    srv.shutdown();
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "0.0.0.0 shutdown hung on Windows!"
    );

    // 5. CLI binary emits bound IP in ready JSON.
    let bin = env!("CARGO_BIN_EXE_rustsql");
    let mut child = Command::new(bin)
        .args([
            "serve",
            "--port",
            "0",
            "--bind-address",
            "0.0.0.0",
            "--allow-insecure-non-loopback",
            "--user",
            "root",
            "--database",
            "appdb",
        ])
        .env("RUSTSQL_PASSWORD", "cli-pw")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustsql serve");
    let stdout = child.stdout.take().unwrap();
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        line.contains("\"host\":\"0.0.0.0\""),
        "expected bound host in ready JSON: {line}"
    );
}

#[test]
fn wildcard_sql_listener_requires_tls_by_default() {
    let dir = TempDirGuard::new("wildcard_tls");
    let (_, cert, key, _, _, _, _) = write_test_pki(dir.path());
    let mut server = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_bind_address(Ipv4Addr::UNSPECIFIED.into())
            .with_tls_files(cert, key),
    )
    .unwrap();
    let port = server.port();
    let err = WireClient::connect(port, "root", "pw", "appdb", None, false)
        .err()
        .expect("plaintext should be rejected");
    assert!(err.to_string().contains("3159"), "{err}");
    let tls = make_client_tls_cfg(TEST_CA_CERT_PEM, None);
    let mut client = WireClient::connect(port, "root", "pw", "appdb", Some(tls), false).unwrap();
    client.query_rows("SELECT 1");
    client.quit();
    server.shutdown();
}

#[test]
fn sql_mtls_require_ssl_x509_issuer_subject_coexist_and_strict_mode() {
    let dir = TempDirGuard::new("sql_mtls");
    let (ca, srv_crt, srv_key, _, _, _, _) = write_test_pki(dir.path());

    // 1. Optional client cert mode (`tls_require_client_cert = false`): NONE, SSL, X509 coexist.
    let mut srv = LoopbackServer::bind(
        ServerConfig::new(0, "root", "rootpw", "appdb")
            .with_tls_files(&srv_crt, &srv_key)
            .with_tls_ca(&ca)
            .with_tls_require_client_cert(false),
    )
    .unwrap();
    let port = srv.port();

    let mut admin = WireClient::connect(port, "root", "rootpw", "appdb", None, false).unwrap();
    admin.exec_ok("CREATE USER 'u_none'@'127.0.0.1' IDENTIFIED BY 'pw1' REQUIRE NONE");
    admin.exec_ok("CREATE USER 'u_ssl'@'127.0.0.1' IDENTIFIED BY 'pw2' REQUIRE SSL");
    admin.exec_ok("CREATE USER 'u_x509'@'127.0.0.1' IDENTIFIED BY 'pw3' REQUIRE X509");
    admin.exec_ok(&format!(
        "CREATE USER 'u_dn'@'127.0.0.1' IDENTIFIED BY 'pw4' REQUIRE ISSUER '{EXPECTED_ISSUER}' AND SUBJECT '{CLIENT1_SUBJECT}'"
    ));
    admin.quit();

    let tls_no_cert = make_client_tls_cfg(TEST_CA_CERT_PEM, None);
    let tls_c1 = make_client_tls_cfg(
        TEST_CA_CERT_PEM,
        Some((TEST_CLIENT1_CERT_PEM, TEST_CLIENT1_KEY_PEM)),
    );
    let tls_c2 = make_client_tls_cfg(
        TEST_CA_CERT_PEM,
        Some((TEST_CLIENT2_CERT_PEM, TEST_CLIENT2_KEY_PEM)),
    );
    let tls_rogue = make_client_tls_cfg(
        TEST_CA_CERT_PEM,
        Some((TEST_ROGUE_CLIENT_CERT_PEM, TEST_ROGUE_CLIENT_KEY_PEM)),
    );
    let tls_untrusted_srv = make_client_tls_cfg(TEST_ROGUE_CA_CERT_PEM, None);

    // REQUIRE NONE works over plaintext; untrusted server CA fails handshake.
    WireClient::connect(port, "u_none", "pw1", "information_schema", None, false)
        .unwrap()
        .quit();
    assert!(
        WireClient::connect(
            port,
            "u_none",
            "pw1",
            "information_schema",
            Some(tls_untrusted_srv),
            false
        )
        .is_err()
    );
    // REQUIRE SSL rejects plaintext, allows TLS without client cert.
    assert!(WireClient::connect(port, "u_ssl", "pw2", "information_schema", None, false).is_err());
    WireClient::connect(
        port,
        "u_ssl",
        "pw2",
        "information_schema",
        Some(tls_no_cert.clone()),
        false,
    )
    .unwrap()
    .quit();
    // REQUIRE X509 rejects TLS without client cert, allows valid client cert.
    assert!(
        WireClient::connect(
            port,
            "u_x509",
            "pw3",
            "information_schema",
            Some(tls_no_cert.clone()),
            false
        )
        .is_err()
    );
    WireClient::connect(
        port,
        "u_x509",
        "pw3",
        "information_schema",
        Some(tls_c1.clone()),
        false,
    )
    .unwrap()
    .quit();
    // REQUIRE ISSUER AND SUBJECT allows client1, rejects client2, rejects rogue CA (even with same CN!).
    let mut dn_client = WireClient::connect(
        port,
        "u_dn",
        "pw4",
        "information_schema",
        Some(tls_c1.clone()),
        false,
    )
    .unwrap();
    assert_eq!(
        dn_client.query_rows("SELECT 1"),
        vec![vec![Some("1".to_owned())]]
    );
    dn_client.quit();
    assert!(
        WireClient::connect(
            port,
            "u_dn",
            "pw4",
            "information_schema",
            Some(tls_c2),
            false
        )
        .is_err()
    );
    assert!(
        WireClient::connect(
            port,
            "u_dn",
            "pw4",
            "information_schema",
            Some(tls_rogue),
            false
        )
        .is_err()
    );
    srv.shutdown();

    // 2. Strict mode (`tls_require_client_cert = true`) rejects BOTH plaintext clients (3159)
    //    and TLS clients without a cert.
    let mut strict_srv = LoopbackServer::bind(
        ServerConfig::new(0, "root", "rootpw", "appdb")
            .with_tls_files(&srv_crt, &srv_key)
            .with_tls_ca(&ca)
            .with_tls_require_client_cert(true),
    )
    .unwrap();
    let sp = strict_srv.port();
    let plain_err = WireClient::connect(sp, "root", "rootpw", "appdb", None, false)
        .err()
        .expect("plaintext client must be rejected when tls_require_client_cert is ON");
    assert!(
        plain_err.starts_with("ERR 3159:"),
        "expected ERR 3159, got: {plain_err}"
    );
    assert!(WireClient::connect(sp, "root", "rootpw", "appdb", Some(tls_no_cert), false).is_err());
    WireClient::connect(sp, "root", "rootpw", "appdb", Some(tls_c1), false)
        .unwrap()
        .quit();
    strict_srv.shutdown();
}

#[test]
fn replication_privileges_mtls_and_live_require_tightening() {
    let dir = TempDirGuard::new("repl_mtls");
    let prim_dir = dir.path().join("prim");
    let (ca, srv_crt, srv_key, c1_crt, c1_key, c2_crt, c2_key) = write_test_pki(dir.path());

    let mut srv = LoopbackServer::bind(
        ServerConfig::new(0, "root", "rootpw", "appdb")
            .with_data_dir(&prim_dir)
            .with_tls_files(&srv_crt, &srv_key)
            .with_tls_ca(&ca)
            .with_replication_port(0),
    )
    .unwrap();
    let sql_port = srv.port();
    let repl_port = srv.replication_port().unwrap();
    let tls_c1 = make_client_tls_cfg(
        TEST_CA_CERT_PEM,
        Some((TEST_CLIENT1_CERT_PEM, TEST_CLIENT1_KEY_PEM)),
    );
    let tls_c2 = make_client_tls_cfg(
        TEST_CA_CERT_PEM,
        Some((TEST_CLIENT2_CERT_PEM, TEST_CLIENT2_KEY_PEM)),
    );

    let mut admin = WireClient::connect(
        sql_port,
        "root",
        "rootpw",
        "appdb",
        Some(tls_c1.clone()),
        false,
    )
    .unwrap();
    admin.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    admin.exec_ok("CREATE TABLE r_items (id INT PRIMARY KEY, v VARCHAR(32))");
    admin.exec_ok("INSERT INTO r_items VALUES (1, 'seed')");

    // Object-level rejection (1221) and GRANT ALL masking on db.*.
    admin.exec_ok("CREATE USER 'obj'@'127.0.0.1' IDENTIFIED BY 'objpw'");
    admin.expect_err(
        "GRANT REPLICATION SLAVE ON appdb.* TO 'obj'@'127.0.0.1'",
        1221,
    );
    admin.expect_err(
        "GRANT REPLICATION CLIENT ON appdb.* TO 'obj'@'127.0.0.1'",
        1221,
    );
    admin.expect_err("GRANT SUPER ON appdb.* TO 'obj'@'127.0.0.1'", 1221);
    admin.exec_ok("GRANT ALL PRIVILEGES ON appdb.* TO 'obj'@'127.0.0.1'");
    let obj_grants = admin.query_rows("SHOW GRANTS FOR 'obj'@'127.0.0.1'");
    assert!(
        obj_grants
            .iter()
            .any(|r| r[0].as_deref()
                == Some("GRANT ALL PRIVILEGES ON `appdb`.* TO `obj`@`127.0.0.1`")),
        "unexpected obj grants: {obj_grants:?}"
    );
    assert!(!srv.accounts().has_privilege(
        "obj",
        "127.0.0.1",
        None,
        None,
        Privilege::REPLICATION_SLAVE
    ));

    // REPLICATION CLIENT user can run SHOW REPLICA STATUS & SHOW REPLICAS, NOT START/STOP/PROMOTE.
    admin.exec_ok("CREATE USER 'mon'@'127.0.0.1' IDENTIFIED BY 'monpw'");
    admin.exec_ok("GRANT REPLICATION CLIENT ON *.* TO 'mon'@'127.0.0.1'");
    let mut mon = WireClient::connect(
        sql_port,
        "mon",
        "monpw",
        "information_schema",
        Some(tls_c1.clone()),
        false,
    )
    .unwrap();
    let _ = mon.query_rows("SHOW REPLICA STATUS");
    let _ = mon.query_rows("SHOW REPLICAS");
    mon.expect_err("START REPLICA", 1227);
    mon.expect_err("STOP REPLICA", 1227);
    mon.expect_err("PROMOTE REPLICA", 1227);
    mon.quit();

    // Consecutive `AND AND` in REQUIRE clause must be rejected.
    admin.expect_err(
        &format!(
            "CREATE USER 'badand'@'127.0.0.1' IDENTIFIED BY 'pw' REQUIRE ISSUER '{EXPECTED_ISSUER}' AND AND SUBJECT '{CLIENT1_SUBJECT}'"
        ),
        1064,
    );

    // Dedicated REPLICATION SLAVE + REQUIRE X509 user (NO SUPER, NO REPLICATION CLIENT!).
    admin.exec_ok(&format!(
        "CREATE USER 'repl'@'127.0.0.1' IDENTIFIED BY 'replpw' REQUIRE ISSUER '{EXPECTED_ISSUER}' AND SUBJECT '{CLIENT1_SUBJECT}'"
    ));
    admin.exec_ok("GRANT REPLICATION SLAVE ON *.* TO 'repl'@'127.0.0.1'");
    let mut slave_only = WireClient::connect(
        sql_port,
        "repl",
        "replpw",
        "information_schema",
        Some(tls_c1.clone()),
        false,
    )
    .unwrap();
    slave_only.expect_err("SHOW REPLICA STATUS", 1227);
    slave_only.expect_err("SHOW REPLICAS", 1227);
    slave_only.quit();

    // Read primary timeline ID for raw replication auth checks.
    let tid_hex = admin.query_rows("SHOW REPLICA STATUS")[0][4]
        .clone()
        .unwrap();
    let tid = rustsql::storage::parse_timeline_id_hex(&tid_hex).unwrap();

    // Helper performing raw replication handshake over mTLS.
    let try_repl_auth =
        |user: &str, pw: &str, tls_cfg: Arc<ClientConfig>| -> Result<ClientStream, (u8, String)> {
            let tcp =
                TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), repl_port))
                    .unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let conn = ClientConnection::new(
                tls_cfg,
                ServerName::try_from("localhost".to_owned()).unwrap(),
            )
            .unwrap();
            let mut s = ClientStream::Tls(Box::new(StreamOwned::new(conn, tcp)));
            let read_frame = |s: &mut ClientStream| -> (u8, Vec<u8>) {
                let mut hdr = [0u8; 5];
                s.read_exact(&mut hdr).unwrap();
                let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let mut body = vec![0u8; len];
                s.read_exact(&mut body).unwrap();
                (hdr[0], body)
            };
            let (k, hello) = read_frame(&mut s);
            assert_eq!(k, 1, "expected ServerHello");
            let mut nonce = [0u8; 20];
            nonce.copy_from_slice(&hello[10..30]);
            let scramble = compute_caching_sha2_scramble(pw, &nonce);
            let mut auth = Vec::new();
            auth.extend_from_slice(&REPL_MAGIC);
            auth.extend_from_slice(&REPL_PROTO_VERSION.to_le_bytes());
            auth.extend_from_slice(&(user.len() as u16).to_le_bytes());
            auth.extend_from_slice(user.as_bytes());
            auth.extend_from_slice(&scramble);
            let rid = format!(
                "r-{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            auth.extend_from_slice(&(rid.len() as u16).to_le_bytes());
            auth.extend_from_slice(rid.as_bytes());
            auth.extend_from_slice(&tid);
            auth.extend_from_slice(&1u64.to_le_bytes());
            auth.extend_from_slice(&0u64.to_le_bytes());
            s.write_all(&[2]).unwrap();
            s.write_all(&(auth.len() as u32).to_le_bytes()).unwrap();
            s.write_all(&auth).unwrap();
            s.flush().unwrap();
            let (rk, body) = read_frame(&mut s);
            if rk == 3 {
                Ok(s)
            } else {
                assert_eq!(rk, 4, "expected FRAME_ERROR (4), got {rk}");
                let code = body[0];
                let msg = String::from_utf8_lossy(&body[3..]).into_owned();
                Err((code, msg))
            }
        };

    // Wrong cert (client2) -> Forbidden; non-repl user -> Forbidden; right cert (client1) -> AuthOk!
    assert_eq!(
        try_repl_auth("repl", "replpw", tls_c2.clone())
            .err()
            .unwrap()
            .0,
        ReplErrorCode::Forbidden as u8
    );
    assert_eq!(
        try_repl_auth("mon", "monpw", tls_c1.clone())
            .err()
            .unwrap()
            .0,
        ReplErrorCode::Forbidden as u8
    );
    let mut active_stream =
        try_repl_auth("repl", "replpw", tls_c1.clone()).expect("mTLS repl auth");

    // Live ALTER USER tightening REQUIRE SUBJECT to client2 MUST disconnect the active client1 stream!
    admin.exec_ok(&format!(
        "ALTER USER 'repl'@'127.0.0.1' REQUIRE SUBJECT '{CLIENT2_SUBJECT}'"
    ));
    admin.exec_ok("INSERT INTO r_items VALUES (2, 'trigger-check')");

    let wait_stream_terminated = |stream: &mut ClientStream, label: &str| {
        if let ClientStream::Tls(ts) = stream {
            let _ = ts.sock.set_read_timeout(Some(Duration::from_millis(250)));
        }
        let mut saw_termination = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let mut hdr = [0u8; 5];
            match stream.read_exact(&mut hdr) {
                Ok(()) => {
                    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut body = vec![0u8; len];
                    stream.read_exact(&mut body).unwrap();
                    if hdr[0] == 4 {
                        assert_eq!(
                            body.first().copied(),
                            Some(ReplErrorCode::Forbidden as u8),
                            "{label}"
                        );
                        saw_termination = true;
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::BrokenPipe
                    ) =>
                {
                    saw_termination = true;
                    break;
                }
                Err(e) => panic!("{label}: unexpected stream error: {e}"),
            }
        }
        assert!(
            saw_termination,
            "{label}: timed out waiting for disconnect/FRAME_ERROR"
        );
    };

    wait_stream_terminated(
        &mut active_stream,
        "live ALTER USER REQUIRE tightening must terminate replication stream",
    );

    // Now client2 connects, then mid-stream REVOKE REPLICATION SLAVE disconnects it!
    let mut stream2 =
        try_repl_auth("repl", "replpw", tls_c2.clone()).expect("client2 after ALTER USER");
    admin.exec_ok("REVOKE REPLICATION SLAVE ON *.* FROM 'repl'@'127.0.0.1'");
    admin.exec_ok("INSERT INTO r_items VALUES (3, 'after-revoke')");
    wait_stream_terminated(
        &mut stream2,
        "mid-stream REVOKE REPLICATION SLAVE must terminate stream",
    );

    // Adding a more-specific denying account for the peer IP kicks a stream matched on a CIDR account!
    admin.exec_ok("DROP USER 'repl'@'127.0.0.1'");
    admin.exec_ok("CREATE USER 'repl'@'127.0.0.0/8' IDENTIFIED BY 'replpw'");
    admin.exec_ok("GRANT REPLICATION SLAVE ON *.* TO 'repl'@'127.0.0.0/8'");
    let mut stream3 = try_repl_auth("repl", "replpw", tls_c2).expect("CIDR repl stream");
    admin.exec_ok("CREATE USER 'repl'@'127.0.0.1' IDENTIFIED BY 'otherpw'");
    admin.exec_ok("INSERT INTO r_items VALUES (4, 'after-shadow')");
    wait_stream_terminated(
        &mut stream3,
        "more-specific denying account must kick active CIDR replication stream",
    );

    admin.quit();
    // Keep unused warning away for cert/key paths we passed to ReplicaConfig sanity check.
    let _rcfg = ReplicaConfig::new("127.0.0.1:1", "repl", "replpw")
        .with_tls_ca(&ca)
        .with_tls_client_cert(&c1_crt, &c1_key);
    let _ = (&c2_crt, &c2_key, std::any::type_name::<ReplicationServer>());
    srv.shutdown();
}

#[test]
fn cross_session_lock_tables_all_entry_points_and_cleanup() {
    let dir = TempDirGuard::new("table_locks");
    let mut srv = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_data_dir(dir.path())
            .with_local_infile(true),
    )
    .unwrap();
    let port = srv.port();

    let mut a = WireClient::connect(port, "root", "pw", "appdb", None, true).unwrap();
    let mut b = WireClient::connect(port, "root", "pw", "appdb", None, true).unwrap();
    a.exec_ok("CREATE TABLE t1 (id INT PRIMARY KEY, v VARCHAR(32))");
    a.exec_ok("CREATE TABLE t2 (id INT PRIMARY KEY, v VARCHAR(32))");
    a.exec_ok("INSERT INTO t1 VALUES (1, 'one')");
    a.exec_ok("INSERT INTO t2 VALUES (1, 'two')");
    a.exec_ok("CREATE VIEW v1 AS SELECT id, v FROM t1");
    b.exec_ok("SET SESSION innodb_lock_wait_timeout = 1");
    b.exec_ok("SET SESSION lock_wait_timeout = 1");

    // 1. Same-owner reentrancy: READ lock rejects write (1099), unlocked table returns 1100,
    //    while virtual schemas, SET, SHOW WARNINGS/VARIABLES/STATUS/PROCESSLIST/GRANTS remain allowed.
    a.exec_ok("LOCK TABLES t1 READ");
    a.expect_err("INSERT INTO t1 VALUES (2, 'no')", 1099);
    a.expect_err("UPDATE t1 SET v = 'no' WHERE id = 1", 1099);
    a.expect_err("DELETE FROM t1 WHERE id = 1", 1099);
    a.expect_err("ALTER TABLE t1 ADD COLUMN extra INT", 1099);
    a.expect_err("SELECT * FROM t2", 1100);
    a.expect_err("SELECT * FROM v1", 1100); // unlocked view over locked base table!
    let _ = a.query_rows("SELECT * FROM t1");
    let _ = a.query_rows("SELECT TABLE_NAME FROM information_schema.tables");
    a.exec_ok("SET @n2_var = 1");
    let _ = a.query_rows("SHOW WARNINGS");
    let _ = a.query_rows("SHOW VARIABLES LIKE 'autocommit'");
    let _ = a.query_rows("SHOW STATUS LIKE 'Threads_connected'");
    let _ = a.query_rows("SHOW PROCESSLIST");
    let _ = a.query_rows("SHOW GRANTS");

    // 2. While A holds READ lock, B can SELECT and LOCK TABLES READ, but writes & DDL time out (1205).
    assert_eq!(
        b.query_rows("SELECT v FROM t1 WHERE id = 1"),
        vec![vec![Some("one".to_owned())]]
    );
    b.exec_ok("LOCK TABLES t1 READ");
    b.exec_ok("UNLOCK TABLES");
    b.expect_err("INSERT INTO t1 VALUES (9, 'blocked')", 1205);
    b.expect_err("ALTER TABLE t1 ADD COLUMN x INT", 1205);
    b.expect_err("LOCK TABLES t1 WRITE", 1205);

    // 3. COMMIT/ROLLBACK do NOT release explicit LOCK TABLES.
    a.exec_ok("COMMIT");
    a.exec_ok("ROLLBACK");
    a.expect_err("SELECT * FROM t2", 1100);
    a.exec_ok("UNLOCK TABLES");

    // 4. WRITE lock blocks ALL 4 entry points from B:
    //    (1) regular execute_statement (SELECT, DML, DDL)
    //    (2) wire-text fast path (`SELECT id, v FROM t1 WHERE id = 1`)
    //    (3) cached prepared-statement plan-cache fast path
    //    (4) LOAD DATA LOCAL INFILE (`prepare_load_data_local` rejected BEFORE 0xFB!)
    let stmt_id = b.prepare("SELECT id, v FROM t1 WHERE id = 1");
    assert!(matches!(
        b.exec_prepared_no_params(stmt_id),
        WireReply::Rows(_)
    )); // warm plan cache
    a.exec_ok("LOCK TABLES t1 WRITE");
    b.expect_err("SELECT id, v FROM t1 WHERE id = 1", 1205);
    match b.exec_prepared_no_params(stmt_id) {
        WireReply::Err { errno, .. } => assert_eq!(errno, 1205),
        _ => panic!("cached prepared SELECT bypassed LOCK TABLES WRITE!"),
    }
    b.expect_err("INSERT INTO t1 VALUES (2, 'blocked')", 1205);
    b.expect_err("DROP TABLE t1", 1205);
    // LOAD DATA LOCAL INFILE must fail with 1205 (and NOT emit 0xFB)!
    b.expect_err("LOAD DATA LOCAL INFILE 'x.csv' INTO TABLE t1", 1205);
    a.exec_ok("UNLOCK TABLES");

    // 5. Multi-table canonical ordering (deadlock-free) + READ->WRITE dedup + view expansion.
    a.exec_ok("LOCK TABLES v1 READ");
    let _ = a.query_rows("SELECT id FROM v1");
    a.expect_err("INSERT INTO t1 VALUES (5, 'no')", 1099);
    b.expect_err("INSERT INTO t1 VALUES (5, 'blocked')", 1205);
    a.exec_ok("UNLOCK TABLES");

    let cat = srv.catalog().clone();
    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let c1 = cat.clone();
    let h1 = thread::spawn(move || {
        let mut s = Session::with_shared_catalog(
            SessionConfig {
                database: Some("appdb".to_owned()),
                lock_wait_timeout_ms: 3000,
                ..SessionConfig::default()
            },
            c1,
        );
        b1.wait();
        for _ in 0..10 {
            s.execute_one("LOCK TABLES t2 WRITE, t1 READ").unwrap();
            s.execute_one("UNLOCK TABLES").unwrap();
        }
    });
    let b2 = Arc::clone(&barrier);
    let c2 = cat.clone();
    let h2 = thread::spawn(move || {
        let mut s = Session::with_shared_catalog(
            SessionConfig {
                database: Some("appdb".to_owned()),
                lock_wait_timeout_ms: 3000,
                ..SessionConfig::default()
            },
            c2,
        );
        b2.wait();
        for _ in 0..10 {
            s.execute_one("LOCK TABLES t1 WRITE, t2 READ").unwrap();
            s.execute_one("UNLOCK TABLES").unwrap();
        }
    });
    h1.join().unwrap();
    h2.join().unwrap();

    // 6. BEGIN, COM_RESET_CONNECTION, and disconnect (Drop) release explicit locks.
    a.exec_ok("LOCK TABLES t1 WRITE");
    a.exec_ok("BEGIN");
    assert_eq!(
        b.query_rows("SELECT id FROM t1 WHERE id = 1"),
        vec![vec![Some("1".to_owned())]]
    );
    a.exec_ok("ROLLBACK");

    a.exec_ok("LOCK TABLES t1 WRITE");
    a.reset_connection();
    assert_eq!(
        b.query_rows("SELECT id FROM t1 WHERE id = 1"),
        vec![vec![Some("1".to_owned())]]
    );

    a.exec_ok("LOCK TABLES t1 WRITE");
    a.quit();
    let mut c = WireClient::connect(port, "root", "pw", "appdb", None, false).unwrap();
    c.exec_ok("SET SESSION innodb_lock_wait_timeout = 5");
    assert_eq!(
        c.query_rows("SELECT id FROM t1 WHERE id = 1"),
        vec![vec![Some("1".to_owned())]]
    );

    // 7. Cancel flag aborts waiting LOCK TABLES with 1317 (and rolls back partial locks).
    let cancel_flag = Arc::new(AtomicBool::new(false));
    c.exec_ok("LOCK TABLES t2 WRITE");
    let flag_setter = Arc::clone(&cancel_flag);
    let mgr_for_wait = Arc::clone(cat.table_lock_mgr());
    let canceller = thread::spawn(move || {
        let wait_deadline = Instant::now() + HANG;
        while mgr_for_wait.active_waiters() == 0 && Instant::now() < wait_deadline {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(mgr_for_wait.active_waiters() >= 1, "waiter never queued");
        flag_setter.store(true, Ordering::Release);
    });
    let mut waiter = Session::with_shared_catalog(
        SessionConfig {
            database: Some("appdb".to_owned()),
            lock_wait_timeout_ms: 5000,
            ..SessionConfig::default()
        },
        cat.clone(),
    )
    .with_cancel_flag(cancel_flag);
    let err = waiter
        .execute_one("LOCK TABLES t1 WRITE, t2 WRITE")
        .unwrap_err();
    assert_eq!(err.errno, 1317);
    canceller.join().unwrap();
    // t1 must have been rolled back when t2 acquisition was cancelled!
    b.exec_ok("INSERT INTO t1 VALUES (42, 'not-held')");
    c.exec_ok("UNLOCK TABLES");

    // 8. Stage 6 concurrent row-level DML compatibility: StmtRead + StmtWrite don't block each other.
    let mut s_read = Session::with_shared_catalog(
        SessionConfig {
            database: Some("appdb".to_owned()),
            ..SessionConfig::default()
        },
        cat.clone(),
    );
    let mut s_write = Session::with_shared_catalog(
        SessionConfig {
            database: Some("appdb".to_owned()),
            ..SessionConfig::default()
        },
        cat,
    );
    assert!(matches!(
        s_read.execute_one("SELECT * FROM t1").unwrap(),
        QueryOutput::Rows { .. }
    ));
    assert!(matches!(
        s_write
            .execute_one("INSERT INTO t1 VALUES (99, 'ok')")
            .unwrap(),
        QueryOutput::Exec { .. }
    ));
    let _ = Value::Null;
    b.quit();
    c.quit();
    srv.shutdown();
}

#[test]
fn round1_audit_lock_tables_privs_readonly_fk_views_and_ddl_deadlocks() {
    let dir = TempDirGuard::new("n2_r1_locks");
    let mut srv = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_data_dir(dir.path())
            .with_local_infile(true),
    )
    .unwrap();
    let port = srv.port();
    let mut a = WireClient::connect(port, "root", "pw", "appdb", None, true).unwrap();
    let mut b = WireClient::connect(port, "root", "pw", "appdb", None, true).unwrap();
    let mut c = WireClient::connect(port, "root", "pw", "appdb", None, true).unwrap();

    a.exec_ok("CREATE TABLE t1 (id INT PRIMARY KEY, v VARCHAR(32))");
    a.exec_ok("CREATE TABLE t2 (id INT PRIMARY KEY, v VARCHAR(32))");
    a.exec_ok("CREATE TABLE parent (id INT PRIMARY KEY)");
    a.exec_ok(
        "CREATE TABLE child (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES parent(id) ON DELETE CASCADE)",
    );
    a.exec_ok("CREATE VIEW v1 AS SELECT id, v FROM t1");
    a.exec_ok("INSERT INTO t1 VALUES (1, 'one')");
    a.exec_ok("INSERT INTO t2 VALUES (1, 'two')");
    a.exec_ok("INSERT INTO parent VALUES (1)");
    a.exec_ok("INSERT INTO child VALUES (10, 1)");
    b.exec_ok("SET SESSION innodb_lock_wait_timeout = 1");
    b.exec_ok("SET SESSION lock_wait_timeout = 1");
    c.exec_ok("SET SESSION innodb_lock_wait_timeout = 1");
    c.exec_ok("SET SESSION lock_wait_timeout = 1");

    // 1. As in MySQL, LOCK TABLES needs LOCK TABLES on the database (1044) and SELECT on what the
    // statement names (1142). A view's tables are locked with the rights of its definer, or of the
    // caller if it is `SQL SECURITY INVOKER` (1356).
    a.exec_ok("CREATE SQL SECURITY INVOKER VIEW v1i AS SELECT id, v FROM t1");
    a.exec_ok("CREATE USER 'vuser'@'127.0.0.1' IDENTIFIED BY 'vpw'");
    a.exec_ok("GRANT SELECT, UPDATE ON appdb.v1 TO 'vuser'@'127.0.0.1'");
    a.exec_ok("GRANT SELECT, UPDATE ON appdb.v1i TO 'vuser'@'127.0.0.1'");
    let mut vu = WireClient::connect(port, "vuser", "vpw", "appdb", None, false).unwrap();
    vu.expect_err("LOCK TABLES v1 READ", 1044);
    vu.expect_err("LOCK TABLES v1 WRITE", 1044);
    a.exec_ok("GRANT LOCK TABLES ON appdb.* TO 'vuser'@'127.0.0.1'");
    vu.exec_ok("LOCK TABLES v1 READ");
    vu.exec_ok("UNLOCK TABLES");
    vu.exec_ok("LOCK TABLES v1 WRITE");
    vu.exec_ok("UNLOCK TABLES");
    vu.expect_err("LOCK TABLES t1 READ", 1142);
    vu.expect_err("LOCK TABLES v1i READ", 1356);
    vu.expect_err("LOCK TABLES v1i WRITE", 1356);
    a.exec_ok("GRANT SELECT ON appdb.t1 TO 'vuser'@'127.0.0.1'");
    vu.exec_ok("LOCK TABLES v1i READ");
    vu.exec_ok("UNLOCK TABLES");
    vu.quit();

    // 2. read_only / super_read_only blocks LOCK TABLES ... WRITE (1290), allows READ.
    a.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    a.exec_ok("CREATE USER 'ro_u'@'127.0.0.1' IDENTIFIED BY 'ropw'");
    a.exec_ok("GRANT SELECT, UPDATE, LOCK TABLES ON appdb.* TO 'ro_u'@'127.0.0.1'");
    a.exec_ok("SET GLOBAL read_only = ON");
    let mut ro_u = WireClient::connect(port, "ro_u", "ropw", "appdb", None, false).unwrap();
    ro_u.exec_ok("LOCK TABLES t1 READ");
    ro_u.exec_ok("UNLOCK TABLES");
    ro_u.expect_err("LOCK TABLES t1 WRITE", 1290);
    ro_u.quit();
    a.exec_ok("SET GLOBAL super_read_only = ON");
    a.exec_ok("LOCK TABLES t1 READ");
    a.exec_ok("UNLOCK TABLES");
    a.expect_err("LOCK TABLES t1 WRITE", 1290);
    a.exec_ok("SET GLOBAL super_read_only = OFF");
    a.exec_ok("SET GLOBAL read_only = OFF");

    // 3. autocommit = 0 + LOCK TABLES WRITE + INSERT + UNLOCK TABLES + ROLLBACK commits on UNLOCK.
    a.exec_ok("SET autocommit = 0");
    a.exec_ok("LOCK TABLES t1 WRITE");
    a.exec_ok("INSERT INTO t1 VALUES (2, 'committed')");
    a.exec_ok("UNLOCK TABLES");
    a.exec_ok("ROLLBACK");
    a.exec_ok("SET autocommit = 1");
    assert_eq!(
        b.query_rows("SELECT v FROM t1 WHERE id = 2"),
        vec![vec![Some("committed".to_owned())]]
    );

    // 4. SELECT * FROM v1 FOR UPDATE is blocked by LOCK TABLES t1 READ (1205).
    a.exec_ok("LOCK TABLES t1 READ");
    b.expect_err("SELECT * FROM v1 FOR UPDATE", 1205);
    a.exec_ok("UNLOCK TABLES");

    // 5. A name can be locked only once (1066), but a view READ and its table WRITE lock t1 for
    // writing (blocks reader b with 1205).
    a.expect_err("LOCK TABLES v1 READ, v1 WRITE", 1066);
    a.exec_ok("LOCK TABLES v1 READ, t1 WRITE");
    a.exec_ok("INSERT INTO t1 VALUES (3, 'via-upgrade')");
    b.expect_err("SELECT * FROM t1", 1205);
    a.exec_ok("UNLOCK TABLES");

    // 6. Foreign-key ON DELETE CASCADE blocked by LOCK TABLES child WRITE (1205).
    a.exec_ok("LOCK TABLES child WRITE");
    b.expect_err("DELETE FROM parent WHERE id = 1", 1205);
    a.exec_ok("UNLOCK TABLES");

    // 7. LOAD DATA LOCAL INFILE lock check runs BEFORE validation: READ -> 1099, unlocked -> 1100.
    a.exec_ok("LOCK TABLES t1 READ");
    a.expect_err(
        "LOAD DATA LOCAL INFILE 'x.csv' INTO TABLE t1 (no_such_col)",
        1099,
    );
    a.expect_err("LOAD DATA LOCAL INFILE 'x.csv' INTO TABLE t2", 1100);
    a.exec_ok("UNLOCK TABLES");

    // 8. DDL against open BEGIN; SELECT * FROM unrelated times out cleanly with 1205 (no hang).
    a.exec_ok("BEGIN");
    let _ = a.query_rows("SELECT * FROM t1");
    // As in MySQL, only DDL on a table the transaction has used waits for it.
    b.exec_ok("CREATE TABLE t3 (id INT PRIMARY KEY)");
    b.exec_ok("DROP TABLE t3");
    b.expect_err("ALTER TABLE t1 ADD COLUMN extra INT", 1205);
    b.expect_err("DROP TABLE t1", 1205);
    a.exec_ok("ROLLBACK");

    // 9. B holds LOCK TABLES t1 WRITE and runs ALTER TABLE t1 while C has a transaction on t2
    //    only. As in MySQL the ALTER does not wait for C, and C cannot read t1.
    b.exec_ok("LOCK TABLES t1 WRITE");
    c.exec_ok("BEGIN");
    let _ = c.query_rows("SELECT * FROM t2");
    b.exec_ok("ALTER TABLE t1 ADD COLUMN extra INT");
    c.expect_err("SELECT * FROM t1", 1205);
    c.exec_ok("ROLLBACK");
    b.exec_ok("UNLOCK TABLES");

    a.quit();
    b.quit();
    c.quit();
    srv.shutdown();
}

#[test]
fn real_standby_mtls_streams_with_replication_slave_only() {
    let dir = TempDirGuard::new("standby_mtls");
    let prim_dir = dir.path().join("prim");
    let backup_dir = dir.path().join("bkp");
    let stby_dir = dir.path().join("stby");
    let (ca, srv_crt, srv_key, c1_crt, c1_key, _, _) = write_test_pki(dir.path());

    // Seed primary & create replication user with ONLY REPLICATION SLAVE + REQUIRE X509.
    let mut prim = LoopbackServer::bind(
        ServerConfig::new(0, "root", "rootpw", "appdb")
            .with_data_dir(&prim_dir)
            .with_tls_files(&srv_crt, &srv_key)
            .with_tls_ca(&ca)
            .with_replication_port(0),
    )
    .unwrap();
    let repl_port = prim.replication_port().unwrap();
    let tls_c1 = make_client_tls_cfg(
        TEST_CA_CERT_PEM,
        Some((TEST_CLIENT1_CERT_PEM, TEST_CLIENT1_KEY_PEM)),
    );
    let mut pc = WireClient::connect(
        prim.port(),
        "root",
        "rootpw",
        "appdb",
        Some(tls_c1.clone()),
        false,
    )
    .unwrap();
    pc.exec_ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
    pc.exec_ok("CREATE TABLE mtls_t (id INT PRIMARY KEY, v VARCHAR(32))");
    pc.exec_ok("INSERT INTO mtls_t VALUES (1, 'initial')");
    pc.exec_ok(&format!(
        "CREATE USER 'ruser'@'127.0.0.1' IDENTIFIED BY 'rpw' REQUIRE ISSUER '{EXPECTED_ISSUER}' AND SUBJECT '{CLIENT1_SUBJECT}'"
    ));
    pc.exec_ok("GRANT REPLICATION SLAVE ON *.* TO 'ruser'@'127.0.0.1'");

    // Hot backup + seed standby.
    prim.hot_backup(&backup_dir).unwrap();
    rustsql::admin::seed_replica_from_backup(&backup_dir, &stby_dir).unwrap();

    // Start standby authenticating over mTLS with client1 cert and REPLICATION SLAVE-only user!
    let mut stby = LoopbackServer::bind(
        ServerConfig::new(0, "root", "rootpw", "appdb")
            .with_data_dir(&stby_dir)
            .with_replica_of(format!("127.0.0.1:{repl_port}"), "ruser", "rpw")
            .with_replica_tls_ca(&ca)
            .with_replica_tls_client_cert(&c1_crt, &c1_key),
    )
    .unwrap();

    pc.exec_ok("INSERT INTO mtls_t VALUES (2, 'streamed')");
    let mut sc = WireClient::connect(stby.port(), "root", "rootpw", "appdb", None, false).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut synced = false;
    while Instant::now() < deadline {
        if let WireReply::Rows(rows) = sc.query("SELECT id, v FROM mtls_t ORDER BY id")
            && rows.len() == 2
            && rows[1][1].as_deref() == Some("streamed")
        {
            synced = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        synced,
        "standby failed to stream row over mTLS with REPLICATION SLAVE user"
    );
    sc.quit();
    pc.quit();
    stby.shutdown();
    prim.shutdown();
}

#[test]
fn review_stress_mtls_table_lock_handoffs() {
    let dir = TempDirGuard::new("review_mtls_handoffs");
    let data = dir.path().join("data");
    let (ca, srv_crt, srv_key, _, _, _, _) = write_test_pki(dir.path());
    let mut server = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_data_dir(&data)
            .with_tls_files(&srv_crt, &srv_key)
            .with_tls_ca(&ca),
    )
    .unwrap();
    let port = server.port();
    let tls = make_client_tls_cfg(
        TEST_CA_CERT_PEM,
        Some((TEST_CLIENT1_CERT_PEM, TEST_CLIENT1_KEY_PEM)),
    );
    let mut main =
        WireClient::connect(port, "root", "pw", "appdb", Some(tls.clone()), false).unwrap();
    main.exec_ok("CREATE TABLE totals (id INT PRIMARY KEY, n INT NOT NULL)");
    main.exec_ok("INSERT INTO totals VALUES (1,0)");
    thread::scope(|scope| {
        for _ in 0..6 {
            let tls = tls.clone();
            scope.spawn(move || {
                let mut wire =
                    WireClient::connect(port, "root", "pw", "appdb", Some(tls), false).unwrap();
                wire.exec_ok("SET SESSION innodb_lock_wait_timeout=8");
                for _ in 0..48 {
                    wire.exec_ok("LOCK TABLES totals WRITE");
                    wire.exec_ok("UPDATE totals SET n=n+1 WHERE id=1");
                    wire.exec_ok("UNLOCK TABLES");
                }
                wire.quit();
            });
        }
    });
    assert_eq!(
        main.query_rows("SELECT n FROM totals"),
        vec![vec![Some("288".into())]]
    );
    main.quit();
    server.shutdown();
    drop(server);
    let mut reopened = Session::open(data).unwrap();
    reopened
        .with_catalog_mut(|cat| cat.verify_integrity().map_err(rustsql::SqlError::from))
        .unwrap();
    match reopened.execute_one("SELECT n FROM totals").unwrap() {
        rustsql::QueryOutput::Rows { rows, .. } => {
            assert_eq!(rows, vec![vec![rustsql::Value::Int(288)]])
        }
        other => panic!("expected persisted totals, got {other:?}"),
    }
}

#[test]
fn review_pending_write_must_not_publish_under_peer_read_lock() {
    let dir = TempDirGuard::new("review_commit_vs_read_lock");
    let mut server =
        LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "appdb").with_data_dir(dir.path()))
            .unwrap();
    let port = server.port();
    let mut writer = WireClient::connect(port, "root", "pw", "appdb", None, false).unwrap();
    let mut reader = WireClient::connect(port, "root", "pw", "appdb", None, false).unwrap();
    writer.exec_ok("CREATE TABLE lock_probe (id INT PRIMARY KEY, n INT)");
    writer.exec_ok("INSERT INTO lock_probe VALUES (1,0)");
    reader.exec_ok("SET SESSION innodb_lock_wait_timeout=1");
    reader.exec_ok("SET SESSION lock_wait_timeout = 1");
    writer.exec_ok("SET SESSION innodb_lock_wait_timeout=1");
    writer.exec_ok("SET SESSION lock_wait_timeout = 1");
    writer.exec_ok("BEGIN");
    writer.exec_ok("UPDATE lock_probe SET n=1 WHERE id=1");
    let unexpectedly_granted = match reader.query("LOCK TABLES lock_probe READ") {
        WireReply::Err { errno: 1205, .. } => false,
        WireReply::Ok => true,
        WireReply::Err { errno, msg } => panic!("unexpected lock error {errno}: {msg}"),
        _ => panic!("unexpected lock response"),
    };
    let before = reader.query_rows("SELECT n FROM lock_probe");
    let committed = matches!(writer.query("COMMIT"), WireReply::Ok);
    let after = reader.query_rows("SELECT n FROM lock_probe");
    if unexpectedly_granted {
        reader.exec_ok("UNLOCK TABLES");
    }
    reader.quit();
    writer.quit();
    server.shutdown();
    assert!(
        !unexpectedly_granted || before == after,
        "committed value changed while the peer held LOCK TABLES READ: before={before:?}, after={after:?}, committed={committed}"
    );
}

#[test]
fn review_fresh_ipv6_bootstrap_login() {
    let dir = TempDirGuard::new("review_ipv6_bootstrap");
    let addr = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
    if let Err(err) = std::net::TcpListener::bind((addr, 0)) {
        // Containers are often built without IPv6; the server cannot listen on it either.
        eprintln!("not run: this machine has no IPv6 loopback: {err}");
        return;
    }
    let mut server = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_data_dir(dir.path())
            .with_bind_address(addr),
    )
    .unwrap();
    let wire = WireClient::connect_addr(
        SocketAddr::new(addr, server.port()),
        "root",
        "pw",
        "appdb",
        None,
        false,
    );
    server.shutdown();
    if let Err(err) = wire {
        panic!("IPv6 bootstrap login failed: {err}");
    }
}

#[test]
fn review_view_lock_blocks_replacement() {
    let dir = TempDirGuard::new("review_view_lock");
    let mut server =
        LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "appdb").with_data_dir(dir.path()))
            .unwrap();
    let mut owner = WireClient::connect(server.port(), "root", "pw", "appdb", None, false).unwrap();
    let mut ddl = WireClient::connect(server.port(), "root", "pw", "appdb", None, false).unwrap();
    owner.exec_ok("CREATE TABLE view_data (id INT PRIMARY KEY)");
    owner.exec_ok("INSERT INTO view_data VALUES (1)");
    owner.exec_ok("CREATE VIEW locked_view AS SELECT id FROM view_data");
    ddl.exec_ok("SET SESSION innodb_lock_wait_timeout=1");
    ddl.exec_ok("SET SESSION lock_wait_timeout = 1");
    owner.exec_ok("LOCK TABLES locked_view READ");
    let held = owner.query_rows("SELECT id FROM locked_view");
    let replacement =
        ddl.query("CREATE OR REPLACE VIEW locked_view AS SELECT id+1 AS id FROM view_data");
    let after = owner.query_rows("SELECT id FROM locked_view");
    owner.exec_ok("UNLOCK TABLES");
    owner.quit();
    ddl.quit();
    server.shutdown();
    assert!(
        matches!(replacement, WireReply::Err { errno: 1205, .. }) && held == after,
        "view definition changed under READ lock: before={held:?}, after={after:?}"
    );
}

#[test]
fn dropping_database_waits_for_locked_view_without_base_tables() {
    let mut server = LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "appdb")).unwrap();
    let mut owner = WireClient::connect(server.port(), "root", "pw", "appdb", None, false).unwrap();
    let mut ddl = WireClient::connect(server.port(), "root", "pw", "appdb", None, false).unwrap();
    owner.exec_ok("CREATE DATABASE viewdb");
    owner.exec_ok("CREATE VIEW viewdb.v AS SELECT 1 AS n");
    owner.exec_ok("LOCK TABLES viewdb.v READ");
    ddl.exec_ok("SET SESSION innodb_lock_wait_timeout=1");
    ddl.exec_ok("SET SESSION lock_wait_timeout = 1");
    assert!(matches!(
        ddl.query("DROP DATABASE viewdb"),
        WireReply::Err { errno: 1205, .. }
    ));
    assert_eq!(owner.query_rows("SELECT n FROM viewdb.v").len(), 1);
    owner.exec_ok("UNLOCK TABLES");
    ddl.exec_ok("DROP DATABASE viewdb");
    owner.quit();
    ddl.quit();
    server.shutdown();
}

#[test]
fn trigger_writes_respect_table_locks_and_keep_the_lease_until_commit() {
    let dir = TempDirGuard::new("trigger_lock");
    let mut server =
        LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "appdb").with_data_dir(dir.path()))
            .unwrap();
    let mut owner = WireClient::connect(server.port(), "root", "pw", "appdb", None, false).unwrap();
    let mut writer =
        WireClient::connect(server.port(), "root", "pw", "appdb", None, false).unwrap();
    owner.exec_ok("CREATE TABLE source_t (id INT PRIMARY KEY)");
    owner.exec_ok("CREATE TABLE audit_t (id INT PRIMARY KEY)");
    owner.exec_ok("CREATE TRIGGER audit_insert AFTER INSERT ON source_t FOR EACH ROW INSERT INTO audit_t VALUES (NEW.id)");
    owner.exec_ok("SET SESSION innodb_lock_wait_timeout=1");
    owner.exec_ok("SET SESSION lock_wait_timeout = 1");
    writer.exec_ok("SET SESSION lock_wait_timeout = 1");
    owner.exec_ok("LOCK TABLES audit_t READ");
    assert!(matches!(
        writer.query("INSERT INTO source_t VALUES (1)"),
        WireReply::Err { errno: 1205, .. }
    ));
    assert_eq!(owner.query_rows("SELECT id FROM audit_t").len(), 0);
    owner.exec_ok("UNLOCK TABLES");
    assert_eq!(owner.query_rows("SELECT id FROM source_t").len(), 0);

    // As in MySQL, a table's lock covers what its triggers use.
    writer.exec_ok("LOCK TABLES source_t WRITE");
    writer.exec_ok("INSERT INTO source_t VALUES (3)");
    writer.exec_ok("UNLOCK TABLES");
    writer.exec_ok("LOCK TABLES source_t WRITE, audit_t WRITE");
    writer.exec_ok("INSERT INTO source_t VALUES (1)");
    writer.exec_ok("UNLOCK TABLES");

    writer.exec_ok("BEGIN");
    writer.exec_ok("INSERT INTO source_t VALUES (2)");
    assert!(matches!(
        owner.query("LOCK TABLES audit_t READ"),
        WireReply::Err { errno: 1205, .. }
    ));
    writer.exec_ok("COMMIT");
    owner.exec_ok("LOCK TABLES audit_t READ");
    assert_eq!(owner.query_rows("SELECT id FROM audit_t").len(), 3);
    owner.exec_ok("UNLOCK TABLES");
    owner.quit();
    writer.quit();
    server.shutdown();
}

/// Over TLS whoever sends a wrong password gets the same answers, whether the account exists or not
/// and however its password is stored. MySQL 8.4 also asks those for the password who do not get in
/// at once.
#[test]
fn a_stranger_does_not_learn_which_accounts_exist() {
    let dir = TempDirGuard::new("strangers");
    let (ca, srv_crt, srv_key, _, _, _, _) = write_test_pki(dir.path());
    let config = ServerConfig::new(0, "root", "rootpw", "appdb")
        .with_data_dir(dir.path().join("data"))
        .with_tls_files(&srv_crt, &srv_key)
        .with_tls_ca(&ca);
    let mut server = LoopbackServer::bind(config.clone()).unwrap();
    let mut admin =
        WireClient::connect(server.port(), "root", "rootpw", "appdb", None, false).unwrap();
    admin.exec_ok("CREATE USER open IDENTIFIED BY 'pw', lock IDENTIFIED BY 'pw' ACCOUNT LOCK");
    admin.exec_ok("CREATE USER salt IDENTIFIED BY 'pw', seen IDENTIFIED BY 'pw' REQUIRE SSL");
    admin.exec_ok("CREATE USER cert IDENTIFIED BY 'pw', held IDENTIFIED BY 'pw' REQUIRE X509");
    admin.quit();
    server.shutdown();
    drop(server);

    // The server knows only the salted hashes again.
    let mut server = LoopbackServer::bind(config).unwrap();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server.port());
    let tls = make_client_tls_cfg(TEST_CA_CERT_PEM, None);
    let answers = |user: &str, password: &str, tls: Option<&Arc<ClientConfig>>| {
        let (_, answers) =
            WireClient::login(addr, user, password, "", tls.map(Arc::clone), false).unwrap();
        let (last, asked) = answers.split_last().unwrap();
        let end = match last[0] {
            0xFF => login_error(last),
            _ => "OK".to_owned(),
        };
        (asked.iter().any(|a| a == SEND_PASSWORD), end)
    };
    let denied = |user: &str, using: &str| {
        format!("ERR 1045: Access denied for user '{user}'@'127.0.0.1' (using password: {using})")
    };
    assert_eq!(answers("seen", "pw", Some(&tls)), (true, "OK".to_owned()));
    assert_eq!(answers("seen", "pw", Some(&tls)), (false, "OK".to_owned()));
    // The password is right, but there is no certificate.
    assert_eq!(
        answers("held", "pw", Some(&tls)),
        (true, denied("held", "YES"))
    );
    assert_eq!(
        answers("held", "pw", Some(&tls)),
        (false, denied("held", "YES"))
    );
    for user in ["none", "open", "lock", "salt", "seen", "cert", "held"] {
        assert_eq!(
            answers(user, "bad", Some(&tls)),
            (true, denied(user, "YES"))
        );
        assert_eq!(answers(user, "", Some(&tls)), (false, denied(user, "NO")));
        assert_eq!(answers(user, "bad", None), (false, denied(user, "YES")));
    }
    server.shutdown();
}

/// The address from which this machine reaches others, if it has one.
fn own_address() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    // Sends nothing.
    socket.connect("192.0.2.1:9").ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_loopback() && !address.is_unspecified()).then_some(address)
}

/// Connections to the one address that a server listens on come from that address if they are made
/// on the same machine, never from 127.0.0.1. So the first account has to be there, too.
#[test]
fn a_server_on_one_address_can_be_administered() {
    let Some(address) = own_address() else {
        eprintln!("not run: this machine has no address but loopback");
        return;
    };
    let dir = TempDirGuard::new("one_address");
    let config = |data: &str| {
        ServerConfig::new(0, "root", "pw", "appdb")
            .with_data_dir(dir.path().join(data))
            .with_bind_address(address)
            .with_allow_insecure_non_loopback(true)
    };
    let connect = |server: &LoopbackServer, user: &str, password: &str| {
        let addr = SocketAddr::new(address, server.port());
        WireClient::connect_addr(addr, user, password, "", None, false)
    };

    let mut server = LoopbackServer::bind(config("new")).unwrap();
    let mut root = connect(&server, "root", "pw").unwrap();
    root.exec_ok("CREATE USER helper IDENTIFIED BY 'pw'");
    root.quit();
    server.shutdown();
    drop(server);
    // It stays the administrator, who may give SUPER, and keeps its password.
    let mut server = LoopbackServer::bind(config("new")).unwrap();
    let mut root = connect(&server, "root", "pw").unwrap();
    root.exec_ok("GRANT SUPER ON *.* TO helper");
    root.exec_ok("ALTER USER USER() IDENTIFIED BY 'changed'");
    root.quit();
    server.shutdown();
    drop(server);
    let mut server = LoopbackServer::bind(config("new")).unwrap();
    assert!(connect(&server, "root", "pw").is_err());
    connect(&server, "root", "changed").unwrap().quit();
    server.shutdown();
    drop(server);

    // An account of that name that can log in from there stays the only one, with its rights.
    for (data, host) in [("exact", address.to_string()), ("any", "%".to_owned())] {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut server = LoopbackServer::bind(config(data).with_bind_address(loopback)).unwrap();
        let mut root = WireClient::connect(server.port(), "root", "pw", "", None, false).unwrap();
        root.exec_ok(&format!("CREATE USER root@'{host}' IDENTIFIED BY 'own'"));
        root.quit();
        server.shutdown();
        drop(server);
        let mut server = LoopbackServer::bind(config(data)).unwrap();
        assert!(connect(&server, "root", "pw").is_err());
        let mut root = connect(&server, "root", "own").unwrap();
        root.expect_err("CREATE USER other IDENTIFIED BY 'pw'", 1227);
        root.expect_err("GRANT SUPER ON *.* TO root@'%'", 1227);
        let only = !server
            .accounts()
            .account_exists("root", &address.to_string());
        assert_eq!(only, host == "%");
        root.quit();
        server.shutdown();
    }
}

/// The first account of a replica has `SUPER`, without which nobody could promote it, wherever it
/// logs in from.
#[test]
fn every_first_account_of_a_replica_has_super() {
    let dir = TempDirGuard::new("replica_super");
    let backup = dir.path().join("backup");
    let mut primary = LoopbackServer::bind(
        ServerConfig::new(0, "root", "pw", "appdb").with_data_dir(dir.path().join("primary")),
    )
    .unwrap();
    assert!(!primary.accounts().has_super("root", "127.0.0.1"));
    primary.hot_backup(&backup).unwrap();
    primary.shutdown();

    let ipv6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let has_ipv6 = std::net::TcpListener::bind((ipv6, 0)).is_ok();
    let addresses = own_address()
        .into_iter()
        .chain(has_ipv6.then_some(ipv6))
        .chain([IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    for (number, address) in addresses.enumerate() {
        let data = dir.path().join(format!("replica{number}"));
        rustsql::admin::seed_replica_from_backup(&backup, &data).unwrap();
        let mut replica = LoopbackServer::bind(
            ServerConfig::new(0, "root", "pw", "appdb")
                .with_data_dir(&data)
                .with_bind_address(address)
                .with_allow_insecure_non_loopback(true)
                .with_replica_of("127.0.0.1:9", "root", "pw"),
        )
        .unwrap();
        for host in ["127.0.0.1", &address.to_string()] {
            assert!(replica.accounts().has_super("root", host), "root@{host}");
        }
        let addr = SocketAddr::new(address, replica.port());
        let mut root = WireClient::connect_addr(addr, "root", "pw", "", None, false).unwrap();
        root.exec_ok("PROMOTE REPLICA");
        root.quit();
        replica.shutdown();
    }
}
