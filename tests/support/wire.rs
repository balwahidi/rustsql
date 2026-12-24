//! A small MySQL client for tests that look at the packets themselves.
#![allow(dead_code)]

use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_SSL, COM_QUERY, compute_caching_sha2_scramble, read_lenenc_int, read_packet,
    write_packet,
};

pub const MAX_PACKET: usize = 64 << 20;

// A test authority and a certificate of it for localhost, valid until December 2036.
pub const TEST_CA_CERT_PEM: &str = "\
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

pub const TEST_SERVER_CERT_PEM: &str = "\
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

pub const TEST_SERVER_KEY_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIKOYNJjTkhtArhQy84f4h1G1ptTPnPcgVET8NDt8JOVroAoGCCqGSM49
AwEHoUQDQgAEjg9yXMaqYRKYQY/fwPdExMFTd+x8T9JnVPaZFlt3O4dhrRuDQa0K
tPbdDPdi+Pdc+nDd05NMN0k2iy+6VcYzwg==
-----END EC PRIVATE KEY-----
";

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rustsql_{name}_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Writes the certificate of the server and its key.
    pub fn tls_files(&self) -> (PathBuf, PathBuf) {
        let (cert, key) = (self.0.join("server.crt"), self.0.join("server.key"));
        std::fs::write(&cert, TEST_SERVER_CERT_PEM).unwrap();
        std::fs::write(&key, TEST_SERVER_KEY_PEM).unwrap();
        (cert, key)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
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

/// An error of the server: number, SQLSTATE and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerError(pub u16, pub String, pub String);

impl ServerError {
    fn parse(packet: &[u8]) -> Self {
        assert_eq!(packet[0], 0xFF);
        let errno = u16::from_le_bytes([packet[1], packet[2]]);
        match packet[3..].strip_prefix(b"#") {
            Some(rest) => Self(errno, text(&rest[..5]), text(&rest[5..])),
            None => Self(errno, String::new(), text(&packet[3..])),
        }
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub name: String,
    pub charset: u16,
    pub length: u32,
    pub kind: u8,
    pub flags: u16,
    pub decimals: u8,
}

impl Column {
    fn parse(packet: &[u8]) -> Self {
        let mut pos = 0;
        let mut strings = (0..6).map(|_| {
            let len = read_lenenc_int(packet, &mut pos).unwrap() as usize;
            pos += len;
            text(&packet[pos - len..pos])
        });
        let name = strings.nth(4).unwrap();
        strings.next();
        let rest = &packet[pos + 1..];
        Self {
            name,
            charset: u16::from_le_bytes([rest[0], rest[1]]),
            length: u32::from_le_bytes(rest[2..6].try_into().unwrap()),
            kind: rest[6],
            flags: u16::from_le_bytes([rest[7], rest[8]]),
            decimals: rest[9],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    Ok {
        affected: u64,
        warnings: u16,
        info: String,
    },
    Rows {
        columns: Vec<Column>,
        rows: Vec<Vec<Option<String>>>,
    },
    /// The server asks for a file of the client.
    SendFile(String),
    Err(ServerError),
}

/// How to log in.
#[derive(Clone)]
pub struct Login<'l> {
    pub user: &'l str,
    pub password: &'l str,
    pub db: Option<&'l str>,
    pub caps: u32,
    pub tls: bool,
}

impl<'l> Login<'l> {
    pub fn new(user: &'l str, password: &'l str) -> Self {
        Self {
            user,
            password,
            db: None,
            caps: CLIENT_LONG_PASSWORD
                | CLIENT_PROTOCOL_41
                | CLIENT_SECURE_CONNECTION
                | CLIENT_PLUGIN_AUTH
                | CLIENT_DEPRECATE_EOF,
            tls: false,
        }
    }

    pub fn db(mut self, db: &'l str) -> Self {
        self.db = Some(db);
        self.caps |= CLIENT_CONNECT_WITH_DB;
        self
    }

    pub fn caps(mut self, caps: u32) -> Self {
        self.caps |= caps;
        self
    }

    pub fn tls(mut self) -> Self {
        self.tls = true;
        self.caps |= CLIENT_SSL;
        self
    }

    pub fn connect(&self, port: u16) -> Result<Client, ServerError> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(120)))
            .unwrap();
        stream.set_nodelay(true).unwrap();
        let (mut seq, greeting) = read_packet(&mut stream, MAX_PACKET).unwrap().unwrap();
        if greeting[0] == 0xFF {
            return Err(ServerError::parse(&greeting));
        }
        let mut pos = greeting[1..].iter().position(|&b| b == 0).unwrap() + 2 + 4;
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce[8..].copy_from_slice(&greeting[pos..pos + 12]);

        let mut login = self.caps.to_le_bytes().to_vec();
        login.extend_from_slice(&(MAX_PACKET as u32).to_le_bytes());
        login.push(255);
        login.extend_from_slice(&[0; 23]);
        let mut stream = if self.tls {
            seq = write_packet(&mut stream, seq + 1, &login).unwrap() - 1;
            let name = ServerName::try_from("localhost".to_owned()).unwrap();
            let conn = ClientConnection::new(tls_config(), name).unwrap();
            Stream::Tls(Box::new(StreamOwned::new(conn, stream)))
        } else {
            Stream::Plain(stream)
        };
        login.extend_from_slice(self.user.as_bytes());
        login.push(0);
        let token = match self.password {
            "" => Vec::new(),
            password => compute_caching_sha2_scramble(password, &nonce).to_vec(),
        };
        login.push(token.len() as u8);
        login.extend_from_slice(&token);
        if let Some(db) = self.db {
            login.extend_from_slice(db.as_bytes());
            login.push(0);
        }
        login.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        login.push(0);
        write_packet(&mut stream, seq + 1, &login).unwrap();
        stream.flush().unwrap();
        let mut client = Client {
            stream,
            caps: self.caps,
            seq: 0,
            full_login: false,
        };
        loop {
            let reply = client.recv();
            match reply[0] {
                0x00 => return Ok(client),
                0xFF => return Err(ServerError::parse(&reply)),
                0x01 if reply[1] == 3 => {}
                0x01 if reply[1] == 4 => {
                    assert!(self.tls, "the password is only for an encrypted connection");
                    client.full_login = true;
                    let mut password = self.password.as_bytes().to_vec();
                    password.push(0);
                    client.send(client.seq.wrapping_add(1), &password);
                }
                _ => panic!("unexpected packet {reply:?}"),
            }
        }
    }
}

fn tls_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let mut pem = Cursor::new(TEST_CA_CERT_PEM.as_bytes());
    while let Some(item) = rustls_pemfile::read_one(&mut pem).unwrap() {
        if let rustls_pemfile::Item::X509Certificate(der) = item {
            roots.add(CertificateDer::from(der)).unwrap();
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

/// A connection that has logged in.
pub struct Client {
    pub stream: Stream,
    pub caps: u32,
    /// The number of the last packet of the server.
    pub seq: u8,
    /// Whether the server asked for the password itself.
    pub full_login: bool,
}

impl Client {
    pub fn send(&mut self, seq: u8, payload: &[u8]) {
        write_packet(&mut self.stream, seq, payload).unwrap();
        self.stream.flush().unwrap();
    }

    /// The next packet of the server.
    pub fn recv(&mut self) -> Vec<u8> {
        self.try_recv().expect("the server closed the connection")
    }

    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        let (seq, packet) = read_packet(&mut self.stream, MAX_PACKET).ok()??;
        self.seq = seq;
        Some(packet)
    }

    pub fn command(&mut self, command: u8, argument: &[u8]) {
        let mut payload = vec![command];
        payload.extend_from_slice(argument);
        self.send(0, &payload);
    }

    pub fn query(&mut self, sql: &str) -> Reply {
        self.command(COM_QUERY, sql.as_bytes());
        self.reply().0
    }

    #[track_caller]
    pub fn ok(&mut self, sql: &str) -> Reply {
        match self.query(sql) {
            Reply::Err(err) => panic!("{sql}: {err:?}"),
            reply => reply,
        }
    }

    #[track_caller]
    pub fn denied(&mut self, sql: &str, errno: u16, message: &str) {
        match self.query(sql) {
            Reply::Err(err) => assert_eq!((err.0, err.2.as_str()), (errno, message), "{sql}"),
            reply => panic!("{sql}: succeeded with {reply:?}"),
        }
    }

    /// The first column of the first row.
    #[track_caller]
    pub fn cell(&mut self, sql: &str) -> String {
        match self.ok(sql) {
            Reply::Rows { rows, .. } => rows[0][0].clone().unwrap_or("NULL".to_owned()),
            reply => panic!("{sql}: {reply:?}"),
        }
    }

    /// One result, and whether there is another one after it.
    pub fn reply(&mut self) -> (Reply, bool) {
        const MORE_RESULTS: u16 = 8;
        let first = self.recv();
        match first[0] {
            0xFF => return (Reply::Err(ServerError::parse(&first)), false),
            0xFB => return (Reply::SendFile(text(&first[1..])), false),
            0x00 => {
                let mut pos = 1;
                let affected = read_lenenc_int(&first, &mut pos).unwrap();
                read_lenenc_int(&first, &mut pos).unwrap();
                let status = u16::from_le_bytes([first[pos], first[pos + 1]]);
                let warnings = u16::from_le_bytes([first[pos + 2], first[pos + 3]]);
                let info = text(&first[pos + 4..]);
                let reply = Reply::Ok {
                    affected,
                    warnings,
                    info,
                };
                return (reply, status & MORE_RESULTS != 0);
            }
            _ => {}
        }
        let count = read_lenenc_int(&first, &mut 0).unwrap();
        let columns = (0..count).map(|_| Column::parse(&self.recv())).collect();
        let deprecate_eof = self.caps & CLIENT_DEPRECATE_EOF != 0;
        if !deprecate_eof {
            assert_eq!(self.recv()[0], 0xFE);
        }
        let mut rows = Vec::new();
        loop {
            let packet = self.recv();
            match packet[0] {
                0xFF => return (Reply::Err(ServerError::parse(&packet)), false),
                0xFE if packet.len() < 0xFF_FFFF && (deprecate_eof || packet.len() < 9) => {
                    // Both an EOF packet and an OK packet without counts have it here.
                    let status = u16::from_le_bytes([packet[3], packet[4]]);
                    let more = status & MORE_RESULTS != 0;
                    return (Reply::Rows { columns, rows }, more);
                }
                _ => rows.push(text_row(&packet, count)),
            }
        }
    }
}

fn text_row(packet: &[u8], count: u64) -> Vec<Option<String>> {
    let mut pos = 0;
    (0..count)
        .map(|_| {
            if packet[pos] == 0xFB {
                pos += 1;
                return None;
            }
            let len = read_lenenc_int(packet, &mut pos).unwrap() as usize;
            pos += len;
            Some(text(&packet[pos - len..pos]))
        })
        .collect()
}
