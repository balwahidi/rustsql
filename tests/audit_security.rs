//! What an account may read, change and hand on, and what a stranger can do to the server. Error
//! numbers and messages come from MySQL 8.4.10.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::auth::AccountStore;
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_DEPRECATE_EOF, CLIENT_LONG_PASSWORD,
    CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, COM_QUERY,
    compute_caching_sha2_scramble, read_packet, write_packet,
};
use rustsql::{
    LoopbackServer, QueryOutput, ServerConfig, Session, SessionConfig, SharedCatalog, Value,
};

const MAX_PACKET: usize = 1 << 20;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_security_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A logged-in connection.
struct Client(TcpStream);

impl Client {
    fn connect(port: u16, user: &str, password: &str) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(60)))
            .unwrap();
        let (_, greeting) = read_packet(&mut stream, MAX_PACKET).unwrap().unwrap();
        let mut pos = greeting[1..].iter().position(|&b| b == 0).unwrap() + 2 + 4;
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce[8..].copy_from_slice(&greeting[pos..pos + 12]);
        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_PROTOCOL_41
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_DEPRECATE_EOF;
        let token = compute_caching_sha2_scramble(password, &nonce);
        let mut login = caps.to_le_bytes().to_vec();
        login.extend_from_slice(&(MAX_PACKET as u32).to_le_bytes());
        login.push(46);
        login.extend_from_slice(&[0; 23]);
        login.extend_from_slice(user.as_bytes());
        login.push(0);
        login.push(token.len() as u8);
        login.extend_from_slice(&token);
        login.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        login.push(0);
        write_packet(&mut stream, 1, &login).unwrap();
        for expected in [0x01, 0x00] {
            let (_, reply) = read_packet(&mut stream, MAX_PACKET).unwrap().unwrap();
            assert_eq!(reply[0], expected, "{reply:?}");
        }
        Self(stream)
    }

    /// The first packet of the answer.
    fn query(&mut self, sql: &str) -> Vec<u8> {
        let mut command = vec![COM_QUERY];
        command.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.0, 0, &command).unwrap();
        self.0.flush().unwrap();
        read_packet(&mut self.0, MAX_PACKET).unwrap().unwrap().1
    }
}

struct Server {
    catalog: SharedCatalog,
    accounts: AccountStore,
}

impl Server {
    /// `sec.t(id, secret, n)` and `pub.x(a, b)`, and an account for every test.
    fn new() -> Self {
        let server = Self {
            catalog: SharedCatalog::new(),
            accounts: AccountStore::new_in_memory("root", "Root#1234").unwrap(),
        };
        server.root(&[
            "CREATE DATABASE sec",
            "CREATE DATABASE pub",
            "CREATE TABLE sec.t (id INT PRIMARY KEY, secret VARCHAR(50), n INT)",
            "INSERT INTO sec.t VALUES (1, 'alpha', 10), (2, 'beta', 20), (3, 'gamma', 30)",
            "CREATE TABLE pub.x (a INT PRIMARY KEY, b INT)",
            "INSERT INTO pub.x VALUES (1, 1), (2, 2)",
        ]);
        server
    }

    fn session(&self, user: &str, host: &str) -> Session {
        let config = SessionConfig {
            current_user: Some(user.to_owned()),
            current_host: host.to_owned(),
            ..SessionConfig::default()
        };
        Session::with_shared_catalog(config, self.catalog.clone())
            .with_account_store(self.accounts.clone())
    }

    fn root(&self, sqls: &[&str]) {
        let mut root = self.session("root", "127.0.0.1");
        for sql in sqls {
            ok(&mut root, sql);
        }
    }

    /// A session of the new account `user@127.0.0.1` with what `grants` gives it.
    fn user(&self, user: &str, grants: &[&str]) -> Session {
        self.root(&[&format!(
            "CREATE USER '{user}'@'127.0.0.1' IDENTIFIED BY 'Pass#1234'"
        )]);
        for grant in grants {
            let (what, options) = grant.split_once(" WITH ").unwrap_or((grant, ""));
            let options = if options.is_empty() {
                String::new()
            } else {
                format!(" WITH {options}")
            };
            self.root(&[&format!("GRANT {what} TO '{user}'@'127.0.0.1'{options}")]);
        }
        self.session(user, "127.0.0.1")
    }

    fn grants(&self, account: &str) -> String {
        let mut root = self.session("root", "127.0.0.1");
        match ok(&mut root, &format!("SHOW GRANTS FOR {account}")) {
            QueryOutput::Rows { rows, .. } => rows
                .iter()
                .map(|row| row[0].to_string())
                .collect::<Vec<_>>()
                .join("; "),
            other => panic!("SHOW GRANTS: {other:?}"),
        }
    }
}

fn ok(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {} {}", e.errno, e.message))
}

#[track_caller]
fn denied(s: &mut Session, sql: &str, errno: u16, message: &str) {
    match s.execute_one(sql) {
        Ok(out) => panic!("{sql}: succeeded: {out:?}"),
        Err(e) => assert_eq!((e.errno, e.message.as_str()), (errno, message), "{sql}"),
    }
}

fn cell(s: &mut Session, sql: &str) -> String {
    match ok(s, sql) {
        QueryOutput::Rows { rows, .. } => match &rows[0][0] {
            Value::Null => "NULL".to_owned(),
            other => other.to_string(),
        },
        other => panic!("{sql}: {other:?}"),
    }
}

/// `GRANT` hands on only what the grantor holds, on every level.
#[test]
fn grant_gives_no_more_than_the_grantor_has() {
    let server = Server::new();
    server.user("vic", &[]);
    let mut gro = server.user("gro", &["SELECT ON sec.* WITH GRANT OPTION"]);
    let to_db = "Access denied for user 'gro'@'127.0.0.1' to database";
    denied(
        &mut gro,
        "GRANT ALL ON sec.* TO gro@'127.0.0.1'",
        1044,
        &format!("{to_db} 'sec'"),
    );
    denied(
        &mut gro,
        "GRANT SELECT, INSERT ON sec.* TO vic@'127.0.0.1'",
        1044,
        &format!("{to_db} 'sec'"),
    );
    denied(
        &mut gro,
        "GRANT SELECT, INSERT, UPDATE ON sec.t TO vic@'127.0.0.1'",
        1142,
        "INSERT, UPDATE command denied to user 'gro'@'127.0.0.1' for table 't'",
    );
    denied(
        &mut gro,
        "GRANT DROP ON sec.t TO gro@'127.0.0.1' WITH GRANT OPTION",
        1142,
        "DROP command denied to user 'gro'@'127.0.0.1' for table 't'",
    );
    assert_eq!(
        server.grants("gro@'127.0.0.1'"),
        "GRANT USAGE ON *.* TO `gro`@`127.0.0.1`; \
         GRANT SELECT ON `sec`.* TO `gro`@`127.0.0.1` WITH GRANT OPTION"
    );
    for sql in [
        "GRANT SELECT ON sec.* TO vic@'127.0.0.1'",
        "GRANT SELECT ON sec.t TO vic@'127.0.0.1' WITH GRANT OPTION",
        "GRANT USAGE ON sec.* TO vic@'127.0.0.1' WITH GRANT OPTION",
    ] {
        ok(&mut gro, sql);
    }

    let mut glo = server.user("glo", &["SELECT ON *.* WITH GRANT OPTION"]);
    for sql in [
        "GRANT ALL ON *.* TO glo@'127.0.0.1'",
        "GRANT SHUTDOWN ON *.* TO glo@'127.0.0.1'",
        "GRANT SELECT, REPLICATION SLAVE ON *.* TO vic@'127.0.0.1'",
    ] {
        let err = glo.execute_one(sql).expect_err(sql);
        assert!([1045, 1227].contains(&err.errno), "{sql}: {err:?}");
    }
    denied(
        &mut glo,
        "GRANT INSERT ON *.* TO vic@'127.0.0.1'",
        1045,
        "Access denied for user 'glo'@'127.0.0.1' (using password: YES)",
    );
    ok(&mut glo, "GRANT SELECT ON *.* TO vic@'127.0.0.1'");
}

/// `REVOKE` takes away only what the caller holds, and nothing from an administrator.
#[test]
fn revoke_needs_the_privileges_and_spares_administrators() {
    let server = Server::new();
    server.user("vic", &["ALL ON sec.*", "SELECT, INSERT ON sec.t"]);
    server.user("boss", &["SUPER ON *.*"]);
    let mut gro = server.user("gro", &["SELECT ON sec.* WITH GRANT OPTION"]);
    denied(
        &mut gro,
        "REVOKE ALL ON sec.* FROM vic@'127.0.0.1'",
        1044,
        "Access denied for user 'gro'@'127.0.0.1' to database 'sec'",
    );
    denied(
        &mut gro,
        "REVOKE INSERT ON sec.t FROM vic@'127.0.0.1'",
        1142,
        "INSERT command denied to user 'gro'@'127.0.0.1' for table 't'",
    );
    ok(&mut gro, "REVOKE SELECT ON sec.t FROM vic@'127.0.0.1'");
    ok(
        &mut gro,
        "REVOKE GRANT OPTION ON sec.t FROM vic@'127.0.0.1'",
    );

    let mut all = server.user("allp", &["ALL ON *.* WITH GRANT OPTION"]);
    let before = server.grants("root@'127.0.0.1'");
    for sql in [
        "REVOKE ALL ON *.* FROM root@'127.0.0.1'",
        "REVOKE GRANT OPTION ON *.* FROM root@'127.0.0.1'",
        "REVOKE SELECT ON *.* FROM boss@'127.0.0.1'",
        "GRANT SELECT ON *.* TO boss@'127.0.0.1'",
    ] {
        let err = all.execute_one(sql).expect_err(sql);
        assert_eq!(err.errno, 1227, "{sql}: {err:?}");
    }
    assert_eq!(server.grants("root@'127.0.0.1'"), before);
    ok(&mut all, "REVOKE ALL ON sec.* FROM vic@'127.0.0.1'");
}

/// The open connection of a dropped account has no rights left, even if another account has the
/// same name.
#[test]
fn a_dropped_account_does_not_become_its_namesake() {
    let server = Server::new();
    server.root(&[
        "CREATE USER dual@'%' IDENTIFIED BY 'Pass#1234'",
        "CREATE USER dual@'10.0.0.1' IDENTIFIED BY 'Pass#1234'",
        "GRANT ALL ON *.* TO dual@'10.0.0.1' WITH GRANT OPTION",
        "GRANT SELECT ON pub.x TO dual@'%'",
    ]);
    let mut dual = server.session("dual", "%");
    ok(&mut dual, "SELECT * FROM pub.x");
    server.root(&["DROP USER dual@'%'"]);
    denied(
        &mut dual,
        "SELECT * FROM sec.t",
        1142,
        "SELECT command denied to user 'dual'@'%' for table 't'",
    );
    for sql in [
        "GRANT SELECT ON sec.* TO dual@'10.0.0.1'",
        "CREATE DATABASE d2",
        "CREATE USER eve IDENTIFIED BY 'Pass#1234'",
        "USE sec",
        "SHOW TABLES FROM sec",
    ] {
        assert!(dual.execute_one(sql).is_err(), "{sql}");
    }
}

/// The same for a connection, when a login from there would now get the other account.
#[test]
fn a_dropped_account_does_not_become_the_next_match() {
    let config = ServerConfig::new(0, "root", "Root#1234", "app");
    let server = LoopbackServer::bind(config).unwrap();
    let mut root = Client::connect(server.port(), "root", "Root#1234");
    for sql in [
        "CREATE DATABASE sec",
        "CREATE TABLE sec.t (id INT)",
        "CREATE USER dual@'127.0.0.1' IDENTIFIED BY 'Pass#1234'",
        "CREATE USER dual@'%' IDENTIFIED BY 'Other#1234'",
        "GRANT ALL ON *.* TO dual@'%' WITH GRANT OPTION",
    ] {
        let reply = root.query(sql);
        assert_eq!(reply[0], 0, "{sql}: {}", String::from_utf8_lossy(&reply));
    }
    let mut dual = Client::connect(server.port(), "dual", "Pass#1234");
    assert_eq!(root.query("DROP USER dual@'127.0.0.1'")[0], 0);
    for (sql, errno) in [
        ("INSERT INTO sec.t VALUES (1)", 1142_u16),
        ("CREATE DATABASE d2", 1044),
        ("CREATE USER eve IDENTIFIED BY 'Pass#1234'", 1227),
    ] {
        let reply = dual.query(sql);
        assert_eq!(reply[0], 0xff, "{sql}");
        assert_eq!(u16::from_le_bytes([reply[1], reply[2]]), errno, "{sql}");
    }
}

/// Reading a column takes `SELECT`, also in a statement that changes the table.
#[test]
fn changes_that_read_a_column_need_select() {
    let server = Server::new();
    let mut upd = server.user("upd", &["INSERT, UPDATE, DELETE ON sec.t", "ALL ON pub.*"]);
    for (sql, column) in [
        ("UPDATE sec.t SET n = 1 WHERE secret LIKE 'a%'", "secret"),
        (
            "UPDATE sec.t SET n = 1 WHERE (@l := secret) IS NOT NULL",
            "secret",
        ),
        ("UPDATE sec.t SET n = n + 1", "n"),
        ("UPDATE sec.t SET n = 1 ORDER BY id LIMIT 1", "id"),
        ("UPDATE sec.t SET n = DEFAULT(n)", "n"),
        ("DELETE FROM sec.t WHERE t.secret = 'beta'", "secret"),
        ("DELETE FROM sec.t ORDER BY secret LIMIT 1", "secret"),
        ("INSERT INTO sec.t (id, n) VALUES (9, id + 1)", "id"),
        (
            "INSERT INTO sec.t (id, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = IF(secret = 'x', 1, 0)",
            "secret",
        ),
        (
            "INSERT INTO sec.t (id, n) VALUES (1, 5) ON DUPLICATE KEY UPDATE n = VALUES(n)",
            "n",
        ),
        (
            "INSERT INTO sec.t (id, n) VALUES (1, 5) AS new ON DUPLICATE KEY UPDATE n = new.n",
            "n",
        ),
        (
            "INSERT INTO sec.t (id, n) SELECT a, b FROM pub.x ON DUPLICATE KEY UPDATE n = t.n",
            "n",
        ),
        (
            "INSERT INTO sec.t (id, n) SELECT a, b FROM pub.x ON DUPLICATE KEY UPDATE n = LENGTH(secret)",
            "secret",
        ),
        (
            "DELETE FROM sec.t WHERE EXISTS (SELECT 1 FROM pub.x WHERE a = id + 100)",
            "id",
        ),
        (
            "DELETE FROM sec.t WHERE EXISTS (SELECT 1 FROM pub.x WHERE a = t.id + 100)",
            "id",
        ),
        (
            "UPDATE sec.t SET n = (SELECT b FROM pub.x WHERE a = id)",
            "id",
        ),
    ] {
        denied(
            &mut upd,
            sql,
            1143,
            &format!(
                "SELECT command denied to user 'upd'@'127.0.0.1' for column '{column}' in table 't'"
            ),
        );
    }
    // Nothing of these is read.
    for sql in [
        "UPDATE sec.t SET n = 5",
        "UPDATE sec.t SET n = DEFAULT",
        "UPDATE sec.t SET n = 1 WHERE 1 = 0",
        "UPDATE sec.t SET n = (SELECT MAX(b) FROM pub.x)",
        "INSERT INTO sec.t VALUES (1, 'x', 5) ON DUPLICATE KEY UPDATE n = 7",
        "INSERT INTO sec.t (id, n) SELECT a, b FROM pub.x ON DUPLICATE KEY UPDATE n = x.a",
        "INSERT INTO sec.t (id, n) SELECT a, b FROM pub.x ON DUPLICATE KEY UPDATE n = a",
        "INSERT INTO sec.t (id, n) VALUES (90, (SELECT MAX(a) FROM pub.x))",
        "REPLACE INTO sec.t VALUES (91, 'y', 1)",
        "DELETE FROM sec.t WHERE EXISTS (SELECT 1 FROM pub.x WHERE a = 77)",
        "DELETE FROM sec.t LIMIT 0",
    ] {
        ok(&mut upd, sql);
    }
    let prepared = upd
        .prepare_statement("UPDATE sec.t SET n = 1 WHERE secret = ?")
        .expect_err("prepared");
    assert_eq!(prepared.errno, 1143, "{prepared:?}");
    // With SELECT everything goes.
    server.root(&["GRANT SELECT ON sec.t TO upd@'127.0.0.1'"]);
    ok(
        &mut upd,
        "UPDATE sec.t SET n = n + 1 WHERE secret LIKE 'a%'",
    );
}

/// A trigger may use `NEW` and `OLD`, which its definer's `TRIGGER` right covers.
/// What MySQL 8.4.10 allows: such a view reads its tables with the rights of the caller, through
/// further views of the kind up to one that has the rights of its definer.
#[test]
fn an_invoker_view_needs_the_rights_of_its_caller() {
    let server = Server::new();
    server.root(&[
        "CREATE SQL SECURITY INVOKER VIEW pub.vi AS SELECT id, secret, n FROM sec.t",
        "CREATE SQL SECURITY DEFINER VIEW pub.vd AS SELECT id, secret, n FROM sec.t",
        "CREATE VIEW pub.vdi AS SELECT * FROM pub.vi",
        "CREATE SQL SECURITY INVOKER VIEW pub.vid AS SELECT * FROM pub.vd",
        "CREATE SQL SECURITY INVOKER VIEW pub.vii AS SELECT * FROM pub.vi",
        "CREATE SQL SECURITY INVOKER VIEW pub.vsub AS
         SELECT a FROM pub.x WHERE a IN (SELECT id FROM sec.t)",
        "CREATE SQL SECURITY INVOKER VIEW pub.own AS SELECT a FROM pub.x",
    ]);
    let mut u = server.user("inv", &["ALL ON pub.*"]);
    let lacks = |view: &str| {
        format!(
            "View '{view}' references invalid table(s) or column(s) or function(s) or \
             definer/invoker of view lack rights to use them"
        )
    };
    for view in ["vd", "vdi", "vid"] {
        assert_eq!(
            cell(&mut u, &format!("SELECT COUNT(*) FROM pub.{view}")),
            "3"
        );
    }
    assert_eq!(cell(&mut u, "SELECT COUNT(*) FROM pub.own"), "2");
    for view in ["vi", "vii", "vsub"] {
        let name = format!("pub.{view}");
        for sql in [
            format!("SELECT * FROM {name}"),
            format!("SELECT 1 UNION SELECT COUNT(*) FROM {name}"),
            format!("SELECT (SELECT COUNT(*) FROM {name})"),
            format!("WITH c AS (SELECT * FROM {name}) SELECT * FROM c"),
            format!("SELECT * FROM pub.x WHERE EXISTS (SELECT 1 FROM {name})"),
            format!("EXPLAIN SELECT * FROM {name}"),
            format!("DO (SELECT COUNT(*) FROM {name})"),
            format!("SET @a = (SELECT COUNT(*) FROM {name})"),
            format!("INSERT INTO pub.x SELECT 9, COUNT(*) FROM {name}"),
            format!("CREATE TABLE pub.copy AS SELECT * FROM {name}"),
            format!("UPDATE pub.x SET b = (SELECT COUNT(*) FROM {name})"),
            format!("UPDATE pub.x JOIN {name} v SET x.b = 1"),
            format!("DELETE FROM pub.x WHERE a = (SELECT COUNT(*) FROM {name})"),
            // The view that the user makes would read with the rights of the administrator.
            format!("CREATE VIEW pub.mine AS SELECT * FROM {name}"),
            format!("PREPARE p FROM 'SELECT * FROM {name}'"),
        ] {
            denied(&mut u, &sql, 1356, &lacks(&name));
        }
    }
    for sql in [
        "UPDATE pub.vi SET n = 1",
        "UPDATE pub.vi SET n = 1 WHERE id = 1",
        "DELETE FROM pub.vi WHERE secret LIKE 'a%'",
    ] {
        denied(&mut u, sql, 1356, &lacks("pub.vi"));
    }
    // A statement prepared before the rights were taken away is checked when it runs.
    server.root(&["GRANT SELECT ON sec.t TO 'inv'@'127.0.0.1'"]);
    for view in ["vi", "vii"] {
        assert_eq!(
            cell(&mut u, &format!("SELECT COUNT(*) FROM pub.{view}")),
            "3"
        );
    }
    assert_eq!(cell(&mut u, "SELECT COUNT(*) FROM pub.vsub"), "2");
    ok(&mut u, "PREPARE p FROM 'SELECT COUNT(*) FROM pub.vi'");
    assert_eq!(cell(&mut u, "EXECUTE p"), "3");
    server.root(&["REVOKE SELECT ON sec.t FROM 'inv'@'127.0.0.1'"]);
    denied(&mut u, "EXECUTE p", 1356, &lacks("pub.vi"));
    // Replacing the view changes whose rights count, at once and for open sessions.
    server.root(&["CREATE OR REPLACE VIEW pub.vi AS SELECT id FROM sec.t"]);
    assert_eq!(cell(&mut u, "SELECT COUNT(*) FROM pub.vi"), "3");
    server.root(&["CREATE OR REPLACE SQL SECURITY INVOKER VIEW pub.vi AS SELECT id FROM sec.t"]);
    denied(
        &mut u,
        "SELECT COUNT(*) FROM pub.vi",
        1356,
        &lacks("pub.vi"),
    );
}

#[test]
fn an_invoker_view_stays_one() {
    let dir = TempDir::new();
    let copy = TempDir::new();
    let check = |s: &mut Session| {
        let shown = |view: &str| {
            format!(
                "SELECT security_type FROM information_schema.views WHERE table_name = '{view}'"
            )
        };
        for (view, kind) in [
            ("i", "INVOKER"),
            ("c", "INVOKER"),
            ("t", "INVOKER"),
            ("d", "DEFINER"),
        ] {
            assert_eq!(cell(s, &shown(view)), kind, "{view}");
        }
        let Ok(QueryOutput::Rows { rows, .. }) = s.execute_one("SHOW CREATE VIEW i") else {
            panic!("SHOW CREATE VIEW");
        };
        assert!(format!("{:?}", rows[0][1]).contains("SQL SECURITY INVOKER VIEW"));
        let checked = s.execute_one("INSERT INTO c VALUES (-1)").unwrap_err();
        assert_eq!(checked.errno, 1369);
        assert!(s.execute_one("UPDATE t SET a = 1").is_err());
    };
    let mut s = Session::open(&dir.0).unwrap();
    for sql in [
        "CREATE TABLE x (a INT PRIMARY KEY)",
        "CREATE SQL SECURITY INVOKER VIEW i AS SELECT a FROM x",
        "CREATE SQL SECURITY INVOKER VIEW c AS SELECT a FROM x WHERE a > 0 WITH CHECK OPTION",
        "CREATE ALGORITHM=TEMPTABLE SQL SECURITY INVOKER VIEW t AS SELECT a FROM x",
        "CREATE VIEW d AS SELECT a FROM x",
    ] {
        ok(&mut s, sql);
    }
    check(&mut s);
    drop(s);
    check(&mut Session::open(&dir.0).unwrap());
    let dump = rustsql::export_logical_sql_from_dir(&dir.0).unwrap();
    let mut s = Session::open(&copy.0).unwrap();
    rustsql::import_logical_sql(&mut s, &dump).unwrap();
    check(&mut s);
}

#[test]
fn a_trigger_statement_may_use_new_without_select_on_its_target() {
    let server = Server::new();
    let mut own = server.user("own", &["ALL ON pub.*", "INSERT, UPDATE ON sec.t"]);
    ok(
        &mut own,
        "CREATE TRIGGER pub.tr AFTER INSERT ON pub.x FOR EACH ROW \
         UPDATE sec.t SET n = NEW.a + (SELECT COUNT(*) FROM pub.x WHERE b < NEW.b)",
    );
    ok(&mut own, "INSERT INTO pub.x VALUES (5, 5)");
    let mut root = server.session("root", "127.0.0.1");
    assert_eq!(cell(&mut root, "SELECT MAX(n) FROM sec.t"), "7");
}

/// `IF NOT EXISTS` on a table that exists does not skip the check of the query.
#[test]
fn create_table_if_not_exists_as_select_needs_select() {
    let server = Server::new();
    let mut own = server.user("own", &["ALL ON pub.*"]);
    denied(
        &mut own,
        "CREATE TABLE IF NOT EXISTS pub.x AS SELECT * FROM sec.t",
        1142,
        "SELECT command denied to user 'own'@'127.0.0.1' for table 't'",
    );
    ok(&mut own, "CREATE TABLE IF NOT EXISTS pub.x (a INT)");
}

#[test]
fn show_create_database_needs_a_privilege_on_it() {
    let server = Server::new();
    let mut own = server.user("own", &["ALL ON pub.*"]);
    denied(
        &mut own,
        "SHOW CREATE DATABASE sec",
        1044,
        "Access denied for user 'own'@'127.0.0.1' to database 'sec'",
    );
    denied(
        &mut own,
        "SHOW CREATE DATABASE nosuch",
        1044,
        "Access denied for user 'own'@'127.0.0.1' to database 'nosuch'",
    );
    ok(&mut own, "SHOW CREATE DATABASE pub");
    denied(
        &mut own,
        "SHOW CREATE DATABASE information_schema",
        1044,
        "Access denied for user 'own'@'127.0.0.1' to database 'information_schema'",
    );
}

/// Reads the greeting of a server and then what it sends until it closes the connection.
fn read_to_end(stream: &mut TcpStream) -> Vec<u8> {
    let mut all = Vec::new();
    let _ = stream.read_to_end(&mut all);
    all
}

/// A client that does not log in loses its connection, also if it sends a byte now and then, so
/// that strangers cannot keep all connections for themselves.
#[test]
fn a_client_that_does_not_log_in_is_dropped() {
    let config = ServerConfig::new(0, "root", "Root#1234", "app")
        .with_max_connections(2)
        .with_connect_timeout(Duration::from_millis(600));
    let server = LoopbackServer::bind(config).expect("server");
    let connect = || {
        let stream = TcpStream::connect(("127.0.0.1", server.port())).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        stream
    };
    let started = Instant::now();
    let mut silent = connect();
    let mut dripping = connect();
    let drip = {
        let mut stream = dripping.try_clone().unwrap();
        thread::spawn(move || {
            // The header of a packet of 200 bytes, then its bytes one at a time.
            let mut sent = stream.write_all(&[200, 0, 0, 1]);
            for _ in 0..100 {
                if sent.is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
                sent = stream.write_all(&[0]);
            }
        })
    };
    for stream in [&mut silent, &mut dripping] {
        let got = read_to_end(stream);
        let text = String::from_utf8_lossy(&got);
        assert!(
            text.contains("08S01Got timeout reading communication packets"),
            "{text:?}"
        );
    }
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(500) && took < Duration::from_secs(8),
        "{took:?}"
    );
    drip.join().unwrap();
    // Their places are free again.
    let deadline = Instant::now() + Duration::from_secs(5);
    while server.active_connections() > 0 {
        assert!(Instant::now() < deadline, "connections still open");
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn mode(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The files with the data are not readable for other accounts of the machine.
#[cfg(unix)]
#[test]
fn data_files_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new();
    let data = dir.0.join("data");
    let files = ["rustsql.db", "rustsql.wal", "rustsql.lock"];
    drop(SharedCatalog::open(&data).expect("create"));
    assert_eq!(mode(&data), 0o700);
    for name in files {
        assert_eq!(mode(&data.join(name)), 0o600, "{name}");
        // What an older version made.
        let old = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(data.join(name), old).unwrap();
    }
    drop(SharedCatalog::open(&data).expect("open"));
    for name in files {
        assert_eq!(mode(&data.join(name)), 0o640, "{name}");
    }
}

/// MySQL makes the files of `INTO OUTFILE` unreadable for other accounts.
#[cfg(unix)]
#[test]
fn outfile_is_not_readable_for_everyone() {
    let dir = TempDir::new();
    let out = dir.0.join("priv");
    std::fs::create_dir_all(&out).unwrap();
    let config = ServerConfig::new(0, "root", "Root#1234", "app").with_secure_file_priv(&out);
    let server = LoopbackServer::bind(config).expect("server");
    let mut root = Client::connect(server.port(), "root", "Root#1234");
    for sql in [
        "GRANT SUPER ON *.* TO root@'127.0.0.1'",
        "SELECT 1 INTO OUTFILE 'one.txt'",
    ] {
        let reply = root.query(sql);
        assert_eq!(reply[0], 0x00, "{}", String::from_utf8_lossy(&reply));
    }
    assert_eq!(mode(&out.join("one.txt")), 0o640);
}

/// InnoDB's limit. Without one, the check for equal names takes time quadratic in a number that the
/// client chooses.
#[test]
fn a_table_has_at_most_1017_columns() {
    let mut s = Session::with_shared_catalog(SessionConfig::default(), SharedCatalog::new());
    let columns = |n: usize| {
        let columns: Vec<String> = (0..n).map(|i| format!("c{i} INT")).collect();
        columns.join(", ")
    };
    ok(&mut s, "CREATE DATABASE d");
    ok(&mut s, &format!("CREATE TABLE d.t ({})", columns(1017)));
    for sql in [
        "ALTER TABLE d.t ADD COLUMN x INT",
        &format!("CREATE TABLE d.u ({})", columns(1018)),
    ] {
        denied(&mut s, sql, 1117, "Too many columns");
    }
}
