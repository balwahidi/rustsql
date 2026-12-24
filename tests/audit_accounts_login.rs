//! Who gets in, with what password, and what is open then. Error numbers and messages come from
//! MySQL 8.4.10.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use rustsql::protocol::CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS;
use rustsql::{LoopbackServer, ServerConfig};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, ServerError, TempDir};

fn server() -> LoopbackServer {
    LoopbackServer::bind(ServerConfig::new(0, "root", "root", "app")).unwrap()
}

fn root(server: &LoopbackServer) -> Client {
    Login::new("root", "root").connect(server.port()).unwrap()
}

#[track_caller]
fn refused(login: &Login<'_>, port: u16, errno: u16, message: &str) {
    match login.connect(port) {
        Ok(_) => panic!("{} was let in", login.user),
        Err(ServerError(number, _, text)) => {
            assert_eq!((number, text.as_str()), (errno, message));
        }
    }
}

/// The configured default database is open to those who have a right on it, and nobody else.
#[test]
fn the_default_database_is_not_open_to_every_account() {
    let server = server();
    let mut root = root(&server);
    root.ok("CREATE TABLE app.t (a INT PRIMARY KEY)");
    root.ok("CREATE USER u IDENTIFIED BY 'p'");
    refused(
        &Login::new("u", "p").db("app"),
        server.port(),
        1044,
        "Access denied for user 'u'@'%' to database 'app'",
    );
    let mut u = Login::new("u", "p").connect(server.port()).unwrap();
    assert_eq!(u.cell("SELECT DATABASE()"), "NULL");
    u.denied("SHOW TABLES", 1046, "No database selected");
    u.denied(
        "USE app",
        1044,
        "Access denied for user 'u'@'%' to database 'app'",
    );
    assert_eq!(u.cell("SELECT CURRENT_USER()"), "u@%");
    root.ok("GRANT SELECT ON app.t TO u");
    u.ok("USE app");
    u.ok("SELECT * FROM t");
}

#[test]
fn a_locked_account_does_not_log_in() {
    let server = server();
    let mut root = root(&server);
    root.ok("CREATE USER u IDENTIFIED BY 'p' ACCOUNT LOCK");
    let login = Login::new("u", "p");
    refused(
        &login,
        server.port(),
        3118,
        "Access denied for user 'u'@'127.0.0.1'. Account is locked.",
    );
    // Only the owner of the password learns that.
    refused(
        &Login::new("u", "wrong"),
        server.port(),
        1045,
        "Access denied for user 'u'@'127.0.0.1' (using password: YES)",
    );
    root.ok("ALTER USER u ACCOUNT UNLOCK");
    login.connect(server.port()).unwrap();
}

#[test]
fn an_expired_password_is_changed_before_anything_else() {
    let server = server();
    let mut root = root(&server);
    root.ok("CREATE USER u IDENTIFIED BY 'p' PASSWORD EXPIRE");
    refused(
        &Login::new("u", "p"),
        server.port(),
        1862,
        "Your password has expired. To log in you must change it using a client that supports \
         expired passwords.",
    );
    let mut u = Login::new("u", "p")
        .caps(CLIENT_CAN_HANDLE_EXPIRED_PASSWORDS)
        .connect(server.port())
        .unwrap();
    let reset =
        "You must reset your password using ALTER USER statement before executing this statement.";
    u.denied("SELECT 1", 1820, reset);
    u.denied("SHOW GRANTS", 1820, reset);
    // COM_STMT_PREPARE and COM_INIT_DB lead no way around it.
    for (command, argument) in [(0x16, &b"SELECT 1"[..]), (0x02, b"information_schema")] {
        u.command(command, argument);
        match u.reply().0 {
            Reply::Err(ServerError(errno, _, _)) => assert_eq!(errno, 1820),
            reply => panic!("{command:#x}: {reply:?}"),
        }
    }
    u.ok("ALTER USER USER() IDENTIFIED BY 'q'");
    assert_eq!(u.cell("SELECT 1"), "1");
    Login::new("u", "q").connect(server.port()).unwrap();
}

#[test]
fn set_password_changes_the_password_at_once() {
    let server = server();
    let mut root = root(&server);
    root.ok("CREATE USER u IDENTIFIED BY 'p'");
    let mut u = Login::new("u", "p").connect(server.port()).unwrap();
    u.ok("SET PASSWORD = 'q'");
    assert_eq!(
        Login::new("u", "p").connect(server.port()).err().unwrap().0,
        1045
    );
    root.ok("SET PASSWORD FOR u = 'r'");
    Login::new("u", "r").connect(server.port()).unwrap();
    root.denied(
        "SET PASSWORD FOR nobody = 'r'",
        1133,
        "Can't find any matching row in the user table",
    );
    // A connection that was open keeps working, as in MySQL.
    assert_eq!(u.cell("SELECT 1"), "1");
}

/// One connection more than `max_connections` is for an administrator.
#[test]
fn an_administrator_gets_in_when_all_connections_are_used() {
    let config = ServerConfig::new(0, "root", "root", "app").with_max_connections(3);
    let server = LoopbackServer::bind(config).unwrap();
    let port = server.port();
    let mut admin = root(&server);
    admin.ok("CREATE USER u IDENTIFIED BY 'p', ca IDENTIFIED BY 'p'");
    admin.ok("GRANT CONNECTION_ADMIN ON *.* TO ca");
    let ordinary = Login::new("u", "p");
    let first = ordinary.connect(port).unwrap();
    let _second = ordinary.connect(port).unwrap();
    refused(&ordinary, port, 1040, "Too many connections");
    // A refused connection counts until it is closed, so there may be no room for this one at
    // first. Without the password there is nothing to learn about the server.
    let start = Instant::now();
    while Login::new("u", "bad").connect(port).err().unwrap().0 != 1045 {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut spare = connect_soon(&Login::new("ca", "p"), port);
    assert_eq!(spare.cell("SELECT 1"), "1");
    refused(
        &Login::new("root", "root"),
        port,
        1040,
        "Too many connections",
    );
    drop(first);
    drop(spare);
    connect_soon(&ordinary, port);
}

/// A connection that is just being closed still counts, for a moment.
fn connect_soon(login: &Login<'_>, port: u16) -> Client {
    let start = Instant::now();
    loop {
        match login.connect(port) {
            Ok(client) => return client,
            Err(err) if start.elapsed() > Duration::from_secs(10) => panic!("{err:?}"),
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// An account that always uses TLS has a salted hash, and sends the password itself, over TLS.
#[test]
fn a_salted_password_is_checked_over_tls() {
    let dir = TempDir::new("accounts_tls");
    let (cert, key) = dir.tls_files();
    let data = dir.path().join("data");
    let config = ServerConfig::new(0, "root", "root", "app")
        .with_data_dir(&data)
        .with_tls_files(cert, key);
    let mut server = LoopbackServer::bind(config.clone()).unwrap();
    let mut admin = root(&server);
    admin.ok("CREATE USER s1 IDENTIFIED BY 'same', s2 IDENTIFIED BY 'same' REQUIRE SSL");
    admin.ok("CREATE USER plain IDENTIFIED BY 'same'");
    // What the server has just seen it does not ask for again.
    let known = Login::new("s1", "same").tls().connect(server.port());
    assert!(!known.unwrap().full_login);
    drop(admin);
    server.shutdown();
    drop(server);

    let server = LoopbackServer::bind(config).unwrap();
    let port = server.port();
    let mut admin = root(&server);
    let denied = "Access denied for user 's1'@'127.0.0.1' (using password: YES)";
    refused(&Login::new("s1", "wrong").tls(), port, 1045, denied);
    refused(&Login::new("s1", "same"), port, 1045, denied);
    for full_login in [true, false] {
        let mut s1 = Login::new("s1", "same").tls().connect(port).unwrap();
        assert_eq!(s1.full_login, full_login);
        assert_eq!(s1.cell("SELECT CURRENT_USER()"), "s1@%");
    }
    refused(&Login::new("s1", "wrong").tls(), port, 1045, denied);
    refused(&Login::new("s1", "same"), port, 1045, denied);
    let plain = Login::new("plain", "same").tls().connect(port).unwrap();
    assert!(!plain.full_login);

    // The hash that a stranger could look up in a table is only there where it must be.
    let stored = std::fs::read(data.join("rustsql.auth")).unwrap();
    let fast = rustsql::auth::compute_password_stage2("same");
    let count = stored.windows(32).filter(|w| *w == fast).count();
    assert_eq!(count, 1, "only the account without REQUIRE SSL");

    admin.ok("SET PASSWORD FOR s1 = 'new'");
    refused(&Login::new("s1", "same").tls(), port, 1045, denied);
    Login::new("s1", "new").tls().connect(port).unwrap();
    // Without the requirement the server would need the other hash, which it does not have.
    assert!(matches!(
        admin.query("ALTER USER s2 REQUIRE NONE"),
        Reply::Err(ServerError(1235, _, _))
    ));
    admin.ok("ALTER USER s2 IDENTIFIED BY 'other' REQUIRE NONE");
    Login::new("s2", "other").connect(port).unwrap();
}

/// `KILL` reaches the threads of others with `CONNECTION_ADMIN`, but never those of `SUPER`.
#[test]
fn kill_needs_a_right_over_the_other_account() {
    let server = server();
    let port = server.port();
    let mut admin = root(&server);
    admin.ok("CREATE USER u IDENTIFIED BY 'p', w IDENTIFIED BY 'p', ca IDENTIFIED BY 'p'");
    admin.ok("GRANT CONNECTION_ADMIN ON *.* TO ca");
    let mut u = Login::new("u", "p").connect(port).unwrap();
    let mut u2 = Login::new("u", "p").connect(port).unwrap();
    let mut w = Login::new("w", "p").connect(port).unwrap();
    let mut ca = Login::new("ca", "p").connect(port).unwrap();
    let id = |client: &mut Client| client.cell("SELECT CONNECTION_ID()");
    let (u_id, u2_id, admin_id) = (id(&mut u), id(&mut u2), id(&mut admin));

    w.denied(
        &format!("KILL {u_id}"),
        1095,
        &format!("You are not owner of thread {u_id}"),
    );
    u.ok(&format!("KILL {u2_id}"));
    ca.ok(&format!("KILL {u_id}"));
    assert!(
        ca.query(&format!("KILL {admin_id}"))
            != Reply::Ok {
                affected: 0,
                warnings: 0,
                info: String::new()
            }
    );
    assert_eq!(admin.cell("SELECT 1"), "1");

    // PROCESS shows the threads of everybody, its absence one's own.
    let threads = |client: &mut Client| match client.ok("SHOW PROCESSLIST") {
        Reply::Rows { rows, .. } => rows.len(),
        reply => panic!("{reply:?}"),
    };
    assert_eq!(threads(&mut w), 1);
    admin.ok("GRANT PROCESS ON *.* TO w");
    assert!(threads(&mut w) >= 3);
}
