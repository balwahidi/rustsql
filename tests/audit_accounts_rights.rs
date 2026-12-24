//! The rights of accounts: which there are, who may hand them on, and what each of them allows.
//! Error numbers and messages come from MySQL 8.4.10.
#![forbid(unsafe_code)]

use rustsql::auth::AccountStore;
use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog, Value};

#[path = "support/wire.rs"]
mod wire;
use wire::TempDir;

struct Server {
    catalog: SharedCatalog,
    accounts: AccountStore,
}

impl Server {
    /// `d.t(a, b, c)`, `d.p(id)` and `d.v`, a view of `d.t`.
    fn new() -> Self {
        Self::with_accounts(AccountStore::new_in_memory("root", "root").unwrap())
    }

    fn with_accounts(accounts: AccountStore) -> Self {
        let server = Self {
            catalog: SharedCatalog::new(),
            accounts,
        };
        server.root(&[
            "CREATE DATABASE d",
            "CREATE DATABASE other",
            "CREATE TABLE d.t (a INT PRIMARY KEY, b INT, c INT)",
            "INSERT INTO d.t VALUES (1, 2, 3)",
            "CREATE TABLE d.p (id INT PRIMARY KEY)",
            "CREATE VIEW d.v AS SELECT a, b FROM d.t",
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

    #[track_caller]
    fn root(&self, sqls: &[&str]) {
        let mut root = self.session("root", "127.0.0.1");
        for sql in sqls {
            ok(&mut root, sql);
        }
    }

    /// A session of the new account `user@%` with `grants`.
    fn user(&self, user: &str, grants: &[&str]) -> Session {
        self.root(&[&format!("CREATE USER {user} IDENTIFIED BY 'p'")]);
        for grant in grants {
            self.root(&[&format!(
                "GRANT {}",
                grant.replace("$", &format!("TO {user}"))
            )]);
        }
        self.session(user, "%")
    }

    fn grants(&self, account: &str) -> Vec<String> {
        let mut root = self.session("root", "127.0.0.1");
        column(&mut root, &format!("SHOW GRANTS FOR {account}"))
    }
}

#[track_caller]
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

/// The values of the first column.
#[track_caller]
fn column(s: &mut Session, sql: &str) -> Vec<String> {
    match ok(s, sql) {
        QueryOutput::Rows { rows, .. } => (rows.iter())
            .map(|row| match &row[0] {
                Value::Null => "NULL".to_owned(),
                other => other.to_string(),
            })
            .collect(),
        other => panic!("{sql}: {other:?}"),
    }
}

#[test]
fn grants_are_listed_as_in_mysql() {
    let server = Server::new();
    server.root(&[
        "CREATE USER u IDENTIFIED BY 'p'",
        "GRANT CREATE USER, PROCESS, LOCK TABLES, CONNECTION_ADMIN ON *.* TO u",
        "GRANT CREATE TEMPORARY TABLES, LOCK TABLES, CREATE VIEW, SHOW VIEW, REFERENCES ON d.* TO u",
        "GRANT SELECT (a, b), INSERT (b), DELETE ON d.t TO u",
    ]);
    assert_eq!(
        server.grants("u"),
        [
            "GRANT PROCESS, LOCK TABLES, CREATE USER ON *.* TO `u`@`%`",
            "GRANT CONNECTION_ADMIN ON *.* TO `u`@`%`",
            "GRANT REFERENCES, CREATE TEMPORARY TABLES, LOCK TABLES, CREATE VIEW, SHOW VIEW ON `d`.* TO `u`@`%`",
            "GRANT SELECT (`a`, `b`), INSERT (`b`), DELETE ON `d`.`t` TO `u`@`%`",
        ]
    );
    server.root(&[
        "REVOKE PROCESS, CONNECTION_ADMIN ON *.* FROM u",
        "REVOKE LOCK TABLES, CREATE VIEW ON d.* FROM u",
        "REVOKE SELECT (a) ON d.t FROM u",
    ]);
    assert_eq!(
        server.grants("u"),
        [
            "GRANT LOCK TABLES, CREATE USER ON *.* TO `u`@`%`",
            "GRANT REFERENCES, CREATE TEMPORARY TABLES, SHOW VIEW ON `d`.* TO `u`@`%`",
            "GRANT SELECT (`b`), INSERT (`b`), DELETE ON `d`.`t` TO `u`@`%`",
        ]
    );
    server.root(&["REVOKE ALL PRIVILEGES, GRANT OPTION FROM u"]);
    assert_eq!(server.grants("u"), ["GRANT USAGE ON *.* TO `u`@`%`"]);
}

/// A host needs no quotes, whatever it looks like, and its case does not matter.
#[test]
fn the_host_of_an_account_is_written_as_in_mysql() {
    let server = Server::new();
    server.root(&[
        "CREATE USER a@127.0.0.1 IDENTIFIED BY 'p', b@LocalHost IDENTIFIED BY 'p'",
        "CREATE USER 'c'@'LOCALHOST' IDENTIFIED BY 'p', d@1host.x IDENTIFIED BY 'p'",
        "GRANT SELECT ON d.t TO b@localhost, 'c'@localhost",
    ]);
    assert_eq!(
        server.grants("a@127.0.0.1"),
        ["GRANT USAGE ON *.* TO `a`@`127.0.0.1`"]
    );
    assert_eq!(
        server.grants("c@Localhost")[1],
        "GRANT SELECT ON `d`.`t` TO `c`@`localhost`"
    );
    assert!(server.accounts.account_exists("d", "1host.x"));
    let mut root = server.session("root", "127.0.0.1");
    for sql in [
        "CREATE USER e@my-host.x IDENTIFIED BY 'p'",
        "CREATE USER e@ localhost IDENTIFIED BY 'p'",
        "CREATE USER e@::1 IDENTIFIED BY 'p'",
    ] {
        assert_eq!(root.execute_one(sql).expect_err(sql).errno, 1064, "{sql}");
    }
}

/// A privilege exists on some levels only, and names something that exists.
#[test]
fn a_privilege_is_refused_where_it_does_not_exist() {
    let server = Server::new();
    server.root(&["CREATE USER u IDENTIFIED BY 'p'"]);
    let mut root = server.session("root", "127.0.0.1");
    let global = "Incorrect usage of DB GRANT and GLOBAL PRIVILEGES";
    let illegal = "Illegal GRANT/REVOKE command; please consult the manual to see which privileges can be used";
    denied(&mut root, "GRANT PROCESS ON d.* TO u", 1221, global);
    denied(&mut root, "GRANT CREATE USER ON d.* TO u", 1221, global);
    denied(&mut root, "GRANT PROCESS ON d.t TO u", 1144, illegal);
    denied(&mut root, "GRANT LOCK TABLES ON d.t TO u", 1144, illegal);
    denied(&mut root, "GRANT SELECT (a) ON d.* TO u", 1144, illegal);
    denied(
        &mut root,
        "GRANT CONNECTION_ADMIN ON d.* TO u",
        3619,
        "Illegal privilege level specified for CONNECTION_ADMIN",
    );
    denied(
        &mut root,
        "GRANT SELECT (nosuch) ON d.t TO u",
        1054,
        "Unknown column 'nosuch' in 't'",
    );
    denied(
        &mut root,
        "GRANT SELECT ON d.nosuch TO u",
        1146,
        "Table 'd.nosuch' doesn't exist",
    );
    ok(&mut root, "GRANT CREATE ON d.nosuch TO u");
    denied(
        &mut root,
        "GRANT SELECT ON d.t TO nobody",
        1410,
        "You are not allowed to create a user with GRANT",
    );
}

/// Whoever hands on privileges needs them, and `GRANT OPTION`, on that very object.
#[test]
fn a_grantor_hands_on_only_what_it_has() {
    let server = Server::new();
    let mut u = server.user(
        "u",
        &["SELECT ON d.* $ WITH GRANT OPTION", "DELETE ON d.t $"],
    );
    server.root(&["CREATE USER w IDENTIFIED BY 'p'"]);
    ok(&mut u, "GRANT SELECT ON d.* TO w");
    ok(&mut u, "GRANT SELECT ON d.t TO w");
    ok(&mut u, "GRANT SELECT (a) ON d.t TO w");
    ok(&mut u, "GRANT DELETE ON d.t TO w");
    denied(
        &mut u,
        "GRANT INSERT ON d.* TO w",
        1044,
        "Access denied for user 'u'@'%' to database 'd'",
    );
    denied(
        &mut u,
        "GRANT INSERT ON d.t TO w",
        1142,
        "INSERT command denied to user 'u'@'%' for table 't'",
    );
    denied(
        &mut u,
        "GRANT SELECT ON *.* TO w",
        1045,
        "Access denied for user 'u'@'%' (using password: YES)",
    );
    assert!(u.execute_one("GRANT SELECT ON other.* TO w").is_err());
}

/// `GRANT OPTION` or `CREATE USER` on `*.*` does not lead to an account with more rights.
#[test]
fn only_super_changes_an_account_that_has_super() {
    let server = Server::new();
    let mut u = server.user("u", &["SELECT, CREATE USER ON *.* $ WITH GRANT OPTION"]);
    server.root(&[
        "CREATE USER boss IDENTIFIED BY 'p'",
        "GRANT ALL ON *.* TO boss WITH GRANT OPTION",
        "CREATE USER w IDENTIFIED BY 'p'",
    ]);
    for sql in [
        "ALTER USER boss IDENTIFIED BY 'mine'",
        "SET PASSWORD FOR boss = 'mine'",
        "ALTER USER boss ACCOUNT LOCK",
        "DROP USER boss",
        "RENAME USER boss TO b2",
        "ALTER USER root@127.0.0.1 IDENTIFIED BY 'mine'",
    ] {
        let err = u.execute_one(sql).expect_err(sql);
        assert_eq!(err.errno, 1227, "{sql}: {}", err.message);
    }
    ok(&mut u, "ALTER USER w IDENTIFIED BY 'q'");
    ok(&mut u, "RENAME USER w TO w2");
    ok(&mut u, "DROP USER w2");
    // With GRANT OPTION alone there is no right to change accounts at all.
    let mut g = server.user("g", &["SELECT ON *.* $ WITH GRANT OPTION"]);
    denied(
        &mut g,
        "ALTER USER boss IDENTIFIED BY 'mine'",
        1227,
        "Access denied; you need (at least one of) the CREATE USER privilege(s) for this operation",
    );
    denied(
        &mut g,
        "CREATE USER x IDENTIFIED BY 'x'",
        1227,
        "Access denied; you need (at least one of) the CREATE USER privilege(s) for this operation",
    );
}

#[test]
fn views_have_privileges_of_their_own() {
    let server = Server::new();
    let mut u = server.user("u", &["SELECT, CREATE ON d.* $"]);
    denied(
        &mut u,
        "CREATE VIEW d.w AS SELECT 1",
        1142,
        "CREATE VIEW command denied to user 'u'@'%' for table 'w'",
    );
    denied(
        &mut u,
        "SHOW CREATE VIEW d.v",
        1142,
        "SHOW VIEW command denied to user 'u'@'%' for table 'v'",
    );
    denied(
        &mut u,
        "EXPLAIN SELECT * FROM d.v",
        1345,
        "EXPLAIN/SHOW can not be issued; lacking privileges for underlying table",
    );
    assert_eq!(column(&mut u, "SELECT a FROM d.v"), ["1"]);
    server.root(&["GRANT CREATE VIEW, SHOW VIEW ON d.* TO u"]);
    ok(&mut u, "CREATE VIEW d.w AS SELECT 1");
    ok(&mut u, "SHOW CREATE VIEW d.v");
    ok(&mut u, "EXPLAIN SELECT * FROM d.v");
    denied(
        &mut u,
        "CREATE OR REPLACE VIEW d.w AS SELECT 2",
        1142,
        "DROP command denied to user 'u'@'%' for table 'w'",
    );

    // SHOW VIEW without a right on the table below: the view is shown, but not how it is read.
    let mut r = server.user("r", &["SELECT, SHOW VIEW ON d.v $"]);
    ok(&mut r, "SHOW CREATE VIEW d.v");
    denied(
        &mut r,
        "EXPLAIN SELECT * FROM d.v",
        1345,
        "EXPLAIN/SHOW can not be issued; lacking privileges for underlying table",
    );
}

#[test]
fn a_foreign_key_needs_references_and_lock_tables_its_own_right() {
    let server = Server::new();
    let mut u = server.user("u", &["SELECT, CREATE, ALTER ON d.* $"]);
    denied(
        &mut u,
        "CREATE TABLE d.c (id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES d.p (id))",
        1142,
        "REFERENCES command denied to user 'u'@'%' for table 'd.p'",
    );
    denied(
        &mut u,
        "LOCK TABLES d.t READ",
        1044,
        "Access denied for user 'u'@'%' to database 'd'",
    );
    server.root(&[
        "GRANT REFERENCES ON d.p TO u",
        "GRANT LOCK TABLES ON d.* TO u",
    ]);
    ok(
        &mut u,
        "CREATE TABLE d.c (id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES d.p (id))",
    );
    ok(&mut u, "LOCK TABLES d.t READ");
    ok(&mut u, "UNLOCK TABLES");

    let mut l = server.user("l", &["LOCK TABLES ON d.* $"]);
    denied(
        &mut l,
        "LOCK TABLES d.t READ",
        1142,
        "SELECT command denied to user 'l'@'%' for table 't'",
    );
}

#[test]
fn a_column_privilege_opens_that_column_only() {
    let server = Server::new();
    let mut u = server.user("u", &["SELECT (a, b), INSERT (a), UPDATE (b) ON d.t $"]);
    let select_c = "SELECT command denied to user 'u'@'%' for column 'c' in table 't'";
    let update_c = "UPDATE command denied to user 'u'@'%' for column 'c' in table 't'";
    let insert_c = "INSERT command denied to user 'u'@'%' for column 'c' in table 't'";
    let select_t = "SELECT command denied to user 'u'@'%' for table 't'";
    assert_eq!(column(&mut u, "SELECT b FROM d.t WHERE a = 1"), ["2"]);
    assert_eq!(column(&mut u, "SELECT COUNT(*) FROM d.t"), ["1"]);
    denied(&mut u, "SELECT c FROM d.t", 1143, select_c);
    denied(&mut u, "SELECT * FROM d.t", 1142, select_t);
    for sql in [
        "SELECT a FROM d.t WHERE c = 3",
        "SELECT a FROM d.t ORDER BY c",
        "SELECT a FROM d.t GROUP BY a HAVING MAX(c) > 0",
        "SELECT a, ROW_NUMBER() OVER (ORDER BY c) FROM d.t",
        "SELECT (SELECT c FROM d.t LIMIT 1)",
        "SELECT x.a FROM d.t x JOIN d.t y ON x.a = y.c",
        "WITH q AS (SELECT c AS a FROM d.t) SELECT a FROM q",
        "SELECT a FROM d.t UNION SELECT c FROM d.t",
        "UPDATE d.t SET b = c",
        "UPDATE d.t SET b = 1 WHERE c = 3",
        "INSERT INTO d.t (a) SELECT c + 10 FROM d.t",
    ] {
        let err = u.execute_one(sql).expect_err(sql);
        assert_eq!((err.errno, err.message.as_str()), (1143, select_c), "{sql}");
    }
    denied(&mut u, "UPDATE d.t SET c = 1", 1143, update_c);
    denied(
        &mut u,
        "INSERT INTO d.t (a, c) VALUES (5, 5)",
        1143,
        insert_c,
    );
    denied(
        &mut u,
        "DELETE FROM d.t",
        1142,
        "DELETE command denied to user 'u'@'%' for table 't'",
    );
    ok(&mut u, "UPDATE d.t SET b = b + 1 WHERE a = 1");
    ok(&mut u, "INSERT INTO d.t (a) VALUES (7)");
    // The other columns do not exist for this account.
    assert_eq!(column(&mut u, "SHOW COLUMNS FROM d.t"), ["a", "b"]);
    assert_eq!(
        column(
            &mut u,
            "SELECT column_name FROM information_schema.columns WHERE table_schema = 'd'"
        ),
        ["a", "b"]
    );
    assert_eq!(column(&mut u, "SHOW TABLES FROM d"), ["t"]);
}

/// A file of an older build gives every account what it could do there, and no more than that.
#[test]
fn an_upgrade_keeps_the_rights_of_every_account() {
    for version in 1..=3 {
        let old = AccountStore::new_in_memory("root", "root").unwrap();
        let server = Server::with_accounts(old);
        server.root(&[
            "CREATE USER reader IDENTIFIED BY 'p', maker IDENTIFIED BY 'p', none IDENTIFIED BY 'p'",
            "GRANT SELECT ON d.* TO reader",
            "GRANT SELECT, CREATE, DROP, ALTER ON d.* TO maker",
        ]);
        let dir = TempDir::new("accounts_upgrade");
        let path = dir.path().join("rustsql.auth");
        std::fs::write(&path, server.accounts.encode_as_version(version)).unwrap();
        let upgraded = Server {
            catalog: server.catalog.clone(),
            accounts: AccountStore::open_existing(&path).unwrap(),
        };
        // As the server does when it starts.
        (upgraded.accounts)
            .validate_or_upgrade_legacy_table_grants(&upgraded.catalog.lock())
            .unwrap();

        // What an account of an older build could do, it still can.
        let mut reader = upgraded.session("reader", "%");
        ok(&mut reader, "SHOW CREATE VIEW d.v");
        ok(&mut reader, "EXPLAIN SELECT * FROM d.v");
        ok(&mut reader, "LOCK TABLES d.t READ");
        ok(&mut reader, "UNLOCK TABLES");
        let mut maker = upgraded.session("maker", "%");
        ok(&mut maker, "CREATE VIEW d.w AS SELECT a FROM d.t");
        ok(&mut maker, "DROP VIEW d.w");
        ok(
            &mut maker,
            "CREATE TABLE d.c (id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES d.p (id))",
        );
        ok(&mut maker, "DROP TABLE d.c");
        let mut root = upgraded.session("root", "127.0.0.1");
        ok(&mut root, "CREATE USER x IDENTIFIED BY 'x'");
        ok(&mut root, "GRANT ALL ON *.* TO x WITH GRANT OPTION");

        // And no more: no account got a right that it did not have in some form.
        assert!(reader.execute_one("CREATE VIEW d.w AS SELECT 1").is_err());
        assert!(
            reader
                .execute_one("CREATE USER y IDENTIFIED BY 'y'")
                .is_err()
        );
        assert!(
            maker
                .execute_one("CREATE USER y IDENTIFIED BY 'y'")
                .is_err()
        );
        assert!(maker.execute_one("SELECT 1 FROM other.t").is_err());
        assert_eq!(
            upgraded.grants("none"),
            ["GRANT USAGE ON *.* TO `none`@`%`"],
            "version {version}"
        );
        let mut none = upgraded.session("none", "%");
        assert!(none.execute_one("SELECT a FROM d.t").is_err());

        // The change was written in the new version, which an older build does not open.
        let written = std::fs::read(&path).unwrap();
        assert_eq!(&written[..8], b"RSQLAUTH");
        assert_eq!(written[8..12], 4u32.to_le_bytes());
        let again = AccountStore::open_existing(&path).unwrap();
        assert!(again.account_exists("x", "%"));
    }
}

/// An account change that cannot be saved has not happened, in memory either.
#[test]
fn a_change_that_cannot_be_saved_is_undone() {
    let dir = TempDir::new("accounts_unsaved");
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let path = data.join("rustsql.auth");
    let accounts = AccountStore::open_or_init(&path, "root", "root").unwrap();
    let server = Server::with_accounts(accounts);
    let mut u = server.user("u", &["SELECT ON d.t $"]);
    let before = std::fs::read(&path).unwrap();

    // Without its directory the file cannot be written.
    let moved = dir.path().join("moved");
    std::fs::rename(&data, &moved).unwrap();
    let mut root = server.session("root", "127.0.0.1");
    for sql in [
        "CREATE USER x IDENTIFIED BY 'x'",
        "GRANT INSERT ON d.t TO u",
        "REVOKE SELECT ON d.t FROM u",
        "DROP USER u",
        "ALTER USER u ACCOUNT LOCK",
        "RENAME USER u TO u2",
        "SET PASSWORD FOR u = 'other'",
    ] {
        let err = root.execute_one(sql).expect_err(sql);
        assert!(err.message.contains("rustsql.auth"), "{sql}: {err:?}");
    }
    assert!(!server.accounts.account_exists("x", "%"));
    assert!(!server.accounts.account_exists("u2", "%"));
    assert_eq!(
        server.grants("u"),
        [
            "GRANT USAGE ON *.* TO `u`@`%`",
            "GRANT SELECT ON `d`.`t` TO `u`@`%`"
        ]
    );
    ok(&mut u, "SELECT a FROM d.t");
    assert!(u.execute_one("INSERT INTO d.t VALUES (9, 9, 9)").is_err());

    std::fs::rename(&moved, &data).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    ok(&mut root, "GRANT INSERT ON d.t TO u");
    ok(&mut u, "INSERT INTO d.t VALUES (9, 9, 9)");
}
