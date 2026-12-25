//! What the definer of a trigger needs on the trigger's table when it fires. The expected results
//! are those of MySQL 8.4.

use rustsql::auth::AccountStore;
use rustsql::{QueryOutput, Session, SessionConfig, SharedCatalog};

struct Server {
    catalog: SharedCatalog,
    accounts: AccountStore,
}

impl Server {
    fn new() -> Self {
        let server = Self {
            catalog: SharedCatalog::new(),
            accounts: AccountStore::new_in_memory("root", "Root#1234").unwrap(),
        };
        server.root(&[
            "CREATE DATABASE IF NOT EXISTS app",
            "CREATE TABLE t (id INT PRIMARY KEY, pub INT, sec INT)",
            "INSERT INTO t VALUES (1, 2, 42)",
            "CREATE TABLE lg (x INT, y INT)",
            "INSERT INTO lg VALUES (1, 1)",
            "CREATE USER dfn@localhost IDENTIFIED BY 'Dfn#12345'",
            "GRANT ALL ON app.lg TO dfn@localhost",
            "GRANT TRIGGER ON app.t TO dfn@localhost",
        ]);
        server
    }

    fn session(&self, user: &str, host: &str) -> Session {
        let config = SessionConfig {
            database: Some("app".to_owned()),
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

    /// Creates the trigger as its definer, in a session with this mode.
    fn trigger(&self, sql_mode: &str, trigger: &str) {
        let mut definer = self.session("dfn", "localhost");
        ok(&mut definer, &format!("SET sql_mode = '{sql_mode}'"));
        ok(&mut definer, &format!("CREATE TRIGGER {trigger}"));
    }

    /// Runs a statement of an administrator and gives its error.
    fn write(&self, sql: &str) -> Option<(u16, String)> {
        let error = self.session("root", "127.0.0.1").execute_one(sql).err()?;
        Some((error.errno, error.message.clone()))
    }
}

fn ok(s: &mut Session, sql: &str) -> QueryOutput {
    s.execute_one(sql)
        .unwrap_or_else(|e| panic!("{sql}: {} {}", e.errno, e.message))
}

fn denied(command: &str, column: &str) -> Option<(u16, String)> {
    let message = format!(
        "{command} command denied to user 'dfn'@'localhost' for column '{column}' in table 't'"
    );
    Some((1143, message))
}

/// What an update gives if the definer has `grant` on the table besides `TRIGGER`.
fn update(grant: &str, sql_mode: &str, body: &str) -> Option<(u16, String)> {
    let server = Server::new();
    if !grant.is_empty() {
        server.root(&[&format!("GRANT {grant} ON app.t TO dfn@localhost")]);
    }
    server.trigger(
        sql_mode,
        &format!("tr BEFORE UPDATE ON t FOR EACH ROW {body}"),
    );
    server.write("UPDATE t SET pub = 3")
}

#[test]
fn quotes_of_the_sql_mode_do_not_hide_a_column() {
    for (sql_mode, body) in [
        ("ANSI_QUOTES", "SET @leak = OLD.\"sec\""),
        ("ANSI_QUOTES", "SET @leak = \"OLD\".\"sec\""),
        ("ANSI_QUOTES", "SET NEW.\"pub\" = OLD.sec"),
        ("ANSI_QUOTES", "SET @leak = (SELECT \"old\".sec)"),
        (
            "ANSI_QUOTES,NO_BACKSLASH_ESCAPES",
            "SET @a = '\\', @leak = OLD.\"sec\"",
        ),
        ("NO_BACKSLASH_ESCAPES", "SET @a = '\\', @leak = OLD.sec"),
        ("", "SET @a = \"\\\"\", @leak = OLD.sec"),
        ("", "SET @leak = `OLD` . `sec`"),
        ("", "SET @leak = OLD /* . */ . /* id */ sec"),
    ] {
        assert_eq!(
            update("SELECT (pub), UPDATE", sql_mode, body),
            denied("SELECT", "sec"),
            "{body}"
        );
    }
}

#[test]
fn text_that_looks_like_a_column_of_the_row_is_none() {
    for (sql_mode, body) in [
        ("", "SET @a = 'OLD.sec', @b = \"NEW.sec\""),
        ("", "SET @a = 1 /* OLD.sec */"),
        ("", "SET @a = (SELECT MAX(o.x) AS `NEW.sec` FROM lg o)"),
        (
            "ANSI_QUOTES",
            "SET @a = (SELECT MAX(\"OLD.sec\".x) FROM lg \"OLD.sec\")",
        ),
        (
            "",
            "INSERT INTO lg SELECT x, y FROM lg AS renew ORDER BY renew.x",
        ),
    ] {
        assert_eq!(update("", sql_mode, body), None, "{body}");
    }
}

#[test]
fn rights_on_single_columns_are_enough_for_these_columns() {
    for (grant, body, expected) in [
        ("SELECT (pub)", "SET @x = OLD.pub", None),
        ("SELECT (pub)", "SET @x = NEW.PUB + OLD.`pub`", None),
        ("SELECT (pub)", "SET @x = OLD.sec", denied("SELECT", "sec")),
        (
            "SELECT (pub)",
            "SET @x = COALESCE(OLD.pub, NEW.sec)",
            denied("SELECT", "sec"),
        ),
        ("UPDATE (sec)", "SET NEW.sec = 1", None),
        (
            "UPDATE (sec)",
            "SET NEW.sec = 1, NEW.pub = 2",
            denied("UPDATE", "pub"),
        ),
        (
            "UPDATE (sec)",
            "SET NEW.sec = OLD.pub",
            denied("SELECT", "pub"),
        ),
        ("SELECT (pub), UPDATE (sec)", "SET NEW.sec = OLD.pub", None),
        (
            "SELECT (pub), UPDATE (sec)",
            "SET NEW.pub = OLD.pub",
            denied("UPDATE", "pub"),
        ),
        ("SELECT", "SET NEW.pub = OLD.sec", denied("UPDATE", "pub")),
        ("UPDATE", "SET NEW.pub = OLD.sec", denied("SELECT", "sec")),
        ("SELECT, UPDATE", "SET NEW.pub = OLD.sec", None),
        (
            "INSERT (pub), REFERENCES (pub)",
            "SET @x = OLD.pub",
            denied("SELECT", "pub"),
        ),
        ("", "SET @x = 1", None),
        // The first use in the order in which MySQL resolves them.
        ("", "SET NEW.pub = OLD.sec", denied("SELECT", "sec")),
        ("", "SET @x = NEW.id, @y = OLD.sec", denied("SELECT", "id")),
    ] {
        assert_eq!(update(grant, "", body), expected, "{grant}: {body}");
    }
}

#[test]
fn every_clause_of_a_body_is_checked() {
    for body in [
        "IF OLD.sec = 1 THEN SET @x = 1; END IF",
        "IF OLD.pub = 2 THEN SET @x = OLD.sec; END IF",
        "IF OLD.pub = 0 THEN SET @x = 1; ELSEIF OLD.sec = 1 THEN SET @x = 1; END IF",
        "IF OLD.pub = 0 THEN SET @x = 1; ELSE BEGIN SET @x = OLD.sec; END; END IF",
        "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = OLD.sec",
        "SIGNAL SQLSTATE '45000' SET MYSQL_ERRNO = OLD.sec",
        "INSERT INTO lg VALUES (1, 1), (1, OLD.sec)",
        "INSERT INTO lg SELECT 1, OLD.sec",
        "INSERT INTO lg VALUES (1, 1) ON DUPLICATE KEY UPDATE y = OLD.sec",
        "REPLACE INTO lg SET x = OLD.sec",
        "INSERT INTO lg SELECT 1, 1 FROM (SELECT OLD.sec) q",
        "INSERT INTO lg WITH c AS (SELECT OLD.sec) SELECT 1, 1 FROM c",
        "INSERT INTO lg SELECT 1, 1 UNION SELECT 1, OLD.sec",
        "INSERT INTO lg SELECT x, y FROM lg WHERE x = OLD.sec",
        "INSERT INTO lg SELECT a.x, 1 FROM lg a JOIN lg b ON a.x = OLD.sec",
        "INSERT INTO lg SELECT 1, COUNT(*) FROM lg GROUP BY OLD.sec",
        "INSERT INTO lg SELECT 1, COUNT(*) FROM lg HAVING COUNT(*) = OLD.sec",
        "INSERT INTO lg SELECT x, y FROM lg ORDER BY OLD.sec",
        "INSERT INTO lg SELECT 1, SUM(x) OVER (PARTITION BY OLD.sec) FROM lg",
        "INSERT INTO lg SELECT 1, SUM(x) OVER w FROM lg WINDOW w AS (ORDER BY OLD.sec)",
        "UPDATE lg SET x = OLD.sec",
        "UPDATE lg SET x = 1 WHERE y = OLD.sec",
        "UPDATE lg SET x = 1 ORDER BY OLD.sec LIMIT 1",
        "UPDATE lg a JOIN lg b ON a.x = OLD.sec SET a.y = 1",
        "UPDATE lg a JOIN (SELECT OLD.sec) b SET a.y = 1",
        "DELETE FROM lg WHERE x = OLD.sec",
        "DELETE FROM lg ORDER BY OLD.sec LIMIT 1",
        "DELETE a FROM lg a JOIN lg b ON a.x = OLD.sec",
        "DELETE a FROM lg a JOIN (SELECT OLD.sec s) b ON a.x = b.s",
        "WITH c AS (SELECT OLD.sec q) UPDATE lg JOIN c ON lg.x = c.q SET lg.y = 1",
        "WITH c AS (SELECT OLD.sec q) DELETE FROM lg WHERE x IN (SELECT q FROM c)",
        "SET @x = EXISTS (SELECT 1 FROM lg WHERE x = OLD.sec)",
        "SET @x = 1 IN (SELECT OLD.sec)",
        "SET @x = 1 > ALL (SELECT OLD.sec)",
        "SET @x = CASE WHEN OLD.pub THEN 1 ELSE OLD.sec END",
        "SET @x = (SELECT GROUP_CONCAT(x ORDER BY OLD.sec) FROM lg)",
        "SET @x = CAST(NOT -OLD.sec AS CHAR) LIKE 'x'",
        "SET @x = OLD.pub BETWEEN 1 AND OLD.sec",
        "SET @x = DATE_ADD(NOW(), INTERVAL OLD.sec DAY)",
    ] {
        assert_eq!(
            update("SELECT (id, pub)", "", body),
            denied("SELECT", "sec"),
            "{body}"
        );
    }
}

#[test]
fn a_definer_that_lost_the_trigger_right_stops_the_write() {
    let no_right = "TRIGGER command denied to user 'dfn'@'localhost' for table 't'";
    for (timing, write) in [
        ("BEFORE INSERT", "INSERT INTO t VALUES (2, 2, 2)"),
        ("AFTER INSERT", "REPLACE INTO t VALUES (2, 2, 2)"),
        ("BEFORE UPDATE", "UPDATE t SET pub = 3"),
        (
            "BEFORE UPDATE",
            "INSERT INTO t VALUES (1, 2, 2) ON DUPLICATE KEY UPDATE pub = 3",
        ),
        ("AFTER UPDATE", "UPDATE IGNORE t SET pub = 3"),
        ("BEFORE DELETE", "DELETE FROM t"),
    ] {
        let server = Server::new();
        server.root(&["GRANT SELECT, UPDATE ON app.t TO dfn@localhost"]);
        server.trigger("", &format!("tr {timing} ON t FOR EACH ROW SET @x = 1"));
        server.root(&["REVOKE TRIGGER ON app.t FROM dfn@localhost"]);
        assert_eq!(
            server.write(write),
            Some((1142, no_right.to_owned())),
            "{write}"
        );
        server.root(&[
            "UPDATE t SET pub = 3 WHERE id = 77",
            "GRANT TRIGGER ON app.* TO dfn@localhost",
            write,
        ]);
    }
}

/// What does not run is not checked, and what ran before stays done.
#[test]
fn only_what_runs_is_checked() {
    for (body, expected) in [
        ("IF OLD.pub = 0 THEN SET @x = OLD.sec; END IF", None),
        (
            "IF OLD.pub = 2 THEN SET @x = 1; ELSE SET NEW.sec = 1; END IF",
            None,
        ),
        (
            "IF OLD.pub = 2 THEN SET @x = 1; ELSEIF OLD.sec THEN SET @x = 2; END IF",
            None,
        ),
        (
            "IF OLD.pub = 2 THEN SET @x = OLD.sec; END IF",
            denied("SELECT", "sec"),
        ),
        (
            "BEGIN SET @x = 1; SET NEW.sec = 1; END",
            denied("UPDATE", "sec"),
        ),
    ] {
        assert_eq!(update("SELECT (pub)", "", body), expected, "{body}");
    }
}

#[test]
fn show_create_trigger_names_the_right_it_needs() {
    let server = Server::new();
    server.trigger("", "tr BEFORE UPDATE ON t FOR EACH ROW SET @x = 1");
    ok(
        &mut server.session("dfn", "localhost"),
        "SHOW CREATE TRIGGER tr",
    );
    server.root(&[
        "REVOKE TRIGGER ON app.t FROM dfn@localhost",
        "GRANT SELECT ON app.t TO dfn@localhost",
    ]);
    let error = (server.session("dfn", "localhost"))
        .execute_one("SHOW CREATE TRIGGER tr")
        .unwrap_err();
    let message =
        "Access denied; you need (at least one of) the TRIGGER privilege(s) for this operation";
    assert_eq!((error.errno, error.message.as_str()), (1227, message));
}
