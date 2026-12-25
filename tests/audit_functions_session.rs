//! What the session, the plan or the connection decides about functions: `FOUND_ROWS`, `IGNORE_SPACE`,
//! the numbers of the threads, and how deeply a document or expression may nest. Results that a list of
//! statements shows are in `tests/data/answers`.
#![forbid(unsafe_code)]

use rustsql::protocol::CLIENT_IGNORE_SPACE;
use rustsql::{LoopbackServer, ServerConfig};

#[path = "support/wire.rs"]
mod wire;
use wire::{Client, Login, Reply, ServerError};

fn server() -> LoopbackServer {
    LoopbackServer::bind(ServerConfig::new(0, "root", "root", "app")).unwrap()
}

fn login() -> Login<'static> {
    Login::new("root", "root").db("app")
}

#[track_caller]
fn refused(client: &mut Client, sql: &str) -> u16 {
    match client.query(sql) {
        Reply::Err(ServerError(errno, _, _)) => errno,
        reply => panic!("{reply:?}"),
    }
}

/// `EXPLAIN` runs nothing, so the count of the statement before it stays; `EXPLAIN ANALYZE` counts.
#[test]
fn explain_keeps_the_found_rows() {
    let server = server();
    let mut c = login().connect(server.port()).unwrap();
    c.ok("CREATE TABLE t (id INT PRIMARY KEY)");
    c.ok("INSERT INTO t VALUES (1), (2), (3)");
    c.ok("SELECT SQL_CALC_FOUND_ROWS id FROM t LIMIT 1");
    c.ok("EXPLAIN SELECT id FROM t LIMIT 2");
    assert_eq!(c.cell("SELECT FOUND_ROWS()"), "3");
    // The query above was a statement of one row itself.
    assert_eq!(c.cell("SELECT FOUND_ROWS()"), "1");
}

/// A client that connects with `CLIENT_IGNORE_SPACE` has that mode from the start. As in MySQL,
/// `COM_RESET_CONNECTION` takes the mode of the server again.
#[test]
fn ignore_space_comes_with_the_connection() {
    let server = server();
    let mut plain = login().connect(server.port()).unwrap();
    assert!(!plain.cell("SELECT @@sql_mode").contains("IGNORE_SPACE"));

    let mut spaced = login()
        .caps(CLIENT_IGNORE_SPACE)
        .connect(server.port())
        .unwrap();
    assert!(spaced.cell("SELECT @@sql_mode").contains("IGNORE_SPACE"));
    assert_eq!(spaced.cell("SELECT COUNT (*)"), "1");
    spaced.command(0x1f, b"");
    assert!(matches!(spaced.reply().0, Reply::Ok { .. }));
    assert!(!spaced.cell("SELECT @@sql_mode").contains("IGNORE_SPACE"));
}

/// The thread of the Performance Schema is the connection.
#[test]
fn threads_have_the_number_of_their_connection() {
    let server = server();
    let mut c = login().connect(server.port()).unwrap();
    let id = c.cell("SELECT CONNECTION_ID()");
    assert_eq!(c.cell("SELECT PS_CURRENT_THREAD_ID()"), id);
    assert_eq!(c.cell(&format!("SELECT PS_THREAD_ID({id})")), id);
    assert_eq!(c.cell("SELECT PS_THREAD_ID(4294967295) IS NULL"), "1");
}

/// Whatever is nested too deeply is an error or `NULL`; the server goes on.
#[test]
fn deep_nesting_is_refused() {
    let server = server();
    let mut c = login().connect(server.port()).unwrap();
    for depth in [100, 5_000, 30_000] {
        let nested = |open: &str, inner: &str, close: &str| {
            format!("{}{inner}{}", open.repeat(depth), close.repeat(depth))
        };
        let document = nested("<a>", "x", "</a>");
        for sql in [
            format!("SELECT ExtractValue('{document}', '//a')"),
            format!("SELECT UpdateXML('{document}', '//a', '<b/>')"),
            format!(
                "SELECT ExtractValue('<a>1</a>', '{}')",
                nested("(", "1", ")")
            ),
            format!(
                "SELECT ExtractValue('<a>1</a>', '/a{}')",
                nested("[1", "", "]")
            ),
            format!("SELECT ExtractValue('<a>1</a>', '{}1')", "-".repeat(depth)),
            format!("SELECT REGEXP_LIKE('a', '{}')", nested("(", "a", ")")),
            format!("SELECT REGEXP_LIKE('a', '{}')", nested("(?=", "a", ")")),
            format!(
                "SELECT STATEMENT_DIGEST_TEXT('SELECT {}')",
                nested("(", "1", ")")
            ),
            format!("SELECT {}", nested("{x ", "1", "}")),
        ] {
            assert!(!matches!(c.query(&sql), Reply::Ok { .. }), "{:.60}", sql);
            assert_eq!(c.cell("SELECT 1"), "1", "{sql:.60}");
        }
    }
}
