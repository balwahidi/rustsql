#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustsql::binary_proto::{
    COM_RESET_CONNECTION, COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE,
};
use rustsql::json::{JsonKey, JsonValue, parse_json};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CHARSET_BINARY, CHARSET_UTF8MB4_BIN, CLIENT_CONNECT_ATTRS,
    CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF, CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG,
    CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA,
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT,
    compute_caching_sha2_scramble, read_lenenc_int, read_packet, write_lenenc_int, write_packet,
};
use rustsql::{
    Catalog, DecimalVal, LoopbackServer, QueryOutput, SERVER_VERSION, ServerConfig, Session,
    SessionConfig, SharedCatalog, Value, preview_alter,
};

const MAX_WIRE_PKT: usize = 8 * 1024 * 1024;

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_t_orm_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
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

fn run_on_all_backends(tag: &str, mut f: impl FnMut(&mut Session, &str)) {
    // 1. Owned in-memory.
    let mut s_mem = Session::new();
    f(&mut s_mem, "owned_in_memory");

    // 2. Owned persistent (+ flush + reopen + verify_integrity).
    let dir_pers = TempDirGuard::new(&format!("{tag}_owned_pers"));
    {
        let mut s_pers = Session::open(dir_pers.path()).expect("open persistent session");
        f(&mut s_pers, "owned_persistent");
        s_pers.flush().expect("flush persistent session");
    }
    Catalog::open(dir_pers.path())
        .expect("reopen persistent catalog")
        .verify_integrity()
        .expect("persistent catalog integrity");

    // 3. SharedCatalog persistent (+ verify_integrity).
    let dir_shared_pers = TempDirGuard::new(&format!("{tag}_shared_pers"));
    {
        let sc = SharedCatalog::open(dir_shared_pers.path()).expect("open shared persistent");
        let mut s_shared_pers = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        f(&mut s_shared_pers, "shared_persistent");
        sc.lock()
            .verify_integrity()
            .expect("shared persistent integrity");
    }

    // 4. SharedCatalog in-memory.
    {
        let sc = SharedCatalog::new();
        let mut s_shared_mem = Session::with_shared_catalog(SessionConfig::default(), sc);
        f(&mut s_shared_mem, "shared_in_memory");
    }
}

fn exec_ok(session: &mut Session, sql: &str) -> (u64, u64, u64) {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Exec {
            matched_rows,
            changed_rows,
            affected_rows,
        } => (matched_rows, changed_rows, affected_rows),
        QueryOutput::Rows { .. } => panic!("expected Exec output for `{sql}`"),
    }
}

fn query_cols_and_rows(session: &mut Session, sql: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Rows { columns, rows } => {
            (columns.into_iter().map(|c| c.name).collect(), rows)
        }
        QueryOutput::Exec { .. } => panic!("expected Rows output for `{sql}`"),
    }
}

fn query_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    query_cols_and_rows(session, sql).1
}

fn query_scalar(session: &mut Session, sql: &str) -> Value {
    let rows = query_rows(session, sql);
    assert_eq!(rows.len(), 1, "expected 1 row for `{sql}`, got {rows:?}");
    assert_eq!(
        rows[0].len(),
        1,
        "expected 1 col for `{sql}`, got {:?}",
        rows[0]
    );
    rows[0][0].clone()
}

fn assert_err(session: &mut Session, sql: &str, expected_errno: u16, expected_sqlstate: &str) {
    let err = match session.execute_one(sql) {
        Ok(out) => {
            panic!("expected error {expected_errno}/{expected_sqlstate} for `{sql}`, got {out:?}")
        }
        Err(err) => err,
    };
    assert_eq!(
        err.errno, expected_errno,
        "wrong errno for `{sql}`: got {} ({}) - {}",
        err.errno, err.sqlstate, err.message
    );
    assert_eq!(
        err.sqlstate, expected_sqlstate,
        "wrong sqlstate for `{sql}`: got {} ({}) - {}",
        err.errno, err.sqlstate, err.message
    );
}

fn assert_err_code(session: &mut Session, sql: &str, expected_errno: u16) {
    let err = match session.execute_one(sql) {
        Ok(out) => panic!("expected error {expected_errno} for `{sql}`, got {out:?}"),
        Err(err) => err,
    };
    assert_eq!(
        err.errno, expected_errno,
        "wrong errno for `{sql}`: got {} ({}) - {}",
        err.errno, err.sqlstate, err.message
    );
}

fn assert_scan_parity(
    session: &mut Session,
    sql: &str,
    backend: &str,
    ordered: bool,
) -> Vec<Vec<Value>> {
    session.config_mut().force_full_scan = false;
    let opt_rows = query_rows(session, sql);
    session.config_mut().force_full_scan = true;
    let scan_rows = query_rows(session, sql);
    session.config_mut().force_full_scan = false;

    if ordered {
        assert_eq!(
            opt_rows, scan_rows,
            "[{backend}] ordered force_full_scan parity mismatch for `{sql}`"
        );
    } else {
        let mut a = opt_rows.clone();
        let mut b = scan_rows;
        a.sort();
        b.sort();
        assert_eq!(
            a, b,
            "[{backend}] unordered force_full_scan parity mismatch for `{sql}`"
        );
    }
    opt_rows
}

fn json(raw: &str) -> JsonValue {
    parse_json(raw, None).unwrap_or_else(|e| panic!("invalid JSON `{raw}`: {e:?}"))
}

fn parse_json_cell(val: &Value, ctx: &str) -> JsonValue {
    let raw: &str = match val {
        Value::Json(s) => s,
        Value::Text(s) => s.as_str(),
        other => panic!("{ctx}: expected Json/Text cell, got {other:?}"),
    };
    parse_json(raw, None).unwrap_or_else(|e| panic!("{ctx}: invalid JSON `{raw}`: {e:?}"))
}

// ============================================================================
// Lightweight loopback MySQL wire client (zero external dependencies)
// ============================================================================

#[derive(Debug)]
struct WireCol {
    name: String,
    charset: u16,
    #[allow(dead_code)]
    col_type: u8,
}

#[derive(Debug)]
#[allow(dead_code)]
enum WireReply {
    Ok {
        affected_rows: u64,
        status_flags: u16,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
    Rows {
        columns: Vec<WireCol>,
        rows: Vec<Vec<Option<String>>>,
    },
}

struct WireClient {
    stream: TcpStream,
    deprecate_eof: bool,
}

fn read_nul_str(buf: &[u8], pos: &mut usize) -> String {
    let nul = buf[*pos..].iter().position(|&b| b == 0).unwrap();
    let s = std::str::from_utf8(&buf[*pos..*pos + nul])
        .unwrap()
        .to_owned();
    *pos += nul + 1;
    s
}

fn read_lenenc_str(buf: &[u8], pos: &mut usize) -> String {
    let len = read_lenenc_int(buf, pos).unwrap() as usize;
    let s = std::str::from_utf8(&buf[*pos..*pos + len])
        .unwrap()
        .to_owned();
    *pos += len;
    s
}

fn parse_greeting_nonce(payload: &[u8]) -> [u8; 20] {
    let mut pos = 1; // protocol_version
    let _ver = read_nul_str(payload, &mut pos);
    pos += 4; // connection_id
    let mut nonce = [0u8; 20];
    nonce[..8].copy_from_slice(&payload[pos..pos + 8]);
    pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    nonce[8..20].copy_from_slice(&payload[pos..pos + 12]);
    nonce
}

fn parse_col_def(payload: &[u8]) -> WireCol {
    let mut pos = 0;
    let _catalog = read_lenenc_str(payload, &mut pos);
    let _schema = read_lenenc_str(payload, &mut pos);
    let _table = read_lenenc_str(payload, &mut pos);
    let _org_table = read_lenenc_str(payload, &mut pos);
    let name = read_lenenc_str(payload, &mut pos);
    let _org_name = read_lenenc_str(payload, &mut pos);
    assert_eq!(payload[pos], 0x0C, "ColumnDefinition41 fixed-len marker");
    pos += 1;
    let charset = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    pos += 2 + 4; // charset + column_length
    let col_type = payload[pos];
    WireCol {
        name,
        charset,
        col_type,
    }
}

fn parse_err_tuple(payload: &[u8]) -> (u16, String, String) {
    assert_eq!(payload[0], 0xFF);
    let errno = u16::from_le_bytes([payload[1], payload[2]]);
    assert_eq!(payload[3], b'#');
    let sqlstate = std::str::from_utf8(&payload[4..9]).unwrap().to_owned();
    let message = std::str::from_utf8(&payload[9..]).unwrap().to_owned();
    (errno, sqlstate, message)
}

fn parse_ok_tuple(payload: &[u8]) -> (u64, u16) {
    assert_eq!(payload[0], 0x00);
    let mut pos = 1;
    let affected_rows = read_lenenc_int(payload, &mut pos).unwrap();
    let _last_insert_id = read_lenenc_int(payload, &mut pos).unwrap();
    let status_flags = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
    (affected_rows, status_flags)
}

impl WireClient {
    fn connect(port: u16, user: &str, password: &str, database: &str) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();

        let (seq, greeting) = read_packet(&mut stream, MAX_WIRE_PKT).unwrap().unwrap();
        assert_eq!(seq, 0);
        let nonce = parse_greeting_nonce(&greeting);

        let deprecate_eof = true;
        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_CONNECT_ATTRS
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF;
        let token = compute_caching_sha2_scramble(password, &nonce);

        let mut resp = Vec::new();
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&(MAX_WIRE_PKT as u32).to_le_bytes());
        resp.push(46); // utf8mb4_bin
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(user.as_bytes());
        resp.push(0);
        write_lenenc_int(&mut resp, token.len() as u64);
        resp.extend_from_slice(&token);
        resp.extend_from_slice(database.as_bytes());
        resp.push(0);
        resp.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        resp.push(0);
        resp.push(0); // connect_attrs len = 0

        write_packet(&mut stream, 1, &resp).unwrap();
        stream.flush().unwrap();

        let (seq, auth_more) = read_packet(&mut stream, MAX_WIRE_PKT).unwrap().unwrap();
        assert_eq!(seq, 2);
        assert_eq!(
            auth_more,
            vec![0x01, 0x03],
            "expected caching_sha2_password fast-auth success"
        );

        let (seq, ok) = read_packet(&mut stream, MAX_WIRE_PKT).unwrap().unwrap();
        assert_eq!(seq, 3);
        assert_eq!(ok[0], 0x00, "handshake failed: {:?}", parse_err_tuple(&ok));

        Self {
            stream,
            deprecate_eof,
        }
    }

    fn query(&mut self, sql: &str) -> WireReply {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_QUERY);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, MAX_WIRE_PKT)
            .unwrap()
            .unwrap();
        assert_eq!(seq, 1);
        match first[0] {
            0x00 => {
                let (affected_rows, status_flags) = parse_ok_tuple(&first);
                WireReply::Ok {
                    affected_rows,
                    status_flags,
                }
            }
            0xFF => {
                let (errno, sqlstate, message) = parse_err_tuple(&first);
                WireReply::Err {
                    errno,
                    sqlstate,
                    message,
                }
            }
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (_, col_pkt) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                        .unwrap()
                        .unwrap();
                    columns.push(parse_col_def(&col_pkt));
                }
                if !self.deprecate_eof {
                    let (_, eof) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                        .unwrap()
                        .unwrap();
                    assert_eq!(eof[0], 0xFE);
                }
                let mut rows = Vec::new();
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                        .unwrap()
                        .unwrap();
                    if pkt.first() == Some(&0xFE) && pkt.len() < 9 {
                        break;
                    }
                    let mut rpos = 0;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if pkt[rpos] == 0xFB {
                            rpos += 1;
                            row.push(None);
                        } else {
                            row.push(Some(read_lenenc_str(&pkt, &mut rpos)));
                        }
                    }
                    rows.push(row);
                }
                WireReply::Rows { columns, rows }
            }
        }
    }

    fn exec_ok(&mut self, sql: &str) {
        match self.query(sql) {
            WireReply::Ok { .. } => {}
            other => panic!("expected OK for `{sql}`, got {other:?}"),
        }
    }

    fn query_rows(&mut self, sql: &str) -> (Vec<WireCol>, Vec<Vec<Option<String>>>) {
        match self.query(sql) {
            WireReply::Rows { columns, rows } => (columns, rows),
            other => panic!("expected Rows for `{sql}`, got {other:?}"),
        }
    }

    fn reset_connection(&mut self) {
        write_packet(&mut self.stream, 0, &[COM_RESET_CONNECTION]).unwrap();
        self.stream.flush().unwrap();
        let (seq, pkt) = read_packet(&mut self.stream, MAX_WIRE_PKT)
            .unwrap()
            .unwrap();
        assert_eq!(seq, 1);
        assert_eq!(pkt[0], 0x00, "COM_RESET_CONNECTION must reply OK");
    }

    fn stmt_prepare(&mut self, sql: &str) -> (u32, Vec<WireCol>) {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_STMT_PREPARE);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, ok) = read_packet(&mut self.stream, MAX_WIRE_PKT)
            .unwrap()
            .unwrap();
        assert_eq!(seq, 1);
        assert_eq!(
            ok[0],
            0x00,
            "COM_STMT_PREPARE failed for `{sql}`: {:?}",
            parse_err_tuple(&ok)
        );
        let stmt_id = u32::from_le_bytes(ok[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(ok[5..7].try_into().unwrap()) as usize;
        let num_params = u16::from_le_bytes(ok[7..9].try_into().unwrap()) as usize;

        if num_params > 0 {
            for _ in 0..num_params {
                let _ = read_packet(&mut self.stream, MAX_WIRE_PKT)
                    .unwrap()
                    .unwrap();
            }
            if !self.deprecate_eof {
                let (_, eof) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                    .unwrap()
                    .unwrap();
                assert_eq!(eof[0], 0xFE);
            }
        }
        let mut columns = Vec::with_capacity(num_cols);
        if num_cols > 0 {
            for _ in 0..num_cols {
                let (_, col_pkt) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                    .unwrap()
                    .unwrap();
                columns.push(parse_col_def(&col_pkt));
            }
            if !self.deprecate_eof {
                let (_, eof) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                    .unwrap()
                    .unwrap();
                assert_eq!(eof[0], 0xFE);
            }
        }
        (stmt_id, columns)
    }

    fn stmt_execute_cols(&mut self, stmt_id: u32) -> (Vec<WireCol>, usize) {
        let mut payload = Vec::with_capacity(10);
        payload.push(COM_STMT_EXECUTE);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        payload.push(0); // flags
        payload.extend_from_slice(&1u32.to_le_bytes()); // iteration_count
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, MAX_WIRE_PKT)
            .unwrap()
            .unwrap();
        assert_eq!(seq, 1);
        assert_ne!(
            first[0],
            0xFF,
            "COM_STMT_EXECUTE failed: {:?}",
            parse_err_tuple(&first)
        );
        let mut pos = 0;
        let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
        let mut columns = Vec::with_capacity(col_count);
        for _ in 0..col_count {
            let (_, col_pkt) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                .unwrap()
                .unwrap();
            columns.push(parse_col_def(&col_pkt));
        }
        if !self.deprecate_eof {
            let (_, eof) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                .unwrap()
                .unwrap();
            assert_eq!(eof[0], 0xFE);
        }
        let mut row_count = 0usize;
        loop {
            let (_, pkt) = read_packet(&mut self.stream, MAX_WIRE_PKT)
                .unwrap()
                .unwrap();
            if pkt.first() == Some(&0xFE) && pkt.len() < 9 {
                break;
            }
            assert_eq!(pkt[0], 0x00, "binary row header byte");
            row_count += 1;
        }
        (columns, row_count)
    }

    fn stmt_close(&mut self, stmt_id: u32) {
        let mut payload = Vec::with_capacity(5);
        payload.push(COM_STMT_CLOSE);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }
}

// ============================================================================
// 1. SQLAlchemy 2.1.10 Handshake, Reflection, Upsert Alias & Savepoints
// ============================================================================

#[test]
fn block_t_sqlalchemy_handshake_reflection_and_orm_flows() {
    run_on_all_backends("sqlalchemy", |s, backend| {
        // 1. Exact SQLAlchemy 2.1.10 connection handshake sequence.
        exec_ok(s, "SET NAMES utf8mb4");
        exec_ok(s, "SET AUTOCOMMIT = 0");
        assert!(!s.autocommit(), "[{backend}] autocommit should be false");
        assert_eq!(
            query_scalar(s, "SELECT @@autocommit"),
            Value::BigInt(0),
            "[{backend}]"
        );
        assert_eq!(
            query_scalar(s, "SELECT VERSION()"),
            Value::Text(SERVER_VERSION.to_owned()),
            "[{backend}]"
        );
        assert_eq!(
            query_scalar(s, "SELECT VERSION()"),
            Value::Text("8.4.9-rustsql".to_owned()),
            "[{backend}]"
        );
        assert_eq!(
            query_scalar(s, "SELECT DATABASE()"),
            Value::Text("default".to_owned()),
            "[{backend}]"
        );
        assert_eq!(
            query_scalar(s, "SELECT @@transaction_isolation"),
            Value::Text("REPEATABLE-READ".to_owned()),
            "[{backend}]"
        );
        let sql_mode = query_scalar(s, "SELECT @@sql_mode");
        let mode_str = sql_mode.as_str().expect("sql_mode text");
        assert!(
            mode_str.contains("STRICT_ALL_TABLES") && mode_str.contains("NO_ENGINE_SUBSTITUTION"),
            "[{backend}] unexpected sql_mode: {mode_str}"
        );
        assert_eq!(
            query_scalar(s, "SELECT @@lower_case_table_names"),
            Value::BigInt(0),
            "[{backend}]"
        );

        // VERSION(1) must be rejected with 1582 (incorrect parameter count).
        assert_err_code(s, "SELECT VERSION(1)", 1582);

        // 2. Exact SQLAlchemy DDL (NUMERIC, BOOL, BLOB(64), named UNIQUE & CHECK, FKs, VIEW).
        exec_ok(
            s,
            "CREATE TABLE sa_users ( \
                id INT NOT NULL AUTO_INCREMENT, \
                email VARCHAR(120) NOT NULL, \
                name VARCHAR(80) NOT NULL, \
                age INT NOT NULL, \
                balance NUMERIC(12, 2) NOT NULL, \
                is_active BOOL NOT NULL, \
                avatar BLOB(64), \
                PRIMARY KEY (id), \
                CONSTRAINT uq_sa_users_email UNIQUE (email), \
                CONSTRAINT chk_sa_users_age CHECK (age >= 0) \
             )",
        );
        exec_ok(
            s,
            "CREATE TABLE sa_posts ( \
                id INT NOT NULL AUTO_INCREMENT, \
                author_id INT NOT NULL, \
                reviewer_id INT, \
                title VARCHAR(120) NOT NULL, \
                PRIMARY KEY (id), \
                CONSTRAINT fk_sa_posts_author FOREIGN KEY (author_id) REFERENCES sa_users (id) ON DELETE CASCADE, \
                CONSTRAINT fk_sa_posts_reviewer FOREIGN KEY (reviewer_id) REFERENCES sa_users (id) ON DELETE SET NULL \
             )",
        );
        exec_ok(
            s,
            "CREATE VIEW sa_active_users AS SELECT id, email, name, balance FROM sa_users WHERE is_active = 1",
        );

        // 3. Exact SQLAlchemy Inspector queries.
        let schemas: Vec<String> = query_rows(s, "SHOW schemas")
            .into_iter()
            .map(|r| r[0].as_str().unwrap().to_owned())
            .collect();
        assert!(
            schemas.contains(&"information_schema".to_owned())
                && schemas.contains(&"default".to_owned()),
            "[{backend}] SHOW schemas missing expected entries: {schemas:?}"
        );

        let full_tables = query_rows(s, "SHOW FULL TABLES FROM `default`");
        assert_eq!(
            full_tables,
            vec![
                vec![
                    Value::Text("sa_active_users".to_owned()),
                    Value::Text("VIEW".to_owned()),
                ],
                vec![
                    Value::Text("sa_posts".to_owned()),
                    Value::Text("BASE TABLE".to_owned()),
                ],
                vec![
                    Value::Text("sa_users".to_owned()),
                    Value::Text("BASE TABLE".to_owned()),
                ],
            ],
            "[{backend}] SHOW FULL TABLES mismatch"
        );

        let create_users = query_rows(s, "SHOW CREATE TABLE sa_users");
        assert_eq!(create_users.len(), 1, "[{backend}]");
        let ddl_users = create_users[0][1].as_str().unwrap();
        assert!(
            ddl_users.contains("uq_sa_users_email")
                && ddl_users.contains("chk_sa_users_age")
                && ddl_users.contains("PRIMARY KEY"),
            "[{backend}] SHOW CREATE TABLE sa_users missing constraints:\n{ddl_users}"
        );

        let create_posts = query_rows(s, "SHOW CREATE TABLE sa_posts");
        let ddl_posts = create_posts[0][1].as_str().unwrap();
        assert!(
            ddl_posts.contains("ON DELETE CASCADE") && ddl_posts.contains("ON DELETE SET NULL"),
            "[{backend}] SHOW CREATE TABLE sa_posts missing FK actions:\n{ddl_posts}"
        );

        let desc_users = query_rows(s, "DESCRIBE sa_users");
        let field_types: Vec<(&str, &str)> = desc_users
            .iter()
            .map(|r| (r[0].as_str().unwrap(), r[1].as_str().unwrap()))
            .collect();
        assert_eq!(
            field_types,
            vec![
                ("id", "int"),
                ("email", "varchar(120)"),
                ("name", "varchar(80)"),
                ("age", "int"),
                ("balance", "decimal(12,2)"),
                ("is_active", "tinyint(1)"),
                ("avatar", "tinyblob"),
            ],
            "[{backend}] DESCRIBE sa_users mismatch"
        );
        assert_eq!(desc_users[0][5], Value::Text("auto_increment".to_owned()));
        let desc_posts = query_rows(s, "DESCRIBE sa_posts");
        assert_eq!(
            desc_posts.len(),
            4,
            "[{backend}] DESCRIBE sa_posts row count"
        );
        assert_eq!(desc_posts[0][0], Value::Text("id".to_owned()));
        assert_eq!(desc_posts[3][0], Value::Text("title".to_owned()));

        // 4. Exact SQLAlchemy MySQL 8.4 `INSERT ... VALUES (...) AS new ON DUPLICATE KEY UPDATE`.
        exec_ok(
            s,
            "INSERT INTO sa_users (id, email, name, age, balance, is_active, avatar) VALUES \
             (1, 'alice@sa.dev', 'Alice', 30, 125.50, 1, X'deadbeef'), \
             (2, 'bob@sa.dev', 'Bob', 25, 40.00, 1, NULL)",
        );
        // CHECK constraint rejects negative age.
        assert_err_code(
            s,
            "INSERT INTO sa_users (email, name, age, balance, is_active) VALUES ('bad@sa.dev', 'Bad', -1, 0.00, 1)",
            3819,
        );

        exec_ok(
            s,
            "INSERT INTO sa_users (id, email, name, age, balance, is_active, avatar) \
             VALUES (1, 'alice@sa.dev', 'Alice V2', 31, 999.99, 0, X'cafebabe') AS new \
             ON DUPLICATE KEY UPDATE name = new.name, age = new.age",
        );
        // Verify name & age updated from `new`, while balance/is_active remain original!
        assert_eq!(
            query_rows(
                s,
                "SELECT id, name, age, balance, is_active FROM sa_users WHERE id = 1"
            ),
            vec![vec![
                Value::Int(1),
                Value::Text("Alice V2".to_owned()),
                Value::Int(31),
                Value::Decimal(DecimalVal::new(12550, 2)),
                Value::TinyInt(1),
            ]],
            "[{backend}]"
        );
        // View reflects updated name.
        assert_eq!(
            query_rows(s, "SELECT id, name FROM sa_active_users ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("Alice V2".to_owned())],
                vec![Value::Int(2), Value::Text("Bob".to_owned())],
            ],
            "[{backend}]"
        );

        // Verify ON DELETE SET NULL and ON DELETE CASCADE on sa_posts.
        exec_ok(
            s,
            "INSERT INTO sa_posts (id, author_id, reviewer_id, title) VALUES \
             (10, 1, 2, 'Alice Post Reviewed By Bob'), \
             (11, 2, 1, 'Bob Post Reviewed By Alice')",
        );
        exec_ok(s, "COMMIT");

        // Deleting Bob (id=2): post 10 reviewer_id -> NULL (SET NULL); post 11 deleted (CASCADE).
        exec_ok(s, "DELETE FROM sa_users WHERE id = 2");
        assert_eq!(
            query_rows(
                s,
                "SELECT id, author_id, reviewer_id, title FROM sa_posts ORDER BY id"
            ),
            vec![vec![
                Value::Int(10),
                Value::Int(1),
                Value::Null,
                Value::Text("Alice Post Reviewed By Bob".to_owned()),
            ]],
            "[{backend}]"
        );
        exec_ok(s, "COMMIT");

        // 5. SAVEPOINT / ROLLBACK TO SAVEPOINT under AUTOCOMMIT = 0.
        exec_ok(
            s,
            "INSERT INTO sa_users (id, email, name, age, balance, is_active) \
             VALUES (3, 'carol@sa.dev', 'Carol', 28, 10.00, 1)",
        );
        assert!(s.in_transaction(), "[{backend}] expected active tx");
        exec_ok(s, "SAVEPOINT sp_orm");
        exec_ok(
            s,
            "INSERT INTO sa_users (id, email, name, age, balance, is_active) \
             VALUES (4, 'dave@sa.dev', 'Dave', 40, 20.00, 1)",
        );
        exec_ok(s, "UPDATE sa_users SET name = 'TempName' WHERE id = 1");
        exec_ok(s, "ROLLBACK TO SAVEPOINT sp_orm");
        exec_ok(s, "RELEASE SAVEPOINT sp_orm");
        exec_ok(s, "COMMIT");

        assert_eq!(
            query_rows(s, "SELECT id, name FROM sa_users ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("Alice V2".to_owned())],
                vec![Value::Int(3), Value::Text("Carol".to_owned())],
            ],
            "[{backend}] savepoint rollback state mismatch"
        );
    });
}

// ============================================================================
// 2. Drizzle ORM: DEFAULT Keyword, LATERAL, JSON_ARRAYAGG / JSON_OBJECTAGG
// ============================================================================

#[test]
fn block_t_drizzle_default_lateral_json_agg_and_window_order() {
    run_on_all_backends("drizzle", |s, backend| {
        exec_ok(
            s,
            "CREATE TABLE drz_users ( \
                id INT PRIMARY KEY AUTO_INCREMENT, \
                email VARCHAR(120) NOT NULL UNIQUE, \
                name VARCHAR(80) NOT NULL, \
                active BOOLEAN NOT NULL DEFAULT true, \
                balance DECIMAL(10, 2) NOT NULL DEFAULT 0.00, \
                meta JSON, \
                secret VARCHAR(64), \
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP \
             )",
        );
        exec_ok(
            s,
            "CREATE TABLE drz_posts ( \
                id INT PRIMARY KEY AUTO_INCREMENT, \
                author_id INT NOT NULL, \
                title VARCHAR(120) NOT NULL, \
                views INT NOT NULL DEFAULT 0, \
                INDEX idx_drz_posts_author (author_id), \
                FOREIGN KEY (author_id) REFERENCES drz_users (id) ON DELETE CASCADE \
             )",
        );

        // 1. Drizzle `VALUES (DEFAULT, ...)` across AUTO_INCREMENT, explicit DEFAULT, nullable DEFAULT, CURRENT_TIMESTAMP.
        exec_ok(
            s,
            "INSERT INTO drz_users (id, email, name, active, balance, meta, secret, created_at) \
             VALUES (DEFAULT, 'alice@drz.io', 'Alice', DEFAULT, DEFAULT, DEFAULT, DEFAULT, DEFAULT)",
        );
        exec_ok(
            s,
            "INSERT INTO drz_users (id, email, name, active, balance, meta, secret, created_at) \
             VALUES (DEFAULT, 'bob@drz.io', 'Bob', DEFAULT, DEFAULT, DEFAULT, DEFAULT, DEFAULT)",
        );
        assert_eq!(
            query_rows(
                s,
                "SELECT id, email, name, active, balance, meta, secret, created_at IS NOT NULL \
                 FROM drz_users ORDER BY id"
            ),
            vec![
                vec![
                    Value::Int(1),
                    Value::Text("alice@drz.io".to_owned()),
                    Value::Text("Alice".to_owned()),
                    Value::TinyInt(1),
                    Value::Decimal(DecimalVal::new(0, 2)),
                    Value::Null,
                    Value::Null,
                    Value::BigInt(1),
                ],
                vec![
                    Value::Int(2),
                    Value::Text("bob@drz.io".to_owned()),
                    Value::Text("Bob".to_owned()),
                    Value::TinyInt(1),
                    Value::Decimal(DecimalVal::new(0, 2)),
                    Value::Null,
                    Value::Null,
                    Value::BigInt(1),
                ],
            ],
            "[{backend}] DEFAULT insert mismatch"
        );

        // NOT NULL column with no default -> 1364 / HY000.
        assert_err(
            s,
            "INSERT INTO drz_users (id, email, name, active, balance, meta, secret, created_at) \
             VALUES (DEFAULT, 'bad@drz.io', DEFAULT, DEFAULT, DEFAULT, DEFAULT, DEFAULT, DEFAULT)",
            1364,
            "HY000",
        );

        // UPDATE ... SET col = DEFAULT.
        exec_ok(
            s,
            "UPDATE drz_users SET active = false, balance = 99.95, secret = 'classified' WHERE id = 1",
        );
        exec_ok(
            s,
            "UPDATE drz_users SET active = DEFAULT, balance = DEFAULT, secret = DEFAULT WHERE id = 1",
        );
        assert_eq!(
            query_rows(
                s,
                "SELECT active, balance, secret FROM drz_users WHERE id = 1"
            ),
            vec![vec![
                Value::TinyInt(1),
                Value::Decimal(DecimalVal::new(0, 2)),
                Value::Null,
            ]],
            "[{backend}] UPDATE SET DEFAULT mismatch"
        );

        // ON DUPLICATE KEY UPDATE col = DEFAULT.
        exec_ok(
            s,
            "UPDATE drz_users SET active = false, balance = 42.50, secret = 's1' WHERE id = 1",
        );
        exec_ok(
            s,
            "INSERT INTO drz_users (id, email, name, active, balance, meta, secret, created_at) \
             VALUES (1, 'alice@drz.io', 'Alice', false, 12.34, NULL, 's2', DEFAULT) \
             ON DUPLICATE KEY UPDATE active = DEFAULT, balance = DEFAULT, secret = DEFAULT",
        );
        assert_eq!(
            query_rows(
                s,
                "SELECT active, balance, secret FROM drz_users WHERE id = 1"
            ),
            vec![vec![
                Value::TinyInt(1),
                Value::Decimal(DecimalVal::new(0, 2)),
                Value::Null,
            ]],
            "[{backend}] ON DUPLICATE KEY UPDATE DEFAULT mismatch"
        );

        // Invalid expression contexts for DEFAULT must be rejected with 1064.
        assert_err_code(s, "SELECT DEFAULT", 1064);
        assert_err_code(s, "SELECT DEFAULT + 1", 1064);
        assert_err_code(
            s,
            "UPDATE drz_users SET balance = DEFAULT + 1 WHERE id = 1",
            1064,
        );

        // 2. Exact Drizzle ORM relational query with LEFT JOIN LATERAL + JSON_ARRAYAGG + window ORDER BY.
        // Insert posts in ascending `views` order so descending `[250, 100]` proves window ordering!
        exec_ok(
            s,
            "INSERT INTO drz_posts (id, author_id, title, views) VALUES \
             (10, 1, 'Intro Post', 100), \
             (11, 1, 'Viral Post', 250)",
        );

        let drizzle_sql = "\
            SELECT `users`.`id`, `users`.`name`, `users_posts`.`data` AS `posts` \
            FROM `drz_users` `users` \
            LEFT JOIN LATERAL ( \
                SELECT COALESCE(JSON_ARRAYAGG(JSON_ARRAY(`users_posts`.`id`, `users_posts`.`title`, `users_posts`.`views`)), JSON_ARRAY()) AS `data` \
                FROM ( \
                    SELECT *, ROW_NUMBER() OVER (ORDER BY `users_posts`.`views` DESC) \
                    FROM `drz_posts` `users_posts` \
                    WHERE `users_posts`.`author_id` = `users`.`id` \
                ) `users_posts` \
            ) `users_posts` ON TRUE \
            ORDER BY `users`.`id` ASC";

        let rows = assert_scan_parity(s, drizzle_sql, backend, true);
        assert_eq!(rows.len(), 2, "[{backend}] expected 2 users");
        assert_eq!(rows[0][0], Value::Int(1));
        assert_eq!(rows[0][1], Value::Text("Alice".to_owned()));
        let alice_posts = parse_json_cell(&rows[0][2], "alice posts");
        assert_eq!(
            alice_posts,
            json(r#"[[11,"Viral Post",250],[10,"Intro Post",100]]"#),
            "[{backend}] expected descending views [250, 100] for Alice"
        );

        assert_eq!(rows[1][0], Value::Int(2));
        assert_eq!(rows[1][1], Value::Text("Bob".to_owned()));
        let bob_posts = parse_json_cell(&rows[1][2], "bob posts");
        assert_eq!(
            bob_posts,
            JsonValue::Array(Vec::new()),
            "[{backend}] expected empty [] JSON array for Bob"
        );

        // EXPLAIN / EXPLAIN FORMAT=TREE / EXPLAIN FORMAT=JSON / EXPLAIN ANALYZE on exact LATERAL query.
        let (exp_cols, exp_rows) = query_cols_and_rows(s, &format!("EXPLAIN {drizzle_sql}"));
        assert_eq!(exp_cols.len(), 12, "[{backend}] EXPLAIN 12 columns");
        assert!(
            exp_rows
                .iter()
                .any(|r| r[1].as_str() == Some("DEPENDENT DERIVED")),
            "[{backend}] EXPLAIN missing DEPENDENT DERIVED: {exp_rows:?}"
        );
        assert!(
            exp_rows
                .iter()
                .any(|r| r[11].as_str().is_some_and(|e| e.contains("Rematerialize"))),
            "[{backend}] EXPLAIN missing Rematerialize: {exp_rows:?}"
        );

        let tree_text = query_scalar(s, &format!("EXPLAIN FORMAT=TREE {drizzle_sql}"));
        let tree_str = tree_text.as_str().expect("EXPLAIN TREE text");
        assert!(
            tree_str.contains("Lateral derived scan") && tree_str.contains("Nested loop left join"),
            "[{backend}] EXPLAIN FORMAT=TREE mismatch:\n{tree_str}"
        );

        let json_text = query_scalar(s, &format!("EXPLAIN FORMAT=JSON {drizzle_sql}"));
        let json_doc = json(json_text.as_str().expect("EXPLAIN JSON text"));
        match &json_doc {
            JsonValue::Object(map) => {
                assert!(
                    map.contains_key(&JsonKey("query_block".to_owned())),
                    "[{backend}] EXPLAIN FORMAT=JSON missing query_block"
                );
            }
            other => panic!("[{backend}] expected JSON object, got {other:?}"),
        }

        let analyze_text = query_scalar(s, &format!("EXPLAIN ANALYZE {drizzle_sql}"));
        let analyze_str = analyze_text.as_str().expect("EXPLAIN ANALYZE text");
        assert!(
            analyze_str.contains("actual time=") && analyze_str.contains("Lateral derived scan"),
            "[{backend}] EXPLAIN ANALYZE mismatch:\n{analyze_str}"
        );

        // 3. JSON_ARRAYAGG & JSON_OBJECTAGG edge cases (+ force_full_scan differential parity).
        exec_ok(
            s,
            "CREATE TABLE drz_agg ( \
                id INT PRIMARY KEY, \
                grp VARCHAR(16) NOT NULL, \
                k VARCHAR(32), \
                v INT, \
                doc JSON \
             )",
        );
        exec_ok(
            s,
            "INSERT INTO drz_agg VALUES \
             (1, 'g1', 'a', 10, '{\"n\":1}'), \
             (2, 'g1', 'b', NULL, '{\"n\":2}'), \
             (3, 'g1', 'a', 30, NULL), \
             (4, 'g2', 'x', 7, '[1,2]')",
        );

        // 0 rows -> NULL for both JSON_ARRAYAGG and JSON_OBJECTAGG.
        assert_eq!(
            assert_scan_parity(
                s,
                "SELECT JSON_ARRAYAGG(v), JSON_OBJECTAGG(k, v) FROM drz_agg WHERE 1 = 0",
                backend,
                true,
            ),
            vec![vec![Value::Null, Value::Null]],
            "[{backend}] 0-row JSON aggs must return NULL"
        );

        // Mixed values + NULL + embedded JSON doc (NOT double-stringified!).
        let mixed_rows = assert_scan_parity(
            s,
            "SELECT JSON_ARRAYAGG(v), JSON_ARRAYAGG(doc) \
             FROM (SELECT id, v, doc FROM drz_agg WHERE grp = 'g1' ORDER BY id ASC) sub",
            backend,
            true,
        );
        assert_eq!(
            parse_json_cell(&mixed_rows[0][0], "JSON_ARRAYAGG mixed+null"),
            json("[10, null, 30]"),
            "[{backend}]"
        );
        assert_eq!(
            parse_json_cell(&mixed_rows[0][1], "JSON_ARRAYAGG embedded json"),
            json(r#"[{"n": 1}, {"n": 2}, null]"#),
            "[{backend}] embedded JSON doc must not be double-stringified"
        );

        // JSON_ARRAYAGG with GROUP BY + force_full_scan parity.
        let arr_grp = assert_scan_parity(
            s,
            "SELECT grp, JSON_ARRAYAGG(v) FROM (SELECT id, grp, v FROM drz_agg ORDER BY id ASC) sub GROUP BY grp ORDER BY grp ASC",
            backend,
            true,
        );
        assert_eq!(arr_grp.len(), 2, "[{backend}]");
        assert_eq!(arr_grp[0][0], Value::Text("g1".to_owned()));
        assert_eq!(
            parse_json_cell(&arr_grp[0][1], "g1 arrayagg"),
            json("[10, null, 30]")
        );
        assert_eq!(arr_grp[1][0], Value::Text("g2".to_owned()));
        assert_eq!(parse_json_cell(&arr_grp[1][1], "g2 arrayagg"), json("[7]"));

        // JSON_OBJECTAGG: duplicate key last-wins ('a' -> 30), NULL value -> JSON null, GROUP BY parity.
        let obj_grp = assert_scan_parity(
            s,
            "SELECT grp, JSON_OBJECTAGG(k, v) FROM (SELECT id, grp, k, v FROM drz_agg ORDER BY id ASC) sub GROUP BY grp ORDER BY grp ASC",
            backend,
            true,
        );
        assert_eq!(obj_grp.len(), 2, "[{backend}]");
        assert_eq!(
            parse_json_cell(&obj_grp[0][1], "g1 objectagg"),
            json(r#"{"a": 30, "b": null}"#),
            "[{backend}] duplicate key must be last-wins and NULL value must be JSON null"
        );
        assert_eq!(
            parse_json_cell(&obj_grp[1][1], "g2 objectagg"),
            json(r#"{"x": 7}"#)
        );

        // JSON_OBJECTAGG with NULL key -> 3158 / 22032.
        exec_ok(
            s,
            "INSERT INTO drz_agg VALUES (5, 'g_null', NULL, 99, NULL)",
        );
        assert_err(
            s,
            "SELECT JSON_OBJECTAGG(k, v) FROM drz_agg WHERE grp = 'g_null'",
            3158,
            "22032",
        );

        // 4. Negative LATERAL guards.
        // Non-lateral derived table referencing sibling table -> 1054 (unknown column).
        assert_err_code(
            s,
            "SELECT * FROM drz_users a JOIN (SELECT * FROM drz_posts b WHERE b.author_id = a.id) d ON TRUE",
            1054,
        );
        // RIGHT JOIN LATERAL -> 1064.
        assert_err_code(
            s,
            "SELECT * FROM drz_users a RIGHT JOIN LATERAL (SELECT * FROM drz_posts b WHERE b.author_id = a.id) d ON TRUE",
            1064,
        );
    });
}

// ============================================================================
// 3. Prisma 6 Startup, DDL, Exact INFORMATION_SCHEMA Introspection & BINARY
// ============================================================================

#[test]
fn block_t_prisma_introspection_binary_op_and_ddl() {
    run_on_all_backends("prisma", |s, backend| {
        // 1. Exact Prisma 6 startup queries.
        assert_eq!(
            query_rows(s, "SELECT @@socket, @@max_allowed_packet, @@wait_timeout"),
            vec![vec![
                Value::Text(String::new()),
                Value::BigInt(67_108_864),
                Value::BigInt(28_800),
            ]],
            "[{backend}]"
        );
        assert_eq!(
            query_rows(s, "SELECT @@version, @@GLOBAL.version"),
            vec![vec![
                Value::Text(SERVER_VERSION.to_owned()),
                Value::Text(SERVER_VERSION.to_owned()),
            ]],
            "[{backend}]"
        );
        assert_eq!(
            query_scalar(s, "SELECT @@lower_case_table_names"),
            Value::BigInt(0),
            "[{backend}]"
        );

        // 2. Exact Prisma 6 DDL (DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci + FK ALTER).
        exec_ok(
            s,
            "CREATE TABLE `User` ( \
                `id` INT NOT NULL AUTO_INCREMENT, \
                `email` VARCHAR(191) NOT NULL, \
                `name` VARCHAR(191) NULL, \
                `active` BOOLEAN NOT NULL DEFAULT true, \
                `createdAt` DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3), \
                UNIQUE INDEX `User_email_key`(`email`), \
                PRIMARY KEY (`id`) \
             ) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci",
        );
        exec_ok(
            s,
            "CREATE TABLE `Post` ( \
                `id` INT NOT NULL AUTO_INCREMENT, \
                `title` VARCHAR(191) NOT NULL, \
                `authorId` INT NOT NULL, \
                `score` INT NOT NULL DEFAULT 0, \
                CONSTRAINT `chk_post_score` CHECK (`score` >= 0), \
                PRIMARY KEY (`id`) \
             ) DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci",
        );
        exec_ok(
            s,
            "ALTER TABLE `Post` ADD CONSTRAINT `Post_authorId_fkey` \
             FOREIGN KEY (`authorId`) REFERENCES `User`(`id`) ON DELETE CASCADE ON UPDATE CASCADE",
        );
        exec_ok(
            s,
            "CREATE VIEW `ActiveUsers` AS SELECT `id`, `email` FROM `User` WHERE `active` = 1",
        );

        // Smoke-test inserted rows and ON UPDATE CASCADE / BINARY byte comparison.
        exec_ok(
            s,
            "INSERT INTO `User` (`id`, `email`, `name`) VALUES (1, 'Alice@Prisma.io', 'Alice')",
        );
        exec_ok(
            s,
            "INSERT INTO `Post` (`id`, `title`, `authorId`) VALUES (10, 'Hello Prisma', 1)",
        );
        assert_eq!(
            query_rows(
                s,
                "SELECT `id`, `active`, `createdAt` IS NOT NULL FROM `User` WHERE BINARY `email` = 'Alice@Prisma.io'"
            ),
            vec![vec![Value::Int(1), Value::TinyInt(1), Value::BigInt(1)]],
            "[{backend}] BINARY exact case match"
        );
        assert!(
            query_rows(
                s,
                "SELECT `id` FROM `User` WHERE BINARY `email` = 'alice@prisma.io'"
            )
            .is_empty(),
            "[{backend}] BINARY comparison must be byte-exact case-sensitive"
        );
        assert_eq!(
            query_rows(s, "SELECT BINARY 'User' = 'User', BINARY 'User' = 'user'"),
            vec![vec![Value::BigInt(1), Value::BigInt(0)]],
            "[{backend}]"
        );
        // Verify ON UPDATE CASCADE propagates User.id -> Post.authorId.
        exec_ok(s, "UPDATE `User` SET `id` = 7 WHERE `id` = 1");
        assert_eq!(
            query_rows(s, "SELECT `id`, `authorId` FROM `Post` WHERE `id` = 10"),
            vec![vec![Value::Int(10), Value::Int(7)]],
            "[{backend}] ON UPDATE CASCADE mismatch"
        );

        // 3. All exact Prisma 6 INFORMATION_SCHEMA introspection queries.
        // 3a. VIEWS.
        let view_rows = query_rows(
            s,
            "SELECT TABLE_NAME AS view_name, VIEW_DEFINITION AS view_sql \
             FROM information_schema.views \
             WHERE TABLE_SCHEMA = DATABASE() \
             ORDER BY BINARY TABLE_NAME",
        );
        assert_eq!(view_rows.len(), 1, "[{backend}]");
        assert_eq!(view_rows[0][0], Value::Text("ActiveUsers".to_owned()));
        assert!(
            view_rows[0][1].as_str().unwrap().contains("FROM `User`"),
            "[{backend}] unexpected view_sql: {:?}",
            view_rows[0][1]
        );

        // 3b. TABLES JOIN COLUMNS with BINARY (CREATE_OPTIONS present).
        let tbl_join_rows = query_rows(
            s,
            "SELECT \
                table_info.TABLE_NAME AS table_name, \
                table_info.CREATE_OPTIONS AS create_options, \
                table_info.TABLE_COMMENT AS table_comment \
             FROM information_schema.tables AS table_info \
             JOIN information_schema.columns AS column_info \
               ON BINARY column_info.TABLE_NAME = BINARY table_info.TABLE_NAME \
              AND BINARY column_info.TABLE_SCHEMA = BINARY table_info.TABLE_SCHEMA \
             WHERE table_info.TABLE_SCHEMA = DATABASE() \
               AND table_info.TABLE_TYPE = 'BASE TABLE' \
             GROUP BY table_info.TABLE_NAME, table_info.CREATE_OPTIONS, table_info.TABLE_COMMENT \
             ORDER BY BINARY table_info.TABLE_NAME",
        );
        assert_eq!(
            tbl_join_rows,
            vec![
                vec![
                    Value::Text("Post".to_owned()),
                    Value::Text(String::new()),
                    Value::Text(String::new()),
                ],
                vec![
                    Value::Text("User".to_owned()),
                    Value::Text(String::new()),
                    Value::Text(String::new()),
                ],
            ],
            "[{backend}] Prisma TABLES JOIN COLUMNS mismatch"
        );

        // 3c. TABLE_CONSTRAINTS LEFT JOIN CHECK_CONSTRAINTS.
        let chk_rows = query_rows(
            s,
            "SELECT \
                tc.TABLE_NAME AS table_name, \
                tc.CONSTRAINT_NAME AS constraint_name, \
                cc.CHECK_CLAUSE AS check_clause \
             FROM information_schema.table_constraints AS tc \
             LEFT JOIN information_schema.check_constraints AS cc \
               ON tc.CONSTRAINT_SCHEMA = cc.CONSTRAINT_SCHEMA \
              AND tc.CONSTRAINT_NAME = cc.CONSTRAINT_NAME \
             WHERE tc.TABLE_SCHEMA = DATABASE() \
               AND tc.CONSTRAINT_TYPE = 'CHECK' \
             ORDER BY BINARY tc.TABLE_NAME, BINARY tc.CONSTRAINT_NAME",
        );
        assert_eq!(chk_rows.len(), 1, "[{backend}]");
        assert_eq!(chk_rows[0][0], Value::Text("Post".to_owned()));
        assert_eq!(chk_rows[0][1], Value::Text("chk_post_score".to_owned()));
        assert!(
            chk_rows[0][2].as_str().unwrap().contains("score"),
            "[{backend}] unexpected check_clause: {:?}",
            chk_rows[0][2]
        );

        // 3d. COLUMNS with IF(column_comment = '', NULL, column_comment), tinyint(1), CURRENT_TIMESTAMP / DEFAULT_GENERATED.
        let col_rows = query_rows(
            s,
            "SELECT \
                column_name, \
                data_type, \
                column_type, \
                column_default, \
                is_nullable, \
                extra, \
                IF(column_comment = '', NULL, column_comment) AS column_comment \
             FROM information_schema.columns \
             WHERE table_schema = DATABASE() \
               AND BINARY table_name = 'User' \
             ORDER BY ordinal_position",
        );
        assert_eq!(
            col_rows,
            vec![
                vec![
                    Value::Text("id".to_owned()),
                    Value::Text("int".to_owned()),
                    Value::Text("int".to_owned()),
                    Value::Null,
                    Value::Text("NO".to_owned()),
                    Value::Text("auto_increment".to_owned()),
                    Value::Null,
                ],
                vec![
                    Value::Text("email".to_owned()),
                    Value::Text("varchar".to_owned()),
                    Value::Text("varchar(191)".to_owned()),
                    Value::Null,
                    Value::Text("NO".to_owned()),
                    Value::Text(String::new()),
                    Value::Null,
                ],
                vec![
                    Value::Text("name".to_owned()),
                    Value::Text("varchar".to_owned()),
                    Value::Text("varchar(191)".to_owned()),
                    Value::Null,
                    Value::Text("YES".to_owned()),
                    Value::Text(String::new()),
                    Value::Null,
                ],
                vec![
                    Value::Text("active".to_owned()),
                    Value::Text("tinyint".to_owned()),
                    Value::Text("tinyint(1)".to_owned()),
                    Value::Text("1".to_owned()),
                    Value::Text("NO".to_owned()),
                    Value::Text(String::new()),
                    Value::Null,
                ],
                vec![
                    Value::Text("createdAt".to_owned()),
                    Value::Text("datetime".to_owned()),
                    Value::Text("datetime(3)".to_owned()),
                    Value::Text("CURRENT_TIMESTAMP".to_owned()),
                    Value::Text("NO".to_owned()),
                    Value::Text("DEFAULT_GENERATED".to_owned()),
                    Value::Null,
                ],
            ],
            "[{backend}] Prisma COLUMNS introspection mismatch"
        );
        // Verify BINARY table_name = 'user' does NOT match 'User'.
        assert!(
            query_rows(
                s,
                "SELECT column_name FROM information_schema.columns \
                 WHERE table_schema = DATABASE() AND BINARY table_name = 'user'"
            )
            .is_empty(),
            "[{backend}]"
        );

        // 3e. KEY_COLUMN_USAGE INNER JOIN REFERENTIAL_CONSTRAINTS with BINARY.
        let fk_rows = query_rows(
            s,
            "SELECT \
                kcu.constraint_name, \
                kcu.table_name, \
                kcu.column_name, \
                kcu.referenced_table_name, \
                kcu.referenced_column_name, \
                kcu.ordinal_position, \
                rc.delete_rule, \
                rc.update_rule \
             FROM information_schema.key_column_usage AS kcu \
             INNER JOIN information_schema.referential_constraints AS rc \
               ON BINARY kcu.constraint_name = BINARY rc.constraint_name \
              AND BINARY kcu.table_name = BINARY rc.table_name \
              AND BINARY kcu.constraint_schema = BINARY rc.constraint_schema \
             WHERE kcu.table_schema = DATABASE() \
               AND kcu.referenced_table_name IS NOT NULL \
             ORDER BY BINARY kcu.table_name, BINARY kcu.constraint_name, kcu.ordinal_position",
        );
        assert_eq!(
            fk_rows,
            vec![vec![
                Value::Text("Post_authorId_fkey".to_owned()),
                Value::Text("Post".to_owned()),
                Value::Text("authorId".to_owned()),
                Value::Text("User".to_owned()),
                Value::Text("id".to_owned()),
                Value::BigInt(1),
                Value::Text("CASCADE".to_owned()),
                Value::Text("CASCADE".to_owned()),
            ]],
            "[{backend}] Prisma FK introspection mismatch"
        );

        // 3f. STATISTICS with ORDER BY BINARY.
        let stat_rows = query_rows(
            s,
            "SELECT table_name, index_name, column_name, non_unique, seq_in_index \
             FROM information_schema.statistics \
             WHERE table_schema = DATABASE() \
             ORDER BY BINARY table_name, BINARY index_name, seq_in_index",
        );
        assert_eq!(
            stat_rows,
            vec![
                vec![
                    Value::Text("Post".to_owned()),
                    Value::Text("PRIMARY".to_owned()),
                    Value::Text("id".to_owned()),
                    Value::BigInt(0),
                    Value::BigInt(1),
                ],
                // The index of the foreign key.
                vec![
                    Value::Text("Post".to_owned()),
                    Value::Text("Post_authorId_fkey".to_owned()),
                    Value::Text("authorId".to_owned()),
                    Value::BigInt(1),
                    Value::BigInt(1),
                ],
                vec![
                    Value::Text("User".to_owned()),
                    Value::Text("PRIMARY".to_owned()),
                    Value::Text("id".to_owned()),
                    Value::BigInt(0),
                    Value::BigInt(1),
                ],
                vec![
                    Value::Text("User".to_owned()),
                    Value::Text("User_email_key".to_owned()),
                    Value::Text("email".to_owned()),
                    Value::BigInt(0),
                    Value::BigInt(1),
                ],
            ],
            "[{backend}] Prisma STATISTICS introspection mismatch"
        );

        // 3g. ROUTINES.
        assert!(
            query_rows(
                s,
                "SELECT routine_name AS name, routine_definition AS definition \
                 FROM information_schema.routines \
                 WHERE ROUTINE_SCHEMA = DATABASE() AND ROUTINE_TYPE = 'PROCEDURE'"
            )
            .is_empty(),
            "[{backend}]"
        );

        // 4. Reject unsupported table options explicitly.
        assert_err_code(
            s,
            "CREATE TABLE bad_engine (id INT PRIMARY KEY) ENGINE=MyISAM",
            1235,
        );
        assert_err_code(
            s,
            "CREATE TABLE bad_charset (id INT PRIMARY KEY) DEFAULT CHARSET=koi8r",
            1115,
        );
        assert_err_code(
            s,
            "CREATE TABLE bad_collate (id INT PRIMARY KEY) DEFAULT CHARACTER SET utf8mb4 COLLATE=utf8mb4_bogus_ci",
            1273,
        );
        assert_err_code(s, "SELECT * FROM bad_engine", 1146);
        assert_err_code(s, "SELECT * FROM bad_charset", 1146);
        assert_err_code(s, "SELECT * FROM bad_collate", 1146);
    });
}

// ============================================================================
// 4. mysqldump / CLI Sysvars, FK Checks, Locks, Eager Snapshots & Strict Mode
// ============================================================================

#[test]
fn block_t_mysqldump_cli_sysvars_fk_checks_locks_and_strict_mode() {
    run_on_all_backends("mysqldump", |s, backend| {
        exec_ok(
            s,
            "CREATE TABLE md_src (id INT PRIMARY KEY, val VARCHAR(32) NOT NULL)",
        );
        exec_ok(s, "INSERT INTO md_src VALUES (1, 'one'), (2, 'two')");

        // 1. Comment-only SQL returns OK without clearing SHOW WARNINGS or active tx; pure whitespace -> 1065 / 42000.
        exec_ok(s, "ALTER TABLE md_src DISABLE KEYS");
        assert_eq!(s.last_warnings().len(), 1, "[{backend}]");
        assert_eq!(s.last_warnings()[0].code, 1031, "[{backend}]");
        assert_eq!(exec_ok(s, "-- MySQL dump 10.13"), (0, 0, 0));
        assert_eq!(exec_ok(s, "/* comment */"), (0, 0, 0));
        assert_eq!(
            s.last_warnings().len(),
            1,
            "[{backend}] comment-only SQL must preserve Note 1031"
        );
        let warn_rows = query_rows(s, "SHOW WARNINGS");
        assert_eq!(warn_rows.len(), 1, "[{backend}]");
        assert_eq!(warn_rows[0][0], Value::Text("Note".to_owned()));
        assert_eq!(warn_rows[0][1], Value::Int(1031));

        // Inside an active transaction: comment-only SQL preserves BOTH active tx AND warnings.
        exec_ok(s, "BEGIN");
        exec_ok(
            s,
            "INSERT IGNORE INTO md_src VALUES (1, 'dup_ignored'), (99, 'uncommitted')",
        );
        assert!(s.in_transaction(), "[{backend}]");
        assert_eq!(s.last_warnings().len(), 1, "[{backend}]");
        assert_eq!(s.last_warnings()[0].code, 1062, "[{backend}]");

        assert_eq!(exec_ok(s, "-- MySQL dump 10.13"), (0, 0, 0));
        assert!(
            s.in_transaction(),
            "[{backend}] -- comment must keep tx open"
        );
        assert_eq!(
            s.last_warnings().len(),
            1,
            "[{backend}] -- comment must preserve tx warnings"
        );
        assert_eq!(exec_ok(s, "/* comment */"), (0, 0, 0));
        assert!(
            s.in_transaction(),
            "[{backend}] block comment must keep tx open"
        );
        let tx_warn_rows = query_rows(s, "SHOW WARNINGS");
        assert_eq!(tx_warn_rows.len(), 1, "[{backend}]");
        assert_eq!(tx_warn_rows[0][1], Value::Int(1062));

        // Uncommitted row is still inside tx and rolls back cleanly.
        assert_eq!(
            query_rows(s, "SELECT id FROM md_src WHERE id = 99"),
            vec![vec![Value::Int(99)]],
            "[{backend}]"
        );
        exec_ok(s, "ROLLBACK");
        assert!(
            query_rows(s, "SELECT id FROM md_src WHERE id = 99").is_empty(),
            "[{backend}]"
        );

        // Pure whitespace and empty SQL return 1065 / 42000.
        assert_err(s, "   \t\r\n  ", 1065, "42000");
        assert_err(s, "", 1065, "42000");

        // 2. SHOW [SESSION|GLOBAL] VARIABLES, SHOW TABLE STATUS, SHOW FIELDS, INFORMATION_SCHEMA.FILES.
        assert!(
            query_rows(s, "SHOW VARIABLES").len() >= 15,
            "[{backend}] SHOW VARIABLES should list all supported sysvars"
        );
        assert_eq!(
            query_rows(s, "SHOW VARIABLES LIKE 'gtid_mode'"),
            vec![vec![
                Value::Text("gtid_mode".to_owned()),
                Value::Text("OFF".to_owned()),
            ]],
            "[{backend}]"
        );
        assert_eq!(
            query_rows(s, "SHOW GLOBAL VARIABLES LIKE 'gtid_mode'"),
            vec![vec![
                Value::Text("gtid_mode".to_owned()),
                Value::Text("OFF".to_owned()),
            ]],
            "[{backend}]"
        );
        assert_eq!(
            query_rows(s, "SHOW SESSION VARIABLES LIKE 'foreign_key%'"),
            vec![vec![
                Value::Text("foreign_key_checks".to_owned()),
                Value::Text("ON".to_owned()),
            ]],
            "[{backend}]"
        );

        // Exact 3-comment mysqldump view creation (both CREATE /*!50001 ...*/ and /*!50001 CREATE ...*/ forms).
        exec_ok(
            s,
            "CREATE /*!50001 ALGORITHM=UNDEFINED */ \
             /*!50013 DEFINER=`root`@`127.0.0.1` SQL SECURITY DEFINER */ \
             /*!50001 VIEW `md_view` AS SELECT `id` AS `id`, `val` AS `val` FROM `md_src` */",
        );
        exec_ok(
            s,
            "/*!50001 CREATE ALGORITHM=UNDEFINED */ \
             /*!50013 DEFINER=`root`@`127.0.0.1` SQL SECURITY DEFINER */ \
             /*!50001 VIEW `md_view2` AS SELECT `id` AS `id` FROM `md_src` */",
        );
        assert_eq!(
            query_rows(s, "SELECT id, val FROM md_view ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("one".to_owned())],
                vec![Value::Int(2), Value::Text("two".to_owned())],
            ],
            "[{backend}]"
        );
        assert_eq!(
            query_rows(s, "SELECT id FROM md_view2 ORDER BY id"),
            vec![vec![Value::Int(1)], vec![Value::Int(2)]],
            "[{backend}]"
        );

        assert_eq!(
            query_rows(s, "SHOW TABLE STATUS").len(),
            3,
            "[{backend}] SHOW TABLE STATUS should list md_src, md_view, md_view2"
        );
        let sts = query_rows(s, "SHOW TABLE STATUS FROM `default` LIKE 'md_%'");
        assert_eq!(sts.len(), 3, "[{backend}]");
        assert_eq!(sts[0][0], Value::Text("md_src".to_owned()));
        assert_eq!(sts[0][1], Value::Text("InnoDB".to_owned()));
        assert_eq!(sts[0][17], Value::Text(String::new()));
        assert_eq!(sts[1][0], Value::Text("md_view".to_owned()));
        assert_eq!(sts[1][1], Value::Null);
        assert_eq!(sts[1][17], Value::Text("VIEW".to_owned()));
        assert_eq!(sts[2][0], Value::Text("md_view2".to_owned()));
        assert_eq!(sts[2][1], Value::Null);
        assert_eq!(sts[2][17], Value::Text("VIEW".to_owned()));

        let fields = query_rows(s, "SHOW FIELDS FROM md_src");
        assert_eq!(fields.len(), 2, "[{backend}]");
        assert_eq!(fields[0][0], Value::Text("id".to_owned()));
        assert_eq!(fields[1][0], Value::Text("val".to_owned()));

        assert!(
            query_rows(
                s,
                "SELECT LOGFILE_GROUP_NAME, FILE_NAME, TOTAL_EXTENTS, INITIAL_SIZE, ENGINE, EXTRA \
                 FROM INFORMATION_SCHEMA.FILES WHERE ENGINE = 'ndbcluster'"
            )
            .is_empty(),
            "[{backend}]"
        );

        // 3. Multi-assignment SET mixing @var and sysvars atomically + rollback on error.
        exec_ok(s, "SET @x = 42");
        assert_err(s, "SET @x = 999, sql_mode = 'BOGUS'", 1231, "42000");
        assert_eq!(
            query_scalar(s, "SELECT @x"),
            Value::BigInt(42),
            "[{backend}] failed multi-assignment SET must leave @x unchanged"
        );

        exec_ok(s, "SET @OLD_FK=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0");
        assert_eq!(
            query_rows(s, "SELECT @OLD_FK, @@FOREIGN_KEY_CHECKS"),
            vec![vec![Value::BigInt(1), Value::BigInt(0)]],
            "[{backend}]"
        );

        // 4. Real FOREIGN_KEY_CHECKS = 0: forward FK CREATE TABLE, out-of-order inserts & drops.
        exec_ok(
            s,
            "CREATE TABLE md_child ( \
                id INT PRIMARY KEY, \
                parent_id INT NOT NULL, \
                CONSTRAINT fk_md_parent FOREIGN KEY (parent_id) REFERENCES md_parent (id) \
             )",
        );
        exec_ok(s, "INSERT INTO md_child VALUES (1, 100)");
        exec_ok(s, "CREATE TABLE md_parent (id INT PRIMARY KEY)");
        exec_ok(s, "INSERT INTO md_parent VALUES (100)");
        // Drop referenced parent succeeds while FOREIGN_KEY_CHECKS = 0.
        exec_ok(s, "DROP TABLE md_parent");
        // Recreate parent so we can test re-enabled FK enforcement cleanly.
        exec_ok(s, "CREATE TABLE md_parent (id INT PRIMARY KEY)");
        exec_ok(s, "INSERT INTO md_parent VALUES (100)");

        // Re-enable FOREIGN_KEY_CHECKS from saved @OLD_FK -> full 1451/1452 enforcement restored!
        exec_ok(s, "SET FOREIGN_KEY_CHECKS=@OLD_FK");
        assert_eq!(
            query_scalar(s, "SELECT @@FOREIGN_KEY_CHECKS"),
            Value::BigInt(1),
            "[{backend}]"
        );
        assert_err(s, "INSERT INTO md_child VALUES (2, 999)", 1452, "23000");
        assert_err(s, "DELETE FROM md_parent WHERE id = 100", 1451, "23000");
        assert_err_code(s, "DROP TABLE md_parent", 3730);

        // 5. SQL_NO_CACHE, LOCK TABLES / UNLOCK TABLES, DISABLE/ENABLE KEYS + sql_notes suppression.
        assert_eq!(
            query_rows(
                s,
                "SELECT /*!40001 SQL_NO_CACHE */ * FROM md_src ORDER BY id"
            ),
            vec![
                vec![Value::Int(1), Value::Text("one".to_owned())],
                vec![Value::Int(2), Value::Text("two".to_owned())],
            ],
            "[{backend}]"
        );

        exec_ok(s, "LOCK TABLES md_src WRITE");
        exec_ok(s, "UNLOCK TABLES");

        exec_ok(s, "ALTER TABLE md_src DISABLE KEYS");
        assert_eq!(s.last_warnings().len(), 1, "[{backend}]");
        assert_eq!(s.last_warnings()[0].code, 1031, "[{backend}]");

        exec_ok(s, "SET sql_notes = 0");
        exec_ok(s, "/*!40000 ALTER TABLE md_src ENABLE KEYS */");
        assert!(
            s.last_warnings().is_empty(),
            "[{backend}] sql_notes=0 must suppress Note 1031"
        );
        exec_ok(s, "SET sql_notes = 1");
        exec_ok(s, "ALTER TABLE md_src ENABLE KEYS");
        assert_eq!(s.last_warnings().len(), 1, "[{backend}]");
        assert_eq!(s.last_warnings()[0].code, 1031, "[{backend}]");

        // 6. START TRANSACTION WITH CONSISTENT SNAPSHOT syntax on all backends.
        exec_ok(s, "START TRANSACTION /*!40100 WITH CONSISTENT SNAPSHOT */");
        assert!(s.in_transaction(), "[{backend}]");
        assert_eq!(query_rows(s, "SELECT id FROM md_src ORDER BY id").len(), 2);
        exec_ok(s, "COMMIT");

        // 7. Strict-mode safety invariant: versioned comment sql_mode weakening -> 1231 / 42000; SET GLOBAL of session vars -> 1228.
        assert_err(s, "/*!40100 SET @@SQL_MODE='BOGUS' */", 1231, "42000");
        assert_err(
            s,
            "/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='PAD_CHAR_TO_FULL_LENGTH' */",
            1231,
            "42000",
        );
        assert_eq!(
            query_scalar(s, "SELECT @OLD_SQL_MODE"),
            Value::Null,
            "[{backend}] failed multi-SET must not populate @OLD_SQL_MODE"
        );
        // Every mysqldump file starts with this. It turns strict mode off, as in MySQL.
        exec_ok(
            s,
            "/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */",
        );
        assert_eq!(
            query_scalar(s, "SELECT @@SQL_MODE"),
            Value::Text("NO_AUTO_VALUE_ON_ZERO".to_owned()),
            "[{backend}]"
        );
        exec_ok(s, "/*!40101 SET SQL_MODE=@OLD_SQL_MODE */");
        // Block O: SET GLOBAL is supported for global-scope sysvars; session-only variables
        // now fail precisely with 1228 / HY000 instead of the blanket 1235.
        exec_ok(s, "SET GLOBAL autocommit = 1");
        assert_err_code(s, "SET @@GLOBAL.sql_mode = 'BOGUS'", 1231);
        assert_err_code(s, "SET @a = 1, GLOBAL sql_log_bin = 0", 1228);
    });

    // 8. Eager MVCC snapshot proof for `START TRANSACTION WITH CONSISTENT SNAPSHOT` on BOTH concurrent backends!
    let verify_eager_snapshot = |sc: SharedCatalog, label: &str| {
        let mut s_reader = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        let mut s_writer = Session::with_shared_catalog(SessionConfig::default(), sc);

        exec_ok(
            &mut s_writer,
            "CREATE TABLE snap_items (id INT PRIMARY KEY, val VARCHAR(32) NOT NULL)",
        );
        exec_ok(&mut s_writer, "INSERT INTO snap_items VALUES (1, 'v1')");

        // Reader captures MVCC ReadView eagerly BEFORE any SELECT!
        exec_ok(&mut s_reader, "START TRANSACTION WITH CONSISTENT SNAPSHOT");

        // Writer commits updates and a new row AFTER snapshot start and BEFORE reader's first SELECT.
        exec_ok(
            &mut s_writer,
            "UPDATE snap_items SET val = 'v2' WHERE id = 1",
        );
        exec_ok(
            &mut s_writer,
            "INSERT INTO snap_items VALUES (2, 'after_snapshot')",
        );

        // Reader's FIRST SELECT MUST see only the eager snapshot state: [(1, 'v1')]!
        assert_eq!(
            query_rows(&mut s_reader, "SELECT id, val FROM snap_items ORDER BY id"),
            vec![vec![Value::Int(1), Value::Text("v1".to_owned())]],
            "[{label}] START TRANSACTION WITH CONSISTENT SNAPSHOT must capture MVCC ReadView eagerly"
        );
        exec_ok(&mut s_reader, "COMMIT");

        // After COMMIT, a new read sees the committed writer state.
        assert_eq!(
            query_rows(&mut s_reader, "SELECT id, val FROM snap_items ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Text("v2".to_owned())],
                vec![Value::Int(2), Value::Text("after_snapshot".to_owned())],
            ],
            "[{label}] post-commit read should see writer changes"
        );
    };

    // 8a. Concurrent in-memory.
    verify_eager_snapshot(SharedCatalog::new(), "shared_in_memory");

    // 8b. Concurrent persistent.
    let snap_dir = TempDirGuard::new("mysqldump_eager_snapshot");
    let sc_pers = SharedCatalog::open(snap_dir.path()).expect("open shared persistent");
    verify_eager_snapshot(sc_pers.clone(), "shared_persistent");
    sc_pers
        .lock()
        .verify_integrity()
        .expect("shared persistent snapshot integrity");
}

// ============================================================================
// 5. Live Loopback TCP Wire Protocol, Charset 63, Reset & Privilege Enforcement
// ============================================================================

#[test]
fn block_t_live_tcp_wire_protocol_and_privileges() {
    const CUSTOM_MAX_PACKET: usize = 2 * 1024 * 1024; // 2 MiB (distinct from 1 MiB default)
    let cfg = ServerConfig::new(0, "root", "root-secret-t", "appdb")
        .with_max_packet_bytes(CUSTOM_MAX_PACKET);
    let server = LoopbackServer::bind(cfg).expect("bind loopback server");
    let port = server.port();

    let mut root = WireClient::connect(port, "root", "root-secret-t", "appdb");

    // 1. Verify @@max_allowed_packet reflects configured ServerConfig.max_packet_bytes.
    let (_, max_pkt_rows) = root.query_rows("SELECT @@max_allowed_packet");
    assert_eq!(
        max_pkt_rows,
        vec![vec![Some(CUSTOM_MAX_PACKET.to_string())]]
    );
    let (_, var_pkt_rows) = root.query_rows("SHOW VARIABLES LIKE 'max_allowed_packet'");
    assert_eq!(
        var_pkt_rows,
        vec![vec![
            Some("max_allowed_packet".to_owned()),
            Some(CUSTOM_MAX_PACKET.to_string()),
        ]]
    );

    // 2. Verify character_set_results = 'binary' sets charset 63 in ColumnDefinition41,
    // and COM_RESET_CONNECTION resets session flags/locks while preserving @@max_allowed_packet.
    root.exec_ok(
        "CREATE TABLE wire_t ( \
            id INT PRIMARY KEY, \
            name VARCHAR(64) NOT NULL, \
            body TEXT NOT NULL, \
            payload JSON NOT NULL \
         )",
    );
    root.exec_ok("INSERT INTO wire_t VALUES (1, 'alice', 'hello', '{\"ok\":true}')");
    root.exec_ok("CREATE TABLE fk_parent (id INT PRIMARY KEY)");
    root.exec_ok("INSERT INTO fk_parent VALUES (1)");
    root.exec_ok(
        "CREATE TABLE fk_child (id INT PRIMARY KEY, pid INT NOT NULL, FOREIGN KEY (pid) REFERENCES fk_parent (id))",
    );

    // Baseline: text/varchar/json columns report CHARSET_UTF8MB4_BIN (46); INT reports CHARSET_BINARY (63).
    let (base_cols, _) = root.query_rows("SELECT id, name, body, payload FROM wire_t");
    assert_eq!(base_cols[0].charset, CHARSET_BINARY);
    assert_eq!(base_cols[1].charset, CHARSET_UTF8MB4_BIN);
    assert_eq!(base_cols[2].charset, CHARSET_UTF8MB4_BIN);
    assert_eq!(base_cols[3].charset, CHARSET_UTF8MB4_BIN);

    // Switch character_set_results to 'binary' and mutate all resettable Block T state.
    root.exec_ok(
        "SET SESSION character_set_results = 'binary', foreign_key_checks = 0, unique_checks = 0, sql_notes = 0",
    );
    root.exec_ok("LOCK TABLES wire_t WRITE");

    // Fast-path table scan resultset MUST report charset 63 on VARCHAR, TEXT, and JSON.
    let (bin_cols, bin_rows) = root.query_rows("SELECT id, name, body, payload FROM wire_t");
    assert_eq!(bin_rows.len(), 1);
    for col in &bin_cols {
        assert_eq!(
            col.charset, CHARSET_BINARY,
            "expected binary charset (63) for column `{}`",
            col.name
        );
    }
    // General (non-fast-path) resultset (SHOW CREATE TABLE & computed text) MUST also report charset 63.
    let (ddl_cols, _) = root.query_rows("SHOW CREATE TABLE wire_t");
    for col in &ddl_cols {
        assert_eq!(
            col.charset, CHARSET_BINARY,
            "expected binary charset (63) on SHOW CREATE TABLE col `{}`",
            col.name
        );
    }
    let (expr_cols, _) = root.query_rows("SELECT CONCAT(name, '!') AS label FROM wire_t");
    assert_eq!(expr_cols[0].charset, CHARSET_BINARY);

    // Confirm foreign_key_checks=0 & sql_notes=0 are active prior to reset.
    root.exec_ok("ALTER TABLE wire_t DISABLE KEYS");
    let (_, warn_before_reset) = root.query_rows("SHOW WARNINGS");
    assert!(
        warn_before_reset.is_empty(),
        "sql_notes=0 should suppress Note 1031 before reset"
    );

    // Send COM_RESET_CONNECTION!
    root.reset_connection();

    // Verify all resettable session vars are restored AND @@max_allowed_packet is preserved!
    let (_, post_reset) = root.query_rows(
        "SELECT @@foreign_key_checks, @@character_set_results, @@unique_checks, @@sql_notes, @@max_allowed_packet",
    );
    assert_eq!(
        post_reset,
        vec![vec![
            Some("1".to_owned()),
            Some("utf8mb4".to_owned()),
            Some("1".to_owned()),
            Some("1".to_owned()),
            Some(CUSTOM_MAX_PACKET.to_string()),
        ]]
    );

    // Text columns return to CHARSET_UTF8MB4_BIN (46) after reset.
    let (after_cols, _) = root.query_rows("SELECT id, name, body, payload FROM wire_t");
    assert_eq!(after_cols[0].charset, CHARSET_BINARY);
    assert_eq!(after_cols[1].charset, CHARSET_UTF8MB4_BIN);
    assert_eq!(after_cols[2].charset, CHARSET_UTF8MB4_BIN);
    assert_eq!(after_cols[3].charset, CHARSET_UTF8MB4_BIN);

    // Verify foreign_key_checks is enforced again after reset (orphan insert -> 1452).
    assert!(matches!(
        root.query("INSERT INTO fk_child VALUES (1, 999)"),
        WireReply::Err { errno: 1452, .. }
    ));

    // Verify sql_notes is restored to 1 (DISABLE KEYS now emits Note 1031).
    root.exec_ok("ALTER TABLE wire_t DISABLE KEYS");
    let (_, warn_after_reset) = root.query_rows("SHOW WARNINGS");
    assert_eq!(warn_after_reset.len(), 1);
    assert_eq!(warn_after_reset[0][1].as_deref(), Some("1031"));

    // Verify locked_tables was cleared by COM_RESET_CONNECTION:
    // Because locked_tables is empty, UNLOCK TABLES inside an explicit transaction does NOT commit it,
    // so the subsequent ROLLBACK cleanly discards the inserted row!
    root.exec_ok("BEGIN");
    root.exec_ok("INSERT INTO wire_t VALUES (99, 'ephemeral', 'tmp', '{}')");
    root.exec_ok("UNLOCK TABLES");
    root.exec_ok("ROLLBACK");
    let (_, check_ephemeral) = root.query_rows("SELECT id FROM wire_t WHERE id = 99");
    assert!(
        check_ephemeral.is_empty(),
        "COM_RESET_CONNECTION must clear locked_tables so UNLOCK TABLES does not implicitly commit"
    );

    // 3. Privilege enforcement over live TCP: LOCK TABLES, ALTER TABLE DISABLE KEYS, SHOW TABLE STATUS.
    root.exec_ok("CREATE TABLE pub_t (id INT PRIMARY KEY, v VARCHAR(32))");
    root.exec_ok("CREATE TABLE secret_t (id INT PRIMARY KEY, v VARCHAR(32))");
    root.exec_ok("CREATE VIEW pub_v AS SELECT id, v FROM pub_t");
    root.exec_ok("CREATE VIEW secret_v AS SELECT id, v FROM secret_t");

    root.exec_ok("CREATE USER 'no_sel'@'%' IDENTIFIED BY 'no-sel-pw'");
    root.exec_ok("GRANT INSERT ON appdb.pub_t TO 'no_sel'@'%'");

    root.exec_ok("CREATE USER 'reader'@'%' IDENTIFIED BY 'reader-pw'");
    root.exec_ok("GRANT SELECT ON appdb.pub_t TO 'reader'@'%'");

    // 3a. User without SELECT / ALTER is denied (1142) on LOCK TABLES & ALTER TABLE DISABLE KEYS.
    // As in MySQL, LOCK TABLES also needs that right on the database (1044).
    let mut no_sel = WireClient::connect(port, "no_sel", "no-sel-pw", "appdb");
    assert!(matches!(
        no_sel.query("LOCK TABLES pub_t READ"),
        WireReply::Err { errno: 1044, .. }
    ));
    root.exec_ok("GRANT LOCK TABLES ON appdb.* TO 'no_sel'@'%'");
    root.exec_ok("GRANT LOCK TABLES ON appdb.* TO 'reader'@'%'");
    for denied_sql in [
        "LOCK TABLES pub_t READ",
        "LOCK TABLES pub_t WRITE",
        "ALTER TABLE pub_t DISABLE KEYS",
        "ALTER TABLE pub_t ENABLE KEYS",
    ] {
        assert!(
            matches!(
                no_sel.query(denied_sql),
                WireReply::Err {
                    errno: 1142,
                    ref sqlstate,
                    ..
                } if sqlstate == "42000"
            ),
            "expected 1142/42000 for no_sel running `{denied_sql}`"
        );
    }
    no_sel.quit();

    // 3b. User with only SELECT on pub_t:
    // - LOCK TABLES pub_t READ succeeds
    // - LOCK TABLES pub_t WRITE succeeds too, as in MySQL
    // - LOCK TABLES secret_t READ denied (1142 - lacks SELECT)
    // - ALTER TABLE pub_t DISABLE/ENABLE KEYS denied (1142 - lacks ALTER)
    // - SHOW TABLE STATUS hides unauthorized tables & views!
    let mut reader = WireClient::connect(port, "reader", "reader-pw", "appdb");
    reader.exec_ok("LOCK TABLES pub_t READ");
    reader.exec_ok("UNLOCK TABLES");
    reader.exec_ok("LOCK TABLES pub_t WRITE");
    reader.exec_ok("UNLOCK TABLES");

    for denied_sql in [
        "LOCK TABLES secret_t READ",
        "ALTER TABLE pub_t DISABLE KEYS",
        "ALTER TABLE pub_t ENABLE KEYS",
    ] {
        assert!(
            matches!(
                reader.query(denied_sql),
                WireReply::Err {
                    errno: 1142,
                    ref sqlstate,
                    ..
                } if sqlstate == "42000"
            ),
            "expected 1142/42000 for reader running `{denied_sql}`"
        );
    }

    let (_, visible_status) = reader.query_rows("SHOW TABLE STATUS");
    let visible_names: Vec<String> = visible_status
        .iter()
        .map(|r| r[0].clone().expect("Name col"))
        .collect();
    assert_eq!(
        visible_names,
        vec!["pub_t".to_owned()],
        "unauthorized tables and views must be hidden from SHOW TABLE STATUS"
    );
    let (_, secret_status) = reader.query_rows("SHOW TABLE STATUS FROM appdb LIKE 'secret%'");
    assert!(
        secret_status.is_empty(),
        "secret tables/views must remain hidden even with LIKE filter"
    );

    // Grant UPDATE + ALTER on pub_t -> LOCK TABLES WRITE and DISABLE/ENABLE KEYS now succeed,
    // while secret_t stays hidden.
    root.exec_ok("GRANT UPDATE, ALTER ON appdb.pub_t TO 'reader'@'%'");
    reader.exec_ok("LOCK TABLES pub_t WRITE");
    reader.exec_ok("UNLOCK TABLES");
    reader.exec_ok("ALTER TABLE pub_t DISABLE KEYS");
    reader.exec_ok("ALTER TABLE pub_t ENABLE KEYS");
    let (_, still_visible) = reader.query_rows("SHOW TABLE STATUS");
    assert_eq!(still_visible.len(), 1);
    assert_eq!(still_visible[0][0].as_deref(), Some("pub_t"));

    reader.quit();
    root.quit();
}

// ============================================================================
// 5. Adversarial Block T Review Regressions (Findings #1–#7)
// ============================================================================

/// Creates `name` as `definition` says without the checks of a statement: an older version did not
/// compare it with the foreign keys that were waiting for it.
fn create_as_an_older_version(s: &mut Session, name: &str, definition: &str) {
    exec_ok(s, &format!("CREATE TABLE unchecked {definition}"));
    s.with_catalog_mut(|catalog| {
        let mut schema = catalog.get_schema("unchecked").unwrap().clone();
        schema.name = name.to_owned();
        catalog.create_table(schema).unwrap();
    });
    exec_ok(s, "DROP TABLE unchecked");
}

#[test]
fn block_t_adversarial_review_regressions() {
    // Findings #1, #2, #4, #5, #6 across ALL 4 backends (owned in-memory, owned persistent,
    // SharedCatalog persistent, SharedCatalog in-memory).
    run_on_all_backends("adv_regressions", |s, backend| {
        // ------------------------------------------------------------------
        // Finding #1 (HIGH): Forward mismatched-type FK created under
        // FOREIGN_KEY_CHECKS = 0 must NEVER return StorageError::CorruptPage (1030)! As in MySQL,
        // the parent is refused now, but an older version could make one.
        // ------------------------------------------------------------------
        exec_ok(s, "SET FOREIGN_KEY_CHECKS = 0");
        exec_ok(
            s,
            "CREATE TABLE adv_child ( \
                id INT PRIMARY KEY, \
                pid VARCHAR(20), \
                FOREIGN KEY (pid) REFERENCES adv_parent(id) \
             )",
        );
        let definition = "(id INT PRIMARY KEY)";
        assert_err_code(s, &format!("CREATE TABLE adv_parent {definition}"), 3780);
        create_as_an_older_version(s, "adv_parent", definition);
        exec_ok(s, "INSERT INTO adv_parent VALUES (1)");
        exec_ok(s, "INSERT INTO adv_child VALUES (1, 'seed')");

        // Composite PK parent with mismatched child FK column type.
        exec_ok(
            s,
            "CREATE TABLE adv_cchild ( \
                id INT PRIMARY KEY, \
                a INT, \
                b VARCHAR(20), \
                FOREIGN KEY (a, b) REFERENCES adv_cparent(a, b) \
             )",
        );
        let definition = "(a INT, b INT, PRIMARY KEY (a, b))";
        assert_err_code(s, &format!("CREATE TABLE adv_cparent {definition}"), 3780);
        create_as_an_older_version(s, "adv_cparent", definition);
        exec_ok(s, "INSERT INTO adv_cparent VALUES (1, 2)");

        // Matching-type forward FK to verify parent DELETE still enforces 1451.
        exec_ok(
            s,
            "CREATE TABLE adv_match_c ( \
                id INT PRIMARY KEY, \
                pid INT, \
                FOREIGN KEY (pid) REFERENCES adv_match_p(id) \
             )",
        );
        exec_ok(s, "CREATE TABLE adv_match_p (id INT PRIMARY KEY)");
        exec_ok(s, "INSERT INTO adv_match_p VALUES (1)");
        exec_ok(s, "INSERT INTO adv_match_c VALUES (10, 1)");
        exec_ok(s, "SET FOREIGN_KEY_CHECKS = 1");

        // Mismatched-type INSERT / UPDATE MUST fail with 1452 (never 1030 / CorruptPage!).
        assert_err(
            s,
            "INSERT INTO adv_child VALUES (2, 'hello')",
            1452,
            "23000",
        );
        assert_err(
            s,
            "UPDATE adv_child SET pid = 'world' WHERE id = 1",
            1452,
            "23000",
        );
        assert_err(
            s,
            "INSERT INTO adv_cchild VALUES (1, 1, 'nope')",
            1452,
            "23000",
        );

        // Parent DELETE against mismatched child succeeds cleanly (no CorruptPage),
        // and parent DELETE against matching child returns 1451.
        exec_ok(s, "DELETE FROM adv_parent WHERE id = 1");
        assert_err(s, "DELETE FROM adv_match_p WHERE id = 1", 1451, "23000");

        // ------------------------------------------------------------------
        // Finding #2 (MEDIUM): Multi-assignment SET rolls back inline `:=`
        // user-variable mutations on ANY error path!
        // ------------------------------------------------------------------
        exec_ok(s, "SET @leak = 0");
        assert_err_code(s, "SET @a = (@leak := 999), sql_mode = 'BOGUS'", 1231);
        assert_eq!(
            query_rows(s, "SELECT @leak, @a"),
            vec![vec![Value::BigInt(0), Value::Null]],
            "[{backend}] failed multi-assignment SET leaked inline := mutation"
        );
        // Also verify Phase-1 evaluation failure rolls back inline `:=`.
        assert_err_code(
            s,
            "SET @a = (@leak := 777), @b = (SELECT 1 UNION SELECT 2)",
            1242,
        );
        assert_eq!(
            query_scalar(s, "SELECT @leak"),
            Value::BigInt(0),
            "[{backend}] Phase-1 SET error leaked inline := mutation"
        );

        // ------------------------------------------------------------------
        // Finding #4: Block S1 implemented MySQL 8.4 §15.2.15.9 semantics:
        // comma-prefixed LATERAL before a RIGHT JOIN succeeds consistently
        // across PREPARE, EXPLAIN, and execution, while a RIGHT JOIN LATERAL
        // referencing the left operand of that same RIGHT JOIN fails with 1064.
        // ------------------------------------------------------------------
        exec_ok(s, "CREATE TABLE adv_a (id INT PRIMARY KEY)");
        exec_ok(s, "CREATE TABLE adv_b (id INT PRIMARY KEY)");
        exec_ok(s, "INSERT INTO adv_a VALUES (1), (2)");
        exec_ok(s, "INSERT INTO adv_b VALUES (1)");

        let lateral_comma_right = "SELECT * FROM adv_a, LATERAL (SELECT adv_a.id AS x) AS j RIGHT JOIN adv_b ON j.x = adv_b.id ORDER BY adv_a.id";
        s.prepare_statement(lateral_comma_right)
            .expect("PREPARE allows comma-prefixed LATERAL before RIGHT JOIN");
        s.execute_one(&format!("EXPLAIN {lateral_comma_right}"))
            .expect("EXPLAIN allows comma-prefixed LATERAL before RIGHT JOIN");
        assert_eq!(
            query_rows(s, lateral_comma_right),
            vec![
                vec![Value::Int(1), Value::Int(1), Value::Int(1)],
                vec![Value::Int(2), Value::Null, Value::Int(1)],
            ],
            "[{backend}] comma-prefixed LATERAL + RIGHT JOIN rows mismatch"
        );

        let lateral_bad_right = "SELECT * FROM adv_a, adv_b RIGHT JOIN LATERAL (SELECT adv_b.id AS x) AS j ON j.x = adv_b.id";
        let prep_err = s
            .prepare_statement(lateral_bad_right)
            .expect_err("PREPARE must reject RIGHT JOIN LATERAL referencing left operand");
        let explain_err = s
            .execute_one(&format!("EXPLAIN {lateral_bad_right}"))
            .expect_err("EXPLAIN must reject RIGHT JOIN LATERAL referencing left operand");
        let exec_err = s
            .execute_one(lateral_bad_right)
            .expect_err("EXEC must reject RIGHT JOIN LATERAL referencing left operand");
        assert_eq!(prep_err.errno, 1064, "[{backend}] PREPARE errno");
        assert_eq!(explain_err.errno, 1064, "[{backend}] EXPLAIN errno");
        assert_eq!(exec_err.errno, 1064, "[{backend}] EXEC errno");

        // ------------------------------------------------------------------
        // Finding #5: `REGEXP BINARY` stays case-sensitive even under
        // `SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci`!
        // ------------------------------------------------------------------
        exec_ok(s, "SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci");
        assert_eq!(
            query_scalar(s, "SELECT 'abc' REGEXP BINARY 'ABC'"),
            Value::BigInt(0),
            "[{backend}] REGEXP BINARY must remain case-sensitive under utf8mb4_0900_ai_ci"
        );
        assert_eq!(
            query_scalar(s, "SELECT 'abc' REGEXP BINARY 'abc'"),
            Value::BigInt(1),
            "[{backend}]"
        );
        exec_ok(s, "SET NAMES utf8mb4 COLLATE utf8mb4_bin");

        // ------------------------------------------------------------------
        // Finding #6: EXPLAIN on LATERAL with CTE succeeds, and
        // EXPLAIN FORMAT=TREE on LEFT JOIN LATERAL ... WHERE j.x IS NULL
        // shows "Nested loop left join" (NOT "antijoin")!
        // ------------------------------------------------------------------
        let cte_explain = query_rows(
            s,
            "EXPLAIN SELECT * FROM adv_a LEFT JOIN LATERAL (WITH c AS (SELECT adv_a.id) SELECT * FROM c) AS j ON TRUE",
        );
        assert!(
            !cte_explain.is_empty(),
            "[{backend}] EXPLAIN on LATERAL CTE must succeed"
        );

        let tree_val = query_scalar(
            s,
            "EXPLAIN FORMAT=TREE SELECT * FROM adv_a LEFT JOIN LATERAL (SELECT adv_a.id AS x) AS j ON TRUE WHERE j.x IS NULL",
        );
        let tree_str = tree_val.as_str().expect("EXPLAIN FORMAT=TREE returns text");
        assert!(
            tree_str.contains("Nested loop left join"),
            "[{backend}] expected 'Nested loop left join' in tree:\n{tree_str}"
        );
        assert!(
            !tree_str.to_ascii_lowercase().contains("antijoin"),
            "[{backend}] LATERAL LEFT JOIN must NOT be rendered as antijoin:\n{tree_str}"
        );
    });

    // ------------------------------------------------------------------
    // Findings #3 (chained ALTER TABLE ... RENAME TO privilege check)
    // and #7a (character_set_results = 'binary' in COM_STMT_PREPARE / COM_STMT_EXECUTE)
    // over a live authenticated loopback TCP server!
    // ------------------------------------------------------------------
    let cfg = ServerConfig::new(0, "root", "AdvRoot#9", "appdb");
    let server = LoopbackServer::bind(cfg).expect("bind loopback server");
    let port = server.port();

    let mut root = WireClient::connect(port, "root", "AdvRoot#9", "appdb");

    // Finding #3: Restricted user with ALTER, DROP on db1.t1; CREATE, INSERT, DROP on db2.t2
    // (NO ALTER on db2.t2); CREATE, INSERT on db3.t3 -> chained RENAME MUST fail 1142!
    root.exec_ok("CREATE DATABASE db1");
    root.exec_ok("CREATE DATABASE db2");
    root.exec_ok("CREATE DATABASE db3");
    root.exec_ok("CREATE TABLE db1.t1 (id INT PRIMARY KEY)");
    root.exec_ok("CREATE USER 'renamer'@'%' IDENTIFIED BY 'ren-pw'");
    root.exec_ok("GRANT ALTER, DROP ON db1.t1 TO 'renamer'@'%'");
    root.exec_ok("GRANT CREATE, INSERT, DROP ON db2.t2 TO 'renamer'@'%'");
    root.exec_ok("GRANT CREATE, INSERT ON db3.t3 TO 'renamer'@'%'");

    let mut renamer = WireClient::connect(port, "renamer", "ren-pw", "db1");
    for denied_sql in [
        "ALTER TABLE db1.t1 RENAME TO db2.t2, RENAME TO db3.t3",
        "ALTER TABLE db1.t1 RENAME TO db2.t2, ADD COLUMN x INT",
    ] {
        assert!(
            matches!(
                renamer.query(denied_sql),
                WireReply::Err {
                    errno: 1142,
                    ref sqlstate,
                    ..
                } if sqlstate == "42000"
            ),
            "expected 1142/42000 for renamer running `{denied_sql}`"
        );
    }
    // Grant ALTER on db2.t2 -> now chained rename succeeds!
    root.exec_ok("GRANT ALTER, CREATE ON db2.t2 TO 'renamer'@'%'");
    renamer.exec_ok("ALTER TABLE db1.t1 RENAME TO db2.t2, RENAME TO db3.t3");
    renamer.quit();

    // Finding #7a: SET SESSION character_set_results = 'binary' MUST emit charset 63
    // in BOTH COM_STMT_PREPARE and COM_STMT_EXECUTE column definitions!
    root.exec_ok("CREATE TABLE bin_proto_t (id INT PRIMARY KEY, name VARCHAR(32), doc JSON)");
    root.exec_ok("INSERT INTO bin_proto_t VALUES (1, 'hello', '{\"a\":1}')");
    root.exec_ok("SET SESSION character_set_results = 'binary'");

    let (stmt_id, prep_cols) = root.stmt_prepare("SELECT id, name, doc FROM bin_proto_t");
    assert_eq!(prep_cols.len(), 3);
    for col in &prep_cols {
        assert_eq!(
            col.charset, CHARSET_BINARY,
            "COM_STMT_PREPARE must emit charset 63 for `{}` when character_set_results='binary'",
            col.name
        );
    }

    let (exec_cols, exec_rows) = root.stmt_execute_cols(stmt_id);
    assert_eq!(exec_rows, 1);
    assert_eq!(exec_cols.len(), 3);
    for col in &exec_cols {
        assert_eq!(
            col.charset, CHARSET_BINARY,
            "COM_STMT_EXECUTE must emit charset 63 for `{}` when character_set_results='binary'",
            col.name
        );
    }

    // Switch back to utf8mb4 -> COM_STMT_EXECUTE & COM_STMT_PREPARE emit charset 46 for text/JSON.
    root.exec_ok("SET SESSION character_set_results = 'utf8mb4'");
    let (exec_cols_utf8, _) = root.stmt_execute_cols(stmt_id);
    assert_eq!(exec_cols_utf8[0].charset, CHARSET_BINARY);
    assert_eq!(exec_cols_utf8[1].charset, CHARSET_UTF8MB4_BIN);
    assert_eq!(exec_cols_utf8[2].charset, CHARSET_UTF8MB4_BIN);
    root.stmt_close(stmt_id);

    let (stmt_id2, prep_cols_utf8) = root.stmt_prepare("SELECT id, name, doc FROM bin_proto_t");
    assert_eq!(prep_cols_utf8[0].charset, CHARSET_BINARY);
    assert_eq!(prep_cols_utf8[1].charset, CHARSET_UTF8MB4_BIN);
    assert_eq!(prep_cols_utf8[2].charset, CHARSET_UTF8MB4_BIN);
    root.stmt_close(stmt_id2);
    root.quit();
    drop(server);

    // ------------------------------------------------------------------
    // Finding #7b: `preview_alter` on dependent multi-action ALTER TABLE
    // validates cleanly as `safe_to_execute == true`!
    // ------------------------------------------------------------------
    let prev_dir = TempDirGuard::new("adv_preview");
    {
        let mut s = Session::open(prev_dir.path()).expect("open preview session");
        exec_ok(
            &mut s,
            "CREATE TABLE t (id INT PRIMARY KEY, name VARCHAR(32))",
        );
        exec_ok(&mut s, "INSERT INTO t VALUES (1, 'a'), (2, 'b')");
        s.flush().expect("flush");
    }
    let mut cat = Catalog::open(prev_dir.path()).expect("open preview catalog");

    let p1 = preview_alter(
        &mut cat,
        "ALTER TABLE t ADD COLUMN x INT, ADD INDEX idx_x (x)",
    )
    .expect("preview ADD COLUMN + ADD INDEX");
    assert!(
        p1.safe_to_execute,
        "dependent ADD COLUMN + ADD INDEX must be safe_to_execute: {:?}",
        p1.precheck_errors
    );
    assert!(p1.precheck_errors.is_empty());

    let p2 = preview_alter(
        &mut cat,
        "ALTER TABLE t ADD COLUMN score INT DEFAULT 10, ADD INDEX idx_score (score), \
         ADD CONSTRAINT chk_s CHECK (score >= 0), RENAME COLUMN name TO label, \
         ADD INDEX idx_label (label, score)",
    )
    .expect("preview chained dependent multi-action ALTER");
    assert!(
        p2.safe_to_execute,
        "chained dependent multi-action ALTER must be safe_to_execute: {:?}",
        p2.precheck_errors
    );
    assert!(p2.precheck_errors.is_empty());

    // MySQL finds the columns to rename and to modify in the table as it was before the statement,
    // and so does the statement itself here.
    let chained = "ALTER TABLE t ADD COLUMN score INT DEFAULT 10, RENAME COLUMN score TO pts, \
                   MODIFY COLUMN pts BIGINT NOT NULL";
    let p3 = preview_alter(&mut cat, chained).expect("preview RENAME of a new column");
    assert!(!p3.safe_to_execute);
    assert_eq!(p3.precheck_errors, ["Unknown column 'score' in 't'"]);

    // Negative check: duplicate UNIQUE backfill value across 2 existing rows MUST still be caught!
    let p_dup = preview_alter(
        &mut cat,
        "ALTER TABLE t ADD COLUMN tag INT DEFAULT 5, ADD UNIQUE INDEX uq_tag (tag)",
    )
    .expect("preview duplicate unique backfill");
    assert!(
        !p_dup.safe_to_execute,
        "duplicate UNIQUE backfill must fail precheck"
    );

    // Negative check: duplicate column name within the same multi-action ALTER must be caught!
    let p_dup_col = preview_alter(&mut cat, "ALTER TABLE t ADD COLUMN z INT, ADD COLUMN z INT")
        .expect("preview duplicate column in multi-action ALTER");
    assert!(
        !p_dup_col.safe_to_execute,
        "duplicate column added twice in one ALTER must fail precheck"
    );
}

// ============================================================================
// 6. PR #12 Devin Review Regression Suite (BUG_0001..BUG_0008)
// ============================================================================

#[test]
fn block_t_pr12_devin_review_regressions() {
    run_on_all_backends("pr12_devin_review", |s, backend| {
        // ------------------------------------------------------------------
        // BUG_0001: BEGIN / START TRANSACTION [WITH CONSISTENT SNAPSHOT] must
        // implicitly release LOCK TABLES so a subsequent UNLOCK TABLES does
        // NOT commit the new transaction!
        // ------------------------------------------------------------------
        exec_ok(s, "CREATE TABLE bug1_t (id INT PRIMARY KEY)");
        exec_ok(s, "LOCK TABLES bug1_t WRITE");
        exec_ok(s, "BEGIN");
        exec_ok(s, "INSERT INTO bug1_t VALUES (1)");
        exec_ok(s, "UNLOCK TABLES");
        exec_ok(s, "ROLLBACK");
        assert_eq!(
            query_scalar(s, "SELECT COUNT(*) FROM bug1_t"),
            Value::BigInt(0),
            "[{backend}] BUG_0001: BEGIN must clear locked_tables so UNLOCK TABLES does not commit before ROLLBACK"
        );

        exec_ok(s, "LOCK TABLES bug1_t WRITE");
        exec_ok(s, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
        exec_ok(s, "INSERT INTO bug1_t VALUES (2)");
        exec_ok(s, "UNLOCK TABLES");
        exec_ok(s, "ROLLBACK");
        assert_eq!(
            query_scalar(s, "SELECT COUNT(*) FROM bug1_t"),
            Value::BigInt(0),
            "[{backend}] BUG_0001: START TRANSACTION WITH CONSISTENT SNAPSHOT must clear locked_tables"
        );

        // Positive MySQL 8.4 parity: WITHOUT an intervening BEGIN, UNLOCK TABLES commits
        // an implicit autocommit=0 transaction started while table locks are still active.
        exec_ok(s, "SET autocommit = 0");
        exec_ok(s, "LOCK TABLES bug1_t WRITE");
        exec_ok(s, "INSERT INTO bug1_t VALUES (3)");
        exec_ok(s, "UNLOCK TABLES");
        exec_ok(s, "ROLLBACK");
        exec_ok(s, "SET autocommit = 1");
        assert_eq!(
            query_rows(s, "SELECT id FROM bug1_t ORDER BY id"),
            vec![vec![Value::Int(3)]],
            "[{backend}] BUG_0001 parity: UNLOCK TABLES must still commit active tx when LOCK TABLES is held"
        );

        // ------------------------------------------------------------------
        // BUG_0002: Forward foreign keys created under FOREIGN_KEY_CHECKS = 0
        // with different casing than the later-created parent table must be
        // enforced consistently on DELETE / UPDATE / multi-UPDATE / DROP / TRUNCATE!
        // ------------------------------------------------------------------
        exec_ok(s, "SET FOREIGN_KEY_CHECKS = 0");
        exec_ok(
            s,
            "CREATE TABLE ch ( \
                id INT PRIMARY KEY, \
                pid INT, \
                FOREIGN KEY (pid) REFERENCES ParentTbl(id) \
             )",
        );
        exec_ok(s, "CREATE TABLE parenttbl (id INT PRIMARY KEY)");
        exec_ok(s, "SET FOREIGN_KEY_CHECKS = 1");
        exec_ok(s, "INSERT INTO parenttbl VALUES (1)");
        exec_ok(s, "INSERT INTO ch VALUES (10, 1)");
        assert_err(s, "DELETE FROM parenttbl WHERE id = 1", 1451, "23000");
        assert_err(s, "UPDATE parenttbl SET id = 2 WHERE id = 1", 1451, "23000");
        assert_err(
            s,
            "UPDATE parenttbl p JOIN ch c ON p.id = c.pid SET p.id = 99 WHERE p.id = 1",
            1451,
            "23000",
        );
        assert_err_code(s, "DROP TABLE parenttbl", 3730);
        assert_err_code(s, "TRUNCATE TABLE parenttbl", 1701);
        assert_eq!(
            query_rows(s, "SELECT id, pid FROM ch"),
            vec![vec![Value::Int(10), Value::Int(1)]],
            "[{backend}] BUG_0002: child row must remain intact and never orphaned"
        );

        // ------------------------------------------------------------------
        // BUG_0003: Parenthesized join followed by RIGHT JOIN must fail cleanly
        // with 1235 rather than silently dropping right-side rows, while valid
        // parenthesized joins continue to work.
        // ------------------------------------------------------------------
        exec_ok(s, "CREATE TABLE pj_a (id INT PRIMARY KEY)");
        exec_ok(s, "CREATE TABLE pj_b (id INT PRIMARY KEY)");
        exec_ok(s, "CREATE TABLE pj_c (id INT PRIMARY KEY)");
        exec_ok(s, "INSERT INTO pj_a VALUES (1)");
        exec_ok(s, "INSERT INTO pj_b VALUES (1)");
        exec_ok(s, "INSERT INTO pj_c VALUES (1), (2)");
        assert_err_code(
            s,
            "SELECT * FROM (pj_a, pj_b) RIGHT JOIN pj_c ON TRUE",
            1235,
        );
        assert_err_code(
            s,
            "SELECT * FROM (pj_a, pj_b) RIGHT JOIN pj_c ON pj_a.id = pj_c.id",
            1235,
        );
        assert_eq!(
            query_rows(
                s,
                "SELECT pj_a.id, pj_b.id FROM (pj_a LEFT JOIN pj_b ON pj_a.id = pj_b.id)"
            ),
            vec![vec![Value::Int(1), Value::Int(1)]],
            "[{backend}] BUG_0003: parenthesized LEFT JOIN must still work"
        );

        // ------------------------------------------------------------------
        // BUG_0005: Filtered SHOW TABLE STATUS LIKE '...' returns only matching
        // tables with accurate row counts across all backends.
        // ------------------------------------------------------------------
        exec_ok(s, "CREATE TABLE target_only (id INT PRIMARY KEY)");
        exec_ok(s, "INSERT INTO target_only VALUES (1), (2)");
        exec_ok(s, "CREATE TABLE unrelated_tbl (id INT PRIMARY KEY)");
        exec_ok(s, "INSERT INTO unrelated_tbl VALUES (1), (2), (3)");
        let status_rows = query_rows(s, "SHOW TABLE STATUS LIKE 'target_only'");
        assert_eq!(status_rows.len(), 1, "[{backend}] BUG_0005");
        assert_eq!(
            status_rows[0][0],
            Value::Text("target_only".to_owned()),
            "[{backend}] BUG_0005"
        );
        assert_eq!(
            status_rows[0][4],
            Value::BigInt(2),
            "[{backend}] BUG_0005 row count"
        );

        // ------------------------------------------------------------------
        // BUG_0007: CURRENT_TIMESTAMP(fsp), NOW(fsp), and DEFAULT CURRENT_TIMESTAMP(fsp)
        // preserve real fractional precision truncated to fsp (0..=6) and reject > 6.
        // ------------------------------------------------------------------
        assert_err(s, "SELECT NOW(7)", 1426, "42000");
        assert_err(s, "SELECT CURRENT_TIMESTAMP(7)", 1064, "42000");

        exec_ok(
            s,
            "CREATE TABLE ts_p ( \
                id INT PRIMARY KEY, \
                t0 DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, \
                t3 DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3), \
                t6 DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) \
             )",
        );
        let mut saw_subsec_expr6 = false;
        let mut saw_subsec_col3 = false;
        let mut saw_subsec_col6 = false;
        for attempt in 1..=25i32 {
            let expr0 = match query_scalar(s, "SELECT CURRENT_TIMESTAMP(0)") {
                Value::DateTime(us) => us,
                other => {
                    panic!("[{backend}] expected DateTime for CURRENT_TIMESTAMP(0), got {other:?}")
                }
            };
            assert_eq!(
                expr0 % 1_000_000,
                0,
                "[{backend}] BUG_0007: CURRENT_TIMESTAMP(0) must have 0 fractional micros"
            );

            let expr3 = match query_scalar(s, "SELECT NOW(3)") {
                Value::DateTime(us) => us,
                other => panic!("[{backend}] expected DateTime for NOW(3), got {other:?}"),
            };
            assert_eq!(
                expr3 % 1_000,
                0,
                "[{backend}] BUG_0007: NOW(3) must truncate sub-millisecond micros"
            );

            let expr6 = match query_scalar(s, "SELECT CURRENT_TIMESTAMP(6)") {
                Value::DateTime(us) => us,
                other => {
                    panic!("[{backend}] expected DateTime for CURRENT_TIMESTAMP(6), got {other:?}")
                }
            };
            if expr6 % 1_000_000 != 0 {
                saw_subsec_expr6 = true;
            }

            exec_ok(s, &format!("INSERT INTO ts_p (id) VALUES ({attempt})"));
            let rows = query_rows(
                s,
                &format!("SELECT t0, t3, t6 FROM ts_p WHERE id = {attempt}"),
            );
            let (Value::DateTime(t0), Value::DateTime(t3), Value::DateTime(t6)) =
                (&rows[0][0], &rows[0][1], &rows[0][2])
            else {
                panic!(
                    "[{backend}] expected DateTime default values, got {:?}",
                    rows[0]
                );
            };
            assert_eq!(
                t0 % 1_000_000,
                0,
                "[{backend}] BUG_0007: DEFAULT CURRENT_TIMESTAMP must truncate to whole seconds"
            );
            assert_eq!(
                t3 % 1_000,
                0,
                "[{backend}] BUG_0007: DEFAULT CURRENT_TIMESTAMP(3) must truncate to milliseconds"
            );
            if t3 % 1_000_000 != 0 {
                saw_subsec_col3 = true;
            }
            if t6 % 1_000_000 != 0 {
                saw_subsec_col6 = true;
            }
            if saw_subsec_expr6 && saw_subsec_col3 && saw_subsec_col6 {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(
            saw_subsec_expr6,
            "[{backend}] BUG_0007: CURRENT_TIMESTAMP(6) must capture sub-second precision"
        );
        assert!(
            saw_subsec_col3,
            "[{backend}] BUG_0007: DEFAULT CURRENT_TIMESTAMP(3) must capture millisecond precision"
        );
        assert!(
            saw_subsec_col6,
            "[{backend}] BUG_0007: DEFAULT CURRENT_TIMESTAMP(6) must capture microsecond precision"
        );

        // Verify SHOW CREATE TABLE / INFORMATION_SCHEMA.COLUMNS metadata stays Prisma-compatible.
        let is_def = query_rows(
            s,
            "SELECT COLUMN_DEFAULT, EXTRA FROM INFORMATION_SCHEMA.COLUMNS \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'ts_p' AND COLUMN_NAME = 't3'",
        );
        assert_eq!(
            is_def,
            vec![vec![
                Value::Text("CURRENT_TIMESTAMP".to_owned()),
                Value::Text("DEFAULT_GENERATED".to_owned()),
            ]],
            "[{backend}] BUG_0007: INFORMATION_SCHEMA.COLUMNS metadata parity"
        );

        // ------------------------------------------------------------------
        // BUG_0008: LIKE BINARY / BINARY ... LIKE must use byte-level `_`
        // matching (UTF-8 'é' is 2 bytes: `_` -> 0, `__` -> 1), while plain
        // character LIKE keeps Unicode codepoint `_` matching (`_` -> 1).
        // ------------------------------------------------------------------
        assert_eq!(
            query_scalar(s, "SELECT 'é' LIKE BINARY '_'"),
            Value::BigInt(0),
            "[{backend}] BUG_0008: LIKE BINARY '_' matches 1 byte, not 2-byte 'é'"
        );
        assert_eq!(
            query_scalar(s, "SELECT 'é' LIKE BINARY '__'"),
            Value::BigInt(1),
            "[{backend}] BUG_0008: LIKE BINARY '__' matches 2-byte 'é'"
        );
        assert_eq!(
            query_scalar(s, "SELECT BINARY 'é' LIKE '_'"),
            Value::BigInt(0),
            "[{backend}] BUG_0008: BINARY 'é' LIKE '_' matches 1 byte"
        );
        assert_eq!(
            query_scalar(s, "SELECT BINARY 'é' LIKE '__'"),
            Value::BigInt(1),
            "[{backend}] BUG_0008: BINARY 'é' LIKE '__' matches 2-byte 'é'"
        );
        assert_eq!(
            query_scalar(s, "SELECT 'é' LIKE '_'"),
            Value::BigInt(1),
            "[{backend}] BUG_0008: non-BINARY LIKE '_' matches 1 Unicode char"
        );
    });

    // ------------------------------------------------------------------
    // BUG_0006: Under READ COMMITTED, START TRANSACTION WITH CONSISTENT SNAPSHOT
    // must NOT pin an unused transaction-level MVCC ReadView or block undo
    // reclamation while the transaction remains open!
    // ------------------------------------------------------------------
    let verify_rc_no_pinned_snapshot = |sc: SharedCatalog, label: &str| {
        let mut s_rc = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        let mut s_writer = Session::with_shared_catalog(SessionConfig::default(), sc.clone());

        exec_ok(
            &mut s_writer,
            "CREATE TABLE rc_undo (id INT PRIMARY KEY, val VARCHAR(64) NOT NULL)",
        );
        exec_ok(&mut s_writer, "INSERT INTO rc_undo VALUES (1, 'v0')");

        exec_ok(
            &mut s_rc,
            "SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED",
        );
        exec_ok(&mut s_rc, "START TRANSACTION WITH CONSISTENT SNAPSHOT");
        assert_eq!(
            sc.mvcc().metrics().active_snapshots,
            0,
            "[{label}] BUG_0006: READ COMMITTED + WITH CONSISTENT SNAPSHOT must not pin a snapshot"
        );

        // Concurrent churn on another session BEFORE the RC transaction commits:
        // undo history MUST reclaim back to 0 bytes immediately!
        for i in 1..=10 {
            exec_ok(
                &mut s_writer,
                &format!("UPDATE rc_undo SET val = 'churn_{i:02}' WHERE id = 1"),
            );
        }
        let metrics_before_commit = sc.mvcc().metrics();
        assert_eq!(
            metrics_before_commit.active_snapshots, 0,
            "[{label}] BUG_0006: active_snapshots must stay 0 under READ COMMITTED"
        );
        assert_eq!(
            metrics_before_commit.retained_undo_bytes, 0,
            "[{label}] BUG_0006: undo bytes must reclaim to 0 BEFORE RC tx commits"
        );

        // RC transaction still reads the latest committed value via statement snapshot,
        // and releases that statement snapshot immediately when the SELECT completes.
        assert_eq!(
            query_scalar(&mut s_rc, "SELECT val FROM rc_undo WHERE id = 1"),
            Value::Text("churn_10".to_owned()),
            "[{label}] BUG_0006: RC tx sees latest committed state"
        );
        assert_eq!(
            sc.mvcc().metrics().active_snapshots,
            0,
            "[{label}] BUG_0006: statement snapshot released after SELECT"
        );
        assert_eq!(
            sc.mvcc().metrics().retained_undo_bytes,
            0,
            "[{label}] BUG_0006: retained_undo_bytes stays 0 after SELECT"
        );
        exec_ok(&mut s_rc, "COMMIT");
    };

    verify_rc_no_pinned_snapshot(SharedCatalog::new(), "shared_in_memory");
    let rc_dir = TempDirGuard::new("pr12_bug6_rc_snapshot");
    let sc_rc_pers = SharedCatalog::open(rc_dir.path()).expect("open shared persistent");
    verify_rc_no_pinned_snapshot(sc_rc_pers.clone(), "shared_persistent");
    sc_rc_pers
        .lock()
        .verify_integrity()
        .expect("shared persistent integrity after BUG_0006");
}

#[test]
fn pr12_bug0002_temporal_fsp_ddl_introspection_validation_and_persistence() {
    let check_metadata = |s: &mut Session, backend: &str| {
        // 1. SHOW CREATE TABLE emits valid MySQL 8.4 DDL with matching temporal_fsp.
        let show_rows = query_rows(s, "SHOW CREATE TABLE events");
        assert_eq!(
            show_rows.len(),
            1,
            "[{backend}] SHOW CREATE TABLE row count"
        );
        let ddl = show_rows[0][1].as_str().expect("DDL string").to_owned();
        assert!(
            ddl.contains("`created_at` datetime(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"),
            "[{backend}] expected datetime(3) with DEFAULT CURRENT_TIMESTAMP(3), got:\n{ddl}"
        );
        assert!(
            ddl.contains("`updated_at` timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)"),
            "[{backend}] expected timestamp(6) with DEFAULT CURRENT_TIMESTAMP(6), got:\n{ddl}"
        );
        assert!(
            ddl.contains("`logged_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,")
                || ddl.contains("`logged_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP\n"),
            "[{backend}] expected bare datetime with DEFAULT CURRENT_TIMESTAMP, got:\n{ddl}"
        );
        assert!(
            ddl.contains("`plain_dt3` datetime(3) DEFAULT NULL"),
            "[{backend}] expected nullable datetime(3), got:\n{ddl}"
        );
        assert!(
            ddl.contains("`zero_ts` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,")
                || ddl.contains("`zero_ts` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP\n"),
            "[{backend}] expected timestamp(0) normalized to timestamp, got:\n{ddl}"
        );

        // 2. DESCRIBE / SHOW COLUMNS reflects datetime(3) and timestamp(6).
        let desc_rows = query_rows(s, "DESCRIBE events");
        let desc_types: Vec<(&str, &str)> = desc_rows
            .iter()
            .map(|r| (r[0].as_str().unwrap(), r[1].as_str().unwrap()))
            .collect();
        assert_eq!(
            desc_types,
            vec![
                ("id", "int"),
                ("created_at", "datetime(3)"),
                ("updated_at", "timestamp(6)"),
                ("logged_at", "datetime"),
                ("plain_dt3", "datetime(3)"),
                ("zero_ts", "timestamp"),
            ],
            "[{backend}] DESCRIBE types mismatch"
        );

        // 3. INFORMATION_SCHEMA.COLUMNS reflects DATA_TYPE, COLUMN_TYPE, DATETIME_PRECISION, COLUMN_DEFAULT, EXTRA.
        let is_rows = query_rows(
            s,
            "SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, DATETIME_PRECISION, COLUMN_DEFAULT, EXTRA \
             FROM INFORMATION_SCHEMA.COLUMNS \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'events' \
             ORDER BY ORDINAL_POSITION",
        );
        assert_eq!(
            is_rows,
            vec![
                vec![
                    Value::Text("id".to_owned()),
                    Value::Text("int".to_owned()),
                    Value::Text("int".to_owned()),
                    Value::Null,
                    Value::Null,
                    Value::Text(String::new()),
                ],
                vec![
                    Value::Text("created_at".to_owned()),
                    Value::Text("datetime".to_owned()),
                    Value::Text("datetime(3)".to_owned()),
                    Value::BigInt(3),
                    Value::Text("CURRENT_TIMESTAMP".to_owned()),
                    Value::Text("DEFAULT_GENERATED".to_owned()),
                ],
                vec![
                    Value::Text("updated_at".to_owned()),
                    Value::Text("timestamp".to_owned()),
                    Value::Text("timestamp(6)".to_owned()),
                    Value::BigInt(6),
                    Value::Text("CURRENT_TIMESTAMP".to_owned()),
                    Value::Text("DEFAULT_GENERATED".to_owned()),
                ],
                vec![
                    Value::Text("logged_at".to_owned()),
                    Value::Text("datetime".to_owned()),
                    Value::Text("datetime".to_owned()),
                    Value::BigInt(0),
                    Value::Text("CURRENT_TIMESTAMP".to_owned()),
                    Value::Text("DEFAULT_GENERATED".to_owned()),
                ],
                vec![
                    Value::Text("plain_dt3".to_owned()),
                    Value::Text("datetime".to_owned()),
                    Value::Text("datetime(3)".to_owned()),
                    Value::BigInt(3),
                    Value::Null,
                    Value::Text(String::new()),
                ],
                vec![
                    Value::Text("zero_ts".to_owned()),
                    Value::Text("timestamp".to_owned()),
                    Value::Text("timestamp".to_owned()),
                    Value::BigInt(0),
                    Value::Text("CURRENT_TIMESTAMP".to_owned()),
                    Value::Text("DEFAULT_GENERATED".to_owned()),
                ],
            ],
            "[{backend}] INFORMATION_SCHEMA.COLUMNS mismatch"
        );

        ddl
    };

    run_on_all_backends("pr12_bug0002_temporal_fsp", |s, backend| {
        // Valid DDL with matching fsp (including 0 == 0 via DATETIME(0)/CURRENT_TIMESTAMP(0)).
        exec_ok(
            s,
            "CREATE TABLE events ( \
                id INT PRIMARY KEY, \
                created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3), \
                updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6), \
                logged_at DATETIME(0) NOT NULL DEFAULT CURRENT_TIMESTAMP, \
                plain_dt3 DATETIME(3) NULL, \
                zero_ts TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP(0) \
             )",
        );

        let ddl = check_metadata(s, backend);

        // 4. DDL round-trip: re-executing SHOW CREATE TABLE output in a new database succeeds cleanly!
        exec_ok(s, "CREATE DATABASE replay_db");
        exec_ok(s, "USE replay_db");
        exec_ok(s, &ddl);
        let replay_ddl = check_metadata(s, &format!("{backend}/replay_db"));
        assert_eq!(
            ddl, replay_ddl,
            "[{backend}] DDL round-trip must be idempotent"
        );
        exec_ok(s, "USE `default`");

        // 5. Mismatched precision in CREATE TABLE must fail with MySQL errno 1067 / 42000.
        for bad_sql in [
            "CREATE TABLE bad1 (id INT PRIMARY KEY, c DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP(3))",
            "CREATE TABLE bad2 (id INT PRIMARY KEY, c DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP)",
            "CREATE TABLE bad3 (id INT PRIMARY KEY, c DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(6))",
            "CREATE TABLE bad4 (id INT PRIMARY KEY, c TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP(1))",
            "CREATE TABLE bad5 (id INT PRIMARY KEY, c TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(3))",
            "CREATE TABLE bad6 (id INT PRIMARY KEY, c TIMESTAMP(2) NOT NULL DEFAULT CURRENT_TIMESTAMP)",
        ] {
            assert_err(s, bad_sql, 1067, "42000");
        }

        // 6. Mismatched precision in ALTER TABLE ADD / MODIFY / CHANGE must fail with 1067 / 42000.
        for bad_alter in [
            "ALTER TABLE events ADD COLUMN bad_a DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP(3)",
            "ALTER TABLE events ADD COLUMN bad_b DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP",
            "ALTER TABLE events ADD COLUMN bad_c TIMESTAMP(2) NOT NULL DEFAULT CURRENT_TIMESTAMP(4)",
            "ALTER TABLE events MODIFY COLUMN created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP(3)",
            "ALTER TABLE events MODIFY COLUMN created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP",
            "ALTER TABLE events CHANGE COLUMN updated_at updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)",
            "ALTER TABLE events CHANGE COLUMN updated_at updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP(6)",
        ] {
            assert_err(s, bad_alter, 1067, "42000");
        }

        // 7. preview_alter rejects mismatched precision and accepts matching precision.
        let p_bad_add = s
            .with_catalog_mut(|c| {
                preview_alter(
                    c,
                    "ALTER TABLE events ADD COLUMN bad_p DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP(3)",
                )
            })
            .expect("preview_alter bad ADD");
        assert!(
            !p_bad_add.safe_to_execute,
            "[{backend}] preview_alter must reject mismatched ADD COLUMN fsp"
        );
        let p_bad_mod = s
            .with_catalog_mut(|c| {
                preview_alter(
                    c,
                    "ALTER TABLE events MODIFY COLUMN created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP",
                )
            })
            .expect("preview_alter bad MODIFY");
        assert!(
            !p_bad_mod.safe_to_execute,
            "[{backend}] preview_alter must reject mismatched MODIFY COLUMN fsp"
        );
        let p_bad_chg = s
            .with_catalog_mut(|c| {
                preview_alter(
                    c,
                    "ALTER TABLE events CHANGE COLUMN updated_at upd TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)",
                )
            })
            .expect("preview_alter bad CHANGE");
        assert!(
            !p_bad_chg.safe_to_execute,
            "[{backend}] preview_alter must reject mismatched CHANGE COLUMN fsp"
        );
        let p_ok_add = s
            .with_catalog_mut(|c| {
                preview_alter(
                    c,
                    "ALTER TABLE events ADD COLUMN ok_ts TIMESTAMP(4) NOT NULL DEFAULT CURRENT_TIMESTAMP(4)",
                )
            })
            .expect("preview_alter valid ADD");
        assert!(
            p_ok_add.safe_to_execute,
            "[{backend}] preview_alter must accept matching fsp, errors: {:?}",
            p_ok_add.precheck_errors
        );

        // 8. Matching ALTER TABLE ADD / MODIFY / CHANGE updates temporal_fsp cleanly.
        exec_ok(
            s,
            "ALTER TABLE events ADD COLUMN added_ts TIMESTAMP(4) NOT NULL DEFAULT CURRENT_TIMESTAMP(4)",
        );
        exec_ok(
            s,
            "ALTER TABLE events MODIFY COLUMN plain_dt3 DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)",
        );
        exec_ok(
            s,
            "ALTER TABLE events CHANGE COLUMN added_ts renamed_ts DATETIME(2) NOT NULL DEFAULT CURRENT_TIMESTAMP(2)",
        );
        let altered_meta = query_rows(
            s,
            "SELECT COLUMN_NAME, COLUMN_TYPE, DATETIME_PRECISION \
             FROM INFORMATION_SCHEMA.COLUMNS \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'events' \
               AND COLUMN_NAME IN ('plain_dt3', 'renamed_ts') \
             ORDER BY COLUMN_NAME",
        );
        assert_eq!(
            altered_meta,
            vec![
                vec![
                    Value::Text("plain_dt3".to_owned()),
                    Value::Text("datetime(6)".to_owned()),
                    Value::BigInt(6),
                ],
                vec![
                    Value::Text("renamed_ts".to_owned()),
                    Value::Text("datetime(2)".to_owned()),
                    Value::BigInt(2),
                ],
            ],
            "[{backend}] ALTER TABLE temporal_fsp propagation mismatch"
        );
    });

    // 9. Persistent reopen preserves temporal_fsp across SHOW CREATE TABLE, DESCRIBE,
    //    INFORMATION_SCHEMA.COLUMNS, and logical SQL export/import.
    let dir = TempDirGuard::new("pr12_bug0002_reopen");
    let expected_ddl: String;
    {
        let mut s = Session::open(dir.path()).expect("open persistent");
        exec_ok(
            &mut s,
            "CREATE TABLE events ( \
                id INT PRIMARY KEY, \
                created_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3), \
                updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6), \
                logged_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, \
                plain_dt3 DATETIME(3) NULL, \
                zero_ts TIMESTAMP(0) NOT NULL DEFAULT CURRENT_TIMESTAMP(0) \
             )",
        );
        exec_ok(&mut s, "INSERT INTO events (id) VALUES (1)");
        expected_ddl = check_metadata(&mut s, "persistent_before_reopen");
        s.flush().expect("flush persistent");
    }
    {
        let mut s = Session::open(dir.path()).expect("reopen persistent");
        let reopened_ddl = check_metadata(&mut s, "persistent_after_reopen");
        assert_eq!(
            expected_ddl, reopened_ddl,
            "SHOW CREATE TABLE must match identically after persistent reopen"
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT COUNT(*) FROM events"),
            Value::BigInt(1)
        );
        // Logical SQL dump + re-import into a fresh catalog must succeed cleanly!
        let dump_sql = s
            .with_catalog_mut(rustsql::export_logical_sql)
            .expect("export_logical_sql");
        assert!(
            dump_sql.contains("`created_at` datetime(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)"),
            "dump missing datetime(3):\n{dump_sql}"
        );
        assert!(
            dump_sql.contains("`updated_at` timestamp(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)"),
            "dump missing timestamp(6):\n{dump_sql}"
        );
        let import_dir = TempDirGuard::new("pr12_bug0002_import");
        let mut s_imp = Session::open(import_dir.path()).expect("open import target");
        rustsql::import_logical_sql(&mut s_imp, &dump_sql)
            .expect("import_logical_sql must replay fractional temporal DDL cleanly");
        let imported_ddl = check_metadata(&mut s_imp, "persistent_after_import");
        assert_eq!(expected_ddl, imported_ddl);
        s_imp
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("import target integrity");
        s.with_catalog_mut(|c| c.verify_integrity())
            .expect("reopened store integrity");
    }
}
