//! Block N1 comprehensive integration tests covering:
//! 1. `CLIENT_MULTI_STATEMENTS` (negotiated vs unnegotiated SQLi defense, `SERVER_MORE_RESULTS_EXISTS`,
//!    continuous wrapping sequence numbers, mid-batch `NO_BACKSLASH_ESCAPES`, bare empty `;;` `1065`,
//!    stop-on-first-error, any number of statements, `KILL QUERY`, per-statement observability,
//!    and `COM_STMT_PREPARE` rejection).
//! 2. `LOAD DATA LOCAL INFILE` over live TCP (`0xFB` exchange, `local_infile = OFF` / missing
//!    `CLIENT_LOCAL_FILES` `3948`, TSV/CSV escaping, `\N`, doubled quotes, `IGNORE n LINES`,
//!    column list + `@user_var` + `SET col = expr`, `REPLACE`/`IGNORE`/strict, transaction rollback,
//!    mid-stream overflow terminal ERR, post-EOF constraint ERR keeping connection alive, digest
//!    redaction, `COM_STMT_PREPARE` `1295`, and embedded fail-closed `3948`).
//! 3. Server-side `LOAD DATA INFILE` (strict global `SUPER` gate `1227` — `GRANT_OPTION` denied,
//!    zero path oracle, `secure_file_priv = None` `1290`, symlink/traversal/reserved-name/non-file/
//!    `data_dir`-overlap rejection, and startup validation before `AccountStore::open_or_init`).
//! 4. `SET GLOBAL` / `SET PERSIST` / `SET PERSIST_ONLY` / `RESET PERSIST` (`rustsql.auto.cnf`
//!    persistence across restart, CRC32 tamper fail-closed, Unix `0o600`, symlink refusal, in-memory
//!    fail-closed, `3615` / `IF EXISTS`, atomic multi-SET rollback, sticky scope,
//!    `performance_schema.persisted_variables` SUPER-only, live propagation of all 7 dynamic vars,
//!    `secure_file_priv` read-only & non-admin masking, and backup exclusion of `rustsql.auto.cnf`).

use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::binary_proto::{COM_RESET_CONNECTION, COM_STMT_PREPARE};
use rustsql::lexer::{take_next_statement, take_next_statement_for_exec};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_LOCAL_FILES, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_MULTI_RESULTS,
    CLIENT_MULTI_STATEMENTS, CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA,
    CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT,
    SERVER_MORE_RESULTS_EXISTS, compute_caching_sha2_scramble, read_lenenc_int, read_packet,
    write_packet,
};
use rustsql::runtime_config::AUTO_CNF_FILE;
use rustsql::{LoopbackServer, ServerConfig, Session, verify_backup};

#[path = "support/waits.rs"]
mod waits;
use waits::HANG;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rustsql_n1_{tag}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
enum WireMsg {
    Ok {
        affected: u64,
        insert_id: u64,
        status: u16,
        _warnings: u16,
        info: String,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
    Rows {
        rows: Vec<Vec<Option<String>>>,
        status: u16,
    },
    LocalInfileRequest {
        seq: u8,
        _filename: String,
    },
}

struct WireConn {
    stream: TcpStream,
    deprecate_eof: bool,
}

impl WireConn {
    fn connect(port: u16, user: &str, pass: &str, db: &str, extra_caps: u32) -> Self {
        Self::connect_inner(port, user, pass, db, extra_caps, true)
    }

    fn connect_classic_eof(port: u16, user: &str, pass: &str, db: &str, extra_caps: u32) -> Self {
        Self::connect_inner(port, user, pass, db, extra_caps, false)
    }

    fn connect_inner(
        port: u16,
        user: &str,
        pass: &str,
        db: &str,
        extra_caps: u32,
        deprecate_eof: bool,
    ) -> Self {
        let mut caps = CLIENT_LONG_PASSWORD
            | CLIENT_LONG_FLAG
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | extra_caps;
        if deprecate_eof {
            caps |= CLIENT_DEPRECATE_EOF;
        }
        // The server may still count a connection that has just been closed.
        let deadline = Instant::now() + Duration::from_secs(10);
        let (mut stream, greet) = loop {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            stream.set_nodelay(true).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(120)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let (_, greet) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
            if greet[0] == 10 || Instant::now() > deadline {
                break (stream, greet);
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(greet[0], 10);
        let mut pos = 1;
        while greet[pos] != 0 {
            pos += 1;
        }
        pos += 1 + 4;
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&greet[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce[8..20].copy_from_slice(&greet[pos..pos + 12]);

        let scramble = compute_caching_sha2_scramble(pass, &nonce);
        let mut resp = Vec::new();
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        resp.push(255);
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(user.as_bytes());
        resp.push(0);
        resp.push(scramble.len() as u8);
        resp.extend_from_slice(&scramble);
        resp.extend_from_slice(db.as_bytes());
        resp.push(0);
        resp.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        resp.push(0);
        write_packet(&mut stream, 1, &resp).unwrap();
        stream.flush().unwrap();

        let (_, auth_res) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        if auth_res == [0x01, 0x03] {
            let (_, ok_pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
            assert_eq!(ok_pkt[0], 0x00, "auth OK failed: {ok_pkt:?}");
        } else {
            assert_eq!(auth_res[0], 0x00, "auth failed: {auth_res:?}");
        }

        Self {
            stream,
            deprecate_eof,
        }
    }

    fn send_query(&mut self, sql: &str) {
        let mut p = vec![COM_QUERY];
        p.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &p).unwrap();
        self.stream.flush().unwrap();
    }

    fn read_one_msg(&mut self, expected_seq: &mut u8) -> WireMsg {
        let (seq, pkt) = read_packet(&mut self.stream, 4 * 1024 * 1024)
            .unwrap()
            .expect("expected packet");
        assert_eq!(seq, *expected_seq, "packet seq mismatch");
        *expected_seq = expected_seq.wrapping_add(1);

        match pkt[0] {
            0x00 => {
                let mut pos = 1;
                let affected = read_lenenc_int(&pkt, &mut pos).unwrap();
                let insert_id = read_lenenc_int(&pkt, &mut pos).unwrap();
                let status = u16::from_le_bytes([pkt[pos], pkt[pos + 1]]);
                let warnings = u16::from_le_bytes([pkt[pos + 2], pkt[pos + 3]]);
                pos += 4;
                let info = if pos < pkt.len() {
                    // Skip optional lenenc or raw info string.
                    String::from_utf8_lossy(&pkt[pos..]).into_owned()
                } else {
                    String::new()
                };
                WireMsg::Ok {
                    affected,
                    insert_id,
                    status,
                    _warnings: warnings,
                    info,
                }
            }
            0xFF => {
                let errno = u16::from_le_bytes([pkt[1], pkt[2]]);
                let sqlstate = String::from_utf8_lossy(&pkt[4..9]).into_owned();
                let message = String::from_utf8_lossy(&pkt[9..]).into_owned();
                WireMsg::Err {
                    errno,
                    sqlstate,
                    message,
                }
            }
            0xFB => WireMsg::LocalInfileRequest {
                seq,
                _filename: String::from_utf8_lossy(&pkt[1..]).into_owned(),
            },
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&pkt, &mut pos).unwrap() as usize;
                for _ in 0..col_count {
                    let (s, _) = read_packet(&mut self.stream, 4 * 1024 * 1024)
                        .unwrap()
                        .unwrap();
                    assert_eq!(s, *expected_seq);
                    *expected_seq = expected_seq.wrapping_add(1);
                }
                if !self.deprecate_eof {
                    let (s, eof) = read_packet(&mut self.stream, 4 * 1024 * 1024)
                        .unwrap()
                        .unwrap();
                    assert_eq!(s, *expected_seq);
                    *expected_seq = expected_seq.wrapping_add(1);
                    assert_eq!(eof[0], 0xFE);
                    let mid_status = u16::from_le_bytes([eof[3], eof[4]]);
                    assert_eq!(
                        mid_status & SERVER_MORE_RESULTS_EXISTS,
                        0,
                        "column-definition EOF must NEVER set SERVER_MORE_RESULTS_EXISTS"
                    );
                }
                let mut rows = Vec::new();
                let status = loop {
                    let (s, rp) = read_packet(&mut self.stream, 4 * 1024 * 1024)
                        .unwrap()
                        .unwrap();
                    assert_eq!(s, *expected_seq);
                    *expected_seq = expected_seq.wrapping_add(1);
                    if rp.first() == Some(&0xFE) && rp.len() < 9 {
                        break u16::from_le_bytes([rp[3], rp[4]]);
                    }
                    let mut rp_pos = 0;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if rp[rp_pos] == 0xFB {
                            rp_pos += 1;
                            row.push(None);
                        } else {
                            let len = read_lenenc_int(&rp, &mut rp_pos).unwrap() as usize;
                            row.push(Some(
                                String::from_utf8_lossy(&rp[rp_pos..rp_pos + len]).into_owned(),
                            ));
                            rp_pos += len;
                        }
                    }
                    rows.push(row);
                };
                WireMsg::Rows { rows, status }
            }
        }
    }

    fn query_all(&mut self, sql: &str) -> Vec<WireMsg> {
        self.send_query(sql);
        let mut seq = 1u8;
        let mut out = Vec::new();
        loop {
            let msg = self.read_one_msg(&mut seq);
            let more = match &msg {
                WireMsg::Ok { status, .. } | WireMsg::Rows { status, .. } => {
                    (status & SERVER_MORE_RESULTS_EXISTS) != 0
                }
                WireMsg::Err { .. } | WireMsg::LocalInfileRequest { .. } => false,
            };
            out.push(msg);
            if !more {
                break;
            }
        }
        out
    }

    fn query_ok(&mut self, sql: &str) -> String {
        let msgs = self.query_all(sql);
        assert_eq!(msgs.len(), 1, "expected 1 OK for {sql}: {msgs:?}");
        match &msgs[0] {
            WireMsg::Ok { info, .. } => info.clone(),
            other => panic!("expected OK for {sql}, got {other:?}"),
        }
    }

    fn query_rows(&mut self, sql: &str) -> Vec<Vec<Option<String>>> {
        let msgs = self.query_all(sql);
        assert_eq!(msgs.len(), 1, "expected 1 resultset for {sql}: {msgs:?}");
        match msgs.into_iter().next().unwrap() {
            WireMsg::Rows { rows, .. } => rows,
            other => panic!("expected Rows for {sql}, got {other:?}"),
        }
    }

    fn query_err(&mut self, sql: &str) -> (u16, String, String) {
        let msgs = self.query_all(sql);
        match msgs.into_iter().next().unwrap() {
            WireMsg::Err {
                errno,
                sqlstate,
                message,
            } => (errno, sqlstate, message),
            other => panic!("expected Err for {sql}, got {other:?}"),
        }
    }

    fn load_data_local(&mut self, sql: &str, chunks: &[&[u8]]) -> WireMsg {
        self.send_query(sql);
        let mut seq = 1u8;
        let req = self.read_one_msg(&mut seq);
        match req {
            WireMsg::LocalInfileRequest { seq: req_seq, .. } => {
                seq = req_seq.wrapping_add(1);
                for chunk in chunks {
                    write_packet(&mut self.stream, seq, chunk).unwrap();
                    seq = seq.wrapping_add(1);
                }
                write_packet(&mut self.stream, seq, &[]).unwrap();
                seq = seq.wrapping_add(1);
                self.stream.flush().unwrap();
                self.read_one_msg(&mut seq)
            }
            other => other,
        }
    }

    fn prepare_raw(&mut self, sql: &str) -> WireMsg {
        let mut p = vec![COM_STMT_PREPARE];
        p.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &p).unwrap();
        self.stream.flush().unwrap();
        let mut seq = 1u8;
        self.read_one_msg(&mut seq)
    }

    fn reset_connection(&mut self) -> WireMsg {
        write_packet(&mut self.stream, 0, &[COM_RESET_CONNECTION]).unwrap();
        self.stream.flush().unwrap();
        let mut seq = 1u8;
        self.read_one_msg(&mut seq)
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }
}

#[test]
fn multi_statements_mid_batch_mode_wrapping_seq_errors_limits_and_observability() {
    // Unit-level check on take_next_statement vs take_next_statement_for_exec.
    assert_eq!(take_next_statement("", false), None);
    assert_eq!(take_next_statement("/* only comment */", false), None);
    assert_eq!(
        take_next_statement("/* only comment */;", false),
        Some(("", ""))
    );
    assert_eq!(
        take_next_statement_for_exec("/* only comment */;", false),
        Some(("/* only comment */", ""))
    );
    assert_eq!(take_next_statement_for_exec(";", false), Some(("", "")));
    assert_eq!(
        take_next_statement_for_exec("SELECT 1; /* trailing no semi */", false),
        Some(("SELECT 1", " /* trailing no semi */"))
    );
    assert_eq!(
        take_next_statement_for_exec(" /* trailing no semi */", false),
        None
    );
    assert_eq!(
        take_next_statement("SELECT 1;", false),
        Some(("SELECT 1", ""))
    );
    let (s1, r1) = take_next_statement("SELECT 1;; SELECT 2", false).unwrap();
    assert_eq!(s1, "SELECT 1");
    let (s2, r2) = take_next_statement(r1, false).unwrap();
    assert_eq!(s2, "");
    assert_eq!(take_next_statement(r2, false), Some(("SELECT 2", "")));

    let server = LoopbackServer::bind(ServerConfig::new(0, "admin", "Secret#1", "app")).unwrap();
    let port = server.port();

    // 1. Unnegotiated client gets 1064 / 42000 (SQLi defense).
    let mut single = WireConn::connect(port, "admin", "Secret#1", "app", 0);
    let (errno, state, _) = single.query_err("SELECT 1; SELECT 2");
    assert_eq!((errno, state.as_str()), (1064, "42000"));
    single.quit();

    // 2. Classic-EOF client (no DEPRECATE_EOF): column-def EOF must NOT carry SERVER_MORE_RESULTS_EXISTS.
    let mut classic = WireConn::connect_classic_eof(
        port,
        "admin",
        "Secret#1",
        "app",
        CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS,
    );
    let msgs = classic.query_all("SELECT 10; SELECT 20;");
    assert_eq!(msgs.len(), 2);
    assert!(
        matches!(&msgs[0], WireMsg::Rows { rows, status } if rows[0][0].as_deref() == Some("10") && (status & SERVER_MORE_RESULTS_EXISTS) != 0)
    );
    assert!(
        matches!(&msgs[1], WireMsg::Rows { rows, status } if rows[0][0].as_deref() == Some("20") && (status & SERVER_MORE_RESULTS_EXISTS) == 0)
    );
    classic.quit();

    // 3. Mid-batch NO_BACKSLASH_ESCAPES changes scanner boundary for next statement!
    let mut multi = WireConn::connect(
        port,
        "admin",
        "Secret#1",
        "app",
        CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS,
    );
    let msgs = multi.query_all(
        "SET sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES'; SELECT 'a\\'; SELECT 'ok';",
    );
    assert_eq!(msgs.len(), 3, "got {msgs:?}");
    assert!(matches!(msgs[0], WireMsg::Ok { .. }));
    assert!(matches!(&msgs[1], WireMsg::Rows { rows, .. } if rows[0][0].as_deref() == Some("a\\")));
    assert!(matches!(&msgs[2], WireMsg::Rows { rows, .. } if rows[0][0].as_deref() == Some("ok")));

    // 4. Bare empty `;;` rejects with 1065 / 42000 and stops before trailing statement.
    let msgs = multi.query_all("SELECT 1;; SELECT 2;");
    assert_eq!(msgs.len(), 2, "expected result 1 then ERR 1065: {msgs:?}");
    assert!(
        matches!(&msgs[0], WireMsg::Rows { status, .. } if (status & SERVER_MORE_RESULTS_EXISTS) != 0)
    );
    assert!(matches!(&msgs[1], WireMsg::Err { errno: 1065, sqlstate, .. } if sqlstate == "42000"));

    // 5. Stop-on-first-error (statement 3 never executes).
    multi.query_ok("CREATE TABLE ms_t (id INT PRIMARY KEY)");
    let msgs = multi.query_all(
        "INSERT INTO ms_t VALUES (1); SELECT bad_col FROM ms_t; INSERT INTO ms_t VALUES (2);",
    );
    assert_eq!(msgs.len(), 2);
    assert!(matches!(msgs[0], WireMsg::Ok { .. }));
    assert!(matches!(msgs[1], WireMsg::Err { errno: 1054, .. }));
    assert_eq!(
        multi.query_rows("SELECT COUNT(*) FROM ms_t"),
        vec![vec![Some("1".to_owned())]]
    );

    // 6. Continuous wrapping sequence number across > 256 packets (90 SELECTs x 4 pkts = 360 pkts).
    let batch90 = (0..90)
        .map(|i| format!("SELECT {i}"))
        .collect::<Vec<_>>()
        .join("; ");
    let msgs = multi.query_all(&batch90);
    assert_eq!(msgs.len(), 90);

    // 7. Standalone "" -> 1065, "/* comment */" -> OK, "/* comment */;" -> OK,
    // and "SELECT 1; /* comment */;" -> [Rows(1), OK], while ";" / ";;" / "; SELECT 1" -> 1065.
    let (e, _, _) = multi.query_err("");
    assert_eq!(e, 1065);
    let (e, _, _) = multi.query_err(";");
    assert_eq!(e, 1065);
    let (e, _, _) = multi.query_err(";;");
    assert_eq!(e, 1065);
    let (e, _, _) = multi.query_err("; SELECT 1");
    assert_eq!(e, 1065);
    multi.query_ok("/* just a comment */");
    multi.query_ok("/* comment */;");
    let msgs = multi.query_all("SELECT 1; /* comment */;");
    assert_eq!(msgs.len(), 2, "got {msgs:?}");
    assert!(
        matches!(&msgs[0], WireMsg::Rows { status, .. } if (status & SERVER_MORE_RESULTS_EXISTS) != 0)
    );
    assert!(
        matches!(&msgs[1], WireMsg::Ok { status, .. } if (status & SERVER_MORE_RESULTS_EXISTS) == 0)
    );

    // 8. Any number of statements that fits into the packet, as in MySQL.
    let batch = "SELECT 1; ".repeat(5000);
    let msgs = multi.query_all(batch.trim_end().trim_end_matches(';'));
    assert_eq!(msgs.len(), 5000);
    assert!(
        matches!(&msgs[4999], WireMsg::Rows { status, .. } if (status & SERVER_MORE_RESULTS_EXISTS) == 0)
    );

    // 9. COM_STMT_PREPARE rejects multi-statement SQL with 1064.
    assert!(matches!(
        multi.prepare_raw("SELECT 1; SELECT 2"),
        WireMsg::Err { errno: 1064, .. }
    ));

    // 10. Per-statement observability: Com_select incremented per statement.
    let st = multi.query_rows("SHOW SESSION STATUS LIKE 'Com_select'");
    let com_select: u64 = st[0][1].as_deref().unwrap().parse().unwrap();
    assert!(
        com_select >= 1100,
        "expected per-statement Com_select >= 1100, got {com_select}"
    );

    // 11. Real mid-batch KILL QUERY over a second TCP connection interrupts blocked stmt 1
    // (row lock wait) and prevents stmt 2 from running.
    multi.query_ok("CREATE TABLE kw_t (id INT PRIMARY KEY, v INT)");
    multi.query_ok("INSERT INTO kw_t VALUES (1, 10)");
    multi.query_ok("BEGIN");
    assert_eq!(
        multi.query_rows("SELECT v FROM kw_t WHERE id = 1 FOR UPDATE"),
        vec![vec![Some("10".into())]]
    );

    let mut victim = WireConn::connect(
        port,
        "admin",
        "Secret#1",
        "app",
        CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS,
    );
    victim.query_ok("SET SESSION innodb_lock_wait_timeout = 30");
    let victim_id: u32 = victim.query_rows("SELECT CONNECTION_ID()")[0][0]
        .as_deref()
        .unwrap()
        .parse()
        .unwrap();
    let victim_handle = thread::spawn(move || {
        let msgs = victim
            .query_all("UPDATE kw_t SET v = 99 WHERE id = 1; INSERT INTO kw_t VALUES (2, 20);");
        let alive = victim.query_rows("SELECT 1");
        victim.quit();
        (msgs, alive)
    });

    // Wait deterministically until victim is actively waiting on the row lock.
    let deadline = Instant::now() + HANG;
    loop {
        let waits: u64 = multi
            .query_rows("SELECT COUNT(*) FROM performance_schema.data_lock_waits")[0][0]
            .as_deref()
            .unwrap()
            .parse()
            .unwrap();
        if waits >= 1 {
            break;
        }
        assert!(Instant::now() < deadline, "victim never entered lock wait");
        thread::sleep(Duration::from_millis(10));
    }
    let mut killer = WireConn::connect(port, "admin", "Secret#1", "app", 0);
    killer.query_ok(&format!("KILL QUERY {victim_id}"));
    killer.quit();

    let (victim_msgs, victim_alive) = victim_handle.join().expect("victim thread panicked");
    assert_eq!(
        victim_msgs.len(),
        1,
        "stmt 2 must not execute: {victim_msgs:?}"
    );
    assert!(
        matches!(&victim_msgs[0], WireMsg::Err { errno: 1317, sqlstate, .. } if sqlstate == "70100"),
        "expected 1317 / 70100, got {victim_msgs:?}"
    );
    assert_eq!(victim_alive, vec![vec![Some("1".into())]]);

    multi.query_ok("ROLLBACK");
    assert_eq!(
        multi.query_rows("SELECT COUNT(*) FROM kw_t WHERE id = 2"),
        vec![vec![Some("0".into())]]
    );
    assert_eq!(
        multi.query_rows("SELECT v FROM kw_t WHERE id = 1"),
        vec![vec![Some("10".into())]]
    );
    multi.quit();
}

#[test]
fn load_data_local_infile_wire_semantics_security_and_rollback() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "admin", "Secret#1", "app")).unwrap();
    let port = server.port();

    // Embedded/CLI fail closed with 3948 / 42000.
    let mut emb = Session::new();
    emb.execute_one("CREATE TABLE e (id INT PRIMARY KEY)")
        .unwrap();
    let err = emb
        .execute_one("LOAD DATA LOCAL INFILE 'x.csv' INTO TABLE e")
        .unwrap_err();
    assert_eq!((err.errno, err.sqlstate.as_ref()), (3948, "42000"));

    // 1. Default local_infile = OFF -> 3948 / 42000 BEFORE sending 0xFB.
    let mut c_local = WireConn::connect(port, "admin", "Secret#1", "app", CLIENT_LOCAL_FILES);
    c_local.query_ok("CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(64), note VARCHAR(64), full_tag VARCHAR(128))");
    let msg = c_local.load_data_local("LOAD DATA LOCAL INFILE 'secret.csv' INTO TABLE items", &[]);
    assert!(
        matches!(&msg, WireMsg::Err { errno: 3948, sqlstate, .. } if sqlstate == "42000"),
        "{msg:?}"
    );

    // Enable local_infile dynamically.
    c_local.query_ok("SET GLOBAL local_infile = ON");

    // 2. Client WITHOUT CLIENT_LOCAL_FILES still gets 3948 / 42000!
    let mut c_no_cap = WireConn::connect(port, "admin", "Secret#1", "app", 0);
    let msg = c_no_cap.load_data_local("LOAD DATA LOCAL INFILE 'secret.csv' INTO TABLE items", &[]);
    assert!(
        matches!(&msg, WireMsg::Err { errno: 3948, sqlstate, .. } if sqlstate == "42000"),
        "{msg:?}"
    );
    c_no_cap.quit();

    // 3. COM_STMT_PREPARE rejects LOAD DATA with 1295 / HY000.
    assert!(matches!(
        c_local.prepare_raw("LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE items"),
        WireMsg::Err { errno: 1295, sqlstate, .. } if sqlstate == "HY000"
    ));

    // 4. Multi-char ENCLOSED BY / ESCAPED BY rejected with 1083 / 42000 BEFORE 0xFB.
    let msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'a.csv' INTO TABLE items FIELDS ENCLOSED BY '``'",
        &[],
    );
    assert!(
        matches!(&msg, WireMsg::Err { errno: 1083, sqlstate, .. } if sqlstate == "42000"),
        "{msg:?}"
    );

    // 5. CSV with header IGNORE 1 LINES, doubled quotes, \N, @user_var, and SET expr.
    let csv = b"id,name,note\r\n1,\"Alice, \"\"A\"\"\",\\N\r\n2,\"Bob\",hi\\nthere\r\n";
    let msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE '/tmp/secret_path_123.csv' INTO TABLE items \
         CHARACTER SET utf8mb4 \
         FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '\"' ESCAPED BY '\\\\' \
         LINES TERMINATED BY '\\r\\n' \
         IGNORE 1 LINES \
         (id, @nm, note) \
         SET name = @nm, full_tag = CONCAT('tag:', @nm)",
        &[&csv[..16], &csv[16..]],
    );
    match msg {
        WireMsg::Ok { affected, info, .. } => {
            assert_eq!(affected, 2);
            assert!(
                info.contains("Records: 2  Deleted: 0  Skipped: 0  Warnings: 0"),
                "{info}"
            );
        }
        other => panic!("expected OK, got {other:?}"),
    }
    let rows = c_local.query_rows("SELECT id, name, note, full_tag FROM items ORDER BY id");
    assert_eq!(
        rows,
        vec![
            vec![
                Some("1".into()),
                Some("Alice, \"A\"".into()),
                None,
                Some("tag:Alice, \"A\"".into()),
            ],
            vec![
                Some("2".into()),
                Some("Bob".into()),
                Some("hi\nthere".into()),
                Some("tag:Bob".into()),
            ],
        ]
    );

    // 6. LOCAL default duplicate handling = IGNORE; REPLACE replaces existing row.
    let dup = b"1\tIgnored\t\\N\tdup\n3\tCarol\tok\ttag:Carol\n";
    let msg = c_local.load_data_local("LOAD DATA LOCAL INFILE 'dup.tsv' INTO TABLE items", &[dup]);
    match msg {
        WireMsg::Ok { affected, info, .. } => {
            assert_eq!(affected, 1);
            assert!(
                info.contains("Records: 2  Deleted: 0  Skipped: 1"),
                "{info}"
            );
        }
        other => panic!("expected OK, got {other:?}"),
    }
    let rep = b"1\tAlice2\tnew\ttag:Alice2\n";
    let msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'rep.tsv' REPLACE INTO TABLE items",
        &[rep],
    );
    match msg {
        WireMsg::Ok { affected, info, .. } => {
            assert_eq!(affected, 2);
            assert!(
                info.contains("Records: 1  Deleted: 1  Skipped: 0  Warnings: 0"),
                "{info}"
            );
        }
        other => panic!("expected OK, got {other:?}"),
    }

    // 7. Transaction rollback rolls back LOAD DATA rows.
    c_local.query_ok("BEGIN");
    let tx_data = b"10\tTxRow\tn\tt\n";
    let msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'tx.tsv' INTO TABLE items",
        &[tx_data],
    );
    assert!(matches!(msg, WireMsg::Ok { affected: 1, .. }));
    c_local.query_ok("ROLLBACK");
    assert_eq!(
        c_local.query_rows("SELECT COUNT(*) FROM items WHERE id = 10"),
        vec![vec![Some("0".into())]]
    );

    // 8. LOCAL turns the error of a value into a warning (as MySQL 8.4.10 does), because the
    // server cannot stop the client.
    let bad = b"bad_int\tName\tn\tt\n";
    let msg = c_local.load_data_local("LOAD DATA LOCAL INFILE 'bad.tsv' INTO TABLE items", &[bad]);
    match msg {
        WireMsg::Ok { affected, info, .. } => {
            assert_eq!(affected, 1);
            assert!(info.ends_with("Warnings: 1"), "{info}");
        }
        other => panic!("expected OK, got {other:?}"),
    }
    assert_eq!(
        c_local.query_rows("SELECT name FROM items WHERE id = 0"),
        vec![vec![Some("Name".into())]]
    );
    // With REPLACE a bad value is an error, which keeps the connection alive.
    let msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'bad.tsv' REPLACE INTO TABLE items",
        &[bad],
    );
    assert!(matches!(msg, WireMsg::Err { .. }), "{msg:?}");
    // An error that is left after the data is sent as one, and the connection goes on.
    c_local.query_ok(
        "CREATE TRIGGER refuse BEFORE INSERT ON items FOR EACH ROW SIGNAL SQLSTATE '45000'",
    );
    let row = b"77\tName\tn\tt\n";
    let msg = c_local.load_data_local("LOAD DATA LOCAL INFILE 'bad.tsv' INTO TABLE items", &[row]);
    assert!(matches!(msg, WireMsg::Err { .. }), "{msg:?}");
    c_local.query_ok("DROP TRIGGER refuse");
    assert_eq!(
        c_local.query_rows("SELECT 42"),
        vec![vec![Some("42".into())]]
    );

    // 9. Digest redaction: secret filename literal never appears in digest text!
    let digests = server.observability().snapshot_digests();
    assert!(
        !digests
            .iter()
            .any(|d| d.digest_text.contains("secret_path_123")),
        "LOAD DATA filename leaked into digest table: {digests:?}"
    );

    // 10. A user variable keeps what a failed statement gave it, as in MySQL 8.4.10.
    c_local.query_ok(
        "CREATE TRIGGER refuse BEFORE INSERT ON items FOR EACH ROW SIGNAL SQLSTATE '45000'",
    );
    c_local.query_ok("SET @nm = 'before'");
    let msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'err.tsv' INTO TABLE items FIELDS TERMINATED BY ',' (id, @nm, note, full_tag)",
        &[b"5,from_file,x,y\n"],
    );
    assert!(matches!(msg, WireMsg::Err { .. }), "{msg:?}");
    assert_eq!(
        c_local.query_rows("SELECT @nm"),
        vec![vec![Some("from_file".into())]]
    );
    c_local.query_ok("DROP TRIGGER refuse");

    // 11. Privilege check happens BEFORE sending 0xFB.
    c_local.query_ok("CREATE USER 'ro'@'127.0.0.1' IDENTIFIED BY 'Ro#1'");
    c_local.query_ok("GRANT SELECT ON app.items TO 'ro'@'127.0.0.1'");
    let mut ro = WireConn::connect(port, "ro", "Ro#1", "app", CLIENT_LOCAL_FILES);
    let msg = ro.load_data_local("LOAD DATA LOCAL INFILE 'x.tsv' INTO TABLE items", &[]);
    assert!(
        matches!(&msg, WireMsg::Err { errno: 1142, sqlstate, .. } if sqlstate == "42000"),
        "{msg:?}"
    );
    ro.quit();

    // 12. Explicit empty target list `()` rejected with 1064 / 42000.
    let (e, st, _) = c_local.query_err("LOAD DATA LOCAL INFILE 'e.tsv' INTO TABLE items ()");
    assert_eq!((e, st.as_str()), (1064, "42000"));

    // 13. Executable versioned comment `/*!40101 LOAD DATA LOCAL INFILE ... */` works.
    let exec_msg = c_local.load_data_local(
        "/*!40101 LOAD DATA LOCAL INFILE 'exec.tsv' INTO TABLE items */",
        &[b"20\tExec\tok\ttag:Exec\n"],
    );
    assert!(
        matches!(exec_msg, WireMsg::Ok { affected: 1, .. }),
        "{exec_msg:?}"
    );
    assert_eq!(
        c_local.query_rows("SELECT name FROM items WHERE id = 20"),
        vec![vec![Some("Exec".into())]]
    );

    // 14. CHARACTER SET binary escapes strictly 1 byte (does not swallow following `\t`).
    c_local.query_ok(
        "CREATE TABLE bin_t (id VARBINARY(16) PRIMARY KEY, payload VARBINARY(16), tag VARBINARY(16))",
    );
    let bin_msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'raw.bin' INTO TABLE bin_t CHARACTER SET binary",
        &[b"1\t\\\xC3\tfoo\n"],
    );
    assert!(
        matches!(bin_msg, WireMsg::Ok { affected: 1, .. }),
        "{bin_msg:?}"
    );
    assert_eq!(
        c_local.query_rows("SELECT HEX(id), HEX(payload), HEX(tag) FROM bin_t"),
        vec![vec![
            Some("31".into()),
            Some("C3".into()),
            Some("666F6F".into()),
        ]]
    );

    // 15. Zero-row LOAD DATA after AUTO_INCREMENT INSERT reports last_insert_id == 0.
    c_local.query_ok("CREATE TABLE ai_t (id INT AUTO_INCREMENT PRIMARY KEY, v VARCHAR(16))");
    let ins_msgs = c_local.query_all("INSERT INTO ai_t (v) VALUES ('first')");
    assert!(
        matches!(&ins_msgs[0], WireMsg::Ok { insert_id: 1, .. }),
        "{ins_msgs:?}"
    );
    let zero_msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'empty.tsv' INTO TABLE ai_t (v)",
        &[],
    );
    assert!(
        matches!(
            &zero_msg,
            WireMsg::Ok {
                affected: 0,
                insert_id: 0,
                ..
            }
        ),
        "expected insert_id 0 on zero-row LOAD DATA, got {zero_msg:?}"
    );

    // 16. REPLACE / SET error rollback: row 1 mutates @nm, row 2 fails in SET -> the rows roll back. @nm
    // keeps its value, as in MySQL 8.4.10.
    c_local.query_ok("SET @nm = 'BEFORE_SET_ERR'");
    let set_err_msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'set_err.tsv' REPLACE INTO TABLE items FIELDS TERMINATED BY ',' (id, @nm, note) \
         SET name = @nm, full_tag = IF(@nm = 'Row2', JSON_EXTRACT('bad', '$'), @nm)",
        &[b"30,Row1,n1\n31,Row2,n2\n"],
    );
    assert!(
        matches!(set_err_msg, WireMsg::Err { .. }),
        "{set_err_msg:?}"
    );
    assert_eq!(
        c_local.query_rows("SELECT @nm"),
        vec![vec![Some("Row2".into())]]
    );
    assert_eq!(
        c_local.query_rows("SELECT COUNT(*) FROM items WHERE id IN (30, 31)"),
        vec![vec![Some("0".into())]]
    );

    // 17. Many fields and many lines are no reason to refuse a file, as in MySQL.
    c_local.query_ok("DELETE FROM items");
    let wide_row = format!("7{}\n", ",".repeat(4096));
    let wide_msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'wide.csv' INTO TABLE items FIELDS TERMINATED BY ','",
        &[wide_row.as_bytes()],
    );
    match wide_msg {
        WireMsg::Ok { info, .. } => {
            assert_eq!(info, "Records: 1  Deleted: 0  Skipped: 0  Warnings: 1");
        }
        other => panic!("{other:?}"),
    }
    let half_a = vec![b'\n'; 500_000];
    let half_b = vec![b'\n'; 500_001];
    let many_msg = c_local.load_data_local(
        "LOAD DATA LOCAL INFILE 'many.tsv' IGNORE INTO TABLE ai_t (v)",
        &[half_a.as_slice(), half_b.as_slice()],
    );
    match many_msg {
        WireMsg::Ok { affected, info, .. } => {
            assert_eq!(affected, 1_000_001);
            let expected = "Records: 1000001  Deleted: 0  Skipped: 0  Warnings: 0";
            assert_eq!(info, expected);
        }
        other => panic!("{other:?}"),
    }

    // 18. LOAD DATA LOCAL inside a multi-statement batch AFTER a buffered SELECT 1;
    let mut c_multi = WireConn::connect(
        port,
        "admin",
        "Secret#1",
        "app",
        CLIENT_LOCAL_FILES | CLIENT_MULTI_STATEMENTS | CLIENT_MULTI_RESULTS,
    );
    c_multi.send_query("SELECT 1; LOAD DATA LOCAL INFILE 'mid.tsv' INTO TABLE items; SELECT 2;");
    let mut seq = 1u8;
    let first = c_multi.read_one_msg(&mut seq);
    assert!(
        matches!(&first, WireMsg::Rows { rows, status } if rows[0][0].as_deref() == Some("1") && (status & SERVER_MORE_RESULTS_EXISTS) != 0),
        "{first:?}"
    );
    let WireMsg::LocalInfileRequest { seq: rseq, .. } = c_multi.read_one_msg(&mut seq) else {
        panic!("expected mid-batch 0xFB");
    };
    let mut cseq = rseq.wrapping_add(1);
    write_packet(&mut c_multi.stream, cseq, b"40\tMid\tok\ttag:Mid\n").unwrap();
    cseq = cseq.wrapping_add(1);
    write_packet(&mut c_multi.stream, cseq, &[]).unwrap();
    cseq = cseq.wrapping_add(1);
    c_multi.stream.flush().unwrap();
    let mid_ok = c_multi.read_one_msg(&mut cseq);
    assert!(
        matches!(&mid_ok, WireMsg::Ok { affected: 1, status, .. } if (status & SERVER_MORE_RESULTS_EXISTS) != 0),
        "{mid_ok:?}"
    );
    let last = c_multi.read_one_msg(&mut cseq);
    assert!(
        matches!(&last, WireMsg::Rows { rows, status } if rows[0][0].as_deref() == Some("2") && (status & SERVER_MORE_RESULTS_EXISTS) == 0),
        "{last:?}"
    );
    c_multi.quit();

    // 19. Out-of-order pkt_seq in LOAD DATA LOCAL triggers terminal 08S01 (1156) and closes connection.
    let mut bad_seq = WireConn::connect(port, "admin", "Secret#1", "app", CLIENT_LOCAL_FILES);
    bad_seq.send_query("LOAD DATA LOCAL INFILE 'seq.tsv' INTO TABLE items");
    let mut sseq = 1u8;
    let WireMsg::LocalInfileRequest { seq: rseq, .. } = bad_seq.read_one_msg(&mut sseq) else {
        panic!("expected 0xFB");
    };
    let wrong_seq = rseq.wrapping_add(2);
    write_packet(&mut bad_seq.stream, wrong_seq, b"50\tBad\tok\tt\n").unwrap();
    bad_seq.stream.flush().unwrap();
    // The error has the number that the packet should have had, as everywhere in MySQL.
    let mut err_seq = rseq.wrapping_add(1);
    let resp = bad_seq.read_one_msg(&mut err_seq);
    assert!(
        matches!(&resp, WireMsg::Err { errno: 1156, sqlstate, .. } if sqlstate == "08S01"),
        "expected 1156 / 08S01, got {resp:?}"
    );
    let eof = read_packet(&mut bad_seq.stream, 1024 * 1024);
    assert!(
        matches!(eof, Ok(None) | Err(_)),
        "expected closed conn, got {eof:?}"
    );

    // 20. Mid-stream packet overflow sends terminal ERR and closes connection.
    c_local.query_ok("SET GLOBAL max_allowed_packet = 2048");
    let mut ovf = WireConn::connect(port, "admin", "Secret#1", "app", CLIENT_LOCAL_FILES);
    ovf.send_query("LOAD DATA LOCAL INFILE 'big.tsv' INTO TABLE items");
    let mut seq = 1u8;
    let WireMsg::LocalInfileRequest { seq: rseq, .. } = ovf.read_one_msg(&mut seq) else {
        panic!("expected 0xFB");
    };
    let big = vec![b'a'; 4096];
    let _ = write_packet(&mut ovf.stream, rseq.wrapping_add(1), &big);
    let _ = ovf.stream.flush();
    let mut err_seq = rseq.wrapping_add(2);
    let resp = ovf.read_one_msg(&mut err_seq);
    assert!(matches!(resp, WireMsg::Err { errno: 1153, .. }), "{resp:?}");
    // Subsequent read sees EOF (connection closed to prevent framing desync).
    let eof = read_packet(&mut ovf.stream, 1024 * 1024);
    assert!(
        matches!(eof, Ok(None) | Err(_)),
        "expected closed conn, got {eof:?}"
    );

    // 21. Live COM_QUERY max_allowed_packet enforcement sends terminal 1153 / 08S01 and closes conn.
    let mut big_q = WireConn::connect(port, "admin", "Secret#1", "app", 0);
    let oversized_sql = format!("SELECT '{}'", "x".repeat(2500));
    let mut pkt = vec![COM_QUERY];
    pkt.extend_from_slice(oversized_sql.as_bytes());
    let _ = write_packet(&mut big_q.stream, 0, &pkt);
    let _ = big_q.stream.flush();
    let mut q_err_seq = 1u8;
    let q_resp = big_q.read_one_msg(&mut q_err_seq);
    assert!(
        matches!(&q_resp, WireMsg::Err { errno: 1153, sqlstate, .. } if sqlstate == "08S01"),
        "expected 1153 / 08S01 on oversized COM_QUERY, got {q_resp:?}"
    );
    let q_eof = read_packet(&mut big_q.stream, 1024 * 1024);
    assert!(
        matches!(q_eof, Ok(None) | Err(_)),
        "expected closed conn, got {q_eof:?}"
    );

    c_local.quit();
}

#[test]
fn server_side_load_data_super_and_secure_file_priv_hardening() {
    let tmp = TempDirGuard::new("sfp");
    let data_dir = tmp.path().join("data");
    let sfp_dir = tmp.path().join("secure");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&sfp_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Startup validation: overlapping --secure-file-priv and --data-dir fails BEFORE creating rustsql.auth.
    let bad_data = tmp.path().join("bad_data");
    fs::create_dir_all(&bad_data).unwrap();
    let err = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "Secret#1", "app")
            .with_data_dir(&bad_data)
            .with_secure_file_priv(&bad_data),
    )
    .err()
    .expect("overlap must fail");
    assert!(err.to_string().contains("overlap"), "{err}");
    assert!(!bad_data.join("rustsql.auth").exists());

    // Startup validation: overlapping --secure-file-priv with --wal-archive-dir or --backup-dir fails.
    let arch_dir = tmp.path().join("arch");
    let bkp_dir = tmp.path().join("bkp");
    fs::create_dir_all(&arch_dir).unwrap();
    fs::create_dir_all(&bkp_dir).unwrap();
    let err = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "Secret#1", "app")
            .with_data_dir(tmp.path().join("arch_data"))
            .with_wal_archive_dir(&arch_dir)
            .with_secure_file_priv(&arch_dir),
    )
    .err()
    .expect("wal_archive_dir overlap must fail");
    assert!(err.to_string().contains("overlap"), "{err}");
    let err = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "Secret#1", "app")
            .with_data_dir(tmp.path().join("bkp_data"))
            .with_backup_dir(&bkp_dir)
            .with_secure_file_priv(&bkp_dir),
    )
    .err()
    .expect("backup_dir overlap must fail");
    assert!(err.to_string().contains("overlap"), "{err}");

    // Non-existent --secure-file-priv fails startup.
    let missing_data = tmp.path().join("missing_data");
    let err = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "Secret#1", "app")
            .with_data_dir(&missing_data)
            .with_secure_file_priv(tmp.path().join("does_not_exist")),
    )
    .err()
    .expect("missing sfp must fail");
    assert!(err.to_string().contains("exist"), "{err}");
    assert!(!missing_data.join("rustsql.auth").exists());

    // Server with secure_file_priv = None rejects server-side LOAD DATA with 1290 / HY000 (after SUPER check).
    {
        let srv_none =
            LoopbackServer::bind(ServerConfig::new(0, "admin", "Secret#1", "app")).unwrap();
        let mut c = WireConn::connect(srv_none.port(), "admin", "Secret#1", "app", 0);
        c.query_ok("CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(32))");
        let (e, st, _) = c.query_err("LOAD DATA INFILE 'a.csv' INTO TABLE t");
        assert_eq!((e, st.as_str()), (1227, "42000"));
        c.query_ok("GRANT SUPER ON *.* TO 'admin'@'127.0.0.1'");
        let (e, st, _) = c.query_err("LOAD DATA INFILE 'a.csv' INTO TABLE t");
        assert_eq!((e, st.as_str()), (1290, "HY000"));
        c.quit();
    }

    // Write valid file inside secure_file_priv and secret file outside.
    let good_file = sfp_dir.join("data.csv");
    fs::write(&good_file, "1,alpha\n2,beta\n").unwrap();
    let secret_file = outside.join("secret.csv");
    fs::write(&secret_file, "9,pwned\n").unwrap();

    let server = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "Secret#1", "app")
            .with_data_dir(&data_dir)
            .with_secure_file_priv(&sfp_dir),
    )
    .unwrap();
    let port = server.port();
    let mut admin = WireConn::connect(port, "admin", "Secret#1", "app", 0);
    admin.query_ok("CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(32))");

    // Non-SUPER user (even with GRANT OPTION + INSERT!) is denied with 1227 / 42000 (zero path oracle).
    admin.query_ok("CREATE USER 'grantor'@'127.0.0.1' IDENTIFIED BY 'G#1'");
    admin.query_ok("GRANT INSERT ON app.t TO 'grantor'@'127.0.0.1' WITH GRANT OPTION");
    let mut grantor = WireConn::connect(port, "grantor", "G#1", "app", 0);
    let (e, st, _) = grantor.query_err("LOAD DATA INFILE 'nonexistent.csv' INTO TABLE t");
    assert_eq!((e, st.as_str()), (1227, "42000"));
    // Non-admin sees NULL for @@secure_file_priv.
    assert_eq!(
        grantor.query_rows("SELECT @@secure_file_priv"),
        vec![vec![None]]
    );
    grantor.quit();

    // Bootstrap admin without explicit SUPER is also denied server-side LOAD DATA INFILE (1227, zero path oracle).
    let (e, st, _) =
        admin.query_err("LOAD DATA INFILE 'data.csv' INTO TABLE t FIELDS TERMINATED BY ','");
    assert_eq!((e, st.as_str()), (1227, "42000"));
    admin.query_ok("GRANT SUPER ON *.* TO 'admin'@'127.0.0.1'");

    // Admin with explicit SUPER sees @@secure_file_priv and can load relative file inside secure_file_priv.
    let sfp_val = admin.query_rows("SELECT @@secure_file_priv");
    assert!(sfp_val[0][0].is_some());
    admin.query_ok("LOAD DATA INFILE 'data.csv' INTO TABLE t FIELDS TERMINATED BY ','");
    assert_eq!(
        admin.query_rows("SELECT id, v FROM t ORDER BY id"),
        vec![
            vec![Some("1".into()), Some("alpha".into())],
            vec![Some("2".into()), Some("beta".into())],
        ]
    );

    // Server-side default duplicate mode is strict error (1062).
    let (e, _, _) =
        admin.query_err("LOAD DATA INFILE 'data.csv' INTO TABLE t FIELDS TERMINATED BY ','");
    assert_eq!(e, 1062);

    // Absolute path inside secure_file_priv succeeds.
    let abs_file = sfp_dir.join("abs.csv");
    fs::write(&abs_file, "3,gamma\n").unwrap();
    let abs_sql = format!(
        "LOAD DATA INFILE '{}' INTO TABLE t FIELDS TERMINATED BY ','",
        abs_file.display().to_string().replace('\\', "\\\\")
    );
    admin.query_ok(&abs_sql);
    assert_eq!(
        admin.query_rows("SELECT v FROM t WHERE id = 3"),
        vec![vec![Some("gamma".into())]]
    );

    // Server-side LOAD DATA REPLACE requires DELETE privilege (1142 / 42000).
    admin.query_ok("CREATE USER 'sup_ins'@'127.0.0.1' IDENTIFIED BY 'Si#1'");
    admin.query_ok("GRANT SUPER ON *.* TO 'sup_ins'@'127.0.0.1'");
    admin.query_ok("GRANT INSERT ON app.t TO 'sup_ins'@'127.0.0.1'");
    let mut sup_ins = WireConn::connect(port, "sup_ins", "Si#1", "app", 0);
    let (e, st, _) = sup_ins
        .query_err("LOAD DATA INFILE 'data.csv' REPLACE INTO TABLE t FIELDS TERMINATED BY ','");
    assert_eq!((e, st.as_str()), (1142, "42000"));
    assert!(sup_ins.query_rows("SELECT @@secure_file_priv")[0][0].is_some());
    sup_ins.quit();

    // Live REVOKE SUPER masks @@secure_file_priv to NULL immediately.
    let mut sup_live = WireConn::connect(port, "sup_ins", "Si#1", "app", 0);
    assert!(sup_live.query_rows("SELECT @@secure_file_priv")[0][0].is_some());
    admin.query_ok("REVOKE SUPER ON *.* FROM 'sup_ins'@'127.0.0.1'");
    assert_eq!(
        sup_live.query_rows("SELECT @@secure_file_priv"),
        vec![vec![None]]
    );
    sup_live.quit();

    // Empty filename rejected with 1064 / 42000; traversal, reserved device name, ADS, whitespace
    // rejected with exact 1290 / HY000.
    let (e, st, _) = admin.query_err("LOAD DATA INFILE '' INTO TABLE t");
    assert_eq!((e, st.as_str()), (1064, "42000"));
    for bad in ["../outside/secret.csv", "CON.txt", "data.csv:ads", "   "] {
        let sql = format!("LOAD DATA INFILE '{bad}' INTO TABLE t");
        let (e, st, _) = admin.query_err(&sql);
        assert_eq!((e, st.as_str()), (1290, "HY000"), "bad={bad} got {e} {st}");
    }
    let outside_sql = format!(
        "LOAD DATA INFILE '{}' INTO TABLE t",
        secret_file.display().to_string().replace('\\', "\\\\")
    );
    let (e, st, _) = admin.query_err(&outside_sql);
    assert_eq!((e, st.as_str()), (1290, "HY000"));

    // Directory rejected as non-regular file.
    let sub_dir = sfp_dir.join("subdir");
    fs::create_dir_all(&sub_dir).unwrap();
    let (e, st, _) = admin.query_err("LOAD DATA INFILE 'subdir' INTO TABLE t");
    assert_eq!((e, st.as_str()), (1290, "HY000"));

    // Symlink inside secure_file_priv (leaf and subdirectory) pointing outside rejected.
    #[cfg(unix)]
    {
        let link = sfp_dir.join("escape.csv");
        std::os::unix::fs::symlink(&secret_file, &link).unwrap();
        let (e, st, _) = admin.query_err("LOAD DATA INFILE 'escape.csv' INTO TABLE t");
        assert_eq!((e, st.as_str()), (1290, "HY000"));

        let link_dir = sfp_dir.join("escape_dir");
        std::os::unix::fs::symlink(&outside, &link_dir).unwrap();
        let (e, st, _) = admin.query_err("LOAD DATA INFILE 'escape_dir/secret.csv' INTO TABLE t");
        assert_eq!((e, st.as_str()), (1290, "HY000"));
    }

    admin.quit();
}

#[test]
fn set_persist_reset_persist_auto_cnf_live_propagation_and_backup_exclusion() {
    let tmp = TempDirGuard::new("persist");
    let data_dir = tmp.path().join("data");
    let backup_dir = tmp.path().join("backup");

    // In-memory server fails closed on SET PERSIST / PERSIST_ONLY / RESET PERSIST.
    {
        let mem = LoopbackServer::bind(ServerConfig::new(0, "admin", "Secret#1", "app")).unwrap();
        let mut c = WireConn::connect(mem.port(), "admin", "Secret#1", "app", 0);
        let (e, _, _) = c.query_err("SET PERSIST local_infile = ON");
        assert_eq!(e, 1235);
        let (e, _, _) = c.query_err("SET PERSIST_ONLY max_connections = 10");
        assert_eq!(e, 1235);
        let (e, _, _) = c.query_err("RESET PERSIST");
        assert_eq!(e, 1235);
        c.quit();
    }

    // Persistent server: test SET GLOBAL / PERSIST / PERSIST_ONLY / RESET PERSIST & live propagation.
    {
        let mut server = LoopbackServer::bind(
            ServerConfig::new(0, "admin", "Secret#1", "app")
                .with_data_dir(&data_dir)
                .with_max_connections(10),
        )
        .unwrap();
        let port = server.port();
        let mut c1 = WireConn::connect(port, "admin", "Secret#1", "app", CLIENT_LOCAL_FILES);

        assert_eq!(
            c1.query_err("SELECT * FROM performance_schema.persisted_variables")
                .0,
            1044
        );
        c1.query_ok("GRANT SUPER ON *.* TO 'admin'@'127.0.0.1'");
        // Read-only secure_file_priv fails 1238 even on PERSIST_ONLY.
        let (e, st, _) = c1.query_err("SET PERSIST_ONLY secure_file_priv = '/tmp'");
        assert_eq!((e, st.as_str()), (1238, "HY000"));

        // SESSION max_allowed_packet fails 1238.
        let (e, st, _) = c1.query_err("SET SESSION max_allowed_packet = 4096");
        assert_eq!((e, st.as_str()), (1238, "HY000"));

        // Atomic multi-SET rollback: failing second item leaves persisted file and @var untouched!
        c1.query_ok("SET @keep = 'orig'");
        let (e, _, _) =
            c1.query_err("SET @keep = 'mut', PERSIST local_infile = ON, PERSIST nonexistent = 1");
        assert_eq!(e, 1193);
        assert_eq!(
            c1.query_rows("SELECT @keep"),
            vec![vec![Some("orig".into())]]
        );
        assert_eq!(
            c1.query_rows("SELECT @@local_infile"),
            vec![vec![Some("0".into())]]
        );
        assert!(!data_dir.join(AUTO_CNF_FILE).exists());

        // SET PERSIST write-failure rollback: place a directory at rustsql.auto.cnf so atomic
        // replace fails, verifying live global, session config, and @user_vars stay untouched.
        let cnf_path = data_dir.join(AUTO_CNF_FILE);
        fs::create_dir_all(&cnf_path).unwrap();
        c1.query_ok("SET @wfail = 'orig'");
        let (e, _, _) = c1.query_err("SET @wfail = 'mut', PERSIST local_infile = ON");
        assert_eq!(e, 1030, "expected storage error on write failure");
        assert_eq!(
            c1.query_rows("SELECT @wfail"),
            vec![vec![Some("orig".into())]]
        );
        assert_eq!(
            c1.query_rows("SELECT @@local_infile"),
            vec![vec![Some("0".into())]]
        );
        assert_eq!(
            c1.query_rows("SELECT COUNT(*) FROM performance_schema.persisted_variables"),
            vec![vec![Some("0".into())]]
        );
        fs::remove_dir(&cnf_path).unwrap();

        // SET autocommit = 1, PERSIST ... inside active tx rejected cleanly (1235) without
        // modifying rustsql.auto.cnf or committing the transaction.
        c1.query_ok("CREATE TABLE tx_p (id INT PRIMARY KEY)");
        c1.query_ok("SET autocommit = 0");
        c1.query_ok("BEGIN");
        c1.query_ok("INSERT INTO tx_p VALUES (1)");
        let (e, st, _) = c1.query_err("SET autocommit = 1, PERSIST local_infile = ON");
        assert_eq!((e, st.as_str()), (1235, "HY000"));
        assert!(!cnf_path.exists());
        assert_eq!(
            c1.query_rows("SELECT @@local_infile"),
            vec![vec![Some("0".into())]]
        );
        assert_eq!(
            c1.query_rows("SELECT @@autocommit"),
            vec![vec![Some("0".into())]]
        );
        c1.query_ok("ROLLBACK");
        c1.query_ok("SET autocommit = 1");
        assert_eq!(
            c1.query_rows("SELECT COUNT(*) FROM tx_p"),
            vec![vec![Some("0".into())]]
        );

        // Sticky PERSIST scope applies to subsequent bare variable.
        c1.query_ok("SET PERSIST max_execution_time = 2500, innodb_lock_wait_timeout = 12, cte_max_recursion_depth = 333, long_query_time = 0.25, max_allowed_packet = 4096");
        c1.query_ok("SET PERSIST_ONLY local_infile = ON");
        c1.query_ok("SET PERSIST_ONLY max_connections = 2");

        // PERSIST_ONLY updated rustsql.auto.cnf but NOT live max_connections or local_infile yet.
        assert_eq!(
            c1.query_rows("SELECT @@max_connections"),
            vec![vec![Some("10".into())]]
        );
        assert_eq!(
            c1.query_rows("SELECT @@local_infile"),
            vec![vec![Some("0".into())]]
        );
        assert_eq!(
            c1.query_rows("SELECT @@GLOBAL.max_execution_time"),
            vec![vec![Some("2500".into())]]
        );
        assert_eq!(
            c1.query_rows("SELECT @@GLOBAL.innodb_lock_wait_timeout"),
            vec![vec![Some("12".into())]]
        );
        assert_eq!(
            c1.query_rows("SELECT @@GLOBAL.cte_max_recursion_depth"),
            vec![vec![Some("333".into())]]
        );

        // New connections (2nd and 3rd!) still connect pre-restart because PERSIST_ONLY did not
        // change live max_connections from 10 to 2.
        let mut c2 = WireConn::connect(port, "admin", "Secret#1", "app", 0);
        let c3 = WireConn::connect(port, "admin", "Secret#1", "app", 0);
        c3.quit();
        assert_eq!(
            c2.query_rows("SELECT @@max_execution_time"),
            vec![vec![Some("2500".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@innodb_lock_wait_timeout"),
            vec![vec![Some("12".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@cte_max_recursion_depth"),
            vec![vec![Some("333".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@max_allowed_packet"),
            vec![vec![Some("4096".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@local_infile"),
            vec![vec![Some("0".into())]]
        );

        // SET SESSION <var> = DEFAULT inherits live GLOBAL values (not compile-time defaults).
        c2.query_ok("SET SESSION max_execution_time = 999, innodb_lock_wait_timeout = 44, cte_max_recursion_depth = 77");
        assert_eq!(
            c2.query_rows("SELECT @@max_execution_time"),
            vec![vec![Some("999".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@innodb_lock_wait_timeout"),
            vec![vec![Some("44".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@cte_max_recursion_depth"),
            vec![vec![Some("77".into())]]
        );
        c2.query_ok("SET SESSION max_execution_time = DEFAULT, innodb_lock_wait_timeout = DEFAULT, cte_max_recursion_depth = DEFAULT");
        assert_eq!(
            c2.query_rows("SELECT @@max_execution_time"),
            vec![vec![Some("2500".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@innodb_lock_wait_timeout"),
            vec![vec![Some("12".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@cte_max_recursion_depth"),
            vec![vec![Some("333".into())]]
        );

        // COM_RESET_CONNECTION re-inherits updated live GLOBAL values.
        c2.query_ok("SET SESSION max_execution_time = 111, innodb_lock_wait_timeout = 55, cte_max_recursion_depth = 66");
        c1.query_ok("SET GLOBAL max_execution_time = 3000, innodb_lock_wait_timeout = 15, cte_max_recursion_depth = 444");
        assert!(matches!(c2.reset_connection(), WireMsg::Ok { .. }));
        assert_eq!(
            c2.query_rows("SELECT @@max_execution_time"),
            vec![vec![Some("3000".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@innodb_lock_wait_timeout"),
            vec![vec![Some("15".into())]]
        );
        assert_eq!(
            c2.query_rows("SELECT @@cte_max_recursion_depth"),
            vec![vec![Some("444".into())]]
        );
        // Restore globals matching persisted values for restart assertions.
        c1.query_ok("SET GLOBAL max_execution_time = 2500, innodb_lock_wait_timeout = 12, cte_max_recursion_depth = 333");

        // performance_schema.persisted_variables lists all 7 persisted variables (SUPER-only).
        let pvars = c1.query_rows("SELECT VARIABLE_NAME, VARIABLE_VALUE FROM performance_schema.persisted_variables ORDER BY VARIABLE_NAME");
        assert_eq!(pvars.len(), 7, "{pvars:?}");

        // Live max_connections enforcement: lower to 2 -> as in MySQL the 3rd connection may still
        // be an administrator's, and the 4th is rejected with 1040.
        c1.query_ok("SET GLOBAL max_connections = 2");
        let mut spare = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_, greeting) = read_packet(&mut spare, 1024).unwrap().unwrap();
        assert_eq!(greeting[0], 10);
        let mut s3 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (_, rej) = read_packet(&mut s3, 1024).unwrap().unwrap();
        assert_eq!(rej[0], 0xFF);
        assert_eq!(u16::from_le_bytes([rej[1], rej[2]]), 1040);
        drop(s3);
        drop(spare);
        c2.quit();

        // Non-SUPER cannot read persisted_variables or run SET GLOBAL/RESET PERSIST.
        c1.query_ok("CREATE USER 'u'@'127.0.0.1' IDENTIFIED BY 'U#1'");
        let mut u = WireConn::connect(port, "u", "U#1", "information_schema", 0);
        assert_eq!(u.query_err("SET GLOBAL local_infile = OFF").0, 1227);
        assert_eq!(u.query_err("RESET PERSIST").0, 1227);
        assert_eq!(
            u.query_err("SELECT * FROM performance_schema.persisted_variables")
                .0,
            1044
        );
        u.quit();

        // RESET PERSIST removes persisted var; removing again -> 3615 unless IF EXISTS.
        c1.query_ok("RESET PERSIST local_infile");
        let (e, st, _) = c1.query_err("RESET PERSIST local_infile");
        assert_eq!((e, st.as_str()), (3615, "HY000"));
        c1.query_ok("RESET PERSIST IF EXISTS local_infile");
        // Re-persist local_infile = ON so we verify restart persistence.
        c1.query_ok("SET PERSIST local_infile = ON");

        // Unix 0o600 permissions check on rustsql.auto.cnf.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(data_dir.join(AUTO_CNF_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Backup must exclude rustsql.auto.cnf.
        server.hot_backup(&backup_dir).expect("hot backup");
        verify_backup(&backup_dir).expect("verify backup");
        assert!(!backup_dir.join(AUTO_CNF_FILE).exists());

        c1.quit();
        server.shutdown();
    }

    // Restart server: persisted variables survive restart and override ServerConfig defaults!
    {
        let mut server = LoopbackServer::bind(
            ServerConfig::new(0, "admin", "Secret#1", "app")
                .with_data_dir(&data_dir)
                .with_max_connections(100),
        )
        .unwrap();
        let mut c = WireConn::connect(server.port(), "admin", "Secret#1", "app", 0);
        assert_eq!(
            c.query_rows("SELECT @@local_infile"),
            vec![vec![Some("1".into())]]
        );
        assert_eq!(
            c.query_rows("SELECT @@max_connections"),
            vec![vec![Some("2".into())]]
        );
        assert_eq!(
            c.query_rows("SELECT @@max_execution_time"),
            vec![vec![Some("2500".into())]]
        );
        assert_eq!(
            c.query_rows("SELECT @@max_allowed_packet"),
            vec![vec![Some("4096".into())]]
        );
        c.query_ok("RESET PERSIST");
        assert_eq!(
            c.query_rows("SELECT COUNT(*) FROM performance_schema.persisted_variables"),
            vec![vec![Some("0".into())]]
        );
        c.quit();
        server.shutdown();
    }

    // Startup fail-closed checks on rustsql.auto.cnf: CRC tamper, duplicate JSON keys, wrong
    // format_version, unknown var, read-only var (secure_file_priv), out-of-range var, and symlink.
    {
        let cnf_path = data_dir.join(AUTO_CNF_FILE);
        let write_envelope = |version: u32, vars_json: &str| {
            let crc = crc32fast::hash(vars_json.as_bytes());
            let body = format!(
                "{{\"format_version\":{version},\"crc32\":{crc},\"variables\":{vars_json}}}\n"
            );
            fs::write(&cnf_path, body).unwrap();
        };

        let mut txt = fs::read_to_string(&cnf_path).unwrap();
        txt.push_str("tampered");
        fs::write(&cnf_path, txt).unwrap();
        let err = LoopbackServer::bind(
            ServerConfig::new(0, "admin", "Secret#1", "app").with_data_dir(&data_dir),
        )
        .err()
        .expect("tampered auto.cnf must fail closed");
        assert!(err.to_string().contains("auto.cnf"), "{err}");

        // Duplicate JSON keys.
        let dup_vars = "{\"local_infile\":{\"set_time_us\":0,\"set_user\":\"a\",\"value\":\"OFF\"},\"local_infile\":{\"set_time_us\":0,\"set_user\":\"a\",\"value\":\"ON\"}}";
        write_envelope(1, dup_vars);
        let err = LoopbackServer::bind(
            ServerConfig::new(0, "admin", "Secret#1", "app").with_data_dir(&data_dir),
        )
        .err()
        .expect("duplicate JSON keys must fail closed");
        assert!(err.to_string().contains("Duplicate"), "{err}");

        // Wrong format_version (valid CRC32).
        write_envelope(2, "{}");
        let err = LoopbackServer::bind(
            ServerConfig::new(0, "admin", "Secret#1", "app").with_data_dir(&data_dir),
        )
        .err()
        .expect("wrong format_version must fail closed");
        assert!(err.to_string().contains("format_version"), "{err}");

        // Unknown var (valid CRC32).
        write_envelope(
            1,
            "{\"unknown_var\":{\"set_time_us\":0,\"set_user\":\"a\",\"value\":\"1\"}}",
        );
        let err = LoopbackServer::bind(
            ServerConfig::new(0, "admin", "Secret#1", "app").with_data_dir(&data_dir),
        )
        .err()
        .expect("unknown var must fail closed");
        assert!(err.to_string().contains("unknown"), "{err}");

        // Read-only var secure_file_priv (valid CRC32).
        write_envelope(
            1,
            "{\"secure_file_priv\":{\"set_time_us\":0,\"set_user\":\"a\",\"value\":\"/tmp\"}}",
        );
        let err = LoopbackServer::bind(
            ServerConfig::new(0, "admin", "Secret#1", "app").with_data_dir(&data_dir),
        )
        .err()
        .expect("read-only var must fail closed");
        assert!(err.to_string().contains("secure_file_priv"), "{err}");

        // Out-of-range var (valid CRC32).
        write_envelope(
            1,
            "{\"max_connections\":{\"set_time_us\":0,\"set_user\":\"a\",\"value\":\"0\"}}",
        );
        let err = LoopbackServer::bind(
            ServerConfig::new(0, "admin", "Secret#1", "app").with_data_dir(&data_dir),
        )
        .err()
        .expect("out-of-range var must fail closed");
        assert!(err.to_string().contains("out of range"), "{err}");

        // Symlink refusal on startup and SET PERSIST / RESET PERSIST.
        #[cfg(unix)]
        {
            let real_cnf = tmp.path().join("real.auto.cnf");
            fs::write(
                &real_cnf,
                "{\"format_version\":1,\"crc32\":0,\"variables\":{}}\n",
            )
            .unwrap();
            let _ = fs::remove_file(&cnf_path);
            std::os::unix::fs::symlink(&real_cnf, &cnf_path).unwrap();
            let err = LoopbackServer::bind(
                ServerConfig::new(0, "admin", "Secret#1", "app").with_data_dir(&data_dir),
            )
            .err()
            .expect("symlink auto.cnf must fail startup");
            assert!(err.to_string().contains("symlink"), "{err}");

            fs::remove_file(&cnf_path).unwrap();
            let mut srv = LoopbackServer::bind(
                ServerConfig::new(0, "admin", "Secret#1", "app").with_data_dir(&data_dir),
            )
            .unwrap();
            let mut c = WireConn::connect(srv.port(), "admin", "Secret#1", "app", 0);
            std::os::unix::fs::symlink(&real_cnf, &cnf_path).unwrap();
            assert_eq!(c.query_err("SET PERSIST local_infile = ON").0, 1030);
            // Nothing is persisted, so the file is not touched; MySQL 8.4 answers OK with 3615.
            c.query_ok("RESET PERSIST IF EXISTS local_infile");
            let warnings = c.query_rows("SHOW WARNINGS");
            assert_eq!(warnings[0][1].as_deref(), Some("3615"), "{warnings:?}");
            c.quit();
            srv.shutdown();
        }
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn cli_serve_local_infile_and_secure_file_priv_flags() {
    let tmp = TempDirGuard::new("cli_flags");
    let data_dir = tmp.path().join("data");
    let sfp_dir = tmp.path().join("sfp");
    fs::create_dir_all(&sfp_dir).unwrap();
    let expected_sfp = fs::canonicalize(&sfp_dir).unwrap();

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let bin = env!("CARGO_BIN_EXE_rustsql");
    let child = Command::new(bin)
        .args([
            "serve",
            "--port",
            &port.to_string(),
            "--user",
            "admin",
            "--database",
            "app",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--local-infile",
            "--secure-file-priv",
            sfp_dir.to_str().unwrap(),
        ])
        .env("RUSTSQL_PASSWORD", "Secret#1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn rustsql serve");
    let _guard = ChildGuard(child);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "rustsql serve did not bind in time"
        );
        thread::sleep(Duration::from_millis(25));
    }

    let mut c = WireConn::connect(port, "admin", "Secret#1", "app", CLIENT_LOCAL_FILES);
    assert_eq!(
        c.query_rows("SELECT @@local_infile"),
        vec![vec![Some("1".into())]]
    );
    c.query_ok("GRANT SUPER ON *.* TO 'admin'@'127.0.0.1'");
    let got_sfp = c.query_rows("SELECT @@secure_file_priv")[0][0]
        .clone()
        .expect("expected secure_file_priv");
    assert_eq!(fs::canonicalize(Path::new(&got_sfp)).unwrap(), expected_sfp);
    c.quit();
}

#[test]
fn load_data_typed_fields_defaults_nulls_and_atomic_errors() {
    let root = TempDirGuard::new("typed_load");
    let server = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "pass", "app")
            .with_secure_file_priv(root.path())
            .with_local_infile(true),
    )
    .unwrap();
    let mut c = WireConn::connect(server.port(), "admin", "pass", "app", CLIENT_LOCAL_FILES);
    c.query_ok("GRANT SUPER ON *.* TO 'admin'@'127.0.0.1'");
    c.query_ok("CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(20), x INT, y INT)");
    fs::write(root.path().join("ok.csv"), b"NULL,42\n\"NULL\",43\n").unwrap();
    c.query_ok(r#"LOAD DATA INFILE 'ok.csv' INTO TABLE t CHARACTER SET binary FIELDS TERMINATED BY ',' OPTIONALLY ENCLOSED BY '"' ESCAPED BY '' (v,id) SET x=id+1, y=x+1"#);
    assert_eq!(
        c.query_rows("SELECT id,v,x,y FROM t ORDER BY id"),
        vec![
            vec![
                Some("42".into()),
                None,
                Some("43".into()),
                Some("44".into())
            ],
            vec![
                Some("43".into()),
                Some("NULL".into()),
                Some("44".into()),
                Some("45".into())
            ]
        ]
    );
    fs::write(root.path().join("bad.tsv"), b"51\tok\n52\tbad\textra\n").unwrap();
    assert_eq!(
        c.query_err("LOAD DATA INFILE 'bad.tsv' INTO TABLE t (id,v)")
            .0,
        1262
    );
    assert_eq!(
        c.query_rows("SELECT COUNT(*) FROM t"),
        vec![vec![Some("2".into())]]
    );
    c.query_ok("CREATE TABLE d (id INT AUTO_INCREMENT PRIMARY KEY, k INT DEFAULT 7)");
    let msg = c.load_data_local(
        "LOAD DATA LOCAL INFILE 'd' INTO TABLE d (@ignored)",
        &[b"foo\nbar\n"],
    );
    assert!(matches!(msg, WireMsg::Ok { affected: 2, .. }), "{msg:?}");
    assert_eq!(
        c.query_rows("SELECT SUM(k), @ignored FROM d"),
        vec![vec![Some("14".into()), Some("bar".into())]]
    );
    fs::write(root.path().join("short.tsv"), b"43\n").unwrap();
    assert_eq!(
        c.query_err("LOAD DATA INFILE 'short.tsv' REPLACE INTO TABLE t (id,v)")
            .0,
        1261
    );
    assert_eq!(
        c.query_err("LOAD DATA INFILE 'bad.tsv' REPLACE INTO TABLE t (id,v)")
            .0,
        1262
    );
    assert_eq!(
        c.query_rows("SELECT id,x FROM t ORDER BY id"),
        vec![
            vec![Some("42".into()), Some("43".into())],
            vec![Some("43".into()), Some("44".into())],
        ]
    );
    c.query_ok("CREATE TABLE stamped (id INT PRIMARY KEY, n INT, m INT, created DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6), copied DATETIME(6))");
    c.query_ok("LOAD DATA INFILE 'short.tsv' INTO TABLE stamped CHARACTER SET binary (@id) SET id=IFNULL(@id,'0'), n=IFNULL(NULL,X'31'), m=X'31', copied=created");
    assert_eq!(
        c.query_rows("SELECT id,n,m,created=copied FROM stamped"),
        // As in MySQL 8.4.10, only the literal itself is the number of its bytes.
        vec![vec![
            Some("43".into()),
            Some("1".into()),
            Some("49".into()),
            Some("1".into())
        ]]
    );
    fs::write(root.path().join("bad-int.bin"), b"\xFF\n").unwrap();
    assert_eq!(c.query_err("LOAD DATA INFILE 'bad-int.bin' INTO TABLE stamped CHARACTER SET binary (@id) SET id=IFNULL(@id,'0')").0, 1300);
    c.query_ok("CREATE TABLE binary_copy (payload VARBINARY(8))");
    c.query_ok("LOAD DATA INFILE 'bad-int.bin' INTO TABLE binary_copy CHARACTER SET binary (@payload) SET payload=IFNULL(@payload,X'00')");
    assert_eq!(
        c.query_rows("SELECT HEX(payload) FROM binary_copy"),
        vec![vec![Some("FF".into())]]
    );
    c.query_ok("SET SESSION max_execution_time=30");
    c.send_query("LOAD DATA LOCAL INFILE 'slow' INTO TABLE t (id,v)");
    let mut seq = 1;
    assert!(matches!(
        c.read_one_msg(&mut seq),
        WireMsg::LocalInfileRequest { .. }
    ));
    // Leave the upload idle. The terminal error is the next packet.
    let mut other = WireConn::connect(server.port(), "admin", "pass", "app", 0);
    let err = c.read_one_msg(&mut seq);
    assert!(matches!(err, WireMsg::Err { errno: 1317, .. }), "{err:?}");
    assert_eq!(
        other.query_rows("SELECT COUNT(*) FROM t"),
        vec![vec![Some("2".into())]]
    );
}

#[test]
fn attached_catalog_confinement_and_persist_writer_validation() {
    use rustsql::runtime_config::DynamicGlobalValue;
    let dir = TempDirGuard::new("attached_catalog");
    let catalog = rustsql::SharedCatalog::open(dir.path()).unwrap();
    let config = ServerConfig::new(0, "admin", "pass", "app");
    let err = LoopbackServer::bind_with_catalog(
        config.clone().with_secure_file_priv(dir.path()),
        catalog.clone(),
    )
    .err()
    .unwrap();
    assert!(err.to_string().contains("overlap"), "{err}");
    let server = LoopbackServer::bind_with_catalog(config, catalog).unwrap();
    let rt = server.runtime_config();
    assert!(
        rt.persist_batch(&[DynamicGlobalValue::MaxConnections(0)], "admin")
            .is_err()
    );
    assert!(!dir.path().join("rustsql.auto.cnf").exists());
    assert!(rt.snapshot_persisted_variables().is_empty());
}

#[test]
fn concurrent_persist_matches_restart() {
    let dir = TempDirGuard::new("persist_race");
    let config = ServerConfig::new(0, "admin", "pass", "app").with_data_dir(dir.path());
    let live = {
        let server = LoopbackServer::bind(config.clone()).unwrap();
        let port = server.port();
        std::thread::scope(|scope| {
            for writer in 1..=4 {
                scope.spawn(move || {
                    let mut c = WireConn::connect(port, "admin", "pass", "app", 0);
                    for i in 0..10 {
                        c.query_ok(&format!("SET PERSIST max_connections={}", 100 * writer + i));
                    }
                    c.quit();
                });
            }
        });
        let rt = server.runtime_config();
        let live = rt.max_connections();
        assert_eq!(
            rt.snapshot_persisted_variables(),
            vec![("max_connections".into(), live.to_string())]
        );
        live
    };
    let reopened = LoopbackServer::bind(config).unwrap();
    assert_eq!(reopened.runtime_config().max_connections(), live);
}
