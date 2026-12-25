#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use rustsql::admin::{
    PitrRestoreOptions, archive_live_wal_snapshot, hot_backup_shared_catalog, restore_backup,
    restore_backup_pitr, verify_backup, verify_wal_archive_dir,
};
use rustsql::binary_proto::{COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT, compute_caching_sha2_scramble, read_lenenc_int,
    read_packet, write_lenenc_int, write_packet,
};
use rustsql::storage::wal::{
    WAL_FILE_NAME, WAL_HEADER_SIZE, WalFrameKind, WalHeader, inspect_wal_bytes,
    list_archived_segments,
};
use rustsql::{
    AccountStore, Catalog, DEFAULT_ACCOUNT_HOST, LoopbackServer, PersistentStoreConfig, Privilege,
    QueryOutput, ServerConfig, Session, SessionConfig, SharedCatalog, StatementKind, Value,
    classify_sql_statement, normalize_sql_digest, normalize_sql_digest_with_mode, parse_statement,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rustsql_r2_{prefix}_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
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

fn new_shared_session(
    sc: &SharedCatalog,
    db: &str,
    accounts: Option<&AccountStore>,
    user: &str,
) -> Session {
    let cfg = SessionConfig {
        database: Some(db.to_owned()),
        current_user: Some(user.to_owned()),
        current_host: DEFAULT_ACCOUNT_HOST.to_owned(),
        ..SessionConfig::default()
    };
    let mut s = Session::with_shared_catalog(cfg, sc.clone());
    if let Some(acct) = accounts {
        s = s.with_account_store(acct.clone());
    }
    s
}

fn exec_ok(session: &mut Session, sql: &str) {
    session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed: `{sql}` -> {e}"));
}

fn query_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL query failed: `{sql}` -> {e}"))
    {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("expected Rows for `{sql}`, got {other:?}"),
    }
}

fn query_i64(session: &mut Session, sql: &str) -> i64 {
    let rows = query_rows(session, sql);
    assert_eq!(rows.len(), 1, "expected 1 row for `{sql}`, got {rows:?}");
    match &rows[0][0] {
        Value::Int(n) => i64::from(*n),
        Value::BigInt(n) => *n,
        Value::Decimal(d) if d.scale() == 0 => {
            i64::try_from(d.to_i128_exact().unwrap()).expect("decimal fits i64")
        }
        other => panic!("expected integer for `{sql}`, got {other:?}"),
    }
}

fn open_shared_persistent(data_dir: &Path, cfg: PersistentStoreConfig) -> SharedCatalog {
    SharedCatalog::from_catalog(Catalog::open_with_config(data_dir, cfg).expect("open catalog"))
}

fn assert_no_staging_dirs(parent: &Path) {
    if let Ok(rd) = fs::read_dir(parent) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            assert!(
                !s.starts_with(".rustsql-backup-stage-")
                    && !s.starts_with(".rustsql-restore-stage-"),
                "leaked staging directory: {}",
                entry.path().display()
            );
        }
    }
}

#[test]
fn hot_backup_basic_api_and_sql_verify_restore() {
    let tmp = TempDirGuard::new("basic");
    let data_dir = tmp.path().join("data");
    let bkp1 = tmp.path().join("bkp_api");
    let bkp2 = tmp.path().join("bkp_sql");
    let rst1 = tmp.path().join("rst1");
    let rst2 = tmp.path().join("rst2");

    let cfg = ServerConfig::new(0, "admin", "s3cr3t!", "app").with_data_dir(&data_dir);
    let server = LoopbackServer::bind(cfg).expect("bind server");
    let mut s = new_shared_session(server.catalog(), "app", Some(server.accounts()), "admin");

    exec_ok(
        &mut s,
        "CREATE TABLE parents (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE children (id INT PRIMARY KEY, parent_id INT NOT NULL, note VARCHAR(64), INDEX idx_parent (parent_id), FOREIGN KEY (parent_id) REFERENCES parents(id))",
    );
    for i in 1..=10 {
        exec_ok(
            &mut s,
            &format!("INSERT INTO parents VALUES ({i}, 'parent-{i}')"),
        );
        exec_ok(
            &mut s,
            &format!("INSERT INTO children VALUES ({i}, {i}, 'child-{i}')"),
        );
    }
    exec_ok(
        &mut s,
        "UPDATE children SET note = 'updated-5' WHERE id = 5",
    );
    exec_ok(&mut s, "DELETE FROM children WHERE id = 10");

    // 1. Hot backup via LoopbackServer::hot_backup with uncheckpointed WAL commits!
    let rpt1 = server.hot_backup(&bkp1).expect("server.hot_backup");
    assert_eq!(rpt1.manifest.format_version, 4);
    assert!(!rpt1.manifest.verified);
    assert!(rpt1.manifest.backup_lsn.is_some());
    assert!(rpt1.manifest.wal_generation.is_some());
    assert!(rpt1.manifest.backup_ts_us.is_some());
    assert!(rpt1.manifest.timeline_id.is_some());
    assert!(rpt1.manifest.file_sha256.contains_key("rustsql.auth"));
    assert!(!bkp1.join(".wal-spool").exists());
    assert_eq!(rpt1.manifest.total_rows, 19);

    let vr1 = verify_backup(&bkp1).expect("verify_backup bkp1");
    assert!(vr1.verified);
    assert_eq!(vr1.total_rows, 19);
    let rr1 = restore_backup(&bkp1, &rst1).expect("restore_backup rst1");
    assert!(rr1.verified);
    assert_eq!(rr1.table_digests, rpt1.manifest.table_digests);

    // 2. Hot backup via SQL `BACKUP DATABASE TO '<dir>'` (requires explicit global SUPER).
    exec_ok(&mut s, "GRANT SUPER ON *.* TO 'admin'@'127.0.0.1'");
    let sql = format!(
        "BACKUP DATABASE TO '{}'",
        bkp2.display().to_string().replace('\\', "\\\\")
    );
    let out = s.execute_one(&sql).expect("SQL BACKUP DATABASE");
    match out {
        QueryOutput::Rows { columns, rows } => {
            let col_names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
            assert_eq!(
                col_names,
                vec![
                    "backup_dir",
                    "backup_lsn",
                    "wal_generation",
                    "timeline_id",
                    "backup_ts_us",
                    "total_rows",
                    "replayed_txs",
                    "duration_ms",
                ]
            );
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0][5], Value::UInt(19));
            assert!(matches!(rows[0][1], Value::Null | Value::UInt(_)));
            assert!(matches!(rows[0][2], Value::Null | Value::UInt(_)));
            assert!(matches!(rows[0][4], Value::Null | Value::BigInt(_)));
            assert!(matches!(rows[0][6], Value::UInt(_)));
            assert!(matches!(rows[0][7], Value::UInt(_)));
        }
        other => panic!("expected Rows output, got {other:?}"),
    }
    let vr2 = verify_backup(&bkp2).expect("verify_backup bkp2");
    assert!(vr2.verified);
    let rr2 = restore_backup(&bkp2, &rst2).expect("restore_backup rst2");
    assert!(rr2.verified);

    // Query restored DB to double-check rows and secondary index lookup.
    let mut rs = Session::open(&rst2).expect("open restored session");
    exec_ok(&mut rs, "USE app");
    assert_eq!(query_i64(&mut rs, "SELECT COUNT(*) FROM parents"), 10);
    assert_eq!(query_i64(&mut rs, "SELECT COUNT(*) FROM children"), 9);
    let note5 = query_rows(&mut rs, "SELECT note FROM children WHERE parent_id = 5");
    assert_eq!(note5, vec![vec![Value::Text("updated-5".to_owned())]]);
    assert_no_staging_dirs(tmp.path());
}

#[test]
fn hot_backup_concurrent_writers_and_ddl_stress() {
    let tmp = TempDirGuard::new("concurrent");
    let data_dir = tmp.path().join("data");
    let sc = open_shared_persistent(&data_dir, PersistentStoreConfig::default());
    let mut init = new_shared_session(&sc, "app", None, "admin");
    exec_ok(
        &mut init,
        "CREATE TABLE accounts (id INT PRIMARY KEY, balance BIGINT NOT NULL)",
    );
    exec_ok(
        &mut init,
        "CREATE TABLE audit_log (id INT PRIMARY KEY AUTO_INCREMENT, from_id INT NOT NULL, to_id INT NOT NULL, amt INT NOT NULL, INDEX idx_from (from_id))",
    );
    for id in 0..100 {
        exec_ok(
            &mut init,
            &format!("INSERT INTO accounts VALUES ({id}, 1000)"),
        );
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let sc_w = sc.clone();
        let stop_w = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            let mut s = new_shared_session(&sc_w, "app", None, "admin");
            let mut i = 0u64;
            while !stop_w.load(Ordering::Acquire) {
                let a = ((tid * 17 + i * 7) % 100) as i64;
                let b = (a + 1) % 100;
                let (lo, hi) = if a < b { (a, b) } else { (b, a) };
                exec_ok(&mut s, "BEGIN");
                exec_ok(
                    &mut s,
                    &format!("UPDATE accounts SET balance = balance - 1 WHERE id = {lo}"),
                );
                exec_ok(
                    &mut s,
                    &format!("UPDATE accounts SET balance = balance + 1 WHERE id = {hi}"),
                );
                exec_ok(
                    &mut s,
                    &format!("INSERT INTO audit_log (from_id, to_id, amt) VALUES ({lo}, {hi}, 1)"),
                );
                exec_ok(&mut s, "COMMIT");
                i += 1;
            }
            i
        }));
    }

    // Concurrent DDL thread (CREATE/INSERT/DROP temp tables -> pending drop roots).
    let sc_ddl = sc.clone();
    let stop_ddl = Arc::clone(&stop);
    let ddl_handle = thread::spawn(move || {
        let mut s = new_shared_session(&sc_ddl, "app", None, "admin");
        let mut seq = 0u64;
        while !stop_ddl.load(Ordering::Acquire) {
            let tbl = format!("ephemeral_{seq}");
            exec_ok(
                &mut s,
                &format!("CREATE TABLE {tbl} (k INT PRIMARY KEY, v VARCHAR(64))"),
            );
            exec_ok(&mut s, &format!("INSERT INTO {tbl} VALUES (1, 'hello')"));
            exec_ok(&mut s, &format!("DROP TABLE {tbl}"));
            seq += 1;
        }
        seq
    });

    // Give writers time to warm up, then take 3 consecutive hot backups.
    thread::sleep(Duration::from_millis(50));
    let mut backups = Vec::new();
    for idx in 0..3 {
        let bkp = tmp.path().join(format!("bkp_{idx}"));
        let rpt = hot_backup_shared_catalog(&sc, None, &bkp, None, None)
            .unwrap_or_else(|e| panic!("hot backup {idx} failed: {e}"));
        backups.push((bkp, rpt));
        thread::sleep(Duration::from_millis(20));
    }

    stop.store(true, Ordering::Release);
    let mut total_transfers = 0u64;
    for h in handles {
        total_transfers += h.join().expect("writer thread panicked");
    }
    let ddl_ops = ddl_handle.join().expect("ddl thread panicked");
    assert!(
        total_transfers > 0,
        "expected concurrent transfers to execute"
    );
    assert!(ddl_ops > 0, "expected concurrent DDL ops to execute");
    assert!(
        backups.iter().any(|(_, rpt)| rpt.replayed_txs > 0),
        "expected at least one concurrent backup to overlap live commits (replayed_txs > 0): {:?}",
        backups
            .iter()
            .map(|(_, r)| r.replayed_txs)
            .collect::<Vec<_>>()
    );

    for (idx, (bkp, _rpt)) in backups.iter().enumerate() {
        verify_backup(bkp).unwrap_or_else(|e| panic!("verify backup {idx} failed: {e}"));
        let rst = tmp.path().join(format!("rst_{idx}"));
        restore_backup(bkp, &rst).unwrap_or_else(|e| panic!("restore backup {idx} failed: {e}"));
        let mut rs = Session::open(&rst).expect("open restored db");
        exec_ok(&mut rs, "USE app");
        assert_eq!(
            query_i64(&mut rs, "SELECT SUM(balance) FROM accounts"),
            100_000,
            "conservation of money violated in backup {idx}"
        );
        let log_cnt = query_i64(&mut rs, "SELECT COUNT(*) FROM audit_log");
        let log_max = query_i64(&mut rs, "SELECT COALESCE(MAX(id), 0) FROM audit_log");
        assert!(
            log_cnt > 0 && log_max >= log_cnt,
            "audit_log invalid counts in backup {idx}: count={log_cnt}, max_id={log_max}"
        );
        assert_eq!(
            query_i64(&mut rs, "SELECT COALESCE(SUM(amt), 0) FROM audit_log"),
            log_cnt,
            "audit_log amt sum mismatch in backup {idx}"
        );
        assert_eq!(
            query_i64(&mut rs, "SELECT COUNT(*) FROM audit_log WHERE amt <> 1"),
            0,
            "audit_log unexpected amt row in backup {idx}"
        );
        assert_eq!(
            query_i64(
                &mut rs,
                "SELECT COUNT(*) FROM audit_log WHERE to_id <> (from_id + 1) % 100 AND NOT (from_id = 0 AND to_id = 99)"
            ),
            0,
            "audit_log inconsistent (from_id, to_id) pair in backup {idx}"
        );
    }
}

#[test]
fn hot_backup_small_cache_dirty_eviction_torture() {
    let tmp = TempDirGuard::new("small_cache");
    let data_dir = tmp.path().join("data");
    let cfg = PersistentStoreConfig {
        max_cached_pages: 8,
        ..PersistentStoreConfig::default()
    };
    let sc = open_shared_persistent(&data_dir, cfg);
    let mut init = new_shared_session(&sc, "app", None, "admin");
    exec_ok(
        &mut init,
        "CREATE TABLE blobs (id INT PRIMARY KEY, grp INT NOT NULL, val BIGINT NOT NULL, pad VARCHAR(200) NOT NULL, INDEX idx_grp (grp))",
    );
    let pad = "x".repeat(180);
    for id in 0..800 {
        exec_ok(
            &mut init,
            &format!("INSERT INTO blobs VALUES ({id}, {}, 10, '{pad}')", id % 20),
        );
    }

    let stop = Arc::new(AtomicBool::new(false));
    let sc_w = sc.clone();
    let stop_w = Arc::clone(&stop);
    let writer = thread::spawn(move || {
        let mut s = new_shared_session(&sc_w, "app", None, "admin");
        let mut i = 0u64;
        while !stop_w.load(Ordering::Acquire) {
            let a = ((i * 37) % 800) as i64;
            let b = (a + 397) % 800;
            let (lo, hi) = if a < b { (a, b) } else { (b, a) };
            exec_ok(&mut s, "BEGIN");
            exec_ok(
                &mut s,
                &format!("UPDATE blobs SET val = val - 1 WHERE id = {lo}"),
            );
            exec_ok(
                &mut s,
                &format!("UPDATE blobs SET val = val + 1 WHERE id = {hi}"),
            );
            exec_ok(&mut s, "COMMIT");
            i += 1;
        }
        i
    });

    thread::sleep(Duration::from_millis(30));
    let mut bkps = Vec::new();
    for idx in 0..3 {
        let bkp = tmp.path().join(format!("bkp_{idx}"));
        hot_backup_shared_catalog(&sc, None, &bkp, None, None).expect("small-cache hot backup");
        bkps.push(bkp);
    }
    stop.store(true, Ordering::Release);
    let ops = writer.join().expect("writer panicked");
    assert!(ops > 0);
    let pmetrics = sc.pager_metrics().expect("pager metrics");
    assert!(
        pmetrics.dirty_evictions > 0,
        "expected dirty_evictions > 0 with max_cached_pages=8, got {:?}",
        pmetrics
    );

    for (idx, bkp) in bkps.iter().enumerate() {
        verify_backup(bkp).expect("verify small-cache backup");
        let rst = tmp.path().join(format!("rst_{idx}"));
        restore_backup(bkp, &rst).expect("restore small-cache backup");
        let mut rs = Session::open(&rst).expect("open restored small-cache db");
        exec_ok(&mut rs, "USE app");
        assert_eq!(query_i64(&mut rs, "SELECT COUNT(*) FROM blobs"), 800);
        assert_eq!(query_i64(&mut rs, "SELECT SUM(val) FROM blobs"), 8000);
        let mut idx_total = 0i64;
        for g in 0..20 {
            let g_cnt = query_i64(
                &mut rs,
                &format!("SELECT COUNT(*) FROM blobs WHERE grp = {g}"),
            );
            assert_eq!(g_cnt, 40, "idx_grp mismatch for grp={g} in backup {idx}");
            idx_total += g_cnt;
        }
        assert_eq!(idx_total, 800);
    }
}

#[test]
fn hot_backup_concurrent_checkpoint_and_wal_recycle_with_and_without_archive() {
    for with_archive in [false, true] {
        let tmp = TempDirGuard::new(if with_archive { "cp_arch" } else { "cp_noarch" });
        let data_dir = tmp.path().join("data");
        let arch_dir = tmp.path().join("archive");
        let cfg = PersistentStoreConfig {
            checkpoint_wal_bytes: 32 * 1024,
            wal_archive_dir: with_archive.then(|| arch_dir.clone()),
            ..PersistentStoreConfig::default()
        };
        let sc = open_shared_persistent(&data_dir, cfg);
        let mut init = new_shared_session(&sc, "app", None, "admin");
        exec_ok(
            &mut init,
            "CREATE TABLE log (id INT PRIMARY KEY, payload VARCHAR(200) NOT NULL)",
        );
        let payload = "p".repeat(160);
        let start_checkpoints = sc.wal_metrics().expect("wal metrics").checkpoints;

        let stop = Arc::new(AtomicBool::new(false));
        let sc_w = sc.clone();
        let stop_w = Arc::clone(&stop);
        let writer = thread::spawn(move || {
            let mut s = new_shared_session(&sc_w, "app", None, "admin");
            let mut id = 1i64;
            while !stop_w.load(Ordering::Acquire) {
                exec_ok(
                    &mut s,
                    &format!("INSERT INTO log VALUES ({id}, '{payload}')"),
                );
                if id % 15 == 0 {
                    sc_w.checkpoint().expect("concurrent checkpoint");
                }
                id += 1;
            }
            id - 1
        });

        thread::sleep(Duration::from_millis(30));
        let mut bkps = Vec::new();
        for idx in 0..3 {
            let bkp = tmp.path().join(format!("bkp_{idx}"));
            hot_backup_shared_catalog(&sc, None, &bkp, None, None).expect("hot backup during cp");
            bkps.push(bkp);
            thread::sleep(Duration::from_millis(15));
        }
        stop.store(true, Ordering::Release);
        let total_inserted = writer.join().expect("writer panicked");
        assert!(total_inserted > 0);
        let end_checkpoints = sc.wal_metrics().expect("wal metrics").checkpoints;
        assert!(
            end_checkpoints >= start_checkpoints + 2,
            "expected >= 2 checkpoints (with_archive={with_archive}), before={start_checkpoints} after={end_checkpoints}"
        );

        for (idx, bkp) in bkps.iter().enumerate() {
            verify_backup(bkp).expect("verify backup under checkpoints");
            let rst = tmp.path().join(format!("rst_{idx}"));
            restore_backup(bkp, &rst).expect("restore backup under checkpoints");
            let mut rs = Session::open(&rst).expect("open restored db");
            exec_ok(&mut rs, "USE app");
            let cnt = query_i64(&mut rs, "SELECT COUNT(*) FROM log");
            let max_id = query_i64(&mut rs, "SELECT MAX(id) FROM log");
            assert_eq!(cnt, max_id, "contiguous rows expected");
        }

        if with_archive {
            sc.checkpoint().expect("final checkpoint");
            let report = verify_wal_archive_dir(&arch_dir).expect("verify wal archive");
            assert!(
                report.verified,
                "archive errors: {:?}",
                report.continuity_errors
            );
        }
    }
}

#[test]
fn hot_backup_pitr_chaining_mid_generation() {
    let tmp = TempDirGuard::new("pitr_chain");
    let data_dir = tmp.path().join("data");
    let arch_dir = tmp.path().join("archive");
    let bkp_dir = tmp.path().join("hot_bkp");

    let sc = open_shared_persistent(
        &data_dir,
        PersistentStoreConfig {
            wal_archive_dir: Some(arch_dir.clone()),
            ..PersistentStoreConfig::default()
        },
    );
    let mut s = new_shared_session(&sc, "app", None, "admin");
    exec_ok(
        &mut s,
        "CREATE TABLE events (id INT PRIMARY KEY, tag VARCHAR(64) NOT NULL, INDEX idx_tag (tag))",
    );
    for id in 1..=10 {
        exec_ok(
            &mut s,
            &format!("INSERT INTO events VALUES ({id}, 'pre-cp-{id}')"),
        );
    }
    sc.checkpoint().expect("checkpoint after 10 rows");

    // Insert rows 11..=15 WITHOUT checkpointing (active mid-generation WAL!).
    for id in 11..=15 {
        exec_ok(
            &mut s,
            &format!("INSERT INTO events VALUES ({id}, 'mid-gen-{id}')"),
        );
    }
    let rpt =
        hot_backup_shared_catalog(&sc, None, &bkp_dir, None, None).expect("mid-gen hot backup");
    let bkp_lsn = rpt.manifest.backup_lsn.expect("backup_lsn");
    let bkp_gen = rpt.manifest.wal_generation.expect("wal_generation");
    let bkp_ts = rpt.manifest.backup_ts_us.expect("backup_ts_us");
    assert_eq!(rpt.manifest.total_rows, 15);

    // Do NOT sleep before the first post-backup commit: strict monotonicity must guarantee
    // `post_commit_ts[0] > bkp_ts` even within the same wall-clock microsecond!
    let pre_post_wal_bytes = fs::read(data_dir.join(WAL_FILE_NAME)).expect("read pre-post wal");
    let pre_post_wal_len = inspect_wal_bytes(&pre_post_wal_bytes)
        .expect("inspect pre-post wal")
        .valid_bytes;
    // Insert rows 16..=20 in the SAME active generation (exercises force_fpi_barrier + PageDelta!).
    let mut post_commit_lsns = Vec::new();
    let mut post_commit_ts = Vec::new();
    for id in 16..=20 {
        exec_ok(
            &mut s,
            &format!("INSERT INTO events VALUES ({id}, 'post-bkp-{id}')"),
        );
        let lsn = sc.wal_metrics().expect("wal").synced_lsn;
        post_commit_lsns.push(lsn);
        let wal_bytes = fs::read(data_dir.join(WAL_FILE_NAME)).expect("read live wal");
        let summary = inspect_wal_bytes(&wal_bytes).expect("inspect live wal");
        post_commit_ts.push(summary.last_commit_ts_us.expect("commit ts"));
        thread::sleep(Duration::from_millis(2));
    }
    assert!(
        post_commit_ts[0] > bkp_ts,
        "strict monotonicity violated: post-backup commit ts {} <= backup_ts_us {bkp_ts}",
        post_commit_ts[0]
    );
    // Verify the first post-backup commit emitted FpiPage (NOT PageDelta) for Page 0 and every
    // modified page.
    let live_wal_after = fs::read(data_dir.join(WAL_FILE_NAME)).expect("read live wal after");
    let hdr = WalHeader::decode_and_verify(&live_wal_after[..WAL_HEADER_SIZE]).expect("wal hdr");
    assert_eq!(hdr.wal_generation, bkp_gen);
    let post_valid_len = inspect_wal_bytes(&live_wal_after)
        .expect("inspect live wal after")
        .valid_bytes;
    let post_frames = parse_wal_frame_headers(&live_wal_after[pre_post_wal_len..post_valid_len]);
    let first_tx_id = post_frames[0].1;
    let first_tx_frames: Vec<_> = post_frames
        .iter()
        .filter(|&&(_, tx, _, _)| tx == first_tx_id)
        .copied()
        .collect();
    assert!(
        first_tx_frames
            .iter()
            .any(|&(kind, _, page_id, _)| kind == WalFrameKind::FpiPage && page_id == 0),
        "expected FpiPage for Page 0 right after force_fpi_barrier: {first_tx_frames:?}"
    );
    assert!(
        !first_tx_frames
            .iter()
            .any(|&(kind, _, _, _)| kind == WalFrameKind::PageDelta),
        "first post-backup tx must not emit PageDelta: {first_tx_frames:?}"
    );
    assert!(
        first_tx_frames
            .iter()
            .any(|&(kind, _, page_id, _)| kind == WalFrameKind::FpiPage && page_id != 0),
        "expected FpiPage for modified data/index pages right after force_fpi_barrier: {first_tx_frames:?}"
    );
    sc.checkpoint().expect("checkpoint archives bkp_gen");

    let arch_segs = list_archived_segments(&arch_dir).expect("list archive");
    assert!(
        arch_segs.iter().any(|seg| seg.wal_generation == bkp_gen),
        "expected archived segment for generation {bkp_gen}"
    );

    // Insert rows 21..=25 into bkp_gen + 1 WITHOUT checkpointing (live WAL tail!).
    for id in 21..=25 {
        exec_ok(
            &mut s,
            &format!("INSERT INTO events VALUES ({id}, 'live-tail-{id}')"),
        );
    }
    let live_snap = archive_live_wal_snapshot(&data_dir, &arch_dir).expect("snapshot live wal");
    let live_snap_path = arch_dir.join(&live_snap.file_name);

    // Helper to restore and check exact row count.
    let check_pitr = |label: &str, opts: PitrRestoreOptions, expected_rows: i64| {
        let rst = tmp.path().join(format!("rst_{label}"));
        let pr = restore_backup_pitr(&bkp_dir, &arch_dir, &rst, &opts)
            .unwrap_or_else(|e| panic!("PITR `{label}` failed: {e}"));
        assert!(pr.verified, "PITR `{label}` not verified");
        let mut rs = Session::open(&rst).expect("open pitr db");
        exec_ok(&mut rs, "USE app");
        assert_eq!(
            query_i64(&mut rs, "SELECT COUNT(*) FROM events"),
            expected_rows,
            "PITR `{label}` row count mismatch"
        );
    };

    check_pitr("latest_arch", PitrRestoreOptions::latest(), 20);
    check_pitr(
        "latest_with_live",
        PitrRestoreOptions::latest().with_live_wal(&live_snap_path),
        25,
    );
    // post_commit_lsns[1] is row 17.
    check_pitr(
        "lsn_17_inc",
        PitrRestoreOptions::to_lsn(post_commit_lsns[1], true),
        17,
    );
    check_pitr(
        "lsn_17_exc",
        PitrRestoreOptions::to_lsn(post_commit_lsns[1], false),
        16,
    );
    check_pitr("lsn_bkp_inc", PitrRestoreOptions::to_lsn(bkp_lsn, true), 15);
    check_pitr(
        "time_bkp_inc",
        PitrRestoreOptions::to_time_us(bkp_ts, true),
        15,
    );
    check_pitr(
        "time_18_inc",
        PitrRestoreOptions::to_time_us(post_commit_ts[2], true),
        18,
    );
}

#[test]
fn hot_backup_concurrent_auth_ddl_stress() {
    let tmp = TempDirGuard::new("auth_stress");
    let data_dir = tmp.path().join("data");
    let cfg = ServerConfig::new(0, "admin", "s3cr3t!", "app").with_data_dir(&data_dir);
    let server = LoopbackServer::bind(cfg).expect("bind server");
    let mut s = new_shared_session(server.catalog(), "app", Some(server.accounts()), "admin");
    exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
    exec_ok(&mut s, "INSERT INTO t VALUES (1)");
    exec_ok(
        &mut s,
        "CREATE USER 'reporter'@'127.0.0.1' IDENTIFIED BY 'rep-pw-999'",
    );
    exec_ok(&mut s, "GRANT SELECT ON app.t TO 'reporter'@'127.0.0.1'");

    let stop = Arc::new(AtomicBool::new(false));
    let sc_a = server.catalog().clone();
    let acct_a = server.accounts().clone();
    let stop_a = Arc::clone(&stop);
    let auth_thread = thread::spawn(move || {
        let mut sa = new_shared_session(&sc_a, "app", Some(&acct_a), "admin");
        let mut i = 0u64;
        while !stop_a.load(Ordering::Acquire) {
            let u = format!("u_{i}");
            exec_ok(
                &mut sa,
                &format!("CREATE USER '{u}'@'127.0.0.1' IDENTIFIED BY 'pw-{i}-pass'"),
            );
            exec_ok(
                &mut sa,
                &format!("GRANT SELECT ON app.t TO '{u}'@'127.0.0.1'"),
            );
            exec_ok(
                &mut sa,
                &format!("REVOKE SELECT ON app.t FROM '{u}'@'127.0.0.1'"),
            );
            exec_ok(&mut sa, &format!("DROP USER '{u}'@'127.0.0.1'"));
            i += 1;
        }
        i
    });

    thread::sleep(Duration::from_millis(20));
    let mut bkps = Vec::new();
    for idx in 0..3 {
        let bkp = tmp.path().join(format!("bkp_{idx}"));
        let rpt = server.hot_backup(&bkp).expect("hot backup under auth DDL");
        assert!(rpt.manifest.file_sha256.contains_key("rustsql.auth"));
        bkps.push(bkp);
        thread::sleep(Duration::from_millis(10));
    }
    stop.store(true, Ordering::Release);
    let auth_ops = auth_thread.join().expect("auth thread panicked");
    assert!(auth_ops > 0);

    for (idx, bkp) in bkps.iter().enumerate() {
        verify_backup(bkp).expect("verify auth backup");
        let rst = tmp.path().join(format!("rst_{idx}"));
        restore_backup(bkp, &rst).expect("restore auth backup");
        let restored_accts =
            AccountStore::open_existing(rst.join("rustsql.auth")).expect("open restored auth");
        assert!(restored_accts.has_super_or_admin("admin", DEFAULT_ACCOUNT_HOST));
        assert!(
            restored_accts.has_privilege(
                "reporter",
                DEFAULT_ACCOUNT_HOST,
                Some("app"),
                Some("t"),
                Privilege::SELECT
            ),
            "pre-existing non-admin user grants missing in backup {idx}"
        );
    }
}

#[test]
fn hot_backup_spool_failure_isolation() {
    let tmp = TempDirGuard::new("spool_iso");
    let data_dir = tmp.path().join("data");
    let sc = open_shared_persistent(&data_dir, PersistentStoreConfig::default());
    let mut s = new_shared_session(&sc, "app", None, "admin");
    exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
    for id in 1..=5 {
        exec_ok(&mut s, &format!("INSERT INTO t VALUES ({id})"));
    }

    // Regular file as spool_dir causes every segment spool write to fail deterministically
    // on both Unix and Windows.
    let bad_spool = tmp.path().join("not_a_dir");
    fs::write(&bad_spool, b"blocking-file").expect("create blocking file");

    let wal = sc.wal().expect("wal coordinator");
    let (guard, _start_gen) = wal
        .register_backup_tap(bad_spool.clone())
        .expect("register tap");

    // Live checkpoint MUST succeed and MUST NOT halt the store!
    sc.checkpoint()
        .expect("checkpoint must ignore backup spool error");
    assert!(!sc.is_halted(), "spool failure must never halt live server");

    // Subsequent live writes continue cleanly.
    for id in 6..=10 {
        exec_ok(&mut s, &format!("INSERT INTO t VALUES ({id})"));
    }
    assert_eq!(query_i64(&mut s, "SELECT COUNT(*) FROM t"), 10);

    // Backup tap MUST fail closed when finalizing!
    let err = wal
        .capture_active_wal_and_unregister(guard, &bad_spool)
        .expect_err("failed spool tap must fail closed");
    assert!(
        err.to_string().contains("spool failed"),
        "unexpected error: {err}"
    );
    assert_eq!(wal.active_backup_tap_count(), 0);
}

#[test]
fn hot_backup_validation_privileges_cancel_digest_and_edge_cases() {
    let tmp = TempDirGuard::new("validation");
    let data_dir = tmp.path().join("data");
    let arch_dir = tmp.path().join("archive");
    let bkp_base = tmp.path().join("backups");
    fs::create_dir_all(&bkp_base).expect("create backup base");

    let cfg = ServerConfig::new(0, "admin", "s3cr3t!", "app")
        .with_data_dir(&data_dir)
        .with_wal_archive_dir(&arch_dir)
        .with_backup_dir(&bkp_base);
    let server = LoopbackServer::bind(cfg).expect("bind server");

    let mut admin_s = new_shared_session(server.catalog(), "app", Some(server.accounts()), "admin")
        .with_backup_dir(bkp_base.clone());
    exec_ok(&mut admin_s, "CREATE TABLE backup (id INT PRIMARY KEY)");
    exec_ok(&mut admin_s, "INSERT INTO backup VALUES (42)");
    exec_ok(
        &mut admin_s,
        "CREATE USER 'reader'@'127.0.0.1' IDENTIFIED BY 'reader-pw'",
    );
    exec_ok(
        &mut admin_s,
        "GRANT SELECT ON app.backup TO 'reader'@'127.0.0.1'",
    );
    exec_ok(
        &mut admin_s,
        "CREATE USER 'grant_admin'@'127.0.0.1' IDENTIFIED BY 'grant-admin-pw'",
    );
    exec_ok(
        &mut admin_s,
        "GRANT ALL PRIVILEGES ON *.* TO 'grant_admin'@'127.0.0.1' WITH GRANT OPTION",
    );
    assert!(!server.accounts().has_super("admin", DEFAULT_ACCOUNT_HOST));
    assert!(
        !server
            .accounts()
            .has_super("grant_admin", DEFAULT_ACCOUNT_HOST)
    );
    assert!(
        server
            .accounts()
            .has_super_or_admin("grant_admin", DEFAULT_ACCOUNT_HOST)
    );
    assert!(
        !server
            .accounts()
            .has_super_or_admin("reader", DEFAULT_ACCOUNT_HOST)
    );
    assert_eq!(
        server.accounts().check_privilege(
            "reader",
            DEFAULT_ACCOUNT_HOST,
            Some("app"),
            Some("backup"),
            Privilege::SELECT,
            "SELECT"
        ),
        Ok(())
    );

    // 1. Strict SUPER gate (1227 / 42000): bootstrap admin without SUPER, GRANT ALL WITH GRANT
    // OPTION without SUPER, and reader all get identical 1227 for existing & non-existing paths.
    let existing_target = bkp_base.join("existing_dir");
    fs::create_dir_all(&existing_target).expect("create existing_dir");
    let mut reader_s =
        new_shared_session(server.catalog(), "app", Some(server.accounts()), "reader")
            .with_backup_dir(bkp_base.clone());
    let mut grant_admin_s = new_shared_session(
        server.catalog(),
        "app",
        Some(server.accounts()),
        "grant_admin",
    )
    .with_backup_dir(bkp_base.clone());
    for target in ["denied", "existing_dir"] {
        let sql = format!("BACKUP DATABASE TO '{target}'");
        let e_reader = reader_s.execute_one(&sql).expect_err("reader denied");
        let e_ga = grant_admin_s
            .execute_one(&sql)
            .expect_err("GRANT ALL WITH GRANT OPTION without SUPER must be denied");
        let e_admin = admin_s
            .execute_one(&sql)
            .expect_err("bootstrap admin without SUPER must be denied");
        assert_eq!(e_reader.errno, 1227);
        assert_eq!(e_reader.sqlstate, "42000");
        assert_eq!(e_ga.errno, 1227);
        assert_eq!(e_ga.sqlstate, "42000");
        assert_eq!(e_admin.errno, 1227);
        assert_eq!(e_admin.sqlstate, "42000");
        assert_eq!(e_reader.message, e_ga.message);
    }
    for sql in [
        "GRANT SUPER ON *.* TO 'grant_admin'@'127.0.0.1'",
        "GRANT SUPER ON *.* TO 'reader'@'127.0.0.1'",
        "ALTER USER 'admin'@'127.0.0.1' IDENTIFIED BY 'changed'",
        "DROP USER 'admin'@'127.0.0.1'",
    ] {
        assert_eq!(
            grant_admin_s.execute_one(sql).unwrap_err().errno,
            1227,
            "{sql}"
        );
    }
    exec_ok(&mut admin_s, "GRANT SUPER ON *.* TO 'admin'@'127.0.0.1'");
    {
        let _busy = server.catalog().hot_backup_lock().lock().unwrap();
        admin_s.config_mut().max_execution_time_ms = Some(1);
        let err = admin_s
            .execute_one("BACKUP DATABASE TO 'timeout'")
            .unwrap_err();
        assert_eq!(err.errno, 1317);
        assert!(!bkp_base.join("timeout").exists());
        admin_s.config_mut().max_execution_time_ms = None;
    }
    assert!(server.accounts().has_super("admin", DEFAULT_ACCOUNT_HOST));
    exec_ok(
        &mut admin_s,
        "GRANT SUPER ON *.* TO 'grant_admin'@'127.0.0.1'",
    );
    exec_ok(
        &mut admin_s,
        "REVOKE SUPER ON *.* FROM 'grant_admin'@'127.0.0.1'",
    );
    let e_revoked = grant_admin_s
        .execute_one("BACKUP DATABASE TO 'after_revoke'")
        .expect_err("REVOKE SUPER must immediately deny BACKUP DATABASE");
    assert_eq!(e_revoked.errno, 1227);
    assert_eq!(e_revoked.sqlstate, "42000");

    // 2. Inside active explicit transaction (1314 / HY000).
    exec_ok(&mut admin_s, "BEGIN");
    let err = admin_s
        .execute_one("BACKUP DATABASE TO 'in_tx'")
        .expect_err("BACKUP inside tx must fail");
    assert_eq!(err.errno, 1314);
    assert_eq!(err.sqlstate, "HY000");
    exec_ok(&mut admin_s, "ROLLBACK");

    // 3. Owned (non-shared) session (1235 / HY000).
    let mut owned_s = Session::new();
    let err = owned_s
        .execute_one("BACKUP DATABASE TO 'owned_err'")
        .expect_err("owned session BACKUP must fail");
    assert_eq!(err.errno, 1235);
    assert_eq!(err.sqlstate, "HY000");

    // 4. Shared in-memory catalog (1235 / HY000).
    let mem_sc = SharedCatalog::new();
    let err = hot_backup_shared_catalog(&mem_sc, None, bkp_base.join("mem_err"), None, None)
        .expect_err("in-memory shared catalog must fail");
    assert_eq!(err.errno, 1235);
    assert_eq!(err.sqlstate, "HY000");

    // 5. Overlap with data_dir and wal_archive_dir.
    assert!(
        hot_backup_shared_catalog(server.catalog(), None, &data_dir, None, None).is_err(),
        "overlap with data_dir"
    );
    assert!(
        hot_backup_shared_catalog(server.catalog(), None, data_dir.join("nested"), None, None)
            .is_err(),
        "nested inside data_dir"
    );
    assert!(
        hot_backup_shared_catalog(server.catalog(), None, &arch_dir, None, None).is_err(),
        "overlap with wal_archive_dir"
    );

    // 6. Non-empty target directory.
    let non_empty = bkp_base.join("non_empty");
    fs::create_dir_all(&non_empty).expect("create non_empty");
    fs::write(non_empty.join("keep.txt"), b"keep").expect("write sentinel");
    assert!(
        hot_backup_shared_catalog(server.catalog(), None, &non_empty, None, None).is_err(),
        "non-empty target must fail"
    );
    assert_eq!(fs::read(non_empty.join("keep.txt")).unwrap(), b"keep");

    // 7. Empty and NUL paths.
    assert!(hot_backup_shared_catalog(server.catalog(), None, "", None, None).is_err());
    assert!(hot_backup_shared_catalog(server.catalog(), None, "bad\0path", None, None).is_err());

    // 8. --backup-dir containment & traversal rejection.
    let outside = tmp.path().join("outside");
    assert!(
        admin_s
            .execute_one("BACKUP DATABASE TO '../outside'")
            .is_err()
    );
    assert!(
        admin_s
            .execute_one("BACKUP DATABASE TO 'sub/../snap_t'")
            .is_err()
    );
    let abs_out_sql = format!(
        "BACKUP DATABASE TO '{}'",
        outside.display().to_string().replace('\\', "\\\\")
    );
    assert!(admin_s.execute_one(&abs_out_sql).is_err());
    assert!(!outside.exists());

    // Relative name inside backup_base_dir succeeds!
    admin_s
        .execute_one("BACKUP DATABASE TO 'snap_rel'")
        .expect("relative inside backup_base_dir");
    verify_backup(bkp_base.join("snap_rel")).expect("verify relative backup");

    // 9. Cancellation via cancel flag.
    let cancel = AtomicBool::new(true);
    let cancel_dst = bkp_base.join("cancelled");
    let err = hot_backup_shared_catalog(
        server.catalog(),
        Some(server.accounts()),
        &cancel_dst,
        Some(&bkp_base),
        Some(&cancel),
    )
    .expect_err("cancelled backup must fail");
    assert_eq!(err.errno, 1317);
    assert_eq!(err.sqlstate, "70100");
    assert!(!cancel_dst.exists());

    // 10. Pre-existing empty target dir & idle DB (0 commits since checkpoint).
    server.catalog().checkpoint().expect("idle checkpoint");
    let empty_dst = bkp_base.join("pre_existing_empty");
    fs::create_dir_all(&empty_dst).expect("create empty dst");
    let idle_rpt = hot_backup_shared_catalog(
        server.catalog(),
        Some(server.accounts()),
        &empty_dst,
        None,
        None,
    )
    .expect("idle hot backup into empty dir");
    assert_eq!(idle_rpt.replayed_txs, 0);
    verify_backup(&empty_dst).expect("verify idle backup");
    let rst_idle = tmp.path().join("rst_idle");
    restore_backup(&empty_dst, &rst_idle).expect("restore idle backup");

    // 11. Pending drop roots right before hot backup must run ONLY in Phase 6's in-memory
    // overlay and leave drop_bkp/rustsql.wal at exactly 32 bytes.
    exec_ok(&mut admin_s, "CREATE TABLE drop_me (id INT PRIMARY KEY)");
    exec_ok(&mut admin_s, "INSERT INTO drop_me VALUES (1)");
    {
        // As every statement that changes the schema.
        let _schema = server.catalog().schema_lock().write();
        let mut cat = server.catalog().lock();
        let key = cat
            .table_names()
            .find(|k| k.ends_with("drop_me"))
            .expect("drop_me key")
            .to_owned();
        let store = cat.persistent_store_mut().expect("persistent store");
        let mut overlay = store.begin_overlay().expect("begin overlay");
        store
            .drop_table_in_tx(&mut overlay, &key)
            .expect("drop_table_in_tx");
        store.commit_overlay_owned(overlay).expect("commit drop");
    }
    assert!(
        server.catalog().has_pending_drops(),
        "expected non-empty pending_drop_roots before hot backup"
    );
    let drop_bkp = bkp_base.join("after_drop");
    hot_backup_shared_catalog(
        server.catalog(),
        Some(server.accounts()),
        &drop_bkp,
        None,
        None,
    )
    .expect("hot backup after drop");
    assert_eq!(
        fs::metadata(drop_bkp.join(WAL_FILE_NAME))
            .expect("stat drop_bkp wal")
            .len(),
        WAL_HEADER_SIZE as u64,
        "backup rustsql.wal must stay strictly 32 bytes even with pending_drop_roots"
    );
    verify_backup(&drop_bkp).expect("verify after_drop backup");

    // 12. Observability classification & digest redaction (incl. NO_BACKSLASH_ESCAPES).
    assert_eq!(
        classify_sql_statement("BACKUP DATABASE TO '/secret/backup/dir'"),
        StatementKind::Admin
    );
    let (_hash, digest_text) = normalize_sql_digest("BACKUP DATABASE TO '/secret/backup/dir'");
    assert!(
        !digest_text.contains("/secret/backup/dir"),
        "path literal leaked in digest: {digest_text}"
    );
    assert!(
        digest_text.contains('?'),
        "expected '?' placeholder in digest: {digest_text}"
    );
    let (_h2, escaped_digest) = normalize_sql_digest("BACKUP DATABASE TO '/secret/it\\'s/dir'");
    assert!(!escaped_digest.contains("secret"), "{escaped_digest}");
    let (_h3, nbe_digest) =
        normalize_sql_digest_with_mode("BACKUP DATABASE TO 'C:\\secret\\bkp'", true);
    assert!(!nbe_digest.contains("secret"), "{nbe_digest}");
    assert!(nbe_digest.contains('?'), "{nbe_digest}");

    // 13. Parser rejections & contextual keyword `backup` as table/column/alias.
    let pcfg = SessionConfig::default();
    for bad_sql in [
        "BACKUP",
        "BACKUP DATABASE",
        "BACKUP DATABASE TO",
        "BACKUP DATABASE TO 123",
        "BACKUP DATABASE TO ?",
        "BACKUP DATABASE TO 'ok' EXTRA",
    ] {
        assert!(
            parse_statement(bad_sql, &pcfg).is_err(),
            "expected parser error for `{bad_sql}`"
        );
    }
    let ctx_rows = query_rows(&mut admin_s, "SELECT id AS backup FROM backup backup");
    assert_eq!(ctx_rows, vec![vec![Value::Int(42)]]);
    assert_no_staging_dirs(&bkp_base);
}

fn parse_wal_frame_headers(bytes: &[u8]) -> Vec<(WalFrameKind, u64, u32, u64)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 36 <= bytes.len() {
        let magic = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
        if magic != rustsql::storage::wal::WAL_FRAME_MAGIC {
            break;
        }
        let lsn = u64::from_le_bytes(bytes[pos + 4..pos + 12].try_into().unwrap());
        let tx_id = u64::from_le_bytes(bytes[pos + 12..pos + 20].try_into().unwrap());
        let kind = WalFrameKind::from_u8(bytes[pos + 20]).expect("valid frame kind");
        let page_id = u32::from_le_bytes(bytes[pos + 24..pos + 28].try_into().unwrap());
        let payload_len =
            u32::from_le_bytes(bytes[pos + 28..pos + 32].try_into().unwrap()) as usize;
        out.push((kind, tx_id, page_id, lsn));
        pos += 32 + payload_len + 4;
    }
    out
}

#[test]
fn hot_backup_malformed_paths_startup_validation_archive_json_and_auth_modes() {
    let tmp = TempDirGuard::new("audit_paths");
    let data_dir = tmp.path().join("data");
    let arch_dir = tmp.path().join("arch");
    let bkp_base = tmp.path().join("backups");
    fs::create_dir_all(&bkp_base).expect("create bkp_base");

    // 1. Startup validation for ServerConfig::with_backup_dir.
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "admin", "s3cr3t!", "app").with_backup_dir(&bkp_base)
        )
        .is_err(),
        "--backup-dir without --data-dir must fail"
    );
    let regular_file = tmp.path().join("a_file");
    fs::write(&regular_file, b"not-a-dir").expect("write file");
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "admin", "s3cr3t!", "app")
                .with_data_dir(&data_dir)
                .with_backup_dir(&regular_file)
        )
        .is_err(),
        "regular file --backup-dir must fail"
    );
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "admin", "s3cr3t!", "app")
                .with_data_dir(&data_dir)
                .with_backup_dir("   ")
        )
        .is_err(),
        "whitespace --backup-dir must fail"
    );
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "admin", "s3cr3t!", "app")
                .with_data_dir(&data_dir)
                .with_backup_dir(&data_dir)
        )
        .is_err(),
        "overlapping --data-dir --backup-dir must fail"
    );

    let mut invalid = ServerConfig::new(0, "admin", "s3cr3t!", "app")
        .with_data_dir(&data_dir)
        .with_backup_dir(arch_dir.join("sub"));
    invalid.wal_archive_dir = Some(arch_dir.clone());
    assert!(LoopbackServer::bind(invalid).is_err());
    assert!(!data_dir.exists());
    assert!(!arch_dir.exists());

    // Seed data dir with persisted rustsql.archive.json.
    {
        let sc = open_shared_persistent(
            &data_dir,
            PersistentStoreConfig {
                wal_archive_dir: Some(arch_dir.clone()),
                ..PersistentStoreConfig::default()
            },
        );
        let mut s = new_shared_session(&sc, "app", None, "admin");
        exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO t VALUES (7)");
    }

    // Reopen server WITHOUT explicit with_wal_archive_dir: rustsql.archive.json overlap MUST fail!
    assert!(
        LoopbackServer::bind(
            ServerConfig::new(0, "admin", "s3cr3t!", "app")
                .with_data_dir(&data_dir)
                .with_backup_dir(arch_dir.join("sub"))
        )
        .is_err(),
        "--backup-dir overlapping persisted rustsql.archive.json must fail at startup"
    );

    let server = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "s3cr3t!", "app")
            .with_data_dir(&data_dir)
            .with_backup_dir(&bkp_base),
    )
    .expect("bind server");
    assert!(
        hot_backup_shared_catalog(
            server.catalog(),
            Some(server.accounts()),
            arch_dir.join("nested_bkp"),
            None,
            None,
        )
        .is_err(),
        "backup overlapping persisted rustsql.archive.json must fail"
    );

    // 2. Malformed path validation & output_dir == backup_base_dir.
    for bad in [
        ".", "   ", "snap ", "snap.", "CON", "nul.txt", "COM1", "lpt9.bak", "snap:ads", "C:rel",
    ] {
        assert!(
            hot_backup_shared_catalog(
                server.catalog(),
                Some(server.accounts()),
                bad,
                Some(&bkp_base),
                None,
            )
            .is_err(),
            "expected rejection for malformed path `{bad}`"
        );
    }
    assert!(
        hot_backup_shared_catalog(
            server.catalog(),
            Some(server.accounts()),
            &bkp_base,
            Some(&bkp_base),
            None,
        )
        .is_err(),
        "output_dir == backup_base_dir must fail"
    );
    assert!(
        hot_backup_shared_catalog(
            server.catalog(),
            Some(server.accounts()),
            &regular_file,
            None,
            None,
        )
        .is_err(),
        "regular file target must fail"
    );
    #[cfg(windows)]
    {
        assert!(
            hot_backup_shared_catalog(
                server.catalog(),
                Some(server.accounts()),
                "\\rooted_rel",
                Some(&bkp_base),
                None,
            )
            .is_err(),
            "root-relative path must fail when --backup-dir is set"
        );
    }

    // 3. Symlink target, dangling symlink, and intermediate symlink escape tests.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let outside = tmp.path().join("outside_sym");
        fs::create_dir_all(&outside).expect("create outside");
        let link_target = bkp_base.join("link_target");
        symlink(&outside, &link_target).expect("symlink target");
        assert!(
            hot_backup_shared_catalog(
                server.catalog(),
                Some(server.accounts()),
                &link_target,
                Some(&bkp_base),
                None,
            )
            .is_err(),
            "symlink target must fail"
        );
        let dangling = bkp_base.join("dangling_link");
        symlink(tmp.path().join("does_not_exist"), &dangling).expect("dangling symlink");
        assert!(
            hot_backup_shared_catalog(
                server.catalog(),
                Some(server.accounts()),
                &dangling,
                Some(&bkp_base),
                None,
            )
            .is_err(),
            "dangling symlink target must fail"
        );
        let inter_link = bkp_base.join("inter_link");
        symlink(&outside, &inter_link).expect("intermediate symlink");
        assert!(
            hot_backup_shared_catalog(
                server.catalog(),
                Some(server.accounts()),
                inter_link.join("snap"),
                Some(&bkp_base),
                None,
            )
            .is_err(),
            "intermediate symlink escape must fail"
        );

        // 4. Restrictive Unix permissions (0o700 dir, 0o600 files).
        let perm_bkp = bkp_base.join("perm_check");
        hot_backup_shared_catalog(
            server.catalog(),
            Some(server.accounts()),
            &perm_bkp,
            Some(&bkp_base),
            None,
        )
        .expect("perm backup");
        assert_eq!(
            fs::metadata(&perm_bkp).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for fname in [
            "rustsql.db",
            "rustsql.wal",
            "rustsql.auth",
            "backup-manifest.json",
        ] {
            assert_eq!(
                fs::metadata(perm_bkp.join(fname))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600,
                "expected 0o600 on {fname}"
            );
        }
    }

    // 5. Auth modes: Some(in_memory) with rustsql.auth on disk fails closed;
    // accounts=None copies rustsql.auth when present and omits it when absent.
    let in_mem_accts = AccountStore::new_in_memory("admin", "pw").expect("in-memory accts");
    let mem_fail_err = hot_backup_shared_catalog(
        server.catalog(),
        Some(&in_mem_accts),
        bkp_base.join("mem_auth_fail"),
        Some(&bkp_base),
        None,
    )
    .expect_err("non-persistent AccountStore must fail closed when rustsql.auth exists");
    assert!(
        mem_fail_err.message.contains("non-persistent AccountStore"),
        "{}",
        mem_fail_err.message
    );

    let none_with_auth = bkp_base.join("none_with_auth");
    let rpt_with_auth = hot_backup_shared_catalog(
        server.catalog(),
        None,
        &none_with_auth,
        Some(&bkp_base),
        None,
    )
    .expect("accounts=None with rustsql.auth");
    assert!(
        rpt_with_auth
            .manifest
            .file_sha256
            .contains_key("rustsql.auth")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(none_with_auth.join("rustsql.auth"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    let no_auth_data = tmp.path().join("no_auth_data");
    let no_auth_sc = open_shared_persistent(&no_auth_data, PersistentStoreConfig::default());
    let mut na_s = new_shared_session(&no_auth_sc, "app", None, "admin");
    exec_ok(&mut na_s, "CREATE TABLE x (id INT PRIMARY KEY)");
    let none_no_auth = bkp_base.join("none_no_auth");
    let rpt_no_auth =
        hot_backup_shared_catalog(&no_auth_sc, None, &none_no_auth, Some(&bkp_base), None)
            .expect("accounts=None without rustsql.auth");
    assert!(
        !rpt_no_auth
            .manifest
            .file_sha256
            .contains_key("rustsql.auth")
    );
}

#[test]
fn hot_backup_in_flight_cancel_cleans_staging_and_leaves_no_output() {
    let tmp = TempDirGuard::new("inflight_cancel");
    let data_dir = tmp.path().join("data");
    let bkp_dir = tmp.path().join("cancelled_inflight");
    let sc = open_shared_persistent(&data_dir, PersistentStoreConfig::default());
    let mut s = new_shared_session(&sc, "app", None, "admin");
    exec_ok(
        &mut s,
        "CREATE TABLE big (id INT PRIMARY KEY, pad VARCHAR(200) NOT NULL)",
    );
    let pad = "z".repeat(190);
    for batch in 0..20 {
        let mut vals = Vec::new();
        for j in 1..=10 {
            vals.push(format!("({}, '{pad}')", batch * 10 + j));
        }
        exec_ok(
            &mut s,
            &format!("INSERT INTO big VALUES {}", vals.join(",")),
        );
    }

    // Hold L_backup so the backup blocks in Phase 0 lock acquisition, then trip cancel mid-wait!
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_t = Arc::clone(&cancel);
    let sc_t = sc.clone();
    let bkp_t = bkp_dir.clone();
    let err = {
        let held = sc.hot_backup_lock().lock().unwrap();
        let h = thread::spawn(move || {
            hot_backup_shared_catalog(&sc_t, None, &bkp_t, None, Some(&cancel_t))
        });
        thread::sleep(Duration::from_millis(30));
        cancel.store(true, Ordering::Release);
        let res = h.join().expect("backup thread panicked");
        drop(held);
        res.expect_err("in-flight cancelled backup must return error")
    };
    assert_eq!(err.errno, 1317);
    assert_eq!(err.sqlstate, "70100");
    assert!(!bkp_dir.exists());
    assert_no_staging_dirs(tmp.path());
}

struct WireConn {
    stream: TcpStream,
}

impl WireConn {
    fn connect(port: u16, user: &str, password: &str, db: &str) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("read timeout");
        let (_, greeting) = read_packet(&mut stream, 1024 * 1024)
            .expect("io")
            .expect("greeting");
        let mut pos = 1;
        while greeting[pos] != 0 {
            pos += 1;
        }
        pos += 1 + 4;
        let mut scramble = [0u8; 20];
        scramble[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        scramble[8..20].copy_from_slice(&greeting[pos..pos + 12]);

        let caps: u32 = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF
            | CLIENT_CONNECT_WITH_DB;
        let auth_resp = compute_caching_sha2_scramble(password, &scramble);
        let mut hs = Vec::new();
        hs.extend_from_slice(&caps.to_le_bytes());
        hs.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        hs.push(45);
        hs.extend_from_slice(&[0u8; 23]);
        hs.extend_from_slice(user.as_bytes());
        hs.push(0);
        write_lenenc_int(&mut hs, auth_resp.len() as u64);
        hs.extend_from_slice(&auth_resp);
        hs.extend_from_slice(db.as_bytes());
        hs.push(0);
        hs.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        hs.push(0);
        write_packet(&mut stream, 1, &hs).expect("write hs");
        let (_, mut pkt) = read_packet(&mut stream, 1024 * 1024)
            .expect("io")
            .expect("auth reply");
        if pkt[0] == 0x01 && pkt.get(1) == Some(&0x03) {
            pkt = read_packet(&mut stream, 1024 * 1024)
                .expect("io")
                .expect("final auth")
                .1;
        }
        assert_eq!(pkt[0], 0x00, "auth failed: {pkt:?}");
        Self { stream }
    }

    fn query_text(&mut self, sql: &str) -> Result<Vec<Vec<Option<String>>>, (u16, String)> {
        let mut p = vec![COM_QUERY];
        p.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &p).expect("write query");
        self.stream.flush().expect("flush");
        let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024)
            .expect("io")
            .expect("reply");
        if pkt[0] == 0x00 {
            return Ok(Vec::new());
        }
        if pkt[0] == 0xFF {
            let errno = u16::from_le_bytes([pkt[1], pkt[2]]);
            let sqlstate = String::from_utf8_lossy(&pkt[4..9]).into_owned();
            return Err((errno, sqlstate));
        }
        let mut pos = 0;
        let col_count = read_lenenc_int(&pkt, &mut pos).unwrap() as usize;
        for _ in 0..col_count {
            let _ = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        }
        let mut rows = Vec::new();
        loop {
            let (_, rpkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
            if rpkt[0] == 0xFE && rpkt.len() < 9 {
                return Ok(rows);
            }
            let mut rpos = 0;
            let mut row = Vec::with_capacity(col_count);
            for _ in 0..col_count {
                if rpkt[rpos] == 0xFB {
                    rpos += 1;
                    row.push(None);
                } else {
                    let len = read_lenenc_int(&rpkt, &mut rpos).unwrap() as usize;
                    row.push(Some(
                        String::from_utf8_lossy(&rpkt[rpos..rpos + len]).into_owned(),
                    ));
                    rpos += len;
                }
            }
            rows.push(row);
        }
    }

    #[allow(clippy::type_complexity)]
    fn prepare(&mut self, sql: &str) -> Result<(u32, Vec<(u8, u16)>), (u16, String)> {
        let mut p = vec![COM_STMT_PREPARE];
        p.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &p).expect("write prepare");
        self.stream.flush().expect("flush");
        let (_, pp) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        if pp[0] == 0xFF {
            let errno = u16::from_le_bytes([pp[1], pp[2]]);
            let sqlstate = String::from_utf8_lossy(&pp[4..9]).into_owned();
            return Err((errno, sqlstate));
        }
        let stmt_id = u32::from_le_bytes(pp[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(pp[5..7].try_into().unwrap()) as usize;
        let num_params = u16::from_le_bytes(pp[7..9].try_into().unwrap()) as usize;
        for _ in 0..num_params {
            let _ = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        }
        let mut col_meta = Vec::with_capacity(num_cols);
        for _ in 0..num_cols {
            let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
            let mut cpos = 0;
            for _ in 0..6 {
                let len = read_lenenc_int(&col_pkt, &mut cpos).unwrap() as usize;
                cpos += len;
            }
            // Fixed-length fields block: [len=0x0c][charset:2][col_len:4][col_type:1][flags:2]...
            let fixed_len = read_lenenc_int(&col_pkt, &mut cpos).unwrap() as usize;
            assert!(fixed_len >= 9);
            let col_type = col_pkt[cpos + 6];
            let flags = u16::from_le_bytes([col_pkt[cpos + 7], col_pkt[cpos + 8]]);
            col_meta.push((col_type, flags));
        }
        Ok((stmt_id, col_meta))
    }

    fn execute_backup_binary(
        &mut self,
        stmt_id: u32,
        col_meta: &[(u8, u16)],
    ) -> Result<Vec<Value>, (u16, String)> {
        let mut exec = vec![COM_STMT_EXECUTE];
        exec.extend_from_slice(&stmt_id.to_le_bytes());
        exec.push(0); // flags
        exec.extend_from_slice(&1u32.to_le_bytes());
        write_packet(&mut self.stream, 0, &exec).expect("write execute");
        self.stream.flush().expect("flush");
        let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        if pkt[0] == 0xFF {
            let errno = u16::from_le_bytes([pkt[1], pkt[2]]);
            let sqlstate = String::from_utf8_lossy(&pkt[4..9]).into_owned();
            return Err((errno, sqlstate));
        }
        let mut pos = 0;
        let col_count = read_lenenc_int(&pkt, &mut pos).unwrap() as usize;
        assert_eq!(col_count, col_meta.len());
        for _ in 0..col_count {
            let _ = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        }
        let (_, rpkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(rpkt[0], 0x00, "binary row header");
        let null_bitmap_len = (col_count + 7 + 2) / 8;
        let mut rpos = 1 + null_bitmap_len;
        let mut vals = Vec::with_capacity(col_count);
        for (i, &(ctype, flags)) in col_meta.iter().enumerate() {
            let bit = i + 2;
            if (rpkt[1 + bit / 8] & (1 << (bit % 8))) != 0 {
                vals.push(Value::Null);
            } else if ctype == 0x08 {
                // MYSQL_TYPE_LONGLONG
                let raw: [u8; 8] = rpkt[rpos..rpos + 8].try_into().unwrap();
                rpos += 8;
                if (flags & rustsql::protocol::FIELD_FLAG_UNSIGNED) != 0 {
                    vals.push(Value::UInt(u64::from_le_bytes(raw)));
                } else {
                    vals.push(Value::BigInt(i64::from_le_bytes(raw)));
                }
            } else {
                let len = read_lenenc_int(&rpkt, &mut rpos).unwrap() as usize;
                vals.push(Value::Text(
                    String::from_utf8_lossy(&rpkt[rpos..rpos + len]).into_owned(),
                ));
                rpos += len;
            }
        }
        let (_, eof) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(eof[0], 0xFE);
        Ok(vals)
    }

    fn close_stmt(&mut self, stmt_id: u32) {
        let mut p = vec![COM_STMT_CLOSE];
        p.extend_from_slice(&stmt_id.to_le_bytes());
        let _ = write_packet(&mut self.stream, 0, &p);
        let _ = self.stream.flush();
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }
}

#[test]
fn hot_backup_wire_com_query_and_prepared_binary_and_observability() {
    let tmp = TempDirGuard::new("wire_r2");
    let data_dir = tmp.path().join("data");
    let bkp_base = tmp.path().join("backups");
    let slow_log = tmp.path().join("slow.jsonl");
    fs::create_dir_all(&bkp_base).expect("create bkp_base");

    let cfg = ServerConfig::new(0, "admin", "WireSecret#1", "app")
        .with_data_dir(&data_dir)
        .with_backup_dir(&bkp_base)
        .with_slow_query_log(&slow_log)
        .with_long_query_time_ms(0);
    let mut server = LoopbackServer::bind(cfg).expect("bind wire server");
    let port = server.port();

    let mut admin = WireConn::connect(port, "admin", "WireSecret#1", "app");
    admin
        .query_text("CREATE TABLE items (id INT PRIMARY KEY)")
        .expect("create");
    admin
        .query_text("INSERT INTO items VALUES (1), (2), (3)")
        .expect("insert");
    admin
        .query_text("CREATE USER 'ops'@'127.0.0.1' IDENTIFIED BY 'OpsSecret#1'")
        .expect("create ops");
    admin
        .query_text("GRANT SUPER ON *.* TO 'ops'@'127.0.0.1'")
        .expect("grant super");

    let mut ops = WireConn::connect(port, "ops", "OpsSecret#1", "app");

    // 1. COM_QUERY text resultset (all 8 columns).
    let rows = ops
        .query_text("BACKUP DATABASE TO 'wire_text'")
        .expect("COM_QUERY backup");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].len(), 8);
    assert!(rows[0][0].as_deref().unwrap().ends_with("wire_text"));
    assert_eq!(rows[0][5].as_deref(), Some("3"));
    verify_backup(bkp_base.join("wire_text")).expect("verify wire_text");

    // 2. COM_STMT_PREPARE + COM_STMT_EXECUTE binary resultset (8 columns, types, and unsigned flags).
    let (stmt_id, col_meta) = ops
        .prepare("BACKUP DATABASE TO 'wire_bin'")
        .expect("prepare backup");
    assert_eq!(col_meta.len(), 8);
    let unsigned = rustsql::protocol::FIELD_FLAG_UNSIGNED;
    assert_eq!(col_meta[1].0, 0x08); // backup_lsn: LONGLONG UNSIGNED
    assert_ne!(col_meta[1].1 & unsigned, 0);
    assert_eq!(col_meta[2].0, 0x08); // wal_generation: LONGLONG UNSIGNED
    assert_ne!(col_meta[2].1 & unsigned, 0);
    assert_eq!(col_meta[4].0, 0x08); // backup_ts_us: signed LONGLONG
    assert_eq!(col_meta[4].1 & unsigned, 0);
    assert_eq!(col_meta[5].0, 0x08); // total_rows: LONGLONG UNSIGNED
    assert_ne!(col_meta[5].1 & unsigned, 0);
    assert_eq!(col_meta[6].0, 0x08); // replayed_txs: LONGLONG UNSIGNED
    assert_ne!(col_meta[6].1 & unsigned, 0);
    assert_eq!(col_meta[7].0, 0x08); // duration_ms: LONGLONG UNSIGNED
    assert_ne!(col_meta[7].1 & unsigned, 0);
    let bin_row = ops
        .execute_backup_binary(stmt_id, &col_meta)
        .expect("execute binary backup");
    assert_eq!(bin_row[5], Value::UInt(3));
    assert!(matches!(bin_row[1], Value::Null | Value::UInt(_)));
    assert!(matches!(bin_row[2], Value::Null | Value::UInt(_)));
    assert!(matches!(bin_row[4], Value::Null | Value::BigInt(_)));
    assert!(matches!(bin_row[6], Value::UInt(_)));
    assert!(matches!(bin_row[7], Value::UInt(_)));
    verify_backup(bkp_base.join("wire_bin")).expect("verify wire_bin");
    ops.close_stmt(stmt_id);

    // 3. Prepare then REVOKE SUPER before execute -> 1227 / 42000!
    let (stmt_revoked, rev_types) = ops
        .prepare("BACKUP DATABASE TO 'wire_revoked'")
        .expect("prepare before revoke");
    admin
        .query_text("REVOKE SUPER ON *.* FROM 'ops'@'127.0.0.1'")
        .expect("revoke super");
    let rev_err = ops
        .execute_backup_binary(stmt_revoked, &rev_types)
        .expect_err("execute after REVOKE SUPER must fail");
    assert_eq!(rev_err, (1227, "42000".to_owned()));
    ops.close_stmt(stmt_revoked);
    assert!(!bkp_base.join("wire_revoked").exists());

    // 4. Slow-log redaction & Com_admin / rustsql_queries_total counters.
    let prom = server
        .observability()
        .render_prometheus(server.catalog(), false);
    assert!(prom.contains("rustsql_queries_total"), "{prom}");
    let status_rows = admin
        .query_text("SHOW GLOBAL STATUS LIKE 'Com_admin'")
        .expect("Com_admin status");
    assert_eq!(status_rows.len(), 1);
    let com_admin: u64 = status_rows[0][1].as_deref().unwrap().parse().unwrap();
    assert!(com_admin >= 2, "expected Com_admin >= 2, got {com_admin}");

    ops.quit();
    admin.quit();
    server.shutdown();

    let slow_contents = fs::read_to_string(&slow_log).expect("read slow log");
    assert!(!slow_contents.is_empty(), "expected slow log entries");
    assert!(
        !slow_contents.contains("wire_text") && !slow_contents.contains("wire_bin"),
        "backup path literal leaked into slow log:\n{slow_contents}"
    );
}

#[test]
fn hot_backup_spills_in_logical_order_and_checks_fk_tuples() {
    let root = TempDirGuard::new("external_sort");
    let data = root.path().join("data");
    let backup = root.path().join("snapshot");
    let server =
        LoopbackServer::bind(ServerConfig::new(0, "admin", "secret", "app").with_data_dir(&data))
            .unwrap();
    let mut s = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".to_owned()),
            max_sql_bytes: 512 * 1024,
            ..SessionConfig::default()
        },
        server.catalog().clone(),
    );
    exec_ok(&mut s, "CREATE TABLE parent (id INT PRIMARY KEY)");
    exec_ok(&mut s, "INSERT INTO parent VALUES (1),(2)");
    exec_ok(
        &mut s,
        "CREATE TABLE child (v INT, id INT PRIMARY KEY, p INT, note TEXT, FOREIGN KEY(p) REFERENCES parent(id))",
    );
    let note = "q".repeat(6000);
    for batch in 0..16 {
        let values = (0..48)
            .map(|n| {
                let i = batch * 48 + n;
                format!("({},{},{},'{note}')", 800 - i, i, ["1", "2", "NULL"][i % 3])
            })
            .collect::<Vec<_>>()
            .join(",");
        exec_ok(&mut s, &format!("INSERT INTO child VALUES {values}"));
    }
    let report = server.hot_backup(&backup).unwrap();
    assert_eq!(report.manifest.total_rows, 770);
    assert!(!backup.join(".verify").exists());
    verify_backup(&backup).unwrap();
    restore_backup(&backup, root.path().join("restored")).unwrap();

    let other =
        AccountStore::open_or_init(root.path().join("unrelated.auth"), "other", "secret").unwrap();
    let err = hot_backup_shared_catalog(
        server.catalog(),
        Some(&other),
        root.path().join("wrong"),
        None,
        None,
    )
    .unwrap_err();
    assert!(err.message.contains("different data directory"));
}

#[cfg(unix)]
#[test]
fn hot_backup_rejects_replaced_root_and_preserves_readonly_auth() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = TempDirGuard::new("root_swap");
    let data = root.path().join("data");
    let base = root.path().join("base");
    let moved = root.path().join("moved");
    fs::create_dir(&base).unwrap();
    let server = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "secret", "app")
            .with_data_dir(&data)
            .with_backup_dir(&base),
    )
    .unwrap();
    fs::set_permissions(data.join("rustsql.auth"), fs::Permissions::from_mode(0o400)).unwrap();
    hot_backup_shared_catalog(server.catalog(), None, "snapshot", Some(&base), None).unwrap();
    assert_eq!(
        fs::metadata(base.join("snapshot/rustsql.auth"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o400
    );
    fs::rename(&base, &moved).unwrap();
    symlink(&moved, &base).unwrap();
    assert!(server.hot_backup(Path::new("redirect")).is_err());
    assert!(!moved.join("redirect").exists());
}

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
fn hot_backup_reports_incompatible_forward_fk_even_with_identical_index_bytes() {
    let root = TempDirGuard::new("incompatible_fk");
    let data = root.path().join("data");
    let backup = root.path().join("snapshot");
    let server =
        LoopbackServer::bind(ServerConfig::new(0, "admin", "secret", "app").with_data_dir(&data))
            .unwrap();
    let mut s = new_shared_session(server.catalog(), "app", None, "admin");
    exec_ok(&mut s, "SET foreign_key_checks = 0");
    exec_ok(
        &mut s,
        "CREATE TABLE child (id INT PRIMARY KEY, p INT, FOREIGN KEY(p) REFERENCES parent(id))",
    );
    let definition = "(id DATE PRIMARY KEY)";
    let refused = s.execute_one(&format!("CREATE TABLE parent {definition}"));
    assert_eq!(refused.unwrap_err().errno, 3780);
    create_as_an_older_version(&mut s, "parent", definition);
    // DATE encodes Unix epoch day zero just like INT 0.
    exec_ok(&mut s, "INSERT INTO parent VALUES ('1970-01-01')");
    exec_ok(&mut s, "INSERT INTO child VALUES (1,0)");
    exec_ok(&mut s, "SET foreign_key_checks = 1");
    let report = server.hot_backup(&backup).unwrap();
    let [key] = &report.broken_foreign_keys[..] else {
        panic!("{:?}", report.broken_foreign_keys);
    };
    assert_eq!(key.child_table, "child");
    assert_eq!(key.problem, Some("the columns have incompatible types"));
    assert!(verify_backup(&backup).unwrap().verified);
}

#[test]
fn hot_backup_and_pitr_restore_catalog_v8_collations_and_mysql84_types() {
    let root = TempDirGuard::new("v8_pitr");
    let data = root.path().join("data");
    let archive = root.path().join("wal_archive");
    let backup = root.path().join("backup");
    let restored = root.path().join("restored");
    fs::create_dir_all(&archive).unwrap();

    let server = LoopbackServer::bind(
        ServerConfig::new(0, "admin", "secret", "app")
            .with_data_dir(&data)
            .with_wal_archive_dir(&archive),
    )
    .unwrap();
    let mut s = new_shared_session(server.catalog(), "app", None, "admin");
    exec_ok(
        &mut s,
        "CREATE TABLE v8_items (
            id BIGINT UNSIGNED PRIMARY KEY,
            label VARCHAR(64) COLLATE utf8mb4_0900_ai_ci NOT NULL UNIQUE,
            tag VARCHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
            code CHAR(6) NOT NULL,
            t TIME(3) NOT NULL,
            status ENUM('draft','active','archived') NOT NULL,
            flags SET('a','b','c') NOT NULL,
            mask BIT(4) NOT NULL,
            ratio FLOAT NOT NULL,
            yr YEAR NOT NULL
        )",
    );
    exec_ok(
        &mut s,
        "INSERT INTO v8_items VALUES (18446744073709551610, 'Café', 'naïve', 'AB', '12:34:56.789', 'active', 'a,c', b'1010', 1.5, 2026)",
    );
    let rpt = server.hot_backup(&backup).expect("hot backup v8 table");
    assert_eq!(rpt.manifest.total_rows, 1);

    // Post-backup WAL commit to be replayed by PITR from live WAL.
    exec_ok(
        &mut s,
        "INSERT INTO v8_items VALUES (18446744073709551611, 'Resume', 'Über', 'XYZ', '-01:02:03.400', 'draft', 'b', b'0101', 2.25, 2025)",
    );
    server.catalog().flush().expect("flush post-backup tx");
    let live_wal = data.join("rustsql.wal");

    let vr = verify_backup(&backup).expect("verify v8 backup");
    assert!(vr.verified);
    let pr = rustsql::restore_backup_pitr(
        &backup,
        &archive,
        &restored,
        &rustsql::PitrRestoreOptions {
            target: rustsql::PitrTarget::Latest,
            live_wal_path: Some(live_wal),
            require_target_reached: false,
        },
    )
    .expect("pitr restore v8 backup");
    assert!(pr.verified);

    let mut rs = Session::open(&restored).expect("open restored v8 db");
    exec_ok(&mut rs, "USE app");
    assert_eq!(query_i64(&mut rs, "SELECT COUNT(*) FROM v8_items"), 2);
    // Non-binary collation equality & secondary unique index lookup work after restore.
    let ci_row = query_rows(
        &mut rs,
        "SELECT id, code, t, status, flags, yr, mask, ratio FROM v8_items WHERE label = 'CAFE'",
    );
    assert_eq!(ci_row.len(), 1);
    assert_eq!(ci_row[0][0], Value::UInt(18_446_744_073_709_551_610));
    assert_eq!(ci_row[0][1], Value::Text("AB".to_owned()));
    assert_eq!(
        ci_row[0][2],
        Value::Time(12 * 3_600_000_000 + 34 * 60_000_000 + 56_789_000)
    );
    assert!(matches!(&ci_row[0][3], Value::Enum { label, .. } if label.as_ref() == "active"));
    assert!(matches!(&ci_row[0][4], Value::Set { label, .. } if label.as_ref() == "a,c"));
    assert_eq!(ci_row[0][5], Value::Year(2026));
    assert_eq!(
        ci_row[0][6],
        Value::Bit {
            value: 0b1010,
            width: 4
        }
    );
    assert_eq!(ci_row[0][7], Value::Float32(1.5));
    let uni_row = query_rows(
        &mut rs,
        "SELECT id, label, t, mask, ratio FROM v8_items WHERE tag = 'uber'",
    );
    assert_eq!(uni_row.len(), 1);
    assert_eq!(uni_row[0][0], Value::UInt(18_446_744_073_709_551_611));
    assert_eq!(uni_row[0][1], Value::Text("Resume".to_owned()));
    assert_eq!(
        uni_row[0][2],
        Value::Time(-(3_600_000_000 + 2 * 60_000_000 + 3_400_000))
    );
    assert_eq!(
        uni_row[0][3],
        Value::Bit {
            value: 0b0101,
            width: 4
        }
    );
    assert_eq!(uni_row[0][4], Value::Float32(2.25));
}
