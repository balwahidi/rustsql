#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use rustsql::admin::{
    PitrRestoreOptions, archive_live_wal_snapshot, hot_backup_shared_catalog, restore_backup,
    restore_backup_pitr, verify_backup, verify_wal_archive_dir,
};
use rustsql::storage::wal::{WAL_FILE_NAME, inspect_wal_bytes, list_archived_segments};
use rustsql::{
    AccountStore, Catalog, DEFAULT_ACCOUNT_HOST, LoopbackServer, PersistentStoreConfig, Privilege,
    QueryOutput, ServerConfig, Session, SessionConfig, SharedCatalog, StatementKind, Value,
    classify_sql_statement, normalize_sql_digest,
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
            i64::try_from(d.unscaled()).expect("decimal fits i64")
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
    assert_eq!(rpt1.manifest.format_version, 3);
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

    // 2. Hot backup via SQL `BACKUP DATABASE TO '<dir>'`.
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
            assert_eq!(rows[0][5], Value::BigInt(19));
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
    }
}

#[test]
fn hot_backup_small_cache_dirty_eviction_torture() {
    let tmp = TempDirGuard::new("small_cache");
    let data_dir = tmp.path().join("data");
    let cfg = PersistentStoreConfig {
        max_cached_pages: 16,
        ..PersistentStoreConfig::default()
    };
    let sc = open_shared_persistent(&data_dir, cfg);
    let mut init = new_shared_session(&sc, "app", None, "admin");
    exec_ok(
        &mut init,
        "CREATE TABLE blobs (id INT PRIMARY KEY, grp INT NOT NULL, val BIGINT NOT NULL, pad VARCHAR(200) NOT NULL, INDEX idx_grp (grp))",
    );
    let pad = "x".repeat(180);
    for id in 0..400 {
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
            let a = ((i * 37) % 400) as i64;
            let b = (a + 197) % 400;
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

    for (idx, bkp) in bkps.iter().enumerate() {
        verify_backup(bkp).expect("verify small-cache backup");
        let rst = tmp.path().join(format!("rst_{idx}"));
        restore_backup(bkp, &rst).expect("restore small-cache backup");
        let mut rs = Session::open(&rst).expect("open restored small-cache db");
        exec_ok(&mut rs, "USE app");
        assert_eq!(query_i64(&mut rs, "SELECT COUNT(*) FROM blobs"), 400);
        assert_eq!(query_i64(&mut rs, "SELECT SUM(val) FROM blobs"), 4000);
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

    thread::sleep(Duration::from_millis(5));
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
        post_commit_ts[0] >= bkp_ts,
        "post-backup commit ts {} < backup_ts_us {bkp_ts}",
        post_commit_ts[0]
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

    // 1. Privilege check (1227 / 42000).
    let mut reader_s =
        new_shared_session(server.catalog(), "app", Some(server.accounts()), "reader")
            .with_backup_dir(bkp_base.clone());
    let err = reader_s
        .execute_one("BACKUP DATABASE TO 'denied'")
        .expect_err("non-SUPER must be denied");
    assert_eq!(err.errno, 1227);
    assert_eq!(err.sqlstate, "42000");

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

    // 11. Pending drop roots right before hot backup must not mutate backup WAL/DB.
    exec_ok(&mut admin_s, "CREATE TABLE drop_me (id INT PRIMARY KEY)");
    exec_ok(&mut admin_s, "INSERT INTO drop_me VALUES (1)");
    exec_ok(&mut admin_s, "DROP TABLE drop_me");
    let drop_bkp = bkp_base.join("after_drop");
    hot_backup_shared_catalog(
        server.catalog(),
        Some(server.accounts()),
        &drop_bkp,
        None,
        None,
    )
    .expect("hot backup after drop");
    verify_backup(&drop_bkp).expect("verify after_drop backup");

    // 12. Observability classification & digest redaction.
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
    assert_no_staging_dirs(&bkp_base);
}
