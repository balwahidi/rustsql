#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustsql::admin::{
    PitrRestoreOptions, archive_live_wal_snapshot, backup_data_dir,
    backup_data_dir_with_wal_archive, disable_wal_archiving, doctor_report,
    export_logical_sql_from_dir, integrity_check, open_locked_readonly_catalog,
    open_readonly_catalog, parse_pitr_timestamp_utc, prune_wal_archive_dir, restore_backup,
    restore_backup_pitr, verify_wal_archive_dir,
};
use rustsql::storage::format::{
    PAGE_SIZE, PageHeader, PageType, Superblock, format_timeline_id_hex,
    stamp_page_lsn_and_checksum,
};
use rustsql::storage::pager::{
    FilePageStore, MemPageStore, PageStore, RESTORE_IN_PROGRESS_MARKER, RESTORE_MARKER_COMPLETE,
    RESTORE_MARKER_IN_PROGRESS,
};
use rustsql::storage::wal::{
    ArchivingWalStore, MemWalStore, PitrReplayer, PitrTarget, WAL_ARCHIVE_CONFIG_FILE,
    WAL_FILE_NAME, WAL_FRAME_HEADER_SIZE, WAL_FRAME_OVERHEAD, WAL_HEADER_SIZE, WalArchiveConfig,
    WalFrameKind, WalHeader, WalStore, archive_wal_bytes, create_dir_all_durable,
    encode_checkpoint_frame, encode_commit_frame, encode_commit_timed_frame,
    encode_commit_timed_with_timeline_frame, encode_fpi_frame, encode_page_delta,
    encode_page_delta_frame, inspect_wal_bytes, list_archived_segments, recover, recover_to_target,
    verify_wal_archive, wal_archive_file_name, wal_archive_meta_name, wal_live_snapshot_file_name,
};
use rustsql::{
    AccountStore, Catalog, DEFAULT_ACCOUNT_HOST, LoopbackServer, PersistentStoreConfig,
    QueryOutput, ServerConfig, Session, SessionConfig, Value,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("rustsql_r1_{prefix}_{}_{seq}", std::process::id()));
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

/// Opens a persistent `Session` whose `FileWalStore` is wrapped in `ArchivingWalStore`,
/// automatically archiving every WAL generation into `archive_dir` on every checkpoint.
fn open_archiving_session(data_dir: &Path, archive_dir: &Path) -> Session {
    let catalog = Catalog::open_with_config(
        data_dir,
        PersistentStoreConfig {
            wal_archive_dir: Some(archive_dir.to_owned()),
            ..PersistentStoreConfig::default()
        },
    )
    .expect("open archiving catalog");
    Session::with_owned_catalog(SessionConfig::default(), catalog)
}

/// Re-encodes commits using controlled timestamps or the legacy layout for mixed-version tests.
fn rewrite_commit_timestamps(wal_bytes: &[u8], timestamps: &[Option<i64>]) -> Vec<u8> {
    let hdr = WalHeader::decode_and_verify(wal_bytes).expect("valid WAL header");
    let wal_gen = hdr.wal_generation;
    let summary = inspect_wal_bytes(wal_bytes).expect("valid WAL");

    let mut out = Vec::with_capacity(summary.valid_bytes + timestamps.len() * 8);
    out.extend_from_slice(&wal_bytes[..WAL_HEADER_SIZE]);

    let mut pos = WAL_HEADER_SIZE;
    let mut ts_idx = 0usize;
    while pos < summary.valid_bytes {
        let lsn = u64::from_le_bytes(wal_bytes[pos + 4..pos + 12].try_into().unwrap());
        let tx_id = u64::from_le_bytes(wal_bytes[pos + 12..pos + 20].try_into().unwrap());
        let kind = WalFrameKind::from_u8(wal_bytes[pos + 20]).expect("valid kind");
        let payload_len =
            u32::from_le_bytes(wal_bytes[pos + 28..pos + 32].try_into().unwrap()) as usize;
        let total_len = WAL_FRAME_OVERHEAD + payload_len;

        if matches!(kind, WalFrameKind::Commit | WalFrameKind::CommitTimed) {
            match timestamps[ts_idx] {
                Some(ts) => {
                    if let Some(tid) = summary.timeline_id {
                        encode_commit_timed_with_timeline_frame(
                            &mut out, wal_gen, lsn, tx_id, ts, tid,
                        );
                    } else {
                        encode_commit_timed_frame(&mut out, wal_gen, lsn, tx_id, ts);
                    }
                }
                None => encode_commit_frame(&mut out, wal_gen, lsn, tx_id),
            }
            ts_idx += 1;
        } else {
            out.extend_from_slice(&wal_bytes[pos..pos + total_len]);
        }
        pos += total_len;
    }
    assert_eq!(
        ts_idx,
        timestamps.len(),
        "timestamp count must match commit count"
    );
    out
}

fn make_valid_leaf(page_id: u32, lsn: u64, fill: u8) -> [u8; PAGE_SIZE] {
    let mut page = [fill; PAGE_SIZE];
    let mut hdr = PageHeader::new(PageType::BTreeLeaf, page_id);
    hdr.lsn = lsn;
    hdr.encode(&mut page);
    stamp_page_lsn_and_checksum(&mut page, lsn);
    page
}

#[test]
fn test_commit_timed_frame_encode_decode_and_legacy_compat() {
    let mut ps = MemPageStore::new();
    let mut sb = Superblock::new_empty();
    sb.total_pages = 2;
    let p0 = sb.encode_page_with_lsn(1);
    let p1_v1 = make_valid_leaf(1, 2, 0xAA);
    let p1_v2 = make_valid_leaf(1, 4, 0xBB);

    let mut wal_bytes = Vec::new();
    wal_bytes.extend_from_slice(&WalHeader::new(1).encode());
    // Tx 1: legacy untimestamped Commit
    encode_fpi_frame(&mut wal_bytes, 1, 1, 1, 0, &p0);
    encode_fpi_frame(&mut wal_bytes, 1, 2, 1, 1, &p1_v1);
    encode_commit_frame(&mut wal_bytes, 1, 3, 1);
    // Tx 2: CommitTimed with exact UTC timestamp
    let ts_2 = parse_pitr_timestamp_utc("2026-12-18T12:00:00.123456Z").expect("parse UTC");
    encode_fpi_frame(&mut wal_bytes, 1, 4, 2, 1, &p1_v2);
    encode_commit_timed_frame(&mut wal_bytes, 1, 5, 2, ts_2);

    let summary = inspect_wal_bytes(&wal_bytes).expect("inspect mixed WAL");
    assert_eq!(summary.wal_generation, 1);
    assert_eq!(summary.first_lsn, 1);
    assert_eq!(summary.last_lsn, 5);
    assert_eq!(summary.committed_txs, 2);
    assert_eq!(summary.first_commit_lsn, 3);
    assert_eq!(summary.last_commit_lsn, 5);
    assert_eq!(summary.first_commit_ts_us, Some(ts_2));
    assert_eq!(summary.last_commit_ts_us, Some(ts_2));
    assert!(summary.has_untimestamped_commits);

    // Standard crash recovery must replay BOTH legacy Commit and CommitTimed frames!
    let mut ws = MemWalStore::new();
    ws.append(&wal_bytes).expect("append wal");
    let report = recover(&mut ps, &mut ws).expect("recover mixed WAL");
    assert_eq!(report.replayed_txs, 2);
    assert_eq!(report.last_lsn, 5);

    let mut got_p1 = [0u8; PAGE_SIZE];
    ps.read_page(1, &mut got_p1).expect("read p1");
    assert_eq!(got_p1, p1_v2);
}

#[test]
fn test_archiving_wal_store_multi_generation_checkpoint_archiving() {
    let data = TempDirGuard::new("arch_multi_data");
    let archive = TempDirGuard::new("arch_multi_wal");

    {
        let mut s = open_archiving_session(data.path(), archive.path());
        exec_ok(
            &mut s,
            "CREATE TABLE accounts (id INT PRIMARY KEY, balance INT NOT NULL);",
        );
        exec_ok(&mut s, "INSERT INTO accounts VALUES (1, 100), (2, 200);");
        s.flush().expect("checkpoint gen 1 -> archives gen 1");

        exec_ok(&mut s, "UPDATE accounts SET balance = 150 WHERE id = 1;");
        s.flush().expect("checkpoint gen 2 -> archives gen 2");

        exec_ok(&mut s, "INSERT INTO accounts VALUES (3, 300);");
        s.flush().expect("checkpoint gen 3 -> archives gen 3");
    }

    let report = verify_wal_archive_dir(archive.path()).expect("verify archive");
    assert!(report.verified, "archive should be continuous and verified");
    assert!(report.missing_generations.is_empty());
    assert!(report.continuity_errors.is_empty());
    assert_eq!(report.segments.len(), 3);
    assert_eq!(report.segments[0].wal_generation, 1);
    assert_eq!(report.segments[1].wal_generation, 2);
    assert_eq!(report.segments[2].wal_generation, 3);
    assert!(report.segments.iter().all(|m| m.ended_with_checkpoint));
    assert!(report.min_lsn.unwrap() >= 1);
    assert!(report.max_lsn.unwrap() > report.min_lsn.unwrap());
}

#[test]
fn test_archiving_wal_store_fail_closed_on_archive_error() {
    let tmp = TempDirGuard::new("arch_fail_closed");
    // Create a regular FILE where `archive_dir` is expected -> writing inside it MUST fail!
    let bad_archive_path = tmp.path().join("not_a_directory");
    fs::write(&bad_archive_path, b"blocker file").expect("write blocker");

    // Constructor itself fails closed when archive_dir is not a directory.
    let err = ArchivingWalStore::new(
        Box::new(MemWalStore::new()),
        WalArchiveConfig::new(&bad_archive_path),
    );
    assert!(err.is_err(), "non-directory archive path must fail");

    // Now test failure DURING reset() after construction:
    let archive_dir = tmp.path().join("archive");
    let mut mem_wal = MemWalStore::new();
    let mut sb = Superblock::new_empty();
    sb.total_pages = 2;
    let p0 = sb.encode_page_with_lsn(1);
    let mut wal_bytes = Vec::new();
    wal_bytes.extend_from_slice(&WalHeader::new(1).encode());
    encode_fpi_frame(&mut wal_bytes, 1, 1, 1, 0, &p0);
    encode_commit_frame(&mut wal_bytes, 1, 2, 1);
    mem_wal.append(&wal_bytes).expect("append valid WAL");

    let mut store = ArchivingWalStore::new(Box::new(mem_wal), WalArchiveConfig::new(&archive_dir))
        .expect("init archiving store");

    // Replace archive_dir with a regular file BEFORE reset() to simulate archive failure!
    fs::remove_dir_all(&archive_dir).expect("remove dir");
    fs::write(&archive_dir, b"corrupt target").expect("replace with file");

    let new_hdr = WalHeader::new(2).encode();
    let reset_err = store.reset(&new_hdr);
    assert!(
        reset_err.is_err(),
        "reset MUST fail closed when archiving fails"
    );

    // Live WAL MUST NOT have been truncated or reset!
    assert_eq!(
        store.len().expect("live wal len"),
        wal_bytes.len() as u64,
        "live WAL must remain intact after failed archive"
    );
    let live_after = store.read_all().expect("read intact live WAL");
    assert_eq!(live_after, wal_bytes);
}

#[test]
fn test_archiving_wal_store_rejects_divergent_generation_overwrite() {
    let archive = TempDirGuard::new("arch_divergent");
    let mut sb = Superblock::new_empty();
    sb.total_pages = 2;
    let p0 = sb.encode_page_with_lsn(1);
    let leaf_a = make_valid_leaf(1, 2, 0x11);
    let leaf_b = make_valid_leaf(1, 2, 0x22);

    let mut wal_a = Vec::new();
    wal_a.extend_from_slice(&WalHeader::new(1).encode());
    encode_fpi_frame(&mut wal_a, 1, 1, 1, 0, &p0);
    encode_fpi_frame(&mut wal_a, 1, 2, 1, 1, &leaf_a);
    encode_commit_frame(&mut wal_a, 1, 3, 1);

    let mut wal_b = Vec::new();
    wal_b.extend_from_slice(&WalHeader::new(1).encode());
    encode_fpi_frame(&mut wal_b, 1, 1, 1, 0, &p0);
    encode_fpi_frame(&mut wal_b, 1, 2, 1, 1, &leaf_b);
    encode_commit_frame(&mut wal_b, 1, 3, 1);

    // First archive succeeds.
    let meta1 = archive_wal_bytes(archive.path(), &wal_a).expect("archive gen 1");
    // Idempotent retry with identical bytes succeeds.
    let meta2 = archive_wal_bytes(archive.path(), &wal_a).expect("idempotent retry");
    assert_eq!(meta1.sha256, meta2.sha256);

    // Divergent timeline with the SAME generation MUST fail closed!
    let err = archive_wal_bytes(archive.path(), &wal_b)
        .expect_err("divergent generation overwrite must fail closed");
    assert!(
        err.to_string().contains("divergent"),
        "expected divergent error, got: {err}"
    );
}

#[test]
fn test_pitr_restore_target_lsn_inclusive_and_exclusive_recovers_accidental_drop() {
    let data = TempDirGuard::new("pitr_lsn_data");
    let backup = TempDirGuard::new("pitr_lsn_backup");
    let archive = TempDirGuard::new("pitr_lsn_archive");
    let target_incl = TempDirGuard::new("pitr_lsn_target_incl");
    let target_excl = TempDirGuard::new("pitr_lsn_target_excl");

    // 1. Seed initial database (parent + child FK + secondary index) and take base backup.
    {
        let mut s = Session::open(data.path()).expect("open seed session");
        exec_ok(
            &mut s,
            "CREATE TABLE users (id INT PRIMARY KEY, email VARCHAR(64) NOT NULL, INDEX idx_email (email));",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE orders (id INT PRIMARY KEY, user_id INT NOT NULL, amount INT NOT NULL, FOREIGN KEY (user_id) REFERENCES users(id));",
        );
        exec_ok(
            &mut s,
            "INSERT INTO users VALUES (1, 'alice@example.com'), (2, 'bob@example.com');",
        );
        exec_ok(&mut s, "INSERT INTO orders VALUES (10, 1, 500);");
        s.flush().expect("flush seed");
    }

    let manifest = backup_data_dir(data.path(), backup.path()).expect("take base backup");
    assert!(manifest.backup_lsn.unwrap_or(0) > 0);
    assert!(manifest.wal_generation.unwrap_or(0) >= 2);
    assert!(manifest.backup_ts_us.is_some());

    // 2. Run 4 post-backup transactions across 3 archived WAL generations — tx #4 is an accidental DROP TABLE!
    let lsn_after_tx1;
    let lsn_after_tx2;
    let lsn_after_tx3;
    let lsn_after_drop;
    {
        let mut s = open_archiving_session(data.path(), archive.path());
        // Generation G_base: tx 1 + tx 2
        exec_ok(&mut s, "INSERT INTO orders VALUES (11, 2, 750);");
        lsn_after_tx1 = s
            .catalog()
            .persistent_store()
            .expect("wal")
            .wal_metrics()
            .synced_lsn;
        exec_ok(&mut s, "UPDATE orders SET amount = 550 WHERE id = 10;");
        lsn_after_tx2 = s
            .catalog()
            .persistent_store()
            .expect("wal")
            .wal_metrics()
            .synced_lsn;
        s.flush().expect("checkpoint #1 -> archives base gen");

        // Generation G_base + 1: tx 3
        exec_ok(&mut s, "INSERT INTO users VALUES (3, 'carol@example.com');");
        exec_ok(&mut s, "INSERT INTO orders VALUES (12, 3, 999);");
        lsn_after_tx3 = s
            .catalog()
            .persistent_store()
            .expect("wal")
            .wal_metrics()
            .synced_lsn;
        s.flush().expect("checkpoint #2 -> archives gen+1");

        // Generation G_base + 2: accidental DROP TABLE orders!
        exec_ok(&mut s, "DROP TABLE orders;");
        lsn_after_drop = s
            .catalog()
            .persistent_store()
            .expect("wal")
            .wal_metrics()
            .synced_lsn;
        s.flush().expect("checkpoint #3 -> archives gen+2");
    }
    assert!(
        lsn_after_tx1 < lsn_after_tx2
            && lsn_after_tx2 < lsn_after_tx3
            && lsn_after_tx3 < lsn_after_drop
    );

    // 3. PITR restore INCLUSIVE to `lsn_after_tx3` (immediately before accidental DROP TABLE!).
    let report_incl = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target_incl.path(),
        &PitrRestoreOptions::to_lsn(lsn_after_tx3, true),
    )
    .expect("PITR restore inclusive to before DROP TABLE");

    assert!(report_incl.verified);
    assert!(report_incl.integrity_ok);
    assert!(report_incl.fk_integrity_ok);
    assert!(report_incl.recovery.target_reached);
    assert_eq!(report_incl.recovery.stopped_at_lsn, lsn_after_tx3);
    assert!(
        report_incl.recovery.skipped_txs_after_target >= 1,
        "DROP TABLE commits (catalog drop + deferred page reclaim) must be skipped after target"
    );

    let mut restored_incl = Session::open(target_incl.path()).expect("open PITR restored DB");
    let orders_rows = query_rows(
        &mut restored_incl,
        "SELECT id, user_id, amount FROM orders ORDER BY id;",
    );
    assert_eq!(
        orders_rows,
        vec![
            vec![Value::Int(10), Value::Int(1), Value::Int(550)],
            vec![Value::Int(11), Value::Int(2), Value::Int(750)],
            vec![Value::Int(12), Value::Int(3), Value::Int(999)],
        ]
    );
    // Secondary index lookup on users(email) works identically!
    let carol = query_rows(
        &mut restored_incl,
        "SELECT id FROM users WHERE email = 'carol@example.com';",
    );
    assert_eq!(carol, vec![vec![Value::Int(3)]]);

    // 4. PITR restore EXCLUSIVE to `lsn_after_tx2` (so tx1 IS replayed, tx2 UPDATE is NOT!).
    let report_excl = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target_excl.path(),
        &PitrRestoreOptions::to_lsn(lsn_after_tx2, false),
    )
    .expect("PITR restore exclusive to tx2");

    assert!(report_excl.verified);
    assert_eq!(report_excl.recovery.stopped_at_lsn, lsn_after_tx1);
    let mut restored_excl = Session::open(target_excl.path()).expect("open exclusive restored DB");
    let excl_orders = query_rows(
        &mut restored_excl,
        "SELECT id, amount FROM orders ORDER BY id;",
    );
    assert_eq!(
        excl_orders,
        vec![
            vec![Value::Int(10), Value::Int(500)], // NOT updated to 550!
            vec![Value::Int(11), Value::Int(750)], // tx1 IS present!
        ]
    );
}

#[test]
fn test_pitr_restore_target_time_utc_across_segments() {
    let data = TempDirGuard::new("pitr_time_data");
    let backup = TempDirGuard::new("pitr_time_backup");
    let raw_archive = TempDirGuard::new("pitr_time_raw_arch");
    let timed_archive = TempDirGuard::new("pitr_time_timed_arch");
    let target = TempDirGuard::new("pitr_time_target");

    {
        let mut s = Session::open(data.path()).expect("open seed");
        exec_ok(
            &mut s,
            "CREATE TABLE ledger (id INT PRIMARY KEY, note VARCHAR(32));",
        );
        exec_ok(&mut s, "INSERT INTO ledger VALUES (1, 'seed');");
        s.flush().expect("flush seed");
    }
    let backup_ts = backup_data_dir(data.path(), backup.path())
        .expect("base backup")
        .backup_ts_us
        .unwrap();

    {
        let mut s = open_archiving_session(data.path(), raw_archive.path());
        exec_ok(&mut s, "INSERT INTO ledger VALUES (2, 't1_good');");
        exec_ok(&mut s, "INSERT INTO ledger VALUES (3, 't2_good');");
        s.flush().expect("checkpoint seg 1");

        exec_ok(&mut s, "DELETE FROM ledger;");
        s.flush().expect("checkpoint seg 2");
    }

    // Re-archive both segments with deterministic UTC CommitTimed timestamps.
    let raw_metas = list_archived_segments(raw_archive.path()).expect("list raw");
    assert_eq!(raw_metas.len(), 2);

    let t1 = backup_ts + 1_000_000;
    let t2 = backup_ts + 5_000_000;
    let t3_bad = backup_ts + 10_000_000;

    let seg1_raw = fs::read(raw_archive.path().join(&raw_metas[0].file_name)).expect("read seg1");
    let seg2_raw = fs::read(raw_archive.path().join(&raw_metas[1].file_name)).expect("read seg2");
    let seg1_timed = rewrite_commit_timestamps(&seg1_raw, &[Some(t1), Some(t2)]);
    let seg2_timed = rewrite_commit_timestamps(&seg2_raw, &[Some(t3_bad)]);

    archive_wal_bytes(timed_archive.path(), &seg1_timed).expect("archive timed seg 1");
    archive_wal_bytes(timed_archive.path(), &seg2_timed).expect("archive timed seg 2");

    let arch_report = verify_wal_archive_dir(timed_archive.path()).expect("verify timed archive");
    assert!(arch_report.verified);
    assert_eq!(arch_report.min_commit_ts_us, Some(t1));
    assert_eq!(arch_report.max_commit_ts_us, Some(t3_bad));

    // Restore between t2 and the DELETE at t3.
    let target_ts = backup_ts + 7_000_000;
    let report = restore_backup_pitr(
        backup.path(),
        timed_archive.path(),
        target.path(),
        &PitrRestoreOptions::to_time_us(target_ts, true).with_require_target_reached(true),
    )
    .expect("PITR restore by UTC timestamp");

    assert!(report.verified);
    assert_eq!(report.recovery.stopped_at_ts_us, Some(t2));
    assert_eq!(report.recovery.replayed_txs, 2);
    assert_eq!(report.recovery.skipped_txs_after_target, 1);

    let mut restored = Session::open(target.path()).expect("open restored");
    let rows = query_rows(&mut restored, "SELECT id, note FROM ledger ORDER BY id;");
    assert_eq!(
        rows,
        vec![
            vec![Value::Int(1), Value::Text("seed".into())],
            vec![Value::Int(2), Value::Text("t1_good".into())],
            vec![Value::Int(3), Value::Text("t2_good".into())],
        ]
    );
    drop(restored);

    // A later commit can carry an earlier wall-clock time after a clock adjustment.
    let regressed_archive = TempDirGuard::new("pitr_time_regressed");
    let failed_target = target.path().join("failed");
    archive_wal_bytes(regressed_archive.path(), &seg1_timed).unwrap();
    archive_wal_bytes(
        regressed_archive.path(),
        &rewrite_commit_timestamps(&seg2_raw, &[Some(t1)]),
    )
    .unwrap();
    let err = restore_backup_pitr(
        backup.path(),
        regressed_archive.path(),
        &failed_target,
        &PitrRestoreOptions::to_time_us(t1, true),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("commit timestamps move backward"),
        "{err}"
    );
    assert!(!failed_target.exists());

    let earlier_archive = TempDirGuard::new("pitr_time_before_base");
    archive_wal_bytes(
        earlier_archive.path(),
        &rewrite_commit_timestamps(&seg1_raw, &[Some(backup_ts - 2), Some(t2)]),
    )
    .unwrap();
    let err = restore_backup_pitr(
        backup.path(),
        earlier_archive.path(),
        &failed_target,
        &PitrRestoreOptions::to_time_us(backup_ts - 1, true),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("precedes base backup timestamp"),
        "{err}"
    );
    assert!(!failed_target.exists());
}

#[test]
fn test_pitr_restore_latest_with_uncheckpointed_live_wal_tail() {
    let data = TempDirGuard::new("pitr_live_data");
    let backup = TempDirGuard::new("pitr_live_backup");
    let archive = TempDirGuard::new("pitr_live_archive");
    let target = TempDirGuard::new("pitr_live_target");

    {
        let mut s = Session::open(data.path()).expect("seed");
        exec_ok(
            &mut s,
            "CREATE TABLE kv (k INT PRIMARY KEY, v VARCHAR(32));",
        );
        exec_ok(&mut s, "INSERT INTO kv VALUES (1, 'base');");
        s.flush().expect("flush seed");
    }
    backup_data_dir(data.path(), backup.path()).expect("backup");

    // Gen G_base archived via checkpoint, then gen G_base+1 stays ONLY in live `rustsql.wal` (NO flush!).
    {
        let mut s = open_archiving_session(data.path(), archive.path());
        exec_ok(&mut s, "INSERT INTO kv VALUES (2, 'archived_gen');");
        s.flush()
            .expect("checkpoint & archive first post-backup gen");

        // Commit into live WAL WITHOUT checkpointing (simulating crash right after commit!).
        exec_ok(&mut s, "INSERT INTO kv VALUES (3, 'live_tail_only');");
        // Drop `s` WITHOUT calling `s.flush()` — `PersistentStore` has flush_on_drop = false!
    }

    let report = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target.path(),
        &PitrRestoreOptions::latest().with_live_wal(data.path().join(WAL_FILE_NAME)),
    )
    .expect("PITR restore with archived + live WAL tail");

    assert!(report.verified);
    assert_eq!(report.recovery.replayed_txs, 2);

    let mut restored = Session::open(target.path()).expect("open restored");
    let rows = query_rows(&mut restored, "SELECT k, v FROM kv ORDER BY k;");
    assert_eq!(
        rows,
        vec![
            vec![Value::Int(1), Value::Text("base".into())],
            vec![Value::Int(2), Value::Text("archived_gen".into())],
            vec![Value::Int(3), Value::Text("live_tail_only".into())],
        ]
    );
}

#[test]
fn test_pitr_restore_with_page_delta_frames_across_segments() {
    let mut ps = MemPageStore::new();
    let mut sb = Superblock::new_empty();
    sb.total_pages = 2;
    sb.checkpoint_lsn = 1;
    let p0_base = sb.encode_page_with_lsn(1);
    let p1_base = make_valid_leaf(1, 1, 0x10);
    ps.write_page(0, &p0_base).unwrap();
    ps.write_page(1, &p1_base).unwrap();
    ps.sync_all().unwrap();

    // Segment gen 2: modifies page 1 via FPI then PageDelta, then checkpoint.
    let mut p1_tx1 = p1_base;
    p1_tx1[100..116].copy_from_slice(&[0x55; 16]);
    stamp_page_lsn_and_checksum(&mut p1_tx1, 2);

    let mut p1_tx2 = p1_tx1;
    p1_tx2[200..216].copy_from_slice(&[0x66; 16]);
    stamp_page_lsn_and_checksum(&mut p1_tx2, 4);
    let delta_tx2 = encode_page_delta(&p1_tx1, &p1_tx2);

    let mut seg2 = Vec::new();
    seg2.extend_from_slice(&WalHeader::new(2).encode());
    encode_fpi_frame(&mut seg2, 2, 2, 10, 1, &p1_tx1);
    encode_commit_frame(&mut seg2, 2, 3, 10);
    encode_page_delta_frame(&mut seg2, 2, 4, 11, 1, &delta_tx2);
    encode_commit_frame(&mut seg2, 2, 5, 11);
    encode_checkpoint_frame(&mut seg2, 2, 6, 5);

    // Segment gen 3: modifies page 1 via PageDelta on top of gen 2's reconstructed state!
    let mut p1_tx3 = p1_tx2;
    p1_tx3[300..316].copy_from_slice(&[0x77; 16]);
    stamp_page_lsn_and_checksum(&mut p1_tx3, 7);
    let delta_tx3 = encode_page_delta(&p1_tx2, &p1_tx3);

    let mut seg3 = Vec::new();
    seg3.extend_from_slice(&WalHeader::new(3).encode());
    encode_page_delta_frame(&mut seg3, 3, 7, 12, 1, &delta_tx3);
    encode_commit_frame(&mut seg3, 3, 8, 12);

    // Replay to TargetTxId(12) across both segments.
    let report = recover_to_target(
        &mut ps,
        &[seg2.as_slice(), seg3.as_slice()],
        PitrTarget::TargetTxId {
            tx_id: 12,
            inclusive: true,
        },
    )
    .expect("multi-segment PageDelta PITR");

    assert_eq!(report.replayed_txs, 3);
    assert_eq!(report.stopped_at_lsn, 8);
    assert_eq!(report.stopped_at_tx_id, 12);
    assert!(report.target_reached);

    let mut final_p1 = [0u8; PAGE_SIZE];
    ps.read_page(1, &mut final_p1).unwrap();
    assert_eq!(final_p1, p1_tx3);
}

#[test]
fn test_pitr_fail_closed_on_missing_segment_gap_and_corrupt_sha256() {
    let data = TempDirGuard::new("pitr_gap_data");
    let backup = TempDirGuard::new("pitr_gap_backup");
    let archive = TempDirGuard::new("pitr_gap_archive");
    let target_gap = TempDirGuard::new("pitr_gap_target");
    let target_tamper = TempDirGuard::new("pitr_tamper_target");

    {
        let mut s = Session::open(data.path()).expect("seed");
        exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY);");
        exec_ok(&mut s, "INSERT INTO t VALUES (1);");
        s.flush().expect("flush");
    }
    backup_data_dir(data.path(), backup.path()).expect("backup");

    {
        let mut s = open_archiving_session(data.path(), archive.path());
        exec_ok(&mut s, "INSERT INTO t VALUES (2);");
        s.flush().expect("cp 1");
        exec_ok(&mut s, "INSERT INTO t VALUES (3);");
        s.flush().expect("cp 2");
        exec_ok(&mut s, "INSERT INTO t VALUES (4);");
        s.flush().expect("cp 3");
    }

    let metas = list_archived_segments(archive.path()).expect("list");
    assert_eq!(metas.len(), 3);
    let mid_gen = metas[1].wal_generation;

    // 1. Delete middle segment -> verify_wal_archive reports missing_generations & restore fails closed!
    let mid_wal = archive.path().join(wal_archive_file_name(mid_gen));
    let mid_meta = archive.path().join(wal_archive_meta_name(mid_gen));
    let saved_mid_wal = fs::read(&mid_wal).expect("save mid wal");
    let saved_mid_meta = fs::read(&mid_meta).expect("save mid meta");
    fs::remove_file(&mid_wal).expect("remove mid wal");
    fs::remove_file(&mid_meta).expect("remove mid meta");

    let arch_rep = verify_wal_archive(archive.path()).expect("verify with gap");
    assert!(!arch_rep.verified);
    assert_eq!(arch_rep.missing_generations, vec![mid_gen]);

    let gap_err = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target_gap.path(),
        &PitrRestoreOptions::latest(),
    )
    .expect_err("restore MUST fail closed on missing segment gap");
    assert!(gap_err.to_string().contains("missing generations"));
    assert!(
        fs::read_dir(target_gap.path()).unwrap().next().is_none(),
        "failed PITR restore must leave target_dir spotless"
    );

    // 2. Restore middle segment, then flip 1 byte inside it -> SHA-256 check MUST fail closed!
    let mut tampered = saved_mid_wal;
    let flip_idx = WAL_HEADER_SIZE + WAL_FRAME_HEADER_SIZE + 5;
    tampered[flip_idx] ^= 0xFF;
    fs::write(&mid_wal, &tampered).expect("write tampered wal");
    fs::write(&mid_meta, &saved_mid_meta).expect("restore mid meta");

    let tamper_err = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target_tamper.path(),
        &PitrRestoreOptions::latest(),
    )
    .expect_err("restore MUST fail closed on SHA-256 mismatch");
    assert!(
        tamper_err.to_string().contains("SHA-256 mismatch"),
        "expected SHA-256 mismatch, got: {tamper_err}"
    );
    assert!(
        fs::read_dir(target_tamper.path()).unwrap().next().is_none(),
        "tamper failure must leave target_dir spotless"
    );
}

#[test]
fn test_pitr_fail_closed_target_before_base_backup_and_untimestamped_legacy_wal() {
    let data = TempDirGuard::new("pitr_neg_data");
    let backup = TempDirGuard::new("pitr_neg_backup");
    let archive = TempDirGuard::new("pitr_neg_archive");
    let target = TempDirGuard::new("pitr_neg_target");

    {
        let mut s = Session::open(data.path()).expect("seed");
        exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY);");
        exec_ok(&mut s, "INSERT INTO t VALUES (1);");
        s.flush().expect("flush");
    }
    let manifest = backup_data_dir(data.path(), backup.path()).expect("backup");
    let base_lsn = manifest.backup_lsn.expect("backup_lsn");
    assert!(base_lsn > 1);

    {
        let mut s = open_archiving_session(data.path(), archive.path());
        exec_ok(&mut s, "INSERT INTO t VALUES (2);");
        s.flush().expect("cp");
    }

    // 1. Target LSN strictly earlier than base backup checkpoint_lsn MUST fail closed.
    let err_lsn = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target.path(),
        &PitrRestoreOptions::to_lsn(base_lsn - 1, true),
    )
    .expect_err("target LSN before base backup must fail");
    assert!(err_lsn.to_string().contains("precedes base backup"));
    assert!(fs::read_dir(target.path()).unwrap().next().is_none());

    // 2. TargetTimeUs against untimestamped legacy Commit frames MUST fail closed (never guess!).
    let legacy_archive = TempDirGuard::new("pitr_legacy_archive");
    let meta = &list_archived_segments(archive.path()).unwrap()[0];
    let timed = fs::read(archive.path().join(&meta.file_name)).unwrap();
    archive_wal_bytes(
        legacy_archive.path(),
        &rewrite_commit_timestamps(&timed, &[None]),
    )
    .unwrap();
    let future_ts = manifest.backup_ts_us.unwrap() + 10_000_000;
    let err_ts = restore_backup_pitr(
        backup.path(),
        legacy_archive.path(),
        target.path(),
        &PitrRestoreOptions::to_time_us(future_ts, true),
    )
    .expect_err("TargetTimeUs on untimestamped legacy Commit frame must fail closed");
    assert!(
        err_ts.to_string().contains("untimestamped legacy Commit"),
        "unexpected error: {err_ts}"
    );
    assert!(fs::read_dir(target.path()).unwrap().next().is_none());
}

#[test]
fn test_pitr_recovery_idempotency_and_post_restore_writes_survive_reopen() {
    let data = TempDirGuard::new("pitr_reopen_data");
    let backup = TempDirGuard::new("pitr_reopen_backup");
    let archive = TempDirGuard::new("pitr_reopen_archive");
    let target_a = TempDirGuard::new("pitr_reopen_target_a");
    let target_b = TempDirGuard::new("pitr_reopen_target_b");

    {
        let mut s = Session::open(data.path()).expect("seed");
        exec_ok(
            &mut s,
            "CREATE TABLE items (id INT PRIMARY KEY, qty INT NOT NULL);",
        );
        exec_ok(&mut s, "INSERT INTO items VALUES (1, 10);");
        s.flush().expect("flush");
    }
    backup_data_dir(data.path(), backup.path()).expect("backup");

    let target_lsn;
    {
        let mut s = open_archiving_session(data.path(), archive.path());
        exec_ok(&mut s, "UPDATE items SET qty = 25 WHERE id = 1;");
        target_lsn = s
            .catalog()
            .persistent_store()
            .expect("wal")
            .wal_metrics()
            .synced_lsn;
        s.flush().expect("cp 1");
        exec_ok(&mut s, "UPDATE items SET qty = 999 WHERE id = 1;");
        s.flush().expect("cp 2");
    }

    // Two independent PITR restores to the same target must yield 100% identical table digests!
    let rep_a = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target_a.path(),
        &PitrRestoreOptions::to_lsn(target_lsn, true),
    )
    .expect("restore A");
    let rep_b = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target_b.path(),
        &PitrRestoreOptions::to_lsn(target_lsn, true),
    )
    .expect("restore B");
    assert_eq!(rep_a.table_digests, rep_b.table_digests);

    // Recovered database must accept new writes on its new WAL timeline and survive restart!
    {
        let mut s = Session::open(target_a.path()).expect("open restored A");
        exec_ok(&mut s, "INSERT INTO items VALUES (2, 50);");
        s.flush().expect("flush post-PITR write");
    }
    {
        let mut s = Session::open(target_a.path()).expect("reopen restored A");
        let rows = query_rows(&mut s, "SELECT id, qty FROM items ORDER BY id;");
        assert_eq!(
            rows,
            vec![
                vec![Value::Int(1), Value::Int(25)],
                vec![Value::Int(2), Value::Int(50)],
            ]
        );
    }
}

#[test]
fn test_wal_archive_verify_snapshot_and_safe_prefix_prune() {
    let data = TempDirGuard::new("pitr_prune_data");
    let archive = TempDirGuard::new("pitr_prune_archive");

    {
        let mut s = open_archiving_session(data.path(), archive.path());
        exec_ok(&mut s, "CREATE TABLE log (id INT PRIMARY KEY);");
        exec_ok(&mut s, "INSERT INTO log VALUES (1);");
        s.flush().expect("cp gen 1");
        exec_ok(&mut s, "INSERT INTO log VALUES (2);");
        s.flush().expect("cp gen 2");
        exec_ok(&mut s, "INSERT INTO log VALUES (3);");
        s.flush().expect("cp gen 3");
        // Leave gen 4 live without checkpointing, then archive via `archive_live_wal_snapshot`.
        exec_ok(&mut s, "INSERT INTO log VALUES (4);");
    }

    let snap_meta =
        archive_live_wal_snapshot(data.path(), archive.path()).expect("archive live snapshot");
    assert_eq!(snap_meta.wal_generation, 4);
    assert_eq!(snap_meta.file_name, wal_live_snapshot_file_name(4));
    assert!(archive.path().join(&snap_meta.file_name).exists());
    assert!(!archive.path().join(wal_archive_file_name(4)).exists());

    // Live `.live.wal` snapshots do NOT pollute finalized archive generations (only gens 1..=3).
    let before = verify_wal_archive_dir(archive.path()).expect("verify 3 finalized segments");
    assert!(before.verified);
    assert_eq!(before.segments.len(), 3);

    // Retain from gen 3's first LSN -> ONLY gens 1 and 2 (`last_lsn < retain_from_lsn`) are pruned!
    let retain_from = before.segments[2].first_lsn;
    let pruned = prune_wal_archive_dir(archive.path(), retain_from).expect("prune old prefix");
    assert_eq!(pruned.removed_generations, vec![1, 2]);
    assert_eq!(pruned.retained_segments, 1);
    assert!(pruned.freed_bytes > 0);

    // Remaining archive (gen 3) is STILL verified & gap-free, and checkpointing gen 4 succeeds!
    let after = verify_wal_archive_dir(archive.path()).expect("verify post-prune");
    assert!(after.verified);
    assert_eq!(after.segments.len(), 1);
    assert_eq!(after.segments[0].wal_generation, 3);

    {
        let mut s = open_archiving_session(data.path(), archive.path());
        s.flush().expect("checkpoint gen 4 after live snapshot");
    }
    let final_report = verify_wal_archive_dir(archive.path()).expect("verify gens 3 and 4");
    assert!(final_report.verified);
    assert_eq!(final_report.segments.len(), 2);
    assert_eq!(final_report.segments[0].wal_generation, 3);
    assert_eq!(final_report.segments[1].wal_generation, 4);
}

#[test]
fn test_backup_manifest_pitr_fields_backward_compatible_with_standard_restore() {
    let data = TempDirGuard::new("pitr_compat_data");
    let backup = TempDirGuard::new("pitr_compat_backup");
    let target = TempDirGuard::new("pitr_compat_target");

    {
        let mut s = Session::open(data.path()).expect("seed");
        exec_ok(
            &mut s,
            "CREATE TABLE t (id INT PRIMARY KEY, name VARCHAR(32));",
        );
        exec_ok(&mut s, "INSERT INTO t VALUES (1, 'ok');");
        s.flush().expect("flush");
    }

    let manifest = backup_data_dir(data.path(), backup.path()).expect("backup");
    assert!(manifest.backup_lsn.is_some());
    assert!(manifest.wal_generation.is_some());
    assert!(manifest.backup_ts_us.is_some());

    // Existing standard `restore_backup` must continue working seamlessly with the extended manifest!
    let rep = restore_backup(backup.path(), target.path()).expect("standard restore");
    assert!(rep.verified);
    assert_eq!(rep.total_rows, 1);
}

#[test]
fn test_pitr_restore_skips_pre_backup_archived_generations_cleanly() {
    let data = TempDirGuard::new("pitr_pregen_data");
    let backup = TempDirGuard::new("pitr_pregen_backup");
    let archive = TempDirGuard::new("pitr_pregen_archive");
    let target = TempDirGuard::new("pitr_pregen_target");

    // 1. Archive is ALREADY active BEFORE the base backup is taken (gens 1 & 2 archived pre-backup).
    {
        let mut s = open_archiving_session(data.path(), archive.path());
        exec_ok(
            &mut s,
            "CREATE TABLE events (id INT PRIMARY KEY, tag VARCHAR(32));",
        );
        exec_ok(&mut s, "INSERT INTO events VALUES (1, 'pre_backup_gen1');");
        s.flush().expect("cp gen 1");
        exec_ok(&mut s, "INSERT INTO events VALUES (2, 'pre_backup_gen2');");
        s.flush().expect("cp gen 2");
    }

    // 2. Take base backup at gen 3!
    let manifest = backup_data_dir(data.path(), backup.path()).expect("backup at gen 3");
    assert_eq!(manifest.wal_generation, Some(3));

    // 3. Continue archiving post-backup gens 3 & 4 into the SAME archive directory!
    let lsn_after_gen3;
    {
        let mut s = open_archiving_session(data.path(), archive.path());
        exec_ok(&mut s, "INSERT INTO events VALUES (3, 'post_backup_gen3');");
        lsn_after_gen3 = s
            .catalog()
            .persistent_store()
            .expect("wal")
            .wal_metrics()
            .synced_lsn;
        s.flush().expect("cp gen 3");
        exec_ok(
            &mut s,
            "INSERT INTO events VALUES (4, 'post_backup_gen4_skip');",
        );
        s.flush().expect("cp gen 4");
    }

    let arch_rep = verify_wal_archive_dir(archive.path()).expect("verify all 4 gens");
    assert!(arch_rep.verified);
    assert_eq!(arch_rep.segments.len(), 4);

    // 4. PITR restore to lsn_after_gen3 skips pre-backup gens 1 & 2 and replays only gen 3!
    let rep = restore_backup_pitr(
        backup.path(),
        archive.path(),
        target.path(),
        &PitrRestoreOptions::to_lsn(lsn_after_gen3, true),
    )
    .expect("PITR restore with pre-backup archive segments");
    assert!(rep.verified);
    assert_eq!(rep.recovery.segments_replayed, 1);
    assert_eq!(rep.recovery.replayed_txs, 1);
    assert_eq!(rep.recovery.skipped_txs_after_target, 1);

    let mut restored = Session::open(target.path()).expect("open restored");
    let rows = query_rows(&mut restored, "SELECT id, tag FROM events ORDER BY id;");
    assert_eq!(
        rows,
        vec![
            vec![Value::Int(1), Value::Text("pre_backup_gen1".into())],
            vec![Value::Int(2), Value::Text("pre_backup_gen2".into())],
            vec![Value::Int(3), Value::Text("post_backup_gen3".into())],
        ]
    );
}

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_rustsql"))
}

fn cli_ok(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn cli_fails(output: Output, expected_code: i32, message: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(expected_code), "{stderr}");
    assert!(stderr.contains(message), "{stderr}");
}

fn restore_command(backup: &Path, target: &Path) -> Command {
    let mut cmd = cli();
    cmd.arg("restore")
        .arg("--backup-dir")
        .arg(backup)
        .arg("--target-dir")
        .arg(target);
    cmd
}

fn archive_command(subcommand: &str, archive: &Path) -> Command {
    let mut cmd = cli();
    cmd.arg(subcommand).arg("--wal-archive").arg(archive);
    cmd
}

fn serve_command(data: &Path, archive: &Path) -> Command {
    let mut cmd = cli();
    cmd.args([
        "serve",
        "--port",
        "0",
        "--user",
        "lab",
        "--database",
        "pitrdb",
        "--data-dir",
    ])
    .arg(data)
    .arg("--wal-archive-dir")
    .arg(archive)
    .env("RUSTSQL_PASSWORD", "pitr-test-password");
    cmd
}

struct RunningServer(Child);

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn cli_serve_insert(data: &Path, archive: &Path) {
    use rustsql::protocol::{
        CLIENT_PLUGIN_AUTH, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION, COM_QUERY,
        compute_caching_sha2_scramble, read_packet, write_packet,
    };
    let mut child = RunningServer(
        serve_command(data, archive)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, recv) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut ready = String::new();
        let result = BufReader::new(stdout).read_line(&mut ready).map(|_| ready);
        let _ = send.send(result);
    });
    let timeout = Duration::from_secs(10);
    let ready = recv.recv_timeout(timeout).unwrap().unwrap();
    let port: u16 = ready
        .split_once("\"port\":")
        .unwrap()
        .1
        .split(',')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    let (_, greeting) = read_packet(&mut stream, 4096).unwrap().unwrap();
    let nonce_start = greeting[1..].iter().position(|b| *b == 0).unwrap() + 6;
    let mut nonce = [0; 20];
    nonce[..8].copy_from_slice(&greeting[nonce_start..nonce_start + 8]);
    nonce[8..].copy_from_slice(&greeting[nonce_start + 27..nonce_start + 39]);
    let caps = CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH;
    let mut auth = caps.to_le_bytes().to_vec();
    auth.extend_from_slice(&4096u32.to_le_bytes());
    auth.push(45);
    auth.resize(32, 0);
    auth.extend_from_slice(b"lab\0\x20");
    auth.extend_from_slice(&compute_caching_sha2_scramble("pitr-test-password", &nonce));
    auth.extend_from_slice(b"caching_sha2_password\0");
    write_packet(&mut stream, 1, &auth).unwrap();
    assert_eq!(read_packet(&mut stream, 4096).unwrap().unwrap().1, [1, 3]);
    assert_eq!(read_packet(&mut stream, 4096).unwrap().unwrap().1[0], 0);
    let mut query = vec![COM_QUERY];
    query.extend_from_slice(b"INSERT INTO pitrdb.stock VALUES (4)");
    write_packet(&mut stream, 0, &query).unwrap();
    let (_, reply) = read_packet(&mut stream, 4096).unwrap().unwrap();
    assert_eq!(reply[0], 0, "{}", String::from_utf8_lossy(&reply));
}

#[test]
fn cli_pitr_restores_live_commits_by_time_lsn_and_tx_and_manages_archive() {
    let root = TempDirGuard::new("cli_pitr");
    let data = root.path().join("data");
    let backup = root.path().join("backup");
    let archive = root.path().join("archive");
    {
        let mut seed = Session::open(&data).unwrap();
        exec_ok(&mut seed, "CREATE DATABASE pitrdb");
        exec_ok(&mut seed, "CREATE TABLE pitrdb.stock (id INT PRIMARY KEY)");
        exec_ok(&mut seed, "INSERT INTO pitrdb.stock VALUES (1)");
        seed.flush().unwrap();
    }
    cli_ok(
        cli()
            .arg("backup")
            .arg("--data-dir")
            .arg(&data)
            .arg("--output")
            .arg(&backup)
            .output()
            .unwrap(),
    );
    {
        let mut config =
            ServerConfig::new(0, "lab", "pitr-test-password", "pitrdb").with_data_dir(&data);
        config.wal_archive_dir = Some(archive.clone());
        let server = LoopbackServer::bind(config).unwrap();
        let mut session =
            Session::with_shared_catalog(SessionConfig::default(), server.catalog().clone());
        for sql in [
            "INSERT INTO pitrdb.stock VALUES (2)",
            "INSERT INTO pitrdb.stock VALUES (3)",
        ] {
            exec_ok(&mut session, sql);
            session.flush().unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    cli_serve_insert(&data, &archive);
    let live_wal = data.join(WAL_FILE_NAME);
    let live = inspect_wal_bytes(&fs::read(&live_wal).unwrap()).unwrap();
    assert_eq!(live.committed_txs, 1);
    assert!(live.last_commit_ts_us.is_some());

    let segments = list_archived_segments(&archive).unwrap();
    assert_eq!(segments.len(), 2);
    assert!(
        segments
            .iter()
            .all(|seg| seg.ended_with_checkpoint && !seg.has_untimestamped_commits)
    );
    let first_time = segments[0].last_commit_ts_us.unwrap();
    assert!(first_time < segments[1].first_commit_ts_us.unwrap());
    let first_lsn = segments[0].last_commit_lsn.to_string();
    let second_lsn = segments[1].last_commit_lsn.to_string();
    let first_time = rustsql::types::format_datetime(first_time).replace(' ', "T") + "Z";
    for (label, options, count) in [
        ("time", vec!["--target-time", &first_time], 2),
        ("lsn", vec!["--target-lsn", &first_lsn], 2),
        (
            "exclusive",
            vec!["--target-lsn", &second_lsn, "--exclusive"],
            2,
        ),
        ("tx", vec!["--target-tx", "1"], 2),
        ("latest", vec!["--live-wal", live_wal.to_str().unwrap()], 4),
    ] {
        let target = root.path().join(label);
        let stdout = cli_ok(
            restore_command(&backup, &target)
                .arg("--wal-archive")
                .arg(&archive)
                .args(options)
                .output()
                .unwrap(),
        );
        assert!(stdout.contains("verified: true"), "{stdout}");
        let mut session = Session::open(target).unwrap();
        assert_eq!(
            query_rows(&mut session, "SELECT id FROM pitrdb.stock ORDER BY id"),
            (1..=count)
                .map(|id| vec![Value::Int(id)])
                .collect::<Vec<_>>(),
            "{label}",
        );
    }
    let verified = cli_ok(
        archive_command("archive-verify", &archive)
            .output()
            .unwrap(),
    );
    assert!(verified.contains("segments: 2"));
    let pruned = cli_ok(
        archive_command("archive-prune", &archive)
            .arg("--retain-from-lsn")
            .arg(segments[1].first_lsn.to_string())
            .output()
            .unwrap(),
    );
    assert!(pruned.contains("retained_segments: 1"));
    assert_eq!(list_archived_segments(&archive).unwrap(), segments[1..]);
}

#[test]
fn cli_pitr_rejects_conflicting_flags_and_missing_or_corrupt_archive() {
    let root = TempDirGuard::new("cli_fail_closed");
    let data = root.path().join("data");
    let backup = root.path().join("backup");
    let archive = root.path().join("archive");
    let target = root.path().join("target");
    cli_fails(
        restore_command(&backup, &target)
            .arg("--wal-archive")
            .arg(&archive)
            .args(["--target-lsn=1", "--target-time=2026-12-17T00:00:00Z"])
            .output()
            .unwrap(),
        2,
        "mutually exclusive",
    );
    cli_fails(
        restore_command(&backup, &target)
            .arg("--target-lsn=1")
            .output()
            .unwrap(),
        2,
        "require --wal-archive",
    );
    cli_fails(
        restore_command(&backup, &target)
            .arg("--wal-archive")
            .arg(&archive)
            .arg("--exclusive")
            .output()
            .unwrap(),
        2,
        "requires a recovery target",
    );
    {
        let mut s = Session::open(&data).unwrap();
        exec_ok(&mut s, "CREATE TABLE stock (id INT PRIMARY KEY)");
        s.flush().unwrap();
    }
    cli_ok(
        cli()
            .arg("backup")
            .arg("--data-dir")
            .arg(&data)
            .arg("--output")
            .arg(&backup)
            .output()
            .unwrap(),
    );
    let restore = || {
        restore_command(&backup, &target)
            .arg("--wal-archive")
            .arg(&archive)
            .output()
            .unwrap()
    };
    cli_fails(restore(), 1, "does not exist");
    assert!(!target.exists());

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO stock VALUES (1)");
        s.flush().unwrap();
    }
    let [meta] = list_archived_segments(&archive)
        .unwrap()
        .try_into()
        .unwrap();
    let segment = archive.join(&meta.file_name);
    let mut bytes = fs::read(&segment).unwrap();
    bytes[WAL_HEADER_SIZE] ^= 1;
    fs::write(&segment, &bytes).unwrap();

    cli_fails(restore(), 1, "SHA-256");
    cli_fails(
        archive_command("archive-verify", &archive)
            .output()
            .unwrap(),
        1,
        "SHA-256",
    );
    cli_fails(
        archive_command("archive-prune", &archive)
            .arg("--retain-from-lsn")
            .arg(u64::MAX.to_string())
            .output()
            .unwrap(),
        1,
        "SHA-256",
    );
    assert!(!target.exists());
    assert_eq!(fs::read(segment).unwrap(), bytes);

    let bad_dir = root.path().join("not-a-directory");
    fs::write(&bad_dir, b"file").unwrap();
    cli_fails(
        serve_command(&data, &bad_dir).output().unwrap(),
        2,
        "failed to start loopback server",
    );
}

#[test]
fn archive_failure_halts_further_live_writes_and_preserves_commit() {
    let root = TempDirGuard::new("archive_failure");
    let archive = root.path().join("archive");
    let data = root.path().join("data");
    let mut session = open_archiving_session(&data, &archive);
    exec_ok(&mut session, "CREATE TABLE stock (id INT PRIMARY KEY)");
    exec_ok(&mut session, "INSERT INTO stock VALUES (1)");
    fs::remove_dir(&archive).unwrap();
    fs::write(&archive, b"file blocks WAL archiving").unwrap();

    assert!(session.flush().is_err());
    let wal_path = data.join(WAL_FILE_NAME);
    let before = fs::read(&wal_path).unwrap();
    let summary = inspect_wal_bytes(&before).unwrap();
    assert_eq!(summary.committed_txs, 2);
    assert!(summary.ended_with_checkpoint);
    assert!(session.execute_one("INSERT INTO stock VALUES (2)").is_err());
    assert_eq!(fs::read(wal_path).unwrap(), before);
    drop(session);

    // Simulate interruption after the segment was published but before its sidecar or recycle.
    fs::remove_file(&archive).unwrap();
    fs::create_dir(&archive).unwrap();
    fs::write(
        archive.join(wal_archive_file_name(summary.wal_generation)),
        &before[..summary.valid_bytes],
    )
    .unwrap();

    let mut reopened = open_archiving_session(&data, &archive);
    let report = verify_wal_archive_dir(&archive).unwrap();
    assert!(report.verified);
    assert_eq!(report.segments.len(), 1);
    let header =
        WalHeader::decode_and_verify(&fs::read(data.join(WAL_FILE_NAME)).unwrap()).unwrap();
    assert_eq!(header.wal_generation, summary.wal_generation + 1);
    assert_eq!(
        query_rows(&mut reopened, "SELECT id FROM stock"),
        vec![vec![Value::Int(1)]]
    );
    exec_ok(&mut reopened, "INSERT INTO stock VALUES (3)");
    reopened.flush().unwrap();
    assert!(verify_wal_archive_dir(&archive).unwrap().verified);
}

#[test]
fn test_cli_backup_with_wal_archive_preserves_continuous_pitr_chain() {
    let root = TempDirGuard::new("cli_backup_arch_chain");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let backup0 = root.path().join("backup0");
    let backup1 = root.path().join("backup1");
    let target_from_b0 = root.path().join("target_b0");
    let target_from_b1 = root.path().join("target_b1");

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(
            &mut s,
            "CREATE TABLE ledger (id INT PRIMARY KEY, note VARCHAR(32))",
        );
        exec_ok(&mut s, "INSERT INTO ledger VALUES (1, 'seed')");
        s.flush().unwrap();
    }
    // Base backup B0 (with --wal-archive-dir): verifies backup prints backup_lsn & wal_generation.
    let b0_out = cli()
        .args(["backup", "--data-dir"])
        .arg(&data)
        .arg("--output")
        .arg(&backup0)
        .arg("--wal-archive-dir")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(b0_out.status.success(), "B0 backup failed: {b0_out:?}");
    let b0_stdout = String::from_utf8_lossy(&b0_out.stdout);
    assert!(
        b0_stdout.contains("backup_lsn:"),
        "missing backup_lsn: {b0_stdout}"
    );
    assert!(
        b0_stdout.contains("wal_generation:"),
        "missing wal_generation: {b0_stdout}"
    );

    // Write uncheckpointed commits into live WAL (simulating SIGINT stop before checkpoint!).
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(
            &mut s,
            "INSERT INTO ledger VALUES (2, 'uncheckpointed_before_b1')",
        );
        // Intentionally drop WITHOUT flush!
    }

    // Take backup B1 WITH `--wal-archive-dir` — MUST archive the pending generation cleanly!
    let b1_out = cli()
        .args(["backup", "--data-dir"])
        .arg(&data)
        .arg("--output")
        .arg(&backup1)
        .arg("--wal-archive-dir")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(b1_out.status.success(), "B1 backup failed: {b1_out:?}");

    // Write post-B1 commit and checkpoint into the SAME archive.
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO ledger VALUES (3, 'after_b1')");
        s.flush().unwrap();
    }

    // Archive MUST have zero gaps and BOTH B0 and B1 must restore cleanly!
    let arch_rep = verify_wal_archive_dir(&archive).unwrap();
    assert!(
        arch_rep.verified,
        "archive must remain gap-free after backup --wal-archive-dir: {arch_rep:?}"
    );
    assert!(arch_rep.missing_generations.is_empty());

    let rep_b0 = restore_backup_pitr(
        &backup0,
        &archive,
        &target_from_b0,
        &PitrRestoreOptions::latest(),
    )
    .expect("PITR from earlier backup B0 must succeed without gaps");
    assert_eq!(rep_b0.total_rows, 3);

    let rep_b1 = restore_backup_pitr(
        &backup1,
        &archive,
        &target_from_b1,
        &PitrRestoreOptions::latest(),
    )
    .expect("PITR from newer backup B1 must succeed");
    assert_eq!(rep_b1.total_rows, 3);
}

#[test]
fn test_pitr_empty_archive_with_live_wal_tail_and_auth_preservation() {
    let root = TempDirGuard::new("pitr_empty_arch_auth");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let backup = root.path().join("backup");
    let target = root.path().join("target");
    fs::create_dir_all(&archive).unwrap();

    // Seed database + create `rustsql.auth` via LoopbackServer.
    {
        let cfg = rustsql::ServerConfig::new(0, "admin", "AdminSecret#1", "appdb")
            .with_data_dir(&data)
            .with_wal_archive_dir(&archive);
        let mut srv = rustsql::LoopbackServer::bind(cfg).expect("bind server");
        let mut s = Session::with_shared_catalog(
            SessionConfig {
                database: Some("appdb".to_owned()),
                ..SessionConfig::default()
            },
            srv.catalog().clone(),
        );
        exec_ok(&mut s, "CREATE TABLE kv (k INT PRIMARY KEY, v VARCHAR(32))");
        exec_ok(&mut s, "INSERT INTO kv VALUES (1, 'base')");
        srv.shutdown();
    }
    assert!(data.join("rustsql.auth").exists());
    let base_manifest = rustsql::backup_data_dir_with_wal_archive(&data, &backup, Some(&archive))
        .expect("base backup");
    assert!(base_manifest.file_sha256.contains_key("rustsql.auth"));

    // Clear archive to test empty-archive + live-WAL-only recovery!
    for entry in fs::read_dir(&archive).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "USE appdb");
        exec_ok(&mut s, "INSERT INTO kv VALUES (2, 'live_only')");
        // Drop without flushing -> archive stays empty, commit is ONLY in live WAL!
    }
    assert!(list_archived_segments(&archive).unwrap().is_empty());

    let rep = restore_backup_pitr(
        &backup,
        &archive,
        &target,
        &PitrRestoreOptions::latest().with_live_wal(data.join(WAL_FILE_NAME)),
    )
    .expect("PITR restore with empty archive + live WAL must succeed");
    assert!(rep.verified);
    assert_eq!(rep.recovery.replayed_txs, 1);
    assert!(
        target.join("rustsql.auth").exists(),
        "rustsql.auth must be preserved"
    );

    let mut restored = Session::open(&target).unwrap();
    exec_ok(&mut restored, "USE appdb");
    assert_eq!(
        query_rows(&mut restored, "SELECT k, v FROM kv ORDER BY k"),
        vec![
            vec![Value::Int(1), Value::Text("base".into())],
            vec![Value::Int(2), Value::Text("live_only".into())],
        ]
    );
}

#[test]
fn test_cli_pitr_hardening_overlap_and_gap_exit_codes() {
    let root = TempDirGuard::new("cli_pitr_hardening");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let backup = root.path().join("backup");

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO t VALUES (1)");
        s.flush().unwrap();
    }
    rustsql::backup_data_dir_with_wal_archive(&data, &backup, Some(&archive)).unwrap();
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO t VALUES (2)");
        s.flush().unwrap();
        exec_ok(&mut s, "INSERT INTO t VALUES (3)");
        s.flush().unwrap();
        exec_ok(&mut s, "INSERT INTO t VALUES (4)");
        s.flush().unwrap();
    }

    // 1. Non-existent target_dir nested inside backup_dir or archive_dir MUST be rejected!
    let err_in_backup = restore_backup_pitr(
        &backup,
        &archive,
        backup.join("nested_nonexistent"),
        &PitrRestoreOptions::latest(),
    )
    .expect_err("target inside backup_dir must fail");
    assert!(err_in_backup.to_string().contains("overlap"));

    let err_in_archive = restore_backup_pitr(
        &backup,
        &archive,
        archive.join("nested_nonexistent"),
        &PitrRestoreOptions::latest(),
    )
    .expect_err("target inside archive_dir must fail");
    assert!(err_in_archive.to_string().contains("overlap"));

    // 2. `--wal-archive-dir` overlapping `--data-dir` or missing `--data-dir` MUST fail!
    cli_fails(
        serve_command(&data, &data.join("sub_archive"))
            .output()
            .unwrap(),
        2,
        "must not overlap",
    );
    cli_fails(
        cli()
            .env("RUSTSQL_PASSWORD", "AdminSecret#1")
            .args([
                "serve",
                "--port",
                "0",
                "--user",
                "admin",
                "--database",
                "app",
                "--wal-archive-dir",
            ])
            .arg(&archive)
            .output()
            .unwrap(),
        2,
        "--data-dir",
    );

    // 3. CLI flag validation: `--target-tx 0`, `--retain-from-lsn 0`, trailing-dot timestamp,
    //    `--live-wal` / `--exclusive` without `--wal-archive`, and non-empty target refusal.
    let target = root.path().join("target_err");
    cli_fails(
        cli()
            .args(["restore", "--backup-dir"])
            .arg(&backup)
            .arg("--target-dir")
            .arg(&target)
            .arg("--wal-archive")
            .arg(&archive)
            .args(["--target-tx", "0"])
            .output()
            .unwrap(),
        2,
        "--target-tx must be at least 1",
    );
    cli_fails(
        archive_command("archive-prune", &archive)
            .args(["--retain-from-lsn", "0"])
            .output()
            .unwrap(),
        2,
        "--retain-from-lsn must be at least 1",
    );
    cli_fails(
        cli()
            .args(["restore", "--backup-dir"])
            .arg(&backup)
            .arg("--target-dir")
            .arg(&target)
            .arg("--wal-archive")
            .arg(&archive)
            .args(["--target-time", "2026-12-18T12:00:00.Z"])
            .output()
            .unwrap(),
        2,
        "empty fractional seconds",
    );
    cli_fails(
        cli()
            .args(["restore", "--backup-dir"])
            .arg(&backup)
            .arg("--target-dir")
            .arg(&target)
            .arg("--live-wal")
            .arg(data.join(WAL_FILE_NAME))
            .output()
            .unwrap(),
        2,
        "--wal-archive",
    );

    // 4. Missing-generation gap makes CLI `archive-verify` exit non-zero (1)!
    let metas = list_archived_segments(&archive).unwrap();
    let mid = metas[metas.len() / 2].wal_generation;
    fs::remove_file(archive.join(wal_archive_file_name(mid))).unwrap();
    fs::remove_file(archive.join(wal_archive_meta_name(mid))).unwrap();
    cli_fails(
        archive_command("archive-verify", &archive)
            .output()
            .unwrap(),
        1,
        "missing generations",
    );
}

#[test]
fn test_pitr_rejects_post_restart_tx_id_reset() {
    let root = TempDirGuard::new("pitr_txid_reset");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let backup = root.path().join("backup");
    let target = root.path().join("target");

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "CREATE TABLE orders (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO orders VALUES (1)");
        s.flush().unwrap();
    }
    rustsql::backup_data_dir_with_wal_archive(&data, &backup, Some(&archive)).unwrap();

    // Process 1: commits tx_id=1 and tx_id=2, then checkpoints & exits cleanly.
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO orders VALUES (2)");
        exec_ok(&mut s, "INSERT INTO orders VALUES (3)");
        s.flush().unwrap();
    }
    // Process 2 (fresh restart after empty WAL recycle): next_tx_id resets to 1, drops table!
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "DROP TABLE orders");
        s.flush().unwrap();
    }

    // Restoring with TargetTxId(2) MUST fail closed instead of replaying Process 2's tx_id=1 DROP!
    let err = restore_backup_pitr(
        &backup,
        &archive,
        &target,
        &PitrRestoreOptions::to_tx_id(2, true),
    )
    .expect_err("post-restart tx_id reset must fail closed under TargetTxId");
    assert!(
        err.to_string().contains("transaction IDs reset"),
        "expected tx_id reset error, got: {err}"
    );
    assert!(!target.exists() || fs::read_dir(&target).unwrap().next().is_none());
}

// ============================================================================
// PR #14 Devin Review Hardening Regression Tests (Findings #1 - #8)
// ============================================================================

/// Finding #1: Two independent databases with identical schema, rows, WAL generation, and LSNs
/// must never accept each other's WAL archives or live WAL tails, and every PITR restore must
/// fork onto a brand-new 128-bit timeline identity.
#[test]
fn test_pitr_rejects_foreign_database_wal_and_stamps_new_fork_timeline() {
    let root = TempDirGuard::new("pitr_foreign_timeline");
    let db1 = root.path().join("db1");
    let db2 = root.path().join("db2");
    let arch1 = root.path().join("arch1");
    let arch2 = root.path().join("arch2");
    let empty_arch = root.path().join("empty_arch");
    let b1 = root.path().join("backup1");
    let b2 = root.path().join("backup2");
    let bad_target_arch = root.path().join("bad_target_arch");
    let bad_target_live = root.path().join("bad_target_live");
    let good_fork = root.path().join("good_fork");
    fs::create_dir_all(&empty_arch).unwrap();

    // Initialize two independent databases with identical schema & seed rows.
    for (dir, arch, backup) in [(&db1, &arch1, &b1), (&db2, &arch2, &b2)] {
        {
            let mut s = open_archiving_session(dir, arch);
            exec_ok(
                &mut s,
                "CREATE TABLE kv (id INT PRIMARY KEY, val VARCHAR(32))",
            );
            exec_ok(&mut s, "INSERT INTO kv VALUES (1, 'seed')");
            s.flush().unwrap();
        }
        backup_data_dir_with_wal_archive(dir, backup, Some(arch)).unwrap();
    }

    // Apply divergent updates at matching WAL generation & LSNs on both databases.
    {
        let mut s1 = open_archiving_session(&db1, &arch1);
        exec_ok(&mut s1, "UPDATE kv SET val = 'db1_val' WHERE id = 1");
        s1.flush().unwrap();
    }
    {
        let mut s2 = open_archiving_session(&db2, &arch2);
        exec_ok(&mut s2, "UPDATE kv SET val = 'db2_val' WHERE id = 1");
        s2.flush().unwrap();
        // Also leave an uncheckpointed live tail write in db2.
        exec_ok(&mut s2, "UPDATE kv SET val = 'db2_live' WHERE id = 1");
    }

    // 1. Restoring DB1's backup against DB2's WAL archive MUST fail closed!
    let err_arch =
        restore_backup_pitr(&b1, &arch2, &bad_target_arch, &PitrRestoreOptions::latest())
            .expect_err("foreign database archive must be rejected");
    assert!(
        err_arch.to_string().contains("timeline mismatch"),
        "expected timeline mismatch error, got: {err_arch}"
    );
    assert!(!bad_target_arch.exists());

    // 2. Restoring DB1's backup with DB2's live WAL tail MUST fail closed!
    let err_live = restore_backup_pitr(
        &b1,
        &empty_arch,
        &bad_target_live,
        &PitrRestoreOptions::latest().with_live_wal(db2.join(WAL_FILE_NAME)),
    )
    .expect_err("foreign database live WAL must be rejected");
    assert!(
        err_live.to_string().contains("timeline mismatch"),
        "expected live WAL timeline mismatch error, got: {err_live}"
    );
    assert!(!bad_target_live.exists());

    // 3. Restoring DB1 with its own archive succeeds and stamps a brand-new fork timeline_id!
    let report = restore_backup_pitr(&b1, &arch1, &good_fork, &PitrRestoreOptions::latest())
        .expect("own archive restore succeeds");
    assert_eq!(report.new_timeline_id.len(), 32);

    let b1_manifest_raw = fs::read_to_string(b1.join("backup-manifest.json")).unwrap();
    assert!(
        !b1_manifest_raw.contains(&report.new_timeline_id),
        "PITR fork must receive a brand-new timeline_id distinct from source backup"
    );

    let mut fork_s = Session::open(&good_fork).unwrap();
    assert_eq!(
        query_rows(&mut fork_s, "SELECT val FROM kv WHERE id = 1"),
        vec![vec![Value::Text("db1_val".into())]]
    );
    drop(fork_s);

    // 4. Opening the PITR fork against DB1's production archive MUST fail closed!
    let err_reattach = Catalog::open_with_config(
        &good_fork,
        PersistentStoreConfig {
            wal_archive_dir: Some(arch1.clone()),
            ..PersistentStoreConfig::default()
        },
    )
    .expect_err("PITR fork must not attach to source database's archive");
    assert!(
        err_reattach.to_string().contains("timeline mismatch"),
        "expected fork-vs-archive timeline mismatch, got: {err_reattach}"
    );
}

/// Finding #2: Offline standalone `SELECT` queries must never recycle pending WAL or erase
/// recovery history; writable openers enforce persisted `rustsql.archive.json`; mismatched
/// archive dirs fail closed; and `rustsql archive-disable` cleanly archives & unbinds.
#[test]
fn test_offline_select_preserves_wal_and_persisted_archive_config_enforced() {
    let root = TempDirGuard::new("pitr_offline_select");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let other_archive = root.path().join("other_archive");
    let backup = root.path().join("backup");
    let target = root.path().join("target");

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "CREATE TABLE items (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO items VALUES (1)");
        s.flush().unwrap();
    }
    assert!(
        data.join(WAL_ARCHIVE_CONFIG_FILE).exists(),
        "opening with wal_archive_dir must persist rustsql.archive.json"
    );
    backup_data_dir_with_wal_archive(&data, &backup, Some(&archive)).unwrap();
    assert!(
        !backup.join(WAL_ARCHIVE_CONFIG_FILE).exists(),
        "backup must NOT copy rustsql.archive.json"
    );

    // Commit an insert below checkpoint threshold and stop without checkpointing.
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO items VALUES (2)");
    }
    let wal_before = fs::read(data.join(WAL_FILE_NAME)).unwrap();
    let wal_before_summary = inspect_wal_bytes(&wal_before).unwrap();
    assert_eq!(wal_before_summary.committed_txs, 1);

    // 1. Run an offline standalone `SELECT` via the CLI script runner against `--data-dir`.
    let mut child = cli()
        .arg("--data-dir")
        .arg(&data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn standalone SELECT");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"SELECT id FROM items ORDER BY id;\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "standalone SELECT failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("1\n2\n"), "unexpected stdout: {stdout}");

    // Source WAL MUST be byte-identical (not recycled, not truncated)!
    assert_eq!(
        fs::read(data.join(WAL_FILE_NAME)).unwrap(),
        wal_before,
        "offline SELECT must never touch or recycle pending WAL"
    );

    // 2. Opening with a DIFFERENT `--wal-archive-dir` MUST fail closed!
    let err_mismatch = Catalog::open_with_config(
        &data,
        PersistentStoreConfig {
            wal_archive_dir: Some(other_archive.clone()),
            ..PersistentStoreConfig::default()
        },
    )
    .expect_err("mismatched wal_archive_dir must fail closed");
    assert!(
        err_mismatch.to_string().contains("archive-disable"),
        "expected archive-disable hint, got: {err_mismatch}"
    );

    // 3. Opening via plain `Session::open(&data)` (no explicit archive flag) MUST still enforce
    //    the persisted archive config and archive pending gen 2 on flush!
    {
        let mut s = Session::open(&data).expect("plain writable open enforces persisted archive");
        exec_ok(&mut s, "INSERT INTO items VALUES (3)");
        s.flush().unwrap();
    }
    // Verify the full PITR chain from backup still has zero gaps and recovers rows 1, 2, 3!
    let verified = verify_wal_archive_dir(&archive).unwrap();
    assert!(
        verified.verified,
        "archive must remain gap-free: {verified:?}"
    );
    let report = restore_backup_pitr(&backup, &archive, &target, &PitrRestoreOptions::latest())
        .expect("PITR restore across offline-SELECT + default-open writes succeeds");
    assert!(report.verified);
    let mut restored = Session::open(&target).unwrap();
    assert_eq!(
        query_rows(&mut restored, "SELECT id FROM items ORDER BY id"),
        vec![
            vec![Value::Int(1)],
            vec![Value::Int(2)],
            vec![Value::Int(3)]
        ]
    );

    // 4. Leave another pending write, then run `rustsql archive-disable --data-dir <data>`.
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO items VALUES (4)");
    }
    let disable_out = cli_ok(
        cli()
            .args(["archive-disable", "--data-dir"])
            .arg(&data)
            .output()
            .unwrap(),
    );
    assert!(disable_out.contains("disabled: true"), "{disable_out}");
    assert!(!data.join(WAL_ARCHIVE_CONFIG_FILE).exists());
    // Pending row 4 was archived cleanly before unbinding!
    assert!(verify_wal_archive_dir(&archive).unwrap().verified);

    // Idempotent second call reports disabled: false.
    let rep2 = disable_wal_archiving(&data, false).unwrap();
    assert!(!rep2.disabled);
}

/// Finding #3: Streaming `PitrReplayer` replays multi-segment archives one segment at a time
/// with bounded memory and skips post-target segments in O(1) for early `TargetLsn`.
#[test]
fn test_pitr_streaming_replayer_multi_segment_and_early_lsn_skip() {
    let root = TempDirGuard::new("pitr_streaming");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let backup = root.path().join("backup");
    let target_early = root.path().join("target_early");
    let target_latest = root.path().join("target_latest");

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "CREATE TABLE seq (id INT PRIMARY KEY, gen INT)");
        exec_ok(&mut s, "INSERT INTO seq VALUES (0, 0)");
        s.flush().unwrap();
    }
    backup_data_dir_with_wal_archive(&data, &backup, Some(&archive)).unwrap();

    // Generate 5 post-backup archived generations.
    for g in 1..=5 {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, &format!("INSERT INTO seq VALUES ({g}, {g})"));
        s.flush().unwrap();
    }

    let arch_report = verify_wal_archive_dir(&archive).unwrap();
    assert!(arch_report.verified);
    let post_segs: Vec<_> = arch_report
        .segments
        .iter()
        .filter(|m| m.wal_generation >= 2)
        .collect();
    assert_eq!(post_segs.len(), 5);
    let early_lsn = post_segs[0].last_commit_lsn;

    // 1. Direct `PitrReplayer` streaming check: feed ONLY segment 1 bytes, verify
    //    `can_skip_remaining_segments()` becomes true, and skip segments 2..5 from metadata only!
    let direct_target = root.path().join("direct_stream");
    fs::create_dir_all(&direct_target).unwrap();
    fs::copy(backup.join("rustsql.db"), direct_target.join("rustsql.db")).unwrap();
    {
        let mut page_store = FilePageStore::open(&direct_target).unwrap();
        let mut page0 = [0u8; PAGE_SIZE];
        page_store.read_page(0, &mut page0).unwrap();
        let (sb, _) = Superblock::decode_without_size_check(&page0).unwrap();
        let mut replayer = PitrReplayer::new(
            &mut page_store,
            PitrTarget::TargetLsn {
                lsn: early_lsn,
                inclusive: true,
            },
            Some(sb.timeline_id),
        )
        .unwrap();
        let seg1_bytes = fs::read(archive.join(&post_segs[0].file_name)).unwrap();
        replayer
            .apply_segment(&mut page_store, &seg1_bytes)
            .unwrap();
        assert!(
            replayer.can_skip_remaining_segments(),
            "TargetLsn reached in segment 1 must allow O(1) metadata skipping for remaining segments"
        );
        for meta in &post_segs[1..] {
            replayer.record_skipped_verified_segment(meta).unwrap();
        }
        let rec = replayer.finish(&mut page_store, None).unwrap();
        assert_eq!(rec.segments_scanned, 5);
        assert_eq!(rec.segments_replayed, 1);
        assert_eq!(rec.replayed_txs, 1);
        assert_eq!(rec.skipped_txs_after_target, 4);
        assert_eq!(rec.stopped_at_lsn, early_lsn);
    }

    // 2. End-to-end `restore_backup_pitr` at early LSN & Latest.
    let rep_early = restore_backup_pitr(
        &backup,
        &archive,
        &target_early,
        &PitrRestoreOptions::to_lsn(early_lsn, true),
    )
    .unwrap();
    assert_eq!(rep_early.recovery.replayed_txs, 1);
    assert_eq!(rep_early.recovery.skipped_txs_after_target, 4);
    let mut s_early = Session::open(&target_early).unwrap();
    assert_eq!(
        query_rows(&mut s_early, "SELECT id FROM seq ORDER BY id"),
        vec![vec![Value::Int(0)], vec![Value::Int(1)]]
    );

    let rep_latest = restore_backup_pitr(
        &backup,
        &archive,
        &target_latest,
        &PitrRestoreOptions::latest(),
    )
    .unwrap();
    assert_eq!(rep_latest.recovery.replayed_txs, 5);
    let mut s_latest = Session::open(&target_latest).unwrap();
    assert_eq!(
        query_rows(&mut s_latest, "SELECT id FROM seq ORDER BY id"),
        (0..=5).map(|i| vec![Value::Int(i)]).collect::<Vec<_>>()
    );
}

/// Finding #4: Timestamp-based PITR MUST fail closed on legacy backups lacking `backup_ts_us`,
/// directing the operator to `--target-lsn` or a timestamped base backup, while LSN PITR works.
#[test]
fn test_pitr_rejects_target_time_on_legacy_backup_without_backup_ts_us() {
    let root = TempDirGuard::new("pitr_legacy_no_ts");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let backup = root.path().join("backup");
    let target_time = root.path().join("target_time");
    let target_lsn = root.path().join("target_lsn");

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO t VALUES (1)");
        s.flush().unwrap();
    }
    backup_data_dir_with_wal_archive(&data, &backup, Some(&archive)).unwrap();
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO t VALUES (2)");
        s.flush().unwrap();
    }

    // Strip `backup_ts_us` from backup-manifest.json to simulate a pre-Block-R1 legacy backup.
    let manifest_path = backup.join("backup-manifest.json");
    let raw = fs::read_to_string(&manifest_path).unwrap();
    let stripped: String = raw
        .lines()
        .filter(|l| !l.contains("\"backup_ts_us\""))
        .collect::<Vec<_>>()
        .join("\n")
        .replace(",\n}", "\n}");
    fs::write(&manifest_path, format!("{stripped}\n")).unwrap();

    // Timestamp-based PITR (API and CLI) MUST fail closed!
    let err = restore_backup_pitr(
        &backup,
        &archive,
        &target_time,
        &PitrRestoreOptions::to_time_us(
            parse_pitr_timestamp_utc("2020-01-01 00:00:00").unwrap(),
            true,
        ),
    )
    .expect_err("TargetTimeUs on legacy backup without backup_ts_us must fail closed");
    assert!(
        err.to_string().contains("backup_ts_us") && err.to_string().contains("--target-lsn"),
        "unexpected error: {err}"
    );
    assert!(!target_time.exists());

    cli_fails(
        restore_command(&backup, &target_time)
            .arg("--wal-archive")
            .arg(&archive)
            .arg("--target-time=2020-01-01T00:00:00Z")
            .output()
            .unwrap(),
        1,
        "backup_ts_us",
    );

    // LSN-based PITR on that exact same legacy backup still succeeds!
    let segs = list_archived_segments(&archive).unwrap();
    let post_lsn = segs.last().unwrap().last_commit_lsn;
    let ok = restore_backup_pitr(
        &backup,
        &archive,
        &target_lsn,
        &PitrRestoreOptions::to_lsn(post_lsn, true),
    )
    .expect("TargetLsn on legacy backup without backup_ts_us must succeed");
    assert!(ok.verified);
}

/// Finding #5: Live WAL snapshots publish as non-colliding `wal-{gen}.live.wal` recovery tails
/// usable via `--live-wal` without blocking subsequent checkpoints or quiescent backups!
#[test]
fn test_live_wal_snapshot_does_not_block_subsequent_checkpoints_or_backups() {
    let root = TempDirGuard::new("pitr_live_snap_no_block");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let backup1 = root.path().join("backup1");
    let backup2 = root.path().join("backup2");
    let target_from_snap = root.path().join("target_from_snap");

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "CREATE TABLE ledger (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO ledger VALUES (1)");
        s.flush().unwrap();
    }
    backup_data_dir_with_wal_archive(&data, &backup1, Some(&archive)).unwrap();

    // Commit uncheckpointed write in gen 2, then take a live snapshot into the ACTIVE archive!
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO ledger VALUES (2)");
    }
    let snap = archive_live_wal_snapshot(&data, &archive).expect("live snapshot succeeds");
    assert_eq!(snap.wal_generation, 2);
    assert_eq!(snap.file_name, wal_live_snapshot_file_name(2));

    // Restore using the `.live.wal` snapshot via `--live-wal` recovers row 2!
    let rep = restore_backup_pitr(
        &backup1,
        &archive,
        &target_from_snap,
        &PitrRestoreOptions::latest().with_live_wal(archive.join(&snap.file_name)),
    )
    .expect("restore with .live.wal recovery tail succeeds");
    assert!(rep.verified);
    let mut s_snap = Session::open(&target_from_snap).unwrap();
    assert_eq!(
        query_rows(&mut s_snap, "SELECT id FROM ledger ORDER BY id"),
        vec![vec![Value::Int(1)], vec![Value::Int(2)]]
    );

    // Taking a quiescent backup (which checkpoints gen 2 into the SAME active archive!) MUST
    // succeed cleanly with zero divergent-collision error!
    backup_data_dir_with_wal_archive(&data, &backup2, Some(&archive))
        .expect("subsequent quiescent backup must not collide with .live.wal snapshot");

    // Subsequent live writes and checkpoints continue cleanly on gen 3!
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO ledger VALUES (3)");
        s.flush().expect("post-snapshot checkpoint gen 3 succeeds");
    }
    let arch_rep = verify_wal_archive_dir(&archive).unwrap();
    assert!(arch_rep.verified);
    assert_eq!(
        arch_rep
            .segments
            .iter()
            .map(|m| m.wal_generation)
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
}

/// Finding #6: When an automatic post-commit checkpoint fails during WAL archiving, the already-
/// committed triggering SQL write MUST still return `Ok` (preventing duplicate client retries),
/// while the storage engine halts immediately so subsequent writes fail and explicit `flush()`
/// returns `Err`.
#[test]
fn test_auto_checkpoint_archive_failure_preserves_committed_write_ok_and_halts_subsequent() {
    let root = TempDirGuard::new("pitr_auto_cp_halt");
    let data = root.path().join("data");
    let archive = root.path().join("archive");

    let cfg = PersistentStoreConfig {
        wal_archive_dir: Some(archive.clone()),
        // Tiny WAL threshold so the 2nd insert triggers an automatic post-commit checkpoint!
        checkpoint_wal_bytes: 16 * 1024,
        ..PersistentStoreConfig::default()
    };
    let catalog = Catalog::open_with_config(&data, cfg.clone()).unwrap();
    let mut session = Session::with_owned_catalog(SessionConfig::default(), catalog);
    exec_ok(
        &mut session,
        "CREATE TABLE counters (id INT PRIMARY KEY, n INT NOT NULL)",
    );
    exec_ok(&mut session, "INSERT INTO counters VALUES (1, 10)");
    session.flush().unwrap();

    // Sabotage the archive destination so the next checkpoint's WAL archive step fails!
    fs::remove_dir_all(&archive).unwrap();
    fs::write(&archive, b"archive disk full / blocked").unwrap();

    // Perform updates until an automatic post-commit checkpoint triggers and fails archiving!
    for step in 1..=32 {
        let sql = "UPDATE counters SET n = n + 1 WHERE id = 1";
        let res = session.execute_one(sql);
        let halted =
            session.with_catalog(|c| c.persistent_store().is_some_and(|s| s.wal_metrics().halted));
        if halted {
            // The triggering write MUST have returned Ok (it was already committed before auto-cp!).
            assert!(
                res.is_ok(),
                "triggering write #{step} must return Ok even when post-commit auto-checkpoint fails: {res:?}"
            );
            // Verify subsequent writes fail closed with WalHalted!
            let next_err = session
                .execute_one("UPDATE counters SET n = n + 1 WHERE id = 1")
                .expect_err("write after auto-checkpoint halt must fail");
            assert!(
                next_err.to_string().to_lowercase().contains("halt"),
                "expected halt error on subsequent write, got: {next_err}"
            );
            // Explicit flush() MUST still report the error!
            assert!(
                session.flush().is_err(),
                "explicit flush() must still return Err when halted"
            );
            // Verify counter value was incremented exactly `step` times (not lost or doubled).
            assert_eq!(
                query_rows(&mut session, "SELECT n FROM counters WHERE id = 1"),
                vec![vec![Value::Int(10 + step)]]
            );
            // Restore archive dir, reopen cleanly, and verify durability of the triggering write!
            drop(session);
            fs::remove_file(&archive).unwrap();
            fs::create_dir_all(&archive).unwrap();
            let mut reopened = Session::open(&data).unwrap();
            assert_eq!(
                query_rows(&mut reopened, "SELECT n FROM counters WHERE id = 1"),
                vec![vec![Value::Int(10 + step)]]
            );
            return;
        }
        assert!(res.is_ok(), "pre-trigger write #{step} failed: {res:?}");
    }
    panic!("expected auto-checkpoint threshold to trigger within 32 updates");
}

/// Finding #7: An interrupted `prune_wal_archive` (leaving `.prune-in-progress` and an orphan
/// `.wal` file without `.meta.json`) must NOT block archive verification, PITR restore on later
/// generations, or subsequent prune retries that finish the cleanup.
#[test]
fn test_interrupted_prune_marker_allows_verify_restore_and_retry_cleanup() {
    let root = TempDirGuard::new("pitr_interrupted_prune");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let backup_at_gen3 = root.path().join("backup_gen3");
    let target = root.path().join("target");

    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "CREATE TABLE events (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO events VALUES (1)");
        s.flush().unwrap(); // gen 1
        exec_ok(&mut s, "INSERT INTO events VALUES (2)");
        s.flush().unwrap(); // gen 2
    }
    // Base backup at gen 3 boundary.
    backup_data_dir_with_wal_archive(&data, &backup_at_gen3, Some(&archive)).unwrap();
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "INSERT INTO events VALUES (3)");
        s.flush().unwrap(); // gen 3
        exec_ok(&mut s, "INSERT INTO events VALUES (4)");
        s.flush().unwrap(); // gen 4
    }

    // Simulate crash mid-prune of gens 1..=2: marker written, gen 1 deleted, gen 2's `.meta.json`
    // deleted, orphan `wal-00000000000000000002.wal` still on disk!
    fs::write(
        archive.join(".prune-in-progress"),
        "{\n  \"format_version\": 1,\n  \"max_pruned_gen\": 2\n}\n",
    )
    .unwrap();
    fs::remove_file(archive.join(wal_archive_meta_name(1))).unwrap();
    fs::remove_file(archive.join(wal_archive_file_name(1))).unwrap();
    fs::remove_file(archive.join(wal_archive_meta_name(2))).unwrap();
    assert!(archive.join(wal_archive_file_name(2)).exists());

    // 1. Read-only verify MUST succeed on surviving gens [3, 4]!
    let ver = verify_wal_archive_dir(&archive).expect("verify ignores interrupted prune prefix");
    assert!(ver.verified);
    assert_eq!(
        ver.segments
            .iter()
            .map(|m| m.wal_generation)
            .collect::<Vec<_>>(),
        vec![3, 4]
    );

    // 2. PITR restore from backup_at_gen3 MUST succeed cleanly despite orphan gen 2 `.wal`!
    let rep = restore_backup_pitr(
        &backup_at_gen3,
        &archive,
        &target,
        &PitrRestoreOptions::latest(),
    )
    .expect("restore succeeds despite interrupted earlier prune");
    assert!(rep.verified);
    let mut restored = Session::open(&target).unwrap();
    assert_eq!(
        query_rows(&mut restored, "SELECT id FROM events ORDER BY id"),
        vec![
            vec![Value::Int(1)],
            vec![Value::Int(2)],
            vec![Value::Int(3)],
            vec![Value::Int(4)]
        ]
    );

    // 3. Re-running `prune_wal_archive_dir` cleans up the leftover orphan gen 2 `.wal` and marker!
    let gen4_first = ver.segments[1].first_lsn;
    let pruned =
        prune_wal_archive_dir(&archive, gen4_first).expect("retry prune completes cleanly");
    assert_eq!(pruned.removed_generations, vec![3]);
    assert_eq!(pruned.retained_segments, 1);
    assert!(!archive.join(wal_archive_file_name(2)).exists());
    assert!(!archive.join(".prune-in-progress").exists());
    let final_ver = verify_wal_archive_dir(&archive).unwrap();
    assert!(final_ver.verified);
    assert_eq!(final_ver.segments.len(), 1);
    assert_eq!(final_ver.segments[0].wal_generation, 4);
}

/// Finding #8: Deeply nested non-existent archive paths are created durably (`create_dir_all_durable`),
/// work seamlessly across archiving and live snapshots, and fail closed when a regular file blocks.
#[test]
fn test_durable_nested_archive_dir_creation_and_file_collision_failure() {
    let root = TempDirGuard::new("pitr_durable_mkdir");
    let data = root.path().join("data");
    let nested_archive = root
        .path()
        .join("vol")
        .join("nested")
        .join("deep")
        .join("archive");
    let nested_snap = root.path().join("snap_vol").join("tails");
    assert!(!nested_archive.exists());

    {
        let mut s = open_archiving_session(&data, &nested_archive);
        exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO t VALUES (1)");
        s.flush().unwrap();
        exec_ok(&mut s, "INSERT INTO t VALUES (2)");
    }

    assert!(nested_archive.is_dir());
    assert!(verify_wal_archive_dir(&nested_archive).unwrap().verified);

    let snap = archive_live_wal_snapshot(&data, &nested_snap)
        .expect("live snapshot durably creates nested dirs");
    assert!(nested_snap.join(&snap.file_name).exists());

    // Regular file at target path MUST fail closed in `create_dir_all_durable`.
    let blocker = root.path().join("blocker_file");
    fs::write(&blocker, b"not a dir").unwrap();
    assert!(
        create_dir_all_durable(&blocker).is_err(),
        "create_dir_all_durable must reject non-directory file"
    );

    // Ensure `format_timeline_id_hex` helper works as expected in public exports.
    assert!(format_timeline_id_hex([0u8; 16]).is_none());
}

// ============================================================================
// PR #14 Devin Review Round-2 Hardening Regression Tests (Findings R2-1 - R2-6)
// ============================================================================

/// Finding R2-1: Torn Page 0 superblock on an archive-bound database must still recover cleanly
/// from a matching synced WAL Page 0 FPI, while rejecting a mismatched foreign WAL without
/// mutating `rustsql.db` or publishing to the archive.
#[test]
fn test_torn_page0_recovers_with_matching_wal_and_rejects_foreign_wal_on_archive_bound_db() {
    let root = TempDirGuard::new("pitr_torn_p0");
    let data = root.path().join("data");
    let archive = root.path().join("archive");
    let foreign_data = root.path().join("foreign_data");
    let foreign_archive = root.path().join("foreign_archive");

    // 1. Create archive-bound DB, checkpoint seed, then commit an uncheckpointed write so
    //    `rustsql.wal` contains a committed Page 0 FPI with matching timeline_id.
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(
            &mut s,
            "CREATE TABLE docs (id INT PRIMARY KEY, body VARCHAR(32))",
        );
        exec_ok(&mut s, "INSERT INTO docs VALUES (1, 'seed')");
        s.flush().unwrap();
        exec_ok(&mut s, "INSERT INTO docs VALUES (2, 'in_wal')");
    }
    let good_wal = fs::read(data.join(WAL_FILE_NAME)).unwrap();

    // Also build a foreign DB with its own uncheckpointed WAL carrying a different timeline_id.
    {
        let mut sf = open_archiving_session(&foreign_data, &foreign_archive);
        exec_ok(
            &mut sf,
            "CREATE TABLE docs (id INT PRIMARY KEY, body VARCHAR(32))",
        );
        exec_ok(&mut sf, "INSERT INTO docs VALUES (1, 'foreign_seed')");
        sf.flush().unwrap();
        exec_ok(&mut sf, "INSERT INTO docs VALUES (2, 'foreign_wal')");
    }
    let foreign_wal = fs::read(foreign_data.join(WAL_FILE_NAME)).unwrap();

    // Tear Page 0 on `data/rustsql.db` (simulating power loss mid-checkpoint Page 0 write).
    let db_path = data.join("rustsql.db");
    let mut torn_db = fs::read(&db_path).unwrap();
    for b in &mut torn_db[16..128] {
        *b ^= 0xA5;
    }
    fs::write(&db_path, &torn_db).unwrap();

    // 2a. With foreign WAL swapped in, reopen MUST fail closed and leave torn `rustsql.db` untouched!
    fs::write(data.join(WAL_FILE_NAME), &foreign_wal).unwrap();
    let err = Session::open(&data).expect_err("torn Page 0 with foreign WAL must fail closed");
    assert!(
        err.to_string().contains("timeline mismatch") || err.to_string().contains("torn Page 0"),
        "expected timeline/torn-Page-0 error, got: {err}"
    );
    assert_eq!(
        fs::read(&db_path).unwrap(),
        torn_db,
        "failed torn Page 0 recovery against foreign WAL must not overwrite rustsql.db"
    );

    // 2b. With original matching WAL restored, reopen MUST heal torn Page 0 and recover all rows!
    fs::write(data.join(WAL_FILE_NAME), &good_wal).unwrap();
    let mut healed = Session::open(&data).expect("matching WAL must heal torn Page 0");
    assert_eq!(
        query_rows(&mut healed, "SELECT id, body FROM docs ORDER BY id"),
        vec![
            vec![Value::Int(1), Value::Text("seed".into())],
            vec![Value::Int(2), Value::Text("in_wal".into())],
        ]
    );
}

/// Finding R2-2: Plain writable `restore_backup` forks a new 128-bit timeline ID and resets WAL,
/// preventing a diverged copy's backup from accepting the source database's WAL archive.
#[test]
fn test_plain_restore_forks_timeline_and_rejects_source_wal_archive() {
    let root = TempDirGuard::new("pitr_plain_restore_fork");
    let orig = root.path().join("orig");
    let orig_arch = root.path().join("orig_arch");
    let b0 = root.path().join("b0");
    let copy = root.path().join("copy");
    let b_copy = root.path().join("b_copy");
    let bad_target = root.path().join("bad_target");

    {
        let mut s = open_archiving_session(&orig, &orig_arch);
        exec_ok(
            &mut s,
            "CREATE TABLE kv (id INT PRIMARY KEY, val VARCHAR(32))",
        );
        exec_ok(&mut s, "INSERT INTO kv VALUES (1, 'seed')");
        s.flush().unwrap();
    }
    backup_data_dir_with_wal_archive(&orig, &b0, Some(&orig_arch)).unwrap();

    // Plain writable restore into `copy`.
    let rep = restore_backup(&b0, &copy).expect("plain restore succeeds");
    assert!(rep.verified);

    // Diverge `orig` and `copy` with identical shape & checkpoint counts, back up `copy`, then
    // add another committed write on `orig`.
    {
        let mut s = open_archiving_session(&orig, &orig_arch);
        exec_ok(&mut s, "UPDATE kv SET val = 'orig_v1' WHERE id = 1");
        s.flush().unwrap();
    }
    {
        let mut sc = Session::open(&copy).unwrap();
        exec_ok(&mut sc, "UPDATE kv SET val = 'copy_v1' WHERE id = 1");
        sc.flush().unwrap();
    }
    backup_data_dir(&copy, &b_copy).unwrap();
    {
        let mut s = open_archiving_session(&orig, &orig_arch);
        exec_ok(&mut s, "INSERT INTO kv VALUES (2, 'orig_v2')");
        s.flush().unwrap();
    }

    // PITR from `copy`'s backup against `orig`'s archive MUST fail closed on timeline mismatch!
    let err = restore_backup_pitr(
        &b_copy,
        &orig_arch,
        &bad_target,
        &PitrRestoreOptions::latest(),
    )
    .expect_err("PITR from plain-restored copy's backup must reject source archive");
    assert!(
        err.to_string().contains("timeline mismatch"),
        "expected timeline mismatch error, got: {err}"
    );
    assert!(!bad_target.exists());

    // Opening `copy` directly against `orig_arch` must also fail closed!
    let err_attach = Catalog::open_with_config(
        &copy,
        PersistentStoreConfig {
            wal_archive_dir: Some(orig_arch.clone()),
            ..PersistentStoreConfig::default()
        },
    )
    .expect_err("plain-restored copy must not attach to source archive");
    assert!(
        err_attach.to_string().contains("timeline mismatch"),
        "expected attach timeline mismatch, got: {err_attach}"
    );
}

/// Finding R2-3: Standalone read-only CLI queries hold a shared OS directory lock and refuse to
/// run while a live writer/server holds the exclusive lock, eliminating checkpoint snapshot races.
#[test]
fn test_standalone_readonly_cli_refuses_live_server_lock_no_checkpoint_race() {
    let root = TempDirGuard::new("pitr_cli_shared_lock");
    let data = root.path().join("data");
    let archive = root.path().join("archive");

    let mut live_session = open_archiving_session(&data, &archive);
    exec_ok(&mut live_session, "CREATE TABLE t (id INT PRIMARY KEY)");
    exec_ok(&mut live_session, "INSERT INTO t VALUES (1)");
    live_session.flush().unwrap();
    exec_ok(&mut live_session, "INSERT INTO t VALUES (42)");

    // While `live_session` holds exclusive `rustsql.lock`, standalone SELECT MUST refuse!
    let mut child = cli()
        .arg("--data-dir")
        .arg(&data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn locked standalone SELECT");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"SELECT id FROM t ORDER BY id;\n")
        .unwrap();
    let locked_out = child.wait_with_output().unwrap();
    assert_eq!(
        locked_out.status.code(),
        Some(2),
        "standalone SELECT must refuse with exit 2 while writer holds lock: {locked_out:?}"
    );
    let stderr = String::from_utf8_lossy(&locked_out.stderr);
    assert!(
        stderr.to_lowercase().contains("locked"),
        "expected directory locked error, got: {stderr}"
    );

    // Once writer closes (leaving row 42 uncheckpointed in WAL), standalone SELECT succeeds cleanly
    // without modifying `rustsql.db` or `rustsql.wal`.
    drop(live_session);
    let db_before = fs::read(data.join("rustsql.db")).unwrap();
    let wal_before = fs::read(data.join(WAL_FILE_NAME)).unwrap();

    let mut child2 = cli()
        .arg("--data-dir")
        .arg(&data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unlocked standalone SELECT");
    child2
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"SELECT id FROM t ORDER BY id;\n")
        .unwrap();
    let ok_out = child2.wait_with_output().unwrap();
    assert!(
        ok_out.status.success(),
        "unlocked SELECT failed: {ok_out:?}"
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        stdout.contains("1\n42\n"),
        "missing committed WAL row: {stdout}"
    );
    assert_eq!(fs::read(data.join("rustsql.db")).unwrap(), db_before);
    assert_eq!(fs::read(data.join(WAL_FILE_NAME)).unwrap(), wal_before);
}

/// Finding R2-4: `recover_to_target` convenience API preflights all envelopes and target ordering
/// before mutating `page_store`, so a rejected post-restart `tx_id` reset leaves `page_store`
/// byte-for-byte unchanged and safe to retry at an earlier LSN cutoff.
#[test]
fn test_recover_to_target_preflight_leaves_page_store_unchanged_on_tx_id_reset() {
    let mut sb = Superblock::new_empty();
    sb.total_pages = 4;
    sb.checkpoint_lsn = 1;
    let p0 = sb.encode_page_with_lsn(1);
    let p1_base = make_valid_leaf(1, 1, 0x10);
    let p2_base = make_valid_leaf(2, 1, 0x20);
    let p3_base = make_valid_leaf(3, 1, 0x30);

    let mut store = MemPageStore::new();
    store.write_page(0, &p0).unwrap();
    store.write_page(1, &p1_base).unwrap();
    store.write_page(2, &p2_base).unwrap();
    store.write_page(3, &p3_base).unwrap();

    let p1_tx1 = make_valid_leaf(1, 2, 0x11);
    let p2_tx2 = make_valid_leaf(2, 4, 0x22);
    let p3_reset = make_valid_leaf(3, 6, 0x33);

    // Segment 1: tx_id=1 (page 1, commit LSN 3) and tx_id=2 (page 2, commit LSN 5).
    let mut seg1 = Vec::new();
    seg1.extend_from_slice(&WalHeader::new(1).encode());
    encode_fpi_frame(&mut seg1, 1, 2, 1, 1, &p1_tx1);
    encode_commit_frame(&mut seg1, 1, 3, 1);
    encode_fpi_frame(&mut seg1, 1, 4, 2, 2, &p2_tx2);
    encode_commit_frame(&mut seg1, 1, 5, 2);

    // Segment 2: post-restart tx_id resets back to 1 (LSN 6..7)!
    let mut seg2 = Vec::new();
    seg2.extend_from_slice(&WalHeader::new(2).encode());
    encode_fpi_frame(&mut seg2, 2, 6, 1, 3, &p3_reset);
    encode_commit_frame(&mut seg2, 2, 7, 1);

    let err = recover_to_target(
        &mut store,
        &[&seg1, &seg2],
        PitrTarget::TargetTxId {
            tx_id: 2,
            inclusive: true,
        },
    )
    .expect_err("post-restart tx_id reset must fail preflight");
    assert!(err.to_string().contains("transaction IDs reset"), "{err}");

    // Verify every page in `store` is STILL byte-for-byte identical to base!
    let mut check = [0u8; PAGE_SIZE];
    store.read_page(0, &mut check).unwrap();
    assert_eq!(check, p0);
    store.read_page(1, &mut check).unwrap();
    assert_eq!(check, p1_base);
    store.read_page(2, &mut check).unwrap();
    assert_eq!(check, p2_base);
    store.read_page(3, &mut check).unwrap();
    assert_eq!(check, p3_base);

    // Retrying with TargetLsn(3) (tx 1 only) MUST apply ONLY page 1 and leave page 2 at base!
    let rep = recover_to_target(
        &mut store,
        &[&seg1, &seg2],
        PitrTarget::TargetLsn {
            lsn: 3,
            inclusive: true,
        },
    )
    .expect("retry at tx 1 LSN succeeds cleanly");
    assert_eq!(rep.replayed_txs, 1);
    store.read_page(1, &mut check).unwrap();
    assert_eq!(check, p1_tx1);
    store.read_page(2, &mut check).unwrap();
    assert_eq!(check, p2_base, "page 2 must not retain stale tx 2 bytes");
}

/// Finding R2-5: Bounded disk-backed read-only snapshot executes point lookups inside a strict
/// page cache budget much smaller than the total database size without mutating source files.
#[test]
fn test_bounded_readonly_snapshot_point_lookup_respects_tiny_page_cache_budget() {
    let root = TempDirGuard::new("pitr_bounded_ro");
    let data = root.path().join("data");

    // Create a checkpointed database with >150 pages (~1.2+ MiB) plus 1 uncheckpointed WAL update.
    {
        let mut s = Session::open(&data).unwrap();
        exec_ok(
            &mut s,
            "CREATE TABLE blobs (id INT PRIMARY KEY, payload VARCHAR(4000) NOT NULL)",
        );
        let pad = "x".repeat(3500);
        exec_ok(&mut s, "BEGIN");
        for id in 1..=350 {
            exec_ok(&mut s, &format!("INSERT INTO blobs VALUES ({id}, '{pad}')"));
        }
        exec_ok(&mut s, "COMMIT");
        s.flush().unwrap();
        // Leave one uncheckpointed WAL update to test overlay merge with disk-backed base.
        exec_ok(
            &mut s,
            "UPDATE blobs SET payload = 'wal_updated_row_7' WHERE id = 7",
        );
    }

    let db_path = data.join("rustsql.db");
    let wal_path = data.join(WAL_FILE_NAME);
    let db_len = fs::metadata(&db_path).unwrap().len();
    assert!(
        db_len >= 150 * PAGE_SIZE as u64,
        "expected >= 150 pages on disk, got {db_len} bytes"
    );
    let db_before = fs::read(&db_path).unwrap();
    let wal_before = fs::read(&wal_path).unwrap();

    // Open with tiny 8-page cache (64 KiB << 1.2+ MiB database file)!
    let (catalog, report) =
        open_locked_readonly_catalog(&data, 8).expect("open bounded locked readonly catalog");
    assert_eq!(report.replayed_txs, 1);
    let mut ro_session = Session::with_owned_catalog(SessionConfig::default(), catalog);

    assert_eq!(
        query_rows(&mut ro_session, "SELECT payload FROM blobs WHERE id = 7"),
        vec![vec![Value::Text("wal_updated_row_7".into())]]
    );
    assert_eq!(
        query_rows(
            &mut ro_session,
            "SELECT LENGTH(payload) FROM blobs WHERE id = 300"
        ),
        vec![vec![Value::BigInt(3500)]]
    );

    let metrics = ro_session.with_catalog(|c| c.persistent_store().unwrap().pager_metrics());
    assert!(
        metrics.cached_pages <= 8,
        "read-only cache must stay bounded by max_cached_pages=8, got {}",
        metrics.cached_pages
    );
    assert!(metrics.total_pages >= 150);

    drop(ro_session);
    assert_eq!(fs::read(&db_path).unwrap(), db_before);
    assert_eq!(fs::read(&wal_path).unwrap(), wal_before);
}

/// Finding R2-6: Default `backup_data_dir` (without `--wal-archive-dir`) must reject a backup
/// output directory that overlaps the database's persisted `rustsql.archive.json` binding—even
/// when that archive directory is still empty—before any checkpoint or backup file is written.
#[test]
fn test_backup_without_archive_flag_rejects_overlap_with_persisted_empty_archive() {
    let root = TempDirGuard::new("pitr_backup_persisted_overlap");
    let data = root.path().join("data");
    let archive = root.path().join("archive");

    // Enable archiving, commit below checkpoint threshold, stop -> archive exists and is EMPTY!
    {
        let mut s = open_archiving_session(&data, &archive);
        exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO t VALUES (1)");
    }
    assert!(
        fs::read_dir(&archive).unwrap().next().is_none(),
        "archive must still be empty before first checkpoint"
    );

    // 1. Direct API `backup_data_dir(&data, &archive)` MUST fail closed!
    let err = backup_data_dir(&data, &archive)
        .expect_err("backup into empty persisted archive dir must fail closed");
    assert!(
        err.to_string().contains("must not overlap"),
        "expected overlap error, got: {err}"
    );
    assert!(
        fs::read_dir(&archive).unwrap().next().is_none(),
        "archive dir must remain completely empty after rejected backup"
    );

    // 2. CLI `rustsql backup --data-dir <data> --output <archive>` MUST also fail closed!
    cli_fails(
        cli()
            .args(["backup", "--data-dir"])
            .arg(&data)
            .arg("--output")
            .arg(&archive)
            .output()
            .unwrap(),
        1,
        "must not overlap",
    );
    assert!(
        fs::read_dir(&archive).unwrap().next().is_none(),
        "archive dir must still be completely empty after rejected CLI backup"
    );
}

// ============================================================================
// PR #14 Devin Review Round-3 Hardening Regression Tests (Findings R3-1 - R3-2)
// ============================================================================

/// Finding R3-1: `open_readonly_catalog`, `export_logical_sql_from_dir`, `integrity_check`, and
/// `rustsql dump` all acquire and retain a shared directory lock across the full operation so a
/// live writer/server checkpoint can never produce an inconsistent split-transaction SQL dump.
#[test]
fn test_readonly_dump_and_check_refuse_live_writer_lock_preventing_split_snapshots() {
    let root = TempDirGuard::new("pitr_dump_shared_lock");
    let data = root.path().join("data");

    let mut live = Session::open(&data).unwrap();
    exec_ok(
        &mut live,
        "CREATE TABLE acct_a (id INT PRIMARY KEY, bal INT)",
    );
    exec_ok(
        &mut live,
        "CREATE TABLE acct_b (id INT PRIMARY KEY, bal INT)",
    );
    exec_ok(&mut live, "INSERT INTO acct_a VALUES (1, 100)");
    exec_ok(&mut live, "INSERT INTO acct_b VALUES (1, 100)");
    live.flush().unwrap();

    // While live writer holds exclusive lock, every offline read-only API & CLI dump MUST refuse!
    let err_ro = open_readonly_catalog(&data)
        .expect_err("open_readonly_catalog must refuse while writer holds lock");
    assert!(err_ro.to_string().contains("already locked"), "{err_ro}");

    let err_dump = export_logical_sql_from_dir(&data)
        .expect_err("export_logical_sql_from_dir must refuse while writer holds lock");
    assert!(
        err_dump.to_string().contains("already locked"),
        "{err_dump}"
    );

    let err_check =
        integrity_check(&data).expect_err("integrity_check must refuse while writer holds lock");
    assert!(
        err_check.to_string().contains("already locked"),
        "{err_check}"
    );

    cli_fails(
        cli()
            .args(["dump", "--data-dir"])
            .arg(&data)
            .output()
            .unwrap(),
        1,
        "already locked",
    );

    // Doctor reports DIRECTORY_LOCKED warning rather than falsely calling a live DB corrupt.
    let doc = doctor_report(&data).expect("doctor succeeds with locked warning");
    assert!(
        doc.findings.iter().any(|f| f.code == "DIRECTORY_LOCKED"),
        "expected DIRECTORY_LOCKED finding, got: {:?}",
        doc.findings
    );

    // Once writer releases lock, dump & check succeed cleanly without mutating source files.
    drop(live);
    let db_before = fs::read(data.join("rustsql.db")).unwrap();
    let wal_before = fs::read(data.join(WAL_FILE_NAME)).unwrap();

    let sql = export_logical_sql_from_dir(&data).expect("dump succeeds when unlocked");
    assert!(sql.contains("INSERT INTO `acct_a`") && sql.contains("INSERT INTO `acct_b`"));
    assert!(integrity_check(&data).expect("check succeeds").ok);
    assert_eq!(fs::read(data.join("rustsql.db")).unwrap(), db_before);
    assert_eq!(fs::read(data.join(WAL_FILE_NAME)).unwrap(), wal_before);
}

/// Finding R3-2: Both `restore_backup` and `restore_backup_pitr` stage inside an exclusively
/// owned directory and publish atomically, so a target directory locked by a running server is
/// never modified or deleted on failure, and successful restores leave zero staging debris.
#[test]
fn test_restore_staging_never_deletes_live_target_files_when_locked_or_nonempty() {
    let root = TempDirGuard::new("pitr_restore_staging");
    let src = root.path().join("src");
    let arch = root.path().join("arch");
    let backup = root.path().join("backup");
    let live_target = root.path().join("live_target");
    let fresh_target = root.path().join("fresh_target");
    let pre_existing_empty = root.path().join("pre_existing_empty");
    let failed_empty = root.path().join("failed_empty");
    fs::create_dir_all(&pre_existing_empty).unwrap();
    fs::create_dir_all(&failed_empty).unwrap();

    {
        let mut s = open_archiving_session(&src, &arch);
        exec_ok(&mut s, "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(16))");
        exec_ok(&mut s, "INSERT INTO t VALUES (1, 'seed')");
        s.flush().unwrap();
    }
    backup_data_dir_with_wal_archive(&src, &backup, Some(&arch)).unwrap();
    {
        let mut s = open_archiving_session(&src, &arch);
        exec_ok(&mut s, "INSERT INTO t VALUES (2, 'after')");
        s.flush().unwrap();
    }

    // 1. Live server/session running in `live_target`: both plain & PITR restore MUST fail closed
    //    without touching or deleting ANY file inside `live_target`!
    let mut live_session = Session::open(&live_target).unwrap();
    exec_ok(&mut live_session, "CREATE TABLE prod (id INT PRIMARY KEY)");
    exec_ok(&mut live_session, "INSERT INTO prod VALUES (999)");

    assert!(restore_backup(&backup, &live_target).is_err());
    assert!(
        restore_backup_pitr(&backup, &arch, &live_target, &PitrRestoreOptions::latest()).is_err()
    );
    assert!(live_target.join("rustsql.db").exists());
    assert!(live_target.join(WAL_FILE_NAME).exists());
    assert_eq!(
        query_rows(&mut live_session, "SELECT id FROM prod"),
        vec![vec![Value::Int(999)]]
    );
    drop(live_session);

    // 2. Successful plain restore into a brand-new path (`fresh_target`) and PITR restore into a
    //    pre-existing empty directory (`pre_existing_empty`) leave zero staging directories behind.
    let rep_plain = restore_backup(&backup, &fresh_target).expect("plain restore to new path");
    assert!(rep_plain.verified);
    assert!(
        !fs::read_dir(root.path())
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with(".rustsql-restore-stage-")),
        "no staging sibling directory may remain after publish"
    );

    let rep_pitr = restore_backup_pitr(
        &backup,
        &arch,
        &pre_existing_empty,
        &PitrRestoreOptions::latest(),
    )
    .expect("PITR restore into pre-existing empty dir");
    assert!(rep_pitr.verified);
    assert!(
        !fs::read_dir(&pre_existing_empty)
            .unwrap()
            .filter_map(Result::ok)
            .any(|e| e
                .file_name()
                .to_string_lossy()
                .starts_with(".rustsql-restore-stage-")),
        "no staging subdirectory may remain inside pre-existing target after publish"
    );

    // 3. Failed PITR restore (unreached future LSN) into `failed_empty` cleans up ONLY staging
    //    and leaves `failed_empty` completely empty!
    let err_fail = restore_backup_pitr(
        &backup,
        &arch,
        &failed_empty,
        &PitrRestoreOptions::to_lsn(999_999, true),
    )
    .expect_err("unreached LSN must fail");
    assert!(
        err_fail.to_string().contains("was not reached"),
        "{err_fail}"
    );
    assert!(
        fs::read_dir(&failed_empty).unwrap().next().is_none(),
        "failed restore into pre-existing empty dir must leave it empty"
    );
}

/// Findings R4-1 & R4-2: Relative single-segment restore target (`restored`) publishes and syncs
/// cleanly, and an interrupted publish into an existing target (`.rustsql-restore-in-progress`
/// present before `rustsql.auth` is moved) fails closed on server startup, `Session::open`, and
/// `open_readonly_catalog` without bootstrapping fresh accounts.
#[test]
fn test_restore_relative_target_and_interrupted_publish_marker_blocks_account_bootstrap() {
    let root = TempDirGuard::new("pitr_restore_marker");
    let src = root.path().join("src");
    let backup = root.path().join("backup");
    let interrupted = root.path().join("interrupted");
    fs::create_dir_all(&interrupted).unwrap();

    // 1. Seed a database with a custom account (`app_reader`) in `rustsql.auth` and back it up.
    {
        let mut srv = LoopbackServer::bind(
            ServerConfig::new(0, "root", "rootpw", "app").with_data_dir(src.clone()),
        )
        .expect("start seed server");
        let mut s = Session::with_shared_catalog(SessionConfig::default(), srv.catalog().clone());
        exec_ok(&mut s, "CREATE TABLE secrets (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO secrets VALUES (7)");
        s.flush().unwrap();
        srv.shutdown();
    }
    assert!(src.join("rustsql.auth").exists());
    backup_data_dir(&src, &backup).unwrap();

    // 2. Relative single-segment target (`--to restored` with cwd = root) succeeds cleanly!
    cli_ok(
        restore_command(&backup, Path::new("restored"))
            .current_dir(root.path())
            .output()
            .unwrap(),
    );
    let rel_restored = root.path().join("restored");
    assert!(rel_restored.join("rustsql.db").exists());
    assert!(rel_restored.join("rustsql.auth").exists());
    assert!(!rel_restored.join(RESTORE_IN_PROGRESS_MARKER).exists());

    // 3. Simulate crash mid-publish into `interrupted`: `.rustsql-restore-in-progress`,
    //    `rustsql.db`, and `rustsql.wal` exist, while `rustsql.auth` has NOT been moved yet!
    fs::copy(
        rel_restored.join("rustsql.db"),
        interrupted.join("rustsql.db"),
    )
    .unwrap();
    fs::copy(
        rel_restored.join(WAL_FILE_NAME),
        interrupted.join(WAL_FILE_NAME),
    )
    .unwrap();
    fs::write(
        interrupted.join(RESTORE_IN_PROGRESS_MARKER),
        RESTORE_MARKER_IN_PROGRESS,
    )
    .unwrap();
    assert!(!interrupted.join("rustsql.auth").exists());

    // Server startup MUST fail closed and MUST NOT bootstrap a fresh `rustsql.auth`!
    let srv_err = LoopbackServer::bind(
        ServerConfig::new(0, "root", "new_bootstrap_pw", "app").with_data_dir(interrupted.clone()),
    )
    .err()
    .expect("server startup must refuse incomplete restore directory");
    assert!(
        srv_err.to_string().contains("incomplete restore"),
        "expected incomplete restore error, got: {srv_err}"
    );
    assert!(
        !interrupted.join("rustsql.auth").exists(),
        "server must not bootstrap accounts when restore marker is present"
    );

    // Direct writable open and read-only open MUST also fail closed!
    let sess_err = Session::open(&interrupted)
        .expect_err("Session::open must refuse incomplete restore directory");
    assert!(
        sess_err.to_string().contains("incomplete restore"),
        "{sess_err}"
    );
    let ro_err = open_readonly_catalog(&interrupted)
        .expect_err("open_readonly_catalog must refuse incomplete restore directory");
    assert!(
        ro_err.to_string().contains("incomplete restore"),
        "{ro_err}"
    );

    // 4. Simulate post-completion power loss where the unlink of the marker did not persist on
    //    Windows, leaving `RESTORE_MARKER_COMPLETE` alongside all published files: read-only open
    //    succeeds without mutating disk, and writable open succeeds & cleans up the stale marker!
    fs::copy(
        rel_restored.join("rustsql.auth"),
        interrupted.join("rustsql.auth"),
    )
    .unwrap();
    fs::write(
        interrupted.join(RESTORE_IN_PROGRESS_MARKER),
        RESTORE_MARKER_COMPLETE,
    )
    .unwrap();
    {
        let (ro_cat, _) = open_readonly_catalog(&interrupted)
            .expect("read-only open must accept durable complete marker");
        let mut ro_s = Session::with_owned_catalog(SessionConfig::default(), ro_cat);
        assert_eq!(
            query_rows(&mut ro_s, "SELECT id FROM secrets"),
            vec![vec![Value::Int(7)]]
        );
        // Read-only open does not mutate the directory.
        assert!(interrupted.join(RESTORE_IN_PROGRESS_MARKER).exists());
    }
    let mut completed =
        Session::open(&interrupted).expect("writable open must accept durable complete marker");
    assert!(
        !interrupted.join(RESTORE_IN_PROGRESS_MARKER).exists(),
        "writable open cleans up stale complete marker under exclusive lock"
    );
    assert_eq!(
        query_rows(&mut completed, "SELECT id FROM secrets"),
        vec![vec![Value::Int(7)]]
    );
}

/// Windows read-only `rustsql.auth` regression test: restoring a backup with a read-only
/// `rustsql.auth` file into pre-existing empty directories (both `restore_backup` and
/// `restore_backup_pitr`) must sync cleanly via a writable handle without leaving the restore
/// marker behind, preserve the read-only attribute, and open both restored databases & accounts.
#[test]
fn test_restore_backup_with_readonly_auth_into_existing_empty_dir_succeeds() {
    let root = TempDirGuard::new("pitr_readonly_auth_restore");
    let src = root.path().join("src");
    let archive = root.path().join("archive");
    let backup = root.path().join("backup");
    let target_plain = root.path().join("target_plain");
    let target_pitr = root.path().join("target_pitr");
    fs::create_dir_all(&target_plain).unwrap();
    fs::create_dir_all(&target_pitr).unwrap();

    // 1. Seed an archive-enabled DB with `rustsql.auth`, take a base backup, then commit a
    //    post-backup row into `archive`.
    {
        let mut srv = LoopbackServer::bind(
            ServerConfig::new(0, "root", "rootpw", "app")
                .with_data_dir(src.clone())
                .with_wal_archive_dir(archive.clone()),
        )
        .expect("start seed server");
        let mut s = Session::with_shared_catalog(SessionConfig::default(), srv.catalog().clone());
        exec_ok(&mut s, "CREATE TABLE items (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO items VALUES (1)");
        s.flush().unwrap();
        srv.shutdown();
    }
    assert!(src.join("rustsql.auth").exists());
    backup_data_dir_with_wal_archive(&src, &backup, Some(&archive)).unwrap();
    {
        let mut s = open_archiving_session(&src, &archive);
        exec_ok(&mut s, "INSERT INTO items VALUES (2)");
        s.flush().unwrap();
    }

    // 2. Mark `backup/rustsql.auth` read-only (FILE_ATTRIBUTE_READONLY on Windows, read-only mode
    //    on Unix).
    let backup_auth = backup.join("rustsql.auth");
    let mut ro_perms = fs::metadata(&backup_auth).unwrap().permissions();
    ro_perms.set_readonly(true);
    fs::set_permissions(&backup_auth, ro_perms).unwrap();

    // 3. Restore into BOTH pre-existing empty directories (`restore_backup` and
    //    `restore_backup_pitr`).
    let rep_plain = restore_backup(&backup, &target_plain)
        .expect("plain restore with read-only rustsql.auth into existing empty dir must succeed");
    assert!(rep_plain.verified);

    let rep_pitr = restore_backup_pitr(
        &backup,
        &archive,
        &target_pitr,
        &PitrRestoreOptions::latest(),
    )
    .expect("PITR restore with read-only rustsql.auth into existing empty dir must succeed");
    assert!(rep_pitr.verified);

    // 4. Verify neither leaves `.rustsql-restore-in-progress`, both preserve read-only on
    //    `rustsql.auth`, and both open cleanly with expected rows and accounts!
    for (dir, expected_rows) in [
        (&target_plain, vec![vec![Value::Int(1)]]),
        (&target_pitr, vec![vec![Value::Int(1)], vec![Value::Int(2)]]),
    ] {
        assert!(
            !dir.join(RESTORE_IN_PROGRESS_MARKER).exists(),
            "restore marker must be cleared in {}",
            dir.display()
        );
        let auth_path = dir.join("rustsql.auth");
        assert!(auth_path.exists());
        assert!(
            fs::metadata(&auth_path).unwrap().permissions().readonly(),
            "read-only attribute must be preserved on {}",
            auth_path.display()
        );
        let store = AccountStore::open_existing(&auth_path).expect("open restored accounts");
        assert!(store.has_super_or_admin("root", DEFAULT_ACCOUNT_HOST));
        let mut s = Session::open(dir).expect("open restored database");
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM items ORDER BY id"),
            expected_rows
        );
    }

    // 5. Clear read-only on test files so `TempDirGuard::drop` cleans up cleanly on Windows.
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    for path in [
        backup_auth,
        target_plain.join("rustsql.auth"),
        target_pitr.join("rustsql.auth"),
    ] {
        if let Ok(meta) = fs::metadata(&path) {
            let mut perms = meta.permissions();
            perms.set_readonly(false);
            let _ = fs::set_permissions(&path, perms);
        }
    }
}
