use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustsql::storage::format::{
    PAGE_SIZE, PageHeader, PageType, StorageError, stamp_page_lsn_and_checksum, verify_page,
};
use rustsql::storage::wal::{
    WAL_FILE_NAME, WAL_FRAME_HEADER_SIZE, WAL_FRAME_OVERHEAD, WAL_HEADER_SIZE, WalFrameKind,
    WalHeader, encode_commit_frame, encode_page_delta, encode_page_delta_frame,
};
use rustsql::{
    Catalog, ErrorCategory, FaultDiskBackend, PersistentStore, PersistentStoreConfig, QueryOutput,
    RecoveryReport, Session, SessionConfig, Value,
};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("rustsql_s9_{label}_{pid}_{nanos}_{seq}"));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_fault_session(
    disk: &FaultDiskBackend,
    config: PersistentStoreConfig,
) -> Result<(Session, RecoveryReport), StorageError> {
    let (ps, ws) = disk.new_handles();
    let (store, report) = PersistentStore::open_with_stores(Box::new(ps), Box::new(ws), config)?;
    let cat = Catalog::from_persistent_store(store);
    let session = Session::with_owned_catalog(SessionConfig::default(), cat);
    Ok((session, report))
}

/// Scans valid WAL frames from offset 32 and returns `(offset, kind, lsn, tx_id, page_id, total_len)`.
fn scan_wal_frames(wal: &[u8]) -> Vec<(usize, WalFrameKind, u64, u64, u32, usize)> {
    let mut out = Vec::new();
    let mut pos = WAL_HEADER_SIZE;
    while pos + WAL_FRAME_OVERHEAD <= wal.len() {
        let lsn = u64::from_le_bytes(wal[pos + 4..pos + 12].try_into().unwrap());
        let tx_id = u64::from_le_bytes(wal[pos + 12..pos + 20].try_into().unwrap());
        let kind = WalFrameKind::from_u8(wal[pos + 20]).expect("valid WAL frame kind");
        let page_id = u32::from_le_bytes(wal[pos + 24..pos + 28].try_into().unwrap());
        let payload_len = u32::from_le_bytes(wal[pos + 28..pos + 32].try_into().unwrap()) as usize;
        let total_len = WAL_FRAME_OVERHEAD + payload_len;
        if pos + total_len > wal.len() {
            break;
        }
        out.push((pos, kind, lsn, tx_id, page_id, total_len));
        pos += total_len;
    }
    out
}

fn read_stock_map(session: &mut Session) -> BTreeMap<i32, i32> {
    let QueryOutput::Rows { rows, .. } = session
        .execute_one("SELECT id, qty FROM stock ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    let mut map = BTreeMap::new();
    for row in rows {
        let (Value::Int(id), Value::Int(qty)) = (&row[0], &row[1]) else {
            panic!("unexpected row types: {row:?}");
        };
        map.insert(*id, *qty);
    }
    map
}

fn stock_sum(map: &BTreeMap<i32, i32>) -> i64 {
    map.values().map(|&q| i64::from(q)).sum()
}

// ============================================================================
// 1. >= 20x WAL Byte Reduction on 500 Durable Single-Row Updates
// ============================================================================

#[test]
fn delta_wal_achieves_20x_wal_byte_reduction_on_updates() {
    let dir = TempDir::new("delta_wal_20x");
    let mut oracle: BTreeMap<i32, (String, i32)> = BTreeMap::new();

    let (fpi_frames, delta_frames, update_wal_bytes, total_wal_bytes, wal_file_len) = {
        let mut session = Session::open(dir.path()).unwrap();
        session
            .execute_one(
                "CREATE TABLE items (id INT PRIMARY KEY, sku VARCHAR(64) NOT NULL, qty INT NOT NULL);",
            )
            .unwrap();

        session.execute_one("BEGIN;").unwrap();
        for id in 1..=100i32 {
            let sku = format!("sku-{id:04}-payload-{}", "x".repeat(45));
            session
                .execute_with_params(
                    "INSERT INTO items (id, sku, qty) VALUES (?, ?, ?);",
                    &[Value::Int(id), Value::Text(sku.clone()), Value::Int(1000)],
                )
                .unwrap();
            oracle.insert(id, (sku, 1000));
        }
        session.execute_one("COMMIT;").unwrap();

        // Checkpoint baseline so the 500 updates start cleanly on a recycled WAL generation
        // (forcing fresh first-touch FPIs for every touched page before deltas kick in).
        session.flush().unwrap();

        let m_before = session.with_catalog(|c| c.persistent_store().unwrap().wal_metrics());

        for step in 0..500i32 {
            let id = (step % 100) + 1;
            let inc = (step % 7) + 1;
            session
                .execute_with_params(
                    "UPDATE items SET qty = qty + ? WHERE id = ?;",
                    &[Value::Int(inc), Value::Int(id)],
                )
                .unwrap();
            oracle.get_mut(&id).unwrap().1 += inc;
        }

        let m_after = session.with_catalog(|c| c.persistent_store().unwrap().wal_metrics());
        let wal_file_len = fs::metadata(dir.path().join(WAL_FILE_NAME)).unwrap().len();

        let update_fpi = m_after.wal_fpi_frames - m_before.wal_fpi_frames;
        let update_delta = m_after.wal_delta_frames - m_before.wal_delta_frames;
        let update_bytes = m_after.wal_bytes_written - m_before.wal_bytes_written;
        // Drop WITHOUT calling flush() so all 500 updates must recover strictly from WAL!
        (
            update_fpi,
            update_delta,
            update_bytes,
            m_after.wal_bytes_written,
            wal_file_len,
        )
    };

    let full_fpi_baseline = 500u64 * PAGE_SIZE as u64; // 4,096,000 bytes
    let reduction_ratio = full_fpi_baseline as f64 / update_wal_bytes as f64;
    let avg_bytes_per_tx = update_wal_bytes as f64 / 500.0;
    eprintln!(
        "[stage9_delta_wal_500] wal_fpi_frames={fpi_frames}, wal_delta_frames={delta_frames}, \
         update_wal_bytes={update_wal_bytes}, total_wal_bytes={total_wal_bytes}, \
         wal_file_len={wal_file_len}, reduction={reduction_ratio:.1}x, avg_bytes_per_tx={avg_bytes_per_tx:.1}"
    );

    assert!(
        fpi_frames >= 1,
        "expected at least 1 first-touch FpiPage frame after checkpoint, got {fpi_frames}"
    );
    assert!(
        delta_frames >= 490,
        "expected wal_delta_frames >= 490 for 500 single-row updates, got {delta_frames}"
    );
    assert!(
        update_wal_bytes * 20 <= full_fpi_baseline,
        "expected >= 20x WAL byte reduction on 500 updates (<= {} B), got {} B ({reduction_ratio:.2}x)",
        full_fpi_baseline / 20,
        update_wal_bytes
    );
    assert!(
        total_wal_bytes * 20 <= full_fpi_baseline,
        "expected even total wal_bytes_written <= {} B, got {} B",
        full_fpi_baseline / 20,
        total_wal_bytes
    );
    assert!(
        wal_file_len * 20 <= full_fpi_baseline,
        "expected on-disk rustsql.wal <= {} B, got {} B",
        full_fpi_baseline / 20,
        wal_file_len
    );

    // Reopen cleanly via pure WAL replay (FPI + ~499 PageDelta frames) and verify 100% oracle + integrity!
    let mut reopened = Session::open(dir.path()).unwrap();
    let QueryOutput::Rows { rows, .. } = reopened
        .execute_one("SELECT id, sku, qty FROM items ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), oracle.len());
    for (row, (&exp_id, (exp_sku, exp_qty))) in rows.iter().zip(oracle.iter()) {
        assert_eq!(row[0], Value::Int(exp_id));
        assert_eq!(row[1], Value::Text(exp_sku.clone()));
        assert_eq!(row[2], Value::Int(*exp_qty));
    }
    let stats = reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
    assert_eq!(stats.tables["items"].entry_count, 100);
}

// ============================================================================
// 2. Delta WAL Crash Matrix: Torn Page + 50 Deltas, Double Crash, Bitflip, Tail, Recycle
// ============================================================================

#[test]
fn delta_wal_crash_matrix_torn_page_fpi_then_50_deltas_and_double_crash() {
    let disk = FaultDiskBackend::new();
    let cfg = PersistentStoreConfig {
        checkpoint_wal_bytes: 16 * 1024 * 1024,
        ..PersistentStoreConfig::default()
    };

    let stock_items = 100i32;
    let initial_qty = 500i32;
    let conserved_total = i64::from(stock_items) * i64::from(initial_qty);

    let mut ledger = BTreeMap::new();
    let target_pid: u32;

    {
        let (mut session, _) = open_fault_session(&disk, cfg.clone()).unwrap();
        session
            .execute_one(
                "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
            )
            .unwrap();
        session.execute_one("BEGIN;").unwrap();
        for id in 1..=stock_items {
            let item = format!("sku-{id:04}-payload-{}", "z".repeat(32));
            session
                .execute_with_params(
                    "INSERT INTO stock (id, item, qty) VALUES (?, ?, ?);",
                    &[Value::Int(id), Value::Text(item), Value::Int(initial_qty)],
                )
                .unwrap();
            ledger.insert(id, initial_qty);
        }
        session.execute_one("COMMIT;").unwrap();

        // Checkpoint 1 so baseline table lives durably in rustsql.db and WAL is recycled!
        session.flush().unwrap();

        // Perform 51 committed transfers -> 1st touch emits FpiPage, next 50 emit PageDelta frames!
        for i in 0..51i32 {
            let from = (i % stock_items) + 1;
            let to = ((i + 13) % stock_items) + 1;
            let delta = (i % 5) + 1;
            session.execute_one("BEGIN;").unwrap();
            session
                .execute_with_params(
                    "UPDATE stock SET qty = qty - ? WHERE id = ?;",
                    &[Value::Int(delta), Value::Int(from)],
                )
                .unwrap();
            session
                .execute_with_params(
                    "UPDATE stock SET qty = qty + ? WHERE id = ?;",
                    &[Value::Int(delta), Value::Int(to)],
                )
                .unwrap();
            session.execute_one("COMMIT;").unwrap();
            *ledger.get_mut(&from).unwrap() -= delta;
            *ledger.get_mut(&to).unwrap() += delta;
        }

        target_pid = session.with_catalog(|c| {
            c.persistent_store()
                .unwrap()
                .pager()
                .dirty_pages()
                .iter()
                .find(|(pid, _)| *pid > 0)
                .map(|(pid, _)| *pid)
                .expect("dirty data leaf page")
        });

        // Arm a 4 KiB torn page write on `target_pid` during Checkpoint 2 BEFORE Sync #1!
        disk.arm_torn_db_write(target_pid, 4096);
        let cp_err = session.flush().unwrap_err();
        assert_eq!(cp_err.category, ErrorCategory::Storage);
    }

    disk.simulate_power_loss();

    // Verify durable DB page `target_pid` IS actually torn (CorruptChecksum) AND durable WAL has
    // first-touch `FpiPage(target_pid)` followed by >= 50 `PageDelta` frames!
    let wal_bytes = disk.durable_wal_bytes();
    let frames = scan_wal_frames(&wal_bytes);
    let data_frames: Vec<_> = frames
        .iter()
        .filter(|f| {
            f.4 == target_pid && matches!(f.1, WalFrameKind::FpiPage | WalFrameKind::PageDelta)
        })
        .collect();
    assert_eq!(
        data_frames[0].1,
        WalFrameKind::FpiPage,
        "first WAL frame for torn page {target_pid} MUST be FpiPage"
    );
    let delta_count = data_frames
        .iter()
        .filter(|f| f.1 == WalFrameKind::PageDelta)
        .count();
    assert!(
        delta_count >= 50,
        "expected >= 50 PageDelta frames for page {target_pid}, got {delta_count}"
    );

    {
        let raw_db = disk.durable_db_bytes();
        let start = (target_pid as usize) * PAGE_SIZE;
        let mut torn = [0u8; PAGE_SIZE];
        torn.copy_from_slice(&raw_db[start..start + PAGE_SIZE]);
        assert!(
            matches!(
                verify_page(&torn, target_pid),
                Err(StorageError::CorruptChecksum { .. })
            ),
            "expected durable page {target_pid} to be torn before recovery"
        );
    }

    // ------------------------------------------------------------------------
    // Scenario 1: Torn checkpoint page healed by 1st-touch FpiPage + 50 PageDeltas
    // ------------------------------------------------------------------------
    {
        let d = disk.clone_snapshot();
        let (mut reopened, report) = open_fault_session(&d, cfg.clone()).unwrap();
        assert_eq!(report.replayed_txs, 51);
        assert!(report.replayed_pages >= 51);
        let got = read_stock_map(&mut reopened);
        assert_eq!(got, ledger);
        assert_eq!(stock_sum(&got), conserved_total);
        reopened
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
    }

    // ------------------------------------------------------------------------
    // Scenario 2: Double-crash mid-delta-replay (after 1, 2, 5, 10 page writes)
    //             Tested BOTH with power loss AND with partial dirty writes left on disk!
    // ------------------------------------------------------------------------
    for crash_after in [1usize, 2, 5, 10] {
        // 2a: Power loss discards unsynced DB writes from 1st recovery
        {
            let d = disk.clone_snapshot();
            d.arm_fail_db_write_after(crash_after);
            let err = open_fault_session(&d, cfg.clone()).unwrap_err();
            assert!(
                matches!(err, StorageError::Io(_)),
                "expected injected crash after {crash_after} writes, got {err:?}"
            );
            d.simulate_power_loss();

            let (mut reopened, report) = open_fault_session(&d, cfg.clone()).unwrap();
            assert_eq!(report.replayed_txs, 51);
            let got = read_stock_map(&mut reopened);
            assert_eq!(got, ledger);
            assert_eq!(stock_sum(&got), conserved_total);
            reopened
                .with_catalog_mut(|c| c.verify_integrity().unwrap())
                .unwrap();
        }

        // 2b: Partial writes persisted to DB BEFORE crash (no simulate_power_loss) -> 2nd recovery
        //     replays FpiPage first (resetting exact base) then re-applies all 50 PageDeltas!
        {
            let d = disk.clone_snapshot();
            d.arm_fail_db_write_after(crash_after);
            let err = open_fault_session(&d, cfg.clone()).unwrap_err();
            assert!(matches!(err, StorageError::Io(_)));
            d.clear_faults();

            let (mut reopened, report) = open_fault_session(&d, cfg.clone()).unwrap();
            assert_eq!(report.replayed_txs, 51);
            let got = read_stock_map(&mut reopened);
            assert_eq!(got, ledger);
            assert_eq!(stock_sum(&got), conserved_total);
            reopened
                .with_catalog_mut(|c| c.verify_integrity().unwrap())
                .unwrap();
        }
    }

    // ------------------------------------------------------------------------
    // Scenario 3: Interior bitflip in a PageDelta frame MUST fail closed!
    // ------------------------------------------------------------------------
    {
        let d = disk.clone_snapshot();
        let interior_delta = data_frames[10]; // followed by 40+ committed frames!
        assert_eq!(interior_delta.1, WalFrameKind::PageDelta);
        d.flip_durable_wal_bit(interior_delta.0 + WAL_FRAME_HEADER_SIZE + 4, 0x04);
        let err = open_fault_session(&d, cfg.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::CorruptChecksum { .. } | StorageError::CorruptWal(_)
            ),
            "expected CorruptChecksum/CorruptWal on interior PageDelta bitflip, got {err:?}"
        );
    }

    // Also test bitflip in the VERY LAST committed PageDelta frame (followed by its Commit frame!)
    {
        let d = disk.clone_snapshot();
        let last_delta = data_frames.last().unwrap();
        assert_eq!(last_delta.1, WalFrameKind::PageDelta);
        d.flip_durable_wal_bit(last_delta.0 + WAL_FRAME_HEADER_SIZE + 2, 0x10);
        let err = open_fault_session(&d, cfg.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::CorruptChecksum { .. } | StorageError::CorruptWal(_)
            ),
            "expected CorruptChecksum/CorruptWal on last committed PageDelta bitflip, got {err:?}"
        );
    }

    // ------------------------------------------------------------------------
    // Scenario 4: Truncated PageDelta tail truncates cleanly, 0 lost acks!
    // ------------------------------------------------------------------------
    {
        let hdr = WalHeader::decode_and_verify(&wal_bytes).unwrap();
        let (_, _, last_lsn, last_tx_id, _, _) = *frames.last().unwrap();

        let mut base_page = [0u8; PAGE_SIZE];
        PageHeader::new(PageType::BTreeLeaf, target_pid).encode(&mut base_page);
        stamp_page_lsn_and_checksum(&mut base_page, last_lsn);
        let mut next_page = base_page;
        next_page[120..128].copy_from_slice(&0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes());
        stamp_page_lsn_and_checksum(&mut next_page, last_lsn + 2);
        let delta_payload = encode_page_delta(&base_page, &next_page);

        let mut full_delta_tx = Vec::new();
        encode_page_delta_frame(
            &mut full_delta_tx,
            hdr.wal_generation,
            last_lsn + 1,
            last_tx_id + 1,
            target_pid,
            &delta_payload,
        );
        let delta_frame_len = full_delta_tx.len();
        encode_commit_frame(
            &mut full_delta_tx,
            hdr.wal_generation,
            last_lsn + 2,
            last_tx_id + 1,
        );

        let mut corrupt_tail_delta = full_delta_tx[..delta_frame_len].to_vec();
        let last_idx = corrupt_tail_delta.len() - 1;
        corrupt_tail_delta[last_idx] ^= 0xFF;

        let tail_cases: [(&str, Vec<u8>); 4] = [
            ("mid_delta_header", full_delta_tx[..12].to_vec()),
            (
                "mid_delta_payload",
                full_delta_tx[..WAL_FRAME_HEADER_SIZE + 6].to_vec(),
            ),
            ("corrupt_uncommitted_delta_eof", corrupt_tail_delta),
            (
                "full_delta_mid_commit",
                full_delta_tx[..delta_frame_len + 14].to_vec(),
            ),
        ];

        for (label, tail) in tail_cases {
            let d = disk.clone_snapshot();
            d.append_durable_wal(&tail);
            let (mut reopened, report) = open_fault_session(&d, cfg.clone()).unwrap();
            assert_eq!(
                report.truncated_tail_bytes,
                tail.len() as u64,
                "variant {label} must truncate exact torn delta tail"
            );
            let got = read_stock_map(&mut reopened);
            assert_eq!(got, ledger, "variant {label} row mismatch");
            assert_eq!(stock_sum(&got), conserved_total);
            reopened
                .with_catalog_mut(|c| c.verify_integrity().unwrap())
                .unwrap();
        }
    }

    // ------------------------------------------------------------------------
    // Scenario 5: Checkpoint + WAL recycle clears `fpi_logged_pages` -> next update
    //             emits fresh `FpiPage`, followed by `PageDelta` again!
    // ------------------------------------------------------------------------
    {
        let d = disk.clone_snapshot();
        let (mut reopened, _) = open_fault_session(&d, cfg.clone()).unwrap();
        reopened.flush().unwrap(); // Checkpoint + recycle WAL!
        assert_eq!(
            d.durable_wal_bytes().len(),
            WAL_HEADER_SIZE,
            "WAL should be recycled to 32-byte header"
        );

        let m0 = reopened.with_catalog(|c| c.persistent_store().unwrap().wal_metrics());

        // First update after checkpoint MUST emit fresh FpiPage(s), zero PageDelta!
        reopened
            .execute_one("UPDATE stock SET qty = qty + 1 WHERE id = 1;")
            .unwrap();
        let m1 = reopened.with_catalog(|c| c.persistent_store().unwrap().wal_metrics());
        assert!(
            m1.wal_fpi_frames >= m0.wal_fpi_frames + 2,
            "first update after checkpoint should log Page 0 + data leaf as FpiPage"
        );
        assert_eq!(
            m1.wal_delta_frames, m0.wal_delta_frames,
            "first update after checkpoint must NOT emit PageDelta"
        );

        let wal_after_1 = d.durable_wal_bytes();
        let frames_1 = scan_wal_frames(&wal_after_1);
        assert!(
            frames_1
                .iter()
                .any(|f| f.1 == WalFrameKind::FpiPage && f.4 > 0),
            "expected FpiPage for data page after WAL recycle"
        );
        assert!(
            frames_1.iter().all(|f| f.1 != WalFrameKind::PageDelta),
            "no PageDelta allowed on first touch after WAL recycle"
        );

        // Second..tenth updates on same page MUST emit PageDelta frames!
        for _ in 0..9 {
            reopened
                .execute_one("UPDATE stock SET qty = qty + 1 WHERE id = 1;")
                .unwrap();
        }
        let m2 = reopened.with_catalog(|c| c.persistent_store().unwrap().wal_metrics());
        assert_eq!(
            m2.wal_fpi_frames, m1.wal_fpi_frames,
            "subsequent in-place updates should emit zero additional FPIs"
        );
        assert_eq!(
            m2.wal_delta_frames,
            m1.wal_delta_frames + 9,
            "expected 9 PageDelta frames on subsequent updates"
        );

        let wal_after_10 = d.durable_wal_bytes();
        let frames_10 = scan_wal_frames(&wal_after_10);
        let deltas_10 = frames_10
            .iter()
            .filter(|f| f.1 == WalFrameKind::PageDelta)
            .count();
        assert_eq!(deltas_10, 9);

        // Drop without flush, power loss, reopen, and verify all 10 updates survived!
        drop(reopened);
        d.simulate_power_loss();
        let (mut final_s, _) = open_fault_session(&d, cfg).unwrap();
        let got = read_stock_map(&mut final_s);
        let mut expected = ledger.clone();
        *expected.get_mut(&1).unwrap() += 10;
        assert_eq!(got, expected);
        final_s
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
    }
}

// ============================================================================
// 3. 5,000-Op Deterministic Fuzz & Mixed Load (Delta WAL + Zero-Copy Scans + Reopens)
// ============================================================================

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FuzzRow {
    grp: i32,
    code: Option<String>,
    val: i32,
    note: String,
}

#[test]
fn randomized_5000_op_fuzz_and_mixed_load_with_delta_wal_and_reopens() {
    let disk = FaultDiskBackend::new();
    let cfg = PersistentStoreConfig {
        max_cached_pages: 48, // Force frequent CLOCK evictions + warmups!
        max_tx_dirty_pages: 1024,
        checkpoint_wal_bytes: 512 * 1024, // Mix auto-checkpoints with explicit checkpoints & crashes
        wal_archive_dir: None,
        ..PersistentStoreConfig::default()
    };

    let mut rng = XorShift64::new(0x57A9_E900_D317_A009);
    let mut oracle: BTreeMap<i32, FuzzRow> = BTreeMap::new();
    let (mut session, _) = open_fault_session(&disk, cfg.clone()).unwrap();

    session
        .execute_one(
            "CREATE TABLE fuzz_items (\
                id INT PRIMARY KEY, \
                grp INT NOT NULL, \
                code VARCHAR(32), \
                val INT NOT NULL, \
                note VARCHAR(4000) NOT NULL, \
                INDEX idx_grp (grp), \
                UNIQUE INDEX uq_code (code)\
            );",
        )
        .unwrap();

    let key_space = 250i32;
    let grp_space = 20i32;
    let mut total_delta_frames = 0u64;
    let mut total_fpi_frames = 0u64;
    let mut total_reopens = 0u64;
    let mut total_checkpoints = 0u64;
    let mut total_rollbacks = 0u64;

    let collect_metrics =
        |s: &Session| s.with_catalog(|c| c.persistent_store().unwrap().wal_metrics());
    let mut prev_m = collect_metrics(&session);

    for step in 0..5000usize {
        let roll = rng.gen_range(100);

        if roll < 24 {
            // INSERT (including occasional duplicate PK, duplicate UNIQUE code, NULL code, overflow note)
            let id = (rng.gen_range(key_space as usize) as i32) + 1;
            let grp = rng.gen_range(grp_space as usize) as i32;
            let code = if rng.gen_range(5) == 0 {
                None
            } else {
                Some(format!("c-{}", rng.gen_range(300)))
            };
            let val = (rng.next_u64() % 100_000) as i32;
            let note = if rng.gen_range(40) == 0 {
                // Overflow value (> 2000 bytes) to exercise mixed inline + overflow scans!
                format!("ov-{id:04}-step-{step}-{}", "O".repeat(2400))
            } else {
                let pad_len = 8 + rng.gen_range(48);
                format!("n-{id:04}-{}", "a".repeat(pad_len))
            };

            let dup_pk = oracle.contains_key(&id);
            let dup_code = code.as_ref().is_some_and(|c| {
                oracle
                    .values()
                    .any(|r| r.code.as_deref() == Some(c.as_str()))
            });

            let code_val = match &code {
                Some(c) => Value::Text(c.clone()),
                None => Value::Null,
            };
            let res = session.execute_with_params(
                "INSERT INTO fuzz_items (id, grp, code, val, note) VALUES (?, ?, ?, ?, ?);",
                &[
                    Value::Int(id),
                    Value::Int(grp),
                    code_val,
                    Value::Int(val),
                    Value::Text(note.clone()),
                ],
            );

            if dup_pk || dup_code {
                let err = res.expect_err("expected duplicate key error");
                assert_eq!(err.errno, 1062, "step {step}: expected 1062, got {err:?}");
            } else {
                res.unwrap_or_else(|e| panic!("step {step}: unexpected insert error: {e:?}"));
                oracle.insert(
                    id,
                    FuzzRow {
                        grp,
                        code,
                        val,
                        note,
                    },
                );
            }
        } else if roll < 60 {
            // UPDATE (in-place fixed-size val update OR indexed grp/code/note mutation)
            let id = (rng.gen_range(key_space as usize) as i32) + 1;
            let exists = oracle.contains_key(&id);
            if rng.gen_range(2) == 0 {
                // Pure fixed-width in-place INT update -> optimal tiny PageDelta!
                let new_val = (rng.next_u64() % 100_000) as i32;
                let out = session
                    .execute_with_params(
                        "UPDATE fuzz_items SET val = ? WHERE id = ?;",
                        &[Value::Int(new_val), Value::Int(id)],
                    )
                    .unwrap();
                if let QueryOutput::Exec { affected_rows, .. } = out {
                    if exists {
                        let r = oracle.get_mut(&id).unwrap();
                        if r.val != new_val {
                            assert_eq!(affected_rows, 1);
                            r.val = new_val;
                        }
                    } else {
                        assert_eq!(affected_rows, 0);
                    }
                } else {
                    panic!("expected Exec");
                }
            } else {
                // Multi-column update touching secondary index `idx_grp`, unique `uq_code`, and `note`
                let new_grp = rng.gen_range(grp_space as usize) as i32;
                let new_code = if rng.gen_range(5) == 0 {
                    None
                } else {
                    Some(format!("c-{}", rng.gen_range(300)))
                };
                let new_val = (rng.next_u64() % 100_000) as i32;
                let new_note = if rng.gen_range(35) == 0 {
                    format!("ov-u-{id:04}-step-{step}-{}", "U".repeat(2500))
                } else {
                    let pad_len = 8 + rng.gen_range(48);
                    format!("u-{id:04}-{}", "b".repeat(pad_len))
                };

                let dup_code = exists
                    && new_code.as_ref().is_some_and(|c| {
                        oracle
                            .iter()
                            .any(|(&oid, r)| oid != id && r.code.as_deref() == Some(c.as_str()))
                    });

                let code_val = match &new_code {
                    Some(c) => Value::Text(c.clone()),
                    None => Value::Null,
                };
                let res = session.execute_with_params(
                    "UPDATE fuzz_items SET grp = ?, code = ?, val = ?, note = ? WHERE id = ?;",
                    &[
                        Value::Int(new_grp),
                        code_val,
                        Value::Int(new_val),
                        Value::Text(new_note.clone()),
                        Value::Int(id),
                    ],
                );
                if dup_code {
                    let err = res.expect_err("expected unique collision on update");
                    assert_eq!(err.errno, 1062);
                } else {
                    res.unwrap_or_else(|e| panic!("step {step}: unexpected update error: {e:?}"));
                    if let Some(r) = oracle.get_mut(&id) {
                        r.grp = new_grp;
                        r.code = new_code;
                        r.val = new_val;
                        r.note = new_note;
                    }
                }
            }
        } else if roll < 75 {
            // DELETE
            let id = (rng.gen_range(key_space as usize) as i32) + 1;
            let out = session
                .execute_with_params("DELETE FROM fuzz_items WHERE id = ?;", &[Value::Int(id)])
                .unwrap();
            let removed = oracle.remove(&id).is_some();
            assert!(matches!(
                out,
                QueryOutput::Exec { affected_rows, .. } if affected_rows == u64::from(removed)
            ));
        } else if roll < 85 {
            // Secondary index lookup (`WHERE grp = ?` -> exercises zero-copy index scan + lookup)
            let target_grp = rng.gen_range(grp_space as usize) as i32;
            let QueryOutput::Rows { rows, .. } = session
                .execute_with_params(
                    "SELECT id, val FROM fuzz_items WHERE grp = ? ORDER BY id;",
                    &[Value::Int(target_grp)],
                )
                .unwrap()
            else {
                panic!("expected rows");
            };
            let expected: Vec<Vec<Value>> = oracle
                .iter()
                .filter(|(_, r)| r.grp == target_grp)
                .map(|(&id, r)| vec![Value::Int(id), Value::Int(r.val)])
                .collect();
            assert_eq!(
                rows, expected,
                "step {step}: idx_grp mismatch for grp={target_grp}"
            );
        } else if roll < 93 {
            // PK range scan (exercises zero-copy inline scan + overflow fallback!)
            let a = (rng.gen_range(key_space as usize) as i32) + 1;
            let b = (rng.gen_range(key_space as usize) as i32) + 1;
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            let QueryOutput::Rows { rows, .. } = session
                .execute_with_params(
                    "SELECT id, grp, code, val, note FROM fuzz_items WHERE id >= ? AND id <= ? ORDER BY id;",
                    &[Value::Int(lo), Value::Int(hi)],
                )
                .unwrap()
            else {
                panic!("expected rows");
            };
            let expected: Vec<Vec<Value>> = oracle
                .range(lo..=hi)
                .map(|(&id, r)| {
                    vec![
                        Value::Int(id),
                        Value::Int(r.grp),
                        match &r.code {
                            Some(c) => Value::Text(c.clone()),
                            None => Value::Null,
                        },
                        Value::Int(r.val),
                        Value::Text(r.note.clone()),
                    ]
                })
                .collect();
            assert_eq!(
                rows, expected,
                "step {step}: PK range scan [{lo}..={hi}] mismatch"
            );
        } else if roll < 97 {
            // Explicit BEGIN ... mutations ... ROLLBACK (must leave oracle & storage untouched!)
            session.execute_one("BEGIN;").unwrap();
            let id = (rng.gen_range(key_space as usize) as i32) + 1;
            let _ = session.execute_with_params(
                "UPDATE fuzz_items SET val = val + 777 WHERE id = ?;",
                &[Value::Int(id)],
            );
            let _ = session.execute_with_params(
                "DELETE FROM fuzz_items WHERE id = ?;",
                &[Value::Int((id % key_space) + 1)],
            );
            session.execute_one("ROLLBACK;").unwrap();
            total_rollbacks += 1;
        } else if roll < 99 {
            // Explicit checkpoint (recycles WAL and clears fpi_logged_pages)
            session.flush().unwrap();
            total_checkpoints += 1;
        } else {
            // Simulated crash + power loss + WAL recovery reopen!
            let m = collect_metrics(&session);
            total_delta_frames += m.wal_delta_frames.saturating_sub(prev_m.wal_delta_frames);
            total_fpi_frames += m.wal_fpi_frames.saturating_sub(prev_m.wal_fpi_frames);
            drop(session);
            disk.simulate_power_loss();
            let (mut reopened, _) = open_fault_session(&disk, cfg.clone()).unwrap();
            reopened
                .with_catalog_mut(|c| c.verify_integrity().unwrap())
                .unwrap();
            prev_m = collect_metrics(&reopened);
            session = reopened;
            total_reopens += 1;
        }
    }

    let final_m = collect_metrics(&session);
    total_delta_frames += final_m
        .wal_delta_frames
        .saturating_sub(prev_m.wal_delta_frames);
    total_fpi_frames += final_m.wal_fpi_frames.saturating_sub(prev_m.wal_fpi_frames);

    eprintln!(
        "[stage9_fuzz_5000] live_rows={}, fpi_frames={total_fpi_frames}, \
         delta_frames={total_delta_frames}, checkpoints={total_checkpoints}, \
         rollbacks={total_rollbacks}, crash_reopens={total_reopens}",
        oracle.len()
    );
    assert!(
        total_delta_frames >= 1000,
        "expected >= 1000 PageDelta frames across 5000-op fuzz, got {total_delta_frames}"
    );
    assert!(
        total_reopens >= 10,
        "expected >= 10 crash reopens during fuzz"
    );
    assert!(
        total_checkpoints >= 10,
        "expected >= 10 checkpoints during fuzz"
    );

    // Final simulated power loss + reopen + full oracle & index & integrity verification!
    drop(session);
    disk.simulate_power_loss();
    let (mut reopened, _) = open_fault_session(&disk, cfg).unwrap();

    let QueryOutput::Rows { rows, .. } = reopened
        .execute_one("SELECT id, grp, code, val, note FROM fuzz_items ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), oracle.len());
    for (row, (&id, expected)) in rows.iter().zip(oracle.iter()) {
        assert_eq!(row[0], Value::Int(id));
        assert_eq!(row[1], Value::Int(expected.grp));
        assert_eq!(
            row[2],
            match &expected.code {
                Some(c) => Value::Text(c.clone()),
                None => Value::Null,
            }
        );
        assert_eq!(row[3], Value::Int(expected.val));
        assert_eq!(row[4], Value::Text(expected.note.clone()));
    }

    // Verify secondary index agrees 100% with oracle for every group!
    for grp in 0..grp_space {
        let QueryOutput::Rows { rows, .. } = reopened
            .execute_with_params(
                "SELECT id FROM fuzz_items WHERE grp = ? ORDER BY id;",
                &[Value::Int(grp)],
            )
            .unwrap()
        else {
            panic!("expected rows");
        };
        let exp: Vec<Vec<Value>> = oracle
            .iter()
            .filter(|(_, r)| r.grp == grp)
            .map(|(&id, _)| vec![Value::Int(id)])
            .collect();
        assert_eq!(rows, exp, "final idx_grp mismatch for grp={grp}");
    }

    let stats = reopened
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
    assert_eq!(stats.tables["fuzz_items"].entry_count, oracle.len() as u64);
}
