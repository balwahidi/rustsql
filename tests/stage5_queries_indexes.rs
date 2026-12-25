use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF,
    CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD, CLIENT_PLUGIN_AUTH,
    CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41, CLIENT_SECURE_CONNECTION,
    CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT, FIELD_FLAG_NOT_NULL, compute_caching_sha2_scramble,
    read_lenenc_int, read_packet, write_lenenc_int, write_packet,
};
use rustsql::storage::pager::DB_FILE_NAME;
use rustsql::{
    Catalog, ErrorCategory, FaultDiskBackend, LoopbackServer, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG,
    MYSQL_TYPE_NEWDECIMAL, PersistentStore, PersistentStoreConfig, QueryOutput, RecoveryReport,
    ServerConfig, Session, SessionConfig, SharedCatalog, StorageError, TableLayoutMode, Value,
};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_stage5_{label}_{}_{}_{}",
            std::process::id(),
            nanos,
            id
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn db_path(&self) -> PathBuf {
        self.path.join(DB_FILE_NAME)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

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

    fn next_uuid(&mut self) -> String {
        let a = self.next_u64();
        let b = self.next_u64();
        format!(
            "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
            (a >> 32) as u32,
            ((a >> 16) & 0xFFFF) as u16,
            (a & 0xFFFF) as u16,
            (b >> 48) as u16,
            b & 0x0000_FFFF_FFFF_FFFF
        )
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

fn query_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"))
    {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("expected Rows for `{sql}`, got {other:?}"),
    }
}

fn explain_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    let explain_sql = format!("EXPLAIN {sql}");
    let out = session
        .execute_one(&explain_sql)
        .unwrap_or_else(|e| panic!("EXPLAIN failed ({explain_sql}): {e}"));
    let QueryOutput::Rows { columns, rows } = out else {
        panic!("expected EXPLAIN Rows");
    };
    let col_names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        col_names,
        vec![
            "id",
            "select_type",
            "table",
            "partitions",
            "type",
            "possible_keys",
            "key",
            "key_len",
            "ref",
            "rows",
            "filtered",
            "Extra"
        ]
    );
    rows
}

// ============================================================================
// 1. E05 Hybrid Adaptive RowID (Wide VARCHAR(36) UUID PK + 5 Secondary Indexes)
// ============================================================================

#[test]
fn e05_hybrid_rowid_wide_uuid_indexes_and_disk_size() {
    let dir = TempDir::new("e05_wide_uuid");
    let mut rng = XorShift64::new(0xE050_2026_1729_0005);
    let row_count = 2_000usize;
    let mut uuids: Vec<String> = Vec::with_capacity(row_count);

    let db_bytes: u64;
    let updated_old_uuid: String;
    let updated_new_uuid = "ffffffff-ffff-4fff-8fff-ffffffffffff".to_owned();
    let updated_target_c1: String;

    {
        let mut session = Session::open(dir.path()).unwrap();

        // Compact INT and BIGINT PK tables must auto-select Clustered (0 extra PK mapping index).
        session
            .execute_one("CREATE TABLE compact_int (id INT PRIMARY KEY, v VARCHAR(32) NOT NULL);")
            .unwrap();
        session
            .execute_one(
                "CREATE TABLE compact_big (id BIGINT PRIMARY KEY, v VARCHAR(32) NOT NULL);",
            )
            .unwrap();

        // Wide VARCHAR(36) UUID PK table with 5 secondary indexes must auto-select RowId!
        session
            .execute_one(
                "CREATE TABLE events (\
                    id VARCHAR(36) PRIMARY KEY, \
                    c1 VARCHAR(16) NOT NULL, \
                    c2 VARCHAR(16) NOT NULL, \
                    c3 INT NOT NULL, \
                    c4 BIGINT NOT NULL, \
                    c5 VARCHAR(16), \
                    payload VARCHAR(128) NOT NULL, \
                    INDEX idx_c1 (c1), \
                    INDEX idx_c2 (c2)\
                );",
            )
            .unwrap();
        session
            .execute_one("CREATE INDEX idx_c3 ON events (c3);")
            .unwrap();
        session
            .execute_one("CREATE INDEX idx_c4 ON events (c4);")
            .unwrap();
        session
            .execute_one("CREATE INDEX idx_c5 ON events (c5);")
            .unwrap();

        // Verify hybrid adaptive layout selection!
        session.with_catalog(|cat| {
            let e_int = cat.get_catalog_entry("compact_int").unwrap();
            assert_eq!(e_int.layout_mode, TableLayoutMode::Clustered);
            assert_eq!(e_int.pk_index_root_page, 0);

            let e_big = cat.get_catalog_entry("compact_big").unwrap();
            assert_eq!(e_big.layout_mode, TableLayoutMode::Clustered);
            assert_eq!(e_big.pk_index_root_page, 0);

            let e_uuid = cat.get_catalog_entry("events").unwrap();
            assert_eq!(e_uuid.layout_mode, TableLayoutMode::RowId);
            assert_ne!(e_uuid.pk_index_root_page, 0);
            assert_eq!(e_uuid.schema.indexes.len(), 5);
        });

        // Bulk load 2,000 random-UUID rows in batches of 250 inside transactions.
        for batch in 0..(row_count / 250) {
            session.execute_one("BEGIN;").unwrap();
            for j in 0..250 {
                let idx = batch * 250 + j;
                let uuid = rng.next_uuid();
                assert_eq!(uuid.len(), 36);
                let c1 = format!("grp-{:03}", idx % 100);
                let c2 = format!("reg-{:02}", idx % 20);
                let c3 = (idx as i32) % 50 - 25;
                let c4 = 10_000_000_000i64 + (idx as i64) * 7;
                let c5 = if idx % 10 == 0 {
                    Value::Null
                } else {
                    Value::Text(format!("tag-{:03}", idx % 40))
                };
                let payload = format!("event-body-{idx:05}-{}", "p".repeat(80));
                session
                    .execute_with_params(
                        "INSERT INTO events (id, c1, c2, c3, c4, c5, payload) VALUES (?, ?, ?, ?, ?, ?, ?);",
                        &[
                            Value::Text(uuid.clone()),
                            Value::Text(c1),
                            Value::Text(c2),
                            Value::Int(c3),
                            Value::BigInt(c4),
                            c5,
                            Value::Text(payload),
                        ],
                    )
                    .unwrap();
                uuids.push(uuid);
            }
            session.execute_one("COMMIT;").unwrap();
        }

        session.flush().unwrap();
        let stats = session
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        db_bytes = fs::metadata(dir.db_path()).unwrap().len();

        let primary_pages = stats.tables["events"].total_pages();
        let pk_map_pages = stats.pk_map_stats["events"].total_pages();
        let sec_pages_sum: u32 = stats.index_stats["events"]
            .values()
            .map(|s| s.total_pages())
            .sum();
        println!(
            "[E05 wide-UUID 2000 rows × 5 sec indexes] rustsql.db={} B ({:.2} KiB), primary_pages={} (fill={:.1}%), pk_map_pages={}, sec5_pages={} (total_pages={})",
            db_bytes,
            db_bytes as f64 / 1024.0,
            primary_pages,
            stats.tables["events"].leaf_fill_factor() * 100.0,
            pk_map_pages,
            sec_pages_sum,
            stats.total_pages
        );

        assert_eq!(stats.tables["events"].entry_count, row_count as u64);
        assert_eq!(stats.pk_map_stats["events"].entry_count, row_count as u64);
        for (iname, istats) in &stats.index_stats["events"] {
            assert_eq!(
                istats.entry_count, row_count as u64,
                "index {iname} row count mismatch"
            );
        }
        // E05 benefit: sequential RowID appends pack primary leaves tightly (>= 80% fill!),
        // and 5 secondary indexes storing 8-byte RowIDs stay compact (< 2.5 MiB total DB).
        assert!(
            stats.tables["events"].leaf_fill_factor() >= 0.80,
            "expected >= 80% sequential RowID primary leaf fill, got {:.1}%",
            stats.tables["events"].leaf_fill_factor() * 100.0
        );
        assert!(
            db_bytes < 2_500_000,
            "expected compact E05 RowID wide-UUID database < 2.5 MB, got {db_bytes} B"
        );

        // Covering secondary lookup (`SELECT c1 FROM events WHERE c1 = 'grp-007'`).
        let exp_cov = explain_rows(&mut session, "SELECT c1 FROM events WHERE c1 = 'grp-007';");
        assert_eq!(exp_cov[0][4], Value::Text("ref".into()));
        assert_eq!(exp_cov[0][6], Value::Text("idx_c1".into()));
        assert!(
            exp_cov[0][11]
                .as_str()
                .unwrap_or("")
                .contains("Using index"),
            "expected covering index scan: {:?}",
            exp_cov[0]
        );
        let cov_rows = query_rows(&mut session, "SELECT c1 FROM events WHERE c1 = 'grp-007';");
        assert_eq!(cov_rows.len(), 20);

        // Non-covering secondary lookup (`SELECT id, payload FROM events WHERE c1 = 'grp-007'`).
        let exp_noncov = explain_rows(
            &mut session,
            "SELECT id, payload FROM events WHERE c1 = 'grp-007' ORDER BY id;",
        );
        assert_eq!(exp_noncov[0][4], Value::Text("ref".into()));
        assert_eq!(exp_noncov[0][6], Value::Text("idx_c1".into()));
        assert!(
            !exp_noncov[0][11]
                .as_str()
                .unwrap_or("")
                .contains("Using index"),
            "RowId secondary index must NOT claim covering when wide PK `id` & `payload` are projected"
        );
        let idx_rows = query_rows(
            &mut session,
            "SELECT id, payload FROM events WHERE c1 = 'grp-007' ORDER BY id;",
        );
        session.config_mut().force_full_scan = true;
        let scan_rows = query_rows(
            &mut session,
            "SELECT id, payload FROM events WHERE c1 = 'grp-007' ORDER BY id;",
        );
        session.config_mut().force_full_scan = false;
        assert_eq!(idx_rows, scan_rows);
        assert_eq!(idx_rows.len(), 20);

        // PK update on RowID table: zero stale aliases, all 5 secondary indexes resolve new PK!
        updated_old_uuid = uuids[42].clone();
        updated_target_c1 = format!("grp-{:03}", 42);
        session
            .execute_with_params(
                "UPDATE events SET id = ?, payload = 'updated-wide-pk' WHERE id = ?;",
                &[
                    Value::Text(updated_new_uuid.clone()),
                    Value::Text(updated_old_uuid.clone()),
                ],
            )
            .unwrap();

        // Old UUID must NOT exist anywhere!
        let old_probe = session
            .execute_with_params(
                "SELECT id, payload FROM events WHERE id = ?;",
                &[Value::Text(updated_old_uuid.clone())],
            )
            .unwrap();
        let QueryOutput::Rows { rows, .. } = old_probe else {
            panic!("expected rows");
        };
        assert!(rows.is_empty(), "stale alias detected for old UUID!");

        // New UUID resolves directly via PK map AND via secondary index `idx_c1`!
        let new_probe = session
            .execute_with_params(
                "SELECT id, c1, payload FROM events WHERE id = ?;",
                &[Value::Text(updated_new_uuid.clone())],
            )
            .unwrap();
        let QueryOutput::Rows { rows, .. } = new_probe else {
            panic!("expected rows");
        };
        assert_eq!(
            rows,
            vec![vec![
                Value::Text(updated_new_uuid.clone()),
                Value::Text(updated_target_c1.clone()),
                Value::Text("updated-wide-pk".into()),
            ]]
        );

        let via_sec = session
            .execute_with_params(
                "SELECT id, payload FROM events WHERE c1 = ? AND payload = 'updated-wide-pk';",
                &[Value::Text(updated_target_c1.clone())],
            )
            .unwrap();
        let QueryOutput::Rows { rows, .. } = via_sec else {
            panic!("expected rows");
        };
        assert_eq!(
            rows,
            vec![vec![
                Value::Text(updated_new_uuid.clone()),
                Value::Text("updated-wide-pk".into()),
            ]]
        );

        // Drop one secondary index and verify pages are reclaimed cleanly.
        session.execute_one("DROP INDEX idx_c5 ON events;").unwrap();
        let stats_after_drop = session
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        assert!(stats_after_drop.free_pages > 0);
        assert_eq!(stats_after_drop.index_stats["events"].len(), 4);

        session.flush().unwrap();
    }

    // Reopen from disk and verify layout, indexes, PK update, and full integrity survived!
    {
        let mut reopened = Session::open(dir.path()).unwrap();
        reopened.with_catalog(|cat| {
            let e = cat.get_catalog_entry("events").unwrap();
            assert_eq!(e.layout_mode, TableLayoutMode::RowId);
            assert_ne!(e.pk_index_root_page, 0);
            assert_eq!(e.schema.indexes.len(), 4);
        });
        let rows = query_rows(
            &mut reopened,
            &format!("SELECT id, payload FROM events WHERE id = '{updated_new_uuid}';"),
        );
        assert_eq!(
            rows,
            vec![vec![
                Value::Text(updated_new_uuid),
                Value::Text("updated-wide-pk".into()),
            ]]
        );
        let stale = query_rows(
            &mut reopened,
            &format!("SELECT id FROM events WHERE id = '{updated_old_uuid}';"),
        );
        assert!(stale.is_empty());

        let stats = reopened
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        assert_eq!(stats.tables["events"].entry_count, row_count as u64);
    }
}

// ============================================================================
// 2. Indexed vs Full-Scan Oracle Equivalence (30+ Diverse Stage 5 Queries)
// ============================================================================

#[test]
fn indexed_vs_full_scan_oracle_equivalence() {
    let dir = TempDir::new("oracle_equiv");
    let mut pers = Session::open(dir.path()).unwrap();
    let mut mem = Session::new();

    let setup_stmts = [
        "CREATE TABLE stock (\
            id INT PRIMARY KEY, \
            sku VARCHAR(16) NOT NULL UNIQUE, \
            category VARCHAR(16), \
            qty INT, \
            price BIGINT NOT NULL, \
            INDEX idx_cat_qty (category, qty), \
            INDEX idx_price (price)\
        );",
        "CREATE TABLE orders (\
            id INT PRIMARY KEY, \
            customer VARCHAR(32), \
            status VARCHAR(16) NOT NULL, \
            total BIGINT, \
            INDEX idx_status_cust (status, customer)\
        );",
        "CREATE TABLE `lines` (\
            id BIGINT PRIMARY KEY, \
            order_id INT NOT NULL, \
            stock_id INT, \
            units INT NOT NULL, \
            discount INT, \
            INDEX idx_order (order_id), \
            INDEX idx_stock (stock_id)\
        );",
        "INSERT INTO stock (id, sku, category, qty, price) VALUES \
            (1, 'SKU-A', 'drink', 10, 500), \
            (2, 'SKU-B', 'drink', 20, 300), \
            (3, 'SKU-C', 'drink', NULL, 400), \
            (4, 'SKU-D', 'food', -5, 1200), \
            (5, 'SKU-E', 'food', 0, 800), \
            (6, 'SKU-F', 'food', 20, 800), \
            (7, 'SKU-G', NULL, 15, 250), \
            (8, 'SKU-H', NULL, NULL, 9000000000), \
            (9, 'SKU-I', 'merch', 50, -100);",
        "INSERT INTO orders (id, customer, status, total) VALUES \
            (101, 'Alice', 'paid', 1500), \
            (102, 'Bob', 'paid', 800), \
            (103, 'Alice', 'open', NULL), \
            (104, NULL, 'open', 0), \
            (105, 'Cara', 'cancelled', 300);",
        "INSERT INTO `lines` (id, order_id, stock_id, units, discount) VALUES \
            (1001, 101, 1, 2, 0), \
            (1002, 101, 2, 1, 50), \
            (1003, 101, 4, 3, NULL), \
            (1004, 102, 2, 4, 10), \
            (1005, 102, 5, 1, 0), \
            (1006, 103, 7, 2, NULL), \
            (1007, 103, NULL, 5, 0), \
            (1008, 104, 999, 1, 0);",
    ];

    for sql in &setup_stmts {
        pers.execute_one(sql).unwrap();
        mem.execute_one(sql).unwrap();
    }

    let queries = [
        // 1. Point PK & Unique lookups
        "SELECT id, sku, qty FROM stock WHERE id = 4;",
        "SELECT id, sku, price FROM stock WHERE sku = 'SKU-H';",
        "SELECT id, sku FROM stock WHERE id = 999;",
        // 2. Range scans (<, <=, >, >=, BETWEEN, NOT BETWEEN, negative ints, out-of-range int bounds)
        "SELECT id, qty FROM stock WHERE id >= 3 AND id < 7 ORDER BY id;",
        "SELECT id, price FROM stock WHERE price BETWEEN 300 AND 1200 ORDER BY price ASC, id ASC;",
        "SELECT id, price FROM stock WHERE price NOT BETWEEN 300 AND 1200 ORDER BY id;",
        "SELECT id, qty FROM stock WHERE qty <= 10 ORDER BY qty ASC, id ASC;",
        "SELECT id, qty FROM stock WHERE qty > -10 AND qty < 25 ORDER BY qty DESC, id ASC;",
        "SELECT id, sku FROM stock WHERE id < 9999999999 ORDER BY id;",
        "SELECT id, sku FROM stock WHERE id > 9999999999 ORDER BY id;",
        "SELECT id, sku FROM stock WHERE id = 9999999999;",
        // 3. IN / NOT IN (including NULL inside list -> 3-valued logic!)
        "SELECT id, sku FROM stock WHERE id IN (2, 5, 8, 2) ORDER BY id;",
        "SELECT id, sku FROM stock WHERE category IN ('drink', 'merch', NULL) ORDER BY id;",
        "SELECT id, sku FROM stock WHERE category NOT IN ('drink', 'merch') ORDER BY id;",
        "SELECT id, sku FROM stock WHERE category NOT IN ('drink', NULL) ORDER BY id;",
        "SELECT id, qty FROM stock WHERE qty IN (20, NULL) ORDER BY id;",
        // 4. IS NULL / IS NOT NULL & 3-valued logic truth table
        "SELECT id, category, qty FROM stock WHERE category IS NULL ORDER BY id;",
        "SELECT id, category, qty FROM stock WHERE category IS NOT NULL ORDER BY id;",
        "SELECT id FROM stock WHERE qty = NULL ORDER BY id;",
        "SELECT id FROM stock WHERE NOT (qty = NULL) ORDER BY id;",
        "SELECT id FROM stock WHERE (qty = NULL) OR (id = 1) ORDER BY id;",
        "SELECT id FROM stock WHERE NOT ((qty = NULL) AND (id = 999)) ORDER BY id;",
        "SELECT id FROM stock WHERE qty BETWEEN 10 AND NULL ORDER BY id;",
        "SELECT id FROM stock WHERE qty NOT BETWEEN 100 AND NULL ORDER BY id;",
        // 5. Composite index prefix, prefix + range, prefix + IN, covering scans
        "SELECT id, category, qty FROM stock WHERE category = 'food' ORDER BY id;",
        "SELECT id, category, qty FROM stock WHERE category = 'food' AND qty = 20 ORDER BY id;",
        "SELECT id, category, qty FROM stock WHERE category = 'food' AND qty >= 0 AND qty <= 20 ORDER BY qty, id;",
        "SELECT id, category, qty FROM stock WHERE category = 'drink' AND qty IS NULL ORDER BY id;",
        "SELECT category, qty FROM stock WHERE category = 'drink' ORDER BY qty ASC, id ASC;",
        "SELECT COUNT(*) FROM stock WHERE category = 'food';",
        // 6. INNER JOIN, LEFT JOIN, LEFT OUTER JOIN anti-join, 3-way JOIN
        "SELECT o.id, o.customer, l.units FROM orders o INNER JOIN `lines` l ON o.id = l.order_id ORDER BY o.id, l.id;",
        "SELECT o.id, o.customer, l.id AS line_id, l.units FROM orders o LEFT JOIN `lines` l ON o.id = l.order_id ORDER BY o.id, l.id;",
        "SELECT o.id, o.customer FROM orders o LEFT OUTER JOIN `lines` l ON o.id = l.order_id WHERE l.id IS NULL ORDER BY o.id;",
        "SELECT o.id, s.sku, l.units, l.units * s.price AS line_val \
         FROM orders o \
         INNER JOIN `lines` l ON o.id = l.order_id \
         LEFT JOIN stock s ON l.stock_id = s.id \
         ORDER BY o.id, l.id;",
        "SELECT l.id, s.sku FROM `lines` l LEFT JOIN stock s ON l.stock_id = s.id WHERE s.id IS NULL ORDER BY l.id;",
        // 7. GROUP BY, HAVING, all 6 aggregates, NULL groups, empty groups
        "SELECT category, COUNT(*) AS cnt, COUNT(qty) AS non_null_qty, SUM(qty) AS sum_qty, MIN(qty) AS min_qty, MAX(qty) AS max_qty, AVG(qty) AS avg_qty \
         FROM stock GROUP BY category ORDER BY category ASC;",
        "SELECT category, COUNT(*) AS cnt, SUM(price) AS tot_price \
         FROM stock GROUP BY category HAVING COUNT(*) >= 2 ORDER BY tot_price DESC;",
        "SELECT status, COUNT(*) AS n, SUM(total) AS s, AVG(total) AS a \
         FROM orders GROUP BY status ORDER BY status;",
        "SELECT COUNT(*), COUNT(qty), SUM(qty), MIN(qty), MAX(qty), AVG(qty) FROM stock WHERE id < 0;",
        "SELECT category, COUNT(*) FROM stock WHERE id < 0 GROUP BY category;",
        "SELECT COUNT(*) AS c FROM stock WHERE id < 0 HAVING COUNT(*) > 0;",
        // 8. DISTINCT, wildcards, arithmetic, ORDER BY NULL ordering, LIMIT/OFFSET
        "SELECT DISTINCT category FROM stock ORDER BY category ASC;",
        "SELECT DISTINCT category FROM stock ORDER BY category DESC;",
        "SELECT id, qty FROM stock ORDER BY qty ASC, id ASC;",
        "SELECT id, qty FROM stock ORDER BY qty DESC, id ASC;",
        "SELECT id, qty * 2 - 1 AS adj FROM stock ORDER BY id LIMIT 3 OFFSET 2;",
        "SELECT id, sku FROM stock ORDER BY id LIMIT 4, 3;",
        "SELECT s.* FROM stock s WHERE s.price >= 800 ORDER BY s.id;",
    ];

    for (q_idx, sql) in queries.iter().enumerate() {
        pers.config_mut().force_full_scan = false;
        let pers_idx = pers
            .execute_one(sql)
            .unwrap_or_else(|e| panic!("pers indexed query #{q_idx} failed ({sql}): {e}"));
        pers.config_mut().force_full_scan = true;
        let pers_scan = pers
            .execute_one(sql)
            .unwrap_or_else(|e| panic!("pers full-scan query #{q_idx} failed ({sql}): {e}"));
        pers.config_mut().force_full_scan = false;
        assert_eq!(
            pers_idx, pers_scan,
            "persistent indexed vs full-scan mismatch on query #{q_idx}: {sql}"
        );

        mem.config_mut().force_full_scan = false;
        let mem_idx = mem
            .execute_one(sql)
            .unwrap_or_else(|e| panic!("mem indexed query #{q_idx} failed ({sql}): {e}"));
        mem.config_mut().force_full_scan = true;
        let mem_scan = mem
            .execute_one(sql)
            .unwrap_or_else(|e| panic!("mem full-scan query #{q_idx} failed ({sql}): {e}"));
        mem.config_mut().force_full_scan = false;
        assert_eq!(
            mem_idx, mem_scan,
            "in-memory indexed vs full-scan mismatch on query #{q_idx}: {sql}"
        );
        assert_eq!(
            pers_idx, mem_idx,
            "persistent vs in-memory mismatch on query #{q_idx}: {sql}"
        );
    }

    // Spot-check critical SQL semantics directly!
    // (a) Empty ungrouped aggregate returns 1 row with COUNT=0 and SUM/MIN/MAX/AVG=NULL.
    let empty_agg = query_rows(
        &mut pers,
        "SELECT COUNT(*), COUNT(qty), SUM(qty), MIN(qty), MAX(qty), AVG(qty) FROM stock WHERE id < 0;",
    );
    assert_eq!(
        empty_agg,
        vec![vec![
            Value::BigInt(0),
            Value::BigInt(0),
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
        ]]
    );
    // (b) Empty grouped query returns 0 rows.
    assert!(
        query_rows(
            &mut pers,
            "SELECT category, COUNT(*) FROM stock WHERE id < 0 GROUP BY category;"
        )
        .is_empty()
    );
    // (c) ORDER BY NULLs: first in ASC, last in DESC!
    let asc_nulls = query_rows(&mut pers, "SELECT qty FROM stock ORDER BY qty ASC, id ASC;");
    assert_eq!(asc_nulls[0], vec![Value::Null]);
    assert_eq!(asc_nulls[1], vec![Value::Null]);
    assert_eq!(asc_nulls[2], vec![Value::Int(-5)]);
    let desc_nulls = query_rows(
        &mut pers,
        "SELECT qty FROM stock ORDER BY qty DESC, id ASC;",
    );
    assert_eq!(desc_nulls[0], vec![Value::Int(50)]);
    assert_eq!(desc_nulls[desc_nulls.len() - 2], vec![Value::Null]);
    assert_eq!(desc_nulls[desc_nulls.len() - 1], vec![Value::Null]);
    // (d) NOT IN with NULL returns 0 rows!
    assert!(
        query_rows(
            &mut pers,
            "SELECT id FROM stock WHERE category NOT IN ('drink', NULL);"
        )
        .is_empty()
    );

    pers.with_catalog_mut(|c| c.verify_integrity().unwrap());
}

// ============================================================================
// 3. Unique Indexes, Multiple NULLs, Atomic Rollback, BIGINT & NOT NULL Checks
// ============================================================================

#[test]
fn unique_index_enforces_duplicates_and_allows_multiple_nulls() {
    let dir = TempDir::new("unique_nulls");
    let mut s = Session::open(dir.path()).unwrap();

    s.execute_one(
        "CREATE TABLE users (\
            id BIGINT PRIMARY KEY, \
            email VARCHAR(64) UNIQUE, \
            org_id INT, \
            handle VARCHAR(32), \
            bio VARCHAR(64) NOT NULL, \
            UNIQUE KEY ux_org_handle (org_id, handle)\
        );",
    )
    .unwrap();

    // 1. Strict BIGINT overflow check -> 1264 / 22003.
    let err = s
        .execute_one(
            "INSERT INTO users (id, email, bio) VALUES (9223372036854775808, 'a@x', 'hi');",
        )
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::RangeOverflow);
    assert_eq!(err.errno, 1264);
    assert_eq!(err.sqlstate, "22003");

    let err = s
        .execute_one(
            "INSERT INTO users (id, email, bio) VALUES (-9223372036854775809, 'a@x', 'hi');",
        )
        .unwrap_err();
    assert_eq!(err.errno, 1264);
    assert_eq!(err.sqlstate, "22003");

    // 2. Explicit NULL into NOT NULL column -> 1048 / 23000.
    let err = s
        .execute_one("INSERT INTO users (id, email, bio) VALUES (1, 'a@x', NULL);")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Constraint);
    assert_eq!(err.errno, 1048);
    assert_eq!(err.sqlstate, "23000");

    // 3. Multiple NULLs in single-column UNIQUE (`email`) AND composite UNIQUE (`org_id, handle`)
    //    MUST BE ALLOWED (exact MySQL 8.4 semantics)!
    s.execute_one(
        "INSERT INTO users (id, email, org_id, handle, bio) VALUES \
            (-9223372036854775808, NULL, NULL, NULL, 'min-bigint'), \
            (1, NULL, 10, NULL, 'null-handle-1'), \
            (2, NULL, 10, NULL, 'null-handle-2'), \
            (3, 'alice@x', NULL, 'admin', 'null-org-1'), \
            (4, 'bob@x', NULL, 'admin', 'null-org-2'), \
            (9223372036854775807, 'max@x', 10, 'lead', 'max-bigint');",
    )
    .unwrap();

    // 4. Duplicate non-NULL single-column unique key -> 1062 / 23000, atomic multi-row rollback!
    let err = s
        .execute_one(
            "INSERT INTO users (id, email, org_id, handle, bio) VALUES \
                (100, 'fresh@x', 20, 'new1', 'ok'), \
                (101, 'alice@x', 20, 'new2', 'dup-email');",
        )
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Constraint);
    assert_eq!(err.errno, 1062);
    assert_eq!(err.sqlstate, "23000");
    // Row 100 MUST NOT exist in primary table OR any secondary index!
    assert!(query_rows(&mut s, "SELECT id FROM users WHERE id = 100;").is_empty());
    assert!(query_rows(&mut s, "SELECT id FROM users WHERE email = 'fresh@x';").is_empty());

    // 5. Duplicate non-NULL composite unique key `(10, 'lead')` -> 1062 / 23000!
    let err = s
        .execute_one(
            "INSERT INTO users (id, email, org_id, handle, bio) VALUES (102, 'z@x', 10, 'lead', 'dup-comp');",
        )
        .unwrap_err();
    assert_eq!(err.errno, 1062);
    assert_eq!(err.sqlstate, "23000");

    // 6. Intra-batch duplicate non-NULL unique key -> 1062 / 23000!
    let err = s
        .execute_one(
            "INSERT INTO users (id, email, org_id, handle, bio) VALUES \
                (200, 'twin@x', 30, 't1', 'a'), \
                (201, 'twin@x', 30, 't2', 'b');",
        )
        .unwrap_err();
    assert_eq!(err.errno, 1062);
    assert!(query_rows(&mut s, "SELECT id FROM users WHERE id = 200;").is_empty());

    // 7. UPDATE colliding on unique key -> 1062 / 23000, leaves row unchanged!
    let err = s
        .execute_one("UPDATE users SET email = 'alice@x' WHERE id = 4;")
        .unwrap_err();
    assert_eq!(err.errno, 1062);
    assert_eq!(
        query_rows(&mut s, "SELECT email FROM users WHERE id = 4;"),
        vec![vec![Value::Text("bob@x".into())]]
    );

    // 8. UPDATE swapping unique values across 2 rows atomically in a single statement!
    s.execute_one("UPDATE users SET org_id = 10, handle = 'swap1' WHERE id = 3;")
        .unwrap();
    s.execute_one("UPDATE users SET org_id = 10, handle = 'swap2' WHERE id = 4;")
        .unwrap();
    // Updating bio only (unique columns unchanged) must succeed without self-collision.
    s.execute_one("UPDATE users SET bio = 'updated' WHERE id = 3 OR id = 4;")
        .unwrap();

    // 9. CREATE UNIQUE INDEX on existing duplicate data fails cleanly with 1062 / 23000!
    let err = s
        .execute_one("CREATE UNIQUE INDEX ux_bio ON users (bio);")
        .unwrap_err();
    assert_eq!(err.errno, 1062);
    assert_eq!(err.sqlstate, "23000");

    // 10. UPDATE setting a NOT NULL column to NULL fails with 1048 / 23000!
    let err = s
        .execute_one("UPDATE users SET bio = NULL WHERE id = 1;")
        .unwrap_err();
    assert_eq!(err.errno, 1048);
    assert_eq!(err.sqlstate, "23000");

    // 11. General WHERE DELETE removes matching rows from primary and all secondary indexes!
    s.execute_one("DELETE FROM users WHERE org_id = 10 AND handle IS NULL;")
        .unwrap();
    assert_eq!(
        query_rows(&mut s, "SELECT id FROM users ORDER BY id;"),
        vec![
            vec![Value::BigInt(i64::MIN)],
            vec![Value::BigInt(3)],
            vec![Value::BigInt(4)],
            vec![Value::BigInt(i64::MAX)],
        ]
    );

    // Verify full integrity: zero orphan entries, exact row counts across all trees!
    let stats = s
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
    assert_eq!(stats.tables["users"].entry_count, 4);
    assert_eq!(stats.index_stats["users"]["email"].entry_count, 4);
    assert_eq!(stats.index_stats["users"]["ux_org_handle"].entry_count, 4);
}

// ============================================================================
// 4. EXPLAIN Reports const, ref, range, Using index, eq_ref Join, and ALL
// ============================================================================

#[test]
fn explain_reports_const_ref_range_covering_join_and_all() {
    let dir = TempDir::new("explain_plans");
    let mut s = Session::open(dir.path()).unwrap();

    s.execute_one(
        "CREATE TABLE items (\
            id INT PRIMARY KEY, \
            code VARCHAR(16) NOT NULL UNIQUE, \
            dept VARCHAR(16) NOT NULL, \
            price INT NOT NULL, \
            note VARCHAR(64), \
            INDEX idx_dept_price (dept, price)\
        );",
    )
    .unwrap();
    s.execute_one(
        "CREATE TABLE sales (\
            id INT PRIMARY KEY, \
            item_id INT NOT NULL, \
            qty INT NOT NULL, \
            INDEX idx_item (item_id)\
        );",
    )
    .unwrap();
    s.execute_one(
        "INSERT INTO items (id, code, dept, price, note) VALUES \
            (1, 'C1', 'books', 20, 'n1'), \
            (2, 'C2', 'books', 30, 'n2'), \
            (3, 'C3', 'music', 15, 'n3');",
    )
    .unwrap();
    s.execute_one("INSERT INTO sales (id, item_id, qty) VALUES (10, 1, 2), (11, 2, 5);")
        .unwrap();

    // 1. `const` on PRIMARY
    let r = explain_rows(&mut s, "SELECT * FROM items WHERE id = 1;");
    assert_eq!(r[0][4], Value::Text("const".into()));
    assert_eq!(r[0][6], Value::Text("PRIMARY".into()));
    assert_eq!(r[0][8], Value::Text("const".into()));

    // 2. `const` on UNIQUE secondary index
    let r = explain_rows(&mut s, "SELECT * FROM items WHERE code = 'C2';");
    assert_eq!(r[0][4], Value::Text("const".into()));
    assert_eq!(r[0][6], Value::Text("code".into()));
    assert_eq!(r[0][8], Value::Text("const".into()));

    // 3. `ref` on secondary index (non-covering because `note` is selected)
    let r = explain_rows(&mut s, "SELECT id, note FROM items WHERE dept = 'books';");
    assert_eq!(r[0][4], Value::Text("ref".into()));
    assert_eq!(r[0][6], Value::Text("idx_dept_price".into()));
    assert!(!r[0][11].as_str().unwrap_or("").contains("Using index"));

    // 4. `Using index` (covering index scan: `id` is clustered PK + `dept`, `price` are in idx_dept_price!)
    let r = explain_rows(
        &mut s,
        "SELECT id, dept, price FROM items WHERE dept = 'books';",
    );
    assert_eq!(r[0][4], Value::Text("ref".into()));
    assert_eq!(r[0][6], Value::Text("idx_dept_price".into()));
    assert!(
        r[0][11].as_str().unwrap_or("").contains("Using index"),
        "expected Using index, got {:?}",
        r[0]
    );

    // 5. `range` on secondary composite index
    let r = explain_rows(
        &mut s,
        "SELECT id, note FROM items WHERE dept = 'books' AND price BETWEEN 10 AND 25;",
    );
    assert_eq!(r[0][4], Value::Text("range".into()));
    assert_eq!(r[0][6], Value::Text("idx_dept_price".into()));

    // 6. `range` on PRIMARY
    let r = explain_rows(&mut s, "SELECT * FROM items WHERE id >= 2 AND id <= 3;");
    assert_eq!(r[0][4], Value::Text("range".into()));
    assert_eq!(r[0][6], Value::Text("PRIMARY".into()));

    // 7. `eq_ref` indexed nested-loop JOIN on PK!
    let r = explain_rows(
        &mut s,
        "SELECT s.id, i.note FROM sales s INNER JOIN items i ON s.item_id = i.id;",
    );
    assert_eq!(r.len(), 2);
    assert_eq!(r[1][2], Value::Text("i".into()));
    assert_eq!(r[1][4], Value::Text("eq_ref".into()));
    assert_eq!(r[1][6], Value::Text("PRIMARY".into()));
    assert_eq!(r[1][8], Value::Text("s.item_id".into()));

    // 8. `ref` indexed nested-loop JOIN on secondary index!
    let r = explain_rows(
        &mut s,
        "SELECT i.note, s.qty FROM items i LEFT JOIN sales s ON i.id = s.item_id;",
    );
    assert_eq!(r.len(), 2);
    assert_eq!(r[1][2], Value::Text("s".into()));
    assert_eq!(r[1][4], Value::Text("ref".into()));
    assert_eq!(r[1][6], Value::Text("idx_item".into()));
    assert_eq!(r[1][8], Value::Text("i.id".into()));

    // 9. `ALL` full table scan on unindexed column AND under `force_full_scan = true`
    let r = explain_rows(&mut s, "SELECT * FROM items WHERE note = 'n1';");
    assert_eq!(r[0][4], Value::Text("ALL".into()));
    assert_eq!(r[0][6], Value::Null);

    s.config_mut().force_full_scan = true;
    let r_forced = explain_rows(&mut s, "SELECT * FROM items WHERE id = 1;");
    assert_eq!(r_forced[0][4], Value::Text("ALL".into()));
    assert_eq!(r_forced[0][5], Value::Null);
}

// ============================================================================
// 5. Secondary Indexes Survive WAL Crash Recovery, Rollback & Savepoints
// ============================================================================

#[test]
fn secondary_indexes_survive_wal_crash_recovery_and_rollback() {
    let disk = FaultDiskBackend::new();
    let cfg = PersistentStoreConfig::default();

    // Phase 1: Create both Clustered and RowId wide-PK tables with secondary & unique indexes,
    // commit initial rows, exercise ROLLBACK and statement savepoints, then crash without flush!
    {
        let (mut s, _) = open_fault_session(&disk, cfg.clone()).unwrap();
        s.execute_one(
            "CREATE TABLE ledger (\
                id INT PRIMARY KEY, \
                acct VARCHAR(32) NOT NULL UNIQUE, \
                grp VARCHAR(16) NOT NULL, \
                bal INT NOT NULL, \
                INDEX idx_grp (grp)\
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE docs (\
                uuid VARCHAR(36) PRIMARY KEY, \
                tag VARCHAR(16) NOT NULL, \
                ver INT NOT NULL, \
                INDEX idx_tag (tag)\
            );",
        )
        .unwrap();

        // Commit baseline rows.
        s.execute_one("BEGIN;").unwrap();
        s.execute_one(
            "INSERT INTO ledger (id, acct, grp, bal) VALUES \
                (1, 'acct-1', 'gold', 100), \
                (2, 'acct-2', 'silver', 200);",
        )
        .unwrap();
        s.execute_one(
            "INSERT INTO docs (uuid, tag, ver) VALUES \
                ('11111111-1111-4111-8111-111111111111', 'draft', 1), \
                ('22222222-2222-4222-8222-222222222222', 'final', 2);",
        )
        .unwrap();
        s.execute_one("COMMIT;").unwrap();

        // Rolled-back transaction mutating primary, PK-map, and all secondary indexes!
        s.execute_one("BEGIN;").unwrap();
        s.execute_one(
            "INSERT INTO ledger (id, acct, grp, bal) VALUES (3, 'ghost', 'bronze', 999);",
        )
        .unwrap();
        s.execute_one("UPDATE ledger SET grp = 'mutated' WHERE id = 1;")
            .unwrap();
        s.execute_one("DELETE FROM ledger WHERE id = 2;").unwrap();
        s.execute_one(
            "UPDATE docs SET uuid = '99999999-9999-4999-8999-999999999999', tag = 'gone' \
             WHERE uuid = '11111111-1111-4111-8111-111111111111';",
        )
        .unwrap();
        // Read-your-own-writes inside tx before rollback.
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM ledger WHERE grp = 'mutated';"),
            vec![vec![Value::Int(1)]]
        );
        s.execute_one("ROLLBACK;").unwrap();

        // Verify zero orphan index entries after ROLLBACK.
        assert!(query_rows(&mut s, "SELECT id FROM ledger WHERE grp = 'mutated';").is_empty());
        assert!(query_rows(&mut s, "SELECT id FROM ledger WHERE acct = 'ghost';").is_empty());
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM ledger WHERE grp = 'gold';"),
            vec![vec![Value::Int(1)]]
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM ledger WHERE grp = 'silver';"),
            vec![vec![Value::Int(2)]]
        );

        // Statement-level savepoint rollback inside BEGIN: first UPDATE succeeds, second fails
        // with 1062 unique violation, third CREATE-safe UPDATE succeeds, then COMMIT!
        s.execute_one("BEGIN;").unwrap();
        s.execute_one("UPDATE ledger SET grp = 'platinum', bal = 150 WHERE id = 1;")
            .unwrap();
        assert_eq!(
            s.execute_one(
                "INSERT INTO ledger (id, acct, grp, bal) VALUES (4, 'ok-4', 'x', 1), (5, 'acct-2', 'x', 2);"
            )
            .unwrap_err()
            .errno,
            1062
        );
        s.execute_one(
            "UPDATE docs SET uuid = '33333333-3333-4333-8333-333333333333', tag = 'published' \
             WHERE uuid = '11111111-1111-4111-8111-111111111111';",
        )
        .unwrap();
        s.execute_one("COMMIT;").unwrap();

        // Add a new secondary index via WAL (no checkpoint before abrupt drop!).
        s.execute_one("CREATE INDEX idx_bal ON ledger (bal);")
            .unwrap();

        // Start another transaction and simulate an abrupt crash (drop without COMMIT or flush)!
        s.execute_one("BEGIN;").unwrap();
        s.execute_one(
            "INSERT INTO ledger (id, acct, grp, bal) VALUES (99, 'uncommitted', 'tmp', 5);",
        )
        .unwrap();
        // Drop `s` abruptly -> pure WAL recovery test!
    }

    // Simulate abrupt power loss AND append a truncated partial WAL write at the tail!
    let crashed_disk = disk.clone_snapshot();
    crashed_disk.simulate_power_loss();
    crashed_disk.append_durable_wal(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5]);

    // Phase 2: Reopen from crashed_disk via WAL replay and verify 100% index + primary consistency!
    {
        let (mut reopened, report) = open_fault_session(&crashed_disk, cfg).unwrap();
        assert!(report.replayed_txs >= 3);
        assert!(report.truncated_tail_bytes > 0);

        // Check every index lookup matches full-scan oracle identically!
        for sql in [
            "SELECT id, acct, grp, bal FROM ledger ORDER BY id;",
            "SELECT id FROM ledger WHERE grp = 'platinum';",
            "SELECT id FROM ledger WHERE grp = 'gold';",
            "SELECT id FROM ledger WHERE bal = 150;",
            "SELECT id FROM ledger WHERE acct = 'acct-2';",
            "SELECT uuid, tag, ver FROM docs ORDER BY uuid;",
            "SELECT uuid FROM docs WHERE tag = 'published';",
            "SELECT uuid FROM docs WHERE tag = 'draft';",
        ] {
            reopened.config_mut().force_full_scan = false;
            let a = reopened.execute_one(sql).unwrap();
            reopened.config_mut().force_full_scan = true;
            let b = reopened.execute_one(sql).unwrap();
            reopened.config_mut().force_full_scan = false;
            assert_eq!(a, b, "post-recovery index vs scan mismatch on: {sql}");
        }

        assert_eq!(
            query_rows(
                &mut reopened,
                "SELECT id, grp, bal FROM ledger ORDER BY id;"
            ),
            vec![
                vec![
                    Value::Int(1),
                    Value::Text("platinum".into()),
                    Value::Int(150)
                ],
                vec![Value::Int(2), Value::Text("silver".into()), Value::Int(200)],
            ]
        );
        assert_eq!(
            query_rows(&mut reopened, "SELECT uuid, tag FROM docs ORDER BY uuid;"),
            vec![
                vec![
                    Value::Text("22222222-2222-4222-8222-222222222222".into()),
                    Value::Text("final".into()),
                ],
                vec![
                    Value::Text("33333333-3333-4333-8333-333333333333".into()),
                    Value::Text("published".into()),
                ],
            ]
        );

        let stats = reopened
            .with_catalog_mut(|c| c.verify_integrity().unwrap())
            .unwrap();
        assert_eq!(stats.tables["ledger"].entry_count, 2);
        assert_eq!(stats.index_stats["ledger"]["acct"].entry_count, 2);
        assert_eq!(stats.index_stats["ledger"]["idx_grp"].entry_count, 2);
        assert_eq!(stats.index_stats["ledger"]["idx_bal"].entry_count, 2);
        assert_eq!(stats.tables["docs"].entry_count, 2);
        assert_eq!(stats.pk_map_stats["docs"].entry_count, 2);
        assert_eq!(stats.index_stats["docs"]["idx_tag"].entry_count, 2);
    }
}

// ============================================================================
// 6. Stage 5 Queries, NULL Wire 0xFB, JOIN, GROUP BY, EXPLAIN Over Live TCP
// ============================================================================

#[derive(Debug)]
struct WireCol {
    name: String,
    col_type: u8,
    flags: u16,
}

#[derive(Debug)]
enum WireReply {
    Ok,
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
}

impl WireClient {
    fn connect(port: u16, user: &str, password: &str, db: &str) -> Self {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let (_, greeting) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        let mut pos = 1usize;
        while greeting[pos] != 0 {
            pos += 1;
        }
        pos += 1 + 4;
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&greeting[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce[8..20].copy_from_slice(&greeting[pos..pos + 12]);

        let caps = CLIENT_LONG_PASSWORD
            | CLIENT_FOUND_ROWS
            | CLIENT_LONG_FLAG
            | CLIENT_CONNECT_WITH_DB
            | CLIENT_PROTOCOL_41
            | CLIENT_TRANSACTIONS
            | CLIENT_SECURE_CONNECTION
            | CLIENT_PLUGIN_AUTH
            | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | CLIENT_DEPRECATE_EOF;
        let scramble = compute_caching_sha2_scramble(password, &nonce);

        let mut payload = Vec::new();
        payload.extend_from_slice(&caps.to_le_bytes());
        payload.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
        payload.push(255);
        payload.extend_from_slice(&[0u8; 23]);
        payload.extend_from_slice(user.as_bytes());
        payload.push(0);
        write_lenenc_int(&mut payload, scramble.len() as u64);
        payload.extend_from_slice(&scramble);
        payload.extend_from_slice(db.as_bytes());
        payload.push(0);
        payload.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        payload.push(0);

        write_packet(&mut stream, 1, &payload).unwrap();
        stream.flush().unwrap();

        let (_, more) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(more, vec![0x01, 0x03]);
        let (_, ok) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(ok[0], 0x00);
        Self { stream }
    }

    fn query(&mut self, sql: &str) -> WireReply {
        let mut req = Vec::with_capacity(1 + sql.len());
        req.push(COM_QUERY);
        req.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &req).unwrap();
        self.stream.flush().unwrap();

        let (_, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        match first[0] {
            0x00 => WireReply::Ok,
            0xFF => WireReply::Err {
                errno: u16::from_le_bytes([first[1], first[2]]),
                sqlstate: String::from_utf8_lossy(&first[4..9]).into_owned(),
                message: String::from_utf8_lossy(&first[9..]).into_owned(),
            },
            _ => {
                let mut pos = 0;
                let col_count = read_lenenc_int(&first, &mut pos).unwrap() as usize;
                let mut columns = Vec::with_capacity(col_count);
                for _ in 0..col_count {
                    let (_, cdef) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    let mut cp = 0usize;
                    let skip_str = |buf: &[u8], p: &mut usize| -> String {
                        let len = read_lenenc_int(buf, p).unwrap() as usize;
                        let s = String::from_utf8_lossy(&buf[*p..*p + len]).into_owned();
                        *p += len;
                        s
                    };
                    let _catalog = skip_str(&cdef, &mut cp);
                    let _schema = skip_str(&cdef, &mut cp);
                    let _table = skip_str(&cdef, &mut cp);
                    let _org_table = skip_str(&cdef, &mut cp);
                    let name = skip_str(&cdef, &mut cp);
                    let _org_name = skip_str(&cdef, &mut cp);
                    cp += 1 + 2 + 4; // 0x0C + charset + length
                    let col_type = cdef[cp];
                    cp += 1;
                    let flags = u16::from_le_bytes([cdef[cp], cdef[cp + 1]]);
                    columns.push(WireCol {
                        name,
                        col_type,
                        flags,
                    });
                }
                let mut rows = Vec::new();
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    if pkt[0] == 0xFE && pkt.len() < 9 {
                        return WireReply::Rows { columns, rows };
                    }
                    let mut rp = 0usize;
                    let mut row = Vec::with_capacity(col_count);
                    for _ in 0..col_count {
                        if pkt[rp] == 0xFB {
                            rp += 1;
                            row.push(None);
                        } else {
                            let len = read_lenenc_int(&pkt, &mut rp).unwrap() as usize;
                            let s = String::from_utf8_lossy(&pkt[rp..rp + len]).into_owned();
                            rp += len;
                            row.push(Some(s));
                        }
                    }
                    rows.push(row);
                }
            }
        }
    }

    fn quit(mut self) {
        let _ = write_packet(&mut self.stream, 0, &[COM_QUIT]);
        let _ = self.stream.flush();
    }
}

#[test]
fn stage5_queries_over_live_mysql_wire_protocol() {
    let dir = TempDir::new("stage5_wire");

    {
        let mut srv = LoopbackServer::bind(
            ServerConfig::new(0, "lab", "stage5-pw", "shop").with_data_dir(dir.path()),
        )
        .unwrap();
        let mut c = WireClient::connect(srv.port(), "lab", "stage5-pw", "shop");

        assert!(matches!(
            c.query(
                "CREATE TABLE products (\
                    id BIGINT PRIMARY KEY, \
                    name VARCHAR(32) NOT NULL, \
                    category VARCHAR(16), \
                    price INT\
                )"
            ),
            WireReply::Ok
        ));
        assert!(matches!(
            c.query("CREATE INDEX idx_cat ON products (category)"),
            WireReply::Ok
        ));
        assert!(matches!(
            c.query(
                "CREATE TABLE reviews (\
                    id INT PRIMARY KEY, \
                    product_id BIGINT NOT NULL, \
                    rating INT NOT NULL, \
                    INDEX idx_prod (product_id)\
                )"
            ),
            WireReply::Ok
        ));
        assert!(matches!(
            c.query(
                "INSERT INTO products (id, name, category, price) VALUES \
                    (1, 'Espresso', 'coffee', 400), \
                    (2, 'Matcha', 'tea', 500), \
                    (3, 'Mystery', NULL, NULL)"
            ),
            WireReply::Ok
        ));
        assert!(matches!(
            c.query("INSERT INTO reviews (id, product_id, rating) VALUES (10, 1, 5), (11, 1, 3)"),
            WireReply::Ok
        ));

        // 1. Verify wire NULL encoding (`0xFB`) and cleared `NOT_NULL_FLAG` on nullable columns!
        let WireReply::Rows { columns, rows } =
            c.query("SELECT id, name, category, price FROM products ORDER BY id")
        else {
            panic!("expected rows");
        };
        assert_eq!(columns[0].col_type, MYSQL_TYPE_LONGLONG);
        assert_ne!(columns[0].flags & FIELD_FLAG_NOT_NULL, 0);
        assert_ne!(columns[1].flags & FIELD_FLAG_NOT_NULL, 0);
        assert_eq!(
            columns[2].flags & FIELD_FLAG_NOT_NULL,
            0,
            "nullable column `category` must clear NOT_NULL_FLAG"
        );
        assert_eq!(
            columns[3].flags & FIELD_FLAG_NOT_NULL,
            0,
            "nullable column `price` must clear NOT_NULL_FLAG"
        );
        assert_eq!(columns[3].col_type, MYSQL_TYPE_LONG);
        assert_eq!(
            rows,
            vec![
                vec![
                    Some("1".into()),
                    Some("Espresso".into()),
                    Some("coffee".into()),
                    Some("400".into()),
                ],
                vec![
                    Some("2".into()),
                    Some("Matcha".into()),
                    Some("tea".into()),
                    Some("500".into()),
                ],
                vec![Some("3".into()), Some("Mystery".into()), None, None],
            ]
        );

        // 2. LEFT JOIN + GROUP BY + AVG over TCP (checks MYSQL_TYPE_NEWDECIMAL and NULL AVG!)
        let WireReply::Rows { columns, rows } = c.query(
            "SELECT p.name, COUNT(r.id) AS cnt, AVG(r.rating) AS avg_r \
             FROM products p LEFT JOIN reviews r ON p.id = r.product_id \
             GROUP BY p.name ORDER BY p.name ASC",
        ) else {
            panic!("expected join/group rows");
        };
        assert_eq!(columns[0].name, "name");
        assert_eq!(columns[1].name, "cnt");
        assert_eq!(columns[1].col_type, MYSQL_TYPE_LONGLONG);
        assert_eq!(columns[2].name, "avg_r");
        assert_eq!(columns[2].col_type, MYSQL_TYPE_NEWDECIMAL);
        assert_eq!(columns[2].flags & FIELD_FLAG_NOT_NULL, 0);
        assert_eq!(
            rows,
            vec![
                vec![
                    Some("Espresso".into()),
                    Some("2".into()),
                    Some("4.0000".into())
                ],
                vec![Some("Matcha".into()), Some("0".into()), None],
                vec![Some("Mystery".into()), Some("0".into()), None],
            ]
        );

        // 3. EXPLAIN over live wire protocol!
        let WireReply::Rows { columns, rows } = c.query(
            "EXPLAIN SELECT p.name, r.rating FROM products p LEFT JOIN reviews r ON p.id = r.product_id WHERE p.category = 'coffee'",
        ) else {
            panic!("expected explain rows");
        };
        assert_eq!(columns.len(), 12);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0][4].as_deref(), Some("ref"));
        assert_eq!(rows[0][6].as_deref(), Some("idx_cat"));
        assert_eq!(rows[1][4].as_deref(), Some("ref"));
        assert_eq!(rows[1][6].as_deref(), Some("idx_prod"));

        // 4. Error packet for NOT NULL violation over wire protocol (`1048 / 23000`).
        let WireReply::Err {
            errno,
            sqlstate,
            message,
        } = c.query("INSERT INTO products (id, name) VALUES (9, NULL)")
        else {
            panic!("expected ERR packet");
        };
        assert_eq!(errno, 1048);
        assert_eq!(sqlstate, "23000");
        assert!(
            message.contains("cannot be null"),
            "unexpected error message: {message}"
        );

        c.quit();
        srv.shutdown();
    }

    // Reopen server on same data_dir and verify indexes & SHOW CREATE TABLE persisted!
    {
        let mut srv = LoopbackServer::bind(
            ServerConfig::new(0, "lab", "stage5-pw", "shop").with_data_dir(dir.path()),
        )
        .unwrap();
        let mut c = WireClient::connect(srv.port(), "lab", "stage5-pw", "shop");

        let WireReply::Rows { rows, .. } = c.query("SHOW CREATE TABLE products") else {
            panic!("expected SHOW CREATE TABLE");
        };
        let ddl = rows[0][1].as_deref().unwrap();
        assert!(ddl.contains("KEY `idx_cat` (`category`)"), "ddl={ddl}");

        let WireReply::Rows { rows, .. } =
            c.query("SELECT id, name FROM products WHERE category IS NULL")
        else {
            panic!("expected rows");
        };
        assert_eq!(rows, vec![vec![Some("3".into()), Some("Mystery".into())]]);

        c.quit();
        srv.shutdown();
    }
}

// ============================================================================
// 7. Q2 Tie-Breaker Prefix-Group Top-K Pushdown & Alias Shadowing + MVCC Oracle
// ============================================================================

#[test]
fn q2_tie_breaker_prefix_group_limit_matches_full_scan_oracle() {
    let dir = TempDir::new("q2_tie_breaker");
    let shared = SharedCatalog::open(dir.path()).unwrap();
    let mut s = Session::with_shared_catalog(SessionConfig::default(), shared.clone());

    // Wide-PK RowId table (`VARCHAR(36)` PK) with duplicate prices spanning the LIMIT boundary.
    s.execute_one(
        "CREATE TABLE wide_items (\
            id VARCHAR(36) PRIMARY KEY, \
            sku VARCHAR(32) NOT NULL, \
            price INT NOT NULL, \
            bio VARCHAR(256) NOT NULL, \
            INDEX idx_price (price)\
        );",
    )
    .unwrap();
    // Clustered table (`INT` PK) with secondary index on `price`.
    s.execute_one(
        "CREATE TABLE clust_items (\
            id INT PRIMARY KEY, \
            sku VARCHAR(32) NOT NULL, \
            price INT NOT NULL, \
            INDEX idx_cprice (price)\
        );",
    )
    .unwrap();

    // Insert 120 rows where prices intentionally tie heavily around the LIMIT 25 boundary:
    // - 10 rows at price 100
    // - 30 rows at price 200 (spans boundary 25 with out-of-order UUID keys!)
    // - 40 rows at price 300
    // - 40 rows at price 400..440
    s.execute_one("BEGIN;").unwrap();
    let mut rng = XorShift64::new(0x0002_CAFE_BEEF_1729);
    for i in 0..120i32 {
        let id = rng.next_uuid();
        let price = if i < 10 {
            100
        } else if i < 40 {
            200
        } else if i < 80 {
            300
        } else {
            400 + (i - 80)
        };
        let sku = format!("SKU-{i:04}");
        let bio = format!("payload-{i:04}-{}", "x".repeat(180));
        s.execute_with_params(
            "INSERT INTO wide_items (id, sku, price, bio) VALUES (?, ?, ?, ?);",
            &[
                Value::Text(id),
                Value::Text(sku.clone()),
                Value::Int(price),
                Value::Text(bio),
            ],
        )
        .unwrap();
        s.execute_with_params(
            "INSERT INTO clust_items (id, sku, price) VALUES (?, ?, ?);",
            &[Value::Int(1000 - i), Value::Text(sku), Value::Int(price)],
        )
        .unwrap();
    }
    s.execute_one("COMMIT;").unwrap();

    let queries = [
        // Exact Devin Q2 tie-breaker pattern on RowId wide-PK table:
        "SELECT id, sku, price FROM wide_items WHERE price BETWEEN 100 AND 500 ORDER BY price, id LIMIT 25;",
        "SELECT id, sku, price FROM wide_items WHERE price >= 100 AND price <= 500 ORDER BY price ASC, id DESC LIMIT 25;",
        "SELECT id, sku, price FROM wide_items WHERE price BETWEEN 100 AND 500 ORDER BY price, id LIMIT 25 OFFSET 12;",
        "SELECT id, sku, price FROM wide_items WHERE price BETWEEN 100 AND 500 ORDER BY price, sku LIMIT 25;",
        // Alias shadowing guard: `id AS price` must sort by `id`, NOT index `price`!
        "SELECT id AS price, sku FROM wide_items WHERE price BETWEEN 100 AND 500 ORDER BY price LIMIT 25;",
        // Clustered table exact index-order `(price, id)` AND reversed tie-breaker:
        "SELECT id, sku, price FROM clust_items WHERE price BETWEEN 100 AND 500 ORDER BY price, id LIMIT 25;",
        "SELECT id, sku, price FROM clust_items WHERE price BETWEEN 100 AND 500 ORDER BY price ASC, id DESC LIMIT 25 OFFSET 8;",
        // LIMIT 0 edge case:
        "SELECT id, sku, price FROM wide_items WHERE price BETWEEN 100 AND 500 ORDER BY price, id LIMIT 0;",
    ];

    for sql in &queries {
        s.config_mut().force_full_scan = false;
        let idx_res = s.execute_one(sql).unwrap();
        s.config_mut().force_full_scan = true;
        let scan_res = s.execute_one(sql).unwrap();
        s.config_mut().force_full_scan = false;
        assert_eq!(idx_res, scan_res, "Q2 oracle mismatch on: {sql}");
    }

    // MVCC REPEATABLE READ snapshot test: Session A starts snapshot, Session B inserts a
    // smaller-UUID row at price=200 and commits; Session A must still match full-scan oracle!
    let mut sess_a = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    let mut sess_b = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    sess_a.execute_one("BEGIN;").unwrap();
    let q2 = "SELECT id, sku, price FROM wide_items WHERE price BETWEEN 100 AND 500 ORDER BY price, id LIMIT 25;";
    let before_a = sess_a.execute_one(q2).unwrap();

    sess_b
        .execute_one(
            "INSERT INTO wide_items (id, sku, price, bio) VALUES \
             ('00000000-0000-4000-8000-000000000001', 'NEW-MIN', 200, 'fresh');",
        )
        .unwrap();

    // Session A's snapshot MUST NOT see Session B's newly committed row.
    sess_a.config_mut().force_full_scan = false;
    let after_a_idx = sess_a.execute_one(q2).unwrap();
    sess_a.config_mut().force_full_scan = true;
    let after_a_scan = sess_a.execute_one(q2).unwrap();
    sess_a.config_mut().force_full_scan = false;
    assert_eq!(after_a_idx, before_a);
    assert_eq!(after_a_idx, after_a_scan);
    sess_a.execute_one("COMMIT;").unwrap();

    // Session B DOES see it, and indexed matches full-scan!
    sess_b.config_mut().force_full_scan = false;
    let b_idx = sess_b.execute_one(q2).unwrap();
    sess_b.config_mut().force_full_scan = true;
    let b_scan = sess_b.execute_one(q2).unwrap();
    assert_eq!(b_idx, b_scan);
    assert_ne!(b_idx, before_a);
}

// ============================================================================
// 8. Q5 Anti-Join Existence Short-Circuit & Streaming Chunked Join + MVCC Oracle
// ============================================================================

#[test]
fn q5_anti_join_and_streaming_chunk_limit_matches_full_scan_oracle() {
    let dir = TempDir::new("q5_anti_join");
    let shared = SharedCatalog::open(dir.path()).unwrap();
    let mut s = Session::with_shared_catalog(SessionConfig::default(), shared.clone());

    s.execute_one(
        "CREATE TABLE wide_items (\
            id VARCHAR(36) PRIMARY KEY, \
            sku VARCHAR(32) NOT NULL, \
            cat INT NOT NULL, \
            bio VARCHAR(256) NOT NULL, \
            INDEX idx_cat (cat)\
        );",
    )
    .unwrap();
    s.execute_one(
        "CREATE TABLE orders (\
            id INT PRIMARY KEY, \
            item_id VARCHAR(36), \
            status INT NOT NULL, \
            INDEX idx_orders_item (item_id)\
        );",
    )
    .unwrap();

    let mut rng = XorShift64::new(0x0005_DEAD_BEEF_1729);
    let mut item_ids = Vec::with_capacity(300);
    s.execute_one("BEGIN;").unwrap();
    for i in 0..300i32 {
        let id = rng.next_uuid();
        item_ids.push(id.clone());
        s.execute_with_params(
            "INSERT INTO wide_items (id, sku, cat, bio) VALUES (?, ?, ?, ?);",
            &[
                Value::Text(id),
                Value::Text(format!("SKU-{i:04}")),
                Value::Int(i % 5),
                Value::Text("b".repeat(200)),
            ],
        )
        .unwrap();
    }
    // Create orders matching ~40% of wide_items (some with multiple orders), plus NULL item_ids
    // and orphan item_ids (not in wide_items) so BOTH anti-join directions have hits & misses!
    let mut oid = 1i32;
    for (idx, item_id) in item_ids.iter().enumerate() {
        if idx % 5 == 0 || idx % 5 == 1 {
            s.execute_with_params(
                "INSERT INTO orders (id, item_id, status) VALUES (?, ?, ?);",
                &[
                    Value::Int(oid),
                    Value::Text(item_id.clone()),
                    Value::Int(oid % 3),
                ],
            )
            .unwrap();
            oid += 1;
            if idx % 10 == 0 {
                // Second order for the same item_id
                s.execute_with_params(
                    "INSERT INTO orders (id, item_id, status) VALUES (?, ?, ?);",
                    &[Value::Int(oid), Value::Text(item_id.clone()), Value::Int(1)],
                )
                .unwrap();
                oid += 1;
            }
        }
    }
    // Add 20 orphan orders and 10 NULL item_id orders.
    for k in 0..20i32 {
        s.execute_with_params(
            "INSERT INTO orders (id, item_id, status) VALUES (?, ?, ?);",
            &[
                Value::Int(oid),
                Value::Text(format!("orphan-item-uuid-{k:019}")),
                Value::Int(1),
            ],
        )
        .unwrap();
        oid += 1;
    }
    for _ in 0..10 {
        s.execute_with_params(
            "INSERT INTO orders (id, item_id, status) VALUES (?, ?, ?);",
            &[Value::Int(oid), Value::Null, Value::Int(2)],
        )
        .unwrap();
        oid += 1;
    }
    s.execute_one("COMMIT;").unwrap();

    let ordered_queries = [
        // Exact Devin Ubuntu Q5 (SecondaryRef anti-join + streaming chunked PK scan):
        "SELECT w.id, w.sku FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id WHERE o.id IS NULL ORDER BY w.id LIMIT 50;",
        "SELECT w.id, w.sku FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id WHERE o.id IS NULL ORDER BY w.id LIMIT 40 OFFSET 25;",
        // Residual base filter + anti-join:
        "SELECT w.id, w.sku FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id WHERE o.id IS NULL AND w.cat >= 2 ORDER BY w.id LIMIT 35;",
        // Non-exact compound ON + anti-join:
        "SELECT w.id, w.sku FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id AND o.status = 1 WHERE o.id IS NULL ORDER BY w.id LIMIT 45;",
        // Non-streaming COUNT(*) anti-join:
        "SELECT COUNT(*) FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id WHERE o.id IS NULL;",
        // PrimaryEqRef anti-join (Stage 5 Q5 direction, including NULL item_id + orphan orders):
        "SELECT o.id, o.item_id, w.sku FROM orders o LEFT JOIN wide_items w ON o.item_id = w.id WHERE w.id IS NULL ORDER BY o.id LIMIT 25;",
        // Filtered INNER JOIN streaming with LIMIT:
        "SELECT w.id, o.id FROM wide_items w INNER JOIN orders o ON o.item_id = w.id WHERE o.status = 1 ORDER BY w.id LIMIT 30;",
        // LIMIT 0 edge case:
        "SELECT w.id, w.sku FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id WHERE o.id IS NULL ORDER BY w.id LIMIT 0;",
    ];

    for sql in &ordered_queries {
        s.config_mut().force_full_scan = false;
        let idx_res = s.execute_one(sql).unwrap();
        s.config_mut().force_full_scan = true;
        let scan_res = s.execute_one(sql).unwrap();
        s.config_mut().force_full_scan = false;
        assert_eq!(idx_res, scan_res, "Q5 oracle mismatch on: {sql}");
    }

    // Exact Devin macOS Q5 (no ORDER BY, LIMIT 100): every returned row must be distinct and in the full anti-join set!
    let full_anti = query_rows(
        &mut s,
        "SELECT w.id, w.sku FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id WHERE o.id IS NULL;",
    );
    let lim100 = query_rows(
        &mut s,
        "SELECT w.id, w.sku FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id WHERE o.id IS NULL LIMIT 100;",
    );
    assert_eq!(lim100.len(), 100);
    let mut seen_ids = std::collections::HashSet::new();
    for row in &lim100 {
        assert!(
            full_anti.contains(row),
            "unexpected row in LIMIT 100 anti-join: {row:?}"
        );
        let Value::Text(id) = &row[0] else {
            panic!("expected text id");
        };
        assert!(
            seen_ids.insert(id.clone()),
            "duplicate id in LIMIT 100: {id}"
        );
    }

    // MVCC REPEATABLE READ snapshot test on anti-join:
    // Find the first unmatched wide_item ID, open snapshot on Session A, insert a matching order
    // on Session B and commit; Session A must STILL see that item as unmatched!
    let q5 = "SELECT w.id, w.sku FROM wide_items w LEFT JOIN orders o ON o.item_id = w.id WHERE o.id IS NULL ORDER BY w.id LIMIT 10;";
    let mut sess_a = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    let mut sess_b = Session::with_shared_catalog(SessionConfig::default(), shared.clone());
    sess_a.execute_one("BEGIN;").unwrap();
    let before_a = query_rows(&mut sess_a, q5);
    assert_eq!(before_a.len(), 10);
    let Value::Text(first_unmatched_id) = before_a[0][0].clone() else {
        panic!("expected text id");
    };

    sess_b
        .execute_with_params(
            "INSERT INTO orders (id, item_id, status) VALUES (?, ?, 1);",
            &[
                Value::Int(oid + 100),
                Value::Text(first_unmatched_id.clone()),
            ],
        )
        .unwrap();

    sess_a.config_mut().force_full_scan = false;
    let after_a_idx = query_rows(&mut sess_a, q5);
    sess_a.config_mut().force_full_scan = true;
    let after_a_scan = query_rows(&mut sess_a, q5);
    sess_a.config_mut().force_full_scan = false;
    assert_eq!(after_a_idx, before_a, "snapshot A should not see new order");
    assert_eq!(after_a_idx, after_a_scan);
    sess_a.execute_one("COMMIT;").unwrap();

    // Session B MUST exclude `first_unmatched_id` and match full-scan oracle!
    sess_b.config_mut().force_full_scan = false;
    let b_idx = query_rows(&mut sess_b, q5);
    sess_b.config_mut().force_full_scan = true;
    let b_scan = query_rows(&mut sess_b, q5);
    assert_eq!(b_idx, b_scan);
    assert_ne!(b_idx[0][0], Value::Text(first_unmatched_id));
}

// ============================================================================
// 9. Edge Cases: PK NULL-Filter Projection, Alias Expr Deps, Leaf-Boundary COUNT
// ============================================================================

#[test]
fn review_edge_cases_pk_null_filter_alias_projection_and_leaf_boundary_count() {
    let dir = TempDir::new("review_edge_cases");
    let mut s = Session::open(dir.path()).unwrap();

    s.execute_one(
        "CREATE TABLE items (\
            id INT PRIMARY KEY, \
            score INT NOT NULL, \
            note VARCHAR(64), \
            pad VARCHAR(128) NOT NULL\
        );",
    )
    .unwrap();
    s.execute_one("BEGIN;").unwrap();
    // Insert 400 rows (~60 KiB) so the clustered B+ tree splits across multiple leaves!
    let pad = "p".repeat(100);
    for i in 1..=400i32 {
        let score = (401 - i) * 3;
        let note = if i % 2 == 0 {
            Value::Null
        } else {
            Value::Text(format!("ready-{i}"))
        };
        s.execute_with_params(
            "INSERT INTO items (id, score, note, pad) VALUES (?, ?, ?, ?);",
            &[
                Value::Int(i),
                Value::Int(score),
                note,
                Value::Text(pad.clone()),
            ],
        )
        .unwrap();
    }
    s.execute_one("COMMIT;").unwrap();

    // 1. PrimaryConst + unselected NULL filter (`note` is omitted from SELECT list).
    let edge_queries = [
        "SELECT id FROM items WHERE id = 1 AND note IS NULL;",
        "SELECT id FROM items WHERE id = 1 AND note IS NOT NULL;",
        "SELECT id FROM items WHERE id = 2 AND note IS NULL;",
        "SELECT id FROM items WHERE id = 2 AND note IS NOT NULL;",
        // 2. Alias combined with unselected column in ORDER BY / GROUP BY / HAVING + shadowed alias.
        "SELECT id AS n FROM items WHERE id <= 20 ORDER BY n + score;",
        "SELECT id AS n FROM items WHERE id <= 20 ORDER BY score + n DESC;",
        "SELECT -id AS id FROM items WHERE id <= 10 ORDER BY id;",
        "SELECT id AS n FROM items WHERE id <= 20 GROUP BY n + score ORDER BY n + score;",
    ];
    for sql in &edge_queries {
        s.config_mut().force_full_scan = false;
        let idx_res = s.execute_one(sql).unwrap();
        s.config_mut().force_full_scan = true;
        let scan_res = s.execute_one(sql).unwrap();
        s.config_mut().force_full_scan = false;
        assert_eq!(idx_res, scan_res, "edge-case oracle mismatch on: {sql}");
    }
    assert!(
        query_rows(
            &mut s,
            "SELECT id FROM items WHERE id = 1 AND note IS NULL;"
        )
        .is_empty()
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id FROM items WHERE id = 1 AND note IS NOT NULL;"
        ),
        vec![vec![Value::Int(1)]]
    );

    // 3. Leaf-boundary exclusive lower bound + upper bound COUNT(*) across all 400 rows!
    // Every single `id > k AND id <= k + 2` hits leaf boundaries where `start_slot == count`.
    for k in (1..=398).step_by(1) {
        let sql = format!(
            "SELECT COUNT(*) FROM items WHERE id > {k} AND id <= {};",
            k + 2
        );
        let rows = query_rows(&mut s, &sql);
        assert_eq!(
            rows,
            vec![vec![Value::BigInt(2)]],
            "leaf-boundary COUNT(*) mismatch at k={k}"
        );
    }
}

// ============================================================================
// 10. Sorted-RowID Batch Fetch (Leaf-Hint) & Zero-Clone In-Place Sort Oracle
// ============================================================================

#[test]
fn sorted_rowid_batch_and_inplace_sort_match_full_scan_oracle() {
    let dir = TempDir::new("sorted_rowid_inplace_sort");
    let mut s = Session::open(dir.path()).unwrap();

    // Wide VARCHAR(36) PK auto-selects RowId layout; nullable `price` index carries NULLs + ties.
    s.execute_one(
        "CREATE TABLE catalog_items (\
            id VARCHAR(36) PRIMARY KEY, \
            sku VARCHAR(32) NOT NULL, \
            price INT, \
            note VARCHAR(160) NOT NULL, \
            INDEX idx_price (price)\
        );",
    )
    .unwrap();
    s.execute_one(
        "CREATE TABLE batch_orders (\
            id INT PRIMARY KEY, \
            item_id VARCHAR(36), \
            INDEX idx_item (item_id)\
        );",
    )
    .unwrap();

    s.with_catalog(|cat| {
        let entry = cat.get_catalog_entry("catalog_items").unwrap();
        assert_eq!(entry.layout_mode, TableLayoutMode::RowId);
        assert_ne!(entry.pk_index_root_page, 0);
    });

    let mut rng = XorShift64::new(0x0600_5017_BA7C_0001);
    let mut truth: Vec<(String, String, Option<i32>)> = Vec::with_capacity(200);
    s.execute_one("BEGIN;").unwrap();
    for i in 0..200i32 {
        let id = rng.next_uuid();
        let sku = format!("SKU-{i:04}");
        let price_opt = if i % 10 == 0 {
            None
        } else {
            Some(((i % 9) + 1) * 100)
        };
        let price_val = price_opt.map_or(Value::Null, Value::Int);
        let note = format!("item-note-{i:04}-{}", "n".repeat(120));
        s.execute_with_params(
            "INSERT INTO catalog_items (id, sku, price, note) VALUES (?, ?, ?, ?);",
            &[
                Value::Text(id.clone()),
                Value::Text(sku.clone()),
                price_val,
                Value::Text(note),
            ],
        )
        .unwrap();
        truth.push((id, sku, price_opt));
    }
    let mut oid = 1i32;
    for (idx, (id, _, _)) in truth.iter().enumerate() {
        if idx % 5 == 0 || idx % 5 == 1 {
            s.execute_with_params(
                "INSERT INTO batch_orders (id, item_id) VALUES (?, ?);",
                &[Value::Int(oid), Value::Text(id.clone())],
            )
            .unwrap();
            oid += 1;
        }
    }
    s.execute_one("COMMIT;").unwrap();

    let oracle_queries = [
        // Sorted-RowID batch fetch (>= 16 rows) + PrefixTieGroup + zero-clone in-place sort:
        "SELECT id, sku, price FROM catalog_items WHERE price BETWEEN 100 AND 600 ORDER BY price ASC, id DESC LIMIT 40 OFFSET 10;",
        "SELECT id, sku, price FROM catalog_items WHERE price BETWEEN 100 AND 600 ORDER BY price DESC, id ASC LIMIT 30;",
        // NULL ordering in ASC (NULLs first) and DESC (NULLs last) with duplicate ties & OFFSET:
        "SELECT id, sku, price FROM catalog_items ORDER BY price ASC, id DESC LIMIT 40 OFFSET 10;",
        "SELECT id, sku, price FROM catalog_items ORDER BY price DESC, id ASC LIMIT 30;",
        "SELECT id, sku, price FROM catalog_items ORDER BY price DESC, id ASC LIMIT 30 OFFSET 175;",
        "SELECT id, sku, price FROM catalog_items ORDER BY price ASC, id ASC;",
        "SELECT id, sku, price FROM catalog_items ORDER BY price DESC, id ASC;",
        // Secondary index IS NULL and equality batch fetches (>= 16 rows):
        "SELECT id, sku FROM catalog_items WHERE price IS NULL ORDER BY id ASC;",
        "SELECT id, sku, price FROM catalog_items WHERE price = 300 ORDER BY id DESC;",
        // Shadowed alias (`id AS price` must sort by `id`, NOT table column `price`):
        "SELECT id AS price, sku FROM catalog_items WHERE price BETWEEN 100 AND 600 ORDER BY price LIMIT 20;",
        "SELECT id AS price, sku FROM catalog_items ORDER BY price DESC LIMIT 20;",
        "SELECT id AS price, sku FROM catalog_items ORDER BY catalog_items.price ASC, id ASC LIMIT 30;",
        // Sort key (`price`) omitted from SELECT projection:
        "SELECT id, sku FROM catalog_items WHERE price BETWEEN 100 AND 500 ORDER BY price ASC, id ASC LIMIT 25 OFFSET 15;",
        // Sorted-RowID PK chunk scan + single-chunk anti-join sizing (with and without NULL filter):
        "SELECT c.id, c.sku FROM catalog_items c LEFT JOIN batch_orders o ON o.item_id = c.id WHERE o.id IS NULL ORDER BY c.id LIMIT 50;",
        "SELECT c.id, c.sku FROM catalog_items c LEFT JOIN batch_orders o ON o.item_id = c.id WHERE o.id IS NULL AND c.price IS NOT NULL ORDER BY c.id LIMIT 50;",
    ];

    for sql in &oracle_queries {
        s.config_mut().force_full_scan = false;
        let idx_res = s.execute_one(sql).unwrap();
        s.config_mut().force_full_scan = true;
        let scan_res = s.execute_one(sql).unwrap();
        s.config_mut().force_full_scan = false;
        assert_eq!(idx_res, scan_res, "oracle mismatch on: {sql}");
    }

    // Independent Rust ground-truth verification of NULL ordering, tie-breakers, OFFSET/LIMIT,
    // and shadowed alias resolution!
    let to_row = |(id, sku, price): &(String, String, Option<i32>)| -> Vec<Value> {
        vec![
            Value::Text(id.clone()),
            Value::Text(sku.clone()),
            price.map_or(Value::Null, Value::Int),
        ]
    };

    let mut asc_expected = truth.clone();
    asc_expected.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| b.0.cmp(&a.0)));
    let expected_asc_slice: Vec<Vec<Value>> = asc_expected[10..50].iter().map(to_row).collect();
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, sku, price FROM catalog_items ORDER BY price ASC, id DESC LIMIT 40 OFFSET 10;",
        ),
        expected_asc_slice
    );

    let mut desc_expected = truth.clone();
    desc_expected.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    let expected_desc_top: Vec<Vec<Value>> = desc_expected[..30].iter().map(to_row).collect();
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, sku, price FROM catalog_items ORDER BY price DESC, id ASC LIMIT 30;",
        ),
        expected_desc_top
    );
    let expected_desc_tail: Vec<Vec<Value>> = desc_expected[175..200].iter().map(to_row).collect();
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, sku, price FROM catalog_items ORDER BY price DESC, id ASC LIMIT 30 OFFSET 175;",
        ),
        expected_desc_tail
    );
    assert!(expected_desc_tail[..5].iter().all(|r| r[2] != Value::Null));
    assert!(expected_desc_tail[5..].iter().all(|r| r[2] == Value::Null));

    let mut alias_expected: Vec<&(String, String, Option<i32>)> = truth
        .iter()
        .filter(|(_, _, p)| matches!(p, Some(v) if (100..=600).contains(v)))
        .collect();
    alias_expected.sort_by(|a, b| a.0.cmp(&b.0));
    let expected_alias_rows: Vec<Vec<Value>> = alias_expected
        .into_iter()
        .take(20)
        .map(|(id, sku, _)| vec![Value::Text(id.clone()), Value::Text(sku.clone())])
        .collect();
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id AS price, sku FROM catalog_items WHERE price BETWEEN 100 AND 600 ORDER BY price LIMIT 20;",
        ),
        expected_alias_rows
    );

    let stats = s
        .with_catalog_mut(|c| c.verify_integrity().unwrap())
        .unwrap();
    assert_eq!(stats.tables["catalog_items"].entry_count, 200);
    assert!(
        stats.tables["catalog_items"].leaf_pages >= 2,
        "expected multi-leaf RowId primary table to exercise cross-leaf leaf_hint misses"
    );
}
