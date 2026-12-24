#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use rustsql::binary_proto::{COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, MYSQL_TYPE_NULL};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CLIENT_CONNECT_ATTRS, CLIENT_CONNECT_WITH_DB,
    CLIENT_DEPRECATE_EOF, CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD,
    CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41,
    CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT,
    compute_caching_sha2_scramble, read_lenenc_int, read_packet, write_lenenc_int,
    write_lenenc_str, write_packet,
};
use rustsql::types::{
    MICROS_PER_DAY, format_date, format_datetime, parse_date_str, parse_datetime_str,
};
use rustsql::{
    DecimalVal, LoopbackServer, MYSQL_TYPE_BLOB, MYSQL_TYPE_DATE, MYSQL_TYPE_DATETIME,
    MYSQL_TYPE_LONGLONG, MYSQL_TYPE_NEWDECIMAL, MYSQL_TYPE_TIMESTAMP, MYSQL_TYPE_TINY,
    MYSQL_TYPE_VAR_STRING, QueryOutput, ServerConfig, Session, SessionConfig, SharedCatalog, Value,
    compute_table_digests, export_logical_sql, import_logical_sql,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_a_{tag}_{}_{seq}",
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
        QueryOutput::Rows { .. } => panic!("expected Exec output for: {sql}"),
    }
}

fn query_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Rows { rows, .. } => rows,
        QueryOutput::Exec { .. } => panic!("expected Rows output for: {sql}"),
    }
}

fn query_scalar(session: &mut Session, sql: &str) -> Value {
    let rows = query_rows(session, sql);
    assert_eq!(rows.len(), 1, "expected 1 row for: {sql}");
    assert_eq!(rows[0].len(), 1, "expected 1 column for: {sql}");
    rows[0][0].clone()
}

fn assert_indexed_range_matches_oracle(
    session: &mut Session,
    sql: &str,
    expected_index: &str,
) -> Vec<Vec<Value>> {
    session.config_mut().force_full_scan = false;
    let explain_sql = format!("EXPLAIN {sql}");
    let explain_rows = query_rows(session, &explain_sql);
    assert_eq!(explain_rows.len(), 1, "expected single EXPLAIN row: {sql}");
    assert_eq!(
        explain_rows[0][3],
        Value::Text("range".to_owned()),
        "expected range scan plan for: {sql}, got EXPLAIN row: {:?}",
        explain_rows[0]
    );
    assert_eq!(
        explain_rows[0][5],
        Value::Text(expected_index.to_owned()),
        "expected index '{expected_index}' for: {sql}, got EXPLAIN row: {:?}",
        explain_rows[0]
    );

    let indexed_out = session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("indexed query failed ({sql}): {e:?}"));

    session.config_mut().force_full_scan = true;
    let oracle_out = session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("oracle full-scan query failed ({sql}): {e:?}"));
    session.config_mut().force_full_scan = false;

    assert_eq!(
        indexed_out, oracle_out,
        "indexed result diverged from force_full_scan oracle for: {sql}"
    );

    match indexed_out {
        QueryOutput::Rows { rows, .. } => rows,
        QueryOutput::Exec { .. } => panic!("expected Rows output for: {sql}"),
    }
}

// ============================================================================
// Test 1: New Types, CRUD, Indexes, Persistence, SHOW CREATE TABLE, Dump/Restore
// ============================================================================

#[test]
fn block_a_new_types_crud_indexes_persistence_and_dump_roundtrip() {
    let dir = TempDirGuard::new("types_crud");

    let create_ddl = "\
        CREATE TABLE IF NOT EXISTS products (\
            id BIGINT PRIMARY KEY AUTO_INCREMENT, \
            active BOOLEAN NOT NULL DEFAULT TRUE, \
            flag TINYINT, \
            price DECIMAL(10, 2) NOT NULL DEFAULT 0.00, \
            born DATE, \
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, \
            updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, \
            bio TEXT, \
            INDEX idx_price (price), \
            INDEX idx_born (born), \
            INDEX idx_created_at (created_at), \
            INDEX idx_flag (flag)\
        )";

    let pre_restart_rows = {
        let mut session = Session::open(dir.path()).expect("open persistent session");
        assert_eq!(exec_ok(&mut session, create_ddl), (0, 0, 0));

        // CREATE TABLE IF NOT EXISTS on an existing table must succeed as a no-op.
        assert_eq!(
            exec_ok(
                &mut session,
                "CREATE TABLE IF NOT EXISTS products (id INT PRIMARY KEY)"
            ),
            (0, 0, 0)
        );
        // Without IF NOT EXISTS, duplicate table must still fail (1050).
        let dup_err = session
            .execute_one("CREATE TABLE products (id INT PRIMARY KEY)")
            .expect_err("CREATE TABLE without IF NOT EXISTS must fail");
        assert_eq!(dup_err.errno, 1050);

        // Row 1: omitted AUTO_INCREMENT, default BOOLEAN TRUE, default DECIMAL 0.00,
        // default CURRENT_TIMESTAMP for DATETIME and TIMESTAMP, leap-day DATE, min TINYINT.
        assert_eq!(
            exec_ok(
                &mut session,
                "INSERT INTO products (flag, born, bio) \
                 VALUES (-128, '2024-02-29', 'leap day row')"
            ),
            (1, 1, 1)
        );
        assert_eq!(session.last_insert_id(), 1);
        assert_eq!(
            query_scalar(&mut session, "SELECT LAST_INSERT_ID()"),
            Value::BigInt(1)
        );

        let r1 = &query_rows(
            &mut session,
            "SELECT id, active, flag, price, born, created_at, updated_at, bio \
             FROM products WHERE id = 1",
        )[0];
        assert_eq!(r1[0], Value::BigInt(1));
        assert_eq!(r1[1], Value::TinyInt(1));
        assert_eq!(r1[2], Value::TinyInt(-128));
        assert_eq!(r1[3], Value::Decimal(DecimalVal::new(0, 2)));
        assert_eq!(
            r1[4],
            Value::Date(parse_date_str("2024-02-29").expect("valid leap date"))
        );
        let floor_us = parse_datetime_str("2020-01-01 00:00:00").expect("floor dt");
        match (&r1[5], &r1[6]) {
            (Value::DateTime(c_us), Value::DateTime(u_us)) => {
                assert!(*c_us >= floor_us, "DEFAULT CURRENT_TIMESTAMP too old");
                assert_eq!(
                    c_us, u_us,
                    "created_at and updated_at defaults should match within one INSERT"
                );
            }
            other => panic!("expected DateTime defaults, got {other:?}"),
        }
        assert_eq!(r1[7], Value::Text("leap day row".to_owned()));

        // Rows 2 & 3: multi-row insert with NULL and 0 for AUTO_INCREMENT, DECIMAL half-away
        // rounding (19.995 -> 20.00, -1.005 -> -1.01), ISO-8601 'T' datetime, max TINYINT 127.
        assert_eq!(
            exec_ok(
                &mut session,
                "INSERT INTO products (id, active, flag, price, born, created_at, updated_at, bio) VALUES \
                    (NULL, FALSE, 127, 19.995, '2024-06-15', '2026-12-17T08:05:01', '2026-12-17 08:05:01', 'rounded up'), \
                    (0, TRUE, -5, -1.005, '2023-12-31', '2019-12-31 23:59:59', '2019-12-31 23:59:59', 'rounded away from zero')"
            ),
            (2, 2, 2)
        );
        // MySQL parity: LAST_INSERT_ID() returns the FIRST auto-generated ID of a multi-row insert.
        assert_eq!(session.last_insert_id(), 2);
        assert_eq!(
            query_scalar(&mut session, "SELECT LAST_INSERT_ID()"),
            Value::BigInt(2)
        );

        let r2_r3 = query_rows(
            &mut session,
            "SELECT id, active, flag, price, born, created_at, bio \
             FROM products WHERE id IN (2, 3) ORDER BY id",
        );
        assert_eq!(r2_r3.len(), 2);
        assert_eq!(r2_r3[0][0], Value::BigInt(2));
        assert_eq!(r2_r3[0][1], Value::TinyInt(0));
        assert_eq!(r2_r3[0][2], Value::TinyInt(127));
        assert_eq!(r2_r3[0][3], Value::Decimal(DecimalVal::new(2000, 2)));
        assert_eq!(r2_r3[0][3].to_string(), "20.00");
        assert_eq!(
            r2_r3[0][5],
            Value::DateTime(parse_datetime_str("2026-12-17 08:05:01").expect("iso datetime"))
        );
        assert_eq!(
            format_datetime(parse_datetime_str("2026-12-17T08:05:01").unwrap()),
            "2026-12-17 08:05:01"
        );

        assert_eq!(r2_r3[1][0], Value::BigInt(3));
        assert_eq!(r2_r3[1][1], Value::TinyInt(1));
        assert_eq!(r2_r3[1][2], Value::TinyInt(-5));
        assert_eq!(r2_r3[1][3], Value::Decimal(DecimalVal::new(-101, 2)));
        assert_eq!(r2_r3[1][3].to_string(), "-1.01");

        // Row 4: explicit high ID 100 advances counter so next omitted ID becomes 101.
        assert_eq!(
            exec_ok(
                &mut session,
                "INSERT INTO products (id, active, flag, price, born, created_at, updated_at, bio) \
                 VALUES (100, TRUE, 42, 49.99, '2025-01-10', '2025-01-10 09:00:00', '2025-01-10 09:00:00', 'explicit hundred')"
            ),
            (1, 1, 1)
        );
        // Row 5: omitted ID must receive 101.
        assert_eq!(
            exec_ok(
                &mut session,
                "INSERT INTO products (flag, price, born, created_at, updated_at, bio) \
                 VALUES (0, 19.99, '2024-01-01', '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'after hundred')"
            ),
            (1, 1, 1)
        );
        assert_eq!(session.last_insert_id(), 101);
        assert_eq!(
            query_scalar(&mut session, "SELECT LAST_INSERT_ID()"),
            Value::BigInt(101)
        );
        assert_eq!(
            query_scalar(
                &mut session,
                "SELECT id FROM products WHERE bio = 'after hundred'"
            ),
            Value::BigInt(101)
        );

        // Exact DECIMAL arithmetic: 19.99 + 0.01 == 20.00 (zero binary floating-point drift).
        assert_eq!(
            query_scalar(&mut session, "SELECT 19.99 + 0.01"),
            Value::Decimal(DecimalVal::new(2000, 2))
        );
        assert_eq!(
            query_scalar(
                &mut session,
                "SELECT price + 0.01 FROM products WHERE id = 101"
            ),
            Value::Decimal(DecimalVal::new(2000, 2))
        );

        // Strict overflow & calendar validation rejections.
        assert!(
            session
                .execute_one("INSERT INTO products (price) VALUES (999999999.99)")
                .is_err(),
            "DECIMAL(10,2) overflow must be rejected"
        );
        assert!(
            session
                .execute_one("INSERT INTO products (price) VALUES (-999999999.99)")
                .is_err(),
            "negative DECIMAL(10,2) overflow must be rejected"
        );
        assert!(
            session
                .execute_one("INSERT INTO products (flag) VALUES (128)")
                .is_err(),
            "TINYINT > 127 must be rejected"
        );
        assert!(
            session
                .execute_one("INSERT INTO products (flag) VALUES (-129)")
                .is_err(),
            "TINYINT < -128 must be rejected"
        );
        assert!(
            session
                .execute_one("INSERT INTO products (born) VALUES ('2023-02-29')")
                .is_err(),
            "non-leap-year 2023-02-29 must be rejected"
        );
        assert!(
            session
                .execute_one("INSERT INTO products (created_at) VALUES ('2026-12-17 24:00:00')")
                .is_err(),
            "invalid hour 24:00:00 must be rejected"
        );

        // Indexed range scans on DECIMAL, DATE, DATETIME, and TINYINT matching full-scan oracle.
        let price_rows = assert_indexed_range_matches_oracle(
            &mut session,
            "SELECT id, price FROM products WHERE price BETWEEN 10.00 AND 50.00 ORDER BY id",
            "idx_price",
        );
        assert_eq!(
            price_rows,
            vec![
                vec![Value::BigInt(2), Value::Decimal(DecimalVal::new(2000, 2))],
                vec![Value::BigInt(100), Value::Decimal(DecimalVal::new(4999, 2))],
                vec![Value::BigInt(101), Value::Decimal(DecimalVal::new(1999, 2))],
            ]
        );

        let born_rows = assert_indexed_range_matches_oracle(
            &mut session,
            "SELECT id, born FROM products WHERE born >= '2024-01-01' ORDER BY id",
            "idx_born",
        );
        assert_eq!(
            born_rows,
            vec![
                vec![
                    Value::BigInt(1),
                    Value::Date(parse_date_str("2024-02-29").unwrap())
                ],
                vec![
                    Value::BigInt(2),
                    Value::Date(parse_date_str("2024-06-15").unwrap())
                ],
                vec![
                    Value::BigInt(100),
                    Value::Date(parse_date_str("2025-01-10").unwrap())
                ],
                vec![
                    Value::BigInt(101),
                    Value::Date(parse_date_str("2024-01-01").unwrap())
                ],
            ]
        );
        assert_eq!(
            format_date(parse_date_str("2024-02-29").unwrap()),
            "2024-02-29"
        );

        let dt_rows = assert_indexed_range_matches_oracle(
            &mut session,
            "SELECT id, created_at FROM products WHERE created_at >= '2020-01-01 00:00:00' ORDER BY id",
            "idx_created_at",
        );
        let dt_ids: Vec<Value> = dt_rows.iter().map(|r| r[0].clone()).collect();
        assert_eq!(
            dt_ids,
            vec![
                Value::BigInt(1),
                Value::BigInt(2),
                Value::BigInt(100),
                Value::BigInt(101),
            ]
        );

        let flag_rows = assert_indexed_range_matches_oracle(
            &mut session,
            "SELECT id, flag FROM products WHERE flag >= -10 AND flag <= 50 ORDER BY id",
            "idx_flag",
        );
        assert_eq!(
            flag_rows,
            vec![
                vec![Value::BigInt(3), Value::TinyInt(-5)],
                vec![Value::BigInt(100), Value::TinyInt(42)],
                vec![Value::BigInt(101), Value::TinyInt(0)],
            ]
        );

        // SHOW CREATE TABLE must render all new column types, AUTO_INCREMENT, and DEFAULT CURRENT_TIMESTAMP.
        let show_rows = query_rows(&mut session, "SHOW CREATE TABLE products");
        assert_eq!(show_rows.len(), 1);
        assert_eq!(show_rows[0][0], Value::Text("products".to_owned()));
        let rendered_ddl = show_rows[0][1]
            .as_str()
            .expect("SHOW CREATE TABLE DDL text");
        for expected_fragment in [
            "bigint NOT NULL AUTO_INCREMENT",
            "tinyint(1) NOT NULL DEFAULT '1'",
            "`flag` tinyint",
            "decimal(10,2) NOT NULL DEFAULT '0.00'",
            "`born` date",
            "datetime NOT NULL DEFAULT CURRENT_TIMESTAMP",
            "timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP",
            "`bio` text",
            "KEY `idx_price` (`price`)",
            "KEY `idx_born` (`born`)",
            "KEY `idx_created_at` (`created_at`)",
            "KEY `idx_flag` (`flag`)",
        ] {
            assert!(
                rendered_ddl.contains(expected_fragment),
                "SHOW CREATE TABLE missing '{expected_fragment}':\n{rendered_ddl}"
            );
        }

        let snapshot = query_rows(&mut session, "SELECT * FROM products ORDER BY id");
        session.flush().expect("flush before restart");
        assert!(
            session
                .with_catalog_mut(|c| c.verify_integrity())
                .expect("verify_integrity before restart")
                .is_some()
        );
        snapshot
    };

    // Reopen persistent directory and verify rows, indexes, integrity, and persisted next_auto_inc.
    let mut reopened = Session::open(dir.path()).expect("reopen persistent session");
    assert!(
        reopened
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("verify_integrity after restart")
            .is_some()
    );
    assert_eq!(
        query_rows(&mut reopened, "SELECT * FROM products ORDER BY id"),
        pre_restart_rows
    );

    // Next omitted AUTO_INCREMENT insert after reopen must yield 102 (NOT 1).
    assert_eq!(
        exec_ok(
            &mut reopened,
            "INSERT INTO products (flag, price, born, bio) VALUES (7, 12.50, NULL, 'post restart')"
        ),
        (1, 1, 1)
    );
    assert_eq!(reopened.last_insert_id(), 102);
    assert_eq!(
        query_scalar(&mut reopened, "SELECT LAST_INSERT_ID()"),
        Value::BigInt(102)
    );
    assert_eq!(
        query_scalar(
            &mut reopened,
            "SELECT id FROM products WHERE bio = 'post restart'"
        ),
        Value::BigInt(102)
    );

    // Re-check indexed range scans vs full-scan oracle post-reopen (including NULL born exclusion).
    let post_price = assert_indexed_range_matches_oracle(
        &mut reopened,
        "SELECT id, price FROM products WHERE price BETWEEN 10.00 AND 50.00 ORDER BY id",
        "idx_price",
    );
    assert_eq!(post_price.len(), 4);
    let post_born = assert_indexed_range_matches_oracle(
        &mut reopened,
        "SELECT id, born FROM products WHERE born >= '2024-01-01' ORDER BY id",
        "idx_born",
    );
    assert_eq!(post_born.len(), 4);
    let post_dt = assert_indexed_range_matches_oracle(
        &mut reopened,
        "SELECT id, created_at FROM products WHERE created_at >= '2020-01-01 00:00:00' ORDER BY id",
        "idx_created_at",
    );
    assert_eq!(post_dt.len(), 5);
    assert_eq!(
        assert_indexed_range_matches_oracle(
            &mut reopened,
            "SELECT id, flag FROM products WHERE flag >= -10 AND flag <= 50 ORDER BY id",
            "idx_flag",
        )
        .len(),
        4
    );

    reopened.flush().expect("flush before logical export");
    assert!(
        reopened
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("verify_integrity before export")
            .is_some()
    );

    // Export logical SQL -> import into a fresh persistent database -> identical table digests.
    let dump_sql = reopened
        .with_catalog_mut(export_logical_sql)
        .expect("export_logical_sql");
    let src_digests = reopened
        .with_catalog_mut(compute_table_digests)
        .expect("compute source digests");

    let import_dir = TempDirGuard::new("types_dump_import");
    let mut imported = Session::open(import_dir.path()).expect("open import target session");
    let import_report = import_logical_sql(&mut imported, &dump_sql).expect("import_logical_sql");
    assert_eq!(import_report.tables_created, 1);
    assert_eq!(import_report.indexes_created, 4);
    assert_eq!(import_report.rows_inserted, 6);

    let dst_digests = imported
        .with_catalog_mut(compute_table_digests)
        .expect("compute destination digests");
    assert_eq!(
        dst_digests, src_digests,
        "export_logical_sql -> import_logical_sql must preserve exact table digests"
    );
    assert!(
        imported
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("verify_integrity on imported db")
            .is_some()
    );
}

// ============================================================================
// Test 2: INSERT ... ON DUPLICATE KEY UPDATE (In-Memory & Persistent + Reopen)
// ============================================================================

fn run_upsert_scenario(session: &mut Session) -> Vec<Vec<Value>> {
    exec_ok(
        session,
        "CREATE TABLE inv (\
            id INT PRIMARY KEY, \
            sku VARCHAR(32) NOT NULL, \
            qty INT NOT NULL, \
            price DECIMAL(10, 2) NOT NULL, \
            note VARCHAR(64), \
            UNIQUE INDEX uq_sku (sku)\
        )",
    );

    // 1. Fresh insert -> affected_rows == 1.
    let (_, _, aff_insert) = exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) \
         VALUES (1, 'SKU-A', 10, 12.50, 'initial') \
         ON DUPLICATE KEY UPDATE qty = qty + VALUES(qty), price = VALUES(price)",
    );
    assert_eq!(aff_insert, 1);

    // 2. PK collision with mutation -> affected_rows == 2.
    let (_, _, aff_update) = exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) \
         VALUES (1, 'SKU-A', 5, 14.00, 'ignored') \
         ON DUPLICATE KEY UPDATE qty = qty + VALUES(qty), price = VALUES(price)",
    );
    assert_eq!(aff_update, 2);
    assert_eq!(
        query_rows(
            session,
            "SELECT id, sku, qty, price, note FROM inv WHERE id = 1"
        ),
        vec![vec![
            Value::Int(1),
            Value::Text("SKU-A".to_owned()),
            Value::Int(15),
            Value::Decimal(DecimalVal::new(1400, 2)),
            Value::Text("initial".to_owned()),
        ]]
    );

    // 3. PK collision with NO-OP update:
    //    found_rows == false -> affected_rows == 0; found_rows == true -> affected_rows == 1.
    session.config_mut().found_rows = false;
    let (_, _, aff_noop_default) = exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) \
         VALUES (1, 'SKU-A', 0, 14.00, 'noop') \
         ON DUPLICATE KEY UPDATE qty = qty + VALUES(qty), price = VALUES(price)",
    );
    assert_eq!(aff_noop_default, 0);

    session.config_mut().found_rows = true;
    let (_, _, aff_noop_found) = exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) \
         VALUES (1, 'SKU-A', 0, 14.00, 'noop') \
         ON DUPLICATE KEY UPDATE qty = qty + VALUES(qty), price = VALUES(price)",
    );
    assert_eq!(aff_noop_found, 1);
    session.config_mut().found_rows = false;

    // 4. MySQL 8.4 `AS new_row` alias syntax with qualified `inv.col` and `COALESCE`.
    exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) VALUES (2, 'SKU-B', 3, 5.00, NULL)",
    );
    let (_, _, aff_alias_1) = exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) \
         VALUES (2, 'SKU-B', 7, 6.25, 'restocked') AS new_row \
         ON DUPLICATE KEY UPDATE \
            qty = inv.qty + new_row.qty, \
            price = new_row.price, \
            note = COALESCE(new_row.note, inv.note)",
    );
    assert_eq!(aff_alias_1, 2);

    // Second AS new_row update where new_row.note is NULL must keep existing inv.note ('restocked').
    let (_, _, aff_alias_2) = exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) \
         VALUES (2, 'SKU-B', 2, 6.25, NULL) AS new_row \
         ON DUPLICATE KEY UPDATE \
            qty = inv.qty + new_row.qty, \
            note = COALESCE(new_row.note, inv.note)",
    );
    assert_eq!(aff_alias_2, 2);
    assert_eq!(
        query_rows(
            session,
            "SELECT id, sku, qty, price, note FROM inv WHERE id = 2"
        ),
        vec![vec![
            Value::Int(2),
            Value::Text("SKU-B".to_owned()),
            Value::Int(12),
            Value::Decimal(DecimalVal::new(625, 2)),
            Value::Text("restocked".to_owned()),
        ]]
    );

    // 5. UNIQUE index collision on `sku` with a different PK updates existing row 1 in place.
    let (_, _, aff_uq) = exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) \
         VALUES (999, 'SKU-A', 4, 15.50, 'via-unique') \
         ON DUPLICATE KEY UPDATE \
            qty = qty + VALUES(qty), \
            price = VALUES(price), \
            note = VALUES(note)",
    );
    assert_eq!(aff_uq, 2);
    assert!(
        query_rows(session, "SELECT id FROM inv WHERE id = 999").is_empty(),
        "UNIQUE collision must update existing row in place instead of inserting PK 999"
    );
    assert_eq!(
        query_rows(
            session,
            "SELECT id, sku, qty, price, note FROM inv WHERE id = 1"
        ),
        vec![vec![
            Value::Int(1),
            Value::Text("SKU-A".to_owned()),
            Value::Int(19),
            Value::Decimal(DecimalVal::new(1550, 2)),
            Value::Text("via-unique".to_owned()),
        ]]
    );

    // 6. Multi-row intra-batch self-conflict: inserts (50, 'Z', 1) (+1) then updates to qty=5 (+2) => 3.
    let (_, _, aff_batch) = exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) \
         VALUES (50, 'Z', 1, 9.99, 'first'), (50, 'Z', 4, 9.99, 'second') \
         ON DUPLICATE KEY UPDATE qty = qty + VALUES(qty)",
    );
    assert_eq!(aff_batch, 3);
    assert_eq!(
        query_rows(
            session,
            "SELECT id, sku, qty, price, note FROM inv WHERE id = 50"
        ),
        vec![vec![
            Value::Int(50),
            Value::Text("Z".to_owned()),
            Value::Int(5),
            Value::Decimal(DecimalVal::new(999, 2)),
            Value::Text("first".to_owned()),
        ]]
    );

    // 7. Error rollback atomicity: first row in batch would insert id=60, second row collides
    //    on PK 2 and attempts to change sku to 'SKU-A' (colliding with different row id=1).
    //    The entire statement must fail with 1062 and leave zero partial mutations!
    let before_err = query_rows(
        session,
        "SELECT id, sku, qty, price, note FROM inv ORDER BY id",
    );
    let err = session
        .execute_one(
            "INSERT INTO inv (id, sku, qty, price, note) \
             VALUES (60, 'TEMP-60', 1, 1.00, 'should-rollback'), \
                    (2, 'SKU-B', 1, 1.00, 'collide') \
             ON DUPLICATE KEY UPDATE sku = 'SKU-A'",
        )
        .expect_err("ON DUPLICATE KEY UPDATE violating UNIQUE on another row must fail");
    assert_eq!(err.errno, 1062);

    let after_err = query_rows(
        session,
        "SELECT id, sku, qty, price, note FROM inv ORDER BY id",
    );
    assert_eq!(
        after_err, before_err,
        "failed multi-row ON DUPLICATE KEY UPDATE must roll back atomically"
    );

    // Also verify statement-level rollback inside an explicit transaction.
    exec_ok(session, "BEGIN");
    exec_ok(
        session,
        "INSERT INTO inv (id, sku, qty, price, note) VALUES (70, 'SKU-TX', 2, 3.00, 'in-tx')",
    );
    let tx_err = session
        .execute_one(
            "INSERT INTO inv (id, sku, qty, price, note) \
             VALUES (71, 'TEMP-71', 1, 1.00, 'rollback-stmt'), \
                    (70, 'SKU-TX', 1, 1.00, 'collide-tx') \
             ON DUPLICATE KEY UPDATE sku = 'SKU-A'",
        )
        .expect_err("tx statement violating UNIQUE must fail");
    assert_eq!(tx_err.errno, 1062);
    exec_ok(session, "COMMIT");

    let final_rows = query_rows(
        session,
        "SELECT id, sku, qty, price, note FROM inv ORDER BY id",
    );
    assert_eq!(final_rows.len(), 4);
    assert_eq!(final_rows[3][0], Value::Int(70));
    assert!(
        query_rows(session, "SELECT id FROM inv WHERE id = 71").is_empty(),
        "failed upsert statement inside BEGIN..COMMIT must not leak row 71"
    );
    final_rows
}

#[test]
fn block_a_on_duplicate_key_update_owned_and_persistent() {
    // 1. In-memory owned Session::new().
    let mut mem_session = Session::new();
    let mem_rows = run_upsert_scenario(&mut mem_session);

    // 2. Persistent owned Session::open(...) + reopen durability & integrity verification.
    let dir = TempDirGuard::new("upsert_persistent");
    let pers_rows = {
        let mut pers_session = Session::open(dir.path()).expect("open persistent session");
        let rows = run_upsert_scenario(&mut pers_session);
        pers_session.flush().expect("flush persistent session");
        assert!(
            pers_session
                .with_catalog_mut(|c| c.verify_integrity())
                .expect("verify_integrity before reopen")
                .is_some()
        );
        rows
    };
    assert_eq!(pers_rows, mem_rows);

    let mut reopened = Session::open(dir.path()).expect("reopen persistent session");
    assert!(
        reopened
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("verify_integrity after reopen")
            .is_some()
    );
    assert_eq!(
        query_rows(
            &mut reopened,
            "SELECT id, sku, qty, price, note FROM inv ORDER BY id"
        ),
        pers_rows
    );
}

// ============================================================================
// Test 3: Concurrent AUTO_INCREMENT & Hot-Key Upsert (Zero Lost Updates)
// ============================================================================

#[test]
fn block_a_concurrent_auto_increment_and_upsert_zero_lost_updates() {
    const THREADS: usize = 8;
    const OPS_PER_THREAD: usize = 25;
    const TOTAL_OPS: usize = THREADS * OPS_PER_THREAD;

    let dir = TempDirGuard::new("concurrent_ai_upsert");

    {
        let sc = SharedCatalog::open(dir.path()).expect("open persistent SharedCatalog");
        let mut admin = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        exec_ok(
            &mut admin,
            "CREATE TABLE ai_events (\
                id BIGINT PRIMARY KEY AUTO_INCREMENT, \
                worker INT NOT NULL, \
                seq INT NOT NULL\
            )",
        );
        exec_ok(
            &mut admin,
            "CREATE TABLE counters (\
                k VARCHAR(32) PRIMARY KEY, \
                hits BIGINT NOT NULL\
            )",
        );

        // Phase 1: 8 threads x 25 concurrent omitted AUTO_INCREMENT inserts (200 rows).
        let barrier_p1 = Arc::new(Barrier::new(THREADS));
        let mut handles_p1 = Vec::with_capacity(THREADS);
        for worker in 0..THREADS {
            let sc_w = sc.clone();
            let b = Arc::clone(&barrier_p1);
            handles_p1.push(thread::spawn(move || -> Vec<u64> {
                let cfg = SessionConfig {
                    lock_wait_timeout_ms: 15_000,
                    ..SessionConfig::default()
                };
                let mut sess = Session::with_shared_catalog(cfg, sc_w);
                b.wait();
                let mut ids = Vec::with_capacity(OPS_PER_THREAD);
                for seq in 0..OPS_PER_THREAD {
                    let sql =
                        format!("INSERT INTO ai_events (worker, seq) VALUES ({worker}, {seq})");
                    let (_, _, aff) = exec_ok(&mut sess, &sql);
                    assert_eq!(aff, 1);
                    let lid = sess.last_insert_id();
                    assert!(lid > 0, "auto-generated LAST_INSERT_ID must be > 0");
                    ids.push(lid);
                }
                ids
            }));
        }

        let mut returned_ids = BTreeSet::new();
        for h in handles_p1 {
            for id in h.join().expect("phase 1 worker thread panicked") {
                assert!(
                    returned_ids.insert(id),
                    "duplicate AUTO_INCREMENT ID {id} issued under concurrency"
                );
            }
        }
        let expected_id_set: BTreeSet<u64> = (1..=(TOTAL_OPS as u64)).collect();
        assert_eq!(returned_ids, expected_id_set);

        let stored_ids: Vec<i64> = query_rows(&mut admin, "SELECT id FROM ai_events ORDER BY id")
            .into_iter()
            .map(|r| r[0].as_i64().expect("bigint id"))
            .collect();
        let expected_stored: Vec<i64> = (1..=(TOTAL_OPS as i64)).collect();
        assert_eq!(stored_ids, expected_stored);

        sc.flush().expect("flush after phase 1");
        assert!(
            sc.lock()
                .verify_integrity()
                .expect("verify_integrity after phase 1")
                .is_some()
        );

        // Phase 2: 8 threads x 25 concurrent upserts on the exact same hot key 'hot'.
        let barrier_p2 = Arc::new(Barrier::new(THREADS));
        let mut handles_p2 = Vec::with_capacity(THREADS);
        for _ in 0..THREADS {
            let sc_w = sc.clone();
            let b = Arc::clone(&barrier_p2);
            handles_p2.push(thread::spawn(move || {
                let cfg = SessionConfig {
                    lock_wait_timeout_ms: 15_000,
                    ..SessionConfig::default()
                };
                let mut sess = Session::with_shared_catalog(cfg, sc_w);
                b.wait();
                for _ in 0..OPS_PER_THREAD {
                    let (_, _, aff) = exec_ok(
                        &mut sess,
                        "INSERT INTO counters (k, hits) VALUES ('hot', 1) \
                         ON DUPLICATE KEY UPDATE hits = hits + VALUES(hits)",
                    );
                    assert!(
                        aff == 1 || aff == 2,
                        "expected affected_rows 1 (insert) or 2 (update), got {aff}"
                    );
                }
            }));
        }
        for h in handles_p2 {
            h.join().expect("phase 2 worker thread panicked");
        }

        assert_eq!(
            query_scalar(&mut admin, "SELECT hits FROM counters WHERE k = 'hot'"),
            Value::BigInt(TOTAL_OPS as i64),
            "hot-key concurrent ON DUPLICATE KEY UPDATE lost updates"
        );
        sc.flush().expect("flush after phase 2");
        assert!(
            sc.lock()
                .verify_integrity()
                .expect("verify_integrity after phase 2")
                .is_some()
        );
    }

    // Reopen persistent directory and verify integrity, final counter, and next AUTO_INCREMENT = 201.
    let mut reopened = Session::open(dir.path()).expect("reopen persistent dir");
    assert!(
        reopened
            .with_catalog_mut(|c| c.verify_integrity())
            .expect("verify_integrity after reopen")
            .is_some()
    );
    assert_eq!(
        query_scalar(&mut reopened, "SELECT COUNT(*) FROM ai_events"),
        Value::BigInt(TOTAL_OPS as i64)
    );
    assert_eq!(
        query_scalar(&mut reopened, "SELECT hits FROM counters WHERE k = 'hot'"),
        Value::BigInt(TOTAL_OPS as i64)
    );

    assert_eq!(
        exec_ok(
            &mut reopened,
            "INSERT INTO ai_events (worker, seq) VALUES (99, 1)"
        ),
        (1, 1, 1)
    );
    assert_eq!(reopened.last_insert_id(), (TOTAL_OPS as u64) + 1);
    assert_eq!(
        query_scalar(&mut reopened, "SELECT id FROM ai_events WHERE worker = 99"),
        Value::BigInt((TOTAL_OPS as i64) + 1)
    );
}

// ============================================================================
// Test 4: LIKE, CASE, /, %, MOD, and Scalar Functions
// ============================================================================

#[test]
fn block_a_like_case_div_mod_and_scalar_functions() {
    let mut s = Session::new();

    // 1. Division `/`, modulo `%`, and `MOD(...)`.
    assert_eq!(
        query_scalar(&mut s, "SELECT 5 / 2"),
        Value::Decimal(DecimalVal::new(25000, 4))
    );
    assert_eq!(query_scalar(&mut s, "SELECT 5 / 2").to_string(), "2.5000");
    assert_eq!(query_scalar(&mut s, "SELECT 10 / 0"), Value::Null);
    assert_eq!(query_scalar(&mut s, "SELECT 10.00 / 0.00"), Value::Null);

    assert_eq!(query_scalar(&mut s, "SELECT 17 % 5"), Value::BigInt(2));
    assert_eq!(query_scalar(&mut s, "SELECT MOD(17, 5)"), Value::BigInt(2));
    assert_eq!(query_scalar(&mut s, "SELECT 17 MOD 5"), Value::BigInt(2));
    assert_eq!(query_scalar(&mut s, "SELECT 10 % 0"), Value::Null);
    assert_eq!(query_scalar(&mut s, "SELECT MOD(10, 0)"), Value::Null);
    assert_eq!(
        query_scalar(&mut s, "SELECT 10.50 % 3"),
        Value::Decimal(DecimalVal::new(150, 2))
    );

    // 2. LIKE / NOT LIKE with %, _, UTF-8, ESCAPE '!', NULL propagation, and anti-ReDoS check.
    assert_eq!(
        query_scalar(&mut s, "SELECT 'hello world' LIKE 'hello%'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'hello world' LIKE '%world'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'hello world' LIKE 'h_llo_w%d'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'hello' NOT LIKE 'world%'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'hello' NOT LIKE 'h%'"),
        Value::BigInt(0)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'café' LIKE 'caf_'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'café' LIKE 'caf__'"),
        Value::BigInt(0)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT '50%' LIKE '50!%' ESCAPE '!'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT '500' LIKE '50!%' ESCAPE '!'"),
        Value::BigInt(0)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'a_b' LIKE 'a!_b' ESCAPE '!'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT 'axb' LIKE 'a!_b' ESCAPE '!'"),
        Value::BigInt(0)
    );
    assert_eq!(query_scalar(&mut s, "SELECT NULL LIKE '%'"), Value::Null);
    assert_eq!(query_scalar(&mut s, "SELECT 'abc' LIKE NULL"), Value::Null);
    assert_eq!(
        query_scalar(&mut s, "SELECT 'abc' LIKE 'a%' ESCAPE NULL"),
        Value::Null
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT NULL NOT LIKE '%'"),
        Value::Null
    );

    let t0 = Instant::now();
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaab' LIKE '%a%a%a%a%a%a%a%c'"
        ),
        Value::BigInt(0)
    );
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "adversarial LIKE pattern must finish without exponential backtracking (took {:?})",
        t0.elapsed()
    );

    // 3. Searched CASE, simple CASE, NULL operand semantics, and short-circuiting.
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT CASE WHEN 1 > 2 THEN 'a' WHEN 2 > 1 THEN 'b' ELSE 'c' END"
        ),
        Value::Text("b".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT CASE WHEN FALSE THEN 1 END"),
        Value::Null
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT CASE 2 WHEN 1 THEN 'one' WHEN 2 THEN 'two' ELSE 'other' END"
        ),
        Value::Text("two".to_owned())
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT CASE NULL WHEN NULL THEN 'bad' ELSE 'ok' END"
        ),
        Value::Text("ok".to_owned())
    );
    // Prove the untaken branch would error if evaluated, then prove CASE short-circuits it.
    assert!(s.execute_one("SELECT YEAR('not-a-date')").is_err());
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT CASE WHEN TRUE THEN 1 ELSE YEAR('not-a-date') END"
        ),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT CASE 1 WHEN 1 THEN 42 WHEN YEAR('not-a-date') THEN 99 ELSE YEAR('not-a-date') END"
        ),
        Value::BigInt(42)
    );

    // 4. Conditional / NULL-handling functions: COALESCE, IFNULL, NULLIF, IF.
    assert_eq!(
        query_scalar(&mut s, "SELECT COALESCE(NULL, NULL, 'fallback', 'later')"),
        Value::Text("fallback".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT COALESCE(NULL, NULL)"),
        Value::Null
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT IFNULL(NULL, 42)"),
        Value::BigInt(42)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT IFNULL(7, 42)"),
        Value::BigInt(7)
    );
    assert_eq!(query_scalar(&mut s, "SELECT NULLIF(10, 10)"), Value::Null);
    assert_eq!(
        query_scalar(&mut s, "SELECT NULLIF(10, 20)"),
        Value::BigInt(10)
    );
    assert_eq!(query_scalar(&mut s, "SELECT NULLIF(NULL, 10)"), Value::Null);
    assert_eq!(
        query_scalar(&mut s, "SELECT IF(1 < 2, 'yes', 'no')"),
        Value::Text("yes".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT IF(1 > 2, 'yes', 'no')"),
        Value::Text("no".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT IF(NULL, 'yes', 'no')"),
        Value::Text("no".to_owned())
    );

    // 5. String functions: LOWER/LCASE, UPPER/UCASE, LENGTH vs CHAR_LENGTH, CONCAT, CONCAT_WS,
    //    SUBSTRING/SUBSTR, TRIM/LTRIM/RTRIM, LEFT/RIGHT, REPLACE.
    assert_eq!(
        query_scalar(&mut s, "SELECT LOWER('Hello Café')"),
        Value::Text("hello café".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LCASE('RUSTSQL')"),
        Value::Text("rustsql".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT UPPER('Hello Café')"),
        Value::Text("HELLO CAFÉ".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT UCASE('rustsql')"),
        Value::Text("RUSTSQL".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LENGTH('café')"),
        Value::BigInt(5)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT CHAR_LENGTH('café')"),
        Value::BigInt(4)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT CONCAT('a', '-', 123)"),
        Value::Text("a-123".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT CONCAT('a', NULL, 'b')"),
        Value::Null
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT CONCAT_WS(',', 'a', NULL, 'b', 'c')"),
        Value::Text("a,b,c".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT CONCAT_WS(NULL, 'a', 'b')"),
        Value::Null
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT SUBSTRING('abcdef', 2, 3)"),
        Value::Text("bcd".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT SUBSTR('abcdef', 3)"),
        Value::Text("cdef".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT SUBSTRING('abcdef', -3)"),
        Value::Text("def".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT SUBSTR('abcdef', -4, 2)"),
        Value::Text("cd".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT SUBSTRING('abcdef', 0, 3)"),
        Value::Text(String::new())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT SUBSTRING('café', 3, 2)"),
        Value::Text("fé".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT TRIM('  hi  ')"),
        Value::Text("hi".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LTRIM('  hi  ')"),
        Value::Text("hi  ".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT RTRIM('  hi  ')"),
        Value::Text("  hi".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT LEFT('café', 3)"),
        Value::Text("caf".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT RIGHT('café', 2)"),
        Value::Text("fé".to_owned())
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT REPLACE('foo bar foo', 'foo', 'baz')"),
        Value::Text("baz bar baz".to_owned())
    );

    // 6. Math functions: ABS, ROUND (pos & neg d, half-away-from-zero), FLOOR, CEIL/CEILING.
    assert_eq!(query_scalar(&mut s, "SELECT ABS(-42)"), Value::BigInt(42));
    assert_eq!(
        query_scalar(&mut s, "SELECT ABS(-12.34)"),
        Value::Decimal(DecimalVal::new(1234, 2))
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ROUND(12.345, 2)"),
        Value::Decimal(DecimalVal::new(1235, 2))
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ROUND(-12.345, 2)"),
        Value::Decimal(DecimalVal::new(-1235, 2))
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ROUND(2.5)"),
        Value::Decimal(DecimalVal::new(3, 0))
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ROUND(-2.5)"),
        Value::Decimal(DecimalVal::new(-3, 0))
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ROUND(125, -1)"),
        Value::BigInt(130)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ROUND(-125, -1)"),
        Value::BigInt(-130)
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ROUND(1250.00, -2)"),
        Value::Decimal(DecimalVal::new(1300, 0))
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT ROUND(1234.56, -2)"),
        Value::Decimal(DecimalVal::new(1200, 0))
    );
    assert_eq!(query_scalar(&mut s, "SELECT FLOOR(2.9)"), Value::BigInt(2));
    assert_eq!(
        query_scalar(&mut s, "SELECT FLOOR(-2.1)"),
        Value::BigInt(-3)
    );
    assert_eq!(query_scalar(&mut s, "SELECT CEIL(2.1)"), Value::BigInt(3));
    assert_eq!(
        query_scalar(&mut s, "SELECT CEILING(-2.9)"),
        Value::BigInt(-2)
    );

    // 7. Temporal functions: NOW(), CURRENT_TIMESTAMP, CURRENT_DATE, YEAR/MONTH/DAY.
    let now_row = &query_rows(
        &mut s,
        "SELECT NOW(), CURRENT_TIMESTAMP, CURRENT_TIMESTAMP(), CURRENT_DATE, CURRENT_DATE()",
    )[0];
    let now_us = match now_row[0] {
        Value::DateTime(us) => us,
        ref other => panic!("expected DateTime from NOW(), got {other:?}"),
    };
    assert!(now_us >= parse_datetime_str("2020-01-01 00:00:00").unwrap());
    assert_eq!(now_row[1], Value::DateTime(now_us));
    assert_eq!(now_row[2], Value::DateTime(now_us));
    let expected_today = now_us.div_euclid(MICROS_PER_DAY) as i32;
    assert_eq!(now_row[3], Value::Date(expected_today));
    assert_eq!(now_row[4], Value::Date(expected_today));

    let ymd_date = &query_rows(
        &mut s,
        "SELECT YEAR('2024-02-29'), MONTH('2024-02-29'), DAY('2024-02-29')",
    )[0];
    assert_eq!(
        ymd_date.as_slice(),
        [Value::BigInt(2024), Value::BigInt(2), Value::BigInt(29)]
    );

    let ymd_dt = &query_rows(
        &mut s,
        "SELECT YEAR('2026-12-17 08:05:01'), MONTH('2026-12-17 08:05:01'), DAY('2026-12-17 08:05:01')",
    )[0];
    assert_eq!(
        ymd_dt.as_slice(),
        [Value::BigInt(2026), Value::BigInt(12), Value::BigInt(17)]
    );

    // Verify table-backed WHERE LIKE + YEAR/MONTH/DAY + DOUBLE / 0 -> NULL.
    exec_ok(
        &mut s,
        "CREATE TABLE logs (id INT PRIMARY KEY, label VARCHAR(32), d DATE, ratio DOUBLE)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO logs VALUES \
            (1, 'café-alpha', '2024-02-29', 9.0), \
            (2, '50%_discount', '2026-12-17', 4.5)",
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, YEAR(d), MONTH(d), DAY(d), ratio / 0 \
             FROM logs WHERE label LIKE '50!%!_%' ESCAPE '!'"
        ),
        vec![vec![
            Value::Int(2),
            Value::BigInt(2026),
            Value::BigInt(12),
            Value::BigInt(17),
            Value::Null,
        ]]
    );
}

// ============================================================================
// Test 5: Loopback Wire Protocol — OK last_insert_id & Binary Prepared Types
// ============================================================================

#[derive(Debug)]
struct WireCol {
    name: String,
    col_type: u8,
    decimals: u8,
}

#[derive(Debug, PartialEq, Eq)]
enum BinVal {
    Null,
    Tiny(i8),
    BigInt(i64),
    Decimal(String),
    Date(String),
    DateTime(String),
    Text(String),
}

#[derive(Debug)]
enum TextReply {
    Ok {
        affected_rows: u64,
        last_insert_id: u64,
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

#[derive(Debug)]
enum PrepareReply {
    Ok {
        stmt_id: u32,
        num_cols: u16,
        num_params: u16,
        col_defs: Vec<WireCol>,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
}

#[derive(Debug)]
enum BinReply {
    Ok {
        affected_rows: u64,
        last_insert_id: u64,
    },
    Err {
        errno: u16,
        sqlstate: String,
        message: String,
    },
    Rows {
        columns: Vec<WireCol>,
        rows: Vec<Vec<BinVal>>,
    },
}

#[derive(Debug, Clone)]
enum BindParam {
    Null,
    Tiny(i8),
    NewDecimal(String),
    Date {
        year: u16,
        month: u8,
        day: u8,
    },
    DateTime {
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        micros: u32,
    },
    VarString(String),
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
    assert_eq!(payload[pos], 0x0C);
    pos += 1 + 2 + 4; // 0x0C + charset(2) + col_len(4)
    let col_type = payload[pos];
    pos += 1 + 2; // col_type(1) + flags(2)
    let decimals = payload[pos];
    WireCol {
        name,
        col_type,
        decimals,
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

fn parse_ok_packet(payload: &[u8]) -> (u64, u64) {
    assert_eq!(payload[0], 0x00);
    let mut pos = 1;
    let affected_rows = read_lenenc_int(payload, &mut pos).unwrap();
    let last_insert_id = read_lenenc_int(payload, &mut pos).unwrap();
    (affected_rows, last_insert_id)
}

struct WireClient {
    stream: TcpStream,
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

        let (seq, g_pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 0);
        let nonce = parse_greeting_nonce(&g_pkt);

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
        resp.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
        resp.push(46);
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

        let (seq, auth_more) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 2);
        assert_eq!(auth_more, [0x01, 0x03]);

        let (seq, ok_pkt) = read_packet(&mut stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 3);
        assert_eq!(ok_pkt[0], 0x00);

        Self { stream }
    }

    fn query(&mut self, sql: &str) -> TextReply {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_QUERY);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);
        match first[0] {
            0x00 => {
                let (affected_rows, last_insert_id) = parse_ok_packet(&first);
                TextReply::Ok {
                    affected_rows,
                    last_insert_id,
                }
            }
            0xFF => {
                let (errno, sqlstate, message) = parse_err_tuple(&first);
                TextReply::Err {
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
                    let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    columns.push(parse_col_def(&col_pkt));
                }
                let mut rows = Vec::new();
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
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
                TextReply::Rows { columns, rows }
            }
        }
    }

    fn prepare(&mut self, sql: &str) -> PrepareReply {
        let mut payload = Vec::with_capacity(1 + sql.len());
        payload.push(COM_STMT_PREPARE);
        payload.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);
        if first[0] == 0xFF {
            let (errno, sqlstate, message) = parse_err_tuple(&first);
            return PrepareReply::Err {
                errno,
                sqlstate,
                message,
            };
        }
        assert_eq!(first[0], 0x00);
        assert_eq!(first.len(), 12);
        let stmt_id = u32::from_le_bytes(first[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(first[5..7].try_into().unwrap());
        let num_params = u16::from_le_bytes(first[7..9].try_into().unwrap());

        for _ in 0..num_params {
            let (_, _param_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        }
        let mut col_defs = Vec::with_capacity(usize::from(num_cols));
        for _ in 0..num_cols {
            let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
            col_defs.push(parse_col_def(&col_pkt));
        }

        PrepareReply::Ok {
            stmt_id,
            num_cols,
            num_params,
            col_defs,
        }
    }

    fn execute(&mut self, stmt_id: u32, params: &[BindParam], send_types: bool) -> BinReply {
        let mut payload = Vec::new();
        payload.push(COM_STMT_EXECUTE);
        payload.extend_from_slice(&stmt_id.to_le_bytes());
        payload.push(0x00); // flags
        payload.extend_from_slice(&1u32.to_le_bytes()); // iteration_count

        if !params.is_empty() {
            let bitmap_len = params.len().div_ceil(8);
            let bitmap_start = payload.len();
            payload.resize(bitmap_start + bitmap_len, 0u8);
            for (i, p) in params.iter().enumerate() {
                if matches!(p, BindParam::Null) {
                    payload[bitmap_start + (i / 8)] |= 1u8 << (i % 8);
                }
            }
            payload.push(u8::from(send_types));
            if send_types {
                for p in params {
                    let ft = match p {
                        BindParam::Null => MYSQL_TYPE_NULL,
                        BindParam::Tiny(_) => MYSQL_TYPE_TINY,
                        BindParam::NewDecimal(_) => MYSQL_TYPE_NEWDECIMAL,
                        BindParam::Date { .. } => MYSQL_TYPE_DATE,
                        BindParam::DateTime { .. } => MYSQL_TYPE_DATETIME,
                        BindParam::VarString(_) => MYSQL_TYPE_VAR_STRING,
                    };
                    payload.push(ft);
                    payload.push(0x00); // signed
                }
            }
            for p in params {
                match p {
                    BindParam::Null => {}
                    BindParam::Tiny(v) => payload.push(*v as u8),
                    BindParam::NewDecimal(s) | BindParam::VarString(s) => {
                        write_lenenc_str(&mut payload, s.as_bytes());
                    }
                    BindParam::Date { year, month, day } => {
                        let y = year.to_le_bytes();
                        payload.extend_from_slice(&[4, y[0], y[1], *month, *day]);
                    }
                    BindParam::DateTime {
                        year,
                        month,
                        day,
                        hour,
                        minute,
                        second,
                        micros,
                    } => {
                        let y = year.to_le_bytes();
                        if *micros == 0 {
                            payload.extend_from_slice(&[
                                7, y[0], y[1], *month, *day, *hour, *minute, *second,
                            ]);
                        } else {
                            let m = micros.to_le_bytes();
                            payload.extend_from_slice(&[
                                11, y[0], y[1], *month, *day, *hour, *minute, *second, m[0], m[1],
                                m[2], m[3],
                            ]);
                        }
                    }
                }
            }
        }

        write_packet(&mut self.stream, 0, &payload).unwrap();
        self.stream.flush().unwrap();

        let (seq, first) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
        assert_eq!(seq, 1);
        match first[0] {
            0x00 => {
                let (affected_rows, last_insert_id) = parse_ok_packet(&first);
                BinReply::Ok {
                    affected_rows,
                    last_insert_id,
                }
            }
            0xFF => {
                let (errno, sqlstate, message) = parse_err_tuple(&first);
                BinReply::Err {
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
                    let (_, col_pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    columns.push(parse_col_def(&col_pkt));
                }

                let mut rows = Vec::new();
                let bitmap_len = (col_count + 2).div_ceil(8);
                loop {
                    let (_, pkt) = read_packet(&mut self.stream, 1024 * 1024).unwrap().unwrap();
                    if pkt.first() == Some(&0xFE) && pkt.len() < 9 {
                        break;
                    }
                    assert_eq!(pkt[0], 0x00, "binary row must start with 0x00 header");
                    let bitmap = &pkt[1..1 + bitmap_len];
                    let mut rpos = 1 + bitmap_len;
                    let mut row = Vec::with_capacity(col_count);
                    for (i, col) in columns.iter().enumerate() {
                        let bit_pos = i + 2;
                        let is_null = (bitmap[bit_pos / 8] & (1u8 << (bit_pos % 8))) != 0;
                        if is_null {
                            row.push(BinVal::Null);
                            continue;
                        }
                        let val = match col.col_type {
                            MYSQL_TYPE_TINY => {
                                let v = pkt[rpos] as i8;
                                rpos += 1;
                                BinVal::Tiny(v)
                            }
                            MYSQL_TYPE_LONGLONG => {
                                let v = i64::from_le_bytes(pkt[rpos..rpos + 8].try_into().unwrap());
                                rpos += 8;
                                BinVal::BigInt(v)
                            }
                            MYSQL_TYPE_NEWDECIMAL => {
                                BinVal::Decimal(read_lenenc_str(&pkt, &mut rpos))
                            }
                            MYSQL_TYPE_DATE => {
                                let len = pkt[rpos];
                                rpos += 1;
                                assert_eq!(len, 4, "expected 4-byte binary DATE payload");
                                let year = u16::from_le_bytes([pkt[rpos], pkt[rpos + 1]]);
                                let month = pkt[rpos + 2];
                                let day = pkt[rpos + 3];
                                rpos += 4;
                                BinVal::Date(format!("{year:04}-{month:02}-{day:02}"))
                            }
                            MYSQL_TYPE_DATETIME | MYSQL_TYPE_TIMESTAMP => {
                                let len = pkt[rpos];
                                rpos += 1;
                                let formatted = match len {
                                    7 => {
                                        let year = u16::from_le_bytes([pkt[rpos], pkt[rpos + 1]]);
                                        let month = pkt[rpos + 2];
                                        let day = pkt[rpos + 3];
                                        let hour = pkt[rpos + 4];
                                        let minute = pkt[rpos + 5];
                                        let second = pkt[rpos + 6];
                                        rpos += 7;
                                        format!(
                                            "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"
                                        )
                                    }
                                    11 => {
                                        let year = u16::from_le_bytes([pkt[rpos], pkt[rpos + 1]]);
                                        let month = pkt[rpos + 2];
                                        let day = pkt[rpos + 3];
                                        let hour = pkt[rpos + 4];
                                        let minute = pkt[rpos + 5];
                                        let second = pkt[rpos + 6];
                                        let micros = u32::from_le_bytes(
                                            pkt[rpos + 7..rpos + 11].try_into().unwrap(),
                                        );
                                        rpos += 11;
                                        format!(
                                            "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{micros:06}"
                                        )
                                    }
                                    other => panic!("unexpected binary DATETIME length {other}"),
                                };
                                BinVal::DateTime(formatted)
                            }
                            MYSQL_TYPE_VAR_STRING | MYSQL_TYPE_BLOB => {
                                BinVal::Text(read_lenenc_str(&pkt, &mut rpos))
                            }
                            other => panic!("unexpected binary column type {other}"),
                        };
                        row.push(val);
                    }
                    assert_eq!(rpos, pkt.len(), "trailing bytes in binary row packet");
                    rows.push(row);
                }

                BinReply::Rows { columns, rows }
            }
        }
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

#[test]
fn block_a_wire_protocol_last_insert_id_and_prepared_types() {
    let server = LoopbackServer::bind(ServerConfig::new(0, "blocka", "secret-a", "appdb"))
        .expect("bind LoopbackServer");
    let port = server.port();

    let mut client = WireClient::connect(port, "blocka", "secret-a", "appdb");

    // 1. CREATE TABLE with AUTO_INCREMENT + TINYINT + DECIMAL(10,2) + DATE + DATETIME + TEXT.
    match client.query(
        "CREATE TABLE wire_orders (\
            id BIGINT PRIMARY KEY AUTO_INCREMENT, \
            flag TINYINT NOT NULL, \
            amount DECIMAL(10, 2) NOT NULL, \
            order_date DATE, \
            created_at DATETIME NOT NULL, \
            note TEXT\
        )",
    ) {
        TextReply::Ok {
            affected_rows: 0,
            last_insert_id: 0,
        } => {}
        other => panic!("CREATE TABLE unexpected reply: {other:?}"),
    }

    // 2. Sequential text INSERTs verify OK packet carries last_insert_id == 1 then 2.
    match client.query(
        "INSERT INTO wire_orders (flag, amount, order_date, created_at, note) \
         VALUES (1, 19.99, '2024-02-29', '2026-12-17 08:05:01', 'first')",
    ) {
        TextReply::Ok {
            affected_rows: 1,
            last_insert_id: 1,
        } => {}
        other => panic!("first INSERT unexpected reply: {other:?}"),
    }

    match client.query(
        "INSERT INTO wire_orders (flag, amount, order_date, created_at, note) \
         VALUES (-7, 123.45, '2025-07-04', '2026-12-17 13:45:09', 'second')",
    ) {
        TextReply::Ok {
            affected_rows: 1,
            last_insert_id: 2,
        } => {}
        other => panic!("second INSERT unexpected reply: {other:?}"),
    }

    // Verify invalid DATE over COM_QUERY returns an ERR packet cleanly.
    match client.query(
        "INSERT INTO wire_orders (flag, amount, order_date, created_at, note) \
         VALUES (1, 1.00, '2023-02-29', '2026-12-17 00:00:00', 'bad')",
    ) {
        TextReply::Err {
            errno,
            sqlstate,
            message,
        } => {
            assert_eq!(errno, 1292);
            assert_eq!(sqlstate, "22007");
            assert!(!message.is_empty());
        }
        other => panic!("expected ERR packet for invalid DATE, got {other:?}"),
    }

    // 3. Text COM_QUERY SELECT verifies exact formatted values AND ColumnDefinition41 metadata.
    match client
        .query("SELECT id, flag, amount, order_date, created_at, note FROM wire_orders ORDER BY id")
    {
        TextReply::Rows { columns, rows } => {
            assert_eq!(columns.len(), 6);
            assert_eq!(columns[0].name, "id");
            assert_eq!(columns[0].col_type, MYSQL_TYPE_LONGLONG);
            assert_eq!(columns[1].name, "flag");
            assert_eq!(columns[1].col_type, MYSQL_TYPE_TINY);
            assert_eq!(columns[2].name, "amount");
            assert_eq!(columns[2].col_type, MYSQL_TYPE_NEWDECIMAL);
            assert_eq!(columns[2].decimals, 2);
            assert_eq!(columns[3].name, "order_date");
            assert_eq!(columns[3].col_type, MYSQL_TYPE_DATE);
            assert_eq!(columns[4].name, "created_at");
            assert_eq!(columns[4].col_type, MYSQL_TYPE_DATETIME);
            assert_eq!(columns[5].name, "note");
            assert_eq!(columns[5].col_type, MYSQL_TYPE_BLOB);

            assert_eq!(
                rows,
                vec![
                    vec![
                        Some("1".to_owned()),
                        Some("1".to_owned()),
                        Some("19.99".to_owned()),
                        Some("2024-02-29".to_owned()),
                        Some("2026-12-17 08:05:01".to_owned()),
                        Some("first".to_owned()),
                    ],
                    vec![
                        Some("2".to_owned()),
                        Some("-7".to_owned()),
                        Some("123.45".to_owned()),
                        Some("2025-07-04".to_owned()),
                        Some("2026-12-17 13:45:09".to_owned()),
                        Some("second".to_owned()),
                    ],
                ]
            );
        }
        other => panic!("expected text Rows reply, got {other:?}"),
    }

    // 4. Binary COM_STMT_PREPARE + COM_STMT_EXECUTE INSERT with TINYINT, DECIMAL, DATE, DATETIME, TEXT & NULLs.
    match client.prepare("SELECT missing_col FROM wire_orders WHERE id = ?") {
        PrepareReply::Err {
            errno,
            sqlstate,
            message,
        } => {
            assert_eq!(errno, 1054);
            assert_eq!(sqlstate, "42S22");
            assert!(!message.is_empty());
        }
        other => panic!("expected prepare error for unknown column, got {other:?}"),
    }

    let ins_stmt = match client.prepare(
        "INSERT INTO wire_orders (flag, amount, order_date, created_at, note) VALUES (?, ?, ?, ?, ?)",
    ) {
        PrepareReply::Ok {
            stmt_id,
            num_cols: 0,
            num_params: 5,
            col_defs,
        } => {
            assert!(col_defs.is_empty());
            stmt_id
        }
        other => panic!("prepare INSERT unexpected reply: {other:?}"),
    };

    // Binary insert #1 -> last_insert_id == 3, with decimal half-away rounding 88.755 -> 88.76.
    match client.execute(
        ins_stmt,
        &[
            BindParam::Tiny(-42),
            BindParam::NewDecimal("88.755".to_owned()),
            BindParam::Date {
                year: 2026,
                month: 12,
                day: 17,
            },
            BindParam::DateTime {
                year: 2026,
                month: 12,
                day: 17,
                hour: 19,
                minute: 30,
                second: 45,
                micros: 0,
            },
            BindParam::VarString("binary-row".to_owned()),
        ],
        true,
    ) {
        BinReply::Ok {
            affected_rows: 1,
            last_insert_id: 3,
        } => {}
        other => panic!("binary INSERT #1 unexpected reply: {other:?}"),
    }

    // Binary insert #2 -> last_insert_id == 4, with NULL DATE/TEXT and microsecond DATETIME.
    match client.execute(
        ins_stmt,
        &[
            BindParam::Tiny(127),
            BindParam::NewDecimal("-0.50".to_owned()),
            BindParam::Null,
            BindParam::DateTime {
                year: 2026,
                month: 12,
                day: 17,
                hour: 20,
                minute: 15,
                second: 30,
                micros: 123_456,
            },
            BindParam::Null,
        ],
        true,
    ) {
        BinReply::Ok {
            affected_rows: 1,
            last_insert_id: 4,
        } => {}
        other => panic!("binary INSERT #2 unexpected reply: {other:?}"),
    }

    // Verify invalid binary DECIMAL overflow fails cleanly with ERR packet.
    match client.execute(
        ins_stmt,
        &[
            BindParam::Tiny(1),
            BindParam::NewDecimal("999999999.99".to_owned()),
            BindParam::Null,
            BindParam::DateTime {
                year: 2026,
                month: 12,
                day: 17,
                hour: 0,
                minute: 0,
                second: 0,
                micros: 0,
            },
            BindParam::Null,
        ],
        true,
    ) {
        BinReply::Err {
            errno,
            sqlstate,
            message,
        } => {
            assert_eq!(errno, 1264);
            assert_eq!(sqlstate, "22003");
            assert!(!message.is_empty());
        }
        other => panic!("expected binary ERR for DECIMAL overflow, got {other:?}"),
    }
    client.stmt_close(ins_stmt);

    // 5. Binary COM_STMT_PREPARE + COM_STMT_EXECUTE SELECT filtering by DECIMAL, DATETIME, TINYINT.
    let sel_stmt = match client.prepare(
        "SELECT id, flag, amount, order_date, created_at, note \
         FROM wire_orders \
         WHERE amount >= ? AND created_at >= ? AND flag >= ? \
         ORDER BY id",
    ) {
        PrepareReply::Ok {
            stmt_id,
            num_cols: 6,
            num_params: 3,
            col_defs,
        } => {
            assert_eq!(col_defs[0].col_type, MYSQL_TYPE_LONGLONG);
            assert_eq!(col_defs[1].col_type, MYSQL_TYPE_TINY);
            assert_eq!(col_defs[2].col_type, MYSQL_TYPE_NEWDECIMAL);
            assert_eq!(col_defs[2].decimals, 2);
            assert_eq!(col_defs[3].col_type, MYSQL_TYPE_DATE);
            assert_eq!(col_defs[4].col_type, MYSQL_TYPE_DATETIME);
            assert_eq!(col_defs[5].col_type, MYSQL_TYPE_BLOB);
            stmt_id
        }
        other => panic!("prepare SELECT unexpected reply: {other:?}"),
    };

    match client.execute(
        sel_stmt,
        &[
            BindParam::NewDecimal("-1.00".to_owned()),
            BindParam::DateTime {
                year: 2026,
                month: 12,
                day: 17,
                hour: 19,
                minute: 0,
                second: 0,
                micros: 0,
            },
            BindParam::Tiny(-50),
        ],
        true,
    ) {
        BinReply::Rows { columns, rows } => {
            assert_eq!(columns.len(), 6);
            assert_eq!(columns[2].col_type, MYSQL_TYPE_NEWDECIMAL);
            assert_eq!(columns[3].col_type, MYSQL_TYPE_DATE);
            assert_eq!(columns[4].col_type, MYSQL_TYPE_DATETIME);
            assert_eq!(
                rows,
                vec![
                    vec![
                        BinVal::BigInt(3),
                        BinVal::Tiny(-42),
                        BinVal::Decimal("88.76".to_owned()),
                        BinVal::Date("2026-12-17".to_owned()),
                        BinVal::DateTime("2026-12-17 19:30:45".to_owned()),
                        BinVal::Text("binary-row".to_owned()),
                    ],
                    vec![
                        BinVal::BigInt(4),
                        BinVal::Tiny(127),
                        BinVal::Decimal("-0.50".to_owned()),
                        BinVal::Null,
                        BinVal::DateTime("2026-12-17 20:15:30.123456".to_owned()),
                        BinVal::Null,
                    ],
                ]
            );
        }
        other => panic!("binary SELECT unexpected reply: {other:?}"),
    }
    client.stmt_close(sel_stmt);

    // 6. Binary DATE parameter lookup (first with send_types=true, then reusing cached type send_types=false).
    let date_stmt =
        match client.prepare("SELECT id, order_date FROM wire_orders WHERE order_date = ?") {
            PrepareReply::Ok {
                stmt_id,
                num_cols: 2,
                num_params: 1,
                ..
            } => stmt_id,
            other => panic!("prepare DATE SELECT unexpected reply: {other:?}"),
        };

    match client.execute(
        date_stmt,
        &[BindParam::Date {
            year: 2026,
            month: 12,
            day: 17,
        }],
        true,
    ) {
        BinReply::Rows { rows, .. } => {
            assert_eq!(
                rows,
                vec![vec![
                    BinVal::BigInt(3),
                    BinVal::Date("2026-12-17".to_owned()),
                ]]
            );
        }
        other => panic!("binary DATE SELECT #1 unexpected reply: {other:?}"),
    }

    match client.execute(
        date_stmt,
        &[BindParam::Date {
            year: 2024,
            month: 2,
            day: 29,
        }],
        false,
    ) {
        BinReply::Rows { rows, .. } => {
            assert_eq!(
                rows,
                vec![vec![
                    BinVal::BigInt(1),
                    BinVal::Date("2024-02-29".to_owned()),
                ]]
            );
        }
        other => panic!("binary DATE SELECT #2 (cached types) unexpected reply: {other:?}"),
    }

    client.stmt_close(date_stmt);

    // 7. MySQL 8.4 OK packet insertId vs sticky SELECT LAST_INSERT_ID():
    //    explicit positive AUTO_INCREMENT ID sets OK last_insert_id to that ID without changing
    //    LAST_INSERT_ID(), and UPDATE resets OK last_insert_id to 0 without changing LAST_INSERT_ID().
    match client.query(
        "INSERT INTO wire_orders (id, flag, amount, created_at) VALUES (50, 1, 1.00, '2026-12-17 00:00:00')",
    ) {
        TextReply::Ok {
            affected_rows: 1,
            last_insert_id: 50,
        } => {}
        other => panic!("explicit-ID INSERT unexpected reply: {other:?}"),
    }
    match client.query("SELECT LAST_INSERT_ID()") {
        TextReply::Rows { rows, .. } => {
            assert_eq!(rows, vec![vec![Some("4".to_owned())]]);
        }
        other => panic!("SELECT LAST_INSERT_ID() after explicit ID unexpected reply: {other:?}"),
    }
    match client.query("UPDATE wire_orders SET flag = 2 WHERE id = 50") {
        TextReply::Ok {
            affected_rows: 1,
            last_insert_id: 0,
        } => {}
        other => panic!("UPDATE OK unexpected reply: {other:?}"),
    }
    match client.query("SELECT LAST_INSERT_ID()") {
        TextReply::Rows { rows, .. } => {
            assert_eq!(rows, vec![vec![Some("4".to_owned())]]);
        }
        other => panic!("SELECT LAST_INSERT_ID() after UPDATE unexpected reply: {other:?}"),
    }

    client.quit();
    drop(server);
}

#[test]
fn block_a_pr4_review_regressions() {
    // 1. Mixed numeric joins (DOUBLE joined against indexed DECIMAL and INT) must never miss matches.
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE dbl_left (id INT PRIMARY KEY, v DOUBLE NOT NULL)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE dec_right (id INT PRIMARY KEY, price DECIMAL(10, 2) NOT NULL, INDEX idx_price (price))",
    );
    exec_ok(&mut s, "INSERT INTO dbl_left VALUES (1, 10.5), (2, 20.0)");
    exec_ok(
        &mut s,
        "INSERT INTO dec_right VALUES (10, 10.50), (20, 20.00), (30, 99.99)",
    );
    let sql_join =
        "SELECT l.id, r.id FROM dbl_left l JOIN dec_right r ON r.price = l.v ORDER BY l.id";
    let indexed_rows = query_rows(&mut s, sql_join);
    s.config_mut().force_full_scan = true;
    let oracle_rows = query_rows(&mut s, sql_join);
    s.config_mut().force_full_scan = false;
    assert_eq!(indexed_rows, oracle_rows);
    assert_eq!(
        indexed_rows,
        vec![
            vec![Value::Int(1), Value::Int(10)],
            vec![Value::Int(2), Value::Int(20)],
        ]
    );

    // 1b. Mixed temporal join (DATE joined to indexed DATETIME) keeps index probe & exact match.
    exec_ok(
        &mut s,
        "CREATE TABLE day_l (id INT PRIMARY KEY, d DATE NOT NULL)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE ts_r (id INT PRIMARY KEY, dt DATETIME NOT NULL, INDEX idx_dt (dt))",
    );
    exec_ok(&mut s, "INSERT INTO day_l VALUES (1, '2026-12-17')");
    exec_ok(
        &mut s,
        "INSERT INTO ts_r VALUES (10, '2026-12-17 00:00:00'), (11, '2026-12-17 01:00:00')",
    );
    let temp_sql = "SELECT l.id, r.id FROM day_l l JOIN ts_r r ON r.dt = l.d";
    let temp_plan = query_rows(&mut s, &format!("EXPLAIN {temp_sql}"));
    assert_eq!(
        temp_plan[1][5],
        Value::Text("idx_dt".to_owned()),
        "DATE -> indexed DATETIME join must keep index probe: {temp_plan:?}"
    );
    assert_eq!(
        query_rows(&mut s, temp_sql),
        vec![vec![Value::Int(1), Value::Int(10)]]
    );

    // 2. Prepared ABS / ROUND on numeric strings infer DOUBLE so binary encoding keeps fractions.
    let (_, cols) = s
        .prepare_statement("SELECT ABS('-1.25'), ROUND('1.25', 1)")
        .expect("prepare abs/round");
    assert_eq!(cols[0].col_type, rustsql::types::ColumnType::Double);
    assert_eq!(cols[1].col_type, rustsql::types::ColumnType::Double);
    let rows = query_rows(&mut s, "SELECT ABS('-1.25'), ROUND('1.25', 1)");
    assert_eq!(
        rows,
        vec![vec![
            // MySQL 8.4.9 gives a DOUBLE: `ABS('1.50')` is 1.5.
            Value::Float(1.25),
            // MySQL rounds a string as a DOUBLE, half to even: 1.2.
            Value::Float(1.2),
        ]]
    );
    let bin = rustsql::binary_proto::encode_binary_row(&cols, &rows[0]);
    // Binary row: 0x00 header + 1-byte NULL bitmap + two IEEE-754 LE f64 values.
    assert_eq!(bin.len(), 2 + 8 + 8);
    assert_eq!(f64::from_le_bytes(bin[2..10].try_into().unwrap()), 1.25);
    assert_eq!(f64::from_le_bytes(bin[10..18].try_into().unwrap()), 1.2);

    // 3. Logical export/import preserves zero-valued AUTO_INCREMENT IDs without rewriting them.
    let dump_dir = TempDirGuard::new("zero_ai_dump");
    let restore_dir = TempDirGuard::new("zero_ai_restore");
    let dump_sql = {
        let mut src = Session::open(dump_dir.path()).expect("open src");
        exec_ok(
            &mut src,
            "CREATE TABLE zt (id INT PRIMARY KEY AUTO_INCREMENT, tag VARCHAR(16) NOT NULL)",
        );
        exec_ok(&mut src, "INSERT INTO zt (tag) VALUES ('a'), ('b')");
        exec_ok(&mut src, "UPDATE zt SET id = 0 WHERE id = 1");
        src.flush().expect("flush src");
        src.with_catalog_mut(export_logical_sql)
            .expect("export logical sql")
    };
    let mut dst = Session::open(restore_dir.path()).expect("open dst");
    assert!(!dst.config().no_auto_value_on_zero);
    import_logical_sql(&mut dst, &dump_sql).expect("import logical sql");
    assert!(
        !dst.config().no_auto_value_on_zero,
        "import must restore caller's sql_mode"
    );
    assert_eq!(
        query_rows(&mut dst, "SELECT id, tag FROM zt ORDER BY id"),
        vec![
            vec![Value::Int(0), Value::Text("a".to_owned())],
            vec![Value::Int(2), Value::Text("b".to_owned())],
        ]
    );

    // 4. SharedCatalog: (a) insert-only account cannot run ON DUPLICATE KEY UPDATE (1142),
    //    (b) rejected insert at i32::MAX does NOT exhaust AUTO_INCREMENT,
    //    (c) rolled-back auto-generated ID is reflected in SHOW CREATE TABLE AUTO_INCREMENT=N.
    let sc_dir = TempDirGuard::new("shared_review_regs");
    let shared = SharedCatalog::open(sc_dir.path()).expect("open shared");
    let acct = rustsql::auth::AccountStore::new_in_memory("root", "rootpw").expect("accounts");
    let root_cfg = SessionConfig {
        database: Some("appdb".to_owned()),
        current_user: Some("root".to_owned()),
        ..Default::default()
    };
    let mut root =
        Session::with_shared_catalog(root_cfg, shared.clone()).with_account_store(acct.clone());
    exec_ok(
        &mut root,
        "CREATE TABLE items (id INT PRIMARY KEY AUTO_INCREMENT, sku VARCHAR(16) NOT NULL UNIQUE)",
    );
    exec_ok(&mut root, "INSERT INTO items (sku) VALUES ('s1')");
    exec_ok(
        &mut root,
        "CREATE USER 'inserter'@'127.0.0.1' IDENTIFIED BY 'pw'",
    );
    exec_ok(
        &mut root,
        "GRANT INSERT ON appdb.items TO 'inserter'@'127.0.0.1'",
    );

    // (a) Insert-only user blocked from ON DUPLICATE KEY UPDATE with 1142.
    let ins_cfg = SessionConfig {
        database: Some("appdb".to_owned()),
        current_user: Some("inserter".to_owned()),
        ..Default::default()
    };
    let mut inserter = Session::with_shared_catalog(ins_cfg, shared).with_account_store(acct);
    let priv_err = inserter
        .execute_one(
            "INSERT INTO items (id, sku) VALUES (1, 's1') ON DUPLICATE KEY UPDATE sku = 'pwned'",
        )
        .expect_err("insert-only user must not execute upsert");
    assert_eq!(priv_err.errno, 1142);

    // (b) Rejected insert with explicit i32::MAX must NOT poison AUTO_INCREMENT.
    let dup_err = root
        .execute_one("INSERT INTO items (id, sku) VALUES (2147483647, 's1')")
        .expect_err("duplicate sku must fail");
    assert_eq!(dup_err.errno, 1062);
    exec_ok(&mut root, "INSERT INTO items (sku) VALUES ('s2')");
    assert_eq!(
        query_scalar(&mut root, "SELECT MAX(id) FROM items"),
        Value::Int(2)
    );

    // (c) Rolled-back auto-generated ID advances SharedCatalog allocator -> SHOW CREATE TABLE matches.
    exec_ok(&mut root, "BEGIN");
    exec_ok(&mut root, "INSERT INTO items (sku) VALUES ('rolled_back')");
    assert_eq!(root.last_insert_id(), 3);
    exec_ok(&mut root, "ROLLBACK");
    let show = query_rows(&mut root, "SHOW CREATE TABLE items");
    let ddl = match &show[0][1] {
        Value::Text(t) => t.as_str(),
        other => panic!("expected text DDL, got {other:?}"),
    };
    assert!(
        ddl.contains("AUTO_INCREMENT=4"),
        "SHOW CREATE TABLE must reflect SharedCatalog high-water mark AUTO_INCREMENT=4, got:\n{ddl}"
    );
}

#[test]
fn block_a_pr4_concurrent_retry_auto_inc_regressions() {
    // 1. Upsert batch where row 0 updates an existing row's PK to row 1's generated ID:
    //    row 1 must update the row the batch just wrote instead of retrying to a fresh ID.
    let sc1 = SharedCatalog::new();
    let mut s1 = Session::with_shared_catalog(SessionConfig::default(), sc1);
    exec_ok(
        &mut s1,
        "CREATE TABLE u_self (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE, v VARCHAR(16))",
    );
    exec_ok(&mut s1, "INSERT INTO u_self (u, v) VALUES (100, 'orig')");
    exec_ok(&mut s1, "UPDATE u_self SET id = 10 WHERE id = 1");
    // SharedCatalog next_auto_inc is now 11; row 0 gets generated id=11 (hits u=100, updates id->12),
    // row 1 gets generated id=12 (hits row 0's newly written id=12 in tx.write_buf -> must update!).
    exec_ok(
        &mut s1,
        "INSERT INTO u_self (id, u, v) VALUES (NULL, 100, 'r0'), (NULL, 200, 'r1') \
         ON DUPLICATE KEY UPDATE id = 12, v = VALUES(v)",
    );
    assert_eq!(
        query_rows(&mut s1, "SELECT id, u, v FROM u_self ORDER BY id"),
        vec![vec![
            Value::Int(12),
            Value::Int(100),
            Value::Text("r1".to_owned())
        ]],
        "row 1 must update the row written by row 0 at id=12 instead of inserting an extra row"
    );

    // 2. Concurrent upsert retry must NOT steal an explicit ID supplied by a later batch row.
    let sc2 = SharedCatalog::new();
    let mut tx1 = Session::with_shared_catalog(SessionConfig::default(), sc2.clone());
    exec_ok(
        &mut tx1,
        "CREATE TABLE u_steal (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE, v VARCHAR(16))",
    );
    exec_ok(&mut tx1, "INSERT INTO u_steal (u, v) VALUES (100, 'seed')");
    // Hold PrimaryRow(1) lock in tx1 so tx2 stages (1, NULL->2, 3) then blocks on PrimaryRow(1)
    // BEFORE locking PrimaryRow(2).
    exec_ok(&mut tx1, "BEGIN");
    exec_ok(&mut tx1, "UPDATE u_steal SET v = 'held' WHERE id = 1");

    let sc2_t = sc2.clone();
    let t2 = thread::spawn(move || {
        let mut tx2 = Session::with_shared_catalog(
            SessionConfig {
                lock_wait_timeout_ms: 5_000,
                ..SessionConfig::default()
            },
            sc2_t,
        );
        exec_ok(
            &mut tx2,
            "INSERT INTO u_steal (id, u, v) \
             VALUES (1, 101, 'upd1'), (NULL, 200, 'auto'), (3, 300, 'explicit') \
             ON DUPLICATE KEY UPDATE v = VALUES(v)",
        );
    });

    // Wait until tx2 has staged auto_inc=2 and is blocked waiting on PrimaryRow(1).
    let table_id2 = sc2.lock().get_table_id("u_steal").expect("u_steal id");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while sc2.current_auto_inc(table_id2) < 3 && std::time::Instant::now() < deadline {
        thread::sleep(std::time::Duration::from_millis(5));
    }
    thread::sleep(std::time::Duration::from_millis(20));

    // tx1 claims explicit id=2 and commits, unblocking tx2.
    exec_ok(
        &mut tx1,
        "INSERT INTO u_steal (id, u, v) VALUES (2, 250, 'tx1_claimed_2')",
    );
    exec_ok(&mut tx1, "COMMIT");
    t2.join().expect("tx2 thread must finish without panic");

    assert_eq!(
        query_rows(&mut tx1, "SELECT id, u, v FROM u_steal ORDER BY id"),
        vec![
            vec![
                Value::Int(1),
                Value::Int(100),
                Value::Text("upd1".to_owned())
            ],
            vec![
                Value::Int(2),
                Value::Int(250),
                Value::Text("tx1_claimed_2".to_owned())
            ],
            vec![
                Value::Int(3),
                Value::Int(300),
                Value::Text("explicit".to_owned())
            ],
            vec![
                Value::Int(4),
                Value::Int(200),
                Value::Text("auto".to_owned())
            ],
        ],
        "retrying row 1 must skip later batch row's explicit id=3 and not overwrite it"
    );

    // 3. Regular insert retry must NOT jump floor past an explicit i32::MAX in the same batch.
    let sc3 = SharedCatalog::new();
    let mut tx1_b = Session::with_shared_catalog(SessionConfig::default(), sc3.clone());
    exec_ok(
        &mut tx1_b,
        "CREATE TABLE u_max (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE, v VARCHAR(16))",
    );
    exec_ok(&mut tx1_b, "INSERT INTO u_max (u, v) VALUES (100, 'seed')");
    exec_ok(&mut tx1_b, "BEGIN");
    exec_ok(&mut tx1_b, "UPDATE u_max SET v = 'held' WHERE id = 1");

    let sc3_t = sc3.clone();
    let t3 = thread::spawn(move || {
        let mut tx2 = Session::with_shared_catalog(
            SessionConfig {
                lock_wait_timeout_ms: 5_000,
                ..SessionConfig::default()
            },
            sc3_t,
        );
        tx2.execute_one(
            "INSERT INTO u_max (id, u, v) \
             VALUES (1, 101, 'r0'), (NULL, 200, 'auto'), (2147483647, 250, 'max_dup')",
        )
    });

    let table_id3 = sc3.lock().get_table_id("u_max").expect("u_max id");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while sc3.current_auto_inc(table_id3) < 3 && std::time::Instant::now() < deadline {
        thread::sleep(std::time::Duration::from_millis(5));
    }
    thread::sleep(std::time::Duration::from_millis(20));

    // tx1 deletes id=1 (so row 0 passes PK check), inserts id=2 with u=250 (colliding with
    // row 1's generated id=2 AND row 2's UNIQUE u=250), and commits.
    exec_ok(&mut tx1_b, "DELETE FROM u_max WHERE id = 1");
    exec_ok(
        &mut tx1_b,
        "INSERT INTO u_max (id, u, v) VALUES (2, 250, 'tx1_claimed_2')",
    );
    exec_ok(&mut tx1_b, "COMMIT");

    let err = t3
        .join()
        .expect("tx2 thread must finish")
        .expect_err("duplicate UNIQUE u=250 must fail with 1062, not 1264");
    assert_eq!(err.errno, 1062);

    // Subsequent auto-generated insert must still get a low ID (not exhausted past i32::MAX).
    exec_ok(&mut tx1_b, "INSERT INTO u_max (u, v) VALUES (300, 'after')");
    let rows = query_rows(&mut tx1_b, "SELECT id, u, v FROM u_max ORDER BY id");
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0],
        vec![
            Value::Int(2),
            Value::Int(250),
            Value::Text("tx1_claimed_2".to_owned())
        ]
    );
    assert!(
        rows[1][0].as_i64().unwrap() < 10,
        "auto_inc must remain low after failed retry batch, got {:?}",
        rows[1][0]
    );
}
