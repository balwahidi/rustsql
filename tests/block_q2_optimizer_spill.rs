#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rustsql::auth::AccountStore;
use rustsql::catalog::encode_storage_table_key;
use rustsql::{
    Catalog, ObservabilityRegistry, PitrRestoreOptions, QueryOutput, Session, SessionConfig,
    SharedCatalog, Value, backup_data_dir, backup_data_dir_with_wal_archive, restore_backup,
    restore_backup_pitr,
};

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_q2_{tag}_{}_{seq}",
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

fn exec_ok(s: &mut Session, sql: &str) {
    match s.execute_one(sql) {
        Ok(QueryOutput::Exec { .. }) => {}
        other => panic!("expected Exec OK for `{sql}`, got {other:?}"),
    }
}

fn query_rows(s: &mut Session, sql: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    match s.execute_one(sql) {
        Ok(QueryOutput::Rows { columns, rows }) => {
            (columns.into_iter().map(|c| c.name).collect(), rows)
        }
        other => panic!("expected Rows for `{sql}`, got {other:?}"),
    }
}

fn query_rows_params(s: &mut Session, sql: &str, params: &[Value]) -> Vec<Vec<Value>> {
    match s.execute_with_params(sql, params) {
        Ok(QueryOutput::Rows { rows, .. }) => rows,
        other => panic!("expected Rows for `{sql}` params={params:?}, got {other:?}"),
    }
}

fn status_u64(s: &mut Session, name: &str) -> u64 {
    let (_, rows) = query_rows(s, &format!("SHOW SESSION STATUS LIKE '{name}'"));
    assert_eq!(
        rows.len(),
        1,
        "expected 1 status row for {name}, got {rows:?}"
    );
    match &rows[0][1] {
        Value::Text(t) => t.parse::<u64>().expect("numeric status value"),
        Value::BigInt(n) => *n as u64,
        other => panic!("unexpected status value for {name}: {other:?}"),
    }
}

fn val_to_string(v: &Value) -> String {
    match v {
        Value::Text(s) => s.clone(),
        Value::Json(s) => s.to_string(),
        Value::BigInt(n) => n.to_string(),
        Value::UInt(n) => n.to_string(),
        Value::Int(n) => n.to_string(),
        Value::Null => "NULL".to_owned(),
        other => format!("{other:?}"),
    }
}

fn count_rustsql_spill_dirs() -> usize {
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(&format!("rustsql_spill_{}_", std::process::id()))
        })
        .count()
}

fn run_on_all_backends(tag: &str, mut f: impl FnMut(&mut Session, &str)) {
    let mut s_mem = Session::new();
    f(&mut s_mem, "owned_in_memory");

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

    let dir_shared_pers = TempDirGuard::new(&format!("{tag}_shared_pers"));
    {
        let sc = SharedCatalog::open(dir_shared_pers.path()).expect("open shared persistent");
        let mut s_sp = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        f(&mut s_sp, "shared_persistent");
        sc.lock()
            .verify_integrity()
            .expect("shared persistent integrity");
    }

    {
        let sc = SharedCatalog::new();
        let mut s_sm = Session::with_shared_catalog(SessionConfig::default(), sc);
        f(&mut s_sm, "shared_in_memory");
    }
}

#[test]
fn analyze_table_accuracy_metadata_invalidation_and_privs() {
    run_on_all_backends("analyze_core", |s, backend| {
        exec_ok(
            s,
            "CREATE TABLE t (id INT PRIMARY KEY, grp INT, opt VARCHAR(32), val INT, KEY idx_grp_opt (grp, opt))",
        );
        let mut inserts = Vec::new();
        for i in 1..=120 {
            let grp = i % 4;
            let opt = if i % 6 == 0 {
                "NULL".to_owned()
            } else {
                format!("'k{}'", i % 10)
            };
            inserts.push(format!("({i}, {grp}, {opt}, {})", i * 10));
        }
        exec_ok(s, &format!("INSERT INTO t VALUES {}", inserts.join(",")));

        let (cols, rows) = query_rows(s, "ANALYZE TABLE t, no_such_tbl");
        assert_eq!(
            cols,
            vec!["Table", "Op", "Msg_type", "Msg_text"],
            "{backend}"
        );
        assert_eq!(rows.len(), 2, "{backend}");
        assert_eq!(val_to_string(&rows[0][1]), "analyze");
        assert_eq!(val_to_string(&rows[0][2]), "status");
        assert_eq!(val_to_string(&rows[0][3]), "OK");
        assert_eq!(val_to_string(&rows[1][2]), "Error");
        assert!(
            val_to_string(&rows[1][3]).contains("doesn't exist"),
            "unexpected missing msg: {:?}",
            rows[1]
        );

        // INFORMATION_SCHEMA.TABLES & SHOW TABLE STATUS report analyzed row_count.
        let (_, is_tbl) = query_rows(
            s,
            "SELECT TABLE_ROWS FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 't'",
        );
        assert_eq!(is_tbl, vec![vec![Value::BigInt(120)]], "{backend}");

        let (_, status_rows) = query_rows(s, "SHOW TABLE STATUS LIKE 't'");
        assert_eq!(status_rows.len(), 1, "{backend}");
        assert_eq!(status_rows[0][4], Value::BigInt(120), "{backend}");

        // INFORMATION_SCHEMA.STATISTICS & SHOW INDEXES report real prefix_ndv.
        let (_, idx_rows) = query_rows(
            s,
            "SELECT INDEX_NAME, SEQ_IN_INDEX, CARDINALITY FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_NAME = 't' ORDER BY INDEX_NAME, SEQ_IN_INDEX",
        );
        assert_eq!(idx_rows.len(), 3, "{backend}: {idx_rows:?}");
        assert_eq!(val_to_string(&idx_rows[0][0]), "PRIMARY");
        assert_eq!(idx_rows[0][2], Value::BigInt(120), "{backend}");
        assert_eq!(val_to_string(&idx_rows[1][0]), "idx_grp_opt");
        assert_eq!(idx_rows[1][1], Value::BigInt(1));
        assert_eq!(idx_rows[1][2], Value::BigInt(4), "{backend}");
        assert_eq!(idx_rows[2][1], Value::BigInt(2));
        // 4 grp values x 10 opt values = 20 non-all-null (grp, opt) combinations (i%4 and i%10 have gcd=2)
        // plus rows where opt is NULL still have non-null grp -> exact distinct tuples is checked > 4 and <= 120.
        let p2_card = match &idx_rows[2][2] {
            Value::BigInt(n) => *n,
            other => panic!("unexpected cardinality: {other:?}"),
        };
        assert!(
            p2_card > 4 && p2_card <= 24,
            "unexpected p2_card={p2_card} on {backend}"
        );

        let (_, show_idx) = query_rows(s, "SHOW INDEXES FROM t");
        let grp_row = show_idx
            .iter()
            .find(|r| val_to_string(&r[2]) == "idx_grp_opt" && r[3] == Value::BigInt(1))
            .expect("idx_grp_opt col 1");
        assert_eq!(grp_row[6], Value::BigInt(4), "{backend}");

        // Verify TableStats invalidates on DDL: TRUNCATE, ALTER, CREATE/DROP INDEX, RENAME, DROP.
        exec_ok(s, "TRUNCATE TABLE t");
        let (_, after_trunc) = query_rows(
            s,
            "SELECT TABLE_ROWS FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 't'",
        );
        assert_eq!(after_trunc, vec![vec![Value::BigInt(0)]], "{backend}");

        exec_ok(s, "INSERT INTO t VALUES (1, 0, 'a', 1), (2, 1, 'b', 2)");
        query_rows(s, "ANALYZE LOCAL TABLE t");
        assert_eq!(
            query_rows(
                s,
                "SELECT TABLE_ROWS FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 't'"
            )
            .1,
            vec![vec![Value::BigInt(2)]]
        );
        exec_ok(s, "INSERT INTO t VALUES (3, 2, 'c', 3)");
        // Un-invalidated stats still say 2; DDL invalidates back to live count 3.
        exec_ok(s, "CREATE INDEX idx_val ON t (val)");
        assert_eq!(
            query_rows(
                s,
                "SELECT TABLE_ROWS FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 't'"
            )
            .1,
            vec![vec![Value::BigInt(3)]],
            "{backend}: CREATE INDEX must invalidate stale stats"
        );
        query_rows(s, "ANALYZE NO_WRITE_TO_BINLOG TABLE t");
        exec_ok(s, "INSERT INTO t VALUES (4, 3, 'd', 4)");
        exec_ok(s, "DROP INDEX idx_val ON t");
        assert_eq!(
            query_rows(
                s,
                "SELECT TABLE_ROWS FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 't'"
            )
            .1,
            vec![vec![Value::BigInt(4)]],
            "{backend}: DROP INDEX must invalidate stale stats"
        );
        query_rows(s, "ANALYZE TABLE t");
        exec_ok(s, "INSERT INTO t VALUES (5, 0, 'e', 5)");
        exec_ok(s, "ALTER TABLE t ADD COLUMN extra INT");
        assert_eq!(
            query_rows(
                s,
                "SELECT TABLE_ROWS FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 't'"
            )
            .1,
            vec![vec![Value::BigInt(5)]],
            "{backend}: ALTER TABLE must invalidate stale stats"
        );
        query_rows(s, "ANALYZE TABLE t");
        exec_ok(s, "RENAME TABLE t TO t_renamed");
        exec_ok(s, "INSERT INTO t_renamed VALUES (6, 1, 'f', 6, 0)");
        assert_eq!(
            query_rows(
                s,
                "SELECT TABLE_ROWS FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME = 't_renamed'"
            )
            .1,
            vec![vec![Value::BigInt(6)]],
            "{backend}: RENAME TABLE must invalidate stale stats"
        );
        exec_ok(s, "DROP TABLE t_renamed");
    });

    // Privilege checks + virtual schema rejection.
    let sc = SharedCatalog::new();
    let accounts = AccountStore::new_in_memory("root", "rootpw").expect("create auth store");
    let cfg_admin = SessionConfig {
        current_user: Some("root".to_owned()),
        current_host: "localhost".to_owned(),
        ..SessionConfig::default()
    };
    let mut admin =
        Session::with_shared_catalog(cfg_admin, sc.clone()).with_account_store(accounts.clone());
    exec_ok(&mut admin, "CREATE DATABASE app");
    exec_ok(
        &mut admin,
        "CREATE TABLE app.items (id INT PRIMARY KEY, v INT)",
    );
    exec_ok(&mut admin, "INSERT INTO app.items VALUES (1, 10), (2, 20)");
    let err_is = admin
        .execute_one("ANALYZE TABLE information_schema.TABLES")
        .expect_err("must reject information_schema");
    assert_eq!(err_is.errno, 1044);
    let err_ps = admin
        .execute_one("ANALYZE TABLE performance_schema.global_status")
        .expect_err("must reject performance_schema");
    assert_eq!(err_ps.errno, 1044);

    exec_ok(
        &mut admin,
        "CREATE USER 'reader'@'127.0.0.1' IDENTIFIED BY 'pass123'",
    );
    exec_ok(
        &mut admin,
        "CREATE USER 'writer'@'127.0.0.1' IDENTIFIED BY 'pass123'",
    );
    exec_ok(
        &mut admin,
        "GRANT SELECT ON app.items TO 'reader'@'127.0.0.1'",
    );
    exec_ok(
        &mut admin,
        "GRANT SELECT, INSERT ON app.items TO 'writer'@'127.0.0.1'",
    );

    let mut cfg_reader = SessionConfig {
        database: Some("app".to_owned()),
        current_user: Some("reader".to_owned()),
        current_host: "127.0.0.1".to_owned(),
        ..SessionConfig::default()
    };
    let mut s_reader = Session::with_shared_catalog(cfg_reader.clone(), sc.clone())
        .with_account_store(accounts.clone());
    let denied = s_reader
        .execute_one("ANALYZE TABLE items")
        .expect_err("SELECT-only must be denied");
    assert_eq!(denied.errno, 1142);

    cfg_reader.current_user = Some("writer".to_owned());
    let mut s_writer = Session::with_shared_catalog(cfg_reader, sc).with_account_store(accounts);
    let (_, res) = query_rows(&mut s_writer, "ANALYZE TABLE items");
    assert_eq!(val_to_string(&res[0][3]), "OK");
}

#[test]
fn analyze_table_persists_catalog_v9_across_reopen_backup_and_pitr() {
    let db_dir = TempDirGuard::new("v9_src");
    let backup_dir = TempDirGuard::new("v9_bkp");
    let archive_dir = TempDirGuard::new("v9_arch");
    let restore_dir = TempDirGuard::new("v9_rest");
    let pitr_dir = TempDirGuard::new("v9_pitr");
    fs::remove_dir_all(backup_dir.path()).unwrap();
    fs::remove_dir_all(restore_dir.path()).unwrap();
    fs::remove_dir_all(pitr_dir.path()).unwrap();

    let table_key = encode_storage_table_key("rustsql", "metrics", "rustsql");
    {
        let mut s = Session::open(db_dir.path()).expect("open db");
        exec_ok(
            &mut s,
            "CREATE TABLE metrics (id INT PRIMARY KEY, bucket INT, note VARCHAR(128), KEY idx_bucket (bucket))",
        );
        let rows_sql: Vec<String> = (1..=100)
            .map(|i| {
                let note = if i % 10 == 0 {
                    "NULL".to_owned()
                } else {
                    format!("'{}'", "x".repeat(90))
                };
                format!("({i}, {}, {note})", i % 5)
            })
            .collect();
        for chunk in rows_sql.chunks(20) {
            exec_ok(
                &mut s,
                &format!("INSERT INTO metrics VALUES {}", chunk.join(",")),
            );
        }
        query_rows(&mut s, "ANALYZE TABLE metrics");
        s.flush().expect("flush");
    }

    // Reopen and verify stats survived intact (including truncation <= 64 bytes).
    {
        let mut cat = Catalog::open(db_dir.path()).expect("reopen");
        cat.verify_integrity().expect("integrity");
        let ts = cat.table_stats(&table_key).expect("persisted stats");
        assert_eq!(ts.row_count, 100);
        assert_eq!(ts.sample_rows, 100);
        assert_eq!(ts.columns[1].ndv, 5);
        assert_eq!(ts.columns[2].null_count, 10);
        if let Some(Value::Text(s)) = &ts.columns[2].max_val {
            assert!(s.len() <= 64, "stats text must be truncated <= 64 bytes");
        }
        assert_eq!(ts.index_prefix_ndv("PRIMARY", 1), Some(100));
        assert_eq!(ts.index_prefix_ndv("idx_bucket", 1), Some(5));
    }

    // Backup & plain restore round-trip.
    backup_data_dir(db_dir.path(), backup_dir.path()).expect("backup");
    restore_backup(backup_dir.path(), restore_dir.path()).expect("restore");
    {
        let cat = Catalog::open(restore_dir.path()).expect("open restored");
        let ts = cat.table_stats(&table_key).expect("restored stats");
        assert_eq!(ts.row_count, 100);
        assert_eq!(ts.columns[1].ndv, 5);
    }

    // Backup with WAL archive & PITR restore round-trip.
    let backup2_dir = TempDirGuard::new("v9_bkp2");
    fs::remove_dir_all(backup2_dir.path()).unwrap();
    backup_data_dir_with_wal_archive(db_dir.path(), backup2_dir.path(), Some(archive_dir.path()))
        .expect("backup with archive");
    restore_backup_pitr(
        backup2_dir.path(),
        archive_dir.path(),
        pitr_dir.path(),
        &PitrRestoreOptions::latest(),
    )
    .expect("pitr restore");
    let cat = Catalog::open(pitr_dir.path()).expect("open pitr restored");
    let ts = cat.table_stats(&table_key).expect("pitr stats");
    assert_eq!(ts.row_count, 100);
    assert_eq!(ts.index_prefix_ndv("idx_bucket", 1), Some(5));
}

#[test]
fn cbo_index_vs_full_scan_and_selective_index_choice() {
    run_on_all_backends("cbo_access", |s, backend| {
        exec_ok(
            s,
            "CREATE TABLE orders (id INT PRIMARY KEY, status INT, region INT, payload VARCHAR(32), KEY idx_status (status), KEY idx_region (region))",
        );
        let values: Vec<String> = (1..=200)
            .map(|i| {
                // status has 2 values (50% each -> >35%, non-covering should pick ALL).
                // region has 100 values (1% each -> selective secondary ref).
                format!("({i}, {}, {}, 'p{i}')", i % 2, i % 100)
            })
            .collect();
        exec_ok(
            s,
            &format!("INSERT INTO orders VALUES {}", values.join(",")),
        );
        query_rows(s, "ANALYZE TABLE orders");

        let (_, low_card) = query_rows(s, "EXPLAIN SELECT payload FROM orders WHERE status = 1");
        assert_eq!(
            val_to_string(&low_card[0][3]),
            "ALL",
            "{backend}: low-cardinality non-covering index should lose to FullScan, got {low_card:?}"
        );

        let (_, high_card) = query_rows(s, "EXPLAIN SELECT payload FROM orders WHERE region = 7");
        assert_eq!(val_to_string(&high_card[0][3]), "ref", "{backend}");
        assert_eq!(val_to_string(&high_card[0][5]), "idx_region", "{backend}");

        // Competing indexes: must prefer idx_region (NDV=100) over idx_status (NDV=2).
        let (_, both) = query_rows(
            s,
            "EXPLAIN SELECT payload FROM orders WHERE status = 1 AND region = 7",
        );
        assert_eq!(
            val_to_string(&both[0][5]),
            "idx_region",
            "{backend}: expected more selective idx_region, got {both:?}"
        );
    });
}

#[test]
fn cbo_multi_table_inner_join_reordering_and_barriers() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE huge (id INT PRIMARY KEY, k INT, pad INT)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE mid (id INT PRIMARY KEY, k INT, m INT)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE tiny (id INT PRIMARY KEY, k INT, flag INT)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE micro (id INT PRIMARY KEY, m INT, tag VARCHAR(8))",
    );

    exec_ok(
        &mut s,
        &format!(
            "INSERT INTO huge VALUES {}",
            (1..=120)
                .map(|i| format!("({i}, {}, {i})", i % 20))
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
    exec_ok(
        &mut s,
        &format!(
            "INSERT INTO mid VALUES {}",
            (1..=40)
                .map(|i| format!("({i}, {}, {})", i % 20, i % 5))
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
    exec_ok(
        &mut s,
        "INSERT INTO tiny VALUES (1, 3, 1), (2, 7, 1), (3, 11, 0), (4, 15, 0), (5, 19, 0)",
    );
    exec_ok(&mut s, "INSERT INTO micro VALUES (1, 1, 'a'), (2, 2, 'b')");
    query_rows(&mut s, "ANALYZE TABLE huge, mid, tiny, micro");

    let sql3 = "SELECT huge.id, mid.id, tiny.id FROM huge JOIN mid ON huge.k = mid.k JOIN tiny ON mid.k = tiny.k WHERE tiny.flag = 1 ORDER BY huge.id, mid.id, tiny.id";
    let (_, exp3) = query_rows(&mut s, &format!("EXPLAIN {sql3}"));
    assert_eq!(
        val_to_string(&exp3[0][2]),
        "tiny",
        "3-table should drive from tiny: {exp3:?}"
    );
    assert!(
        val_to_string(&exp3[0][9]).contains("Join reorder"),
        "{exp3:?}"
    );

    let (_, tree3) = query_rows(&mut s, &format!("EXPLAIN FORMAT=TREE {sql3}"));
    assert!(
        val_to_string(&tree3[0][0]).contains("Inner join (reordered)"),
        "{tree3:?}"
    );

    let (_, json3) = query_rows(&mut s, &format!("EXPLAIN FORMAT=JSON {sql3}"));
    assert!(val_to_string(&json3[0][0]).contains("tiny"), "{json3:?}");

    // Differential oracle against force_full_scan = true (disables reordering).
    let (_, got3) = query_rows(&mut s, sql3);
    let mut cfg_off = SessionConfig {
        force_full_scan: true,
        ..SessionConfig::default()
    };
    let mut s_oracle = Session::with_config(cfg_off.clone());
    for ddl in [
        "CREATE TABLE huge (id INT PRIMARY KEY, k INT, pad INT)",
        "CREATE TABLE mid (id INT PRIMARY KEY, k INT, m INT)",
        "CREATE TABLE tiny (id INT PRIMARY KEY, k INT, flag INT)",
        "CREATE TABLE micro (id INT PRIMARY KEY, m INT, tag VARCHAR(8))",
    ] {
        exec_ok(&mut s_oracle, ddl);
    }
    exec_ok(
        &mut s_oracle,
        &format!(
            "INSERT INTO huge VALUES {}",
            (1..=120)
                .map(|i| format!("({i}, {}, {i})", i % 20))
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
    exec_ok(
        &mut s_oracle,
        &format!(
            "INSERT INTO mid VALUES {}",
            (1..=40)
                .map(|i| format!("({i}, {}, {})", i % 20, i % 5))
                .collect::<Vec<_>>()
                .join(",")
        ),
    );
    exec_ok(
        &mut s_oracle,
        "INSERT INTO tiny VALUES (1, 3, 1), (2, 7, 1), (3, 11, 0), (4, 15, 0), (5, 19, 0)",
    );
    exec_ok(
        &mut s_oracle,
        "INSERT INTO micro VALUES (1, 1, 'a'), (2, 2, 'b')",
    );
    let (_, expected3) = query_rows(&mut s_oracle, sql3);
    assert_eq!(got3, expected3, "3-table reordered result mismatch");

    // 4-table INNER join + post-join subquery conjunct (verifies subquery WHERE is NOT skipped!).
    let sql4 = "SELECT huge.id, mid.id, tiny.id, micro.tag FROM huge JOIN mid ON huge.k = mid.k JOIN tiny ON mid.k = tiny.k JOIN micro ON mid.m = micro.m WHERE tiny.flag = 1 AND micro.id IN (SELECT id FROM micro WHERE tag = 'a') ORDER BY huge.id, mid.id, tiny.id";
    let (_, exp4) = query_rows(&mut s, &format!("EXPLAIN {sql4}"));
    assert!(
        val_to_string(&exp4[0][9]).contains("Join reorder"),
        "{exp4:?}"
    );
    let (_, got4) = query_rows(&mut s, sql4);
    let (_, expected4) = query_rows(&mut s_oracle, sql4);
    assert_eq!(
        got4, expected4,
        "4-table + subquery reordered result mismatch"
    );

    // Safety barriers: LEFT, RIGHT, LATERAL, and @var := must NOT reorder.
    let (_, exp_left) = query_rows(
        &mut s,
        "EXPLAIN SELECT huge.id FROM huge LEFT JOIN tiny ON huge.k = tiny.k",
    );
    assert_eq!(val_to_string(&exp_left[0][2]), "huge");
    assert!(!val_to_string(&exp_left[0][9]).contains("Join reorder"));

    let (_, exp_right) = query_rows(
        &mut s,
        "EXPLAIN SELECT huge.id FROM huge RIGHT JOIN tiny ON huge.k = tiny.k",
    );
    assert_eq!(val_to_string(&exp_right[0][2]), "huge");
    assert!(!val_to_string(&exp_right[0][9]).contains("Join reorder"));

    let (_, exp_lat) = query_rows(
        &mut s,
        "EXPLAIN SELECT huge.id, l.k FROM huge JOIN LATERAL (SELECT tiny.k FROM tiny WHERE tiny.k = huge.k) AS l ON TRUE",
    );
    assert_eq!(val_to_string(&exp_lat[0][2]), "huge");
    assert!(!val_to_string(&exp_lat[0][9]).contains("Join reorder"));

    let (_, exp_var) = query_rows(
        &mut s,
        "EXPLAIN SELECT huge.id FROM huge JOIN tiny ON huge.k = tiny.k WHERE (@seen := huge.id) > 0",
    );
    assert_eq!(val_to_string(&exp_var[0][2]), "huge");
    assert!(!val_to_string(&exp_var[0][9]).contains("Join reorder"));

    cfg_off.force_full_scan = false;
    let _ = cfg_off;
}

#[test]
fn prepared_plan_cache_hits_invalidations_revoke_and_reset() {
    let sc = SharedCatalog::new();
    let obs = ObservabilityRegistry::new(None).expect("obs");
    let accounts = AccountStore::new_in_memory("root", "rootpw").expect("auth");
    let cfg_admin = SessionConfig {
        current_user: Some("root".to_owned()),
        current_host: "localhost".to_owned(),
        ..SessionConfig::default()
    };
    let mut admin =
        Session::with_shared_catalog(cfg_admin, sc.clone()).with_account_store(accounts.clone());
    exec_ok(&mut admin, "CREATE DATABASE d1");
    exec_ok(&mut admin, "CREATE DATABASE d2");
    exec_ok(&mut admin, "CREATE TABLE d1.t (id INT PRIMARY KEY, v INT)");
    exec_ok(&mut admin, "CREATE TABLE d2.t (id INT PRIMARY KEY, v INT)");
    exec_ok(&mut admin, "INSERT INTO d1.t VALUES (1, 10), (2, 20)");
    exec_ok(&mut admin, "INSERT INTO d2.t VALUES (1, 100)");
    exec_ok(
        &mut admin,
        "CREATE USER 'u1'@'127.0.0.1' IDENTIFIED BY 'pw123'",
    );
    exec_ok(&mut admin, "GRANT SELECT ON d1.* TO 'u1'@'127.0.0.1'");
    exec_ok(&mut admin, "GRANT SELECT ON d2.* TO 'u1'@'127.0.0.1'");

    let cfg = SessionConfig {
        database: Some("d1".to_owned()),
        current_user: Some("u1".to_owned()),
        current_host: "127.0.0.1".to_owned(),
        ..SessionConfig::default()
    };
    let mut s = Session::with_shared_catalog(cfg, sc.clone()).with_account_store(accounts);
    s.set_observability(obs.clone());

    let sql = "SELECT v FROM t WHERE id = ?";
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(10)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_misses"), 1);
    assert_eq!(status_u64(&mut s, "Plan_cache_hits"), 0);

    // Repeated execute with same param shape hits cache.
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(2)]),
        vec![vec![Value::Int(20)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_hits"), 1);
    assert!(
        obs.render_prometheus(&sc, false)
            .contains("rustsql_plan_cache_hits_total 1")
    );

    // NULL / NaN param bypasses cache cleanly (does not increment hits).
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::Null]),
        Vec::<Vec<Value>>::new()
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_hits"), 1);
    assert_eq!(status_u64(&mut s, "Plan_cache_misses"), 2);
    let _ = query_rows_params(&mut s, sql, &[Value::Float(f64::NAN)]);
    assert_eq!(status_u64(&mut s, "Plan_cache_hits"), 1);
    assert_eq!(status_u64(&mut s, "Plan_cache_misses"), 3);

    // DDL invalidation.
    exec_ok(&mut admin, "CREATE INDEX idx_v ON d1.t (v)");
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(10)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_misses"), 4);
    assert_eq!(status_u64(&mut s, "Plan_cache_hits"), 1);

    // ANALYZE TABLE invalidation.
    query_rows(&mut admin, "ANALYZE TABLE d1.t");
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(10)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_misses"), 5);

    // sql_mode invalidation.
    exec_ok(
        &mut s,
        "SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES'",
    );
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(10)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_misses"), 6);

    // collation_connection invalidation.
    exec_ok(
        &mut s,
        "SET SESSION collation_connection = 'utf8mb4_0900_ai_ci'",
    );
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(10)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_misses"), 7);

    // USE db invalidation.
    exec_ok(&mut s, "USE d2");
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(100)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_misses"), 8);

    // Warm d2 cache entry, then reset_connection() clears cache (cumulative status counters stay monotonic).
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(100)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_hits"), 2);
    let misses_before_reset = status_u64(&mut s, "Plan_cache_misses");
    let hits_before_reset = status_u64(&mut s, "Plan_cache_hits");
    s.reset_connection();
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(100)]]
    );
    assert_eq!(
        status_u64(&mut s, "Plan_cache_misses"),
        misses_before_reset + 1
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_hits"), hits_before_reset);

    // REVOKE after warming cache MUST fail immediately with 1142.
    assert_eq!(
        query_rows_params(&mut s, sql, &[Value::BigInt(1)]),
        vec![vec![Value::Int(100)]]
    );
    assert_eq!(status_u64(&mut s, "Plan_cache_hits"), hits_before_reset + 1);
    exec_ok(&mut admin, "REVOKE SELECT ON d2.* FROM 'u1'@'127.0.0.1'");
    let revoked = s
        .execute_with_params(sql, &[Value::BigInt(1)])
        .expect_err("revoked SELECT must fail even on cached plan");
    assert_eq!(revoked.errno, 1142);
    assert_eq!(
        status_u64(&mut s, "Plan_cache_hits"),
        hits_before_reset + 1,
        "denied execute must not count as hit"
    );
}

#[test]
fn spill_to_disk_all_operators_types_budget_and_cleanup() {
    let obs = ObservabilityRegistry::new(None).expect("obs");
    let prom_sc = SharedCatalog::new();
    let before_dirs = count_rustsql_spill_dirs();

    let setup_session = |spill_small: bool, max_spill: u64| -> Session {
        let cfg = SessionConfig {
            sort_buffer_size: if spill_small {
                32_768
            } else {
                16 * 1024 * 1024
            },
            tmp_table_size: if spill_small { 4_096 } else { 16 * 1024 * 1024 },
            max_heap_table_size: if spill_small { 4_096 } else { 16 * 1024 * 1024 },
            max_spill_bytes: max_spill,
            ..SessionConfig::default()
        };
        let mut s = Session::with_config(cfg);
        exec_ok(
            &mut s,
            "CREATE TABLE a (
                id INT PRIMARY KEY,
                k VARCHAR(16) COLLATE utf8mb4_0900_ai_ci,
                en ENUM('low','mid','high'),
                st SET('r','w','x'),
                dc DECIMAL(10,2),
                tm TIME(2),
                bt BIT(4),
                ui BIGINT UNSIGNED,
                js JSON,
                bl VARBINARY(16),
                pad VARCHAR(180)
            )",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE b (
                id INT PRIMARY KEY,
                k VARCHAR(16) COLLATE utf8mb4_0900_ai_ci,
                tag VARCHAR(16),
                pad VARCHAR(180)
            )",
        );
        let en_opts = ["low", "mid", "high"];
        let st_opts = ["r", "w", "r,x"];
        let a_rows: Vec<String> = (1..=260)
            .map(|i| {
                let k = if i % 17 == 0 {
                    "NULL".to_owned()
                } else if i % 2 == 0 {
                    format!("'K{:02}'", i % 40)
                } else {
                    format!("'k{:02}'", i % 40)
                };
                let en = en_opts[i % 3];
                let st = st_opts[i % 3];
                let pad = format!("{}{i:04}", "a".repeat(150));
                format!(
                    "({i}, {k}, '{en}', '{st}', {}.25, '01:{:02}:03.40', b'1010', {}, '{{\"i\":{i}}}', X'DEADBEEF', '{pad}')",
                    i % 50,
                    i % 60,
                    18_000_000_000_000_000_000u64 + (i as u64),
                )
            })
            .collect();
        for chunk in a_rows.chunks(10) {
            exec_ok(&mut s, &format!("INSERT INTO a VALUES {}", chunk.join(",")));
        }

        let b_rows: Vec<String> = (1..=120)
            .map(|i| {
                let k = if i % 15 == 0 {
                    "NULL".to_owned()
                } else {
                    format!("'k{:02}'", (i * 3) % 50)
                };
                let pad = format!("{}{i:04}", "b".repeat(150));
                format!("({i}, {k}, 't{}', '{pad}')", i % 7)
            })
            .collect();
        for chunk in b_rows.chunks(10) {
            exec_ok(&mut s, &format!("INSERT INTO b VALUES {}", chunk.join(",")));
        }
        s
    };

    let mut s_ram = setup_session(false, 256 * 1024 * 1024);
    let mut s_spill = setup_session(true, 256 * 1024 * 1024);
    s_spill.set_observability(obs.clone());

    let queries = [
        // 1. ORDER BY covering all rich types & non-binary collation
        "SELECT id, k, en, st, dc, tm, bt, ui, js, bl, pad FROM a ORDER BY k DESC, id ASC",
        // 2. UNION ORDER BY
        "(SELECT id, k, pad FROM a) UNION ALL (SELECT id + 1000, k, pad FROM b) ORDER BY k ASC, id ASC",
        // 3. GROUP BY
        "SELECT k, COUNT(*), SUM(dc) FROM a GROUP BY k ORDER BY k ASC",
        // 4. DISTINCT (ordered)
        "SELECT DISTINCT k, en, st FROM a ORDER BY k ASC, en ASC, st ASC",
        // 5. INNER HashJoin
        "SELECT a.id, b.id, a.k FROM a JOIN b ON a.k = b.k ORDER BY a.id, b.id",
        // 6. LEFT HashJoin
        "SELECT a.id, b.id FROM a LEFT JOIN b ON a.k = b.k ORDER BY a.id, b.id",
        // 7. RIGHT HashJoin
        "SELECT a.id, b.id FROM a RIGHT JOIN b ON a.k = b.k ORDER BY b.id, a.id",
        // 8. LEFT ANTI HashJoin
        "SELECT a.id, a.k FROM a LEFT JOIN b ON a.k = b.k WHERE b.id IS NULL ORDER BY a.id",
    ];

    for sql in queries {
        let (_, ram_rows) = query_rows(&mut s_ram, sql);
        let (_, spill_rows) = query_rows(&mut s_spill, sql);
        assert_eq!(spill_rows, ram_rows, "spill mismatch on `{sql}`");
    }

    assert!(status_u64(&mut s_spill, "Sort_merge_passes") > 0);
    assert!(status_u64(&mut s_spill, "Created_tmp_disk_tables") > 0);
    let prom = obs.render_prometheus(&prom_sc, false);
    assert!(prom.contains("rustsql_spill_bytes_total "), "{prom}");
    assert!(prom.contains("rustsql_spill_operations_total "), "{prom}");
    assert!(
        !prom.contains("rustsql_spill_bytes_total 0\n"),
        "expected non-zero spill bytes metric: {prom}"
    );

    // EXPLAIN ANALYZE surfaces spill stats when > 0.
    let (_, ea) = query_rows(
        &mut s_spill,
        "EXPLAIN ANALYZE SELECT id, k, pad FROM a ORDER BY pad DESC",
    );
    let ea_text = val_to_string(&ea[0][0]);
    assert!(
        ea_text.contains("[spilled "),
        "expected spill annotation in EXPLAIN ANALYZE: {ea_text}"
    );

    // SpillBudget breach fails cleanly with 1038 / HY001.
    let mut s_tiny = setup_session(true, 1024);
    let budget_err = s_tiny
        .execute_one("SELECT id, k, pad FROM a ORDER BY pad DESC")
        .expect_err("expected SpillBudget breach");
    assert_eq!(budget_err.errno, 1038);
    assert_eq!(budget_err.sqlstate, "HY001");

    // Cooperative cancel / KILL QUERY cleans up spill arena.
    let cancel = Arc::new(AtomicBool::new(true));
    let mut s_cancel = s_spill.with_cancel_flag(cancel);
    let cancel_err = s_cancel
        .execute_one("SELECT id, k, pad FROM a ORDER BY pad DESC")
        .expect_err("expected cancellation");
    assert_eq!(cancel_err.errno, 1317);

    let after_dirs = count_rustsql_spill_dirs();
    assert_eq!(
        after_dirs, before_dirs,
        "spill temp dirs leaked: before={before_dirs}, after={after_dirs}"
    );
}
