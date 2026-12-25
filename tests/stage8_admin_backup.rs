use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::{
    Catalog, DiagnosticSeverity, ErrorCategory, LockRisk, QueryOutput, Session, SessionConfig,
    SharedCatalog, Value, backup_data_dir, check_import_sql, compute_table_digests,
    doctor_report_with_backup, export_logical_sql, import_logical_sql, integrity_check,
    preview_alter, redact_secrets, restore_backup, status_report, verify_backup,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut rand = [0u8; 4];
        let _ = getrandom::getrandom(&mut rand);
        let suffix = u32::from_le_bytes(rand);
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_stage8_{prefix}_{}_{}_{:08x}",
            std::process::id(),
            seq,
            suffix
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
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

fn select_rows(session: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match session.execute_one(sql).expect("select succeeds") {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("expected rows for `{sql}`, got {other:?}"),
    }
}

fn run_cli(args: &[&str], stdin_data: Option<&str>) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rustsql"));
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn rustsql binary");
    if let Some(input) = stdin_data {
        child
            .stdin
            .as_mut()
            .expect("stdin pipe")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait for rustsql binary")
}

fn flip_one_byte(path: &Path, offset: u64) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open file to tamper");
    f.seek(SeekFrom::Start(offset)).expect("seek");
    let mut b = [0u8; 1];
    f.read_exact(&mut b).expect("read byte");
    b[0] ^= 0x01;
    f.seek(SeekFrom::Start(offset)).expect("seek back");
    f.write_all(&b).expect("write tampered byte");
    f.sync_all().expect("sync tampered file");
}

#[test]
fn alter_table_add_drop_rename_index_and_migration_preview() {
    let dir = TempDir::new("alter");

    {
        let mut s = Session::open(dir.path()).expect("open persistent session");
        s.execute_one(
            "CREATE TABLE products (\
                id INT PRIMARY KEY, \
                sku VARCHAR(32) NOT NULL, \
                price INT NOT NULL DEFAULT 100\
            );",
        )
        .unwrap();
        // Verify CREATE TABLE DEFAULT applies on omitted column.
        s.execute_one("INSERT INTO products (id, sku) VALUES (1, 'A-1');")
            .unwrap();
        s.execute_one(
            "INSERT INTO products (id, sku, price) VALUES (2, 'A-2', 250), (3, 'A-2', 300);",
        )
        .unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT id, sku, price FROM products ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Text("A-1".into()), Value::Int(100)],
                vec![Value::Int(2), Value::Text("A-2".into()), Value::Int(250)],
                vec![Value::Int(3), Value::Text("A-2".into()), Value::Int(300)],
            ]
        );

        // 1. Preview unsafe NOT NULL ADD COLUMN without DEFAULT on non-empty table.
        let unsafe_preview = s
            .with_catalog_mut(|cat| {
                preview_alter(
                    cat,
                    "ALTER TABLE products ADD COLUMN bad_col DATETIME NOT NULL;",
                )
            })
            .unwrap();
        assert!(!unsafe_preview.safe_to_execute);
        assert!(unsafe_preview.requires_table_rewrite);
        assert_eq!(unsafe_preview.affected_rows, 3);
        assert_eq!(unsafe_preview.lock_risk, LockRisk::ExclusiveTableRewrite);
        assert!(
            unsafe_preview
                .precheck_errors
                .iter()
                .any(|e| e.contains("NOT NULL") && e.contains("DEFAULT"))
        );

        // MySQL would store zero dates, which do not exist here: the column is refused.
        // (MySQL 8.4 fills an INT with 0, so only date types are unsafe.)
        let err = s
            .execute_one("ALTER TABLE products ADD COLUMN bad_col DATETIME NOT NULL;")
            .unwrap_err();
        assert_eq!(err.errno, 1292);
        assert_eq!(err.sqlstate, "22007");
        assert_eq!(
            select_rows(&mut s, "SELECT COUNT(*) FROM products;"),
            vec![vec![Value::BigInt(3)]]
        );

        // 2. Preview safe ADD COLUMN with DEFAULT -> predictions match actual execution!
        let add_sql =
            "ALTER TABLE products ADD COLUMN status VARCHAR(16) NOT NULL DEFAULT 'active';";
        let add_preview = s
            .with_catalog_mut(|cat| preview_alter(cat, add_sql))
            .unwrap();
        assert!(add_preview.safe_to_execute);
        assert!(add_preview.requires_table_rewrite);
        assert_eq!(add_preview.affected_rows, 3);
        assert!(add_preview.estimated_rewrite_bytes > 0);
        assert_eq!(add_preview.lock_risk, LockRisk::ExclusiveTableRewrite);

        let exec_out = s.execute_one(add_sql).unwrap();
        // MySQL 8.4 adds the column in place and reports no rows.
        assert_eq!(
            exec_out,
            QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0,
            }
        );

        // Omitting new column on INSERT uses its persisted DEFAULT!
        s.execute_one("INSERT INTO products (id, sku, price) VALUES (4, 'A-4', 400);")
            .unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT id, status FROM products ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Text("active".into())],
                vec![Value::Int(2), Value::Text("active".into())],
                vec![Value::Int(3), Value::Text("active".into())],
                vec![Value::Int(4), Value::Text("active".into())],
            ]
        );

        // 3. Preview duplicate-violating ADD UNIQUE INDEX catches duplicates BEFORE execution!
        let dup_idx_sql = "ALTER TABLE products ADD UNIQUE INDEX uq_sku (sku);";
        let dup_preview = s
            .with_catalog_mut(|cat| preview_alter(cat, dup_idx_sql))
            .unwrap();
        assert!(!dup_preview.safe_to_execute);
        assert!(!dup_preview.requires_table_rewrite);
        assert!(
            dup_preview
                .precheck_errors
                .iter()
                .any(|e| e.contains("Duplicate"))
        );
        let dup_err = s.execute_one(dup_idx_sql).unwrap_err();
        assert_eq!(dup_err.errno, 1062);
        assert_eq!(dup_err.sqlstate, "23000");

        // Non-unique ADD INDEX + DROP INDEX via ALTER TABLE work cleanly.
        s.execute_one("ALTER TABLE products ADD INDEX idx_sku (sku);")
            .unwrap();
        s.execute_one("ALTER TABLE products ADD INDEX idx_price (price);")
            .unwrap();
        assert_eq!(
            select_rows(
                &mut s,
                "SELECT id FROM products WHERE sku = 'A-2' ORDER BY id;"
            ),
            vec![vec![Value::Int(2)], vec![Value::Int(3)]]
        );
        s.execute_one("ALTER TABLE products DROP INDEX idx_sku;")
            .unwrap();
        assert_eq!(
            s.execute_one("ALTER TABLE products DROP INDEX idx_sku;")
                .unwrap_err()
                .errno,
            1091
        );

        // 4. The only column of the PRIMARY KEY takes the key with it, as in MySQL 8.4; the last
        // column of a 1-col table stays.
        s.execute_one("CREATE TABLE keyed (id INT PRIMARY KEY, v INT);")
            .unwrap();
        s.execute_one("INSERT INTO keyed VALUES (1, 10), (2, 10);")
            .unwrap();
        let pk_drop = "ALTER TABLE keyed DROP COLUMN id;";
        let pk_drop_preview = s
            .with_catalog_mut(|cat| preview_alter(cat, pk_drop))
            .unwrap();
        assert!(pk_drop_preview.safe_to_execute);
        assert_eq!(select_rows(&mut s, "SELECT id FROM keyed;").len(), 2);
        s.execute_one(pk_drop).unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT * FROM keyed;"),
            vec![vec![Value::Int(10)], vec![Value::Int(10)]]
        );
        s.execute_one("DROP TABLE keyed;").unwrap();
        s.execute_one("CREATE TABLE solo (only_col INT);").unwrap();
        let last_err = s
            .execute_one("ALTER TABLE solo DROP COLUMN only_col;")
            .unwrap_err();
        assert_eq!(last_err.errno, 1090);

        // 5. Drop non-PK column (which also drops `idx_price` cleanly without leaking pages!).
        let drop_sql = "ALTER TABLE products DROP COLUMN price;";
        let drop_preview = s
            .with_catalog_mut(|cat| preview_alter(cat, drop_sql))
            .unwrap();
        assert!(drop_preview.safe_to_execute);
        assert!(drop_preview.requires_table_rewrite);
        assert_eq!(drop_preview.affected_rows, 4);
        assert!(drop_preview.estimated_rewrite_bytes > 0);
        assert!(
            drop_preview
                .warnings
                .iter()
                .any(|w| w.contains("idx_price"))
        );
        let drop_out = s.execute_one(drop_sql).unwrap();
        // MySQL 8.4 drops the column in place and reports no rows.
        assert_eq!(
            drop_out,
            QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0,
            }
        );
        assert_eq!(
            select_rows(&mut s, "SELECT id, sku, status FROM products ORDER BY id;"),
            vec![
                vec![
                    Value::Int(1),
                    Value::Text("A-1".into()),
                    Value::Text("active".into())
                ],
                vec![
                    Value::Int(2),
                    Value::Text("A-2".into()),
                    Value::Text("active".into())
                ],
                vec![
                    Value::Int(3),
                    Value::Text("A-2".into()),
                    Value::Text("active".into())
                ],
                vec![
                    Value::Int(4),
                    Value::Text("A-4".into()),
                    Value::Text("active".into())
                ],
            ]
        );

        // 6. Preview & execute metadata-only RENAME TABLE!
        let rename_sql = "ALTER TABLE products RENAME TO catalog_items;";
        let rename_preview = s
            .with_catalog_mut(|cat| preview_alter(cat, rename_sql))
            .unwrap();
        assert!(rename_preview.safe_to_execute);
        assert!(!rename_preview.requires_table_rewrite);
        assert_eq!(rename_preview.affected_rows, 0);
        assert_eq!(rename_preview.estimated_rewrite_bytes, 0);
        assert_eq!(rename_preview.lock_risk, LockRisk::MetadataOnly);
        s.execute_one(rename_sql).unwrap();

        assert_eq!(
            s.execute_one("SELECT * FROM products;").unwrap_err().errno,
            1146
        );
        s.flush().unwrap();
    }

    // Reopen from disk and verify ALL altered schema, defaults, rows, and 0 page leaks survived!
    {
        let mut s = Session::open(dir.path()).expect("reopen after alter");
        s.execute_one("INSERT INTO catalog_items (id, sku) VALUES (5, 'A-5');")
            .unwrap();
        assert_eq!(
            select_rows(
                &mut s,
                "SELECT id, sku, status FROM catalog_items WHERE id IN (1, 5) ORDER BY id;"
            ),
            vec![
                vec![
                    Value::Int(1),
                    Value::Text("A-1".into()),
                    Value::Text("active".into())
                ],
                vec![
                    Value::Int(5),
                    Value::Text("A-5".into()),
                    Value::Text("active".into())
                ],
            ]
        );
        let ddl = select_rows(&mut s, "SHOW CREATE TABLE catalog_items;");
        let ddl_text = ddl[0][1].as_str().unwrap();
        assert!(ddl_text.contains("DEFAULT 'active'"));
        assert!(!ddl_text.contains("`price`"));
        s.flush().unwrap();
    }

    let report = integrity_check(dir.path()).expect("integrity check passes after alters");
    assert!(report.ok);
    assert_eq!(report.total_rows, 5);

    // 7. Verify ALTER TABLE survives crash recovery (reopen WITHOUT explicit checkpoint/flush!).
    let crash_dir = TempDir::new("alter_wal_recovery");
    {
        let mut s = Session::open(crash_dir.path()).unwrap();
        s.execute_one("CREATE TABLE parents (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE kids (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES parents(id) ON DELETE RESTRICT);",
        )
        .unwrap();
        s.execute_one("INSERT INTO parents (id, name) VALUES (1, 'P1');")
            .unwrap();
        s.execute_one("INSERT INTO kids (id, pid) VALUES (10, 1);")
            .unwrap();
        s.execute_one("ALTER TABLE parents ADD COLUMN tag VARCHAR(16) NOT NULL DEFAULT 'v1';")
            .unwrap();
        s.execute_one("ALTER TABLE parents RENAME TO parent_entities;")
            .unwrap();
        // Intentionally drop WITHOUT calling `s.flush()` so WAL replay recovers ALTER + RENAME!
    }
    {
        let mut s = Session::open(crash_dir.path()).unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT id, name, tag FROM parent_entities;"),
            vec![vec![
                Value::Int(1),
                Value::Text("P1".into()),
                Value::Text("v1".into())
            ]]
        );
        // Child FK was automatically updated to point to renamed `parent_entities`!
        assert_eq!(
            s.execute_one("DELETE FROM parent_entities WHERE id = 1;")
                .unwrap_err()
                .errno,
            1451
        );
    }
    assert!(integrity_check(crash_dir.path()).unwrap().ok);
}

#[test]
fn foreign_key_restrict_cascade_rollback_and_reopen() {
    let dir = TempDir::new("fk");

    {
        let mut s = Session::open(dir.path()).expect("open persistent db");
        s.execute_one("CREATE TABLE customers (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE orders (\
                id INT PRIMARY KEY, \
                customer_id INT NOT NULL, \
                referrer_id INT NULL, FOREIGN KEY (referrer_id) REFERENCES customers(id) ON DELETE RESTRICT, \
                amount INT NOT NULL, \
                INDEX idx_cust (customer_id), \
                CONSTRAINT fk_orders_customer FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE RESTRICT\
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE user_tokens (\
                id INT PRIMARY KEY, \
                customer_id INT NOT NULL, \
                token VARCHAR(32) NOT NULL, \
                UNIQUE INDEX uq_tok (token), \
                CONSTRAINT fk_tokens_customer FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE CASCADE\
            );",
        )
        .unwrap();

        // SHOW CREATE TABLE renders FOREIGN KEY constraints.
        let show = select_rows(&mut s, "SHOW CREATE TABLE user_tokens;");
        let ddl = show[0][1].as_str().unwrap();
        assert!(ddl.contains(
            "FOREIGN KEY (`customer_id`) REFERENCES `customers` (`id`) ON DELETE CASCADE"
        ));

        // Reject dropping a column referenced by a foreign key (both parent & child sides!).
        let drop_parent_col_err = s
            .execute_one("ALTER TABLE customers DROP COLUMN id;")
            .unwrap_err();
        assert_eq!(drop_parent_col_err.category, ErrorCategory::Constraint);
        let drop_child_fk_col = s
            .execute_one("ALTER TABLE orders DROP COLUMN customer_id;")
            .unwrap_err();
        assert_eq!(drop_child_fk_col.errno, 1828);

        // Seed parent rows.
        s.execute_one(
            "INSERT INTO customers (id, name) VALUES (1, 'Alice'), (2, 'Bob'), (3, 'Cara');",
        )
        .unwrap();

        // Child INSERT with valid parent + NULL nullable FK succeeds!
        s.execute_one(
            "INSERT INTO orders (id, customer_id, referrer_id, amount) VALUES (10, 1, NULL, 500);",
        )
        .unwrap();
        s.execute_one(
            "INSERT INTO user_tokens (id, customer_id, token) VALUES (100, 1, 'tok-a1'), (101, 2, 'tok-b1'), (102, 2, 'tok-b2');",
        )
        .unwrap();

        // Child INSERT with nonexistent parent fails with MySQL 1452 / 23000!
        let bad_insert = s
            .execute_one(
                "INSERT INTO orders (id, customer_id, referrer_id, amount) VALUES (11, 999, NULL, 100);",
            )
            .unwrap_err();
        assert_eq!(bad_insert.errno, 1452);
        assert_eq!(bad_insert.sqlstate, "23000");

        // Child UPDATE to nonexistent parent fails with 1452 / 23000!
        let bad_update = s
            .execute_one("UPDATE orders SET referrer_id = 777 WHERE id = 10;")
            .unwrap_err();
        assert_eq!(bad_update.errno, 1452);
        assert_eq!(bad_update.sqlstate, "23000");

        // Parent key UPDATE referenced by child fails with 1451 / 23000!
        let bad_parent_upd = s
            .execute_one("UPDATE customers SET id = 42 WHERE id = 1;")
            .unwrap_err();
        assert_eq!(bad_parent_upd.errno, 1451);
        assert_eq!(bad_parent_upd.sqlstate, "23000");

        // Parent DELETE blocked by ON DELETE RESTRICT (customer 1 has order 10) -> 1451 / 23000!
        // Must NOT cascade-delete customer 1's user_tokens either!
        let restrict_err = s
            .execute_one("DELETE FROM customers WHERE id = 1;")
            .unwrap_err();
        assert_eq!(restrict_err.errno, 1451);
        assert_eq!(restrict_err.sqlstate, "23000");
        assert_eq!(
            select_rows(&mut s, "SELECT id FROM user_tokens WHERE customer_id = 1;"),
            vec![vec![Value::Int(100)]]
        );

        // Explicit transaction: ON DELETE CASCADE followed by ROLLBACK restores BOTH parent & child rows + indexes!
        s.execute_one("BEGIN;").unwrap();
        let del_out = s
            .execute_one("DELETE FROM customers WHERE id = 2;")
            .unwrap();
        assert_eq!(
            del_out,
            QueryOutput::Exec {
                matched_rows: 1,
                changed_rows: 1,
                affected_rows: 1,
            }
        );
        assert!(
            select_rows(&mut s, "SELECT id FROM user_tokens WHERE token = 'tok-b1';").is_empty()
        );
        assert!(
            select_rows(&mut s, "SELECT id FROM user_tokens WHERE customer_id = 2;").is_empty()
        );
        s.execute_one("ROLLBACK;").unwrap();

        // After ROLLBACK, Bob AND both cascaded tokens are 100% restored (including unique index)!
        assert_eq!(
            select_rows(&mut s, "SELECT id, name FROM customers WHERE id = 2;"),
            vec![vec![Value::Int(2), Value::Text("Bob".into())]]
        );
        assert_eq!(
            select_rows(&mut s, "SELECT id FROM user_tokens WHERE token = 'tok-b1';"),
            vec![vec![Value::Int(101)]]
        );

        // Now COMMIT the ON DELETE CASCADE!
        s.execute_one("BEGIN;").unwrap();
        s.execute_one("DELETE FROM customers WHERE id = 2;")
            .unwrap();
        s.execute_one("COMMIT;").unwrap();
        assert!(
            select_rows(&mut s, "SELECT id FROM user_tokens WHERE customer_id = 2;").is_empty()
        );
        assert_eq!(
            select_rows(&mut s, "SELECT id, token FROM user_tokens ORDER BY id;"),
            vec![vec![Value::Int(100), Value::Text("tok-a1".into())]]
        );

        // ALTER TABLE ADD FOREIGN KEY rejects orphans, succeeds when valid.
        s.execute_one("CREATE TABLE notes (id INT PRIMARY KEY, cust_id INT);")
            .unwrap();
        s.execute_one("INSERT INTO notes (id, cust_id) VALUES (1, 999);")
            .unwrap();
        let add_fk_bad = s
            .execute_one(
                "ALTER TABLE notes ADD CONSTRAINT fk_notes_cust FOREIGN KEY (cust_id) REFERENCES customers(id) ON DELETE CASCADE;",
            )
            .unwrap_err();
        assert_eq!(add_fk_bad.errno, 1452);
        s.execute_one("UPDATE notes SET cust_id = 3 WHERE id = 1;")
            .unwrap();
        s.execute_one(
            "ALTER TABLE notes ADD CONSTRAINT fk_notes_cust FOREIGN KEY (cust_id) REFERENCES customers(id) ON DELETE CASCADE;",
        )
        .unwrap();

        s.flush().unwrap();
    }

    // Reopen from disk and verify FKs persisted in catalog v3 & still enforce cleanly!
    {
        let mut s = Session::open(dir.path()).expect("reopen FK db");
        assert_eq!(
            select_rows(&mut s, "SELECT id, name FROM customers ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Text("Alice".into())],
                vec![Value::Int(3), Value::Text("Cara".into())],
            ]
        );
        assert_eq!(
            select_rows(&mut s, "SELECT id, token FROM user_tokens ORDER BY id;"),
            vec![vec![Value::Int(100), Value::Text("tok-a1".into())]]
        );
        // Deleting customer 3 cascades to `notes` across reopen!
        s.execute_one("DELETE FROM customers WHERE id = 3;")
            .unwrap();
        assert!(select_rows(&mut s, "SELECT * FROM notes;").is_empty());
        // Inserting bad child after reopen still fails with 1452!
        assert_eq!(
            s.execute_one("INSERT INTO notes (id, cust_id) VALUES (2, 3);")
                .unwrap_err()
                .errno,
            1452
        );
        s.flush().unwrap();
    }

    let check = integrity_check(dir.path()).expect("integrity check after FK cascade & reopen");
    assert!(check.ok);
    assert_eq!(check.foreign_key_count, 4);
    assert!(check.fk_violations.is_empty());

    // Also verify concurrent SharedCatalog path enforces FKs (1452, 1451, CASCADE + rollback)!
    let shared = SharedCatalog::new();
    let mut cs = Session::with_shared_catalog(SessionConfig::default(), shared);
    cs.execute_one("CREATE TABLE p (id INT PRIMARY KEY);")
        .unwrap();
    cs.execute_one(
        "CREATE TABLE c (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES p(id) ON DELETE CASCADE);",
    )
    .unwrap();
    cs.execute_one("INSERT INTO p (id) VALUES (1);").unwrap();
    assert_eq!(
        cs.execute_one("INSERT INTO c (id, pid) VALUES (10, 99);")
            .unwrap_err()
            .errno,
        1452
    );
    cs.execute_one("INSERT INTO c (id, pid) VALUES (10, 1);")
        .unwrap();
    cs.execute_one("BEGIN;").unwrap();
    cs.execute_one("DELETE FROM p WHERE id = 1;").unwrap();
    assert!(select_rows(&mut cs, "SELECT * FROM c;").is_empty());
    cs.execute_one("ROLLBACK;").unwrap();
    assert_eq!(
        select_rows(&mut cs, "SELECT id FROM c;"),
        vec![vec![Value::Int(10)]]
    );

    // Multi-level cascade-into-restrict must fail with 1451 and leave grandparent + parent untouched!
    cs.execute_one(
        "CREATE TABLE gc (id INT PRIMARY KEY, cid INT, FOREIGN KEY (cid) REFERENCES c(id) ON DELETE RESTRICT);",
    )
    .unwrap();
    cs.execute_one("INSERT INTO gc (id, cid) VALUES (100, 10);")
        .unwrap();
    let multi_err = cs.execute_one("DELETE FROM p WHERE id = 1;").unwrap_err();
    assert_eq!(multi_err.errno, 1451);
    assert_eq!(
        select_rows(&mut cs, "SELECT id FROM p;"),
        vec![vec![Value::Int(1)]]
    );
    assert_eq!(
        select_rows(&mut cs, "SELECT id FROM c;"),
        vec![vec![Value::Int(10)]]
    );
}

#[test]
fn backup_restore_verify_and_tampered_backup_rejection() {
    let src = TempDir::new("bak_src");
    let backup = TempDir::new("bak_out");
    let restored = TempDir::new("bak_restored");
    let tampered_restore = TempDir::new("bak_tampered_out");

    // 1. Populate source DB with FKs, indexes, defaults, and an ALTER TABLE rewrite.
    {
        let mut s = Session::open(src.path()).unwrap();
        s.execute_one("CREATE TABLE depts (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE emps (\
                id INT PRIMARY KEY, \
                dept_id INT NOT NULL, FOREIGN KEY (dept_id) REFERENCES depts(id) ON DELETE RESTRICT, \
                email VARCHAR(64) NOT NULL, \
                UNIQUE INDEX uq_email (email)\
            );",
        )
        .unwrap();
        s.execute_one("INSERT INTO depts (id, name) VALUES (1, 'Eng'), (2, 'Ops');")
            .unwrap();
        s.execute_one(
            "INSERT INTO emps (id, dept_id, email) VALUES (10, 1, 'a@x.dev'), (11, 2, 'b@x.dev');",
        )
        .unwrap();
        s.execute_one("ALTER TABLE emps ADD COLUMN role VARCHAR(16) NOT NULL DEFAULT 'staff';")
            .unwrap();
        s.flush().unwrap();
    }

    // 2. Backup into empty directory -> manifest has verified = false!
    let manifest = backup_data_dir(src.path(), backup.path()).expect("backup succeeds");
    assert_eq!(
        manifest.format_version,
        rustsql::admin::BACKUP_FORMAT_VERSION
    );
    assert!(
        !manifest.verified,
        "backup must never claim verified without restore check"
    );
    assert_eq!(manifest.total_rows, 4);
    assert!(manifest.file_sha256.contains_key("rustsql.db"));
    assert!(backup.path().join("backup-manifest.json").exists());

    // Refuses non-empty backup_dir!
    assert!(backup_data_dir(src.path(), backup.path()).is_err());

    // 3. Verify backup (restores into fresh temp dir, verifies checksums/integrity/digests, cleans up).
    let verify_rep = verify_backup(backup.path()).expect("verify_backup succeeds");
    assert!(verify_rep.verified);
    assert!(verify_rep.integrity_ok);
    assert!(verify_rep.fk_integrity_ok);
    assert_eq!(verify_rep.total_rows, 4);
    assert_eq!(verify_rep.table_digests, manifest.table_digests);

    // 4. Restore into fresh empty target_dir and run queries on restored DB!
    let restore_rep = restore_backup(backup.path(), restored.path()).expect("restore succeeds");
    assert!(restore_rep.verified);
    assert_eq!(restore_rep.table_digests, manifest.table_digests);

    // Refuses to overwrite non-empty target_dir!
    assert!(restore_backup(backup.path(), restored.path()).is_err());

    {
        let mut s = Session::open(restored.path()).expect("open restored db");
        let rows = select_rows(
            &mut s,
            "SELECT d.name, e.email, e.role FROM emps e INNER JOIN depts d ON e.dept_id = d.id ORDER BY e.id;",
        );
        assert_eq!(
            rows,
            vec![
                vec![
                    Value::Text("Eng".into()),
                    Value::Text("a@x.dev".into()),
                    Value::Text("staff".into())
                ],
                vec![
                    Value::Text("Ops".into()),
                    Value::Text("b@x.dev".into()),
                    Value::Text("staff".into())
                ],
            ]
        );
        // FK constraint preserved on restored DB!
        assert_eq!(
            s.execute_one("DELETE FROM depts WHERE id = 1;")
                .unwrap_err()
                .errno,
            1451
        );
    }

    // 5. Flip 1 byte in backed-up rustsql.db -> restore_backup & verify_backup MUST fail closed!
    flip_one_byte(&backup.path().join("rustsql.db"), 128);
    let restore_err = restore_backup(backup.path(), tampered_restore.path()).unwrap_err();
    assert!(
        restore_err.message.contains("checksum mismatch"),
        "unexpected error: {}",
        restore_err.message
    );
    assert!(
        fs::read_dir(tampered_restore.path())
            .unwrap()
            .next()
            .is_none(),
        "failed restore must not write partial files into target_dir"
    );

    let verify_err = verify_backup(backup.path()).unwrap_err();
    assert!(verify_err.message.contains("checksum mismatch"));

    // Doctor also flags the tampered backup as Critical without repairing!
    let doc = doctor_report_with_backup(src.path(), Some(backup.path())).unwrap();
    assert!(!doc.healthy);
    assert!(
        doc.findings
            .iter()
            .any(|f| f.severity == DiagnosticSeverity::Critical && f.code == "CORRUPT_BACKUP_FILE")
    );
}

#[test]
fn logical_dump_import_roundtrip_and_unsupported_clause_rejection() {
    let orig_dir = TempDir::new("dump_orig");
    let imp_dir = TempDir::new("dump_imp");

    // Intentionally name child (`a_orders`) alphabetically BEFORE parent (`z_customers`)
    // to prove topological FK export emits parent before child!
    {
        let mut s = Session::open(orig_dir.path()).unwrap();
        s.execute_one(
            "CREATE TABLE z_customers (\
                id INT PRIMARY KEY, \
                name VARCHAR(64) NOT NULL, \
                tier VARCHAR(16) NOT NULL DEFAULT 'bronze'\
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE a_orders (\
                id INT PRIMARY KEY, \
                cust_id INT NOT NULL, \
                note VARCHAR(128), \
                INDEX idx_cust (cust_id), \
                UNIQUE INDEX uq_note (note), \
                CONSTRAINT fk_ord_cust FOREIGN KEY (cust_id) REFERENCES z_customers(id) ON DELETE CASCADE\
            );",
        )
        .unwrap();
        s.execute_one("INSERT INTO z_customers (id, name) VALUES (1, 'O''Brien'), (2, 'Café 茶');")
            .unwrap();
        s.execute_one(
            r"INSERT INTO a_orders (id, cust_id, note) VALUES (10, 1, 'line1\nline2'), (11, 2, NULL);",
        )
        .unwrap();
        s.flush().unwrap();
    }

    let (orig_digests, dump_sql) = {
        let mut cat = Catalog::open(orig_dir.path()).unwrap();
        let digests = compute_table_digests(&mut cat).unwrap();
        let sql = export_logical_sql(&mut cat).unwrap();
        (digests, sql)
    };

    // Verify FK topological order (parent before child) + keys of the table, as `mysqldump` writes
    // them + INSERT statements.
    let parent_pos = dump_sql
        .find("CREATE TABLE `z_customers`")
        .expect("parent DDL in dump");
    let child_pos = dump_sql
        .find("CREATE TABLE `a_orders`")
        .expect("child DDL in dump");
    assert!(
        parent_pos < child_pos,
        "parent table must be exported before child table:\n{dump_sql}"
    );
    assert!(dump_sql.contains("\n  KEY `idx_cust` ("));
    assert!(dump_sql.contains("\n  UNIQUE KEY `uq_note` ("));
    assert!(dump_sql.contains("INSERT INTO `z_customers`"));

    // Pre-check succeeds cleanly.
    let pre = check_import_sql(&dump_sql);
    assert!(pre.ok, "valid export should pass precheck: {pre}");

    // Import into a brand-new persistent DB and compare exact table/row SHA-256 digests!
    {
        let mut s = Session::open(imp_dir.path()).unwrap();
        let rep = import_logical_sql(&mut s, &dump_sql).expect("import succeeds");
        assert_eq!(rep.tables_created, 2);
        assert_eq!(rep.indexes_created, 2);
        assert_eq!(rep.rows_inserted, 4);
    }

    let imp_digests = {
        let mut cat = Catalog::open(imp_dir.path()).unwrap();
        compute_table_digests(&mut cat).unwrap()
    };
    assert_eq!(
        orig_digests, imp_digests,
        "logical dump/import round-trip must produce identical schema and row SHA-256 digests"
    );

    // Feed a mysqldump snippet containing a valid statement followed by unsupported clauses.
    // Pre-scanner MUST reject ALL unsupported clauses with exact line numbers BEFORE executing anything!
    let bad_mysqldump = "\
CREATE TABLE should_not_exist (id INT PRIMARY KEY);\n\
/*!50003 SET @OLD_SQL_MODE=@@SQL_MODE */;\n\
LOCK TABLES `should_not_exist` WRITE;\n\
CREATE TABLE legacy (id INT PRIMARY KEY, body VARCHAR(64), SPATIAL KEY sp_body (body)) ENGINE=MyISAM;\n\
ALTER TRIGGER trg_audit;\n\
ALTER VIEW v_legacy AS SELECT id FROM legacy;\n\
CREATE PROCEDURE sp_noop() BEGIN END;\n\
CREATE FUNCTION fn_one() RETURNS INT RETURN 1;\n\
CREATE EVENT ev_clean ON SCHEDULE EVERY 1 DAY DO DELETE FROM legacy;\n\
CREATE TABLE geo (id INT PRIMARY KEY, g VARCHAR(16), SPATIAL INDEX sp_g (g)) PARTITION BY HASH(id);\n";

    let bad_pre = check_import_sql(bad_mysqldump);
    assert!(!bad_pre.ok);
    let clauses: Vec<(&str, usize)> = bad_pre
        .unsupported_clauses
        .iter()
        .map(|c| (c.clause.as_str(), c.line))
        .collect();
    // MySQL 8.4 runs executable comments and LOCK TABLES, which every mysqldump file has.
    assert!(
        clauses.iter().all(|&(_, line)| line != 2 && line != 3),
        "clauses={clauses:?}"
    );
    assert!(clauses.contains(&("SPATIAL", 4)), "clauses={clauses:?}");
    assert!(
        clauses.contains(&("ENGINE=MyISAM", 4)),
        "clauses={clauses:?}"
    );
    assert!(clauses.contains(&("TRIGGER", 5)), "clauses={clauses:?}");
    assert!(clauses.contains(&("VIEW", 6)), "clauses={clauses:?}");
    assert!(clauses.contains(&("PROCEDURE", 7)), "clauses={clauses:?}");
    assert!(clauses.contains(&("FUNCTION", 8)), "clauses={clauses:?}");
    assert!(clauses.contains(&("EVENT", 9)), "clauses={clauses:?}");
    assert!(clauses.contains(&("SPATIAL", 10)), "clauses={clauses:?}");
    assert!(clauses.contains(&("PARTITION", 10)), "clauses={clauses:?}");

    // Ensure import_logical_sql executes ZERO statements (no partial import!).
    let mut clean_sess = Session::new();
    let imp_err = import_logical_sql(&mut clean_sess, bad_mysqldump).unwrap_err();
    assert_eq!(imp_err.category, ErrorCategory::Unsupported);
    assert!(
        !clean_sess.with_catalog(|c| c.has_table("should_not_exist")),
        "pre-check must refuse before creating any table"
    );
}

#[test]
fn cli_admin_commands_check_status_doctor_and_migrate_preview() {
    let data_dir = TempDir::new("cli_data");
    let backup_dir = TempDir::new("cli_bak");
    let restored_dir = TempDir::new("cli_restored");
    let imported_dir = TempDir::new("cli_imported");
    let dump_dir = TempDir::new("cli_dump");
    let corrupt_dir = TempDir::new("cli_corrupt");

    let data_str = data_dir.path().to_str().unwrap();
    let backup_str = backup_dir.path().to_str().unwrap();
    let restored_str = restored_dir.path().to_str().unwrap();
    let imported_str = imported_dir.path().to_str().unwrap();
    let dump_file = dump_dir.path().join("logical.sql");
    let dump_str = dump_file.to_str().unwrap();
    let bad_dump_file = dump_dir.path().join("bad_dump.sql");
    let bad_dump_str = bad_dump_file.to_str().unwrap();

    // 1. Seed DB via CLI with parent/child FKs AND intentional duplicate/redundant indexes!
    let init_sql = "\
CREATE TABLE accounts (id INT PRIMARY KEY, owner VARCHAR(32) NOT NULL);\n\
CREATE TABLE ledger (\n\
  id INT PRIMARY KEY,\n\
  acct_id INT NOT NULL,\n\
  tag VARCHAR(16),\n\
  KEY idx_acct_1 (acct_id),\n\
  KEY idx_acct_dup (acct_id),\n\
  KEY idx_acct_tag (acct_id, tag),\n\
  CONSTRAINT fk_ledger_acct FOREIGN KEY (acct_id) REFERENCES accounts(id) ON DELETE RESTRICT\n\
);\n\
INSERT INTO accounts (id, owner) VALUES (1, 'Alice'), (2, 'Bob');\n\
INSERT INTO ledger (id, acct_id, tag) VALUES (10, 1, 'pay'), (11, 2, 'fee');\n";

    let init_out = run_cli(&["--data-dir", data_str], Some(init_sql));
    assert!(
        init_out.status.success(),
        "seed failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    // Snapshot raw DB + WAL bytes to prove `status`, `check`, `doctor`, and `migrate-preview` are 100% read-only!
    let db_bytes_before = fs::read(data_dir.path().join("rustsql.db")).unwrap();
    let wal_bytes_before = fs::read(data_dir.path().join("rustsql.wal")).unwrap();

    // 2. `rustsql check`
    let check_out = run_cli(&["check", "--data-dir", data_str], None);
    assert!(check_out.status.success());
    let check_stdout = String::from_utf8(check_out.stdout).unwrap();
    assert!(check_stdout.contains("ok: true"));
    assert!(check_stdout.contains("foreign_keys: 1"));
    assert!(check_stdout.contains("fk_violations: 0"));

    // 3. `rustsql status`
    let status_out = run_cli(&["status", "--data-dir", data_str], None);
    assert!(status_out.status.success());
    let status_stdout = String::from_utf8(status_out.stdout).unwrap();
    assert!(status_stdout.contains("healthy: true"));
    assert!(status_stdout.contains("tables: 2"));
    assert!(status_stdout.contains("indexes: 3"));
    assert!(status_stdout.contains("foreign_keys: 1"));
    assert!(status_stdout.contains("total_rows: 4"));

    // 4. `rustsql migrate-preview` (safe & unsafe)
    let prev_ok = run_cli(
        &[
            "migrate-preview",
            "--data-dir",
            data_str,
            "--sql",
            "ALTER TABLE ledger ADD COLUMN memo VARCHAR(32) NOT NULL DEFAULT 'none';",
        ],
        None,
    );
    assert!(prev_ok.status.success());
    let prev_ok_out = String::from_utf8(prev_ok.stdout).unwrap();
    assert!(prev_ok_out.contains("requires_table_rewrite: true"));
    assert!(prev_ok_out.contains("affected_rows: 2"));
    assert!(prev_ok_out.contains("lock_risk: ExclusiveTableRewrite"));
    assert!(prev_ok_out.contains("safe_to_execute: true"));

    let prev_bad = run_cli(
        &[
            "migrate-preview",
            "--data-dir",
            data_str,
            "--sql",
            "ALTER TABLE ledger ADD COLUMN required_no_def DATETIME NOT NULL;",
        ],
        None,
    );
    assert!(prev_bad.status.success());
    let prev_bad_out = String::from_utf8(prev_bad.stdout).unwrap();
    assert!(prev_bad_out.contains("safe_to_execute: false"));

    // Verify zero disk bytes modified by read-only commands!
    assert_eq!(
        db_bytes_before,
        fs::read(data_dir.path().join("rustsql.db")).unwrap()
    );
    assert_eq!(
        wal_bytes_before,
        fs::read(data_dir.path().join("rustsql.wal")).unwrap()
    );

    // 5. `rustsql backup` -> `rustsql doctor --backup-dir` (detects duplicate indexes + unverified backup!) -> `rustsql verify` -> `rustsql restore`
    let bak_out = run_cli(
        &["backup", "--data-dir", data_str, "--output", backup_str],
        None,
    );
    assert!(
        bak_out.status.success(),
        "backup stderr: {}",
        String::from_utf8_lossy(&bak_out.stderr)
    );
    let bak_stdout = String::from_utf8(bak_out.stdout).unwrap();
    assert!(bak_stdout.contains("verified: false"));

    let doc_out = run_cli(
        &["doctor", "--data-dir", data_str, "--backup-dir", backup_str],
        None,
    );
    assert!(
        doc_out.status.success(),
        "doctor stderr: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_stdout = String::from_utf8(doc_out.stdout).unwrap();
    assert!(
        doc_stdout.contains("DUPLICATE_INDEX"),
        "doctor={doc_stdout}"
    );
    assert!(
        doc_stdout.contains("UNVERIFIED_BACKUP"),
        "doctor={doc_stdout}"
    );
    assert!(
        doc_stdout.contains("duplicate_indexes: 2"),
        "doctor={doc_stdout}"
    );
    assert!(
        doc_stdout.contains("unverified_backups: 1"),
        "doctor={doc_stdout}"
    );

    let ver_out = run_cli(&["verify", "--backup-dir", backup_str], None);
    assert!(ver_out.status.success());
    assert!(
        String::from_utf8(ver_out.stdout)
            .unwrap()
            .contains("verified: true")
    );

    let res_out = run_cli(
        &[
            "restore",
            "--backup-dir",
            backup_str,
            "--target-dir",
            restored_str,
        ],
        None,
    );
    assert!(res_out.status.success());
    assert!(
        String::from_utf8(res_out.stdout)
            .unwrap()
            .contains("verified: true")
    );

    // Query restored DB via CLI!
    let q_out = run_cli(
        &["--data-dir", restored_str],
        Some("SELECT id, owner FROM accounts ORDER BY id;"),
    );
    assert!(q_out.status.success());
    let q_stdout = String::from_utf8(q_out.stdout).unwrap();
    assert!(q_stdout.contains("1\tAlice"));
    assert!(q_stdout.contains("2\tBob"));

    // 6. `rustsql dump` + `rustsql import --check-only` + `rustsql import`
    let dump_out = run_cli(
        &["dump", "--data-dir", data_str, "--output", dump_str],
        None,
    );
    assert!(dump_out.status.success());

    let imp_check = run_cli(&["import", "--check-only", "--input", dump_str], None);
    assert!(imp_check.status.success());
    assert!(
        String::from_utf8(imp_check.stdout)
            .unwrap()
            .contains("ok: true")
    );

    let imp_out = run_cli(
        &["import", "--data-dir", imported_str, "--input", dump_str],
        None,
    );
    assert!(
        imp_out.status.success(),
        "import stderr: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
    let imp_check_db = run_cli(&["check", "--data-dir", imported_str], None);
    assert!(imp_check_db.status.success());

    // Bad dump rejected by CLI `--check-only`!
    fs::write(
        &bad_dump_file,
        "CREATE TABLE x (id INT PRIMARY KEY) ENGINE=MyISAM;\nCREATE PROCEDURE sp_noop() BEGIN END;\n",
    )
    .unwrap();
    let bad_imp_check = run_cli(&["import", "--check-only", "--input", bad_dump_str], None);
    assert!(!bad_imp_check.status.success());
    let bad_imp_stdout = String::from_utf8(bad_imp_check.stdout).unwrap();
    assert!(bad_imp_stdout.contains("ENGINE=MyISAM"));
    assert!(bad_imp_stdout.contains("PROCEDURE"));

    // 7. Corrupt DB copy: `check` fails closed AND `doctor` flags CORRUPT_STORAGE read-only without mutating!
    fs::copy(
        data_dir.path().join("rustsql.db"),
        corrupt_dir.path().join("rustsql.db"),
    )
    .unwrap();
    fs::copy(
        data_dir.path().join("rustsql.wal"),
        corrupt_dir.path().join("rustsql.wal"),
    )
    .unwrap();
    flip_one_byte(&corrupt_dir.path().join("rustsql.db"), 64);
    let corrupt_bytes_before = fs::read(corrupt_dir.path().join("rustsql.db")).unwrap();

    let corrupt_str = corrupt_dir.path().to_str().unwrap();
    let bad_check = run_cli(&["check", "--data-dir", corrupt_str], None);
    assert!(!bad_check.status.success());

    let bad_doc = run_cli(&["doctor", "--data-dir", corrupt_str], None);
    assert!(!bad_doc.status.success());
    let bad_doc_stdout = String::from_utf8(bad_doc.stdout).unwrap();
    assert!(
        bad_doc_stdout.contains("CORRUPT_STORAGE"),
        "bad_doc={bad_doc_stdout}"
    );
    assert_eq!(
        corrupt_bytes_before,
        fs::read(corrupt_dir.path().join("rustsql.db")).unwrap(),
        "doctor must NEVER destructively repair corrupt files"
    );

    // 8. Verify secret redaction helper & status_report API cleanly redact credentials.
    let redacted =
        redact_secrets("RUSTSQL_PASSWORD=supersecret123 password='abc' token=xyz999 ok=1");
    assert!(!redacted.contains("supersecret123"));
    assert!(!redacted.contains("abc"));
    assert!(!redacted.contains("xyz999"));
    assert!(redacted.contains("[REDACTED]"));
    assert!(redacted.contains("ok=1"));

    let st = status_report(data_dir.path()).unwrap();
    assert!(st.healthy);
    assert_eq!(st.table_count, 2);
}

#[test]
fn shared_in_memory_failed_alter_add_unique_column_stays_atomic_and_cache_consistent() {
    let sc = SharedCatalog::new();
    let mut s1 = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    let mut s2 = Session::with_shared_catalog(SessionConfig::default(), sc);

    s1.execute_one("CREATE TABLE t (id INT PRIMARY KEY);")
        .unwrap();
    // Warm both sessions' schema caches.
    s1.execute_one("INSERT INTO t VALUES (1);").unwrap();
    s2.execute_one("INSERT INTO t VALUES (2);").unwrap();

    // A UNIQUE column of more than 3,072 bytes must fail atomically without leaving a half-added
    // column behind or desyncing SessionSchemaCache.
    let long_default = "a".repeat(1600);
    let alter_sql =
        format!("ALTER TABLE t ADD COLUMN new_col VARCHAR(2000) UNIQUE DEFAULT '{long_default}';");
    let err = s1.execute_one(&alter_sql).unwrap_err();
    assert!(
        err.message.contains("too large") || err.message.contains("key"),
        "unexpected error: {err:?}"
    );

    // Both sessions still see the exact original 1-column schema and can insert/select cleanly.
    s1.execute_one("INSERT INTO t VALUES (3);").unwrap();
    s2.execute_one("INSERT INTO t VALUES (4);").unwrap();
    assert_eq!(
        select_rows(&mut s1, "SELECT * FROM t ORDER BY id;"),
        vec![
            vec![Value::Int(1)],
            vec![Value::Int(2)],
            vec![Value::Int(3)],
            vec![Value::Int(4)],
        ]
    );
    assert_eq!(
        select_rows(&mut s2, "SELECT id FROM t WHERE id = 3;"),
        vec![vec![Value::Int(3)]]
    );
    // The failed column must NOT exist in the live schema.
    assert_eq!(
        s1.execute_one("SELECT new_col FROM t WHERE id = 3;")
            .unwrap_err()
            .errno,
        1054
    );
}

/// Layout of an unmodified `mysqldump` 8.4 file: child before parent, `LOCK TABLES`, executable
/// comments, `ENGINE=InnoDB`, and a `sql_mode` without `STRICT_ALL_TABLES`.
const STOCK_MYSQLDUMP: &str = r"-- MySQL dump 10.13  Distrib 8.4.9, for Linux (x86_64)
/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

DROP TABLE IF EXISTS `child`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `child` (
  `id` int NOT NULL AUTO_INCREMENT,
  `parent_id` int DEFAULT NULL,
  `note` varchar(100) DEFAULT 'ENGINE=MyISAM',
  PRIMARY KEY (`id`),
  KEY `parent_id` (`parent_id`),
  CONSTRAINT `child_ibfk_1` FOREIGN KEY (`parent_id`) REFERENCES `parent` (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=8 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
LOCK TABLES `child` WRITE;
/*!40000 ALTER TABLE `child` DISABLE KEYS */;
INSERT INTO `child` VALUES (0,2,'it\'s; */ fine'),(7,1,NULL);
/*!40000 ALTER TABLE `child` ENABLE KEYS */;
UNLOCK TABLES;

DROP TABLE IF EXISTS `parent`;
CREATE TABLE `parent` (
  `id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(3) DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
LOCK TABLES `parent` WRITE;
INSERT INTO `parent` VALUES (1,'a'),(2,'b');
UNLOCK TABLES;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;
/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;
";

#[test]
fn import_accepts_stock_mysqldump_file_and_keeps_strict_checks() {
    let dir = TempDir::new("mysqldump_imp");
    {
        let mut s = Session::open(dir.path()).unwrap();
        let rep = import_logical_sql(&mut s, STOCK_MYSQLDUMP).expect("stock mysqldump imports");
        assert_eq!((rep.tables_created, rep.rows_inserted), (2, 4));
        let out = s
            .execute_one("SELECT id, note FROM child ORDER BY id")
            .unwrap();
        let QueryOutput::Rows { rows, .. } = out else {
            panic!("expected rows");
        };
        // NO_AUTO_VALUE_ON_ZERO was honored, and `*/` inside a string did not end a comment.
        assert!(matches!(&rows[0][0], Value::Int(0)), "{rows:?}");
        assert!(matches!(&rows[0][1], Value::Text(t) if t == "it's; */ fine"));

        // The relaxed `sql_mode` ends with the import.
        assert!(s.config().foreign_key_checks && !s.config().no_auto_value_on_zero);
        assert!(s.config().strict_mode);
    }
    integrity_check(dir.path()).expect("imported database is consistent");

    // The header `mysqldump --databases` adds.
    let mut s = Session::new();
    let header = "CREATE DATABASE /*!32312 IF NOT EXISTS*/ `shop` /*!40100 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci */ /*!80016 DEFAULT ENCRYPTION='N' */;\nUSE `shop`;\n";
    import_logical_sql(&mut s, &format!("{header}{STOCK_MYSQLDUMP}")).expect("--databases dump");
    s.execute_one("SELECT id FROM shop.parent").unwrap();
    let err = s
        .execute_one("CREATE DATABASE e DEFAULT ENCRYPTION='Y'")
        .unwrap_err();
    assert_eq!(err.errno, 1235);

    // An over-long value still fails instead of being truncated, and session state is restored.
    let mut s = Session::new();
    let mode = s.config().effective_sql_mode();
    let too_long = STOCK_MYSQLDUMP.replace("(2,'b')", "(2,'toolong')");
    assert_eq!(
        import_logical_sql(&mut s, &too_long).unwrap_err().errno,
        1406
    );
    assert!(s.config().foreign_key_checks && s.config().strict_mode);
    assert_eq!(s.config().effective_sql_mode(), mode);
}

#[test]
fn import_precheck_scans_inside_executable_comments() {
    let sql = "/*!50106 CREATE*/ /*!50117 DEFINER=`r`@`h`*/ /*!50106 EVENT e ON SCHEDULE EVERY 1 DAY\n\
               DO SELECT 1 */;\n\
               /*!99999 CREATE EVENT skipped ON SCHEDULE EVERY 1 DAY DO SELECT 1 */;\n\
               /*M!100100 SET @a = 1 */;\n";
    let clauses: Vec<(String, usize)> = check_import_sql(sql)
        .unsupported_clauses
        .into_iter()
        .map(|c| (c.clause, c.line))
        .collect();
    assert_eq!(
        clauses,
        [("EVENT".to_owned(), 1), ("/*M!...*/".to_owned(), 4)]
    );
}

#[test]
fn dump_of_self_referencing_rows_imports_in_any_order_and_with_cycles() {
    let src = TempDir::new("selfref_src");
    let dst = TempDir::new("selfref_dst");
    let (digests, dump) = {
        let mut s = Session::open(src.path()).unwrap();
        for sql in [
            "CREATE TABLE emp (id INT PRIMARY KEY, boss INT, FOREIGN KEY (boss) REFERENCES emp (id));",
            "INSERT INTO emp VALUES (1, NULL), (2, NULL), (3, NULL), (4, 4);",
            "UPDATE emp SET boss = 3 WHERE id = 2;",
            "UPDATE emp SET boss = 2 WHERE id = 1;",
            "UPDATE emp SET boss = 1 WHERE id = 3;",
        ] {
            s.execute_one(sql).unwrap();
        }
        s.flush().unwrap();
        drop(s);
        let mut cat = Catalog::open(src.path()).unwrap();
        (
            compute_table_digests(&mut cat).unwrap(),
            export_logical_sql(&mut cat).unwrap(),
        )
    };
    {
        let mut s = Session::open(dst.path()).unwrap();
        import_logical_sql(&mut s, &dump).expect("self-referencing dump imports");
        assert!(s.config().foreign_key_checks);
    }
    integrity_check(dst.path()).expect("no FK violations");
    let mut cat = Catalog::open(dst.path()).unwrap();
    assert_eq!(digests, compute_table_digests(&mut cat).unwrap());
}
