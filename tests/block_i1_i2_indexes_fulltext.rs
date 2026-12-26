#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::runtime_config::RuntimeConfig;
use rustsql::storage::format::{
    PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, Superblock, stamp_page_checksum,
};
use rustsql::storage::wal::{WAL_HEADER_SIZE, WAL_VERSION};
use rustsql::{
    QueryOutput, ServerConfig, Session, SessionConfig, Value, compute_table_digests,
    export_logical_sql, import_logical_sql,
};

const DB_FILE_NAME: &str = "rustsql.db";

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_i1_{tag}_{}_{seq}",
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

fn query_cols_and_rows(session: &mut Session, sql: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    match session
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("SQL failed ({sql}): {e:?}"))
    {
        QueryOutput::Rows { columns, rows, .. } => {
            (columns.into_iter().map(|c| c.name).collect(), rows)
        }
        QueryOutput::Exec { .. } => panic!("expected Rows output for: {sql}"),
    }
}

fn query_scalar(session: &mut Session, sql: &str) -> Value {
    let rows = query_rows(session, sql);
    assert_eq!(rows.len(), 1, "expected 1 row for: {sql}, got {rows:?}");
    assert_eq!(rows[0].len(), 1, "expected 1 col for: {sql}, got {rows:?}");
    rows[0][0].clone()
}

fn assert_err_code(session: &mut Session, sql: &str, expected_errno: u16) {
    let err = session
        .execute_one(sql)
        .expect_err(&format!("expected error {expected_errno} for: {sql}"));
    assert_eq!(
        err.errno, expected_errno,
        "unexpected errno for `{sql}`: {err:?}"
    );
}

/// Creates `c` with a key over the base of a `STORED` generated column, which older versions took
/// and which has to keep working: MySQL refuses it (1215). `definition` has the key without
/// actions.
fn create_as_an_older_version(
    session: &mut Session,
    name: &str,
    definition: &str,
    on_delete: rustsql::OnDeleteAction,
    on_update: rustsql::OnDeleteAction,
) {
    exec_ok(session, &format!("CREATE TABLE unchecked {definition}"));
    session.with_catalog_mut(|catalog| {
        let mut schema = catalog.get_schema("unchecked").unwrap().clone();
        schema.name = name.to_owned();
        schema.foreign_keys[0].name = format!("{name}_ibfk_1");
        schema.foreign_keys[0].on_delete = on_delete;
        schema.foreign_keys[0].on_update = on_update;
        catalog.create_table(schema).unwrap();
    });
    exec_ok(session, "DROP TABLE unchecked");
}

fn val_to_string(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_owned(),
        Value::Text(s) => s.clone(),
        other => other.to_string(),
    }
}

fn explain_text(session: &mut Session, sql: &str) -> String {
    let rows = query_rows(session, sql);
    rows.iter()
        .map(|r| r.iter().map(val_to_string).collect::<Vec<_>>().join(" | "))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn i1_invariants_preserved() {
    assert_eq!(std::mem::size_of::<Value>(), 32);
    assert_eq!(std::mem::align_of::<Value>(), 8);
    assert_eq!(WAL_HEADER_SIZE, 32);
    assert_eq!(WAL_VERSION, 1);
}

#[test]
fn generated_columns_virtual_stored_chains_and_reopen() {
    let dir = TempDirGuard::new("gen_cols_basic");
    {
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(
            &mut s,
            "CREATE TABLE items (
                id INT PRIMARY KEY,
                price INT NOT NULL,
                qty INT NOT NULL,
                subtotal INT AS (price * qty) NOT NULL,
                total_stored INT GENERATED ALWAYS AS (subtotal + 10) STORED NOT NULL,
                label VARCHAR(64) GENERATED ALWAYS AS (CONCAT('#', id, ':', total_stored)) VIRTUAL COMMENT 'formatted label'
            )",
        );
        // Omitted generated cols and DEFAULT keyword both trigger recomputation.
        exec_ok(
            &mut s,
            "INSERT INTO items (id, price, qty) VALUES (1, 20, 3)",
        );
        exec_ok(
            &mut s,
            "INSERT INTO items VALUES (2, 5, 4, DEFAULT, DEFAULT, DEFAULT)",
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id, subtotal, total_stored, label FROM items ORDER BY id"
            ),
            vec![
                vec![
                    Value::Int(1),
                    Value::Int(60),
                    Value::Int(70),
                    Value::Text("#1:70".to_owned()),
                ],
                vec![
                    Value::Int(2),
                    Value::Int(20),
                    Value::Int(30),
                    Value::Text("#2:30".to_owned()),
                ],
            ]
        );
        // Projection covering ONLY virtual column still materializes transitive base deps.
        assert_eq!(
            query_rows(&mut s, "SELECT label FROM items WHERE id = 1"),
            vec![vec![Value::Text("#1:70".to_owned())]]
        );
        // IS NOT NULL / IS NULL filter on virtual NOT NULL column must not inspect raw NULL sentinel.
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM items WHERE subtotal IS NOT NULL ORDER BY id"
            ),
            vec![vec![Value::Int(1)], vec![Value::Int(2)]]
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM items WHERE subtotal IS NULL"),
            Vec::<Vec<Value>>::new()
        );
        // UPDATE recomputes VIRTUAL and STORED; DEFAULT on generated col is allowed.
        exec_ok(
            &mut s,
            "UPDATE items SET price = 25, subtotal = DEFAULT WHERE id = 1",
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT subtotal, total_stored, label FROM items WHERE id = 1"
            ),
            vec![vec![
                Value::Int(75),
                Value::Int(85),
                Value::Text("#1:85".to_owned()),
            ]]
        );
        // Forward reference to a later NON-generated base column is valid in MySQL 8.4.
        exec_ok(
            &mut s,
            "CREATE TABLE fwd_base (
                id INT PRIMARY KEY,
                doubled INT AS (x * 2) VIRTUAL,
                x INT NOT NULL
            )",
        );
        exec_ok(&mut s, "INSERT INTO fwd_base (id, x) VALUES (1, 7)");
        assert_eq!(
            query_scalar(&mut s, "SELECT doubled FROM fwd_base"),
            Value::Int(14)
        );

        // ANALYZE TABLE must materialize virtual columns cleanly without tripping NOT NULL.
        let analyze_rows = query_rows(&mut s, "ANALYZE TABLE items");
        assert!(!analyze_rows.is_empty());
        s.flush().unwrap();
    }

    // Reopen persistence check (virtual NOT NULL sentinel + stored values + comments).
    {
        let mut s = Session::open(dir.path()).unwrap();
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id, subtotal, total_stored, label FROM items ORDER BY id"
            ),
            vec![
                vec![
                    Value::Int(1),
                    Value::Int(75),
                    Value::Int(85),
                    Value::Text("#1:85".to_owned()),
                ],
                vec![
                    Value::Int(2),
                    Value::Int(20),
                    Value::Int(30),
                    Value::Text("#2:30".to_owned()),
                ],
            ]
        );
        let desc = query_rows(&mut s, "DESCRIBE items");
        // subtotal: Default=NULL, Extra=VIRTUAL GENERATED
        assert_eq!(desc[3][4], Value::Null);
        assert_eq!(val_to_string(&desc[3][5]), "VIRTUAL GENERATED");
        // total_stored: Default=NULL, Extra=STORED GENERATED
        assert_eq!(desc[4][4], Value::Null);
        assert_eq!(val_to_string(&desc[4][5]), "STORED GENERATED");

        let full_cols = query_rows(&mut s, "SHOW FULL COLUMNS FROM items");
        assert_eq!(val_to_string(&full_cols[5][8]), "formatted label");

        let show_create = query_rows(&mut s, "SHOW CREATE TABLE items");
        let ddl = val_to_string(&show_create[0][1]);
        assert!(
            ddl.contains("GENERATED ALWAYS AS"),
            "missing GENERATED in DDL: {ddl}"
        );
        assert!(ddl.contains("VIRTUAL"), "missing VIRTUAL in DDL: {ddl}");
        assert!(ddl.contains("STORED"), "missing STORED in DDL: {ddl}");
        assert!(
            ddl.contains("COMMENT 'formatted label'"),
            "missing COMMENT in DDL: {ddl}"
        );

        // INFORMATION_SCHEMA.COLUMNS has 22 columns in MySQL 8.4: SRS_ID is the last.
        let (is_cols, is_rows) = query_cols_and_rows(
            &mut s,
            "SELECT * FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'items' ORDER BY ORDINAL_POSITION",
        );
        assert_eq!(
            is_cols.len(),
            22,
            "IS.COLUMNS expected 22 cols: {is_cols:?}"
        );
        assert_eq!(is_cols[20], "GENERATION_EXPRESSION");
        assert!(val_to_string(&is_rows[3][17]).contains("VIRTUAL GENERATED"));
        assert!(!val_to_string(&is_rows[3][20]).is_empty());
        assert!(val_to_string(&is_rows[4][17]).contains("STORED GENERATED"));
        assert_eq!(val_to_string(&is_rows[5][19]), "formatted label");
    }
}

#[test]
fn generated_columns_errors_and_dml_enforcement() {
    let dir = TempDirGuard::new("gen_cols_errors");
    let import_dir = TempDirGuard::new("gen_cols_import_files");
    let scfg = ServerConfig::new(0, "admin", "Secret#1", "default")
        .with_data_dir(dir.path())
        .with_secure_file_priv(import_dir.path());
    let rt_cfg = RuntimeConfig::from_server_config(&scfg, None, None).unwrap();
    let mut s = Session::open(dir.path())
        .unwrap()
        .with_runtime_config(rt_cfg);

    // Functions 3763, a subquery 3102, an aggregate 1111, a window function 3593 and variables 3772,
    // as MySQL 8.4.10. It accepts only the last one, DEFAULT(a).
    for (bad_expr, code) in [
        ("NOW()", 3763),
        ("RAND()", 3763),
        ("UUID()", 3763),
        ("LAST_INSERT_ID()", 3763),
        ("USER()", 3763),
        ("DATABASE()", 3763),
        ("VERSION()", 3763),
        ("SLEEP(0)", 3763),
        ("UNIX_TIMESTAMP()", 3763),
        ("(SELECT 1)", 3102),
        ("SUM(a)", 1111),
        ("ROW_NUMBER() OVER ()", 3593),
        ("@v", 3772),
        ("@@sql_mode", 3772),
        ("DEFAULT(a)", 3763),
    ] {
        let sql = format!("CREATE TABLE bad (id INT PRIMARY KEY, a INT, g INT AS ({bad_expr}))");
        assert_err_code(&mut s, &sql, code);
    }

    // 3106: DEFAULT / AUTO_INCREMENT / ON UPDATE on generated col, VIRTUAL in PK.
    assert_err_code(
        &mut s,
        "CREATE TABLE bad (id INT PRIMARY KEY, a INT, g INT AS (a + 1) DEFAULT 0)",
        3106,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE bad (id INT PRIMARY KEY, a INT, g INT AS (a + 1) AUTO_INCREMENT)",
        3106,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE bad (id INT PRIMARY KEY, a INT, g DATETIME AS (CAST('2025-01-01' AS DATETIME)) ON UPDATE CURRENT_TIMESTAMP)",
        3106,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE bad (a INT, g INT AS (a + 1) VIRTUAL PRIMARY KEY)",
        3106,
    );

    // 3107: self-reference and forward generated-column reference.
    assert_err_code(
        &mut s,
        "CREATE TABLE bad (id INT PRIMARY KEY, g INT AS (g + 1))",
        3107,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE bad (id INT PRIMARY KEY, a INT, g1 INT AS (g2 + 1), g2 INT AS (a + 1))",
        3107,
    );

    // 3109: AUTO_INCREMENT reference.
    assert_err_code(
        &mut s,
        "CREATE TABLE bad (id INT PRIMARY KEY AUTO_INCREMENT, g INT AS (id + 1))",
        3109,
    );

    // Foreign keys: 3733 on virtual columns, 3104 where an action would write to a stored one.
    exec_ok(
        &mut s,
        "CREATE TABLE parent_fk (id INT PRIMARY KEY, v INT AS (id + 1) VIRTUAL, KEY kv (v))",
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE child_fk (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES parent_fk (v))",
        3733,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE child_fk (id INT PRIMARY KEY, a INT, g INT AS (a + 1) VIRTUAL, FOREIGN KEY (g) REFERENCES parent_fk (id))",
        3733,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE child_fk (id INT PRIMARY KEY, a INT, g INT AS (a + 1) STORED, FOREIGN KEY (g) REFERENCES parent_fk (id) ON UPDATE CASCADE)",
        3104,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE child_fk (id INT PRIMARY KEY, a INT, g INT AS (a + 1) STORED, FOREIGN KEY (g) REFERENCES parent_fk (id) ON UPDATE SET NULL)",
        3104,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE child_fk (id INT PRIMARY KEY, a INT, g INT AS (a + 1) STORED, FOREIGN KEY (g) REFERENCES parent_fk (id) ON DELETE SET NULL)",
        3104,
    );

    // 3105 across every DML path.
    exec_ok(
        &mut s,
        "CREATE TABLE g (id INT PRIMARY KEY, a INT NOT NULL, b INT AS (a * 2) STORED NOT NULL)",
    );
    exec_ok(&mut s, "INSERT INTO g (id, a) VALUES (1, 10)");
    assert_err_code(&mut s, "INSERT INTO g VALUES (2, 5, 99)", 3105);
    assert_err_code(&mut s, "INSERT INTO g (id, a, b) VALUES (2, 5, 99)", 3105);
    assert_err_code(&mut s, "INSERT INTO g (id, a, b) SELECT 2, 5, 99", 3105);
    assert_err_code(&mut s, "REPLACE INTO g VALUES (1, 5, 99)", 3105);
    assert_err_code(
        &mut s,
        "INSERT INTO g (id, a) VALUES (1, 20) ON DUPLICATE KEY UPDATE b = 99",
        3105,
    );
    assert_err_code(&mut s, "UPDATE g SET b = 99 WHERE id = 1", 3105);
    exec_ok(&mut s, "CREATE TABLE g2 (id INT PRIMARY KEY, a INT)");
    exec_ok(&mut s, "INSERT INTO g2 VALUES (1, 7)");
    assert_err_code(
        &mut s,
        "UPDATE g JOIN g2 ON g.id = g2.id SET g.b = g2.a",
        3105,
    );

    // ON DUPLICATE KEY UPDATE with DEFAULT is permitted and recomputes.
    exec_ok(
        &mut s,
        "INSERT INTO g (id, a) VALUES (1, 20) ON DUPLICATE KEY UPDATE a = 20, b = DEFAULT",
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT b FROM g WHERE id = 1"),
        Value::Int(40)
    );

    // Multi-table UPDATE on base column recomputes generated column.
    exec_ok(&mut s, "UPDATE g JOIN g2 ON g.id = g2.id SET g.a = g2.a");
    assert_eq!(
        query_scalar(&mut s, "SELECT b FROM g WHERE id = 1"),
        Value::Int(14)
    );

    // LOAD DATA: without a column list the file has a value for the generated column too, and that
    // one does not matter, nor does one in SET.
    let csv_path = import_dir.path().join("gen_load.csv");
    let load = "LOAD DATA INFILE 'gen_load.csv' INTO TABLE g FIELDS TERMINATED BY ','";
    fs::write(&csv_path, "3,11\n").unwrap();
    assert_err_code(&mut s, load, 1261);
    for (id, line, columns) in [
        (3, "3,11\n", " (id, a)"),
        (4, "4,11,5\n", ""),
        (5, "5,11,5\n", " (id, a, b)"),
        (6, "6,11\n", " (id, a) SET b = 99"),
    ] {
        fs::write(&csv_path, line).unwrap();
        exec_ok(&mut s, &format!("{load}{columns}"));
        assert_eq!(
            query_scalar(&mut s, &format!("SELECT b FROM g WHERE id = {id}")),
            Value::Int(22)
        );
    }

    // 3108: DROP COLUMN with dependent generated column.
    assert_err_code(&mut s, "ALTER TABLE g DROP COLUMN a", 3108);
}

#[test]
fn generated_columns_alter_fk_cascade_and_dump_import() {
    let dir = TempDirGuard::new("gen_cols_alter_dump");
    let dir2 = TempDirGuard::new("gen_cols_import");
    let dumped_sql;
    {
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(&mut s, "CREATE TABLE p (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO p VALUES (10), (20)");
        create_as_an_older_version(
            &mut s,
            "c",
            "(
                id INT PRIMARY KEY,
                pid INT NOT NULL,
                p_double INT AS (pid * 2) STORED,
                FOREIGN KEY (pid) REFERENCES p (id)
            )",
            rustsql::OnDeleteAction::Restrict,
            rustsql::OnDeleteAction::Cascade,
        );
        exec_ok(&mut s, "INSERT INTO c (id, pid) VALUES (1, 10)");
        // Cascading update to non-generated FK col recomputes dependent STORED generated col.
        exec_ok(&mut s, "UPDATE p SET id = 15 WHERE id = 10");
        assert_eq!(
            query_scalar(&mut s, "SELECT p_double FROM c WHERE id = 1"),
            Value::Int(30)
        );

        // ALTER TABLE ADD generated column backfills existing rows.
        exec_ok(
            &mut s,
            "ALTER TABLE c ADD COLUMN p_triple INT AS (pid * 3) STORED",
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT p_triple FROM c WHERE id = 1"),
            Value::Int(45)
        );

        // MySQL 8.4 refuses to rename a column that a generated column reads.
        assert_err_code(&mut s, "ALTER TABLE c RENAME COLUMN pid TO parent_id", 3108);
        assert_err_code(
            &mut s,
            "ALTER TABLE c CHANGE COLUMN pid parent_id INT NOT NULL",
            3108,
        );
        exec_ok(
            &mut s,
            "ALTER TABLE c DROP COLUMN p_triple, DROP COLUMN p_double, RENAME COLUMN pid TO ref_id",
        );
        // MySQL does not add such a column next to the cascading key, which therefore goes first.
        assert_err_code(
            &mut s,
            "ALTER TABLE c ADD COLUMN p_double INT AS (ref_id * 2) STORED",
            1215,
        );
        exec_ok(&mut s, "ALTER TABLE c DROP FOREIGN KEY c_ibfk_1");
        exec_ok(
            &mut s,
            "ALTER TABLE c ADD COLUMN p_double INT AS (ref_id * 2) STORED, \
             ADD COLUMN p_triple INT AS (ref_id * 3) STORED, \
             ADD COLUMN tag VARCHAR(32) AS (CONCAT('P', ref_id)) VIRTUAL",
        );
        assert_eq!(
            query_rows(&mut s, "SELECT ref_id, p_double, p_triple, tag FROM c"),
            vec![vec![
                Value::Int(15),
                Value::Int(30),
                Value::Int(45),
                Value::Text("P15".to_owned()),
            ]]
        );
        // DROP generated column works once unreferenced.
        exec_ok(&mut s, "ALTER TABLE c DROP COLUMN p_triple");
        dumped_sql = s.with_catalog_mut(export_logical_sql).unwrap();
        assert!(
            !dumped_sql.contains("INSERT INTO `c` (`id`, `ref_id`, `p_double`"),
            "dump must omit generated cols from INSERT list: {dumped_sql}"
        );
    }

    // Re-import logical dump into a fresh data dir and verify equality.
    {
        let mut s2 = Session::open(dir2.path()).unwrap();
        import_logical_sql(&mut s2, &dumped_sql).unwrap();
        assert_eq!(
            query_rows(&mut s2, "SELECT id, ref_id, p_double, tag FROM c"),
            vec![vec![
                Value::Int(1),
                Value::Int(15),
                Value::Int(30),
                Value::Text("P15".to_owned()),
            ]]
        );
    }
}

#[test]
fn prefix_indexes_text_blob_unique_unicode_bounds_and_metadata() {
    let dir = TempDirGuard::new("prefix_idx");
    {
        let mut s = Session::open(dir.path()).unwrap();
        // Error checks: 1170 without prefix length, 3152 for JSON, 1089 for invalid sub_part, 1071 key too long.
        assert_err_code(
            &mut s,
            "CREATE TABLE bad (id INT PRIMARY KEY, body TEXT, KEY kb (body))",
            1170,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad (id INT PRIMARY KEY, doc JSON, KEY kd (doc))",
            3152,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad (id INT PRIMARY KEY, s VARCHAR(10), KEY ks (s(0)))",
            1391,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad (id INT PRIMARY KEY, s VARCHAR(10), KEY ks (s(11)))",
            1089,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad (id INT PRIMARY KEY, n INT, KEY kn (n(4)))",
            1089,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad (id INT PRIMARY KEY, body TEXT, KEY kb (body(2000)))",
            1071,
        );

        // TEXT & BLOB prefix indexes + UNIQUE prefix + Unicode char truncation + collation.
        exec_ok(
            &mut s,
            "CREATE TABLE docs (
                id INT PRIMARY KEY,
                code VARCHAR(32) COLLATE utf8mb4_0900_ai_ci,
                title VARCHAR(64) COLLATE utf8mb4_bin,
                body TEXT,
                raw_bin BLOB,
                UNIQUE KEY uk_code (code(4)),
                KEY idx_title (title(3)),
                KEY idx_body (body(8)),
                KEY idx_bin (raw_bin(4))
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO docs VALUES
                (1, 'abcd111', 'éééa', 'hello world one', X'01020304AA'),
                (2, 'abce222', 'éééb', 'hello world two', X'01020305BB'),
                (3, 'zzzz333', 'abca', 'alpha beta', X'AABBCCDD01'),
                (4, NULL, 'abcb', 'alpha gamma', NULL),
                (5, NULL, 'abcc', 'zulu', NULL)",
        );
        // UNIQUE prefix rejects case-insensitive collision on first 4 chars, allows multiple NULLs.
        assert_err_code(
            &mut s,
            "INSERT INTO docs VALUES (6, 'ABCD999', 'zzz', 'x', NULL)",
            1062,
        );
        // Trap #2: col > v, col < v, LIKE 'abc%' must return exact rows (residual WHERE always runs).
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM docs WHERE title > 'éééa' ORDER BY id"
            ),
            vec![vec![Value::Int(2)]]
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM docs WHERE title < 'éééb' ORDER BY id"
            ),
            vec![
                vec![Value::Int(1)],
                vec![Value::Int(3)],
                vec![Value::Int(4)],
                vec![Value::Int(5)],
            ]
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM docs WHERE title LIKE 'abc%' ORDER BY id"
            ),
            vec![
                vec![Value::Int(3)],
                vec![Value::Int(4)],
                vec![Value::Int(5)]
            ]
        );
        // Trap #3: UniqueIndexConst on unique prefix index must still evaluate residual WHERE.
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM docs WHERE code = 'abcd999'"),
            Vec::<Vec<Value>>::new()
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM docs WHERE code = 'ABCD111'"),
            vec![vec![Value::Int(1)]]
        );
        // Trap #4 & #5: COUNT(*) and ORDER BY must stay accurate on prefix index.
        assert_eq!(
            query_scalar(&mut s, "SELECT COUNT(*) FROM docs WHERE title >= 'abc'"),
            Value::BigInt(5)
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT title FROM docs WHERE title LIKE 'abc%' ORDER BY title DESC"
            ),
            vec![
                vec![Value::Text("abcc".to_owned())],
                vec![Value::Text("abcb".to_owned())],
                vec![Value::Text("abca".to_owned())],
            ]
        );
        // Trap #7: Join against unique prefix index must not treat prefix hit as exact match.
        exec_ok(
            &mut s,
            "CREATE TABLE probe (id INT PRIMARY KEY, k VARCHAR(32) COLLATE utf8mb4_0900_ai_ci)",
        );
        exec_ok(
            &mut s,
            "INSERT INTO probe VALUES (1, 'abcd111'), (2, 'abcd999')",
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT p.id, d.id FROM probe p JOIN docs d ON d.code = p.k ORDER BY p.id"
            ),
            vec![vec![Value::Int(1), Value::Int(1)]]
        );
        // MODIFY column type to TEXT succeeds when index uses a prefix length.
        exec_ok(&mut s, "ALTER TABLE docs MODIFY COLUMN body TEXT NOT NULL");
        // Check SHOW INDEXES and IS.STATISTICS Sub_part.
        let idxs = query_rows(&mut s, "SHOW INDEXES FROM docs");
        let code_idx = idxs
            .iter()
            .find(|r| val_to_string(&r[2]) == "uk_code")
            .expect("uk_code in SHOW INDEXES");
        assert_eq!(code_idx[7], Value::BigInt(4));

        let stats = query_rows(
            &mut s,
            "SELECT INDEX_NAME, SUB_PART FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_NAME = 'docs' AND INDEX_NAME = 'idx_body'",
        );
        assert_eq!(
            stats,
            vec![vec![Value::Text("idx_body".to_owned()), Value::BigInt(8)]]
        );

        s.flush().unwrap();
    }

    // Reopen persistence check.
    {
        let mut s = Session::open(dir.path()).unwrap();
        assert_err_code(
            &mut s,
            "INSERT INTO docs VALUES (6, 'abcd888', 'z', 'z', NULL)",
            1062,
        );
        let ddl = val_to_string(&query_rows(&mut s, "SHOW CREATE TABLE docs")[0][1]);
        assert!(ddl.contains("`code`(4)"), "missing prefix in DDL: {ddl}");
        assert!(
            ddl.contains("`body`(8)"),
            "missing TEXT prefix in DDL: {ddl}"
        );
    }
}

#[test]
fn functional_indexes_explain_order_alter_and_dump() {
    let dir = TempDirGuard::new("func_idx");
    let dir2 = TempDirGuard::new("func_idx_import");
    let dumped_sql;
    {
        let mut s = Session::open(dir.path()).unwrap();
        // The codes of MySQL 8.4.10: 3762 (only a column), 3753 (JSON), 3757 (BLOB), 3758 (function),
        // 3754 (AUTO_INCREMENT).
        exec_ok(
            &mut s,
            "CREATE TABLE bad_base (id INT PRIMARY KEY AUTO_INCREMENT, s VARCHAR(32), b BLOB, doc JSON)",
        );
        assert_err_code(&mut s, "CREATE INDEX ix ON bad_base ((s))", 3762);
        assert_err_code(&mut s, "CREATE INDEX ix ON bad_base ((doc))", 3762);
        assert_err_code(
            &mut s,
            "CREATE INDEX ix ON bad_base ((JSON_EXTRACT(doc, '$.sku')))",
            3753,
        );
        assert_err_code(
            &mut s,
            "CREATE INDEX ix ON bad_base ((CONCAT(b, 'x')))",
            3757,
        );
        assert_err_code(&mut s, "CREATE INDEX ix ON bad_base ((RAND()))", 3758);
        assert_err_code(&mut s, "CREATE INDEX ix ON bad_base ((id + 1))", 3754);

        // Create functional indexes: LOWER(email), JSON CAST, arithmetic (a + b).
        exec_ok(
            &mut s,
            "CREATE TABLE users (
                id INT PRIMARY KEY,
                email VARCHAR(64) COLLATE utf8mb4_bin,
                a INT NOT NULL,
                b INT NOT NULL,
                doc JSON,
                UNIQUE KEY uk_email_lower ((LOWER(email))),
                KEY idx_sku ((CAST(doc->>'$.sku' AS CHAR(64)))),
                KEY idx_sum ((a + b))
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO users VALUES
                (1, 'Alice@Example.com', 10, 5, '{\"sku\":\"SKU-1\"}'),
                (2, 'Bob@Example.com', 20, 2, '{\"sku\":\"SKU-2\"}'),
                (3, NULL, 3, 4, '{\"sku\":\"SKU-3\"}'),
                (4, NULL, 1, 2, NULL)",
        );
        // UNIQUE functional index rejects case-colliding email and permits multiple NULLs.
        assert_err_code(
            &mut s,
            "INSERT INTO users VALUES (5, 'alice@example.com', 1, 1, NULL)",
            1062,
        );
        // EXPLAIN hits functional indexes!
        let exp_email = explain_text(
            &mut s,
            "EXPLAIN SELECT id FROM users WHERE LOWER(email) = 'bob@example.com'",
        );
        assert!(
            exp_email.contains("uk_email_lower"),
            "expected uk_email_lower in EXPLAIN: {exp_email}"
        );
        assert_eq!(
            query_scalar(
                &mut s,
                "SELECT id FROM users WHERE LOWER(email) = 'bob@example.com'"
            ),
            Value::Int(2)
        );
        let exp_sku = explain_text(
            &mut s,
            "EXPLAIN SELECT id FROM users WHERE CAST(doc->>'$.sku' AS CHAR(64)) = 'SKU-1'",
        );
        assert!(
            exp_sku.contains("idx_sku"),
            "expected idx_sku in EXPLAIN: {exp_sku}"
        );
        let exp_sum = explain_text(&mut s, "EXPLAIN SELECT id FROM users WHERE a + b > 10");
        assert!(
            exp_sum.contains("idx_sum"),
            "expected idx_sum in EXPLAIN: {exp_sum}"
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM users WHERE a + b > 10 ORDER BY a + b ASC"
            ),
            vec![vec![Value::Int(1)], vec![Value::Int(2)]]
        );
        // 3837: DROP COLUMN referenced by functional index.
        assert_err_code(&mut s, "ALTER TABLE users DROP COLUMN email", 3837);
        assert_err_code(&mut s, "ALTER TABLE users DROP COLUMN a", 3837);

        // SHOW INDEXES & IS.STATISTICS expose Column_name = NULL and Expression.
        let idxs = query_rows(&mut s, "SHOW INDEXES FROM users");
        let email_ix = idxs
            .iter()
            .find(|r| val_to_string(&r[2]) == "uk_email_lower")
            .expect("uk_email_lower present");
        assert_eq!(email_ix[4], Value::Null);
        assert!(
            val_to_string(&email_ix[14])
                .to_ascii_lowercase()
                .contains("lower"),
            "missing expression in SHOW INDEXES: {email_ix:?}"
        );
        let is_stats = query_rows(
            &mut s,
            "SELECT COLUMN_NAME, EXPRESSION FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_NAME = 'users' AND INDEX_NAME = 'idx_sum'",
        );
        assert_eq!(is_stats.len(), 1);
        assert_eq!(is_stats[0][0], Value::Null);
        assert!(val_to_string(&is_stats[0][1]).contains('+'));

        // MySQL 8.4 refuses to rename a column that a functional index reads.
        assert_err_code(
            &mut s,
            "ALTER TABLE users RENAME COLUMN email TO mail",
            3837,
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE users CHANGE COLUMN a x INT NOT NULL",
            3837,
        );
        exec_ok(
            &mut s,
            "ALTER TABLE users DROP INDEX uk_email_lower, DROP INDEX idx_sum, \
             RENAME COLUMN email TO mail, CHANGE COLUMN a x INT NOT NULL, \
             ADD UNIQUE KEY uk_email_lower ((LOWER(mail))), ADD KEY idx_sum ((x + b))",
        );
        assert_err_code(
            &mut s,
            "INSERT INTO users VALUES (6, 'bob@example.com', 1, 1, NULL)",
            1062,
        );
        assert_eq!(
            query_scalar(
                &mut s,
                "SELECT id FROM users WHERE LOWER(mail) = 'alice@example.com'"
            ),
            Value::Int(1)
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM users WHERE x + b = 22"),
            vec![vec![Value::Int(2)]]
        );
        s.flush().unwrap();
        dumped_sql = s.with_catalog_mut(export_logical_sql).unwrap();
    }

    // Reopen persistence.
    {
        let mut s = Session::open(dir.path()).unwrap();
        assert_err_code(
            &mut s,
            "INSERT INTO users VALUES (6, 'ALICE@EXAMPLE.COM', 1, 1, NULL)",
            1062,
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM users WHERE x + b = 7"),
            Value::Int(3)
        );
    }

    // Dump / import round-trip.
    {
        let mut s2 = Session::open(dir2.path()).unwrap();
        import_logical_sql(&mut s2, &dumped_sql).unwrap();
        assert_eq!(
            query_scalar(
                &mut s2,
                "SELECT id FROM users WHERE LOWER(mail) = 'bob@example.com'"
            ),
            Value::Int(2)
        );
        assert_eq!(
            query_rows(&mut s2, "SELECT id FROM users WHERE x + b = 15"),
            vec![vec![Value::Int(1)]]
        );
    }
}

#[test]
fn catalog_v10_to_v11_upgrade_preserves_data() {
    let dir = TempDirGuard::new("v10_to_v11");
    let pre_digests;
    {
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(
            &mut s,
            "CREATE TABLE legacy_v10 (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL)",
        );
        exec_ok(
            &mut s,
            "INSERT INTO legacy_v10 VALUES (1, 'alpha'), (2, 'beta')",
        );
        pre_digests = s.with_catalog_mut(compute_table_digests).unwrap();
        s.flush().unwrap();
    }

    // Downgrade persisted catalog page from V12 -> authentic V10.
    {
        let db_path = dir.path().join(DB_FILE_NAME);
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&db_path)
            .unwrap();
        let total_pages = (f.metadata().unwrap().len() / (PAGE_SIZE as u64)) as u32;
        let mut sb_buf = [0u8; PAGE_SIZE];
        f.read_exact(&mut sb_buf).unwrap();
        let sb = Superblock::decode_and_verify(&sb_buf, total_pages).unwrap();
        let cat_pid = sb.catalog_root_page;
        let cat_off = u64::from(cat_pid) * (PAGE_SIZE as u64);
        f.seek(SeekFrom::Start(cat_off)).unwrap();
        let mut cat_page = [0u8; PAGE_SIZE];
        f.read_exact(&mut cat_page).unwrap();
        let mut hdr = PageHeader::decode(&cat_page, cat_pid).unwrap();
        let old_len = hdr.aux0 as usize;
        let payload = &cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 12);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes());

        let v10_len = old_len - 4;
        let mut v10 = payload[..v10_len].to_vec();
        v10[0..4].copy_from_slice(&10u32.to_le_bytes());
        hdr.aux0 = v10.len() as u32;
        hdr.aux2 = v10.len() as u32;
        hdr.encode(&mut cat_page[..PAGE_HEADER_SIZE]);
        cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + v10.len()].copy_from_slice(&v10);
        cat_page[PAGE_HEADER_SIZE + v10.len()..PAGE_SIZE].fill(0);
        stamp_page_checksum(&mut cat_page);
        f.seek(SeekFrom::Start(cat_off)).unwrap();
        f.write_all(&cat_page).unwrap();
        f.sync_all().unwrap();
    }

    // Reopen V10 DB, verify data + digests, then write a V11 feature and reopen again.
    {
        let mut s = Session::open(dir.path()).unwrap();
        assert_eq!(
            s.with_catalog_mut(compute_table_digests).unwrap(),
            pre_digests
        );
        exec_ok(
            &mut s,
            "CREATE TABLE modern_v11 (id INT PRIMARY KEY, n INT, g INT AS (n * 2) VIRTUAL COMMENT 'twice')",
        );
        exec_ok(&mut s, "INSERT INTO modern_v11 (id, n) VALUES (1, 21)");
        s.flush().unwrap();
    }
    {
        let mut s = Session::open(dir.path()).unwrap();
        assert_eq!(
            query_scalar(&mut s, "SELECT g FROM modern_v11 WHERE id = 1"),
            Value::Int(42)
        );
        let desc = query_rows(&mut s, "SHOW FULL COLUMNS FROM modern_v11");
        assert_eq!(val_to_string(&desc[2][8]), "twice");
    }
}

// ============================================================================
// Block I2: FULLTEXT Inverted Indexes & MATCH ... AGAINST
// ============================================================================

fn run_fulltext_core_suite(s: &mut Session, label: &str) {
    // Contextual keywords remain usable as unquoted identifiers.
    exec_ok(
        s,
        "CREATE TABLE ctx_kw (id INT PRIMARY KEY, against INT, language INT, mode INT, boolean INT, expansion INT)",
    );
    exec_ok(s, "DROP TABLE ctx_kw");

    exec_ok(
        s,
        "CREATE TABLE articles (
            id INT PRIMARY KEY,
            title VARCHAR(200),
            body TEXT,
            cat VARCHAR(32),
            FULLTEXT KEY ft_tb (title, body)
        )",
    );
    exec_ok(
        s,
        "INSERT INTO articles (id, title, body) VALUES
            (1, 'Rust Database', 'fast storage engine with rust transactions and rust indexes'),
            (2, 'Cooking Pasta', 'boil water add the tomato sauce with basil'),
            (3, 'Rust Search', 'fulltext inverted index for fast search queries'),
            (4, 'Database Theory', 'relational algebra and transaction isolation'),
            (5, 'Null Doc', NULL),
            (6, 'the and for', 'is it to be or in on')",
    );

    // 1. NATURAL LANGUAGE MODE BM25 ranking + order-insensitive column match.
    let rows = query_rows(
        s,
        "SELECT id, MATCH(body, title) AGAINST('rust') AS score
         FROM articles
         WHERE MATCH(title, body) AGAINST('rust')
         ORDER BY score DESC",
    );
    let ids: Vec<i64> = rows
        .iter()
        .map(|r| match r[0] {
            Value::Int(i) => i64::from(i),
            _ => panic!("expected int id in {label}"),
        })
        .collect();
    assert_eq!(
        ids,
        vec![1, 3],
        "{label}: rust should rank doc 1 above doc 3"
    );
    let s1 = match rows[0][1] {
        Value::Float(f) => f,
        _ => panic!("expected float score in {label}"),
    };
    let s3 = match rows[1][1] {
        Value::Float(f) => f,
        _ => panic!("expected float score in {label}"),
    };
    assert!(
        s1 > s3 && s3 > 0.0,
        "{label}: expected s1 ({s1}) > s3 ({s3}) > 0"
    );

    // 2. Stopwords & short tokens (< 3 chars) produce 0 matches.
    let sw = query_rows(
        s,
        "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('the to is a of')",
    );
    assert!(
        sw.is_empty(),
        "{label}: stopword-only query must match 0 rows"
    );

    // 3. NULL query scores 0 (falsy in WHERE).
    assert_eq!(
        query_scalar(
            s,
            "SELECT MATCH(title, body) AGAINST(NULL) FROM articles WHERE id = 1"
        ),
        Value::Float(0.0),
        "{label}"
    );
    assert!(
        query_rows(
            s,
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST(NULL)"
        )
        .is_empty(),
        "{label}"
    );

    // 4. Prepared statement parameter (`AGAINST (?)`).
    let prep_rows = match s
        .execute_with_params(
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST (?) ORDER BY id",
            &[Value::Text("inverted".to_owned())],
        )
        .unwrap()
    {
        QueryOutput::Rows { rows, .. } => rows,
        QueryOutput::Exec { .. } => panic!("expected Rows"),
    };
    assert_eq!(prep_rows, vec![vec![Value::Int(3)]], "{label}");
    let prep_null = match s
        .execute_with_params(
            "SELECT MATCH(title, body) AGAINST (?) FROM articles WHERE id = 1",
            &[Value::Null],
        )
        .unwrap()
    {
        QueryOutput::Rows { rows, .. } => rows,
        QueryOutput::Exec { .. } => panic!("expected Rows"),
    };
    assert_eq!(prep_null, vec![vec![Value::Float(0.0)]], "{label}");

    // 5. QUERY EXPANSION finds doc 4 ("transaction"/"database") from doc 1's pass-1 terms!
    let qe_rows = query_rows(
        s,
        "SELECT id FROM articles
         WHERE MATCH(title, body) AGAINST('rust' IN NATURAL LANGUAGE MODE WITH QUERY EXPANSION)
         ORDER BY id",
    );
    let qe_ids: Vec<i64> = qe_rows
        .iter()
        .map(|r| match r[0] {
            Value::Int(i) => i64::from(i),
            _ => panic!("expected int"),
        })
        .collect();
    assert!(
        qe_ids.contains(&1) && qe_ids.contains(&3) && qe_ids.contains(&4),
        "{label}: qe_ids={qe_ids:?}"
    );
    assert!(
        !qe_ids.contains(&2),
        "{label}: cooking doc must not match QE"
    );

    // 6. BOOLEAN MODE: +word, -word, word*, "exact phrase" (no cross-column match!), +"phrase", -"phrase", prohibited-only.
    let bm_req = query_rows(
        s,
        "SELECT id FROM articles
         WHERE MATCH(title, body) AGAINST('+rust -inverted' IN BOOLEAN MODE)
         ORDER BY id",
    );
    assert_eq!(bm_req, vec![vec![Value::Int(1)]], "{label}");

    let bm_wild = query_rows(
        s,
        "SELECT id FROM articles
         WHERE MATCH(title, body) AGAINST('+transact*' IN BOOLEAN MODE)
         ORDER BY id",
    );
    assert_eq!(
        bm_wild,
        vec![vec![Value::Int(1)], vec![Value::Int(4)]],
        "{label}"
    );

    // Cross-column phrase check: doc 1 has title='Rust Database', body='fast storage...'
    // -> `"database fast"` spans title->body and MUST NOT match doc 1!
    let bm_cross = query_rows(
        s,
        "SELECT id FROM articles
         WHERE MATCH(title, body) AGAINST('\"database fast\"' IN BOOLEAN MODE)",
    );
    assert!(
        bm_cross.is_empty(),
        "{label}: cross-column phrase must not match: {bm_cross:?}"
    );

    let bm_phrase = query_rows(
        s,
        "SELECT id FROM articles
         WHERE MATCH(title, body) AGAINST('+\"storage engine\"' IN BOOLEAN MODE)",
    );
    assert_eq!(bm_phrase, vec![vec![Value::Int(1)]], "{label}");

    let bm_neg_phrase = query_rows(
        s,
        "SELECT id FROM articles
         WHERE MATCH(title, body) AGAINST('+fast -\"storage engine\"' IN BOOLEAN MODE)",
    );
    assert_eq!(bm_neg_phrase, vec![vec![Value::Int(3)]], "{label}");

    let bm_only_neg = query_rows(
        s,
        "SELECT id FROM articles
         WHERE MATCH(title, body) AGAINST('-rust' IN BOOLEAN MODE)",
    );
    assert!(
        bm_only_neg.is_empty(),
        "{label}: prohibited-only query must return empty"
    );

    // 7. EXPLAIN reports type='fulltext', key='ft_tb', possible_keys contains 'ft_tb'.
    let exp_trad = query_rows(
        s,
        "EXPLAIN SELECT id FROM articles WHERE MATCH(title, body) AGAINST('rust')",
    );
    assert_eq!(
        val_to_string(&exp_trad[0][4]),
        "fulltext",
        "{label}: {exp_trad:?}"
    );
    assert!(
        val_to_string(&exp_trad[0][5]).contains("ft_tb"),
        "{label}: {exp_trad:?}"
    );
    assert_eq!(
        val_to_string(&exp_trad[0][6]),
        "ft_tb",
        "{label}: {exp_trad:?}"
    );

    let exp_tree = explain_text(
        s,
        "EXPLAIN FORMAT=TREE SELECT id FROM articles WHERE MATCH(title, body) AGAINST('rust' IN BOOLEAN MODE)",
    );
    assert!(
        exp_tree.contains("Fulltext index search") && exp_tree.contains("ft_tb"),
        "{label}: {exp_tree}"
    );

    let exp_json = explain_text(
        s,
        "EXPLAIN FORMAT=JSON SELECT id FROM articles WHERE MATCH(title, body) AGAINST('rust')",
    );
    assert!(
        exp_json.contains("\"access_type\": \"fulltext\"") && exp_json.contains("ft_tb"),
        "{label}: {exp_json}"
    );

    // 8. JOINs, CTEs, subqueries.
    exec_ok(
        s,
        "CREATE TABLE authors (id INT PRIMARY KEY, name VARCHAR(64))",
    );
    exec_ok(s, "INSERT INTO authors VALUES (1, 'Alice'), (3, 'Bob')");
    let joined = query_rows(
        s,
        "SELECT a.name FROM articles d JOIN authors a ON d.id = a.id
         WHERE MATCH(d.title, d.body) AGAINST('rust')
         ORDER BY a.name",
    );
    assert_eq!(
        joined,
        vec![
            vec![Value::Text("Alice".to_owned())],
            vec![Value::Text("Bob".to_owned())]
        ],
        "{label}"
    );
    let cte = query_rows(
        s,
        "WITH hits AS (SELECT id FROM articles WHERE MATCH(title, body) AGAINST('inverted'))
         SELECT id FROM hits",
    );
    assert_eq!(cte, vec![vec![Value::Int(3)]], "{label}");

    // 9. Incremental DML: UPDATE (indexed col, non-indexed col, PK change), REPLACE, UPSERT, DELETE.
    exec_ok(s, "UPDATE articles SET cat = 'tech' WHERE id = 1"); // non-indexed no-op
    exec_ok(
        s,
        "UPDATE articles SET body = 'completely different astronomy galaxy' WHERE id = 3",
    );
    let after_upd = query_rows(
        s,
        "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('galaxy')",
    );
    assert_eq!(after_upd, vec![vec![Value::Int(3)]], "{label}");
    let old_gone = query_rows(
        s,
        "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('inverted')",
    );
    assert!(old_gone.is_empty(), "{label}");

    // PK update on clustered table updates locator cleanly.
    exec_ok(s, "UPDATE articles SET id = 30 WHERE id = 3");
    assert_eq!(
        query_rows(
            s,
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('galaxy')"
        ),
        vec![vec![Value::Int(30)]],
        "{label}"
    );

    exec_ok(
        s,
        "REPLACE INTO articles VALUES (30, 'Replaced', 'quantum mechanics waves', 'sci')",
    );
    assert!(
        query_rows(
            s,
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('galaxy')"
        )
        .is_empty(),
        "{label}"
    );
    assert_eq!(
        query_rows(
            s,
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('quantum')"
        ),
        vec![vec![Value::Int(30)]],
        "{label}"
    );

    exec_ok(
        s,
        "INSERT INTO articles VALUES (30, 'Upsert', 'volcano magma lava', 'geo')
         ON DUPLICATE KEY UPDATE title = 'Upsert', body = 'volcano magma lava'",
    );
    assert!(
        query_rows(
            s,
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('quantum')"
        )
        .is_empty(),
        "{label}"
    );
    assert_eq!(
        query_rows(
            s,
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('volcano')"
        ),
        vec![vec![Value::Int(30)]],
        "{label}"
    );

    exec_ok(s, "DELETE FROM articles WHERE id = 30");
    assert!(
        query_rows(
            s,
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('volcano')"
        )
        .is_empty(),
        "{label}"
    );

    // 10. Verify ANALYZE TABLE skips FULLTEXT cleanly, and metadata shows Index_type='FULLTEXT', Collation=NULL.
    let _ = query_rows(s, "ANALYZE TABLE articles");
    let show_idx = query_rows(s, "SHOW INDEXES FROM articles");
    let ft_idx_rows: Vec<&Vec<Value>> = show_idx
        .iter()
        .filter(|r| val_to_string(&r[2]) == "ft_tb")
        .collect();
    assert_eq!(ft_idx_rows.len(), 2, "{label}: {show_idx:?}");
    for r in ft_idx_rows {
        assert_eq!(r[5], Value::Null, "{label}: Collation must be NULL: {r:?}");
        assert_eq!(
            val_to_string(&r[10]),
            "FULLTEXT",
            "{label}: Index_type: {r:?}"
        );
    }
    let is_stats = query_rows(
        s,
        "SELECT INDEX_TYPE, COLLATION FROM INFORMATION_SCHEMA.STATISTICS
         WHERE TABLE_NAME = 'articles' AND INDEX_NAME = 'ft_tb'",
    );
    assert_eq!(is_stats.len(), 2, "{label}");
    for r in is_stats {
        assert_eq!(r[0], Value::Text("FULLTEXT".to_owned()), "{label}");
        assert_eq!(r[1], Value::Null, "{label}");
    }
    let create_ddl = val_to_string(&query_rows(s, "SHOW CREATE TABLE articles")[0][1]);
    assert!(
        create_ddl.contains("FULLTEXT KEY `ft_tb`"),
        "{label}: {create_ddl}"
    );

    // 11. Single-row table BM25 score strictly > 0.
    exec_ok(s, "CREATE TABLE solo (id INT PRIMARY KEY, body TEXT)");
    exec_ok(
        s,
        "INSERT INTO solo VALUES (1, 'singleton rustacean document')",
    );
    // Create FULLTEXT index on an already-populated table!
    exec_ok(s, "CREATE FULLTEXT INDEX ft_solo ON solo (body)");
    let solo_score = query_scalar(
        s,
        "SELECT MATCH(body) AGAINST('rustacean') FROM solo WHERE id = 1",
    );
    match solo_score {
        Value::Float(f) => assert!(f > 0.0, "{label}: single-row score must be > 0, got {f}"),
        other => panic!("{label}: expected Float score, got {other:?}"),
    }

    // 12. ALTER TABLE ADD FULLTEXT, TRUNCATE, DROP INDEX.
    exec_ok(
        s,
        "CREATE TABLE alt_ft (id INT PRIMARY KEY, note VARCHAR(100))",
    );
    exec_ok(
        s,
        "INSERT INTO alt_ft VALUES (1, 'hello nebula'), (2, 'hello galaxy')",
    );
    exec_ok(s, "ALTER TABLE alt_ft ADD FULLTEXT KEY ft_note (note)");
    assert_eq!(
        query_rows(
            s,
            "SELECT id FROM alt_ft WHERE MATCH(note) AGAINST('nebula')"
        ),
        vec![vec![Value::Int(1)]],
        "{label}"
    );
    exec_ok(s, "TRUNCATE TABLE alt_ft");
    assert!(
        query_rows(
            s,
            "SELECT id FROM alt_ft WHERE MATCH(note) AGAINST('nebula')"
        )
        .is_empty(),
        "{label}"
    );
    exec_ok(s, "DROP INDEX ft_note ON alt_ft");
    assert_err_code(
        s,
        "SELECT id FROM alt_ft WHERE MATCH(note) AGAINST('nebula')",
        1191,
    );

    // 13. Verify integrity on persistent catalogs.
    let _ = s
        .with_catalog_mut(|c| c.verify_integrity().map_err(rustsql::SqlError::from))
        .unwrap();

    // Clean up for potential re-run or dump checks.
    exec_ok(s, "DROP TABLE authors");
    exec_ok(s, "DROP TABLE alt_ft");
}

#[test]
fn fulltext_all_four_backends() {
    // Backend 1: InMemory
    let mut mem = Session::new();
    run_fulltext_core_suite(&mut mem, "in_memory");

    // Backend 2: Persistent (+ reopen)
    let dir_p = TempDirGuard::new("ft_persistent");
    {
        let mut p = Session::open(dir_p.path()).unwrap();
        run_fulltext_core_suite(&mut p, "persistent");
        p.flush().unwrap();
        let stats = p
            .with_catalog_mut(|c| c.verify_integrity().map_err(rustsql::SqlError::from))
            .unwrap()
            .expect("persistent stats");
        assert!(stats.index_stats["articles"].contains_key("ft_tb"));
    }
    {
        let mut p2 = Session::open(dir_p.path()).unwrap();
        assert_eq!(
            query_rows(
                &mut p2,
                "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('rust')"
            ),
            vec![vec![Value::Int(1)]],
            "reopened persistent FULLTEXT search"
        );
        let _ = p2
            .with_catalog_mut(|c| c.verify_integrity().map_err(rustsql::SqlError::from))
            .unwrap();
    }

    // Backend 3: Concurrent InMemory
    let sc_mem = rustsql::SharedCatalog::new();
    let mut cm = Session::with_shared_catalog(SessionConfig::default(), sc_mem);
    run_fulltext_core_suite(&mut cm, "concurrent_in_memory");

    // Backend 4: Concurrent Persistent
    let dir_cp = TempDirGuard::new("ft_concurrent_persistent");
    let sc_p = rustsql::SharedCatalog::open(dir_cp.path()).unwrap();
    let mut cp = Session::with_shared_catalog(SessionConfig::default(), sc_p.clone());
    run_fulltext_core_suite(&mut cp, "concurrent_persistent");
    cp.flush().unwrap();
    drop(cp);
    drop(sc_p);
    let mut cp_reopen = Session::open(dir_cp.path()).unwrap();
    assert_eq!(
        query_rows(
            &mut cp_reopen,
            "SELECT id FROM articles WHERE MATCH(title, body) AGAINST('rust')"
        ),
        vec![vec![Value::Int(1)]],
        "reopened concurrent persistent FULLTEXT search"
    );
}

#[test]
fn fulltext_errors_and_restrictions() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE t (
            id INT PRIMARY KEY,
            title VARCHAR(64),
            body TEXT,
            bin_col VARBINARY(64),
            blob_col BLOB,
            vgen VARCHAR(64) AS (UPPER(title)) VIRTUAL,
            sgen VARCHAR(64) AS (UPPER(title)) STORED,
            FULLTEXT KEY ft_tb (title, body)
        )",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE other (id INT PRIMARY KEY, note TEXT, FULLTEXT (note))",
    );
    exec_ok(&mut s, "CREATE VIEW v_t AS SELECT id, title, body FROM t");

    // 1191: subset, also through a view; 1210: columns of two tables; 1054: no table.
    assert_err_code(
        &mut s,
        "SELECT id FROM t WHERE MATCH(title) AGAINST('x')",
        1191,
    );
    assert_err_code(
        &mut s,
        "SELECT t.id FROM t JOIN other ON t.id = other.id WHERE MATCH(t.title, other.note) AGAINST('x')",
        1210,
    );
    assert_err_code(
        &mut s,
        "SELECT id FROM v_t WHERE MATCH(title) AGAINST('x')",
        1191,
    );
    assert!(
        query_rows(
            &mut s,
            "SELECT id FROM v_t WHERE MATCH(title, body) AGAINST('x')"
        )
        .is_empty()
    );
    assert_err_code(&mut s, "SELECT MATCH(title, body) AGAINST('x')", 1054);

    // 1283: non-string columns.
    assert_err_code(&mut s, "CREATE FULLTEXT INDEX ft_id ON t (id)", 1283);
    assert_err_code(&mut s, "CREATE FULLTEXT INDEX ft_bin ON t (bin_col)", 1283);
    assert_err_code(
        &mut s,
        "CREATE FULLTEXT INDEX ft_blob ON t (blob_col)",
        1283,
    );

    // 3106: VIRTUAL generated column rejected in FULLTEXT; STORED allowed.
    assert_err_code(&mut s, "CREATE FULLTEXT INDEX ft_vgen ON t (vgen)", 3106);
    exec_ok(&mut s, "CREATE FULLTEXT INDEX ft_sgen ON t (sgen)");
    exec_ok(
        &mut s,
        "INSERT INTO t (id, title, body) VALUES (1, 'hello', 'world')",
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id FROM t WHERE MATCH(sgen) AGAINST('hello')"
        ),
        vec![vec![Value::Int(1)]]
    );

    // 1221: UNIQUE FULLTEXT, FULLTEXT UNIQUE.
    assert_err_code(
        &mut s,
        "CREATE UNIQUE FULLTEXT INDEX bad1 ON t (body)",
        1221,
    );
    assert_err_code(
        &mut s,
        "CREATE FULLTEXT UNIQUE INDEX bad2 ON t (body)",
        1221,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE bad3 (id INT PRIMARY KEY, body TEXT, UNIQUE FULLTEXT (body))",
        1221,
    );

    // 3759: functional key part on FULLTEXT, after 3757 for one that gives a TEXT.
    assert_err_code(
        &mut s,
        "CREATE FULLTEXT INDEX bad4 ON t ((LOWER(title)))",
        3759,
    );
    assert_err_code(
        &mut s,
        "CREATE FULLTEXT INDEX bad4 ON t ((LOWER(body)))",
        3757,
    );

    // A prefix length is read and changes nothing.
    exec_ok(&mut s, "CREATE FULLTEXT INDEX good5 ON t (body(10))");

    // MATCH disallowed in generated columns (3763), functional indexes (3758), CHECK (3814).
    assert_err_code(
        &mut s,
        "CREATE TABLE gbad (id INT PRIMARY KEY, body TEXT, FULLTEXT (body), s DOUBLE AS (MATCH(body) AGAINST('x')) STORED)",
        3763,
    );
    assert_err_code(
        &mut s,
        "CREATE INDEX fbad ON t ((MATCH(title, body) AGAINST('x')))",
        3758,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE cbad (id INT PRIMARY KEY, body TEXT, CHECK (MATCH(body) AGAINST('x') > 0))",
        3814,
    );

    // View (1347) and virtual schema (1044) rejected for CREATE FULLTEXT INDEX.
    assert_err_code(&mut s, "CREATE FULLTEXT INDEX bad_v ON v_t (title)", 1347);
    assert_err_code(
        &mut s,
        "CREATE FULLTEXT INDEX bad_is ON information_schema.tables (table_name)",
        1044,
    );

    // super_read_only (1290) blocks even SUPER; read_only alone allows SUPER in MySQL 8.4.
    exec_ok(&mut s, "SET GLOBAL super_read_only = 1");
    assert_err_code(&mut s, "CREATE FULLTEXT INDEX bad_ro ON other (note)", 1290);
    exec_ok(&mut s, "SET GLOBAL super_read_only = 0");
    exec_ok(&mut s, "SET GLOBAL read_only = 0");
}

#[test]
fn fulltext_mvcc_snapshot_isolation_and_dump_roundtrip() {
    let dir = TempDirGuard::new("ft_mvcc");
    let sc = rustsql::SharedCatalog::open(dir.path()).unwrap();
    let mut writer = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    let mut reader = Session::with_shared_catalog(SessionConfig::default(), sc.clone());

    exec_ok(
        &mut writer,
        "CREATE TABLE docs (id INT PRIMARY KEY, body TEXT, FULLTEXT KEY ft_b (body))",
    );
    exec_ok(
        &mut writer,
        "INSERT INTO docs VALUES (1, 'alpha beta'), (2, 'gamma delta')",
    );

    // Reader takes REPEATABLE READ snapshot.
    exec_ok(&mut reader, "BEGIN");
    assert_eq!(
        query_rows(
            &mut reader,
            "SELECT id FROM docs WHERE MATCH(body) AGAINST('alpha')"
        ),
        vec![vec![Value::Int(1)]]
    );

    // Writer inserts doc 3 and deletes doc 1 (uncommitted).
    exec_ok(&mut writer, "BEGIN");
    exec_ok(&mut writer, "INSERT INTO docs VALUES (3, 'alpha omega')");
    exec_ok(&mut writer, "DELETE FROM docs WHERE id = 1");

    // Writer sees its own uncommitted changes immediately!
    assert_eq!(
        query_rows(
            &mut writer,
            "SELECT id FROM docs WHERE MATCH(body) AGAINST('alpha')"
        ),
        vec![vec![Value::Int(3)]]
    );
    // Reader MUST NOT see writer's uncommitted insert or delete!
    assert_eq!(
        query_rows(
            &mut reader,
            "SELECT id FROM docs WHERE MATCH(body) AGAINST('alpha')"
        ),
        vec![vec![Value::Int(1)]]
    );

    // Even after writer COMMITs, reader's existing snapshot stays isolated!
    exec_ok(&mut writer, "COMMIT");
    assert_eq!(
        query_rows(
            &mut reader,
            "SELECT id FROM docs WHERE MATCH(body) AGAINST('alpha')"
        ),
        vec![vec![Value::Int(1)]]
    );
    exec_ok(&mut reader, "COMMIT");
    // After reader starts fresh read, it sees committed state (doc 3 only).
    assert_eq!(
        query_rows(
            &mut reader,
            "SELECT id FROM docs WHERE MATCH(body) AGAINST('alpha')"
        ),
        vec![vec![Value::Int(3)]]
    );

    // Logical dump/import round-trip preserves FULLTEXT index & identical digests.
    let dump_sql = writer.with_catalog_mut(export_logical_sql).unwrap();
    assert!(dump_sql.contains("\n  FULLTEXT KEY "), "dump={dump_sql}");
    let pre_digests = writer.with_catalog_mut(compute_table_digests).unwrap();
    let dir2 = TempDirGuard::new("ft_dump_dst");
    let mut dst = Session::open(dir2.path()).unwrap();
    import_logical_sql(&mut dst, &dump_sql).unwrap();
    let post_digests = dst.with_catalog_mut(compute_table_digests).unwrap();
    assert_eq!(pre_digests, post_digests);
    assert_eq!(
        query_rows(
            &mut dst,
            "SELECT id FROM docs WHERE MATCH(body) AGAINST('omega')"
        ),
        vec![vec![Value::Int(3)]]
    );
}

// ============================================================================
// Round 1 Adversarial Audit Regression Tests (Track A + Track B)
// ============================================================================

fn make_all_backends(tag: &str) -> (Vec<TempDirGuard>, Vec<(&'static str, Session)>) {
    let mem = Session::new();
    let d_p = TempDirGuard::new(&format!("{tag}_p"));
    let p = Session::open(d_p.path()).unwrap();
    let sc_m = rustsql::SharedCatalog::new();
    let cm = Session::with_shared_catalog(SessionConfig::default(), sc_m);
    let d_cp = TempDirGuard::new(&format!("{tag}_cp"));
    let sc_p = rustsql::SharedCatalog::open(d_cp.path()).unwrap();
    let cp = Session::with_shared_catalog(SessionConfig::default(), sc_p);
    (
        vec![d_p, d_cp],
        vec![
            ("in_memory", mem),
            ("persistent", p),
            ("concurrent_in_memory", cm),
            ("concurrent_persistent", cp),
        ],
    )
}

#[test]
fn audit_r1_fused_point_update_and_concurrent_update_3105() {
    let (_dirs, mut backends) = make_all_backends("r1_fused");
    for (label, s) in &mut backends {
        exec_ok(
            s,
            "CREATE TABLE t (
                id INT PRIMARY KEY,
                a INT NOT NULL,
                s_gen INT AS (a * 2) STORED NOT NULL,
                v_gen INT AS (a + 10) VIRTUAL NOT NULL,
                lbl VARCHAR(64) AS (CONCAT('item', a)) STORED NOT NULL,
                KEY idx_s (s_gen),
                FULLTEXT KEY ft_lbl (lbl)
            )",
        );
        exec_ok(s, "INSERT INTO t (id, a) VALUES (1, 5)");

        // #1: Autocommit fused point-UPDATE must reject direct assignment to generated col (3105).
        assert_err_code(s, "UPDATE t SET s_gen = 99 WHERE id = 1", 3105);
        assert_err_code(s, "UPDATE t SET v_gen = 99 WHERE id = 1", 3105);

        // #4: Must also reject 3105 when 0 rows match or LIMIT 0.
        assert_err_code(s, "UPDATE t SET s_gen = 99 WHERE id = 999", 3105);
        assert_err_code(s, "UPDATE t SET s_gen = 99 WHERE id = 1 LIMIT 0", 3105);

        // #1: Autocommit fused point-UPDATE recomputes STORED/VIRTUAL, secondary, and FULLTEXT indexes.
        exec_ok(s, "UPDATE t SET a = 20 WHERE id = 1");
        assert_eq!(
            query_rows(s, "SELECT s_gen, v_gen, lbl FROM t WHERE s_gen = 40"),
            vec![vec![
                Value::Int(40),
                Value::Int(30),
                Value::Text("item20".to_owned()),
            ]],
            "{label}"
        );
        assert!(
            query_rows(s, "SELECT id FROM t WHERE MATCH(lbl) AGAINST('item5')").is_empty(),
            "{label}: old FULLTEXT token must be removed"
        );
        assert_eq!(
            query_rows(s, "SELECT id FROM t WHERE MATCH(lbl) AGAINST('item20')"),
            vec![vec![Value::Int(1)]],
            "{label}: new FULLTEXT token must be visible"
        );
    }
}

#[test]
fn audit_r1_fk_on_delete_set_null_recomputes_generated_and_checks_unique() {
    let (_dirs, mut backends) = make_all_backends("r1_fk_set_null");
    for (label, s) in &mut backends {
        exec_ok(s, "CREATE TABLE p (id INT PRIMARY KEY)");
        create_as_an_older_version(
            s,
            "c",
            "(
                id INT PRIMARY KEY,
                pid INT NULL,
                g_stored INT AS (COALESCE(pid, 77)) STORED NOT NULL,
                g_virt INT AS (COALESCE(pid, 88)) VIRTUAL NOT NULL,
                KEY idx_gs (g_stored),
                FOREIGN KEY (pid) REFERENCES p(id)
            )",
            rustsql::OnDeleteAction::SetNull,
            rustsql::OnDeleteAction::Restrict,
        );
        exec_ok(s, "INSERT INTO p VALUES (1), (2)");
        exec_ok(s, "INSERT INTO c (id, pid) VALUES (10, 1), (20, 2)");
        exec_ok(s, "DELETE FROM p WHERE id = 1");
        assert_eq!(
            query_rows(s, "SELECT id, pid, g_stored, g_virt FROM c WHERE id = 10"),
            vec![vec![
                Value::Int(10),
                Value::Null,
                Value::Int(77),
                Value::Int(88),
            ]],
            "{label}"
        );
        assert_eq!(
            query_rows(s, "SELECT id FROM c WHERE g_stored = 77"),
            vec![vec![Value::Int(10)]],
            "{label}: secondary index on g_stored must be updated"
        );

        // UNIQUE collision on generated col changed by ON DELETE SET NULL returns 1062.
        exec_ok(s, "CREATE TABLE pu (id INT PRIMARY KEY)");
        create_as_an_older_version(
            s,
            "cu",
            "(
                id INT PRIMARY KEY,
                pid INT NULL,
                gu INT AS (COALESCE(pid, 999)) STORED NOT NULL,
                UNIQUE KEY uk_gu (gu),
                FOREIGN KEY (pid) REFERENCES pu(id)
            )",
            rustsql::OnDeleteAction::SetNull,
            rustsql::OnDeleteAction::Restrict,
        );
        exec_ok(s, "INSERT INTO pu VALUES (1), (2)");
        exec_ok(s, "INSERT INTO cu (id, pid) VALUES (1, 1), (2, 2)");
        exec_ok(s, "DELETE FROM pu WHERE id = 1");
        assert_err_code(s, "DELETE FROM pu WHERE id = 2", 1062);
    }
}

#[test]
fn audit_r1_alter_modify_add_rename_view_load_and_sql_mode() {
    let dir = TempDirGuard::new("r1_ddl");
    let import_dir = TempDirGuard::new("r1_load_files");
    {
        let scfg = ServerConfig::new(0, "admin", "Secret#1", "default")
            .with_data_dir(dir.path())
            .with_secure_file_priv(import_dir.path());
        let rt_cfg = RuntimeConfig::from_server_config(&scfg, None, None).unwrap();
        let mut s = Session::open(dir.path())
            .unwrap()
            .with_runtime_config(rt_cfg);

        // #3: ALTER TABLE MODIFY/CHANGE rejects VIRTUAL/non-string FULLTEXT, FK rules, bad prefix.
        exec_ok(
            &mut s,
            "CREATE TABLE ft_mod (id INT PRIMARY KEY, a VARCHAR(32) NOT NULL, b VARCHAR(32) NOT NULL, FULLTEXT KEY ft_b (b))",
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE ft_mod MODIFY COLUMN b VARCHAR(32) AS (CONCAT(a, 'x')) VIRTUAL",
            3106,
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE ft_mod MODIFY COLUMN b INT NOT NULL",
            1283,
        );

        exec_ok(
            &mut s,
            "CREATE TABLE fk_p (id INT PRIMARY KEY, k INT NOT NULL, UNIQUE KEY idx_k (k))",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE fk_c (id INT PRIMARY KEY, a INT, pid INT, FOREIGN KEY (pid) REFERENCES fk_p(k) ON DELETE SET NULL)",
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE fk_p MODIFY COLUMN k INT AS (id + 1) VIRTUAL",
            3106,
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE fk_c MODIFY COLUMN pid INT AS (a + 1) VIRTUAL",
            3106,
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE fk_c MODIFY COLUMN pid INT AS (a + 1) STORED",
            3106,
        );

        exec_ok(
            &mut s,
            "CREATE TABLE pfx_m (id INT PRIMARY KEY, s VARCHAR(32), KEY idx_s (s(10)))",
        );
        // The key has the whole column when the prefix is no longer shorter.
        exec_ok(&mut s, "ALTER TABLE pfx_m MODIFY COLUMN s VARCHAR(5)");
        exec_ok(&mut s, "ALTER TABLE pfx_m MODIFY COLUMN s INT");

        // #3: MODIFY refreshes functional index metadata on valid change.
        exec_ok(
            &mut s,
            "CREATE TABLE fi_m (id INT PRIMARY KEY, v VARCHAR(16), KEY idx_v ((LOWER(v))))",
        );
        exec_ok(&mut s, "INSERT INTO fi_m VALUES (1, 'Hello')");
        exec_ok(&mut s, "ALTER TABLE fi_m MODIFY COLUMN v VARCHAR(32)");
        exec_ok(&mut s, "INSERT INTO fi_m VALUES (2, 'WORLD')");
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM fi_m WHERE LOWER(v) = 'world'"),
            Value::Int(2)
        );
        assert_err_code(&mut s, "ALTER TABLE fi_m MODIFY COLUMN v BLOB", 3757);

        // #5 & #7: ADD COLUMN g ... STORED with a foreign key and CHECK (g IS NOT NULL).
        exec_ok(&mut s, "CREATE TABLE ap (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO ap VALUES (10)");
        exec_ok(
            &mut s,
            "CREATE TABLE ac (id INT PRIMARY KEY, x INT NOT NULL)",
        );
        exec_ok(&mut s, "INSERT INTO ac VALUES (1, 10), (2, 99)");
        assert_err_code(
            &mut s,
            "ALTER TABLE ac ADD COLUMN gx INT AS (x) STORED, ADD FOREIGN KEY (gx) REFERENCES ap(id)",
            1452,
        );
        exec_ok(
            &mut s,
            "ALTER TABLE ac ADD COLUMN gn INT AS (x + 1) STORED NOT NULL CHECK (gn IS NOT NULL)",
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id, gn FROM ac ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Int(11)],
                vec![Value::Int(2), Value::Int(100)],
            ]
        );

        // #6: NO_BACKSLASH_ESCAPES canonicalization for generated col & functional index.
        exec_ok(
            &mut s,
            "SET sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES'",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE nbe_t (
                id INT PRIMARY KEY,
                a VARCHAR(16) NOT NULL,
                g VARCHAR(32) AS (CONCAT(a, '\\')) STORED NOT NULL,
                KEY idx_nbe ((CONCAT(a, '\\')))
            )",
        );
        exec_ok(&mut s, "INSERT INTO nbe_t (id, a) VALUES (1, 'hi')");
        exec_ok(&mut s, "SET sql_mode = 'STRICT_ALL_TABLES'");
        assert_eq!(
            query_scalar(&mut s, "SELECT g FROM nbe_t WHERE id = 1"),
            Value::Text("hi\\".to_owned())
        );

        // #8: Updatable view hiding NOT NULL generated column allows INSERT.
        exec_ok(
            &mut s,
            "CREATE TABLE vt (id INT PRIMARY KEY, x INT NOT NULL, g INT AS (x * 3) VIRTUAL NOT NULL)",
        );
        exec_ok(&mut s, "CREATE VIEW vv AS SELECT id, x FROM vt");
        exec_ok(&mut s, "INSERT INTO vv (id, x) VALUES (1, 7)");
        assert_eq!(
            query_scalar(&mut s, "SELECT g FROM vt WHERE id = 1"),
            Value::Int(21)
        );

        // #9: RENAME TABLE & ALTER TABLE RENAME TO rewrite table qualifier in gen col & functional index.
        exec_ok(
            &mut s,
            "CREATE TABLE rt1 (id INT PRIMARY KEY, a INT NOT NULL, g INT AS (rt1.a + 1) STORED NOT NULL, KEY ix ((rt1.a * 2)))",
        );
        exec_ok(&mut s, "INSERT INTO rt1 (id, a) VALUES (1, 4)");
        exec_ok(&mut s, "RENAME TABLE rt1 TO rt2");
        exec_ok(&mut s, "INSERT INTO rt2 (id, a) VALUES (2, 5)");
        exec_ok(&mut s, "ALTER TABLE rt2 RENAME TO rt3");
        exec_ok(&mut s, "INSERT INTO rt3 (id, a) VALUES (3, 6)");
        assert_eq!(
            query_rows(&mut s, "SELECT id, g FROM rt3 WHERE rt3.a * 2 = 12"),
            vec![vec![Value::Int(3), Value::Int(7)]]
        );

        // #12: LOAD DATA ... SET gen = DEFAULT succeeds on NOT NULL generated column.
        let csv_path = import_dir.path().join("gen_load.csv");
        fs::write(&csv_path, "1,10\n2,20\n").unwrap();
        exec_ok(
            &mut s,
            "CREATE TABLE lt (id INT PRIMARY KEY, a INT NOT NULL, g INT AS (a + 5) STORED NOT NULL)",
        );
        let load_sql = format!(
            "LOAD DATA INFILE '{}' INTO TABLE lt FIELDS TERMINATED BY ',' (id, a) SET g = DEFAULT",
            csv_path.to_string_lossy().replace('\\', "/")
        );
        exec_ok(&mut s, &load_sql);
        assert_eq!(
            query_rows(&mut s, "SELECT id, g FROM lt ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Int(15)],
                vec![Value::Int(2), Value::Int(25)],
            ]
        );

        // #26: DESCRIBE reports MUL for FULLTEXT column.
        let desc = query_rows(&mut s, "DESCRIBE ft_mod");
        assert_eq!(val_to_string(&desc[2][3]), "MUL");

        s.flush().unwrap();
    }

    // Reopen checks for #6 and #9.
    {
        let mut s = Session::open(dir.path()).unwrap();
        assert_eq!(
            query_scalar(&mut s, "SELECT g FROM nbe_t WHERE id = 1"),
            Value::Text("hi\\".to_owned())
        );
        exec_ok(&mut s, "INSERT INTO rt3 (id, a) VALUES (4, 9)");
        assert_eq!(
            query_rows(&mut s, "SELECT id, g FROM rt3 WHERE rt3.a * 2 = 18"),
            vec![vec![Value::Int(4), Value::Int(10)]]
        );
    }

    // In-memory #5 & #7 check + #25 preview_alter AddIndex validation + #13 self-skip on drop.
    {
        let mut s = Session::new();
        exec_ok(&mut s, "CREATE TABLE ap (id INT PRIMARY KEY)");
        exec_ok(&mut s, "INSERT INTO ap VALUES (10)");
        exec_ok(
            &mut s,
            "CREATE TABLE ac (id INT PRIMARY KEY, x INT NOT NULL)",
        );
        exec_ok(&mut s, "INSERT INTO ac VALUES (1, 10), (2, 99)");
        assert_err_code(
            &mut s,
            "ALTER TABLE ac ADD COLUMN gx INT AS (x) STORED, ADD FOREIGN KEY (gx) REFERENCES ap(id)",
            1452,
        );
        exec_ok(
            &mut s,
            "ALTER TABLE ac ADD COLUMN gn INT AS (x + 1) STORED NOT NULL CHECK (gn IS NOT NULL)",
        );
        assert_eq!(
            query_rows(&mut s, "SELECT id, gn FROM ac ORDER BY id"),
            vec![
                vec![Value::Int(1), Value::Int(11)],
                vec![Value::Int(2), Value::Int(100)],
            ]
        );
        exec_ok(
            &mut s,
            "CREATE TABLE pv (id INT PRIMARY KEY AUTO_INCREMENT, x INT, b BLOB, g INT AS (x + 1) VIRTUAL)",
        );
        // Force a self-referencing expr_sql in memory to verify preview_alter skips gcol_idx == col_idx (#13).
        s.with_catalog_mut(|c| {
            let (tables, _, _) = c.in_memory_parts_mut().unwrap();
            let tbl = tables.get_mut("pv").unwrap();
            tbl.schema.columns[3].generated.as_mut().unwrap().expr_sql = "g + 1".to_owned();
            Ok::<(), rustsql::SqlError>(())
        })
        .unwrap();
        // Previewing ADD INDEX with disallowed functional expr / non-prefixable / non-string FT reports unsafe.
        let prev_nd = s
            .with_catalog_mut(|c| {
                rustsql::admin::preview_alter(c, "ALTER TABLE pv ADD INDEX ix ((RAND()))")
            })
            .unwrap();
        assert!(!prev_nd.safe_to_execute, "{prev_nd:?}");
        let prev_ai = s
            .with_catalog_mut(|c| {
                rustsql::admin::preview_alter(c, "ALTER TABLE pv ADD INDEX ix ((id + 1))")
            })
            .unwrap();
        assert!(!prev_ai.safe_to_execute, "{prev_ai:?}");
        let prev_ft = s
            .with_catalog_mut(|c| {
                rustsql::admin::preview_alter(c, "ALTER TABLE pv ADD FULLTEXT INDEX ft (x)")
            })
            .unwrap();
        assert!(!prev_ft.safe_to_execute, "{prev_ft:?}");
        let prev_pfx = s
            .with_catalog_mut(|c| {
                rustsql::admin::preview_alter(c, "ALTER TABLE pv ADD INDEX ix (x(4))")
            })
            .unwrap();
        assert!(!prev_pfx.safe_to_execute, "{prev_pfx:?}");
        // Self-referencing generated col drop preview skips itself (#13).
        let prev_drop = s
            .with_catalog_mut(|c| rustsql::admin::preview_alter(c, "ALTER TABLE pv DROP COLUMN g"))
            .unwrap();
        assert!(
            !prev_drop
                .precheck_errors
                .iter()
                .any(|e| e.contains("dependency 'g'")),
            "{prev_drop:?}"
        );
    }
}

#[test]
fn audit_r1_functional_prefix_inmem_collation_inference_and_fulltext() {
    // #14: Functional index ORDER BY + residual WHERE & LIMIT must never drop predicates.
    {
        let mut s = Session::new();
        exec_ok(
            &mut s,
            "CREATE TABLE u (
                id INT PRIMARY KEY,
                email VARCHAR(64) COLLATE utf8mb4_0900_ai_ci,
                active INT NOT NULL,
                KEY idx_le ((LOWER(email)))
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO u VALUES (1, 'a@x', 0), (2, 'b@x', 1), (3, 'c@x', 1)",
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM u WHERE LOWER(email) >= 'a@x' AND active = 1 ORDER BY LOWER(email) ASC LIMIT 1"
            ),
            vec![vec![Value::Int(2)]]
        );
        assert!(
            query_rows(
                &mut s,
                "SELECT id FROM u WHERE LOWER(email) >= 'a@x' AND 1 = 0 ORDER BY LOWER(email) ASC LIMIT 1"
            )
            .is_empty()
        );

        // #17: BETWEEN & IN with mismatched COLLATE must return exact rows.
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM u WHERE LOWER(email) BETWEEN 'A@X' COLLATE utf8mb4_bin AND 'C@X' COLLATE utf8mb4_bin ORDER BY id"
            ),
            Vec::<Vec<Value>>::new()
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM u WHERE LOWER(email) IN ('A@X' COLLATE utf8mb4_bin, 'b@x') ORDER BY id"
            ),
            vec![vec![Value::Int(2)]]
        );

        // #15: In-memory functional index SELECT, BLOB(N) prefix index SELECT, and UNIQUE REPLACE/upsert.
        exec_ok(
            &mut s,
            "CREATE TABLE im (
                id INT PRIMARY KEY,
                email VARCHAR(32) COLLATE utf8mb4_bin,
                raw_b BLOB,
                UNIQUE KEY uk_em ((LOWER(email))),
                UNIQUE KEY uk_b (raw_b(4))
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO im VALUES (1, 'User@Ex', X'0102030405'), (2, 'Other@Ex', X'AABBCCDDEE')",
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM im WHERE LOWER(email) = 'user@ex'"),
            Value::Int(1)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM im WHERE raw_b = X'0102030405'"),
            Value::Int(1)
        );
        // #13: Duplicate-key error message on functional UNIQUE index during upsert uses expr SQL.
        let dup_err = s
            .execute_one(
                "INSERT INTO im VALUES (3, 'user@ex', X'99887766') ON DUPLICATE KEY UPDATE raw_b = X'AABBCCDDFF'",
            )
            .unwrap_err();
        assert_eq!(dup_err.errno, 1062, "{dup_err:?}");
        assert!(
            !dup_err.message.contains("Duplicate entry ''"),
            "{dup_err:?}"
        );
        exec_ok(
            &mut s,
            "REPLACE INTO im VALUES (1, 'USER@EX', X'0102030499')",
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM im WHERE LOWER(email) = 'user@ex'"),
            Value::Int(1)
        );

        // #18 & #22: UPPER('ß') widening, CONCAT collation, COALESCE(int, varchar), unsigned arith,
        // unlisted fn (3758), CAST(... AS CHAR) without length (1071).
        exec_ok(
            &mut s,
            "CREATE TABLE inf (
                id INT PRIMARY KEY,
                s VARCHAR(16) COLLATE utf8mb4_0900_ai_ci,
                u1 BIGINT UNSIGNED NOT NULL,
                u2 BIGINT UNSIGNED NOT NULL,
                n INT,
                v VARCHAR(16),
                KEY idx_up ((UPPER(s))),
                KEY idx_cc ((CONCAT(s, '!'))),
                KEY idx_co ((COALESCE(n, v))),
                KEY idx_ua ((u1 + u2))
            )",
        );
        exec_ok(&mut s, "INSERT INTO inf VALUES (1, 'ß', 1, 2, NULL, 'abc')");
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM inf WHERE UPPER(s) = 'SS'"),
            Value::Int(1)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM inf WHERE COALESCE(n, v) = 'abc'"),
            Value::Int(1)
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad_fn (id INT PRIMARY KEY, s VARCHAR(16), KEY ((NO_SUCH_FUNC(s))))",
            3758,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad_cast (id INT PRIMARY KEY, s TEXT, KEY ((CAST(s AS CHAR))))",
            3757,
        );
        exec_ok(
            &mut s,
            "CREATE TABLE good_cast (id INT PRIMARY KEY, s VARCHAR(16), KEY ((CAST(s AS CHAR))))",
        );
    }

    // #16: WHERE id = MATCH(body) AGAINST('rust') must not fail with 1191.
    // #19: Wide-PK (> 1532B) RowId uncommitted INSERT visible in FULLTEXT.
    // #20/#23: SQL-level İstanbul, dedup +word +word, unmatched quote, -"to be".
    {
        let dir = TempDirGuard::new("r1_ft_wide_pk");
        let sc = rustsql::SharedCatalog::open(dir.path()).unwrap();
        let mut s = Session::with_shared_catalog(SessionConfig::default(), sc);
        exec_ok(
            &mut s,
            "CREATE TABLE ft_q (
                id INT PRIMARY KEY,
                body TEXT,
                FULLTEXT KEY ft_b (body)
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO ft_q VALUES (1, 'rust database engine to be or not'), (2, 'İstanbul guide')",
        );
        let _ = query_rows(
            &mut s,
            "SELECT id FROM ft_q WHERE id = MATCH(body) AGAINST('rust')",
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM ft_q WHERE MATCH(body) AGAINST('istanbul')"
            ),
            vec![vec![Value::Int(2)]]
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM ft_q WHERE MATCH(body) AGAINST('+rust -\"to be\"' IN BOOLEAN MODE)"
            ),
            vec![vec![Value::Int(1)]]
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM ft_q WHERE MATCH(body) AGAINST('+rust +rust \"unclosed' IN BOOLEAN MODE)"
            ),
            vec![vec![Value::Int(1)]]
        );

        // Wide-PK (> 1532B) RowId table: uncommitted INSERT visible in MATCH ... AGAINST.
        exec_ok(
            &mut s,
            "CREATE TABLE wide_ft (
                pk VARCHAR(1600) CHARACTER SET latin1 COLLATE latin1_bin PRIMARY KEY,
                body TEXT,
                FULLTEXT KEY ft_w (body)
            )",
        );
        let wide_pk = "k".repeat(1534);
        exec_ok(&mut s, "BEGIN");
        exec_ok(
            &mut s,
            &format!("INSERT INTO wide_ft VALUES ('{wide_pk}', 'quantum photonics')"),
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT body FROM wide_ft WHERE MATCH(body) AGAINST('quantum')"
            ),
            vec![vec![Value::Text("quantum photonics".to_owned())]]
        );
        exec_ok(&mut s, "COMMIT");
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT body FROM wide_ft WHERE MATCH(body) AGAINST('photonics')"
            ),
            vec![vec![Value::Text("quantum photonics".to_owned())]]
        );
    }
}

#[test]
fn round2_audit_regressions() {
    // #1: A foreign key cannot change what a STORED generated column is computed from, directly or
    // through other columns (1215), across CREATE TABLE, ALTER TABLE ADD FOREIGN KEY and ALTER
    // TABLE MODIFY/CHANGE COLUMN.
    {
        let mut s = Session::new();
        exec_ok(&mut s, "CREATE TABLE p (id INT PRIMARY KEY)");
        assert_err_code(
            &mut s,
            "CREATE TABLE c_dir (
                fk INT NULL,
                pk INT AS (COALESCE(fk, 0)) STORED PRIMARY KEY,
                FOREIGN KEY (fk) REFERENCES p(id) ON DELETE SET NULL
            )",
            1215,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE c_trans_del (
                fk INT NULL,
                v INT AS (COALESCE(fk, 0)) VIRTUAL,
                pk INT AS (v + 1) STORED PRIMARY KEY,
                FOREIGN KEY (fk) REFERENCES p(id) ON DELETE SET NULL
            )",
            1215,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE c_upd_cas (
                fk INT NULL,
                v INT AS (COALESCE(fk, 0)) VIRTUAL,
                pk INT AS (v + 1) STORED PRIMARY KEY,
                FOREIGN KEY (fk) REFERENCES p(id) ON UPDATE CASCADE
            )",
            1215,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE c_upd_null (
                fk INT NULL,
                v INT AS (COALESCE(fk, 0)) VIRTUAL,
                pk INT AS (v + 1) STORED PRIMARY KEY,
                FOREIGN KEY (fk) REFERENCES p(id) ON UPDATE SET NULL
            )",
            1215,
        );
        // Also with `ON DELETE CASCADE`.
        assert_err_code(
            &mut s,
            "CREATE TABLE c_del_cas (
                fk INT NOT NULL,
                pk INT AS (fk + 1) STORED PRIMARY KEY,
                FOREIGN KEY (fk) REFERENCES p(id) ON DELETE CASCADE
            )",
            1215,
        );
        // ALTER TABLE ADD FOREIGN KEY must reject direct and transitive cases.
        exec_ok(
            &mut s,
            "CREATE TABLE c_add_fk (
                fk INT NULL,
                v INT AS (COALESCE(fk, 0)) VIRTUAL,
                pk INT AS (v + 1) STORED PRIMARY KEY
            )",
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE c_add_fk ADD FOREIGN KEY (fk) REFERENCES p(id) ON DELETE SET NULL",
            1215,
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE c_add_fk ADD FOREIGN KEY (fk) REFERENCES p(id) ON UPDATE CASCADE",
            1215,
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE c_add_fk ADD FOREIGN KEY (fk) REFERENCES p(id) ON UPDATE SET NULL",
            1215,
        );
        // ALTER TABLE MODIFY/CHANGE COLUMN introducing dependency must reject.
        exec_ok(
            &mut s,
            "CREATE TABLE c_mod (
                id INT PRIMARY KEY,
                fk INT NULL,
                other INT NOT NULL,
                v INT AS (other) VIRTUAL,
                FOREIGN KEY (fk) REFERENCES p(id) ON DELETE SET NULL
            )",
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE c_mod MODIFY COLUMN id INT AS (COALESCE(fk, 0)) STORED",
            1215,
        );
        exec_ok(
            &mut s,
            "CREATE TABLE c_mod2 (
                fk INT NULL,
                other INT NOT NULL,
                v INT AS (other) VIRTUAL,
                pk INT AS (v + 1) STORED PRIMARY KEY,
                FOREIGN KEY (fk) REFERENCES p(id) ON DELETE SET NULL
            )",
        );
        assert_err_code(
            &mut s,
            "ALTER TABLE c_mod2 CHANGE COLUMN v v INT AS (COALESCE(fk, 0)) VIRTUAL",
            1215,
        );
    }

    // #2: infer_functional_index_expr_type & strict eval fixes:
    // NULLIF numeric sort, ROUND(dec, 2), FLOOR(1e30), MOD(a, b), u64_col + 0 (u64::MAX),
    // DATE_ADD(date_col, INTERVAL 2 HOUR), ENUM label > 64 chars, LEFT(text_col, 10).
    {
        let mut s = Session::new();
        let long_enum = "e".repeat(80);
        exec_ok(
            &mut s,
            &format!(
                "CREATE TABLE r2_fn (
                    id INT PRIMARY KEY,
                    n INT,
                    d DECIMAL(10, 4),
                    f DOUBLE,
                    u BIGINT UNSIGNED,
                    dt DATE,
                    en ENUM('short', '{long_enum}'),
                    txt TEXT,
                    KEY idx_nullif ((NULLIF(n, '10'))),
                    KEY idx_round ((ROUND(d, 2))),
                    KEY idx_floor_big ((FLOOR(f))),
                    KEY idx_floor_lit ((FLOOR(CAST('1e30' AS DOUBLE)))),
                    KEY idx_mod ((MOD(n, 5))),
                    KEY idx_u64 ((u + 0)),
                    KEY idx_date_hr ((DATE_ADD(dt, INTERVAL 2 HOUR))),
                    KEY idx_enum_concat ((CONCAT(en, ''))),
                    KEY idx_enum_nullif ((NULLIF(en, 'short'))),
                    KEY idx_left ((LEFT(txt, 10)))
                )"
            ),
        );
        exec_ok(
            &mut s,
            &format!(
                "INSERT INTO r2_fn VALUES
                    (1, 2, 1.2345, CAST('1e30' AS DOUBLE), 18446744073709551615, '2026-01-01', '{long_enum}', 'abcdefghijklmno'),
                    (2, 10, 9.9999, 2.9, 42, '2026-02-02', 'short', 'xyz'),
                    (3, 100, -3.4567, -2.1, 0, '2026-03-03', '{long_enum}', '1234567890')"
            ),
        );
        // Verify NULLIF(n, '10') sorts numerically (2 < 100, NOT '100' < '2').
        let nullif_rows = query_rows(
            &mut s,
            "SELECT n FROM r2_fn WHERE NULLIF(n, '10') IS NOT NULL ORDER BY NULLIF(n, '10') ASC",
        );
        assert_eq!(
            nullif_rows,
            vec![vec![Value::Int(2)], vec![Value::Int(100)]]
        );
        // Verify u64::MAX + 0 preserved without i64 overflow.
        assert_eq!(
            query_scalar(
                &mut s,
                "SELECT id FROM r2_fn WHERE u + 0 = 18446744073709551615"
            ),
            Value::Int(1)
        );
        // Verify FLOOR(1e30) works in SELECT and functional index.
        assert_eq!(
            query_scalar(&mut s, "SELECT FLOOR(f) FROM r2_fn WHERE id = 1"),
            Value::Float(1e30)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT FLOOR(CAST('1e30' AS DOUBLE))"),
            Value::Float(1e30)
        );
        // Verify DATE_ADD(dt, INTERVAL 2 HOUR) preserves the 02:00:00 time component.
        let dt_val = val_to_string(&query_scalar(
            &mut s,
            "SELECT DATE_ADD(dt, INTERVAL 2 HOUR) FROM r2_fn WHERE id = 1",
        ));
        assert!(dt_val.contains("02:00:00"), "got {dt_val}");
        // Verify ENUM > 64 chars index lookup succeeds.
        assert_eq!(
            query_rows(
                &mut s,
                &format!("SELECT id FROM r2_fn WHERE CONCAT(en, '') = '{long_enum}' ORDER BY id")
            ),
            vec![vec![Value::Int(1)], vec![Value::Int(3)]]
        );
        assert_eq!(
            query_rows(
                &mut s,
                &format!(
                    "SELECT id FROM r2_fn WHERE NULLIF(en, 'short') = '{long_enum}' ORDER BY id"
                )
            ),
            vec![vec![Value::Int(1)], vec![Value::Int(3)]]
        );
        // Verify MOD(n, 5) index & value.
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM r2_fn WHERE MOD(n, 5) = 2"),
            Value::Int(1)
        );
        // Verify ROUND(d, 2).
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM r2_fn WHERE ROUND(d, 2) = 1.23"),
            Value::Int(1)
        );
        // Verify LEFT(txt, 10) is bounded (Varchar(10)) and queryable.
        assert_eq!(
            query_scalar(
                &mut s,
                "SELECT id FROM r2_fn WHERE LEFT(txt, 10) = 'abcdefghij'"
            ),
            Value::Int(1)
        );
    }

    // #3: VARCHAR(200) PRIMARY KEY uses RowId (8-byte locator), allowing prefix index with no false 1071.
    {
        let mut s = Session::new();
        exec_ok(
            &mut s,
            "CREATE TABLE v200_pk (id VARCHAR(200) COLLATE utf8mb4_bin PRIMARY KEY, b VARCHAR(100))",
        );
        exec_ok(&mut s, "CREATE INDEX i ON v200_pk (b(2))");
        exec_ok(&mut s, "INSERT INTO v200_pk VALUES ('k1', 'alpha')");
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM v200_pk WHERE b = 'alpha'"),
            Value::Text("k1".to_owned())
        );
    }

    // #4: Functional index ORDER BY LOWER(email) with WHERE LOWER(email) >= 'a' AND active = 1,
    // and non-deterministic bound (RAND()) must not be double-evaluated or claim exact index cover.
    {
        let mut s = Session::new();
        exec_ok(
            &mut s,
            "CREATE TABLE r2_ord (
                id INT PRIMARY KEY,
                email VARCHAR(64),
                active INT,
                KEY idx_le ((LOWER(email)))
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO r2_ord VALUES (1, 'Bravo@x', 1), (2, 'Alpha@x', 1), (3, 'Charlie@x', 0)",
        );
        let rows = query_rows(
            &mut s,
            "SELECT id FROM r2_ord WHERE LOWER(email) >= 'a' AND active = 1 ORDER BY LOWER(email)",
        );
        assert_eq!(rows, vec![vec![Value::Int(2)], vec![Value::Int(1)]]);
        let nondet_rows = query_rows(
            &mut s,
            "SELECT id FROM r2_ord WHERE LOWER(email) >= CONCAT('', NOW()) ORDER BY LOWER(email)",
        );
        assert_eq!(nondet_rows.len(), 3);
        let exp_det = explain_text(
            &mut s,
            "EXPLAIN FORMAT=TREE SELECT id FROM r2_ord WHERE LOWER(email) >= 'a' ORDER BY LOWER(email)",
        );
        assert!(
            !exp_det.contains("-> Sort"),
            "deterministic covered expr range should elide sort: {exp_det}"
        );
        let exp_nondet = explain_text(
            &mut s,
            "EXPLAIN FORMAT=TREE SELECT id FROM r2_ord WHERE LOWER(email) >= CONCAT('', NOW()) ORDER BY LOWER(email)",
        );
        assert!(
            exp_nondet.contains("-> Sort"),
            "non-deterministic expr bound must not be treated as covered/re-evaluated: {exp_nondet}"
        );
    }

    // #6: Composite UNIQUE (a, (LOWER(b))) duplicate-key 1062 message shows the value of the expression.
    {
        let mut s = Session::new();
        exec_ok(
            &mut s,
            "CREATE TABLE r2_comp (
                id INT PRIMARY KEY,
                a INT NOT NULL,
                b VARCHAR(32) NOT NULL,
                UNIQUE KEY uq_ab (a, (LOWER(b)))
            )",
        );
        exec_ok(&mut s, "INSERT INTO r2_comp VALUES (1, 10, 'Hello')");
        let err = s
            .execute_one("INSERT INTO r2_comp VALUES (2, 10, 'HELLO')")
            .unwrap_err();
        assert_eq!(err.errno, 1062, "unexpected err: {err:?}");
        let expected = "Duplicate entry '10-hello' for key 'r2_comp.uq_ab'";
        assert_eq!(err.message, expected);
        exec_ok(&mut s, "INSERT INTO r2_comp VALUES (2, 10, 'World')");
        let err_upd = s
            .execute_one("UPDATE r2_comp SET b = 'hello' WHERE id = 2")
            .unwrap_err();
        assert_eq!(err_upd.errno, 1062, "unexpected err: {err_upd:?}");
        assert_eq!(err_upd.message, expected);
    }

    // #7: admin::preview_alter rewrites generated column and functional index expr_sql when the
    // table is renamed. MySQL 8.4 does not rename a column that one of them reads.
    {
        let dir = TempDirGuard::new("r2_preview_alter");
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(
            &mut s,
            "CREATE TABLE r2_prev (
                id INT PRIMARY KEY,
                first_name VARCHAR(32),
                full_name VARCHAR(64) AS (UPPER(r2_prev.first_name)) STORED,
                KEY idx_fn ((LOWER(r2_prev.first_name)))
            )",
        );
        s.flush().unwrap();
        let p_col = s
            .with_catalog_mut(|c| {
                rustsql::admin::preview_alter(
                    c,
                    "ALTER TABLE r2_prev RENAME COLUMN first_name TO given_name",
                )
            })
            .unwrap();
        assert!(!p_col.safe_to_execute, "{p_col:?}");
        assert_eq!(
            p_col.precheck_errors,
            ["Column 'first_name' has a generated column dependency."]
        );
        let p_tbl = s
            .with_catalog_mut(|c| {
                rustsql::admin::preview_alter(c, "ALTER TABLE r2_prev RENAME TO r2_prev_new")
            })
            .unwrap();
        assert!(p_tbl.safe_to_execute, "{p_tbl:?}");
    }

    // #8: ROUND(d, -(-2)) preserves decimal scale 2 (no false 1062) and validate_schema_key_uniqueness shows the prefix of the value.
    {
        let mut s = Session::new();
        exec_ok(&mut s, "CREATE DATABASE r2f");
        exec_ok(&mut s, "USE r2f");
        exec_ok(
            &mut s,
            "CREATE TABLE r2_rnd (
                id INT PRIMARY KEY,
                d DECIMAL(10, 2),
                UNIQUE KEY uq_rnd ((ROUND(d, -(-2))))
            )",
        );
        exec_ok(&mut s, "INSERT INTO r2_rnd VALUES (1, 12.34), (2, 12.11)");
        let rows = query_rows(&mut s, "SELECT id, d FROM r2_rnd ORDER BY id");
        assert_eq!(rows.len(), 2);
        let dup = s
            .execute_one("INSERT INTO r2_rnd VALUES (3, 12.34)")
            .unwrap_err();
        assert_eq!(dup.errno, 1062);

        exec_ok(
            &mut s,
            "CREATE TABLE r2_pfx_coll (
                id INT PRIMARY KEY,
                s VARCHAR(20) COLLATE utf8mb4_bin,
                UNIQUE KEY uq_pfx (s(2))
            )",
        );
        exec_ok(
            &mut s,
            "INSERT INTO r2_pfx_coll VALUES (1, 'ab12'), (2, 'AB99')",
        );
        let err_coll = s
            .execute_one("ALTER TABLE r2_pfx_coll CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci")
            .unwrap_err();
        assert_eq!(err_coll.errno, 1062, "unexpected err: {err_coll:?}");
        assert_eq!(
            err_coll.message,
            "Duplicate entry 'AB' for key 'r2_pfx_coll.uq_pfx'"
        );
    }
}

#[test]
fn review_stress_generated_fulltext_mutation_and_reopen() {
    let (dirs, sessions) = make_all_backends("review_postings");
    fn check(s: &mut Session, label: &str) {
        let expected = (0..2048)
            .filter(|i| i % 5 == 1 || i % 5 == 3)
            .map(|i| {
                vec![
                    Value::Int(i),
                    Value::Int(if i % 5 == 1 { i * 3 + 21 } else { i * 3 }),
                ]
            })
            .collect::<Vec<_>>();
        let actual = query_rows(
            s,
            "SELECT id,multiplied FROM docs WHERE MATCH(body) AGAINST('+quantum +catalog' IN BOOLEAN MODE) ORDER BY id",
        );
        assert_eq!(
            actual, expected,
            "search membership and generated value in {label}"
        );
        assert_eq!(
            query_scalar(s, "SELECT COUNT(*) FROM docs WHERE ABS(n)=28"),
            Value::BigInt(2)
        );
        assert_eq!(
            query_scalar(s, "SELECT COUNT(*) FROM docs WHERE code LIKE 'prefix000%'"),
            Value::BigInt(8)
        );
        s.with_catalog_mut(|cat| cat.verify_integrity().map_err(rustsql::SqlError::from))
            .unwrap();
    }
    for (label, mut s) in sessions {
        exec_ok(
            &mut s,
            "CREATE TABLE docs (id INT PRIMARY KEY,n INT NOT NULL, code VARCHAR(30) COLLATE utf8mb4_bin, body TEXT, multiplied INT AS (n*3) STORED, KEY kn ((ABS(n))), KEY kc (code(10)), FULLTEXT KEY ft (body))",
        );
        for start in (0..2048).step_by(48) {
            let batch = (start..(start + 48).min(2048))
                .map(|i| {
                    let body = if i % 5 == 0 || i % 5 == 3 {
                        "quantum catalog stable"
                    } else {
                        "classic journal stable"
                    };
                    format!("({i},{i},'prefix{i:04}','{body}')")
                })
                .collect::<Vec<_>>()
                .join(",");
            exec_ok(
                &mut s,
                &format!("INSERT INTO docs(id,n,code,body) VALUES {batch}"),
            );
        }
        for i in 0..2048 {
            match i % 5 {
                0 => {
                    exec_ok(&mut s, &format!("DELETE FROM docs WHERE id={i}"));
                }
                1 => {
                    exec_ok(
                        &mut s,
                        &format!(
                            "UPDATE docs SET n=n+7, body='quantum catalog replacement' WHERE id={i}"
                        ),
                    );
                }
                _ => {}
            }
        }
        exec_ok(&mut s, "BEGIN");
        exec_ok(
            &mut s,
            "UPDATE docs SET body='taxonomy transient' WHERE id BETWEEN 10 AND 70",
        );
        exec_ok(&mut s, "ROLLBACK");
        check(&mut s, label);
        s.flush().unwrap();
    }
    for dir in dirs {
        let mut reopened = Session::open(dir.path()).unwrap();
        check(&mut reopened, "reopened");
    }
}

#[test]
fn review_accent_insensitive_prefix_index_matches_full_scan() {
    let (_dirs, sessions) = make_all_backends("review_prefix_parity");
    let mut mismatches = Vec::new();
    for (label, mut s) in sessions {
        exec_ok(
            &mut s,
            "CREATE TABLE indexed (id INT PRIMARY KEY,s VARCHAR(24) COLLATE utf8mb4_0900_ai_ci, KEY ks(s(2)))",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE scanned (id INT PRIMARY KEY,s VARCHAR(24) COLLATE utf8mb4_0900_ai_ci)",
        );
        for name in ["indexed", "scanned"] {
            exec_ok(
                &mut s,
                &format!("INSERT INTO {name} VALUES (1,'ab'),(2,'a\u{301}b')"),
            );
        }
        let oracle = query_rows(&mut s, "SELECT id FROM scanned WHERE s='ab' ORDER BY id");
        assert_eq!(oracle, vec![vec![Value::Int(1)], vec![Value::Int(2)]]);
        let indexed = query_rows(&mut s, "SELECT id FROM indexed WHERE s='ab' ORDER BY id");
        if indexed != oracle {
            mismatches.push((label, indexed, oracle));
        }
    }
    assert!(
        mismatches.is_empty(),
        "indexed vs scan mismatches: {mismatches:?}"
    );
}

#[test]
fn review_prefix_index_in_does_not_repeat_rows() {
    let (_dirs, sessions) = make_all_backends("review_prefix_in");
    let mut bad = Vec::new();
    for (label, mut s) in sessions {
        exec_ok(
            &mut s,
            "CREATE TABLE samples (id INT PRIMARY KEY,s VARCHAR(24) COLLATE utf8mb4_bin, KEY ks(s(2)))",
        );
        exec_ok(
            &mut s,
            "INSERT INTO samples VALUES (1,'alpha'),(2,'alpine'),(3,'also'),(4,'beta')",
        );
        let rows = query_rows(
            &mut s,
            "SELECT id FROM samples WHERE s IN ('alpha','alpine') ORDER BY id",
        );
        if rows != vec![vec![Value::Int(1)], vec![Value::Int(2)]] {
            bad.push((label, rows));
        }
    }
    assert!(
        bad.is_empty(),
        "IN returned repeated or incorrect rows: {bad:?}"
    );
}
#[test]
fn review_generated_key_ddl_preserves_existing_references() {
    let (_dirs, sessions) = make_all_backends("review_generated_fk");
    let mut broken = Vec::new();
    for (label, mut s) in sessions {
        exec_ok(
            &mut s,
            "CREATE TABLE parents (id INT PRIMARY KEY,k INT AS (id+1) STORED, UNIQUE KEY uk(k))",
        );
        exec_ok(
            &mut s,
            "CREATE TABLE children (id INT PRIMARY KEY,k INT, FOREIGN KEY(k) REFERENCES parents(k))",
        );
        exec_ok(&mut s, "INSERT INTO parents(id) VALUES (1)");
        exec_ok(&mut s, "INSERT INTO children VALUES (1,2)");
        let ddl = s.execute_one("ALTER TABLE parents MODIFY COLUMN k INT AS (id+2) STORED");
        let orphan = query_scalar(
            &mut s,
            "SELECT COUNT(*) FROM children c LEFT JOIN parents p ON c.k=p.k WHERE p.id IS NULL",
        );
        if orphan != Value::BigInt(0) {
            broken.push((label, ddl.is_ok(), orphan));
        }
    }
    assert!(
        broken.is_empty(),
        "ALTER left orphaned children: {broken:?}"
    );
}

#[test]
fn review_functional_index_preserves_time_fraction() {
    let (_dirs, sessions) = make_all_backends("review_temporal_index");
    let mut bad = Vec::new();
    for (label, mut s) in sessions {
        exec_ok(
            &mut s,
            "CREATE TABLE elapsed (id INT PRIMARY KEY, v VARCHAR(24), UNIQUE KEY u ((CAST(v AS TIME(6)))))",
        );
        exec_ok(&mut s, "INSERT INTO elapsed VALUES (1,'01:02:03.101001')");
        match s.execute_one("INSERT INTO elapsed VALUES (2,'01:02:03.202002')") {
            Ok(_) => {
                let found = query_rows(
                    &mut s,
                    "SELECT id FROM elapsed WHERE CAST(v AS TIME(6))=CAST('01:02:03.202002' AS TIME(6))",
                );
                if found != vec![vec![Value::Int(2)]] {
                    bad.push(format!("{label}: {found:?}"));
                }
            }
            Err(e) => bad.push(format!("{label}: {}", e.errno)),
        }
    }
    assert!(
        bad.is_empty(),
        "fractional functional key mismatch: {bad:?}"
    );
}

#[test]
fn migrate_preview_checks_actual_generated_backfill() {
    let mut s = Session::new();
    exec_ok(&mut s, "CREATE TABLE src (id INT PRIMARY KEY, n INT)");
    exec_ok(&mut s, "INSERT INTO src VALUES (1, 4), (2, 4)");
    let allowed = "ALTER TABLE src ADD COLUMN scaled INT AS (n * 2) STORED NOT NULL";
    let duplicate = "ALTER TABLE src ADD COLUMN constant_value INT AS (n + 1) STORED UNIQUE";
    let preview_ok = s
        .with_catalog_mut(|c| rustsql::admin::preview_alter(c, allowed))
        .unwrap();
    assert!(preview_ok.safe_to_execute, "{preview_ok:?}");
    assert_eq!(preview_ok.affected_rows, 2);
    let preview_conflict = s
        .with_catalog_mut(|c| rustsql::admin::preview_alter(c, duplicate))
        .unwrap();
    assert!(!preview_conflict.safe_to_execute, "{preview_conflict:?}");
    assert_err_code(&mut s, duplicate, 1062);
    exec_ok(&mut s, allowed);
    assert_eq!(
        query_rows(&mut s, "SELECT scaled FROM src ORDER BY id"),
        vec![vec![Value::Int(8)]; 2]
    );
}

#[test]
fn functional_index_does_not_equate_enum_labels_and_ordinals() {
    let (_dirs, sessions) = make_all_backends("enum_index_ordinal");
    for (label, mut s) in sessions {
        exec_ok(
            &mut s,
            "CREATE TABLE orders (id INT PRIMARY KEY, state ENUM('new','closed'), KEY label_idx ((CONCAT(state,''))))",
        );
        exec_ok(&mut s, "INSERT INTO orders VALUES (1,'new'), (2,'closed')");
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM orders WHERE CONCAT(state+0,'')='1'"),
            vec![vec![Value::Int(1)]],
            "{label}"
        );
        // MySQL drops a plus sign, so that this is the label.
        for (text, expected) in [("1", vec![]), ("new", vec![vec![Value::Int(1)]])] {
            let sql = format!("SELECT id FROM orders WHERE CONCAT(+state,'')='{text}'");
            assert_eq!(query_rows(&mut s, &sql), expected, "{label}: {text}");
        }
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT id FROM orders WHERE CONCAT(state,'')='closed'"
            ),
            vec![vec![Value::Int(2)]],
            "{label}"
        );
    }
}
