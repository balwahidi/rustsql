use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use rustsql::admin::{
    backup_data_dir, export_logical_sql, import_logical_sql, preview_alter, restore_backup,
    verify_backup,
};
use rustsql::auth::AccountStore;
use rustsql::binary_proto::{
    COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, MYSQL_TYPE_BLOB, MYSQL_TYPE_JSON,
    MYSQL_TYPE_LONG, MYSQL_TYPE_VAR_STRING,
};
use rustsql::protocol::{
    CLIENT_CONNECT_WITH_DB, CLIENT_DEPRECATE_EOF, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD,
    CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41,
    CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT, FIELD_FLAG_BINARY,
    compute_caching_sha2_scramble, read_lenenc_int, read_packet, write_lenenc_int,
    write_lenenc_str, write_packet,
};
use rustsql::{
    Catalog, LoopbackServer, QueryOutput, ServerConfig, Session, SessionConfig, SharedCatalog,
    Value,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rustsql_b5_{tag}_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_on_all_backends(tag: &str, mut f: impl FnMut(&mut Session, &str)) {
    // 1. InMemory Owned
    let mut s_mem = Session::new();
    f(&mut s_mem, "in_memory");

    // 2. Persistent Owned (+ verify_integrity at end)
    let dir_pers = temp_dir(&format!("{tag}_pers"));
    {
        let mut s_pers = Session::open(&dir_pers).unwrap();
        f(&mut s_pers, "persistent");
        s_pers.flush().unwrap();
    }
    Catalog::open(&dir_pers)
        .unwrap()
        .verify_integrity()
        .unwrap();
    let _ = fs::remove_dir_all(&dir_pers);

    // 3. Concurrent SharedCatalog (Persistent + verify_integrity)
    let dir_conc = temp_dir(&format!("{tag}_conc_pers"));
    {
        let sc = SharedCatalog::open(&dir_conc).unwrap();
        let mut s_conc = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        f(&mut s_conc, "concurrent_persistent");
        sc.lock().verify_integrity().unwrap();
    }
    let _ = fs::remove_dir_all(&dir_conc);

    // 4. Concurrent SharedCatalog (InMemory)
    {
        let sc = SharedCatalog::new();
        let mut s_conc_mem = Session::with_shared_catalog(SessionConfig::default(), sc);
        f(&mut s_conc_mem, "concurrent_in_memory");
    }
}

fn select_rows(s: &mut Session, sql: &str) -> Vec<Vec<Value>> {
    match s.execute_one(sql).unwrap() {
        QueryOutput::Rows { rows, .. } => rows,
        other => panic!("expected Rows for `{sql}`, got {other:?}"),
    }
}

fn select_cols_and_rows(s: &mut Session, sql: &str) -> (Vec<String>, Vec<Vec<Value>>) {
    match s.execute_one(sql).unwrap() {
        QueryOutput::Rows { columns, rows } => {
            (columns.into_iter().map(|c| c.name).collect(), rows)
        }
        other => panic!("expected Rows for `{sql}`, got {other:?}"),
    }
}

#[test]
fn json_types_functions_operators_overflow_and_persistence_all_backends() {
    run_on_all_backends("json", |s, backend| {
        s.execute_one("CREATE TABLE docs (id INT PRIMARY KEY, doc JSON, note VARCHAR(32));")
            .unwrap();

        // Invalid JSON rejected with 3140 / 22032
        let bad = s
            .execute_one("INSERT INTO docs VALUES (1, '{bad', 'x');")
            .unwrap_err();
        assert_eq!(bad.errno, 3140, "backend={backend}");
        assert_eq!(bad.sqlstate, "22032", "backend={backend}");

        let bad_cast = s
            .execute_one("SELECT CAST('{not json' AS JSON);")
            .unwrap_err();
        assert_eq!(bad_cast.errno, 3141, "backend={backend}");
        assert_eq!(bad_cast.sqlstate, "22032", "backend={backend}");

        // JSON column cannot be used in PK / UNIQUE / INDEX (3152 / 42000)
        let bad_pk = s
            .execute_one("CREATE TABLE bad_jpk (j JSON PRIMARY KEY);")
            .unwrap_err();
        assert_eq!(bad_pk.errno, 3152, "backend={backend}");
        assert_eq!(bad_pk.sqlstate, "42000", "backend={backend}");

        let bad_idx = s
            .execute_one("CREATE INDEX idx_j ON docs (doc);")
            .unwrap_err();
        assert_eq!(bad_idx.errno, 3152, "backend={backend}");

        // Canonicalization: object keys sorted by length then lexicographically; duplicate keys keep last
        s.execute_one(
            r#"INSERT INTO docs VALUES
                (1, '{"name":"Alice","age":30,"tags":["rust","sql"],"meta":{"ok":true,"x":1},"a":1,"a":2}', 'user'),
                (2, '{"name":"Bob","age":25,"tags":["db"]}', 'user'),
                (3, NULL, 'empty');"#,
        )
        .unwrap();

        let rows = select_rows(
            s,
            "SELECT id, doc->'$.name', doc->>'$.name', doc->'$.age', doc->'$.tags[last]', doc->>'$.tags[0]' FROM docs ORDER BY id;",
        );
        assert_eq!(
            rows,
            vec![
                vec![
                    Value::Int(1),
                    Value::Json("\"Alice\"".into()),
                    Value::Text("Alice".into()),
                    Value::Json("30".into()),
                    Value::Json("\"sql\"".into()),
                    Value::Text("rust".into()),
                ],
                vec![
                    Value::Int(2),
                    Value::Json("\"Bob\"".into()),
                    Value::Text("Bob".into()),
                    Value::Json("25".into()),
                    Value::Json("\"db\"".into()),
                    Value::Text("db".into()),
                ],
                vec![
                    Value::Int(3),
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                    Value::Null,
                ],
            ],
            "backend={backend}"
        );

        // JSON_VALID, JSON_TYPE, JSON_LENGTH, JSON_KEYS, JSON_UNQUOTE, CAST(... AS JSON)
        let funcs = select_rows(
            s,
            r#"SELECT
                JSON_VALID('{"a":1}'),
                JSON_VALID('{bad'),
                JSON_VALID(NULL),
                JSON_TYPE(doc),
                JSON_TYPE(doc->'$.age'),
                JSON_TYPE(doc->'$.tags'),
                JSON_TYPE(doc->'$.meta.ok'),
                JSON_LENGTH(doc),
                JSON_LENGTH(doc, '$.tags'),
                JSON_KEYS(doc, '$.meta'),
                JSON_UNQUOTE(doc->'$.name'),
                CAST('{"b":2,"a":1}' AS JSON)
               FROM docs WHERE id = 1;"#,
        );
        assert_eq!(
            funcs,
            vec![vec![
                Value::BigInt(1),
                Value::BigInt(0),
                Value::Null,
                Value::Text("OBJECT".into()),
                Value::Text("INTEGER".into()),
                Value::Text("ARRAY".into()),
                Value::Text("BOOLEAN".into()),
                Value::BigInt(5),
                Value::BigInt(2),
                Value::Json("[\"x\", \"ok\"]".into()),
                Value::Text("Alice".into()),
                Value::Json("{\"a\": 1, \"b\": 2}".into()),
            ]],
            "backend={backend}"
        );

        // JSON_OBJECT, JSON_ARRAY, JSON_SET, JSON_INSERT, JSON_REPLACE, JSON_REMOVE
        let mods = select_rows(
            s,
            r#"SELECT
                JSON_OBJECT('b', 2, 'a', true),
                JSON_ARRAY(1, 'two', NULL, true),
                JSON_SET('{"a":1}', '$.a', 10, '$.b', 20),
                JSON_INSERT('{"a":1}', '$.a', 10, '$.b', 20),
                JSON_REPLACE('{"a":1}', '$.a', 10, '$.b', 20),
                JSON_REMOVE('{"a":1,"b":2,"c":[10,20,30]}', '$.b', '$.c[1]')
            ;"#,
        );
        assert_eq!(
            mods,
            vec![vec![
                Value::Json("{\"a\": true, \"b\": 2}".into()),
                Value::Json("[1, \"two\", null, true]".into()),
                Value::Json("{\"a\": 10, \"b\": 20}".into()),
                Value::Json("{\"a\": 1, \"b\": 20}".into()),
                Value::Json("{\"a\": 10}".into()),
                Value::Json("{\"a\": 1, \"c\": [10, 30]}".into()),
            ]],
            "backend={backend}"
        );

        // JSON_CONTAINS, JSON_CONTAINS_PATH, wildcards, and JSON comparison / ORDER BY
        let cont = select_rows(
            s,
            r#"SELECT
                JSON_CONTAINS(doc, '"rust"', '$.tags'),
                JSON_CONTAINS(doc, '{"ok": true}', '$.meta'),
                JSON_CONTAINS(doc, '"missing"', '$.tags'),
                JSON_CONTAINS_PATH(doc, 'one', '$.missing', '$.name'),
                JSON_CONTAINS_PATH(doc, 'all', '$.missing', '$.name'),
                JSON_CONTAINS_PATH(doc, 'all', '$.name', '$.age'),
                JSON_EXTRACT(doc, '$.meta.*')
               FROM docs WHERE id = 1;"#,
        );
        assert_eq!(
            cont,
            vec![vec![
                Value::BigInt(1),
                Value::BigInt(1),
                Value::BigInt(0),
                Value::BigInt(1),
                Value::BigInt(0),
                Value::BigInt(1),
                Value::Json("[1, true]".into()),
            ]],
            "backend={backend}"
        );

        // Invalid JSON on UPDATE fails with 3140 and preserves existing row
        let bad_upd = s
            .execute_one("UPDATE docs SET doc = 'nope' WHERE id = 1;")
            .unwrap_err();
        assert_eq!(bad_upd.errno, 3140, "backend={backend}");
        assert_eq!(
            select_rows(s, "SELECT doc->>'$.name' FROM docs WHERE id = 1;"),
            vec![vec![Value::Text("Alice".into())]],
            "backend={backend}"
        );
    });

    // Overflow JSON (>6KB) persisted across reopen + verify_integrity
    let dir = temp_dir("json_overflow");
    let big_str = "x".repeat(6500);
    let big_json = format!(r#"{{"payload": "{big_str}", "count": 42}}"#);
    {
        let mut s = Session::open(&dir).unwrap();
        s.execute_one("CREATE TABLE bigj (id INT PRIMARY KEY, doc JSON NOT NULL);")
            .unwrap();
        s.execute_with_params("INSERT INTO bigj VALUES (1, ?);", &[Value::Text(big_json)])
            .unwrap();
        s.flush().unwrap();
    }
    {
        let mut s = Session::open(&dir).unwrap();
        let rows = select_rows(
            &mut s,
            "SELECT id, CHAR_LENGTH(doc->>'$.payload'), doc->'$.count' FROM bigj;",
        );
        assert_eq!(
            rows,
            vec![vec![
                Value::Int(1),
                Value::BigInt(6500),
                Value::Json("42".into()),
            ]]
        );
    }
    Catalog::open(&dir).unwrap().verify_integrity().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn blob_varbinary_binary_boolean_hex_indexes_and_overflow_all_backends() {
    run_on_all_backends("blob_bin", |s, backend| {
        s.execute_one(
            "CREATE TABLE bins (
                k VARBINARY(16) PRIMARY KEY,
                tag BINARY(4) UNIQUE,
                payload BLOB,
                active BOOLEAN NOT NULL DEFAULT TRUE,
                flag BOOL
            );",
        )
        .unwrap();

        // BLOB cannot be in PK or INDEX without prefix length (1170 / 42000)
        assert_eq!(
            s.execute_one("CREATE TABLE bad_bpk (b BLOB PRIMARY KEY);")
                .unwrap_err()
                .errno,
            1170,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("CREATE INDEX idx_payload ON bins (payload);")
                .unwrap_err()
                .errno,
            1170,
            "backend={backend}"
        );

        // Insert hex literals `0x...` and `X'...'`, including raw non-UTF-8 bytes & NUL bytes
        s.execute_one(
            "INSERT INTO bins VALUES
                (0x0001, X'01020304', 0x48656c6c6f, TRUE, FALSE),
                (0x0002, X'01020305', X'00FFFE01', FALSE, TRUE),
                (X'0010', NULL, X'', 1, NULL);",
        )
        .unwrap();

        // BINARY(4) right-pads shorter values with 0x00 bytes to fixed width 4 (MySQL 8.4 parity)
        s.execute_one("INSERT INTO bins VALUES (0x0020, X'4142', X'01', TRUE, FALSE);")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT HEX(tag) FROM bins WHERE k = 0x0020;"),
            vec![vec![Value::Text("41420000".into())]],
            "backend={backend}"
        );
        s.execute_one("DELETE FROM bins WHERE k = 0x0020;").unwrap();

        // Duplicate VARBINARY PK -> 1062
        assert_eq!(
            s.execute_one("INSERT INTO bins (k, tag, payload) VALUES (0x0001, X'AABBCCDD', X'');")
                .unwrap_err()
                .errno,
            1062,
            "backend={backend}"
        );
        // Duplicate BINARY UNIQUE -> 1062
        assert_eq!(
            s.execute_one("INSERT INTO bins (k, tag, payload) VALUES (0x0099, X'01020304', X'');")
                .unwrap_err()
                .errno,
            1062,
            "backend={backend}"
        );

        // Point lookup on VARBINARY PK and BINARY UNIQUE, ordered lexicographically by byte value
        let rows = select_rows(
            s,
            "SELECT HEX(k), HEX(tag), HEX(payload), LENGTH(payload), OCTET_LENGTH(payload), BIT_LENGTH(payload), active, flag
             FROM bins ORDER BY k;",
        );
        assert_eq!(
            rows,
            vec![
                vec![
                    Value::Text("0001".into()),
                    Value::Text("01020304".into()),
                    Value::Text("48656C6C6F".into()),
                    Value::BigInt(5),
                    Value::BigInt(5),
                    Value::BigInt(40),
                    Value::TinyInt(1),
                    Value::TinyInt(0),
                ],
                vec![
                    Value::Text("0002".into()),
                    Value::Text("01020305".into()),
                    Value::Text("00FFFE01".into()),
                    Value::BigInt(4),
                    Value::BigInt(4),
                    Value::BigInt(32),
                    Value::TinyInt(0),
                    Value::TinyInt(1),
                ],
                vec![
                    Value::Text("0010".into()),
                    Value::Null,
                    Value::Text("".into()),
                    Value::BigInt(0),
                    Value::BigInt(0),
                    Value::BigInt(0),
                    Value::TinyInt(1),
                    Value::Null,
                ],
            ],
            "backend={backend}"
        );

        // Indexed lookup on VARBINARY PK & UNIQUE tag + HEX/UNHEX roundtrip
        let pt = select_rows(
            s,
            "SELECT HEX(k), UNHEX('48656C6C6F'), UNHEX('ZZ') FROM bins WHERE tag = X'01020305';",
        );
        assert_eq!(
            pt,
            vec![vec![
                Value::Text("0002".into()),
                Value::Bytes(b"Hello".to_vec().into_boxed_slice()),
                Value::Null,
            ]],
            "backend={backend}"
        );

        // Exact byte length vs char length on multibyte UTF-8
        let len_row = select_rows(
            s,
            "SELECT LENGTH('é'), CHAR_LENGTH('é'), OCTET_LENGTH('é'), BIT_LENGTH('é');",
        );
        assert_eq!(
            len_row,
            vec![vec![
                Value::BigInt(2),
                Value::BigInt(1),
                Value::BigInt(2),
                Value::BigInt(16),
            ]],
            "backend={backend}"
        );
    });

    // Large >6KB BLOB overflow page round-trip across reopen + verify_integrity
    let dir = temp_dir("blob_overflow");
    let raw_bytes: Vec<u8> = (0..6200).map(|i| (i % 256) as u8).collect();
    {
        let mut s = Session::open(&dir).unwrap();
        s.execute_one("CREATE TABLE bigb (id INT PRIMARY KEY, data LONGBLOB NOT NULL);")
            .unwrap();
        s.execute_with_params(
            "INSERT INTO bigb VALUES (1, ?);",
            &[Value::Bytes(raw_bytes.clone().into_boxed_slice())],
        )
        .unwrap();
        s.flush().unwrap();
    }
    {
        let mut s = Session::open(&dir).unwrap();
        let rows = select_rows(&mut s, "SELECT id, data, OCTET_LENGTH(data) FROM bigb;");
        assert_eq!(
            rows,
            vec![vec![
                Value::Int(1),
                Value::Bytes(raw_bytes.into_boxed_slice()),
                Value::BigInt(6200),
            ]]
        );
    }
    Catalog::open(&dir).unwrap().verify_integrity().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn alter_table_modify_change_rename_col_drop_pk_and_rename_table_all_backends() {
    run_on_all_backends("orm_ddl", |s, backend| {
        s.execute_one(
            "CREATE TABLE users (
                id INT PRIMARY KEY,
                age INT,
                code VARCHAR(8),
                bio VARCHAR(64),
                INDEX idx_code (code),
                CONSTRAINT chk_age CHECK (age >= 0)
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE posts (
                id INT PRIMARY KEY,
                uid INT,
                FOREIGN KEY (uid) REFERENCES users(id) ON DELETE CASCADE ON UPDATE CASCADE
            );",
        )
        .unwrap();
        s.execute_one(
            "INSERT INTO users VALUES (1, 25, 'a1', '{\"k\":1}'), (2, NULL, 'b2', '{\"k\":2}');",
        )
        .unwrap();
        s.execute_one("INSERT INTO posts VALUES (10, 1);").unwrap();

        // Atomic rollback on failed MODIFY: NULL -> NOT NULL fails with 1138, schema & data unchanged
        let err_null = s
            .execute_one("ALTER TABLE users MODIFY COLUMN age INT NOT NULL;")
            .unwrap_err();
        assert_eq!(err_null.errno, 1138, "backend={backend}");
        assert_eq!(
            select_rows(s, "SELECT id, age FROM users ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Int(25)],
                vec![Value::Int(2), Value::Null],
            ],
            "backend={backend}"
        );

        // Atomic rollback on failed MODIFY: narrowing VARCHAR(8) -> VARCHAR(1) fails with
        // 1265, and not with 1406 as in an INSERT
        let err_trunc = s
            .execute_one("ALTER TABLE users MODIFY COLUMN code VARCHAR(1);")
            .unwrap_err();
        assert_eq!(err_trunc.errno, 1265, "backend={backend}");
        assert_eq!(
            select_rows(s, "SELECT code FROM users WHERE code = 'a1';"),
            vec![vec![Value::Text("a1".into())]],
            "backend={backend}"
        );

        // Successful MODIFY: VARCHAR(64) -> JSON converts existing valid JSON strings!
        s.execute_one("ALTER TABLE users MODIFY COLUMN bio JSON;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT bio->'$.k' FROM users WHERE id = 1;"),
            vec![vec![Value::Json("1".into())]],
            "backend={backend}"
        );

        // Successful MODIFY widening VARCHAR(8) -> VARCHAR(32) rebuilding secondary index
        s.execute_one("ALTER TABLE users MODIFY COLUMN code VARCHAR(32) DEFAULT 'init';")
            .unwrap();
        s.execute_one("INSERT INTO users (id, age, bio) VALUES (3, 40, '{\"k\":3}');")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, code FROM users WHERE code = 'init';"),
            vec![vec![Value::Int(3), Value::Text("init".into())]],
            "backend={backend}"
        );

        // MySQL 8.4 refuses to rename a column that a CHECK constraint reads.
        assert_eq!(
            s.execute_one("ALTER TABLE users RENAME COLUMN age TO years;")
                .unwrap_err()
                .errno,
            3959,
            "backend={backend}"
        );
        s.execute_one(
            "ALTER TABLE users DROP CHECK chk_age, RENAME COLUMN age TO years, \
             ADD CONSTRAINT chk_age CHECK (years >= 0);",
        )
        .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO users (id, years) VALUES (4, -5);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        // Renaming referenced parent PK column updates child FK automatically!
        s.execute_one("ALTER TABLE users RENAME COLUMN id TO user_id;")
            .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO posts VALUES (11, 999);")
                .unwrap_err()
                .errno,
            1452,
            "backend={backend}"
        );
        // Cascade still works through renamed column
        s.execute_one("UPDATE users SET user_id = 100 WHERE user_id = 1;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, uid FROM posts;"),
            vec![vec![Value::Int(10), Value::Int(100)]],
            "backend={backend}"
        );

        // ALTER TABLE CHANGE COLUMN (atomic rename + widen INT -> BIGINT)
        s.execute_one("ALTER TABLE users CHANGE COLUMN years age_big BIGINT NOT NULL DEFAULT 0;")
            .unwrap_err(); // row 2 has NULL!
        s.execute_one("UPDATE users SET years = 18 WHERE years IS NULL;")
            .unwrap();
        s.execute_one("ALTER TABLE users DROP CHECK chk_age;")
            .unwrap();
        s.execute_one("ALTER TABLE users CHANGE COLUMN years age_big BIGINT NOT NULL DEFAULT 0;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT user_id, age_big FROM users ORDER BY user_id;"),
            vec![
                vec![Value::Int(2), Value::BigInt(18)],
                vec![Value::Int(3), Value::BigInt(40)],
                vec![Value::Int(100), Value::BigInt(25)],
            ],
            "backend={backend}"
        );

        // ALTER TABLE DROP PRIMARY KEY:
        // 1. Rejected with 1553 when referenced by FK!
        assert_eq!(
            s.execute_one("ALTER TABLE users DROP PRIMARY KEY;")
                .unwrap_err()
                .errno,
            1553,
            "backend={backend}"
        );
        // 2. Rejected with 1075 when AUTO_INCREMENT column has no other key!
        s.execute_one("CREATE TABLE ai_tbl (id INT PRIMARY KEY AUTO_INCREMENT, v INT);")
            .unwrap();
        assert_eq!(
            s.execute_one("ALTER TABLE ai_tbl DROP PRIMARY KEY;")
                .unwrap_err()
                .errno,
            1075,
            "backend={backend}"
        );
        // 3. Succeeds cleanly on table without FK/auto_inc, rebuilding Clustered -> RowId heap!
        s.execute_one(
            "CREATE TABLE drop_pk (id INT PRIMARY KEY, name VARCHAR(16), INDEX idx_n (name));",
        )
        .unwrap();
        s.execute_one("INSERT INTO drop_pk VALUES (1, 'one'), (2, 'two');")
            .unwrap();
        s.execute_one("ALTER TABLE drop_pk DROP PRIMARY KEY;")
            .unwrap();
        // Now duplicate `id` is allowed!
        s.execute_one("INSERT INTO drop_pk VALUES (1, 'one_dup');")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, name FROM drop_pk WHERE name = 'two';"),
            vec![vec![Value::Int(2), Value::Text("two".into())]],
            "backend={backend}"
        );

        // Atomic multi-table RENAME TABLE swap (`a -> tmp, b -> a, tmp -> b`) + FK reference update!
        s.execute_one("CREATE TABLE ta (id INT PRIMARY KEY, v VARCHAR(8));")
            .unwrap();
        s.execute_one("CREATE TABLE tb (id INT PRIMARY KEY, v VARCHAR(8));")
            .unwrap();
        s.execute_one("INSERT INTO ta VALUES (1, 'from_a');")
            .unwrap();
        s.execute_one("INSERT INTO tb VALUES (2, 'from_b');")
            .unwrap();
        s.execute_one("RENAME TABLE ta TO t_tmp, tb TO ta, t_tmp TO tb;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, v FROM ta;"),
            vec![vec![Value::Int(2), Value::Text("from_b".into())]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, v FROM tb;"),
            vec![vec![Value::Int(1), Value::Text("from_a".into())]],
            "backend={backend}"
        );
        // Rename parent table `users` -> `accounts` and verify `posts` FK tracks the new name!
        s.execute_one("RENAME TABLE users TO accounts;").unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO posts VALUES (12, 999);")
                .unwrap_err()
                .errno,
            1452,
            "backend={backend}"
        );
        s.execute_one("DELETE FROM accounts WHERE user_id = 100;")
            .unwrap();
        assert!(
            select_rows(s, "SELECT id FROM posts;").is_empty(),
            "backend={backend}"
        );
    });
}

#[test]
fn extended_fks_composite_set_null_on_update_and_check_constraints_all_backends() {
    run_on_all_backends("fks_checks", |s, backend| {
        // 1. ON DELETE SET NULL DDL validation: NOT NULL rejected with 1830
        s.execute_one("CREATE TABLE orgs (id INT PRIMARY KEY, name VARCHAR(16));")
            .unwrap();
        assert_eq!(
            s.execute_one(
                "CREATE TABLE bad_sn (
                    id INT PRIMARY KEY,
                    org_id INT NOT NULL,
                    FOREIGN KEY (org_id) REFERENCES orgs(id) ON DELETE SET NULL
                );",
            )
            .unwrap_err()
            .errno,
            1830,
            "backend={backend}"
        );

        // 2. ON DELETE SET NULL + ON UPDATE CASCADE + secondary index maintenance
        s.execute_one(
            "CREATE TABLE members (
                id INT PRIMARY KEY,
                org_id INT,
                role VARCHAR(16),
                INDEX idx_org (org_id),
                FOREIGN KEY (org_id) REFERENCES orgs(id) ON DELETE SET NULL ON UPDATE CASCADE
            );",
        )
        .unwrap();
        s.execute_one("INSERT INTO orgs VALUES (1, 'Alpha'), (2, 'Beta');")
            .unwrap();
        s.execute_one(
            "INSERT INTO members VALUES (10, 1, 'lead'), (11, 1, 'dev'), (12, 2, 'ops');",
        )
        .unwrap();

        // Parent UPDATE cascades to child AND updates secondary index!
        s.execute_one("UPDATE orgs SET id = 100 WHERE id = 1;")
            .unwrap();
        assert_eq!(
            select_rows(
                s,
                "SELECT id, org_id FROM members WHERE org_id = 100 ORDER BY id;"
            ),
            vec![
                vec![Value::Int(10), Value::Int(100)],
                vec![Value::Int(11), Value::Int(100)],
            ],
            "backend={backend}"
        );
        assert!(
            select_rows(s, "SELECT id FROM members WHERE org_id = 1;").is_empty(),
            "backend={backend}"
        );

        // Parent DELETE sets child org_id to NULL!
        s.execute_one("DELETE FROM orgs WHERE id = 100;").unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, org_id FROM members ORDER BY id;"),
            vec![
                vec![Value::Int(10), Value::Null],
                vec![Value::Int(11), Value::Null],
                vec![Value::Int(12), Value::Int(2)],
            ],
            "backend={backend}"
        );

        // Parent REPLACE sets child org_id to NULL (because REPLACE deletes old row then inserts new)
        s.execute_one("REPLACE INTO orgs VALUES (2, 'BetaV2');")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, org_id FROM members WHERE id = 12;"),
            vec![vec![Value::Int(12), Value::Null]],
            "backend={backend}"
        );

        // 3. Multi-level ON UPDATE CASCADE (lvl1 -> lvl2 -> lvl3) & ON UPDATE SET NULL
        s.execute_one("CREATE TABLE lvl1 (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE lvl2 (
                id INT PRIMARY KEY,
                p1 INT UNIQUE,
                FOREIGN KEY (p1) REFERENCES lvl1(id) ON UPDATE CASCADE
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE lvl3 (
                id INT PRIMARY KEY,
                p2 INT,
                FOREIGN KEY (p2) REFERENCES lvl2(p1) ON UPDATE SET NULL
            );",
        )
        .unwrap();
        s.execute_one("CREATE INDEX idx_lvl2_p1 ON lvl2 (p1);")
            .unwrap();
        s.execute_one("INSERT INTO lvl1 VALUES (1);").unwrap();
        s.execute_one("INSERT INTO lvl2 VALUES (10, 1);").unwrap();
        s.execute_one("INSERT INTO lvl3 VALUES (100, 1);").unwrap();
        s.execute_one("UPDATE lvl1 SET id = 9 WHERE id = 1;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, p1 FROM lvl2;"),
            vec![vec![Value::Int(10), Value::Int(9)]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, p2 FROM lvl3;"),
            vec![vec![Value::Int(100), Value::Null]],
            "backend={backend}"
        );

        // 4. Composite Foreign Keys + SQL MATCH SIMPLE
        s.execute_one("CREATE TABLE comp_p (a INT NOT NULL, b INT NOT NULL, PRIMARY KEY (a, b));")
            .unwrap();
        s.execute_one(
            "CREATE TABLE comp_c (
                id INT PRIMARY KEY,
                pa INT,
                pb INT,
                FOREIGN KEY (pa, pb) REFERENCES comp_p(a, b) ON DELETE SET NULL ON UPDATE CASCADE
            );",
        )
        .unwrap();
        s.execute_one("INSERT INTO comp_p VALUES (1, 10), (2, 20);")
            .unwrap();
        // MATCH SIMPLE: partial NULL skips FK check!
        s.execute_one("INSERT INTO comp_c VALUES (1, 1, 10), (2, 1, NULL), (3, NULL, 999);")
            .unwrap();
        // Full non-NULL non-existent pair fails 1452
        assert_eq!(
            s.execute_one("INSERT INTO comp_c VALUES (4, 1, 20);")
                .unwrap_err()
                .errno,
            1452,
            "backend={backend}"
        );
        // Composite ON UPDATE CASCADE
        s.execute_one("UPDATE comp_p SET a = 7, b = 70 WHERE a = 1 AND b = 10;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, pa, pb FROM comp_c ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Int(7), Value::Int(70)],
                vec![Value::Int(2), Value::Int(1), Value::Null],
                vec![Value::Int(3), Value::Null, Value::Int(999)],
            ],
            "backend={backend}"
        );
        // Composite ON DELETE SET NULL sets BOTH child columns to NULL!
        s.execute_one("DELETE FROM comp_p WHERE a = 7 AND b = 70;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, pa, pb FROM comp_c WHERE id = 1;"),
            vec![vec![Value::Int(1), Value::Null, Value::Null]],
            "backend={backend}"
        );

        // 5. CHECK constraints (column-level, table-level, NULL passes, 3819, 3813, 3814, 3959, IGNORE)
        assert_eq!(
            s.execute_one("CREATE TABLE bad_c1 (a INT CHECK (a + b > 0), b INT);")
                .unwrap_err()
                .errno,
            3813,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("CREATE TABLE bad_c2 (a INT, CHECK (NOW() IS NOT NULL));")
                .unwrap_err()
                .errno,
            3814,
            "backend={backend}"
        );
        s.execute_one(
            "CREATE TABLE products (
                id INT PRIMARY KEY,
                price INT CHECK (price > 0),
                discount INT DEFAULT 0,
                CONSTRAINT chk_disc CHECK (discount >= 0 AND discount < price)
            );",
        )
        .unwrap();
        // Valid + NULL (UNKNOWN passes per SQL standard!)
        s.execute_one("INSERT INTO products VALUES (1, 100, 10), (2, NULL, 5);")
            .unwrap();
        // Violation on INSERT -> 3819
        let chk_err = s
            .execute_one("INSERT INTO products VALUES (3, -1, 0);")
            .unwrap_err();
        assert_eq!(chk_err.errno, 3819, "backend={backend}");
        assert_eq!(
            s.execute_one("INSERT INTO products VALUES (3, 10, 10);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        // Violation on UPDATE -> 3819 and row stays intact
        assert_eq!(
            s.execute_one("UPDATE products SET discount = 150 WHERE id = 1;")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        // Violation on REPLACE -> 3819
        assert_eq!(
            s.execute_one("REPLACE INTO products VALUES (1, -5, 0);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        // INSERT IGNORE skips CHECK-violating row with warning 3819, inserts valid row!
        let ig_out = s
            .execute_one("INSERT IGNORE INTO products VALUES (10, -5, 0), (11, 50, 5);")
            .unwrap();
        assert_eq!(
            ig_out,
            QueryOutput::Exec {
                matched_rows: 1,
                changed_rows: 1,
                affected_rows: 1,
            },
            "backend={backend}"
        );
        assert_eq!(
            s.last_warnings().iter().map(|w| w.code).collect::<Vec<_>>(),
            vec![3819],
            "backend={backend}"
        );
        // DROP COLUMN referenced by CHECK -> 3959
        assert_eq!(
            s.execute_one("ALTER TABLE products DROP COLUMN discount;")
                .unwrap_err()
                .errno,
            3959,
            "backend={backend}"
        );
        // ALTER TABLE ADD CHECK validates existing rows (3819 if existing row violates)
        assert_eq!(
            s.execute_one("ALTER TABLE products ADD CONSTRAINT chk_hi CHECK (price > 80);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        s.execute_one("ALTER TABLE products ADD CONSTRAINT chk_lo CHECK (price >= 10);")
            .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO products VALUES (12, 5, 0);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        // ALTER TABLE DROP CHECK allows previously blocked values
        s.execute_one("ALTER TABLE products DROP CHECK chk_lo;")
            .unwrap();
        s.execute_one("INSERT INTO products VALUES (12, 5, 0);")
            .unwrap();
    });
}

#[test]
fn views_ddl_expansion_info_schema_privileges_and_persistence_all_backends() {
    run_on_all_backends("views", |s, backend| {
        s.execute_one("CREATE TABLE emp (id INT PRIMARY KEY, dept VARCHAR(16), salary INT);")
            .unwrap();
        s.execute_one("INSERT INTO emp VALUES (1, 'eng', 120), (2, 'eng', 150), (3, 'sales', 90);")
            .unwrap();

        // Create view + view with explicit column aliases + chained view (v_top -> v_eng)
        s.execute_one("CREATE VIEW v_eng AS SELECT id, salary FROM emp WHERE dept = 'eng';")
            .unwrap();
        s.execute_one(
            "CREATE VIEW v_eng_renamed (emp_id, comp) AS SELECT id, salary * 2 FROM v_eng;",
        )
        .unwrap();

        // Duplicate view without OR REPLACE -> 1050; base table collision -> 1050 / 1347
        assert_eq!(
            s.execute_one("CREATE VIEW v_eng AS SELECT 1;")
                .unwrap_err()
                .errno,
            1050,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("CREATE OR REPLACE VIEW emp AS SELECT 1;")
                .unwrap_err()
                .errno,
            1347,
            "backend={backend}"
        );
        // Column count mismatch -> 1353
        assert_eq!(
            s.execute_one("CREATE VIEW v_bad (a, b, c) AS SELECT id, salary FROM emp;")
                .unwrap_err()
                .errno,
            1353,
            "backend={backend}"
        );
        // Cyclic view rejected with 1356 (direct & indirect)
        assert_eq!(
            s.execute_one("CREATE OR REPLACE VIEW v_eng AS SELECT * FROM v_eng;")
                .unwrap_err()
                .errno,
            1356,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("CREATE OR REPLACE VIEW v_eng AS SELECT emp_id AS id, comp AS salary FROM v_eng_renamed;")
                .unwrap_err()
                .errno,
            1356,
            "backend={backend}"
        );
        // `?` placeholder rejected with 1351
        assert_eq!(
            s.execute_one("CREATE VIEW v_param AS SELECT id FROM emp WHERE salary > ?;")
                .unwrap_err()
                .errno,
            1351,
            "backend={backend}"
        );

        // Read expansion: SELECT, JOIN, CTE, subquery, INSERT ... SELECT, EXPLAIN, prepared statement
        let (cols, rows) =
            select_cols_and_rows(s, "SELECT emp_id, comp FROM v_eng_renamed ORDER BY emp_id;");
        assert_eq!(cols, vec!["emp_id", "comp"], "backend={backend}");
        assert_eq!(
            rows,
            vec![
                vec![Value::Int(1), Value::BigInt(240)],
                vec![Value::Int(2), Value::BigInt(300)],
            ],
            "backend={backend}"
        );

        // JOIN view with base table + CTE referencing view
        let joined = select_rows(
            s,
            "WITH hi AS (SELECT emp_id, comp FROM v_eng_renamed WHERE comp >= 250)
             SELECT e.dept, h.emp_id, h.comp FROM hi h JOIN emp e ON e.id = h.emp_id;",
        );
        assert_eq!(
            joined,
            vec![vec![
                Value::Text("eng".into()),
                Value::Int(2),
                Value::BigInt(300),
            ]],
            "backend={backend}"
        );

        // INSERT ... SELECT from view
        s.execute_one("CREATE TABLE snap (id INT PRIMARY KEY, pay BIGINT);")
            .unwrap();
        s.execute_one("INSERT INTO snap SELECT emp_id, comp FROM v_eng_renamed;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, pay FROM snap ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::BigInt(240)],
                vec![Value::Int(2), Value::BigInt(300)],
            ],
            "backend={backend}"
        );

        // Prepared statement over view
        let _prep = s
            .prepare_statement("SELECT emp_id, comp FROM v_eng_renamed WHERE comp > ?;")
            .unwrap();
        let QueryOutput::Rows { rows: p_rows, .. } = s
            .execute_with_params(
                "SELECT emp_id, comp FROM v_eng_renamed WHERE comp > ?;",
                &[Value::Int(250)],
            )
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(
            p_rows,
            vec![vec![Value::Int(2), Value::BigInt(300)]],
            "backend={backend}"
        );

        // SHOW FULL TABLES, SHOW CREATE VIEW, SHOW CREATE TABLE (on view), DESCRIBE view, EXPLAIN
        let full_tables = select_rows(s, "SHOW FULL TABLES;");
        assert!(
            full_tables.contains(&vec![
                Value::Text("emp".into()),
                Value::Text("BASE TABLE".into()),
            ]) && full_tables.contains(&vec![
                Value::Text("v_eng".into()),
                Value::Text("VIEW".into()),
            ]),
            "backend={backend}, got={full_tables:?}"
        );
        let scv = select_rows(s, "SHOW CREATE VIEW v_eng_renamed;");
        assert_eq!(scv[0][0], Value::Text("v_eng_renamed".into()));
        assert!(
            matches!(&scv[0][1], Value::Text(ddl) if ddl.starts_with("CREATE ALGORITHM=UNDEFINED ") && ddl.contains("VIEW `v_eng_renamed` (`emp_id`")),
            "backend={backend}, ddl={:?}",
            scv[0][1]
        );
        let desc = select_rows(s, "DESCRIBE v_eng_renamed;");
        assert_eq!(desc.len(), 2, "backend={backend}");
        assert_eq!(desc[0][0], Value::Text("emp_id".into()));
        assert_eq!(desc[1][0], Value::Text("comp".into()));
        let exp = select_rows(s, "EXPLAIN SELECT * FROM v_eng;");
        assert!(!exp.is_empty(), "backend={backend}");

        // INFORMATION_SCHEMA.VIEWS & TABLES
        let is_views = select_rows(
            s,
            "SELECT TABLE_NAME, IS_UPDATABLE FROM INFORMATION_SCHEMA.VIEWS ORDER BY TABLE_NAME;",
        );
        assert_eq!(
            is_views,
            vec![
                vec![Value::Text("v_eng".into()), Value::Text("YES".into())],
                vec![
                    Value::Text("v_eng_renamed".into()),
                    Value::Text("YES".into())
                ],
            ],
            "backend={backend}"
        );
        let is_tbl_types = select_rows(
            s,
            "SELECT TABLE_NAME, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME IN ('emp', 'v_eng') ORDER BY TABLE_NAME;",
        );
        assert_eq!(
            is_tbl_types,
            vec![
                vec![Value::Text("emp".into()), Value::Text("BASE TABLE".into())],
                vec![Value::Text("v_eng".into()), Value::Text("VIEW".into())],
            ],
            "backend={backend}"
        );

        // DML on non-updatable view (GROUP BY) rejected with 1288; table-DDL on view rejected with 1347
        s.execute_one(
            "CREATE VIEW v_dept_agg AS SELECT dept, COUNT(*) AS cnt FROM emp GROUP BY dept;",
        )
        .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO v_dept_agg VALUES ('ops', 1);")
                .unwrap_err()
                .errno,
            1288,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("UPDATE v_dept_agg SET cnt = 0;")
                .unwrap_err()
                .errno,
            1288,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("DELETE FROM v_dept_agg;").unwrap_err().errno,
            1288,
            "backend={backend}"
        );
        s.execute_one("DROP VIEW v_dept_agg;").unwrap();
        assert_eq!(
            s.execute_one("DROP TABLE v_eng;").unwrap_err().errno,
            1347,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("TRUNCATE TABLE v_eng;").unwrap_err().errno,
            1347,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("ALTER TABLE v_eng ADD COLUMN x INT;")
                .unwrap_err()
                .errno,
            1347,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("DROP VIEW emp;").unwrap_err().errno,
            1347,
            "backend={backend}"
        );

        // CREATE OR REPLACE VIEW updates definition; DROP VIEW [IF EXISTS]
        s.execute_one(
            "CREATE OR REPLACE VIEW v_eng AS SELECT id, salary FROM emp WHERE salary >= 150;",
        )
        .unwrap();
        assert_eq!(
            select_rows(s, "SELECT emp_id, comp FROM v_eng_renamed;"),
            vec![vec![Value::Int(2), Value::BigInt(300)]],
            "backend={backend}"
        );
        s.execute_one("DROP VIEW v_eng_renamed, v_eng;").unwrap();
        assert_eq!(
            s.execute_one("DROP VIEW v_eng;").unwrap_err().errno,
            1051,
            "backend={backend}"
        );
        s.execute_one("DROP VIEW IF EXISTS v_eng;").unwrap();
    });

    // Privilege enforcement on views (`SELECT` on view)
    let sc = SharedCatalog::new();
    let accounts = AccountStore::new_in_memory("root", "pw").unwrap();
    let root_cfg = SessionConfig {
        database: Some("app".to_owned()),
        current_user: Some("root".to_owned()),
        ..SessionConfig::default()
    };
    let mut root =
        Session::with_shared_catalog(root_cfg, sc.clone()).with_account_store(accounts.clone());
    root.execute_one("CREATE TABLE secret (id INT PRIMARY KEY, pub_v INT, priv_v INT);")
        .unwrap();
    root.execute_one("INSERT INTO secret VALUES (1, 42, 999);")
        .unwrap();
    root.execute_one("CREATE VIEW v_pub AS SELECT id, pub_v FROM secret;")
        .unwrap();
    root.execute_one("CREATE USER 'reader'@'%' IDENTIFIED BY 'pw';")
        .unwrap();

    let reader_cfg = SessionConfig {
        database: Some("app".to_owned()),
        current_user: Some("reader".to_owned()),
        ..SessionConfig::default()
    };
    let mut reader = Session::with_shared_catalog(reader_cfg, sc).with_account_store(accounts);
    assert_eq!(
        reader
            .execute_one("SELECT * FROM v_pub;")
            .unwrap_err()
            .errno,
        1142
    );
    root.execute_one("GRANT SELECT ON app.v_pub TO 'reader'@'%';")
        .unwrap();
    assert_eq!(
        select_rows(&mut reader, "SELECT id, pub_v FROM v_pub;"),
        vec![vec![Value::Int(1), Value::Int(42)]]
    );
    // Underlying table remains denied!
    assert_eq!(
        reader
            .execute_one("SELECT * FROM secret;")
            .unwrap_err()
            .errno,
        1142
    );
}

#[test]
fn catalog_v6_reopen_logical_export_import_backup_restore_and_preview_alter() {
    let src_dir = temp_dir("v6_src");
    let dst_dir = temp_dir("v6_imp");
    let bak_dir = temp_dir("v6_bak");
    let res_dir = temp_dir("v6_res");

    {
        let mut s = Session::open(&src_dir).unwrap();
        s.execute_one(
            "CREATE TABLE parent_k (
                k1 INT NOT NULL,
                k2 VARBINARY(8) NOT NULL,
                meta JSON,
                PRIMARY KEY (k1, k2)
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE child_k (
                id INT PRIMARY KEY,
                pk1 INT,
                pk2 VARBINARY(8),
                raw_bin BLOB,
                score INT CHECK (score >= 0),
                FOREIGN KEY (pk1, pk2) REFERENCES parent_k(k1, k2) ON DELETE SET NULL ON UPDATE CASCADE
            );",
        )
        .unwrap();
        s.execute_one("INSERT INTO parent_k VALUES (1, X'0A0B', '{\"env\":\"prod\"}');")
            .unwrap();
        s.execute_one("INSERT INTO child_k VALUES (10, 1, X'0A0B', X'00FFAA', 99);")
            .unwrap();
        s.execute_one("CREATE VIEW v_base AS SELECT id, score FROM child_k;")
            .unwrap();
        s.execute_one("CREATE VIEW v_top (cid, doubled) AS SELECT id, score * 2 FROM v_base;")
            .unwrap();
        s.flush().unwrap();
    };
    let sql_dump = {
        let mut cat = Catalog::open(&src_dir).unwrap();
        cat.verify_integrity().unwrap();
        let preview_mod = preview_alter(
            &mut cat,
            "ALTER TABLE child_k MODIFY COLUMN score BIGINT NOT NULL;",
        )
        .unwrap();
        assert!(preview_mod.requires_table_rewrite);
        let preview_chk = preview_alter(
            &mut cat,
            "ALTER TABLE child_k ADD CONSTRAINT chk_s CHECK (score < 1000);",
        )
        .unwrap();
        assert!(!preview_chk.requires_table_rewrite);
        export_logical_sql(&mut cat).unwrap()
    };

    // Reopen original V6 DB and verify views, JSON, BLOB, composite FKs, CHECK survive!
    {
        let mut s = Session::open(&src_dir).unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT cid, doubled FROM v_top;"),
            vec![vec![Value::Int(10), Value::BigInt(198)]]
        );
        assert_eq!(
            s.execute_one("INSERT INTO child_k VALUES (11, 1, X'0A0B', X'01', -1);")
                .unwrap_err()
                .errno,
            3819
        );
    }
    Catalog::open(&src_dir).unwrap().verify_integrity().unwrap();

    // Import logical SQL into fresh DB and verify exact equivalence!
    {
        let mut s = Session::open(&dst_dir).unwrap();
        import_logical_sql(&mut s, &sql_dump).unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT cid, doubled FROM v_top;"),
            vec![vec![Value::Int(10), Value::BigInt(198)]]
        );
        assert_eq!(
            select_rows(
                &mut s,
                "SELECT HEX(pk2), HEX(raw_bin) FROM child_k WHERE id = 10;"
            ),
            vec![vec![
                Value::Text("0A0B".into()),
                Value::Text("00FFAA".into())
            ]]
        );
        assert_eq!(
            s.execute_one("INSERT INTO child_k VALUES (11, 1, X'0A0B', X'01', -5);")
                .unwrap_err()
                .errno,
            3819
        );
        s.flush().unwrap();
    }
    Catalog::open(&dst_dir).unwrap().verify_integrity().unwrap();

    // Physical backup + verify + restore round-trip
    backup_data_dir(&src_dir, &bak_dir).unwrap();
    verify_backup(&bak_dir).unwrap();
    restore_backup(&bak_dir, &res_dir).unwrap();
    {
        let mut s = Session::open(&res_dir).unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT cid, doubled FROM v_top;"),
            vec![vec![Value::Int(10), Value::BigInt(198)]]
        );
    }
    Catalog::open(&res_dir).unwrap().verify_integrity().unwrap();

    let _ = fs::remove_dir_all(&src_dir);
    let _ = fs::remove_dir_all(&dst_dir);
    let _ = fs::remove_dir_all(&bak_dir);
    let _ = fs::remove_dir_all(&res_dir);
}

#[test]
fn concurrent_shared_catalog_fk_cascades_preserve_lock_order_and_atomicity() {
    let dir = temp_dir("conc_fk");
    let sc = SharedCatalog::open(&dir).unwrap();
    {
        let mut init = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
        init.execute_one("CREATE TABLE parents (id INT PRIMARY KEY, name VARCHAR(16));")
            .unwrap();
        init.execute_one(
            "CREATE TABLE children (
                id INT PRIMARY KEY,
                pid INT,
                val INT CHECK (val >= 0),
                FOREIGN KEY (pid) REFERENCES parents(id) ON DELETE SET NULL ON UPDATE CASCADE
            );",
        )
        .unwrap();
        for i in 1..=20 {
            init.execute_one(&format!("INSERT INTO parents VALUES ({i}, 'p{i}');"))
                .unwrap();
            init.execute_one(&format!(
                "INSERT INTO children VALUES ({}, {i}, 10), ({}, {i}, 20);",
                i * 10,
                i * 10 + 1
            ))
            .unwrap();
        }
    }

    // Spawn 4 concurrent workers updating disjoint parents (ON UPDATE CASCADE) & deleting others (ON DELETE SET NULL)
    let mut handles = Vec::new();
    for worker in 0..4i32 {
        let sc_w = sc.clone();
        handles.push(thread::spawn(move || {
            let mut s = Session::with_shared_catalog(SessionConfig::default(), sc_w);
            let start = worker * 5 + 1;
            // Shift first 3 parents by +1000 (ON UPDATE CASCADE)
            for p in start..(start + 3) {
                s.execute_one(&format!(
                    "UPDATE parents SET id = {} WHERE id = {p};",
                    p + 1000
                ))
                .unwrap();
            }
            // Delete last 2 parents (ON DELETE SET NULL)
            for p in (start + 3)..(start + 5) {
                s.execute_one(&format!("DELETE FROM parents WHERE id = {p};"))
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let mut verify = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    assert_eq!(
        select_rows(&mut verify, "SELECT COUNT(*) FROM parents;"),
        vec![vec![Value::BigInt(12)]]
    );
    assert_eq!(
        select_rows(
            &mut verify,
            "SELECT COUNT(*) FROM children WHERE pid >= 1000;"
        ),
        vec![vec![Value::BigInt(24)]]
    );
    assert_eq!(
        select_rows(
            &mut verify,
            "SELECT COUNT(*) FROM children WHERE pid IS NULL;"
        ),
        vec![vec![Value::BigInt(16)]]
    );
    sc.lock().verify_integrity().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wire_protocol_text_and_binary_prepared_json_blob_views() {
    const MAX_PKT: usize = 16 * 1024 * 1024;
    let dir = temp_dir("wire_b5");
    let mut server =
        LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "b5db").with_data_dir(dir.clone()))
            .unwrap();
    let addr = server.local_addr();

    let mut stream = TcpStream::connect(addr).unwrap();
    // 1. Handshake
    let (seq, greeting) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(seq, 0);
    let mut off = 1;
    while greeting[off] != 0 {
        off += 1;
    }
    off += 1 + 4; // NUL + conn_id
    let mut nonce = [0u8; 20];
    nonce[..8].copy_from_slice(&greeting[off..off + 8]);
    off += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
    nonce[8..20].copy_from_slice(&greeting[off..off + 12]);

    let caps: u32 = CLIENT_LONG_PASSWORD
        | CLIENT_LONG_FLAG
        | CLIENT_CONNECT_WITH_DB
        | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS
        | CLIENT_SECURE_CONNECTION
        | CLIENT_PLUGIN_AUTH
        | CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
        | CLIENT_DEPRECATE_EOF;
    let scramble = compute_caching_sha2_scramble("pw", &nonce);
    let mut hs = Vec::new();
    hs.extend_from_slice(&caps.to_le_bytes());
    hs.extend_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
    hs.push(45); // utf8mb4
    hs.extend_from_slice(&[0u8; 23]);
    hs.extend_from_slice(b"root\0");
    write_lenenc_int(&mut hs, scramble.len() as u64);
    hs.extend_from_slice(&scramble);
    hs.extend_from_slice(b"b5db\0");
    hs.extend_from_slice(b"caching_sha2_password\0");
    write_packet(&mut stream, 1, &hs).unwrap();
    let (_, auth_resp) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    if auth_resp == [0x01, 0x03] {
        // caching_sha2_password fast-auth success marker followed by OK packet
        let (_, ok_resp) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
        assert_eq!(ok_resp[0], 0x00, "expected OK auth packet after fast-auth");
    } else {
        assert_eq!(auth_resp[0], 0x00, "expected OK auth packet");
    }

    // Helper for simple text query expecting OK
    let exec_ok = |stream: &mut TcpStream, sql: &str| {
        let mut p = Vec::with_capacity(1 + sql.len());
        p.push(COM_QUERY);
        p.extend_from_slice(sql.as_bytes());
        write_packet(stream, 0, &p).unwrap();
        let (_, resp) = read_packet(stream, MAX_PKT).unwrap().unwrap();
        assert_eq!(resp[0], 0x00, "expected OK for `{sql}`, got {resp:?}");
    };

    exec_ok(
        &mut stream,
        "CREATE TABLE wire_t (id INT PRIMARY KEY, doc JSON, raw_b BLOB, vb VARBINARY(16));",
    );
    exec_ok(
        &mut stream,
        "CREATE VIEW wire_v AS SELECT id, doc, raw_b, vb FROM wire_t;",
    );

    // 2. Binary COM_STMT_PREPARE INSERT with JSON + raw non-UTF-8 BLOB + VARBINARY params!
    let ins_sql = "INSERT INTO wire_t VALUES (?, ?, ?, ?)";
    let mut prep_pkt = Vec::with_capacity(1 + ins_sql.len());
    prep_pkt.push(COM_STMT_PREPARE);
    prep_pkt.extend_from_slice(ins_sql.as_bytes());
    write_packet(&mut stream, 0, &prep_pkt).unwrap();
    let (_, prep_ok) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(prep_ok[0], 0x00);
    let ins_stmt_id = u32::from_le_bytes([prep_ok[1], prep_ok[2], prep_ok[3], prep_ok[4]]);
    let num_params = u16::from_le_bytes([prep_ok[7], prep_ok[8]]);
    assert_eq!(num_params, 4);
    for _ in 0..num_params {
        let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    }

    // COM_STMT_EXECUTE INSERT (1, '{"b":2,"a":1}', [0x00, 0xFF, 0xFE, 0x01], [0xDE, 0xAD])
    let raw_blob: &[u8] = &[0x00, 0xFF, 0xFE, 0x01];
    let raw_vb: &[u8] = &[0xDE, 0xAD];
    let mut exec_pkt = Vec::new();
    exec_pkt.push(COM_STMT_EXECUTE);
    exec_pkt.extend_from_slice(&ins_stmt_id.to_le_bytes());
    exec_pkt.push(0); // flags
    exec_pkt.extend_from_slice(&1u32.to_le_bytes()); // iter count
    exec_pkt.push(0); // null bitmap (4 params -> 1 byte, all non-null)
    exec_pkt.push(1); // new_params_bind_flag = 1
    exec_pkt.extend_from_slice(&[MYSQL_TYPE_LONG, 0]);
    exec_pkt.extend_from_slice(&[MYSQL_TYPE_JSON, 0]);
    exec_pkt.extend_from_slice(&[MYSQL_TYPE_BLOB, 0]);
    exec_pkt.extend_from_slice(&[MYSQL_TYPE_VAR_STRING, 0]);
    exec_pkt.extend_from_slice(&1i32.to_le_bytes());
    write_lenenc_str(&mut exec_pkt, br#"{"b":2,"a":1}"#);
    write_lenenc_str(&mut exec_pkt, raw_blob);
    write_lenenc_str(&mut exec_pkt, raw_vb);
    write_packet(&mut stream, 0, &exec_pkt).unwrap();
    let (_, exec_resp) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(exec_resp[0], 0x00, "binary INSERT failed: {exec_resp:?}");

    // 3. Binary COM_STMT_PREPARE + EXECUTE SELECT over VIEW!
    let sel_sql = "SELECT id, doc, raw_b, vb FROM wire_v WHERE id = ?";
    let mut sp = Vec::with_capacity(1 + sel_sql.len());
    sp.push(COM_STMT_PREPARE);
    sp.extend_from_slice(sel_sql.as_bytes());
    write_packet(&mut stream, 0, &sp).unwrap();
    let (_, sp_ok) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(sp_ok[0], 0x00);
    let sel_stmt_id = u32::from_le_bytes([sp_ok[1], sp_ok[2], sp_ok[3], sp_ok[4]]);
    let sel_cols = u16::from_le_bytes([sp_ok[5], sp_ok[6]]);
    let sel_params = u16::from_le_bytes([sp_ok[7], sp_ok[8]]);
    assert_eq!(sel_cols, 4);
    assert_eq!(sel_params, 1);
    let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap(); // 1 param def
    for _ in 0..sel_cols {
        let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap(); // 4 col defs
    }

    let mut ex_sel = Vec::new();
    ex_sel.push(COM_STMT_EXECUTE);
    ex_sel.extend_from_slice(&sel_stmt_id.to_le_bytes());
    ex_sel.push(0);
    ex_sel.extend_from_slice(&1u32.to_le_bytes());
    ex_sel.push(0); // null bitmap
    ex_sel.push(1); // new_params_bind_flag
    ex_sel.extend_from_slice(&[MYSQL_TYPE_LONG, 0]);
    ex_sel.extend_from_slice(&1i32.to_le_bytes());
    write_packet(&mut stream, 0, &ex_sel).unwrap();

    // Parse binary resultset: column count, 4 column defs (verify wire types + binary charset/flags!), 1 binary row, OK/EOF
    let (_, col_cnt_pkt) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(col_cnt_pkt, vec![4]);
    let mut wire_meta = Vec::new();
    for _ in 0..4 {
        let (_, cdef) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
        let mut pos = 0usize;
        for _ in 0..6 {
            let len = read_lenenc_int(&cdef, &mut pos).unwrap() as usize;
            pos += len;
        }
        let fixed_len = read_lenenc_int(&cdef, &mut pos).unwrap();
        assert_eq!(fixed_len, 0x0c);
        let charset = u16::from_le_bytes([cdef[pos], cdef[pos + 1]]);
        let col_type = cdef[pos + 6];
        let flags = u16::from_le_bytes([cdef[pos + 7], cdef[pos + 8]]);
        wire_meta.push((charset, col_type, flags));
    }
    // col 1 = JSON (0xF5), col 2 = BLOB (0xFC, charset 63, BINARY_FLAG), col 3 = VARBINARY (0xFD, charset 63, BINARY_FLAG)
    assert_eq!(wire_meta[1].1, MYSQL_TYPE_JSON);
    assert_eq!(wire_meta[2].0, 63);
    assert_eq!(wire_meta[2].1, MYSQL_TYPE_BLOB);
    assert_ne!(wire_meta[2].2 & FIELD_FLAG_BINARY, 0);
    assert_eq!(wire_meta[3].0, 63);
    assert_eq!(wire_meta[3].1, MYSQL_TYPE_VAR_STRING);
    assert_ne!(wire_meta[3].2 & FIELD_FLAG_BINARY, 0);

    // Decode binary row
    let (_, row_pkt) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(row_pkt[0], 0x00); // binary row header
    assert_eq!(row_pkt[1], 0x00); // null bitmap (no nulls)
    let mut rpos = 2usize;
    let id_val = i32::from_le_bytes(row_pkt[rpos..rpos + 4].try_into().unwrap());
    rpos += 4;
    assert_eq!(id_val, 1);
    let read_bin_bytes = |data: &[u8], pos: &mut usize| -> Vec<u8> {
        let len = read_lenenc_int(data, pos).unwrap() as usize;
        let out = data[*pos..*pos + len].to_vec();
        *pos += len;
        out
    };
    assert_eq!(read_bin_bytes(&row_pkt, &mut rpos), br#"{"a": 1, "b": 2}"#);
    assert_eq!(read_bin_bytes(&row_pkt, &mut rpos), raw_blob);
    assert_eq!(read_bin_bytes(&row_pkt, &mut rpos), raw_vb);

    let (_, eof_pkt) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(eof_pkt[0], 0xFE);

    // 4. Text COM_QUERY SELECT over wire_v also delivers exact JSON + raw binary BLOB/VARBINARY bytes
    let text_sel = "SELECT id, doc, raw_b, vb FROM wire_v WHERE id = 1;";
    let mut tq = Vec::with_capacity(1 + text_sel.len());
    tq.push(COM_QUERY);
    tq.extend_from_slice(text_sel.as_bytes());
    write_packet(&mut stream, 0, &tq).unwrap();
    let (_, t_cnt) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(t_cnt, vec![4]);
    for _ in 0..4 {
        let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    }
    let (_, t_row) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    let mut tpos = 0usize;
    assert_eq!(read_bin_bytes(&t_row, &mut tpos), b"1");
    assert_eq!(read_bin_bytes(&t_row, &mut tpos), br#"{"a": 1, "b": 2}"#);
    assert_eq!(read_bin_bytes(&t_row, &mut tpos), raw_blob);
    assert_eq!(read_bin_bytes(&t_row, &mut tpos), raw_vb);
    let (_, t_eof) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(t_eof[0], 0xFE);

    // 5. Finding #1 regression: raw NON-UTF-8 bytes (`[0xFF, 0xFE, 0x80, 0x00]`) bound via
    //    MYSQL_TYPE_VAR_STRING succeed for VARBINARY and fail with 1366 for VARCHAR!
    exec_ok(
        &mut stream,
        "CREATE TABLE wire_utf8 (id INT PRIMARY KEY, vb VARBINARY(16), vc VARCHAR(16));",
    );
    let ins_vb_sql = "INSERT INTO wire_utf8 (id, vb) VALUES (?, ?)";
    let mut p_vb = Vec::with_capacity(1 + ins_vb_sql.len());
    p_vb.push(COM_STMT_PREPARE);
    p_vb.extend_from_slice(ins_vb_sql.as_bytes());
    write_packet(&mut stream, 0, &p_vb).unwrap();
    let (_, p_vb_ok) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(p_vb_ok[0], 0x00);
    let vb_stmt_id = u32::from_le_bytes([p_vb_ok[1], p_vb_ok[2], p_vb_ok[3], p_vb_ok[4]]);
    for _ in 0..2 {
        let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    }
    let bad_utf8: &[u8] = &[0xFF, 0xFE, 0x80, 0x00];
    let mut ex_vb = Vec::new();
    ex_vb.push(COM_STMT_EXECUTE);
    ex_vb.extend_from_slice(&vb_stmt_id.to_le_bytes());
    ex_vb.push(0);
    ex_vb.extend_from_slice(&1u32.to_le_bytes());
    ex_vb.push(0);
    ex_vb.push(1);
    ex_vb.extend_from_slice(&[MYSQL_TYPE_LONG, 0, MYSQL_TYPE_VAR_STRING, 0]);
    ex_vb.extend_from_slice(&1i32.to_le_bytes());
    write_lenenc_str(&mut ex_vb, bad_utf8);
    write_packet(&mut stream, 0, &ex_vb).unwrap();
    let (_, ex_vb_resp) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(
        ex_vb_resp[0], 0x00,
        "non-UTF-8 VAR_STRING into VARBINARY must succeed: {ex_vb_resp:?}"
    );
    // Valid UTF-8 VAR_STRING into VARBINARY also succeeds
    let mut ex_vb2 = Vec::new();
    ex_vb2.push(COM_STMT_EXECUTE);
    ex_vb2.extend_from_slice(&vb_stmt_id.to_le_bytes());
    ex_vb2.push(0);
    ex_vb2.extend_from_slice(&1u32.to_le_bytes());
    ex_vb2.push(0);
    ex_vb2.push(1);
    ex_vb2.extend_from_slice(&[MYSQL_TYPE_LONG, 0, MYSQL_TYPE_VAR_STRING, 0]);
    ex_vb2.extend_from_slice(&2i32.to_le_bytes());
    write_lenenc_str(&mut ex_vb2, b"hello");
    write_packet(&mut stream, 0, &ex_vb2).unwrap();
    let (_, ex_vb2_resp) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(ex_vb2_resp[0], 0x00);

    // Non-UTF-8 VAR_STRING into VARCHAR must fail cleanly with errno 1366!
    let ins_vc_sql = "INSERT INTO wire_utf8 (id, vc) VALUES (?, ?)";
    let mut p_vc = Vec::with_capacity(1 + ins_vc_sql.len());
    p_vc.push(COM_STMT_PREPARE);
    p_vc.extend_from_slice(ins_vc_sql.as_bytes());
    write_packet(&mut stream, 0, &p_vc).unwrap();
    let (_, p_vc_ok) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(p_vc_ok[0], 0x00);
    let vc_stmt_id = u32::from_le_bytes([p_vc_ok[1], p_vc_ok[2], p_vc_ok[3], p_vc_ok[4]]);
    for _ in 0..2 {
        let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    }
    let mut ex_vc = Vec::new();
    ex_vc.push(COM_STMT_EXECUTE);
    ex_vc.extend_from_slice(&vc_stmt_id.to_le_bytes());
    ex_vc.push(0);
    ex_vc.extend_from_slice(&1u32.to_le_bytes());
    ex_vc.push(0);
    ex_vc.push(1);
    ex_vc.extend_from_slice(&[MYSQL_TYPE_LONG, 0, MYSQL_TYPE_VAR_STRING, 0]);
    ex_vc.extend_from_slice(&3i32.to_le_bytes());
    write_lenenc_str(&mut ex_vc, bad_utf8);
    write_packet(&mut stream, 0, &ex_vc).unwrap();
    let (_, ex_vc_resp) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(
        ex_vc_resp[0], 0xFF,
        "expected ERR packet for non-UTF-8 VARCHAR"
    );
    let vc_errno = u16::from_le_bytes([ex_vc_resp[1], ex_vc_resp[2]]);
    assert_eq!(vc_errno, 1366, "expected errno 1366 for non-UTF-8 VARCHAR");

    // Verify stored raw bytes came back intact via text COM_QUERY
    let sel_utf8 = "SELECT HEX(vb) FROM wire_utf8 ORDER BY id;";
    let mut su = Vec::with_capacity(1 + sel_utf8.len());
    su.push(COM_QUERY);
    su.extend_from_slice(sel_utf8.as_bytes());
    write_packet(&mut stream, 0, &su).unwrap();
    let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap(); // col count
    let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap(); // col def
    let (_, r1) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    let mut p1 = 0usize;
    assert_eq!(read_bin_bytes(&r1, &mut p1), b"FFFE8000");
    let (_, r2) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    let mut p2 = 0usize;
    assert_eq!(read_bin_bytes(&r2, &mut p2), b"68656C6C6F");
    let (_, su_eof) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(su_eof[0], 0xFE);

    // Finding #7 regression: binding raw `0xFF` via MYSQL_TYPE_VAR_STRING into an INT column
    // MUST fail with errno 1366 (never silently become integer 255!), while binding `0xFF` via
    // MYSQL_TYPE_BLOB into an INT column still coerces as binary integer 255.
    exec_ok(
        &mut stream,
        "CREATE TABLE wire_int (id INT PRIMARY KEY, n INT);",
    );
    let ins_int_sql = "INSERT INTO wire_int VALUES (?, ?)";
    let mut p_int = Vec::with_capacity(1 + ins_int_sql.len());
    p_int.push(COM_STMT_PREPARE);
    p_int.extend_from_slice(ins_int_sql.as_bytes());
    write_packet(&mut stream, 0, &p_int).unwrap();
    let (_, p_int_ok) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(p_int_ok[0], 0x00);
    let int_stmt_id = u32::from_le_bytes([p_int_ok[1], p_int_ok[2], p_int_ok[3], p_int_ok[4]]);
    for _ in 0..2 {
        let _ = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    }
    // 0xFF via MYSQL_TYPE_VAR_STRING -> ERR 1366!
    let mut ex_int_bad = Vec::new();
    ex_int_bad.push(COM_STMT_EXECUTE);
    ex_int_bad.extend_from_slice(&int_stmt_id.to_le_bytes());
    ex_int_bad.push(0);
    ex_int_bad.extend_from_slice(&1u32.to_le_bytes());
    ex_int_bad.push(0);
    ex_int_bad.push(1);
    ex_int_bad.extend_from_slice(&[MYSQL_TYPE_LONG, 0, MYSQL_TYPE_VAR_STRING, 0]);
    ex_int_bad.extend_from_slice(&1i32.to_le_bytes());
    write_lenenc_str(&mut ex_int_bad, &[0xFF]);
    write_packet(&mut stream, 0, &ex_int_bad).unwrap();
    let (_, ex_int_bad_resp) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(
        ex_int_bad_resp[0], 0xFF,
        "expected ERR for non-UTF-8 VAR_STRING into INT, got {ex_int_bad_resp:?}"
    );
    assert_eq!(
        u16::from_le_bytes([ex_int_bad_resp[1], ex_int_bad_resp[2]]),
        1366
    );
    // 0xFF via MYSQL_TYPE_BLOB -> OK (255)!
    let mut ex_int_blob = Vec::new();
    ex_int_blob.push(COM_STMT_EXECUTE);
    ex_int_blob.extend_from_slice(&int_stmt_id.to_le_bytes());
    ex_int_blob.push(0);
    ex_int_blob.extend_from_slice(&1u32.to_le_bytes());
    ex_int_blob.push(0);
    ex_int_blob.push(1);
    ex_int_blob.extend_from_slice(&[MYSQL_TYPE_LONG, 0, MYSQL_TYPE_BLOB, 0]);
    ex_int_blob.extend_from_slice(&1i32.to_le_bytes());
    write_lenenc_str(&mut ex_int_blob, &[0xFF]);
    write_packet(&mut stream, 0, &ex_int_blob).unwrap();
    let (_, ex_int_blob_resp) = read_packet(&mut stream, MAX_PKT).unwrap().unwrap();
    assert_eq!(ex_int_blob_resp[0], 0x00);

    // Close prepared statements & QUIT cleanly
    for sid in [
        ins_stmt_id,
        sel_stmt_id,
        vb_stmt_id,
        vc_stmt_id,
        int_stmt_id,
    ] {
        let mut cl = Vec::with_capacity(5);
        cl.push(COM_STMT_CLOSE);
        cl.extend_from_slice(&sid.to_le_bytes());
        write_packet(&mut stream, 0, &cl).unwrap();
    }
    write_packet(&mut stream, 0, &[COM_QUIT]).unwrap();
    let _ = stream.flush();
    drop(stream);
    server.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn review_regressions_rename_fks_modify_check_and_views_all_backends() {
    run_on_all_backends("b5_review", |s, backend| {
        // Finding #2 (SEC_0003): SQL-level repeated `**` JSONPath stays fast & bounded
        let mut nested = String::from(r#"{"leaf": 99}"#);
        for _ in 0..20 {
            nested = format!(r#"{{"n": {nested}}}"#);
        }
        let path_sql = format!("${}.leaf", "**.n".repeat(15));
        let jrows = select_rows(
            s,
            &format!("SELECT JSON_EXTRACT('{nested}', '{path_sql}');"),
        );
        assert_eq!(
            jrows,
            vec![vec![Value::Json("[99]".into())]],
            "backend={backend}"
        );

        // Finding #3: Case-only rename when BOTH `Orders` and `orders` exist must fail 1050 (never overwrite!)
        s.execute_one("CREATE TABLE Orders (id INT PRIMARY KEY, src VARCHAR(16));")
            .unwrap();
        s.execute_one("CREATE TABLE orders (id INT PRIMARY KEY, src VARCHAR(16));")
            .unwrap();
        s.execute_one("INSERT INTO Orders VALUES (1, 'UPPER');")
            .unwrap();
        s.execute_one("INSERT INTO orders VALUES (2, 'lower');")
            .unwrap();
        let err_r1 = s.execute_one("RENAME TABLE Orders TO orders;").unwrap_err();
        assert_eq!(err_r1.errno, 1050, "backend={backend}");
        let err_r2 = s
            .execute_one("ALTER TABLE Orders RENAME TO orders;")
            .unwrap_err();
        assert_eq!(err_r2.errno, 1050, "backend={backend}");
        assert_eq!(
            select_rows(s, "SELECT id, src FROM Orders;"),
            vec![vec![Value::Int(1), Value::Text("UPPER".into())]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, src FROM orders;"),
            vec![vec![Value::Int(2), Value::Text("lower".into())]],
            "backend={backend}"
        );

        // Finding #4: 3-level ON DELETE SET NULL -> grandchild ON UPDATE RESTRICT / CASCADE / SET NULL
        s.execute_one("CREATE TABLE p3 (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE c3 (
                id INT PRIMARY KEY,
                pid INT UNIQUE,
                FOREIGN KEY (pid) REFERENCES p3(id) ON DELETE SET NULL
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE g3_restrict (
                id INT PRIMARY KEY,
                cpid INT,
                FOREIGN KEY (cpid) REFERENCES c3(pid) ON UPDATE RESTRICT
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE g3_cascade (
                id INT PRIMARY KEY,
                cpid INT,
                INDEX idx_gc_cpid (cpid),
                FOREIGN KEY (cpid) REFERENCES c3(pid) ON UPDATE CASCADE
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE g3_setnull (
                id INT PRIMARY KEY,
                cpid INT,
                FOREIGN KEY (cpid) REFERENCES c3(pid) ON UPDATE SET NULL
            );",
        )
        .unwrap();
        s.execute_one("INSERT INTO p3 VALUES (1), (2);").unwrap();
        s.execute_one("INSERT INTO c3 VALUES (10, 1), (20, 2);")
            .unwrap();
        s.execute_one("INSERT INTO g3_restrict VALUES (100, 1);")
            .unwrap();
        s.execute_one("INSERT INTO g3_cascade VALUES (200, 2);")
            .unwrap();
        s.execute_one("INSERT INTO g3_setnull VALUES (300, 2);")
            .unwrap();

        // DELETE p3(1) -> c3(10).pid SET NULL -> blocked by g3_restrict ON UPDATE RESTRICT (1451)!
        let err_gc = s.execute_one("DELETE FROM p3 WHERE id = 1;").unwrap_err();
        assert_eq!(err_gc.errno, 1451, "backend={backend}");
        assert_eq!(
            select_rows(s, "SELECT id, pid FROM c3 WHERE id = 10;"),
            vec![vec![Value::Int(10), Value::Int(1)]],
            "backend={backend}"
        );

        // DELETE p3(2) -> c3(20).pid SET NULL -> cascades NULL to g3_cascade & g3_setnull!
        s.execute_one("DELETE FROM p3 WHERE id = 2;").unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, pid FROM c3 WHERE id = 20;"),
            vec![vec![Value::Int(20), Value::Null]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, cpid FROM g3_cascade WHERE id = 200;"),
            vec![vec![Value::Int(200), Value::Null]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, cpid FROM g3_setnull WHERE id = 300;"),
            vec![vec![Value::Int(300), Value::Null]],
            "backend={backend}"
        );

        // Finding #5: Binary column width migration must never orphan incoming or outgoing FKs
        s.execute_one("CREATE TABLE bp1 (k BINARY(2) PRIMARY KEY);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE bc1 (id INT PRIMARY KEY, pk BINARY(2), FOREIGN KEY (pk) REFERENCES bp1(k));",
        )
        .unwrap();
        s.execute_one("INSERT INTO bp1 VALUES (X'4142');").unwrap();
        s.execute_one("INSERT INTO bc1 VALUES (1, X'4142');")
            .unwrap();
        let err_b1 = s
            .execute_one("ALTER TABLE bp1 MODIFY COLUMN k BINARY(4);")
            .unwrap_err();
        assert_eq!(err_b1.errno, 1833, "backend={backend}");

        s.execute_one("CREATE TABLE bp2 (k BINARY(2) PRIMARY KEY);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE bc2 (id INT PRIMARY KEY, pk VARBINARY(16), FOREIGN KEY (pk) REFERENCES bp2(k));",
        )
        .unwrap();
        s.execute_one("INSERT INTO bp2 VALUES (X'4142');").unwrap();
        s.execute_one("INSERT INTO bc2 VALUES (1, X'4142');")
            .unwrap();
        let err_b2 = s
            .execute_one("ALTER TABLE bp2 MODIFY COLUMN k BINARY(4);")
            .unwrap_err();
        assert_eq!(err_b2.errno, 1833, "backend={backend}");
        assert_eq!(
            select_rows(s, "SELECT HEX(k) FROM bp2;"),
            vec![vec![Value::Text("4142".into())]],
            "backend={backend}"
        );

        // Outgoing FK orphan on child BINARY(2) -> BINARY(4) against VARBINARY parent
        s.execute_one("CREATE TABLE bp3 (k VARBINARY(16) PRIMARY KEY);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE bc3 (id INT PRIMARY KEY, pk BINARY(2), FOREIGN KEY (pk) REFERENCES bp3(k));",
        )
        .unwrap();
        s.execute_one("INSERT INTO bp3 VALUES (X'4142');").unwrap();
        s.execute_one("INSERT INTO bc3 VALUES (1, X'4142');")
            .unwrap();
        let err_b3 = s
            .execute_one("ALTER TABLE bc3 MODIFY COLUMN pk BINARY(4);")
            .unwrap_err();
        assert_eq!(err_b3.errno, 1832, "backend={backend}");

        // Finding #6: ALTER TABLE MODIFY/CHANGE with ADD FOREIGN KEY installs & validates FK
        s.execute_one("CREATE TABLE m_parent (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO m_parent VALUES (1), (2);")
            .unwrap();
        s.execute_one("CREATE TABLE m_child (id INT PRIMARY KEY, pid INT);")
            .unwrap();
        s.execute_one("INSERT INTO m_child VALUES (10, 999);")
            .unwrap();
        // Existing orphan row rejected with 1452
        let err_mfk = s
            .execute_one("ALTER TABLE m_child MODIFY COLUMN pid INT, ADD FOREIGN KEY (pid) REFERENCES m_parent(id);")
            .unwrap_err();
        assert_eq!(err_mfk.errno, 1452, "backend={backend}");
        // Fix row, install the FK with ON DELETE CASCADE beside MODIFY
        s.execute_one("UPDATE m_child SET pid = 1 WHERE id = 10;")
            .unwrap();
        s.execute_one(
            "ALTER TABLE m_child MODIFY COLUMN pid INT, ADD FOREIGN KEY (pid) REFERENCES m_parent(id) ON DELETE CASCADE;",
        )
        .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO m_child VALUES (11, 999);")
                .unwrap_err()
                .errno,
            1452,
            "backend={backend}"
        );
        s.execute_one("DELETE FROM m_parent WHERE id = 1;").unwrap();
        assert!(
            select_rows(s, "SELECT id FROM m_child;").is_empty(),
            "backend={backend}"
        );
        // FK beside CHANGE COLUMN
        s.execute_one("CREATE TABLE m_child2 (id INT PRIMARY KEY, ref_col INT);")
            .unwrap();
        s.execute_one("INSERT INTO m_child2 VALUES (1, 2);")
            .unwrap();
        s.execute_one(
            "ALTER TABLE m_child2 CHANGE COLUMN ref_col parent_id INT, ADD FOREIGN KEY (parent_id) REFERENCES m_parent(id) ON DELETE SET NULL;",
        )
        .unwrap();
        s.execute_one("DELETE FROM m_parent WHERE id = 2;").unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, parent_id FROM m_child2;"),
            vec![vec![Value::Int(1), Value::Null]],
            "backend={backend}"
        );

        // Finding #7: CHECK-constrained column named like a SQL keyword (`order`, `select`).
        // MySQL 8.4 renames it only when the same statement drops the constraint.
        s.execute_one("CREATE TABLE chk_kw (id INT PRIMARY KEY, x INT, CHECK (x > 0));")
            .unwrap();
        assert_eq!(
            s.execute_one("ALTER TABLE chk_kw RENAME COLUMN x TO `order`;")
                .unwrap_err()
                .errno,
            3959,
            "backend={backend}"
        );
        s.execute_one(
            "ALTER TABLE chk_kw DROP CHECK chk_kw_chk_1, RENAME COLUMN x TO `order`, \
             ADD CHECK (`order` > 0);",
        )
        .unwrap();
        s.execute_one("INSERT INTO chk_kw VALUES (1, 5);").unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO chk_kw VALUES (2, -1);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        s.execute_one(
            "ALTER TABLE chk_kw DROP CHECK chk_kw_chk_1, CHANGE COLUMN `order` `select` INT, \
             ADD CHECK (`select` > 0);",
        )
        .unwrap();
        s.execute_one("INSERT INTO chk_kw VALUES (3, 7);").unwrap();
        assert_eq!(
            s.execute_one("UPDATE chk_kw SET `select` = 0 WHERE id = 1;")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );

        // Finding #8: Table rename rewrites qualified table.col CHECK predicates
        s.execute_one("CREATE TABLE qchk1 (id INT PRIMARY KEY, val INT, CHECK (qchk1.val > 0));")
            .unwrap();
        s.execute_one("RENAME TABLE qchk1 TO qchk2;").unwrap();
        s.execute_one("INSERT INTO qchk2 VALUES (1, 10);").unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO qchk2 VALUES (2, -3);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        s.execute_one("ALTER TABLE qchk2 RENAME TO `select_tbl`;")
            .unwrap();
        s.execute_one("INSERT INTO `select_tbl` VALUES (3, 20);")
            .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO `select_tbl` VALUES (4, 0);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );

        // Finding #9: NO_BACKSLASH_ESCAPES mode changes must not alter stored CHECK predicates
        s.execute_one("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES';")
            .unwrap();
        s.execute_one(r"CREATE TABLE chkm (id INT PRIMARY KEY, s VARCHAR(16), CHECK (s = 'a\b'));")
            .unwrap();
        s.execute_one("SET SESSION sql_mode = 'STRICT_ALL_TABLES';")
            .unwrap();
        // In default mode, 'a\\b' is the 3-char string a, \, b (matches!) while 'a\b' is a, b (fails 3819!)
        s.execute_one(r"INSERT INTO chkm VALUES (1, 'a\\b');")
            .unwrap();
        assert_eq!(
            s.execute_one(r"INSERT INTO chkm VALUES (2, 'a\b');")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        s.execute_one("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES';")
            .unwrap();
        s.execute_one(r"INSERT INTO chkm VALUES (3, 'a\b');")
            .unwrap();
        assert_eq!(
            s.execute_one(r"INSERT INTO chkm VALUES (4, 'a\\b');")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        s.execute_one("SET SESSION sql_mode = 'STRICT_ALL_TABLES';")
            .unwrap();

        // Finding #11 (SEC_0002): Wildcard views freeze columns at CREATE VIEW time
        s.execute_one("CREATE TABLE emp_sec (id INT PRIMARY KEY, name VARCHAR(32));")
            .unwrap();
        s.execute_one("INSERT INTO emp_sec VALUES (1, 'Alice');")
            .unwrap();
        s.execute_one("CREATE VIEW v_emp_star AS SELECT * FROM emp_sec;")
            .unwrap();
        s.execute_one("CREATE VIEW v_emp_qual AS SELECT e.* FROM emp_sec e;")
            .unwrap();
        s.execute_one("CREATE VIEW v_emp_sub AS SELECT * FROM (SELECT * FROM emp_sec) sub;")
            .unwrap();
        s.execute_one(
            "ALTER TABLE emp_sec ADD COLUMN secret VARCHAR(32) NOT NULL DEFAULT 'top_secret';",
        )
        .unwrap();
        // None of the views expose the newly added `secret` column!
        for vname in ["v_emp_star", "v_emp_qual", "v_emp_sub"] {
            assert_eq!(
                select_rows(s, &format!("SELECT * FROM {vname};")),
                vec![vec![Value::Int(1), Value::Text("Alice".into())]],
                "backend={backend} view={vname}"
            );
            assert_eq!(
                s.execute_one(&format!("SELECT secret FROM {vname};"))
                    .unwrap_err()
                    .errno,
                1054,
                "backend={backend} view={vname}"
            );
        }
    });

    // Finding #10 (SEC_0001) + Finding #11 (SEC_0002): View privileges
    let shared = SharedCatalog::new();
    let accounts = AccountStore::new_in_memory("root", "rootpw").unwrap();
    let mut root = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("root".to_owned()),
            current_host: "localhost".to_owned(),
            ..SessionConfig::default()
        },
        shared.clone(),
    )
    .with_account_store(accounts.clone());
    root.execute_one("CREATE TABLE sec_t (id INT PRIMARY KEY, pub_col VARCHAR(16));")
        .unwrap();
    root.execute_one("INSERT INTO sec_t VALUES (1, 'public');")
        .unwrap();
    root.execute_one("CREATE VIEW v_pub_star AS SELECT * FROM sec_t;")
        .unwrap();
    root.execute_one("ALTER TABLE sec_t ADD COLUMN private_col VARCHAR(16) DEFAULT 'secret';")
        .unwrap();

    // Creator user has CREATE VIEW + SELECT, but NO DROP!
    root.execute_one("CREATE USER 'creator'@'%' IDENTIFIED BY 'cpw';")
        .unwrap();
    root.execute_one("GRANT CREATE VIEW, SELECT ON app.* TO 'creator'@'%';")
        .unwrap();
    let mut creator = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("creator".to_owned()),
            current_host: "%".to_owned(),
            ..SessionConfig::default()
        },
        shared.clone(),
    )
    .with_account_store(accounts.clone());
    // Creating a new view succeeds with CREATE VIEW + SELECT, as in MySQL
    creator
        .execute_one("CREATE VIEW v_new_c AS SELECT id FROM sec_t;")
        .unwrap();
    // Replacing an existing view WITHOUT DROP privilege MUST fail with 1142 (SEC_0001)!
    let rep_denied = creator
        .execute_one("CREATE OR REPLACE VIEW v_pub_star AS SELECT id, private_col FROM sec_t;")
        .unwrap_err();
    assert_eq!(rep_denied.errno, 1142);
    // Granting DROP allows CREATE OR REPLACE VIEW
    root.execute_one("GRANT DROP ON app.v_new_c TO 'creator'@'%';")
        .unwrap();
    creator
        .execute_one("CREATE OR REPLACE VIEW v_new_c AS SELECT id, pub_col FROM sec_t;")
        .unwrap();

    // Restricted reader with SELECT only on v_pub_star cannot see private_col (SEC_0002)!
    root.execute_one("CREATE USER 'lowpriv'@'%' IDENTIFIED BY 'lpw';")
        .unwrap();
    root.execute_one("GRANT SELECT ON app.v_pub_star TO 'lowpriv'@'%';")
        .unwrap();
    let mut reader = Session::with_shared_catalog(
        SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("lowpriv".to_owned()),
            current_host: "%".to_owned(),
            ..SessionConfig::default()
        },
        shared,
    )
    .with_account_store(accounts);
    assert_eq!(
        select_rows(&mut reader, "SELECT * FROM v_pub_star;"),
        vec![vec![Value::Int(1), Value::Text("public".into())]]
    );
    assert_eq!(
        reader
            .execute_one("SELECT private_col FROM v_pub_star;")
            .unwrap_err()
            .errno,
        1054
    );
}

#[test]
fn round2_review_regressions_views_limits_fks_and_preview() {
    run_on_all_backends("b5_r2", |s, backend| {
        // Finding #1: Unaliased derived-table expression containing rewritten wildcard preserves column name!
        s.execute_one("CREATE TABLE single_col_t (v INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO single_col_t VALUES (77);")
            .unwrap();
        s.execute_one(
            "CREATE VIEW v_der_unaliased AS SELECT * FROM (SELECT (SELECT * FROM single_col_t)) AS sub;",
        )
        .unwrap();
        assert_eq!(
            select_rows(s, "SELECT * FROM v_der_unaliased;"),
            vec![vec![Value::Int(77)]],
            "backend={backend}"
        );
        // Adding a column to single_col_t must not break v_der_unaliased!
        s.execute_one("ALTER TABLE single_col_t ADD COLUMN extra INT DEFAULT 9;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT * FROM v_der_unaliased;"),
            vec![vec![Value::Int(77)]],
            "backend={backend}"
        );

        // Finding #4: Correlated CTE inside a subquery in a VIEW
        s.execute_one("CREATE TABLE corr_outer (id INT PRIMARY KEY, val INT);")
            .unwrap();
        s.execute_one("INSERT INTO corr_outer VALUES (1, 10), (2, 20);")
            .unwrap();
        s.execute_one("CREATE TABLE corr_lookup (k INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO corr_lookup VALUES (1), (2);")
            .unwrap();
        s.execute_one(
            "CREATE VIEW v_corr_cte AS
             SELECT o.id,
                    (WITH inner_cte AS (SELECT o.val + 1 AS v) SELECT v FROM inner_cte) AS bumped,
                    (WITH lk AS (SELECT * FROM corr_lookup WHERE corr_lookup.k = o.id) SELECT k FROM lk) AS hit
             FROM corr_outer o;",
        )
        .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, bumped, hit FROM v_corr_cte ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::BigInt(11), Value::Int(1)],
                vec![Value::Int(2), Value::BigInt(21), Value::Int(2)],
            ],
            "backend={backend}"
        );
        // Freezing wildcard inside correlated CTE also shields it from later ADD COLUMN!
        s.execute_one("ALTER TABLE corr_lookup ADD COLUMN hidden INT DEFAULT 99;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, bumped, hit FROM v_corr_cte ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::BigInt(11), Value::Int(1)],
                vec![Value::Int(2), Value::BigInt(21), Value::Int(2)],
            ],
            "backend={backend}"
        );

        // Finding #5: Scalar wildcard subquery inside GROUP BY is frozen at CREATE VIEW time!
        s.execute_one("CREATE TABLE grp_t (id INT PRIMARY KEY, g INT);")
            .unwrap();
        s.execute_one("CREATE TABLE grp_k (k INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO grp_t VALUES (1, 10), (2, 10), (3, 20);")
            .unwrap();
        s.execute_one("INSERT INTO grp_k VALUES (5);").unwrap();
        s.execute_one(
            "CREATE VIEW v_grp_sub AS
             SELECT g, COUNT(*) AS cnt
             FROM grp_t
             GROUP BY g, (SELECT * FROM grp_k LIMIT 1);",
        )
        .unwrap();
        s.execute_one("ALTER TABLE grp_k ADD COLUMN extra INT DEFAULT 1;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT g, cnt FROM v_grp_sub ORDER BY g;"),
            vec![
                vec![Value::Int(10), Value::BigInt(2)],
                vec![Value::Int(20), Value::BigInt(1)],
            ],
            "backend={backend}"
        );
    });

    // Finding #2: Stored expanded VIEW SQL and canonicalized CHECK SQL exceeding default
    // max_sql_bytes (4096) remain readable/writable under default SessionConfig!
    let dir_wide = temp_dir("wide_stored_sql");
    {
        // Create a wide table via slightly higher DDL config (or ALTER TABLE ADD COLUMN in chunks
        // under default 4096-byte max_sql_bytes!) so SELECT * expands to >5000 bytes!
        let mut s = Session::open(&dir_wide).unwrap();
        s.execute_one(
            "CREATE TABLE wide_t (c_00_long_column_identifier_for_expansion_test INT PRIMARY KEY);",
        )
        .unwrap();
        for i in 1..90 {
            s.execute_one(&format!(
                "ALTER TABLE wide_t ADD COLUMN c_{i:02}_long_column_identifier_for_expansion_test INT DEFAULT {i};"
            ))
            .unwrap();
        }
        // `CREATE VIEW v_wide_star AS SELECT * FROM wide_t;` is <60 bytes on input,
        // but freezes to ~5,400 bytes (> 4096 default max_sql_bytes)!
        s.execute_one(
            "INSERT INTO wide_t (c_00_long_column_identifier_for_expansion_test) VALUES (1);",
        )
        .unwrap();
        s.execute_one("CREATE VIEW v_wide_star AS SELECT * FROM wide_t;")
            .unwrap();
        let rows = select_rows(&mut s, "SELECT * FROM v_wide_star;");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].len(), 90);
        assert_eq!(rows[0][0], Value::Int(1));
        assert_eq!(rows[0][89], Value::Int(89));

        // CHECK constraint with 2,500 backslashes under NO_BACKSLASH_ESCAPES (< 4096 bytes input,
        // ~5,050 bytes after canonicalization > 4096 default max_sql_bytes!)
        s.execute_one("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES';")
            .unwrap();
        let slashes = "\\".repeat(2500);
        s.execute_one(&format!(
            "CREATE TABLE big_chk (id INT PRIMARY KEY, s TEXT, CHECK (s != '{slashes}'));"
        ))
        .unwrap();
        s.execute_one("SET SESSION sql_mode = 'STRICT_ALL_TABLES';")
            .unwrap();
        s.execute_one("INSERT INTO big_chk VALUES (1, 'ok');")
            .unwrap();
        s.flush().unwrap();
    }
    // Reopen under default SessionConfig (max_sql_bytes = 4096) and verify both still work!
    {
        let mut s = Session::open(&dir_wide).unwrap();
        let rows = select_rows(&mut s, "SELECT * FROM v_wide_star;");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].len(), 90);
        s.execute_one("INSERT INTO big_chk VALUES (2, 'still_ok');")
            .unwrap();
    }
    let _ = fs::remove_dir_all(&dir_wide);

    // Finding #3: O((N + M) log M) MODIFY FK integrity check over 1,500 rows (fast, non-quadratic)
    {
        let mut s = Session::new();
        s.execute_one("CREATE TABLE big_p (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE big_c (id INT PRIMARY KEY, pid INT, note VARCHAR(16));")
            .unwrap();
        s.execute_one("BEGIN;").unwrap();
        for i in 1..=1500 {
            s.execute_one(&format!("INSERT INTO big_p VALUES ({i});"))
                .unwrap();
            s.execute_one(&format!("INSERT INTO big_c VALUES ({i}, {i}, 'n{i}');"))
                .unwrap();
        }
        s.execute_one("COMMIT;").unwrap();
        let t0 = std::time::Instant::now();
        s.execute_one(
            "ALTER TABLE big_c MODIFY COLUMN pid INT, ADD FOREIGN KEY (pid) REFERENCES big_p(id);",
        )
        .unwrap();
        s.execute_one("ALTER TABLE big_c MODIFY COLUMN note VARCHAR(64);")
            .unwrap();
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "O((N+M) log M) MODIFY FK check should be fast, took {:?}",
            t0.elapsed()
        );
    }

    // Finding #6: preview_alter catches orphaned rows on MODIFY/CHANGE with ADD FOREIGN KEY
    //             and on parent BINARY(2) -> BINARY(4) widening!
    let dir_prev = temp_dir("preview_modify_fk");
    {
        let mut s = Session::open(&dir_prev).unwrap();
        s.execute_one("CREATE TABLE pp (id INT PRIMARY KEY, code BINARY(2) UNIQUE);")
            .unwrap();
        s.execute_one("INSERT INTO pp VALUES (1, X'4142');")
            .unwrap();
        s.execute_one(
            "CREATE TABLE pc (id INT PRIMARY KEY, pid INT, pcode VARBINARY(16), FOREIGN KEY (pcode) REFERENCES pp(code));",
        )
        .unwrap();
        s.execute_one("INSERT INTO pc VALUES (10, 999, X'4142');")
            .unwrap();
        s.flush().unwrap();
    }
    {
        let mut cat = Catalog::open(&dir_prev).unwrap();
        // Orphaned pid=999 -> preview_alter MUST mark MODIFY + FK unsafe!
        let p_mod = preview_alter(
            &mut cat,
            "ALTER TABLE pc MODIFY COLUMN pid INT, ADD FOREIGN KEY (pid) REFERENCES pp(id);",
        )
        .unwrap();
        assert!(!p_mod.safe_to_execute);
        assert!(!p_mod.precheck_errors.is_empty());

        // Orphaned pid=999 -> preview_alter MUST mark CHANGE + FK unsafe!
        let p_chg = preview_alter(
            &mut cat,
            "ALTER TABLE pc CHANGE COLUMN pid parent_id INT, ADD FOREIGN KEY (parent_id) REFERENCES pp(id);",
        )
        .unwrap();
        assert!(!p_chg.safe_to_execute);
        assert!(!p_chg.precheck_errors.is_empty());

        // Parent BINARY(2) -> BINARY(4) would orphan child pc.pcode=0x4142 -> unsafe!
        let p_bin =
            preview_alter(&mut cat, "ALTER TABLE pp MODIFY COLUMN code BINARY(4);").unwrap();
        assert!(!p_bin.safe_to_execute);
        assert!(!p_bin.precheck_errors.is_empty());
    }
    // Fix orphaned pid=999 -> 1, now preview_alter reports safe_to_execute == true!
    {
        let mut s = Session::open(&dir_prev).unwrap();
        s.execute_one("UPDATE pc SET pid = 1 WHERE id = 10;")
            .unwrap();
        s.flush().unwrap();
    }
    {
        let mut cat = Catalog::open(&dir_prev).unwrap();
        let p_ok = preview_alter(
            &mut cat,
            "ALTER TABLE pc MODIFY COLUMN pid INT, ADD FOREIGN KEY (pid) REFERENCES pp(id);",
        )
        .unwrap();
        assert!(
            p_ok.safe_to_execute,
            "expected safe preview after fixing orphan, got {:?}",
            p_ok.precheck_errors
        );
    }
    let _ = fs::remove_dir_all(&dir_prev);
}

#[test]
fn multi_db_views_cross_db_fks_rename_case_variant_and_export_all_backends() {
    run_on_all_backends("b5_multi_db", |s, backend| {
        s.execute_one("CREATE DATABASE db1;").unwrap();
        s.execute_one("CREATE DATABASE db2;").unwrap();

        // 1. Per-DB views with identical name `v` in db1 and db2 + cross-DB view qualification
        s.execute_one("USE db1;").unwrap();
        s.execute_one("CREATE TABLE items (id INT PRIMARY KEY, label VARCHAR(32));")
            .unwrap();
        s.execute_one("INSERT INTO items VALUES (1, 'db1_a'), (2, 'db1_b');")
            .unwrap();
        s.execute_one("CREATE VIEW v AS SELECT id, label FROM items;")
            .unwrap();

        s.execute_one("USE db2;").unwrap();
        s.execute_one("CREATE TABLE items (id INT PRIMARY KEY, label VARCHAR(32));")
            .unwrap();
        s.execute_one("INSERT INTO items VALUES (10, 'db2_x');")
            .unwrap();
        s.execute_one("CREATE VIEW v AS SELECT id, label FROM items;")
            .unwrap();

        // Verify isolated reads for identical view name `v`
        assert_eq!(
            select_rows(s, "SELECT * FROM v ORDER BY id;"),
            vec![vec![Value::Int(10), Value::Text("db2_x".into())]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT * FROM db1.v ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Text("db1_a".into())],
                vec![Value::Int(2), Value::Text("db1_b".into())],
            ],
            "backend={backend}"
        );

        // Cross-DB view created from db1 into db2 referencing unqualified `items` + wildcard + EXISTS!
        s.execute_one("USE db1;").unwrap();
        s.execute_one("CREATE VIEW db2.cross_v AS SELECT * FROM items;")
            .unwrap();
        s.execute_one(
            "CREATE VIEW db2.cross_exists_v AS SELECT id FROM items WHERE EXISTS (SELECT * FROM items WHERE label = 'db1_a');",
        )
        .unwrap();
        // Adding a column to db1.items MUST NOT expose it through db2.cross_v
        s.execute_one("ALTER TABLE db1.items ADD COLUMN secret VARCHAR(32) DEFAULT 'hidden';")
            .unwrap();

        // Switch to db2: cross_v and cross_exists_v MUST still resolve db1.items (not db2.items)
        // and MUST NOT leak `secret`!
        s.execute_one("USE db2;").unwrap();
        assert_eq!(
            select_rows(s, "SELECT * FROM cross_v ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Text("db1_a".into())],
                vec![Value::Int(2), Value::Text("db1_b".into())],
            ],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT * FROM cross_exists_v ORDER BY id;"),
            vec![vec![Value::Int(1)], vec![Value::Int(2)]],
            "backend={backend}"
        );

        // SHOW FULL TABLES FROM db1 / db2 & SHOW CREATE VIEW db1.v & INFORMATION_SCHEMA.VIEWS
        assert_eq!(
            select_rows(s, "SHOW FULL TABLES FROM db1;"),
            vec![
                vec![
                    Value::Text("items".into()),
                    Value::Text("BASE TABLE".into())
                ],
                vec![Value::Text("v".into()), Value::Text("VIEW".into())],
            ],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SHOW FULL TABLES FROM db2;"),
            vec![
                vec![
                    Value::Text("cross_exists_v".into()),
                    Value::Text("VIEW".into())
                ],
                vec![Value::Text("cross_v".into()), Value::Text("VIEW".into())],
                vec![
                    Value::Text("items".into()),
                    Value::Text("BASE TABLE".into())
                ],
                vec![Value::Text("v".into()), Value::Text("VIEW".into())],
            ],
            "backend={backend}"
        );
        let scv = select_rows(s, "SHOW CREATE VIEW db1.v;");
        assert_eq!(scv.len(), 1);
        assert_eq!(scv[0][0], Value::Text("v".into()));

        assert_eq!(
            select_rows(
                s,
                "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.VIEWS WHERE TABLE_SCHEMA IN ('db1', 'db2') ORDER BY TABLE_SCHEMA, TABLE_NAME;"
            ),
            vec![
                vec![Value::Text("db1".into()), Value::Text("v".into())],
                vec![
                    Value::Text("db2".into()),
                    Value::Text("cross_exists_v".into())
                ],
                vec![Value::Text("db2".into()), Value::Text("cross_v".into())],
                vec![Value::Text("db2".into()), Value::Text("v".into())],
            ],
            "backend={backend}"
        );

        // 2. Cross-DB 3-level FK chain: db1.gp <- db2.par (ON DELETE SET NULL) <- db1.gc (ON UPDATE CASCADE)
        //    plus RESTRICT branch and cross-DB composite FK!
        s.execute_one("CREATE TABLE db1.gp (id INT PRIMARY KEY, k1 INT, k2 INT, UNIQUE (k1, k2));")
            .unwrap();
        s.execute_one(
            "CREATE TABLE db2.par (
                id INT PRIMARY KEY,
                gp_id INT UNIQUE,
                FOREIGN KEY (gp_id) REFERENCES db1.gp(id) ON DELETE SET NULL ON UPDATE CASCADE
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE db1.gc_casc (
                id INT PRIMARY KEY,
                par_gp INT,
                FOREIGN KEY (par_gp) REFERENCES db2.par(gp_id) ON UPDATE CASCADE
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE db1.gc_rest (
                id INT PRIMARY KEY,
                par_gp INT,
                FOREIGN KEY (par_gp) REFERENCES db2.par(gp_id) ON UPDATE RESTRICT
            );",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE db2.comp_child (
                id INT PRIMARY KEY,
                ck1 INT,
                ck2 INT,
                FOREIGN KEY (ck1, ck2) REFERENCES db1.gp(k1, k2) ON UPDATE CASCADE ON DELETE SET NULL
            );",
        )
        .unwrap();

        s.execute_one("INSERT INTO db1.gp VALUES (1, 10, 20), (2, 30, 40);")
            .unwrap();
        s.execute_one("INSERT INTO db2.par VALUES (100, 1), (200, 2);")
            .unwrap();
        s.execute_one("INSERT INTO db1.gc_casc VALUES (1000, 1), (2000, 2);")
            .unwrap();
        s.execute_one("INSERT INTO db1.gc_rest VALUES (3000, 2);")
            .unwrap();
        s.execute_one("INSERT INTO db2.comp_child VALUES (1, 10, 20), (2, 30, NULL);")
            .unwrap();

        // Cross-DB ON UPDATE CASCADE through 3 levels (db1.gp -> db2.par -> db1.gc_casc)
        s.execute_one("UPDATE db1.gp SET id = 11, k1 = 110 WHERE id = 1;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, gp_id FROM db2.par ORDER BY id;"),
            vec![
                vec![Value::Int(100), Value::Int(11)],
                vec![Value::Int(200), Value::Int(2)],
            ],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, par_gp FROM db1.gc_casc ORDER BY id;"),
            vec![
                vec![Value::Int(1000), Value::Int(11)],
                vec![Value::Int(2000), Value::Int(2)],
            ],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, ck1, ck2 FROM db2.comp_child ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Int(110), Value::Int(20)],
                vec![Value::Int(2), Value::Int(30), Value::Null],
            ],
            "backend={backend}"
        );

        // DELETE gp=2 MUST be rejected (1451) because db2.par.gp_id SET NULL is blocked by db1.gc_rest RESTRICT!
        let err_rest = s
            .execute_one("DELETE FROM db1.gp WHERE id = 2;")
            .unwrap_err();
        assert_eq!(err_rest.errno, 1451, "backend={backend}");
        // Verify atomic rollback (gp=2 and par=200 untouched)
        assert_eq!(
            select_rows(s, "SELECT id, gp_id FROM db2.par WHERE id = 200;"),
            vec![vec![Value::Int(200), Value::Int(2)]],
            "backend={backend}"
        );

        // DELETE gp=11 succeeds: sets db2.par.gp_id=NULL AND cascades NULL to db1.gc_casc AND db2.comp_child!
        s.execute_one("DELETE FROM db1.gp WHERE id = 11;").unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, gp_id FROM db2.par WHERE id = 100;"),
            vec![vec![Value::Int(100), Value::Null]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, par_gp FROM db1.gc_casc WHERE id = 1000;"),
            vec![vec![Value::Int(1000), Value::Null]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, ck1, ck2 FROM db2.comp_child WHERE id = 1;"),
            vec![vec![Value::Int(1), Value::Null, Value::Null]],
            "backend={backend}"
        );

        // 3. Cross-DB RENAME TABLE + CHECK constraint rewrite + cross-DB ALTER TABLE migrations
        s.execute_one(
            "CREATE TABLE db1.mv_src (id INT PRIMARY KEY, score INT, CONSTRAINT chk_mv CHECK (mv_src.score >= 0));",
        )
        .unwrap();
        s.execute_one("INSERT INTO db1.mv_src VALUES (1, 5);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE db1.mv_ref (id INT PRIMARY KEY, sid INT, FOREIGN KEY (sid) REFERENCES db1.mv_src(id));",
        )
        .unwrap();
        s.execute_one("INSERT INTO db1.mv_ref VALUES (10, 1);")
            .unwrap();
        s.execute_one("RENAME TABLE db1.mv_src TO db2.mv_dst;")
            .unwrap();
        // Qualified CHECK still enforces after cross-DB rename!
        assert_eq!(
            s.execute_one("INSERT INTO db2.mv_dst VALUES (2, -1);")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        s.execute_one("INSERT INTO db2.mv_dst VALUES (2, 9);")
            .unwrap();
        // Incoming FK in db1.mv_ref now tracks db2.mv_dst!
        s.execute_one("INSERT INTO db1.mv_ref VALUES (20, 2);")
            .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO db1.mv_ref VALUES (30, 999);")
                .unwrap_err()
                .errno,
            1452,
            "backend={backend}"
        );

        // Cross-DB ALTER TABLE MODIFY / CHANGE / RENAME COLUMN / DROP PRIMARY KEY while in db1
        s.execute_one("USE db1;").unwrap();
        s.execute_one("CREATE TABLE db2.mig_t (id INT PRIMARY KEY, v VARCHAR(16));")
            .unwrap();
        s.execute_one("INSERT INTO db2.mig_t VALUES (1, '42');")
            .unwrap();
        s.execute_one("ALTER TABLE db2.mig_t MODIFY COLUMN v INT NOT NULL;")
            .unwrap();
        s.execute_one("ALTER TABLE db2.mig_t RENAME COLUMN v TO num_v;")
            .unwrap();
        s.execute_one("ALTER TABLE db2.mig_t CHANGE COLUMN num_v big_v BIGINT NOT NULL;")
            .unwrap();
        s.execute_one("ALTER TABLE db2.mig_t DROP PRIMARY KEY;")
            .unwrap();
        s.execute_one("INSERT INTO db2.mig_t VALUES (1, 99);")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, big_v FROM db2.mig_t ORDER BY big_v;"),
            vec![
                vec![Value::Int(1), Value::BigInt(42)],
                vec![Value::Int(1), Value::BigInt(99)],
            ],
            "backend={backend}"
        );

        // 4. Case-variant FK preservation (`Orders` vs `orders` in same DB!)
        s.execute_one("CREATE TABLE db1.Orders (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE db1.orders (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO db1.Orders VALUES (100);")
            .unwrap();
        s.execute_one("INSERT INTO db1.orders VALUES (200);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE db1.c_upper (id INT PRIMARY KEY, oid INT, FOREIGN KEY (oid) REFERENCES db1.Orders(id));",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE db1.c_lower (id INT PRIMARY KEY, oid INT, FOREIGN KEY (oid) REFERENCES db1.orders(id));",
        )
        .unwrap();
        s.execute_one("INSERT INTO db1.c_upper VALUES (1, 100);")
            .unwrap();
        s.execute_one("INSERT INTO db1.c_lower VALUES (1, 200);")
            .unwrap();
        // Rename column and table on `Orders` ONLY: must NOT touch `c_lower -> orders(id)`!
        s.execute_one("ALTER TABLE db1.Orders RENAME COLUMN id TO order_id;")
            .unwrap();
        s.execute_one("RENAME TABLE db1.Orders TO db1.Orders2;")
            .unwrap();
        s.execute_one("INSERT INTO db1.Orders2 VALUES (101);")
            .unwrap();
        s.execute_one("INSERT INTO db1.c_upper VALUES (2, 101);")
            .unwrap();
        // c_lower MUST still accept rows in db1.orders (200) and reject rows only in Orders2 (101)!
        assert_eq!(
            s.execute_one("INSERT INTO db1.c_lower VALUES (2, 101);")
                .unwrap_err()
                .errno,
            1452,
            "backend={backend}"
        );
        s.execute_one("INSERT INTO db1.orders VALUES (201);")
            .unwrap();
        s.execute_one("INSERT INTO db1.c_lower VALUES (2, 201);")
            .unwrap();

        // 5. DROP DATABASE db1 drops db1's views without affecting db2's views!
        s.execute_one("DROP TABLE db1.gc_casc;").unwrap();
        s.execute_one("DROP TABLE db1.gc_rest;").unwrap();
        s.execute_one("DROP TABLE db2.par;").unwrap();
        s.execute_one("DROP TABLE db2.comp_child;").unwrap();
        s.execute_one("DROP VIEW db2.cross_v;").unwrap();
        s.execute_one("DROP VIEW db2.cross_exists_v;").unwrap();
        s.execute_one("DROP DATABASE db1;").unwrap();
        assert_eq!(
            select_rows(s, "SELECT * FROM db2.v ORDER BY id;"),
            vec![vec![Value::Int(10), Value::Text("db2_x".into())]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(
                s,
                "SELECT TABLE_SCHEMA, TABLE_NAME FROM INFORMATION_SCHEMA.VIEWS ORDER BY TABLE_SCHEMA, TABLE_NAME;"
            ),
            vec![vec![Value::Text("db2".into()), Value::Text("v".into())]],
            "backend={backend}"
        );
    });

    // 6. DROP VIEW IF EXISTS error handling (1046 when no DB selected, 1044 on information_schema,
    //    no-op on 1049 missing database)
    {
        let mut s = Session::with_config(SessionConfig {
            database: None,
            ..SessionConfig::default()
        });
        assert_eq!(
            s.execute_one("DROP VIEW IF EXISTS v;").unwrap_err().errno,
            1046
        );
        assert_eq!(
            s.execute_one("DROP VIEW IF EXISTS information_schema.v;")
                .unwrap_err()
                .errno,
            1044
        );
        s.execute_one("DROP VIEW IF EXISTS no_such_db.v;").unwrap();
    }

    // 7. Logical SQL export + re-import round-trip with multi-DB views, JSON, BLOB, CHECK, cross-DB FKs
    let dir_exp = temp_dir("multi_db_export");
    {
        let mut s = Session::open(&dir_exp).unwrap();
        s.execute_one("CREATE DATABASE alpha;").unwrap();
        s.execute_one("CREATE DATABASE beta;").unwrap();
        s.execute_one("USE alpha;").unwrap();
        s.execute_one(
            "CREATE TABLE t (id INT PRIMARY KEY, doc JSON, raw VARBINARY(16), score INT, CHECK (score > 0));",
        )
        .unwrap();
        s.execute_one("INSERT INTO t VALUES (1, '{\"k\": 1}', X'DEAD', 10);")
            .unwrap();
        s.execute_one("CREATE VIEW v_alpha AS SELECT id, doc->>'$.k' AS k FROM t;")
            .unwrap();
        s.execute_one("CREATE VIEW beta.v_cross AS SELECT * FROM t;")
            .unwrap();
        s.flush().unwrap();
    }
    {
        let mut cat = Catalog::open(&dir_exp).unwrap();
        cat.verify_integrity().unwrap();
        let dump = export_logical_sql(&mut cat).unwrap();
        let mut fresh = Session::new();
        import_logical_sql(&mut fresh, &dump).unwrap();
        assert_eq!(
            select_rows(&mut fresh, "SELECT id, k FROM alpha.v_alpha;"),
            vec![vec![Value::Int(1), Value::Text("1".into())]]
        );
        assert_eq!(
            select_rows(&mut fresh, "SELECT id, HEX(raw), score FROM beta.v_cross;"),
            vec![vec![
                Value::Int(1),
                Value::Text("DEAD".into()),
                Value::Int(10)
            ]]
        );
    }
    let _ = fs::remove_dir_all(&dir_exp);
}

#[test]
fn multi_db_view_privileges_and_v6_to_v7_upgrade() {
    use rustsql::storage::format::{
        PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, Superblock, stamp_page_checksum,
    };
    use rustsql::storage::pager::DB_FILE_NAME;
    use std::io::{Read, Seek, SeekFrom};

    // 1. Per-DB view privileges (`CREATE`/`DROP`/`SELECT` scoped to target DB)
    let accounts = AccountStore::new_in_memory("root", "rootpw").unwrap();
    let shared = SharedCatalog::new();
    let mut root = Session::with_shared_catalog(
        SessionConfig {
            database: Some("default".to_owned()),
            current_user: Some("root".to_owned()),
            current_host: "localhost".to_owned(),
            ..SessionConfig::default()
        },
        shared.clone(),
    )
    .with_account_store(accounts.clone());
    root.execute_one("CREATE DATABASE db1;").unwrap();
    root.execute_one("CREATE DATABASE db2;").unwrap();
    root.execute_one("CREATE TABLE db2.src (id INT PRIMARY KEY, v VARCHAR(16));")
        .unwrap();
    root.execute_one("INSERT INTO db2.src VALUES (1, 'ok');")
        .unwrap();
    root.execute_one("CREATE USER 'u1'@'%' IDENTIFIED BY 'pw1';")
        .unwrap();
    root.execute_one("GRANT CREATE VIEW, SELECT ON db1.* TO 'u1'@'%';")
        .unwrap();
    root.execute_one("GRANT SELECT ON db2.src TO 'u1'@'%';")
        .unwrap();

    let mut u1 = Session::with_shared_catalog(
        SessionConfig {
            database: Some("db1".to_owned()),
            current_user: Some("u1".to_owned()),
            current_host: "%".to_owned(),
            ..SessionConfig::default()
        },
        shared.clone(),
    )
    .with_account_store(accounts.clone());

    // u1 CAN create db1.v reading db2.src
    u1.execute_one("CREATE VIEW db1.v AS SELECT id, v FROM db2.src;")
        .unwrap();
    assert_eq!(
        select_rows(&mut u1, "SELECT id, v FROM db1.v;"),
        vec![vec![Value::Int(1), Value::Text("ok".into())]]
    );
    // u1 CANNOT create db2.v (no CREATE VIEW on db2)
    assert_eq!(
        u1.execute_one("CREATE VIEW db2.v AS SELECT id FROM db2.src;")
            .unwrap_err()
            .errno,
        1142
    );
    // u1 CANNOT CREATE OR REPLACE db1.v without DROP on db1.v!
    assert_eq!(
        u1.execute_one("CREATE OR REPLACE VIEW db1.v AS SELECT id FROM db2.src;")
            .unwrap_err()
            .errno,
        1142
    );
    // Granting DROP on db1.v permits both CREATE OR REPLACE and DROP VIEW db1.v
    root.execute_one("GRANT DROP ON db1.v TO 'u1'@'%';")
        .unwrap();
    u1.execute_one("CREATE OR REPLACE VIEW db1.v AS SELECT id FROM db2.src;")
        .unwrap();
    assert_eq!(
        select_rows(&mut u1, "SELECT id FROM db1.v;"),
        vec![vec![Value::Int(1)]]
    );
    u1.execute_one("DROP VIEW db1.v;").unwrap();

    // 2. Authentic Catalog V6 (Block B4) -> V7 (Block B5) on-disk upgrade test!
    let dir_v6 = temp_dir("v6_to_v7_upgrade");
    {
        let mut s = Session::open(&dir_v6).unwrap();
        s.execute_one("CREATE DATABASE app_v6;").unwrap();
        s.execute_one("USE app_v6;").unwrap();
        s.execute_one("CREATE TABLE legacy_t (id INT PRIMARY KEY, name VARCHAR(32));")
            .unwrap();
        s.execute_one("INSERT INTO legacy_t VALUES (1, 'from_v6');")
            .unwrap();
        s.flush().unwrap();
    }
    // Downgrade the persisted single-page catalog from V7 -> authentic Block B4 V6 in place:
    //   V7 tail for 1 table (no FKs, no checks, no views):
    //     [check_count=0u16 (2B)] [pending_drops=0u32 (4B)] [db_block (N B)] [view_count=0u32 (4B)]
    //   V6 tail:
    //     [pending_drops=0u32 (4B)] [db_block (N B)]
    {
        let db_path = dir_v6.join(DB_FILE_NAME);
        let mut f = fs::OpenOptions::new()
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
        assert_eq!(hdr.aux2 as usize, old_len);
        let payload = &mut cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 12);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // ext_tlv_sections = 0
        payload[0..4].copy_from_slice(&10u32.to_le_bytes());
        let old_len = old_len - 4;
        let payload = &mut payload[..old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 10);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // view_check_options = 0
        payload[0..4].copy_from_slice(&9u32.to_le_bytes());
        let old_len = old_len - 4;
        let payload = &mut payload[..old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 9);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // table_stats = 0
        payload[0..4].copy_from_slice(&8u32.to_le_bytes());
        let old_len = old_len - 4;
        let payload = &mut payload[..old_len];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 8);
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // non_default_db_colls = 0
        // Compute exact size of V6 DB block:
        // default_db(len=0 -> 2B) + db_count(2 -> 4B) + ("app_v6": 2+6=8B) + ("default": 2+7=9B) + explicit(1B) = 24B
        let db_block_len = 2 + 4 + (2 + 6) + (2 + 7) + 1;
        let tail_len = 2 + 4 + db_block_len + 4;
        // Strip V8 -> V7 first (per-col 3B*2, table default_coll 2B, non_default_db_colls 4B).
        let mut p = 4usize;
        assert_eq!(u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()), 1);
        p += 4 + 4 + 1 + 4 + 4 + 8 + 8;
        let sk_len = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
        p += 2 + sk_len;
        let pk_len = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
        p += 2 + pk_len * 2;
        let col_cnt = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
        p += 2;
        assert_eq!(col_cnt, 2);
        let mut v7_buf: Vec<u8> = Vec::with_capacity(old_len);
        let mut cursor = 0usize;
        v7_buf.extend_from_slice(&7u32.to_le_bytes());
        cursor += 4;
        for _ in 0..col_cnt {
            let cn_len = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
            p += 2 + cn_len + 1 + 4 + 1;
            v7_buf.extend_from_slice(&payload[cursor..p]);
            let cid = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap());
            assert!(matches!(cid, 46 | 63), "unexpected col collation id {cid}");
            assert_eq!(payload[p + 2], 0);
            p += 3;
            cursor = p;
        }
        let v7_tail_end = old_len - 4;
        let tbl_coll_pos = v7_tail_end - (tail_len - 2) - 2;
        v7_buf.extend_from_slice(&payload[cursor..tbl_coll_pos]);
        assert_eq!(
            u16::from_le_bytes(payload[tbl_coll_pos..tbl_coll_pos + 2].try_into().unwrap()),
            46
        );
        v7_buf.extend_from_slice(&payload[tbl_coll_pos + 2..v7_tail_end]);
        let old_len = v7_buf.len();
        let payload = &mut v7_buf[..];
        assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 7);

        let tail_start = old_len - tail_len;
        assert_eq!(&payload[tail_start..tail_start + 2], &0u16.to_le_bytes()); // check_count=0
        assert_eq!(
            &payload[tail_start + 2..tail_start + 6],
            &0u32.to_le_bytes()
        ); // pending_drops=0
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // view_count=0

        let v6_tail = payload[tail_start + 2..old_len - 4].to_vec();
        payload[0..4].copy_from_slice(&6u32.to_le_bytes());
        let new_len = old_len - 6;
        payload[tail_start..new_len].copy_from_slice(&v6_tail);
        cat_page[PAGE_HEADER_SIZE..].fill(0);
        cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + new_len].copy_from_slice(&payload[..new_len]);
        hdr.aux0 = new_len as u32;
        hdr.aux2 = new_len as u32;
        hdr.encode(&mut cat_page);
        stamp_page_checksum(&mut cat_page);

        f.seek(SeekFrom::Start(cat_off)).unwrap();
        f.write_all(&cat_page).unwrap();
        f.sync_all().unwrap();
    }
    // Reopen genuine V6 DB, verify integrity + data, then write V7 objects (JSON, BLOB, CHECK, VIEW)
    {
        Catalog::open(&dir_v6).unwrap().verify_integrity().unwrap();
        let mut s = Session::open(&dir_v6).unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT id, name FROM app_v6.legacy_t;"),
            vec![vec![Value::Int(1), Value::Text("from_v6".into())]]
        );
        s.execute_one("USE app_v6;").unwrap();
        s.execute_one(
            "CREATE TABLE modern_t (id INT PRIMARY KEY, doc JSON, raw BLOB, v INT, CHECK (v >= 0));",
        )
        .unwrap();
        s.execute_one("INSERT INTO modern_t VALUES (1, '{\"ok\": true}', X'CAFE', 5);")
            .unwrap();
        s.execute_one("CREATE VIEW v_modern AS SELECT id, doc->>'$.ok' AS ok FROM modern_t;")
            .unwrap();
        s.flush().unwrap();
    }
    // Verify upgraded V7 DB reopens cleanly and passes verify_integrity()
    {
        Catalog::open(&dir_v6).unwrap().verify_integrity().unwrap();
        let mut s = Session::open(&dir_v6).unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT id, name FROM app_v6.legacy_t;"),
            vec![vec![Value::Int(1), Value::Text("from_v6".into())]]
        );
        assert_eq!(
            select_rows(&mut s, "SELECT id, ok FROM app_v6.v_modern;"),
            vec![vec![Value::Int(1), Value::Text("true".into())]]
        );
        assert_eq!(
            select_rows(&mut s, "SELECT HEX(raw) FROM app_v6.modern_t;"),
            vec![vec![Value::Text("CAFE".into())]]
        );
    }
    let _ = fs::remove_dir_all(&dir_v6);
}

#[test]
fn block_b5_b6_views_locking_recursive_cte_regexp_and_multi_dml_all_backends() {
    run_on_all_backends("b5_b6_cross", |s, backend| {
        // 1. CHECK with REGEXP allowed; CHECK with @user_var disallowed (3814)
        s.execute_one(
            "CREATE TABLE re_t (id INT PRIMARY KEY, code VARCHAR(16), CONSTRAINT chk_re CHECK (code REGEXP '^[a-z]+[0-9]+$'));",
        )
        .unwrap();
        s.execute_one("INSERT INTO re_t VALUES (1, 'abc42');")
            .unwrap();
        assert_eq!(
            s.execute_one("INSERT INTO re_t VALUES (2, 'BAD!');")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("CREATE TABLE bad_uv (id INT PRIMARY KEY, CHECK (id = @v));")
                .unwrap_err()
                .errno,
            3816,
            "backend={backend}"
        );

        // 2. Recursive CTE producing JSON + VARBINARY values
        let rec2 = select_rows(
            s,
            "WITH RECURSIVE r (n, doc, b) AS (
                SELECT 1, JSON_OBJECT('step', 1), X'0100'
                UNION ALL
                SELECT n + 1, JSON_SET(doc, '$.step', n + 1), X'0200'
                FROM r WHERE n < 3
             ) SELECT n, doc->>'$.step', HEX(b) FROM r ORDER BY n;",
        );
        assert_eq!(
            rec2,
            vec![
                vec![
                    Value::BigInt(1),
                    Value::Text("1".into()),
                    Value::Text("0100".into()),
                ],
                vec![
                    Value::BigInt(2),
                    Value::Text("2".into()),
                    Value::Text("0200".into()),
                ],
                vec![
                    Value::BigInt(3),
                    Value::Text("3".into()),
                    Value::Text("0200".into()),
                ],
            ],
            "backend={backend}"
        );

        // 3. Locking SELECT over a VIEW + Multi-UPDATE joining a VIEW + 1288 rejecting view mutation
        s.execute_one(
            "CREATE TABLE m_par (id INT PRIMARY KEY, score INT, CONSTRAINT chk_s CHECK (score >= 0));",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE m_ch (
                id INT PRIMARY KEY,
                pid INT,
                FOREIGN KEY (pid) REFERENCES m_par(id) ON UPDATE CASCADE ON DELETE SET NULL
            );",
        )
        .unwrap();
        s.execute_one("CREATE TABLE m_src (id INT PRIMARY KEY, bonus INT);")
            .unwrap();
        s.execute_one("INSERT INTO m_par VALUES (1, 10), (2, 20);")
            .unwrap();
        s.execute_one("INSERT INTO m_ch VALUES (100, 1), (200, 2);")
            .unwrap();
        s.execute_one("INSERT INTO m_src VALUES (1, 5), (2, 15);")
            .unwrap();
        s.execute_one("CREATE VIEW v_src AS SELECT id, bonus FROM m_src;")
            .unwrap();

        // Locking SELECT over views (primary or joined, execute OR prepare) returns the rows of the
        // view, as on MySQL 8.4. `audit_dml_locked_views.rs` tests which rows get locked.
        let both = vec![
            vec![Value::Int(1), Value::Int(5)],
            vec![Value::Int(2), Value::Int(15)],
        ];
        for sql in [
            "SELECT id, bonus FROM v_src ORDER BY id FOR UPDATE;",
            "SELECT id, bonus FROM v_src FOR SHARE;",
            "SELECT p.id, v.bonus FROM m_par p JOIN v_src v ON p.id = v.id FOR UPDATE;",
        ] {
            assert_eq!(select_rows(s, sql), both, "backend={backend}, {sql}");
        }
        for (sql, row) in [
            (
                "SELECT id, bonus FROM v_src WHERE id = ? FOR UPDATE;",
                vec![Value::Int(2), Value::Int(15)],
            ),
            (
                "SELECT p.id FROM m_par p JOIN v_src v ON p.id = v.id WHERE p.id = ? FOR SHARE;",
                vec![Value::Int(2)],
            ),
        ] {
            let (num_params, columns) = s.prepare_statement(sql).unwrap();
            assert_eq!(num_params, 1, "backend={backend}, {sql}");
            assert_eq!(columns.len(), row.len(), "backend={backend}, {sql}");
            let QueryOutput::Rows { rows, .. } =
                s.execute_with_params(sql, &[Value::Int(2)]).unwrap()
            else {
                panic!("rows expected");
            };
            assert_eq!(rows, vec![row], "backend={backend}, {sql}");
        }
        // Non-locking read of the view still works cleanly, and CTE shadowing view name is allowed
        assert_eq!(
            select_rows(s, "SELECT id, bonus FROM v_src ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Int(5)],
                vec![Value::Int(2), Value::Int(15)],
            ],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(
                s,
                "WITH v_src AS (SELECT 1 AS k) SELECT k FROM v_src FOR UPDATE;"
            ),
            vec![vec![Value::BigInt(1)]],
            "backend={backend}"
        );
        // Case-variant table `CaseItems` + view `caseitems`: each name finds its own.
        s.execute_one("CREATE TABLE CaseItems (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO CaseItems VALUES (42);").unwrap();
        s.execute_one("CREATE VIEW caseitems AS SELECT 99 AS id;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id FROM CaseItems FOR UPDATE;"),
            vec![vec![Value::Int(42)]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id FROM caseitems FOR UPDATE;"),
            vec![vec![Value::BigInt(99)]],
            "backend={backend}"
        );
        // Multi-UPDATE joining a view succeeds; changing a view that groups rows fails with 1288
        s.execute_one(
            "CREATE VIEW v_sum AS SELECT id, SUM(bonus) AS bonus FROM m_src GROUP BY id;",
        )
        .unwrap();
        s.execute_one(
            "UPDATE m_par p JOIN v_src v ON p.id = v.id SET p.score = p.score + v.bonus;",
        )
        .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, score FROM m_par ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Int(15)],
                vec![Value::Int(2), Value::Int(35)],
            ],
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("UPDATE v_sum v JOIN m_par p ON v.id = p.id SET v.bonus = 0;")
                .unwrap_err()
                .errno,
            1288,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("DELETE v FROM v_sum v JOIN m_par p ON v.id = p.id;")
                .unwrap_err()
                .errno,
            1288,
            "backend={backend}"
        );
        s.execute_one("CREATE VIEW v_fixed AS SELECT DISTINCT id, bonus FROM m_src;")
            .unwrap();
        for change in [
            "UPDATE v_fixed v JOIN m_par p ON v.id = p.id SET v.bonus = 0;",
            "DELETE v FROM v_fixed v JOIN m_par p ON v.id = p.id;",
        ] {
            assert_eq!(
                s.execute_one(change).unwrap_err().errno,
                1288,
                "backend={backend}: {change}"
            );
        }
        s.execute_one("DROP VIEW v_fixed;").unwrap();

        // A view of the rows of one table can be written, as in MySQL.
        let bonus = |s: &mut Session| select_rows(s, "SELECT id, bonus FROM m_src ORDER BY id;");
        let before = bonus(s);
        s.execute_one("UPDATE v_src v JOIN m_par p ON v.id = p.id SET v.bonus = 0;")
            .unwrap();
        assert_eq!(
            bonus(s),
            vec![
                vec![Value::Int(1), Value::Int(0)],
                vec![Value::Int(2), Value::Int(0)],
            ],
            "backend={backend}"
        );
        s.execute_one("DELETE v FROM v_src v JOIN m_par p ON v.id = p.id;")
            .unwrap();
        assert!(bonus(s).is_empty(), "backend={backend}");
        s.execute_one("INSERT INTO m_src VALUES (1, 5), (2, 15);")
            .unwrap();
        assert_eq!(bonus(s), before, "backend={backend}");

        // 4. Multi-UPDATE CHECK violation rolls back atomically (3819)
        assert_eq!(
            s.execute_one("UPDATE m_par p JOIN v_src v ON p.id = v.id SET p.score = -5;")
                .unwrap_err()
                .errno,
            3819,
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id, score FROM m_par ORDER BY id;"),
            vec![
                vec![Value::Int(1), Value::Int(15)],
                vec![Value::Int(2), Value::Int(35)],
            ],
            "backend={backend}"
        );

        // 5. Multi-UPDATE ON UPDATE CASCADE + Multi-DELETE ON DELETE SET NULL!
        s.execute_one("UPDATE m_par p JOIN m_src s ON p.id = s.id SET p.id = 11 WHERE p.id = 1;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, pid FROM m_ch ORDER BY id;"),
            vec![
                vec![Value::Int(100), Value::Int(11)],
                vec![Value::Int(200), Value::Int(2)],
            ],
            "backend={backend}"
        );
        s.execute_one("DELETE p FROM m_par p JOIN m_src s ON p.id = s.id WHERE p.id = 2;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT id, pid FROM m_ch ORDER BY id;"),
            vec![
                vec![Value::Int(100), Value::Int(11)],
                vec![Value::Int(200), Value::Null],
            ],
            "backend={backend}"
        );
    });
}

#[test]
fn round3_review_regressions_preview_view_collision_case_fk_and_cross_db_view_dump() {
    let dir = temp_dir("r3_admin_regs");
    {
        let mut s = Session::open(&dir).unwrap();
        s.execute_one("CREATE DATABASE alpha;").unwrap();
        s.execute_one("CREATE DATABASE beta;").unwrap();

        // Finding #2: `beta.orders` is an existing VIEW -> preview_alter RENAME TO beta.orders / beta.ORDERS MUST fail!
        s.execute_one("CREATE TABLE alpha.orders (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE VIEW beta.orders AS SELECT 1 AS id;")
            .unwrap();

        // Finding #3: Cross-DB same-named views (`beta.v` aliases `v`, `alpha.v` depends on `beta.v`)
        s.execute_one("CREATE VIEW beta.v AS SELECT 1 AS v;")
            .unwrap();
        s.execute_one("CREATE VIEW alpha.v AS SELECT v FROM beta.v;")
            .unwrap();

        // Finding #4: Case-variant tables `Parent` and `parent` in `alpha` with FK only to `parent(x)`
        s.execute_one("CREATE TABLE alpha.Parent (id INT PRIMARY KEY, x INT UNIQUE);")
            .unwrap();
        s.execute_one("CREATE TABLE alpha.parent (id INT PRIMARY KEY, x INT UNIQUE);")
            .unwrap();
        s.execute_one(
            "CREATE TABLE alpha.child (id INT PRIMARY KEY, px INT, FOREIGN KEY (px) REFERENCES alpha.parent(x));",
        )
        .unwrap();
        s.flush().unwrap();
    }

    {
        let mut cat = Catalog::open(&dir).unwrap();

        // Finding #2 assertions: view collision caught (exact and case-variant)
        let prev_exact =
            preview_alter(&mut cat, "ALTER TABLE alpha.orders RENAME TO beta.orders;").unwrap();
        assert!(
            !prev_exact.safe_to_execute,
            "renaming onto existing view beta.orders must be unsafe"
        );
        assert!(!prev_exact.precheck_errors.is_empty());

        let prev_ci =
            preview_alter(&mut cat, "ALTER TABLE alpha.orders RENAME TO beta.ORDERS;").unwrap();
        assert!(
            !prev_ci.safe_to_execute,
            "renaming onto case-variant view beta.ORDERS must be unsafe"
        );
        assert!(!prev_ci.precheck_errors.is_empty());

        // Finding #4 assertions: dropping `Parent.x` has NO incoming FK blocker, while `parent.x` DOES!
        let prev_upper =
            preview_alter(&mut cat, "ALTER TABLE alpha.Parent DROP COLUMN x;").unwrap();
        assert!(
            prev_upper.safe_to_execute,
            "dropping unreferenced Parent.x must be safe, got {:?}",
            prev_upper.precheck_errors
        );
        let prev_lower =
            preview_alter(&mut cat, "ALTER TABLE alpha.parent DROP COLUMN x;").unwrap();
        assert!(
            !prev_lower.safe_to_execute,
            "dropping FK-referenced parent.x must be blocked"
        );
        assert!(!prev_lower.precheck_errors.is_empty());

        // Finding #3 assertions: logical dump emits `beta.v` before `alpha.v` and imports cleanly!
        let dump = export_logical_sql(&mut cat).unwrap();
        let mut fresh = Session::new();
        import_logical_sql(&mut fresh, &dump).unwrap();
        assert_eq!(
            select_rows(&mut fresh, "SELECT v FROM beta.v;"),
            vec![vec![Value::BigInt(1)]]
        );
        assert_eq!(
            select_rows(&mut fresh, "SELECT v FROM alpha.v;"),
            vec![vec![Value::BigInt(1)]]
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sec_0001_exact_case_grants_views_and_locking_isolation_shared_and_owned() {
    // 1. SharedCatalog (both Persistent and InMemory): exact Devin Review SEC_0001 scenario
    //    plus concurrent writer session verifying no row lock is ever acquired on CaseItems.
    for is_persistent in [false, true] {
        let dir = is_persistent.then(|| temp_dir("sec0001_shared_pers"));
        let shared = match &dir {
            Some(d) => SharedCatalog::open(d).unwrap(),
            None => SharedCatalog::new(),
        };
        let accounts = AccountStore::new_in_memory("root", "rootpw").unwrap();
        let make_session = |user: &str, host: &str| {
            Session::with_shared_catalog(
                SessionConfig {
                    database: Some("app".to_owned()),
                    current_user: Some(user.to_owned()),
                    current_host: host.to_owned(),
                    lock_wait_timeout_ms: 1000,
                    ..SessionConfig::default()
                },
                shared.clone(),
            )
            .with_account_store(accounts.clone())
        };

        let mut root = make_session("root", "127.0.0.1");
        root.execute_one("CREATE TABLE CaseItems (id INT PRIMARY KEY, val INT);")
            .unwrap();
        root.execute_one("INSERT INTO CaseItems VALUES (1, 10);")
            .unwrap();
        root.execute_one("CREATE VIEW caseitems AS SELECT 99 AS id;")
            .unwrap();
        root.execute_one("CREATE TABLE Secret (id INT PRIMARY KEY, s VARCHAR(16));")
            .unwrap();
        root.execute_one("INSERT INTO Secret VALUES (1, 'top');")
            .unwrap();
        root.execute_one("CREATE TABLE secret (id INT PRIMARY KEY, s VARCHAR(16));")
            .unwrap();
        root.execute_one("INSERT INTO secret VALUES (2, 'pub');")
            .unwrap();
        root.execute_one("CREATE VIEW SecretView AS SELECT 7 AS v;")
            .unwrap();

        root.execute_one("CREATE USER 'reader'@'%' IDENTIFIED BY 'rpw';")
            .unwrap();
        root.execute_one("GRANT SELECT ON app.caseitems TO 'reader'@'%';")
            .unwrap();
        root.execute_one("GRANT SELECT ON app.secret TO 'reader'@'%';")
            .unwrap();
        root.execute_one("GRANT SELECT, DROP, CREATE ON app.secretview TO 'reader'@'%';")
            .unwrap();

        let mut reader = make_session("reader", "%");
        let mut writer = make_session("root", "127.0.0.1");

        // Reader CAN read view `caseitems`, also with FOR SHARE, and gets 1142 on FOR UPDATE (lacks
        // UPDATE/DELETE privilege). Root can read the view FOR UPDATE.
        assert_eq!(
            select_rows(&mut reader, "SELECT id FROM caseitems;"),
            vec![vec![Value::BigInt(99)]]
        );
        assert_eq!(
            select_rows(&mut reader, "SELECT id FROM caseitems FOR SHARE;"),
            vec![vec![Value::BigInt(99)]]
        );
        assert_eq!(
            reader
                .execute_one("SELECT id FROM caseitems FOR UPDATE;")
                .unwrap_err()
                .errno,
            1142
        );
        assert_eq!(
            select_rows(&mut root, "SELECT id FROM caseitems FOR UPDATE;"),
            vec![vec![Value::BigInt(99)]]
        );

        // Reader CANNOT read or lock base table `CaseItems` (1142) even inside an explicit tx!
        reader.execute_one("BEGIN;").unwrap();
        assert_eq!(
            reader
                .execute_one("SELECT id, val FROM CaseItems;")
                .unwrap_err()
                .errno,
            1142
        );
        assert_eq!(
            reader
                .execute_one("SELECT id, val FROM CaseItems FOR SHARE;")
                .unwrap_err()
                .errno,
            1142
        );
        assert_eq!(
            reader
                .execute_one("SELECT id, val FROM CaseItems FOR UPDATE;")
                .unwrap_err()
                .errno,
            1142
        );

        // Separate writer session updates CaseItems immediately without blocking on any lock!
        writer
            .execute_one("UPDATE CaseItems SET val = 20 WHERE id = 1;")
            .unwrap();
        assert_eq!(
            select_rows(&mut writer, "SELECT id, val FROM CaseItems;"),
            vec![vec![Value::Int(1), Value::Int(20)]]
        );
        reader.execute_one("ROLLBACK;").unwrap();

        // SHOW TABLES and INFORMATION_SCHEMA.TABLES MUST NOT leak `CaseItems`, `Secret`, or `SecretView`!
        let shown: Vec<String> = select_rows(&mut reader, "SHOW TABLES;")
            .into_iter()
            .map(|r| match &r[0] {
                Value::Text(s) => s.clone(),
                other => panic!("unexpected SHOW TABLES cell {other:?}"),
            })
            .collect();
        assert_eq!(shown, vec!["caseitems".to_owned(), "secret".to_owned()]);
        let info_tables: Vec<String> = select_rows(
            &mut reader,
            "SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = 'app' ORDER BY TABLE_NAME;",
        )
        .into_iter()
        .map(|r| match &r[0] {
            Value::Text(s) => s.clone(),
            other => panic!("unexpected INFORMATION_SCHEMA.TABLES cell {other:?}"),
        })
        .collect();
        assert_eq!(
            info_tables,
            vec!["caseitems".to_owned(), "secret".to_owned()]
        );

        // Two case-variant base tables `Secret` and `secret`: grant on `secret` does not unlock `Secret`.
        assert_eq!(
            select_rows(&mut reader, "SELECT id, s FROM secret;"),
            vec![vec![Value::Int(2), Value::Text("pub".into())]]
        );
        assert_eq!(
            select_rows(&mut reader, "SELECT id, s FROM secret FOR SHARE;"),
            vec![vec![Value::Int(2), Value::Text("pub".into())]]
        );
        assert_eq!(
            reader
                .execute_one("SELECT id, s FROM Secret;")
                .unwrap_err()
                .errno,
            1142
        );
        assert_eq!(
            reader
                .execute_one("SELECT id, s FROM Secret FOR SHARE;")
                .unwrap_err()
                .errno,
            1142
        );

        // View exact-case isolation: grant on `secretview` cannot read/inspect/drop `SecretView`!
        assert_eq!(
            reader
                .execute_one("SELECT v FROM secretview;")
                .unwrap_err()
                .errno,
            1146
        );
        assert_eq!(
            reader
                .execute_one("SHOW CREATE VIEW secretview;")
                .unwrap_err()
                .errno,
            1146
        );
        assert_eq!(
            reader
                .execute_one("DROP VIEW secretview;")
                .unwrap_err()
                .errno,
            1051
        );
        assert_eq!(
            reader
                .execute_one("SELECT v FROM SecretView;")
                .unwrap_err()
                .errno,
            1142
        );
        assert_eq!(
            reader
                .execute_one("SHOW CREATE VIEW SecretView;")
                .unwrap_err()
                .errno,
            1142
        );
        assert_eq!(
            reader
                .execute_one("DROP VIEW SecretView;")
                .unwrap_err()
                .errno,
            1142
        );
        // `SecretView` is untouched and still readable by root.
        assert_eq!(
            select_rows(&mut root, "SELECT v FROM SecretView;"),
            vec![vec![Value::BigInt(7)]]
        );

        if let Some(d) = dir {
            shared.lock().verify_integrity().unwrap();
            let _ = fs::remove_dir_all(&d);
        }
    }

    // 2. Owned backend (Persistent & InMemory): verify identical exact-case isolation!
    for is_persistent in [false, true] {
        let dir = is_persistent.then(|| temp_dir("sec0001_owned_pers"));
        let accounts = AccountStore::new_in_memory("root", "rootpw").unwrap();
        let mut s = match &dir {
            Some(d) => Session::open_with_config(
                SessionConfig {
                    database: Some("app".to_owned()),
                    current_user: Some("root".to_owned()),
                    current_host: "127.0.0.1".to_owned(),
                    ..SessionConfig::default()
                },
                d,
            )
            .unwrap(),
            None => Session::with_config(SessionConfig {
                database: Some("app".to_owned()),
                current_user: Some("root".to_owned()),
                current_host: "127.0.0.1".to_owned(),
                ..SessionConfig::default()
            }),
        }
        .with_account_store(accounts.clone());

        s.execute_one("CREATE TABLE CaseItems (id INT PRIMARY KEY, val INT);")
            .unwrap();
        s.execute_one("INSERT INTO CaseItems VALUES (1, 10);")
            .unwrap();
        s.execute_one("CREATE VIEW caseitems AS SELECT 99 AS id;")
            .unwrap();
        s.execute_one("CREATE VIEW SecretView AS SELECT 7 AS v;")
            .unwrap();
        s.execute_one("CREATE USER 'reader'@'%' IDENTIFIED BY 'rpw';")
            .unwrap();
        s.execute_one("GRANT SELECT ON app.caseitems TO 'reader'@'%';")
            .unwrap();
        s.execute_one("GRANT SELECT, DROP, CREATE ON app.secretview TO 'reader'@'%';")
            .unwrap();

        s.config_mut().current_user = Some("reader".to_owned());
        s.config_mut().current_host = "%".to_owned();
        assert_eq!(
            select_rows(&mut s, "SELECT id FROM caseitems;"),
            vec![vec![Value::BigInt(99)]]
        );
        assert_eq!(
            select_rows(&mut s, "SELECT id FROM caseitems FOR SHARE;"),
            vec![vec![Value::BigInt(99)]]
        );
        assert_eq!(
            s.execute_one("SELECT id FROM CaseItems FOR SHARE;")
                .unwrap_err()
                .errno,
            1142
        );
        assert_eq!(
            s.execute_one("SELECT id FROM CaseItems FOR UPDATE;")
                .unwrap_err()
                .errno,
            1142
        );
        assert_eq!(
            s.execute_one("SELECT v FROM secretview;")
                .unwrap_err()
                .errno,
            1146
        );
        assert_eq!(
            s.execute_one("SHOW CREATE VIEW secretview;")
                .unwrap_err()
                .errno,
            1146
        );
        assert_eq!(
            s.execute_one("DROP VIEW secretview;").unwrap_err().errno,
            1051
        );

        s.config_mut().current_user = Some("root".to_owned());
        s.config_mut().current_host = "127.0.0.1".to_owned();
        assert_eq!(
            select_rows(&mut s, "SELECT v FROM SecretView;"),
            vec![vec![Value::BigInt(7)]]
        );
        if let Some(d) = dir {
            s.flush().unwrap();
            drop(s);
            Catalog::open(&d).unwrap().verify_integrity().unwrap();
            let _ = fs::remove_dir_all(&d);
        }
    }
}

#[test]
fn case_variant_fk_references_privilege_bypass_is_blocked() {
    // Verify across InMemory Owned, Persistent Owned, Shared InMemory, and Shared Persistent!
    enum BackendKind {
        OwnedMem,
        OwnedPers,
        SharedMem,
        SharedPers,
    }
    for (idx, kind) in [
        BackendKind::OwnedMem,
        BackendKind::OwnedPers,
        BackendKind::SharedMem,
        BackendKind::SharedPers,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = matches!(kind, BackendKind::OwnedPers | BackendKind::SharedPers)
            .then(|| temp_dir(&format!("fk_case_priv_{idx}")));
        let accounts = AccountStore::new_in_memory("root", "rootpw").unwrap();
        let root_cfg = SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("root".to_owned()),
            current_host: "127.0.0.1".to_owned(),
            ..SessionConfig::default()
        };
        let mut s = match kind {
            BackendKind::OwnedMem => Session::with_config(root_cfg),
            BackendKind::OwnedPers => {
                Session::open_with_config(root_cfg, dir.as_ref().unwrap()).unwrap()
            }
            BackendKind::SharedMem => Session::with_shared_catalog(root_cfg, SharedCatalog::new()),
            BackendKind::SharedPers => Session::with_shared_catalog(
                root_cfg,
                SharedCatalog::open(dir.as_ref().unwrap()).unwrap(),
            ),
        }
        .with_account_store(accounts.clone());

        s.execute_one("CREATE TABLE SecretParent (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO SecretParent VALUES (1);")
            .unwrap();
        s.execute_one("CREATE USER 'attacker'@'%' IDENTIFIED BY 'apw';")
            .unwrap();
        s.execute_one("GRANT CREATE, ALTER ON app.* TO 'attacker'@'%';")
            .unwrap();
        // Attacker only has rights on lowercase `secretparent`, NOT `SecretParent`! As in MySQL, a
        // grant on a table that does not exist needs CREATE in it.
        s.execute_one("GRANT SELECT, REFERENCES, CREATE ON app.secretparent TO 'attacker'@'%';")
            .unwrap();

        s.config_mut().current_user = Some("attacker".to_owned());
        s.config_mut().current_host = "%".to_owned();
        // 1. CREATE TABLE with table-level FOREIGN KEY referencing case-variant `secretparent` -> 1142!
        assert_eq!(
            s.execute_one(
                "CREATE TABLE app.probe (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.secretparent(id));"
            )
            .unwrap_err()
            .errno,
            1142
        );
        // 2. CREATE TABLE with a second form of FK referencing case-variant `secretparent` -> 1142!
        assert_eq!(
            s.execute_one(
                "CREATE TABLE app.probe_inline (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.secretparent(id));"
            )
            .unwrap_err()
            .errno,
            1142
        );

        // 3. Create base table `app.probe`, then verify all ALTER TABLE FK forms are rejected with 1142!
        s.execute_one("CREATE TABLE app.probe (id INT PRIMARY KEY, pid INT);")
            .unwrap();
        assert_eq!(
            s.execute_one(
                "ALTER TABLE app.probe ADD FOREIGN KEY (pid) REFERENCES app.secretparent(id);"
            )
            .unwrap_err()
            .errno,
            1142
        );
        assert_eq!(
            s.execute_one(
                "ALTER TABLE app.probe ADD COLUMN pid2 INT, ADD FOREIGN KEY (pid2) REFERENCES app.secretparent(id);"
            )
            .unwrap_err()
            .errno,
            1142
        );
        assert_eq!(
            s.execute_one(
                "ALTER TABLE app.probe MODIFY COLUMN pid INT, ADD FOREIGN KEY (pid) REFERENCES app.secretparent(id);"
            )
            .unwrap_err()
            .errno,
            1142
        );
        assert_eq!(
            s.execute_one(
                "ALTER TABLE app.probe CHANGE COLUMN pid pid_new INT, ADD FOREIGN KEY (pid_new) REFERENCES app.secretparent(id);"
            )
            .unwrap_err()
            .errno,
            1142
        );

        // 4. Granting REFERENCES on the exact parent `app.SecretParent` allows attaching the FK cleanly.
        s.config_mut().current_user = Some("root".to_owned());
        s.config_mut().current_host = "127.0.0.1".to_owned();
        s.execute_one("GRANT REFERENCES ON app.SecretParent TO 'attacker'@'%';")
            .unwrap();
        s.config_mut().current_user = Some("attacker".to_owned());
        s.config_mut().current_host = "%".to_owned();
        s.execute_one(
            "ALTER TABLE app.probe ADD FOREIGN KEY (pid) REFERENCES app.SecretParent(id);",
        )
        .unwrap();

        if let Some(d) = dir {
            s.flush().unwrap();
            drop(s);
            Catalog::open(&d).unwrap().verify_integrity().unwrap();
            let _ = fs::remove_dir_all(&d);
        }
    }
}

#[test]
fn symmetric_case_variant_table_view_creation_dependencies_and_dump_roundtrip() {
    run_on_all_backends("sym_case_views", |s, backend| {
        // Symmetric creation order: create view `caseitems` FIRST, then base table `CaseItems`!
        s.execute_one("CREATE VIEW caseitems AS SELECT 1 AS id;")
            .unwrap();
        s.execute_one("CREATE TABLE CaseItems (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO CaseItems VALUES (42);").unwrap();
        assert_eq!(
            select_rows(s, "SELECT id FROM caseitems;"),
            vec![vec![Value::BigInt(1)]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT id FROM CaseItems;"),
            vec![vec![Value::Int(42)]],
            "backend={backend}"
        );

        // Case-variant view dependency: `Foo` referencing `foo` MUST NOT false-cycle (1356)!
        s.execute_one("CREATE VIEW foo AS SELECT 1 AS x;").unwrap();
        s.execute_one("CREATE VIEW Foo AS SELECT x FROM foo;")
            .unwrap();
        assert_eq!(
            select_rows(s, "SELECT x FROM foo;"),
            vec![vec![Value::BigInt(1)]],
            "backend={backend}"
        );
        assert_eq!(
            select_rows(s, "SELECT x FROM Foo;"),
            vec![vec![Value::BigInt(1)]],
            "backend={backend}"
        );

        // DROP VIEW Foo, foo drops BOTH distinct case-variant views!
        s.execute_one("DROP VIEW Foo, foo;").unwrap();
        assert_eq!(
            s.execute_one("SELECT x FROM Foo;").unwrap_err().errno,
            1146,
            "backend={backend}"
        );
        assert_eq!(
            s.execute_one("SELECT x FROM foo;").unwrap_err().errno,
            1146,
            "backend={backend}"
        );
    });

    // Logical dump/import round-trip with case-variant dependent views (`Foo` depends on `foo`)
    // plus symmetric `caseitems` view + `CaseItems` table!
    let dir = temp_dir("case_view_dump_rt");
    {
        let mut s = Session::open(&dir).unwrap();
        s.execute_one("CREATE VIEW caseitems AS SELECT 1 AS id;")
            .unwrap();
        s.execute_one("CREATE TABLE CaseItems (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO CaseItems VALUES (42);").unwrap();
        s.execute_one("CREATE VIEW foo AS SELECT 7 AS x;").unwrap();
        s.execute_one("CREATE VIEW Foo AS SELECT x FROM foo;")
            .unwrap();
        s.flush().unwrap();
    }
    {
        let mut cat = Catalog::open(&dir).unwrap();
        cat.verify_integrity().unwrap();
        let dump = export_logical_sql(&mut cat).unwrap();
        let mut fresh = Session::new();
        import_logical_sql(&mut fresh, &dump).unwrap();
        assert_eq!(
            select_rows(&mut fresh, "SELECT id FROM caseitems;"),
            vec![vec![Value::BigInt(1)]]
        );
        assert_eq!(
            select_rows(&mut fresh, "SELECT id FROM CaseItems;"),
            vec![vec![Value::Int(42)]]
        );
        assert_eq!(
            select_rows(&mut fresh, "SELECT x FROM foo;"),
            vec![vec![Value::BigInt(7)]]
        );
        assert_eq!(
            select_rows(&mut fresh, "SELECT x FROM Foo;"),
            vec![vec![Value::BigInt(7)]]
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bug_0001_fk_case_variant_single_grant_on_actual_parent_and_no_existence_oracle() {
    enum BackendKind {
        OwnedMem,
        OwnedPers,
        SharedMem,
        SharedPers,
    }
    for (idx, kind) in [
        BackendKind::OwnedMem,
        BackendKind::OwnedPers,
        BackendKind::SharedMem,
        BackendKind::SharedPers,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = matches!(kind, BackendKind::OwnedPers | BackendKind::SharedPers)
            .then(|| temp_dir(&format!("fk_single_grant_{idx}")));
        let accounts = AccountStore::new_in_memory("root", "rootpw").unwrap();
        let root_cfg = SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("root".to_owned()),
            current_host: "127.0.0.1".to_owned(),
            ..SessionConfig::default()
        };
        let mut s = match kind {
            BackendKind::OwnedMem => Session::with_config(root_cfg),
            BackendKind::OwnedPers => {
                Session::open_with_config(root_cfg, dir.as_ref().unwrap()).unwrap()
            }
            BackendKind::SharedMem => Session::with_shared_catalog(root_cfg, SharedCatalog::new()),
            BackendKind::SharedPers => Session::with_shared_catalog(
                root_cfg,
                SharedCatalog::open(dir.as_ref().unwrap()).unwrap(),
            ),
        }
        .with_account_store(accounts.clone());

        s.execute_one("CREATE TABLE SecretParent (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("INSERT INTO SecretParent VALUES (1);")
            .unwrap();

        // Migration user has CREATE/ALTER on app.* and ONLY REFERENCES on the actual parent `app.SecretParent`
        // (NO duplicate grant on lowercase `app.secretparent`!).
        s.execute_one("CREATE USER 'migrator'@'%' IDENTIFIED BY 'mpw';")
            .unwrap();
        s.execute_one("GRANT CREATE, ALTER ON app.* TO 'migrator'@'%';")
            .unwrap();
        s.execute_one("GRANT REFERENCES ON app.SecretParent TO 'migrator'@'%';")
            .unwrap();

        // Unprivileged user has CREATE/ALTER on app.* and ZERO SELECT grants on any parent.
        s.execute_one("CREATE USER 'probe_u'@'%' IDENTIFIED BY 'ppw';")
            .unwrap();
        s.execute_one("GRANT CREATE, ALTER ON app.* TO 'probe_u'@'%';")
            .unwrap();

        // 1. Migrator succeeds across ALL FK creation/alter forms using case-variant `app.secretparent`!
        s.config_mut().current_user = Some("migrator".to_owned());
        s.config_mut().current_host = "%".to_owned();
        s.execute_one(
            "CREATE TABLE app.mig_fk (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.secretparent(id));",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE app.mig_inline (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.secretparent(id));",
        )
        .unwrap();
        s.execute_one("CREATE TABLE app.mig_alter (id INT PRIMARY KEY, pid INT);")
            .unwrap();
        s.execute_one(
            "ALTER TABLE app.mig_alter ADD FOREIGN KEY (pid) REFERENCES app.secretparent(id);",
        )
        .unwrap();
        s.execute_one(
            "ALTER TABLE app.mig_alter ADD COLUMN pid2 INT, ADD FOREIGN KEY (pid2) REFERENCES app.secretparent(id);",
        )
        .unwrap();
        s.execute_one(
            "ALTER TABLE app.mig_alter MODIFY COLUMN pid INT, ADD FOREIGN KEY (pid) REFERENCES app.secretparent(id);",
        )
        .unwrap();
        // As in MySQL, a column of a foreign key gets its new name without a copy of the table.
        s.execute_one("CREATE TABLE app.mig_change (id INT PRIMARY KEY, pid INT);")
            .unwrap();
        s.execute_one(
            "ALTER TABLE app.mig_change CHANGE COLUMN pid pid_new INT, ADD FOREIGN KEY (pid_new) REFERENCES app.secretparent(id);",
        )
        .unwrap();

        // 2. Unprivileged user gets 1142 (NOT 1824) on existing parent, case-variant parent,
        //    nonexistent table, AND nonexistent database (zero existence oracle)!
        s.config_mut().current_user = Some("probe_u".to_owned());
        s.config_mut().current_host = "%".to_owned();
        s.execute_one("CREATE TABLE app.probe_tbl (id INT PRIMARY KEY, pid INT);")
            .unwrap();
        for ref_target in [
            "app.SecretParent(id)",
            "app.secretparent(id)",
            "app.no_such_parent(id)",
            "ghost_db.no_such_parent(id)",
        ] {
            let create_sql = format!(
                "CREATE TABLE app.probe_c (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES {ref_target});"
            );
            assert_eq!(
                s.execute_one(&create_sql).unwrap_err().errno,
                1142,
                "expected 1142 for `{create_sql}`"
            );
            let alter_sql =
                format!("ALTER TABLE app.probe_tbl ADD FOREIGN KEY (pid) REFERENCES {ref_target};");
            assert_eq!(
                s.execute_one(&alter_sql).unwrap_err().errno,
                1142,
                "expected 1142 for `{alter_sql}`"
            );
        }

        if let Some(d) = dir {
            s.flush().unwrap();
            drop(s);
            Catalog::open(&d).unwrap().verify_integrity().unwrap();
            let _ = fs::remove_dir_all(&d);
        }
    }
}

#[test]
fn bug_0002_v1_auth_upgrade_preflight_blocks_startup_doctor_and_upgrades_cleanly() {
    use rustsql::admin::doctor_report_with_backup;
    use rustsql::auth::{AUTH_FILE_VERSION, AUTH_FILE_VERSION_V1, Privilege};

    fn rewrite_auth_version_v1(auth_path: &std::path::Path) {
        let mut bytes = fs::read(auth_path).unwrap();
        assert_eq!(&bytes[0..8], b"RSQLAUTH");
        bytes[8..12].copy_from_slice(&AUTH_FILE_VERSION_V1.to_le_bytes());
        fs::write(auth_path, &bytes).unwrap();
    }

    // --- Case A: Legacy V1 with conflicting grants (case-distinct tables, table+view, case-mismatched) ---
    {
        let dir = temp_dir("v1_auth_conflict");
        {
            let mut s = Session::open(&dir).unwrap();
            s.execute_one("CREATE DATABASE app;").unwrap();
            s.execute_one("USE app;").unwrap();
            s.execute_one("CREATE TABLE Items (id INT PRIMARY KEY);")
                .unwrap();
            s.execute_one("CREATE TABLE items (id INT PRIMARY KEY);")
                .unwrap();
            s.execute_one("CREATE TABLE CaseItems (id INT PRIMARY KEY);")
                .unwrap();
            s.execute_one("CREATE VIEW caseitems AS SELECT 1 AS id;")
                .unwrap();
            s.execute_one("CREATE TABLE onlylower (id INT PRIMARY KEY);")
                .unwrap();
            s.execute_one("CREATE TABLE orders (id INT PRIMARY KEY);")
                .unwrap();
            s.flush().unwrap();
        }

        let auth_path = dir.join("rustsql.auth");
        {
            let store = AccountStore::open_or_init(&auth_path, "root", "rootpw").unwrap();
            store
                .create_user("migrator", Some("%"), "mpw", false, None, None)
                .unwrap();
            store
                .grant(
                    "migrator",
                    Some("%"),
                    Some("app"),
                    Some("Items"),
                    Privilege::SELECT | Privilege::INSERT,
                    None,
                )
                .unwrap();
            store
                .grant(
                    "migrator",
                    Some("%"),
                    Some("app"),
                    Some("orders"),
                    Privilege::SELECT,
                    None,
                )
                .unwrap();
            store
                .create_user("viewuser", Some("%"), "vpw", false, None, None)
                .unwrap();
            store
                .grant(
                    "viewuser",
                    Some("%"),
                    Some("app"),
                    Some("CaseItems"),
                    Privilege::SELECT,
                    None,
                )
                .unwrap();
            store
                .create_user("casedrift", Some("%"), "cpw", false, None, None)
                .unwrap();
            store
                .grant(
                    "casedrift",
                    Some("%"),
                    Some("app"),
                    Some("ONLYLOWER"),
                    Privilege::SELECT,
                    None,
                )
                .unwrap();
        }
        rewrite_auth_version_v1(&auth_path);
        let v1_bytes_before = fs::read(&auth_path).unwrap();

        // 1. LoopbackServer::bind MUST refuse to start with InvalidData and leave V1 file untouched!
        let cfg = ServerConfig::new(0, "root", "rootpw", "app").with_data_dir(&dir);
        let err = match LoopbackServer::bind(cfg) {
            Ok(_) => panic!("expected LoopbackServer::bind to refuse conflicting V1 rustsql.auth"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("Items"),
            "missing Items conflict: {err_msg}"
        );
        assert!(
            err_msg.contains("CaseItems"),
            "missing CaseItems conflict: {err_msg}"
        );
        assert!(
            err_msg.contains("ONLYLOWER"),
            "missing ONLYLOWER conflict: {err_msg}"
        );
        assert!(
            err_msg.contains("auth-upgrade"),
            "missing remediation command: {err_msg}"
        );
        assert_eq!(
            fs::read(&auth_path).unwrap(),
            v1_bytes_before,
            "refused startup must leave V1 rustsql.auth byte-for-byte intact"
        );

        // 2. doctor_report_with_backup flags all 3 conflicts as Critical without modifying disk!
        let report = doctor_report_with_backup(&dir, None).unwrap();
        assert!(!report.healthy);
        let legacy_findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.code == "LEGACY_TABLE_GRANT_CONFLICT")
            .collect();
        assert_eq!(legacy_findings.len(), 3);
        assert_eq!(fs::read(&auth_path).unwrap(), v1_bytes_before);

        // 2b. CLI `rustsql auth-upgrade --data-dir <DIR>` fails preflight cleanly without mutating disk,
        //     and `--clear-conflicting-grants` clears ONLY the 3 conflicts and upgrades to V2!
        let bin = env!("CARGO_BIN_EXE_rustsql");
        let dry_out = std::process::Command::new(bin)
            .args(["auth-upgrade", "--data-dir"])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(
            !dry_out.status.success(),
            "auth-upgrade without --clear-conflicting-grants must fail on conflicting V1 auth"
        );
        assert_eq!(fs::read(&auth_path).unwrap(), v1_bytes_before);

        let clear_out = std::process::Command::new(bin)
            .args([
                "auth-upgrade",
                "--data-dir",
                dir.to_str().unwrap(),
                "--clear-conflicting-grants",
            ])
            .output()
            .unwrap();
        assert!(
            clear_out.status.success(),
            "auth-upgrade --clear-conflicting-grants failed: {}",
            String::from_utf8_lossy(&clear_out.stderr)
        );
        let clear_stdout = String::from_utf8_lossy(&clear_out.stdout);
        assert!(
            clear_stdout.contains("Cleared 3 conflicting legacy V1 table grant(s)"),
            "unexpected auth-upgrade stdout: {clear_stdout}"
        );

        // 3. Re-running `auth-upgrade` after upgrade succeeds as a clean V2 no-op!
        let rerun_out = std::process::Command::new(bin)
            .args(["auth-upgrade", "--data-dir"])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(
            rerun_out.status.success(),
            "auth-upgrade rerun on V2 failed: {}",
            String::from_utf8_lossy(&rerun_out.stderr)
        );
        assert_eq!(
            AccountStore::open_existing(&auth_path)
                .unwrap()
                .format_version(),
            AUTH_FILE_VERSION
        );

        // 4. Doctor is now clean and LoopbackServer::bind succeeds!
        let report_after = doctor_report_with_backup(&dir, None).unwrap();
        assert!(
            report_after.healthy,
            "doctor should be healthy after upgrade, got {:?}",
            report_after.findings
        );
        let server =
            LoopbackServer::bind(ServerConfig::new(0, "root", "rootpw", "app").with_data_dir(&dir))
                .unwrap();
        drop(server);

        // 5. Verify cleared users have NO copied privileges on conflicting objects, while `orders` survived!
        let upgraded = AccountStore::open_existing(&auth_path).unwrap();
        assert_eq!(upgraded.format_version(), AUTH_FILE_VERSION);
        assert!(!upgraded.has_any_table_privilege("migrator", "%", "app", "Items"));
        assert!(!upgraded.has_any_table_privilege("migrator", "%", "app", "items"));
        assert!(!upgraded.has_any_table_privilege("viewuser", "%", "app", "CaseItems"));
        assert!(!upgraded.has_any_table_privilege("viewuser", "%", "app", "caseitems"));
        assert!(!upgraded.has_any_table_privilege("casedrift", "%", "app", "onlylower"));
        assert!(
            upgraded
                .check_privilege(
                    "migrator",
                    "%",
                    Some("app"),
                    Some("orders"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .is_ok()
        );
        // Admin can now reapply exact-case grants cleanly.
        upgraded
            .grant(
                "migrator",
                Some("%"),
                Some("app"),
                Some("Items"),
                Privilege::SELECT,
                None,
            )
            .unwrap();
        assert!(
            upgraded
                .check_privilege(
                    "migrator",
                    "%",
                    Some("app"),
                    Some("Items"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .is_ok()
        );
        assert!(!upgraded.has_any_table_privilege("migrator", "%", "app", "items"));

        let _ = fs::remove_dir_all(&dir);
    }

    // --- Case B: Clean V1 (exact-case grants only) upgrades seamlessly on server start ---
    {
        let dir = temp_dir("v1_auth_clean");
        {
            let mut s = Session::open(&dir).unwrap();
            s.execute_one("CREATE DATABASE app;").unwrap();
            s.execute_one("USE app;").unwrap();
            s.execute_one("CREATE TABLE orders (id INT PRIMARY KEY);")
                .unwrap();
            s.flush().unwrap();
        }
        let auth_path = dir.join("rustsql.auth");
        {
            let store = AccountStore::open_or_init(&auth_path, "root", "rootpw").unwrap();
            store
                .create_user("reader", Some("%"), "rpw", false, None, None)
                .unwrap();
            store
                .grant(
                    "reader",
                    Some("%"),
                    Some("app"),
                    Some("orders"),
                    Privilege::SELECT,
                    None,
                )
                .unwrap();
        }
        rewrite_auth_version_v1(&auth_path);
        assert_eq!(
            AccountStore::open_existing(&auth_path)
                .unwrap()
                .format_version(),
            AUTH_FILE_VERSION_V1
        );

        let server =
            LoopbackServer::bind(ServerConfig::new(0, "root", "rootpw", "app").with_data_dir(&dir))
                .unwrap();
        drop(server);

        let after = AccountStore::open_existing(&auth_path).unwrap();
        assert_eq!(after.format_version(), AUTH_FILE_VERSION);
        assert!(
            after
                .check_privilege(
                    "reader",
                    "%",
                    Some("app"),
                    Some("orders"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .is_ok()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // --- Case C: Fresh V2 with distinct exact-case grants restarts with zero false positives ---
    {
        let dir = temp_dir("v2_auth_exact");
        {
            let mut s = Session::open(&dir).unwrap();
            s.execute_one("CREATE DATABASE app;").unwrap();
            s.execute_one("USE app;").unwrap();
            s.execute_one("CREATE TABLE Items (id INT PRIMARY KEY);")
                .unwrap();
            s.execute_one("CREATE TABLE items (id INT PRIMARY KEY);")
                .unwrap();
            s.flush().unwrap();
        }
        let auth_path = dir.join("rustsql.auth");
        {
            let store = AccountStore::open_or_init(&auth_path, "root", "rootpw").unwrap();
            assert_eq!(store.format_version(), AUTH_FILE_VERSION);
            store
                .create_user("u", Some("%"), "upw", false, None, None)
                .unwrap();
            store
                .grant(
                    "u",
                    Some("%"),
                    Some("app"),
                    Some("Items"),
                    Privilege::SELECT,
                    None,
                )
                .unwrap();
            store
                .grant(
                    "u",
                    Some("%"),
                    Some("app"),
                    Some("items"),
                    Privilege::INSERT,
                    None,
                )
                .unwrap();
        }

        let report = doctor_report_with_backup(&dir, None).unwrap();
        assert!(report.healthy);
        let server =
            LoopbackServer::bind(ServerConfig::new(0, "root", "rootpw", "app").with_data_dir(&dir))
                .unwrap();
        drop(server);

        let reloaded = AccountStore::open_existing(&auth_path).unwrap();
        assert!(
            reloaded
                .check_privilege(
                    "u",
                    "%",
                    Some("app"),
                    Some("Items"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .is_ok()
        );
        assert_eq!(
            reloaded
                .check_privilege(
                    "u",
                    "%",
                    Some("app"),
                    Some("Items"),
                    Privilege::INSERT,
                    "INSERT"
                )
                .unwrap_err()
                .errno,
            1142
        );
        assert!(
            reloaded
                .check_privilege(
                    "u",
                    "%",
                    Some("app"),
                    Some("items"),
                    Privilege::INSERT,
                    "INSERT"
                )
                .is_ok()
        );
        assert_eq!(
            reloaded
                .check_privilege(
                    "u",
                    "%",
                    Some("app"),
                    Some("items"),
                    Privilege::SELECT,
                    "SELECT"
                )
                .unwrap_err()
                .errno,
            1142
        );

        let _ = fs::remove_dir_all(&dir);
    }

    // --- Case D: Cross-DB case-variant tables (`app.Items` + `other.items`) do NOT false-conflict ---
    {
        let dir = temp_dir("v1_auth_cross_db_isolated");
        {
            let mut s = Session::open(&dir).unwrap();
            s.execute_one("CREATE DATABASE app;").unwrap();
            s.execute_one("CREATE DATABASE other;").unwrap();
            s.execute_one("CREATE TABLE app.Items (id INT PRIMARY KEY);")
                .unwrap();
            s.execute_one("CREATE TABLE other.items (id INT PRIMARY KEY);")
                .unwrap();
            s.flush().unwrap();
        }
        let auth_path = dir.join("rustsql.auth");
        {
            let store = AccountStore::open_or_init(&auth_path, "root", "rootpw").unwrap();
            store
                .create_user("scoped", Some("%"), "spw", false, None, None)
                .unwrap();
            store
                .grant(
                    "scoped",
                    Some("%"),
                    Some("app"),
                    Some("Items"),
                    Privilege::SELECT,
                    None,
                )
                .unwrap();
        }
        rewrite_auth_version_v1(&auth_path);
        let report = doctor_report_with_backup(&dir, None).unwrap();
        assert!(
            report.healthy,
            "cross-DB other.items must not conflict with app.Items grant, got {:?}",
            report.findings
        );
        let server =
            LoopbackServer::bind(ServerConfig::new(0, "root", "rootpw", "app").with_data_dir(&dir))
                .unwrap();
        drop(server);
        assert_eq!(
            AccountStore::open_existing(&auth_path)
                .unwrap()
                .format_version(),
            AUTH_FILE_VERSION
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn round4_auth_upgrade_refuses_locked_data_dir() {
    use rustsql::auth::{AUTH_FILE_VERSION, AUTH_FILE_VERSION_V1, Privilege};

    let dir = temp_dir("auth_upgrade_locked");
    {
        let mut s = Session::open(&dir).unwrap();
        s.execute_one("CREATE DATABASE app;").unwrap();
        s.execute_one("USE app;").unwrap();
        s.execute_one("CREATE TABLE Items (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE items (id INT PRIMARY KEY);")
            .unwrap();
        s.flush().unwrap();
    }
    let auth_path = dir.join("rustsql.auth");
    {
        let store = AccountStore::open_or_init(&auth_path, "root", "rootpw").unwrap();
        store
            .create_user("alice", Some("%"), "apw", false, None, None)
            .unwrap();
        store
            .grant(
                "alice",
                Some("%"),
                Some("app"),
                Some("Items"),
                Privilege::SELECT,
                None,
            )
            .unwrap();
    }
    // Rewrite header version to V1 so the file has a conflicting legacy grant.
    {
        let mut bytes = fs::read(&auth_path).unwrap();
        bytes[8..12].copy_from_slice(&AUTH_FILE_VERSION_V1.to_le_bytes());
        fs::write(&auth_path, &bytes).unwrap();
    }
    let v1_bytes = fs::read(&auth_path).unwrap();
    let bin = env!("CARGO_BIN_EXE_rustsql");

    // 1. While another RustSQL instance holds the exclusive directory lock (`rustsql.lock`),
    //    BOTH `auth-upgrade` and `auth-upgrade --clear-conflicting-grants` MUST fail without
    //    touching `rustsql.auth`!
    {
        let _live_lock = Session::open(&dir).unwrap();
        for extra_args in [&[][..], &["--clear-conflicting-grants"][..]] {
            let mut cmd = std::process::Command::new(bin);
            cmd.args(["auth-upgrade", "--data-dir"]).arg(&dir);
            cmd.args(extra_args);
            let out = cmd.output().unwrap();
            assert!(
                !out.status.success(),
                "auth-upgrade {:?} must fail while data dir is locked",
                extra_args
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("locked") && stderr.contains("running RustSQL server"),
                "expected lock/running-server message, got: {stderr}"
            );
            assert_eq!(
                fs::read(&auth_path).unwrap(),
                v1_bytes,
                "locked auth-upgrade must leave rustsql.auth byte-for-byte unchanged"
            );
        }
    }

    // 2. Once the lock holder exits, `auth-upgrade --clear-conflicting-grants` succeeds and upgrades to V2!
    let ok_out = std::process::Command::new(bin)
        .args(["auth-upgrade", "--data-dir"])
        .arg(&dir)
        .arg("--clear-conflicting-grants")
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "auth-upgrade failed after lock release: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(
        AccountStore::open_existing(&auth_path)
            .unwrap()
            .format_version(),
        AUTH_FILE_VERSION
    );

    // 3. Also verify a live `LoopbackServer` blocks `auth-upgrade` cleanly!
    {
        let _server =
            LoopbackServer::bind(ServerConfig::new(0, "root", "rootpw", "app").with_data_dir(&dir))
                .unwrap();
        let out = std::process::Command::new(bin)
            .args(["auth-upgrade", "--data-dir"])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("locked") && stderr.contains("running RustSQL server"),
            "expected lock error against live LoopbackServer, got: {stderr}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn round4_denied_fk_preserves_open_tx_for_rollback_and_hides_canonical_parent_name() {
    enum BackendKind {
        OwnedMem,
        OwnedPers,
        SharedMem,
        SharedPers,
    }
    for (idx, kind) in [
        BackendKind::OwnedMem,
        BackendKind::OwnedPers,
        BackendKind::SharedMem,
        BackendKind::SharedPers,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = matches!(kind, BackendKind::OwnedPers | BackendKind::SharedPers)
            .then(|| temp_dir(&format!("r4_fk_tx_oracle_{idx}")));
        let accounts = AccountStore::new_in_memory("root", "rootpw").unwrap();
        let root_cfg = SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("root".to_owned()),
            current_host: "127.0.0.1".to_owned(),
            ..SessionConfig::default()
        };
        let mut s = match kind {
            BackendKind::OwnedMem => Session::with_config(root_cfg),
            BackendKind::OwnedPers => {
                Session::open_with_config(root_cfg, dir.as_ref().unwrap()).unwrap()
            }
            BackendKind::SharedMem => Session::with_shared_catalog(root_cfg, SharedCatalog::new()),
            BackendKind::SharedPers => Session::with_shared_catalog(
                root_cfg,
                SharedCatalog::open(dir.as_ref().unwrap()).unwrap(),
            ),
        }
        .with_account_store(accounts.clone());

        s.execute_one("CREATE DATABASE secret_db;").unwrap();
        s.execute_one("CREATE TABLE secret_db.SecretParent (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE app.SecretParent (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE app.own_t (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE app.own_existing (id INT PRIMARY KEY, pid INT);")
            .unwrap();

        s.execute_one("CREATE USER 'appuser'@'%' IDENTIFIED BY 'upw';")
            .unwrap();
        s.execute_one("GRANT CREATE, ALTER, SELECT, INSERT ON app.* TO 'appuser'@'%';")
            .unwrap();

        // Separate user with NO REFERENCES on app.SecretParent (only on lowercase `app.secretparent`).
        s.execute_one("CREATE USER 'probe'@'%' IDENTIFIED BY 'ppw';")
            .unwrap();
        s.execute_one("GRANT CREATE, ALTER ON app.* TO 'probe'@'%';")
            .unwrap();
        s.execute_one("GRANT SELECT, REFERENCES, CREATE ON app.secretparent TO 'probe'@'%';")
            .unwrap();

        // 1. BUG_0001: Denied FK in CREATE TABLE and ALTER TABLE must NOT implicitly commit an open tx!
        s.config_mut().current_user = Some("appuser".to_owned());
        s.config_mut().current_host = "%".to_owned();
        s.execute_one("BEGIN;").unwrap();
        s.execute_one("INSERT INTO app.own_t VALUES (1);").unwrap();
        for denied_sql in [
            "CREATE TABLE app.own_c (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES secret_db.secretparent(id));",
            "CREATE TABLE app.own_c2 (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES secret_db.secretparent(id));",
            "ALTER TABLE app.own_existing ADD FOREIGN KEY (pid) REFERENCES secret_db.secretparent(id);",
            "ALTER TABLE app.own_existing ADD COLUMN pid2 INT, ADD FOREIGN KEY (pid2) REFERENCES secret_db.secretparent(id);",
            "ALTER TABLE app.own_existing MODIFY COLUMN pid INT, ADD FOREIGN KEY (pid) REFERENCES secret_db.secretparent(id);",
            "ALTER TABLE app.own_existing CHANGE COLUMN pid pid_n INT, ADD FOREIGN KEY (pid_n) REFERENCES secret_db.secretparent(id);",
        ] {
            let err = s.execute_one(denied_sql).unwrap_err();
            assert_eq!(err.errno, 1142, "expected 1142 for `{denied_sql}`");
            assert!(
                err.message.contains("secretparent") && !err.message.contains("SecretParent"),
                "FK denial leaked hidden casing in message `{}` for `{denied_sql}`",
                err.message
            );
            assert!(
                s.in_transaction(),
                "active tx was unexpectedly committed by denied `{denied_sql}`"
            );
        }
        s.execute_one("ROLLBACK;").unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT id FROM app.own_t;"),
            Vec::<Vec<Value>>::new(),
            "earlier write must be undone by ROLLBACK after denied FK DDL"
        );

        // 2. SEC_0001: Denied case-variant FK echoes ONLY the submitted spelling (`secretparent`),
        //    matching a nonexistent parent's error template identically (no hidden-name oracle)!
        s.config_mut().current_user = Some("probe".to_owned());
        s.config_mut().current_host = "%".to_owned();
        for (hidden_sql, missing_sql) in [
            (
                "CREATE TABLE app.p1 (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.secretparent(id));",
                "CREATE TABLE app.p1 (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.missingparent(id));",
            ),
            (
                "ALTER TABLE app.own_existing ADD FOREIGN KEY (pid) REFERENCES app.secretparent(id);",
                "ALTER TABLE app.own_existing ADD FOREIGN KEY (pid) REFERENCES app.missingparent(id);",
            ),
        ] {
            let err_hidden = s.execute_one(hidden_sql).unwrap_err();
            let err_missing = s.execute_one(missing_sql).unwrap_err();
            assert_eq!(err_hidden.errno, 1142);
            assert_eq!(err_missing.errno, 1142);
            assert!(
                err_hidden.message.contains("secretparent"),
                "expected submitted spelling in `{}`",
                err_hidden.message
            );
            assert!(
                !err_hidden.message.contains("SecretParent"),
                "hidden canonical table name leaked in `{}`",
                err_hidden.message
            );
            assert_eq!(
                err_hidden.message.replace("secretparent", "<T>"),
                err_missing.message.replace("missingparent", "<T>"),
                "hidden vs missing FK denial messages must be indistinguishable"
            );
        }

        if let Some(d) = dir {
            s.flush().unwrap();
            drop(s);
            Catalog::open(&d).unwrap().verify_integrity().unwrap();
            let _ = fs::remove_dir_all(&d);
        }
    }
}

#[test]
fn round5_create_table_if_not_exists_skips_unused_fk_parent_privilege_check() {
    enum BackendKind {
        OwnedMem,
        OwnedPers,
        SharedMem,
        SharedPers,
    }
    for (idx, kind) in [
        BackendKind::OwnedMem,
        BackendKind::OwnedPers,
        BackendKind::SharedMem,
        BackendKind::SharedPers,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = matches!(kind, BackendKind::OwnedPers | BackendKind::SharedPers)
            .then(|| temp_dir(&format!("r5_if_not_exists_fk_{idx}")));
        let accounts = AccountStore::new_in_memory("root", "rootpw").unwrap();
        let root_cfg = SessionConfig {
            database: Some("app".to_owned()),
            current_user: Some("root".to_owned()),
            current_host: "127.0.0.1".to_owned(),
            ..SessionConfig::default()
        };
        let mut s = match kind {
            BackendKind::OwnedMem => Session::with_config(root_cfg),
            BackendKind::OwnedPers => {
                Session::open_with_config(root_cfg, dir.as_ref().unwrap()).unwrap()
            }
            BackendKind::SharedMem => Session::with_shared_catalog(root_cfg, SharedCatalog::new()),
            BackendKind::SharedPers => Session::with_shared_catalog(
                root_cfg,
                SharedCatalog::open(dir.as_ref().unwrap()).unwrap(),
            ),
        }
        .with_account_store(accounts.clone());

        s.execute_one("CREATE TABLE app.SecretParent (id INT PRIMARY KEY);")
            .unwrap();
        s.execute_one("CREATE TABLE app.existing_child (id INT PRIMARY KEY, pid INT);")
            .unwrap();
        s.execute_one("INSERT INTO app.existing_child VALUES (10, 1);")
            .unwrap();
        s.execute_one("CREATE VIEW app.existing_view AS SELECT 77 AS id;")
            .unwrap();
        s.execute_one("CREATE TABLE app.tx_probe (id INT PRIMARY KEY);")
            .unwrap();

        // Migration user has CREATE on app.* (plus SELECT/INSERT on app.tx_probe for tx check),
        // and NO SELECT on app.SecretParent.
        s.execute_one("CREATE USER 'mig'@'%' IDENTIFIED BY 'mpw';")
            .unwrap();
        s.execute_one("GRANT CREATE ON app.* TO 'mig'@'%';")
            .unwrap();
        s.execute_one("GRANT SELECT, INSERT ON app.tx_probe TO 'mig'@'%';")
            .unwrap();

        s.config_mut().current_user = Some("mig".to_owned());
        s.config_mut().current_host = "%".to_owned();

        // 1. Idempotent `CREATE TABLE IF NOT EXISTS` on an existing table and an existing view
        //    succeeds as a no-op even without SELECT on app.SecretParent!
        s.execute_one(
            "CREATE TABLE IF NOT EXISTS app.existing_child (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.SecretParent(id));",
        )
        .unwrap();
        s.execute_one(
            "CREATE TABLE IF NOT EXISTS app.existing_view (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.SecretParent(id));",
        )
        .unwrap();

        // 2. `CREATE TABLE IF NOT EXISTS` for a non-existent table STILL fails 1142 and preserves
        //    an active transaction for ROLLBACK!
        s.execute_one("BEGIN;").unwrap();
        s.execute_one("INSERT INTO app.tx_probe VALUES (1);")
            .unwrap();
        assert_eq!(
            s.execute_one(
                "CREATE TABLE IF NOT EXISTS app.brand_new_child (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.SecretParent(id));"
            )
            .unwrap_err()
            .errno,
            1142
        );
        assert!(s.in_transaction());
        // Without IF NOT EXISTS on an existing table, FK privilege check STILL fails 1142!
        assert_eq!(
            s.execute_one(
                "CREATE TABLE app.existing_child (id INT PRIMARY KEY, pid INT, FOREIGN KEY (pid) REFERENCES app.SecretParent(id));"
            )
            .unwrap_err()
            .errno,
            1142
        );
        assert!(s.in_transaction());
        s.execute_one("ROLLBACK;").unwrap();
        assert_eq!(
            select_rows(&mut s, "SELECT id FROM app.tx_probe;"),
            Vec::<Vec<Value>>::new()
        );

        // 3. Existing table data and existing view remain untouched.
        s.config_mut().current_user = Some("root".to_owned());
        s.config_mut().current_host = "127.0.0.1".to_owned();
        assert_eq!(
            select_rows(&mut s, "SELECT id, pid FROM app.existing_child;"),
            vec![vec![Value::Int(10), Value::Int(1)]]
        );
        assert_eq!(
            select_rows(&mut s, "SELECT id FROM app.existing_view;"),
            vec![vec![Value::BigInt(77)]]
        );

        if let Some(d) = dir {
            s.flush().unwrap();
            drop(s);
            Catalog::open(&d).unwrap().verify_integrity().unwrap();
            let _ = fs::remove_dir_all(&d);
        }
    }
}
