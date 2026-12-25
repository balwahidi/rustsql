#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rustsql::binary_proto::{
    COM_STMT_CLOSE, COM_STMT_EXECUTE, COM_STMT_PREPARE, MYSQL_TYPE_STRING,
};
use rustsql::protocol::{
    AUTH_PLUGIN_CACHING_SHA2_PASSWORD, CHARSET_BINARY, CLIENT_CONNECT_WITH_DB,
    CLIENT_DEPRECATE_EOF, CLIENT_FOUND_ROWS, CLIENT_LONG_FLAG, CLIENT_LONG_PASSWORD,
    CLIENT_PLUGIN_AUTH, CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA, CLIENT_PROTOCOL_41,
    CLIENT_SECURE_CONNECTION, CLIENT_TRANSACTIONS, COM_QUERY, COM_QUIT, FIELD_FLAG_AUTO_INCREMENT,
    FIELD_FLAG_BINARY, FIELD_FLAG_ENUM, FIELD_FLAG_NOT_NULL, FIELD_FLAG_NUM, FIELD_FLAG_PRI_KEY,
    FIELD_FLAG_SET, FIELD_FLAG_UNSIGNED, FIELD_FLAG_ZEROFILL, compute_caching_sha2_scramble,
    read_lenenc_int, read_packet, write_lenenc_int, write_packet,
};
use rustsql::storage::format::{
    PAGE_HEADER_SIZE, PAGE_SIZE, PageHeader, Superblock, stamp_page_checksum,
};
use rustsql::storage::wal::{WAL_HEADER_SIZE, WAL_VERSION};
use rustsql::{
    ALL_COLLATIONS, Catalog, Coercibility, Collation, ColumnType, DecimalVal, DerivedCollation,
    LoopbackServer, MYSQL_TYPE_BIT, MYSQL_TYPE_ENUM, MYSQL_TYPE_FLOAT, MYSQL_TYPE_INT24,
    MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_SET, MYSQL_TYPE_SHORT, MYSQL_TYPE_TIME,
    MYSQL_TYPE_TINY, MYSQL_TYPE_VAR_STRING, MYSQL_TYPE_YEAR, QueryOutput, ServerConfig, Session,
    SessionConfig, SharedCatalog, Value, backup_data_dir, compute_table_digests,
    export_logical_sql, import_logical_sql, resolve_binary_collation, restore_backup,
    verify_foreign_keys,
};

const DB_FILE_NAME: &str = "rustsql.db";

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rustsql_block_c_{tag}_{}_{seq}",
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

#[test]
fn layout_invariants_preserved() {
    assert_eq!(std::mem::size_of::<Value>(), 32);
    assert_eq!(std::mem::align_of::<Value>(), 8);
    assert_eq!(WAL_HEADER_SIZE, 32);
    assert_eq!(WAL_VERSION, 1);
}

#[test]
fn collation_sort_key_matches_cmp_str_and_semantics() {
    let samples = [
        "",
        " ",
        "  ",
        "\0",
        "a",
        "A",
        "a ",
        "a  ",
        "a\t",
        "a\0",
        "a\0b",
        "ab",
        "AB",
        "b",
        "B",
        "café",
        "cafe",
        "cafe\u{0301}",
        "CAFÉ",
        "CAFE",
        "Straße",
        "strasse",
        "strase",
        "STRASSE",
        "æon",
        "aeon",
        "œuf",
        "oeuf",
        "ёлка",
        "ЁЛКА",
        "елка",
        "ЕЛКА",
        "Αθήνα",
        "αθηνα",
        "αθήνα",
        "é",
        "e\u{0301}",
        "E\u{0301}",
        "É",
        "ñ",
        "n",
        "ü",
        "u",
        "Ω",
        "ω",
        "😀",
    ];

    assert_eq!(ALL_COLLATIONS.len(), 7);
    for coll in ALL_COLLATIONS {
        assert_eq!(Collation::from_wire_id(coll.wire_id()), Some(coll));
        assert_eq!(Collation::from_name(coll.name()), Some(coll));
        for a in &samples {
            let ka = coll.sort_key(a);
            assert_eq!(
                coll.cmp_str(a, a),
                std::cmp::Ordering::Equal,
                "reflexivity failed for {coll:?} on {a:?}"
            );
            for b in &samples {
                let kb = coll.sort_key(b);
                let cmp = coll.cmp_str(a, b);
                assert_eq!(
                    cmp,
                    ka.as_ref().cmp(kb.as_ref()),
                    "sort_key/cmp mismatch for {coll:?}: a={a:?}, b={b:?}, ka={ka:?}, kb={kb:?}"
                );
                assert_eq!(
                    cmp,
                    coll.cmp_str(b, a).reverse(),
                    "antisymmetry failed for {coll:?}: a={a:?}, b={b:?}"
                );
                assert_eq!(coll.eq_str(a, b), cmp == std::cmp::Ordering::Equal);
            }
        }
    }

    // Specific collation behaviors.
    assert!(Collation::Utf8mb40900AiCi.eq_str("é", "e\u{0301}"));
    assert!(Collation::Utf8mb40900AiCi.eq_str("café", "CAFE"));
    assert!(Collation::Utf8mb40900AiCi.eq_str("Straße", "STRASSE"));
    assert!(Collation::Utf8mb40900AiCi.eq_str("æ", "AE"));
    assert!(Collation::Utf8mb40900AiCi.eq_str("œ", "OE"));
    assert!(Collation::Utf8mb40900AiCi.eq_str("ёлка", "ЕЛКА"));
    assert!(Collation::Utf8mb40900AiCi.eq_str("Αθήνα", "αθηνα"));
    assert!(!Collation::Utf8mb40900AiCi.eq_str("a", "a ")); // NO PAD

    assert!(Collation::Utf8mb4UnicodeCi.eq_str("Straße", "strasse"));
    assert!(Collation::Utf8mb4UnicodeCi.eq_str("a", "a  ")); // PAD SPACE

    assert!(Collation::Utf8mb4GeneralCi.eq_str("Straße", "strase"));
    assert!(!Collation::Utf8mb4GeneralCi.eq_str("Straße", "strasse"));
    assert!(Collation::Utf8mb4GeneralCi.eq_str("a", "a   ")); // PAD SPACE

    assert!(!Collation::Utf8mb40900AsCs.eq_str("a", "A"));
    assert!(!Collation::Utf8mb40900AsCs.eq_str("a", "á"));
    assert_eq!(
        Collation::Utf8mb40900AsCs.cmp_str("a", "A"),
        std::cmp::Ordering::Less
    );
    assert_eq!(
        Collation::Utf8mb40900AsCs.cmp_str("A", "b"),
        std::cmp::Ordering::Less
    );
    assert_eq!(
        Collation::Utf8mb40900AsCs.cmp_str("á", "b"),
        std::cmp::Ordering::Less
    );

    assert!(!Collation::Utf8mb4Bin.eq_str("a", "A"));
    assert!(!Collation::Utf8mb4Bin.eq_str("a", "a ")); // NO PAD (V1-V7 compat)
    assert!(!Collation::Utf8mb40900Bin.eq_str("a", "A"));
    assert!(!Collation::Binary.eq_str("a", "A"));

    // LIKE & LOCATE.
    assert!(Collation::Utf8mb40900AiCi.like_match("Café au Lait", "CAFE%LAIT", None));
    assert!(!Collation::Utf8mb40900AiCi.like_match("Straße", "STRASSE", None));
    assert!(!Collation::Utf8mb4Bin.like_match("Café", "cafe", None));
    assert_eq!(
        Collation::Utf8mb40900AiCi.locate_char_pos("héllo wörld", "WÖR", 1),
        7
    );
    assert_eq!(
        Collation::Utf8mb40900AiCi.locate_char_pos("héllo wörld", "WOR", 1),
        0,
        "MySQL compares pieces with as many bytes as the needle"
    );

    // Coercibility resolution.
    let exp_ai = DerivedCollation::new(Collation::Utf8mb40900AiCi, Coercibility::Explicit);
    let exp_bin = DerivedCollation::new(Collation::Utf8mb4Bin, Coercibility::Explicit);
    let err = resolve_binary_collation(exp_ai, exp_bin, None).unwrap_err();
    assert_eq!(err.errno, 1267);
    assert_eq!(err.sqlstate, "HY000");

    let imp_ai = DerivedCollation::new(Collation::Utf8mb40900AiCi, Coercibility::Implicit);
    let imp_bin_raw = DerivedCollation::new(Collation::Binary, Coercibility::Implicit);
    assert_eq!(
        resolve_binary_collation(imp_ai, imp_bin_raw, None)
            .unwrap()
            .collation,
        Collation::Binary
    );
}

fn run_collation_sql_suite(session: &mut Session) {
    // Database -> table -> column inheritance & introspection.
    exec_ok(
        session,
        "CREATE DATABASE ci_db DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
    );
    exec_ok(session, "USE ci_db");
    assert_eq!(
        query_scalar(session, "SELECT @@collation_database"),
        Value::Text("utf8mb4_0900_ai_ci".into())
    );
    assert_eq!(
        query_scalar(session, "SELECT @@character_set_database"),
        Value::Text("utf8mb4".into())
    );
    let show_db = query_rows(session, "SHOW CREATE DATABASE ci_db");
    let ddl_db = show_db[0][1].as_str().unwrap().to_owned();
    assert!(
        ddl_db.contains("utf8mb4_0900_ai_ci"),
        "unexpected: {ddl_db}"
    );

    let sch = query_rows(
        session,
        "SELECT DEFAULT_COLLATION_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = 'ci_db'",
    );
    assert_eq!(sch, vec![vec![Value::Text("utf8mb4_0900_ai_ci".into())]]);

    // Every collation and character set that the server accepts, as MySQL 8.4 lists its own.
    assert_eq!(query_rows(session, "SHOW COLLATION").len(), 16);
    assert_eq!(query_rows(session, "SHOW CHARACTER SET").len(), 5);
    assert_eq!(
        query_scalar(
            session,
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLLATIONS"
        ),
        Value::BigInt(16)
    );
    assert_eq!(
        query_scalar(
            session,
            "SELECT COUNT(*) FROM INFORMATION_SCHEMA.CHARACTER_SETS"
        ),
        Value::BigInt(5)
    );

    // Non-binary text PK preserves original casing via RowId layout!
    exec_ok(
        session,
        "CREATE TABLE users (
            code VARCHAR(32) PRIMARY KEY,
            email VARCHAR(64) NOT NULL,
            note VARCHAR(64) COLLATE utf8mb4_bin,
            UNIQUE KEY uq_email (email)
        )",
    );
    let show_tbl = query_rows(session, "SHOW CREATE TABLE users");
    let ddl_tbl = show_tbl[0][1].as_str().unwrap().to_owned();
    assert!(
        ddl_tbl.contains("utf8mb4_0900_ai_ci"),
        "expected table collation in {ddl_tbl}"
    );
    assert!(
        ddl_tbl.contains("utf8mb4_bin"),
        "expected column override in {ddl_tbl}"
    );

    exec_ok(
        session,
        "INSERT INTO users VALUES ('Café', 'Alice@Example.com', 'CaseSensitive')",
    );
    exec_ok(
        session,
        "INSERT INTO users VALUES ('Straße', 'bob@example.com', 'caseSensitive')",
    );
    // Duplicate PK & UNIQUE under CI+AI.
    assert_err_code(
        session,
        "INSERT INTO users VALUES ('CAFE', 'new@example.com', 'x')",
        1062,
    );
    assert_err_code(
        session,
        "INSERT INTO users VALUES ('Other', 'alice@example.com', 'x')",
        1062,
    );
    // Original casing preserved on point lookup & covering-scan bypass!
    assert_eq!(
        query_rows(session, "SELECT code, email FROM users WHERE code = 'cafe'"),
        vec![vec![
            Value::Text("Café".into()),
            Value::Text("Alice@Example.com".into()),
        ]]
    );
    assert_eq!(
        query_rows(
            session,
            "SELECT email FROM users WHERE email = 'ALICE@EXAMPLE.COM'"
        ),
        vec![vec![Value::Text("Alice@Example.com".into())]]
    );
    // Explicit COLLATE overrides index pushdown & already_ordered!
    assert_eq!(
        query_rows(
            session,
            "SELECT code FROM users WHERE code COLLATE utf8mb4_bin = 'cafe'"
        ),
        Vec::<Vec<Value>>::new()
    );
    assert_eq!(
        query_rows(
            session,
            "SELECT code FROM users WHERE code = 'café' AND code = 'CAFE'"
        ),
        vec![vec![Value::Text("Café".into())]]
    );
    assert_eq!(
        query_rows(
            session,
            "SELECT code FROM users WHERE note = 'casesensitive'"
        ),
        Vec::<Vec<Value>>::new()
    );
    // `_bin` wins over `_ci`, as in MySQL 8.4.
    assert_eq!(
        query_rows(session, "SELECT code = note FROM users"),
        vec![vec![Value::BigInt(0)], vec![Value::BigInt(0)]]
    );
    // Two explicit collations are an illegal mix -> 1267.
    assert_err_code(
        session,
        "SELECT 'a' COLLATE utf8mb4_bin = 'A' COLLATE utf8mb4_0900_ai_ci",
        1267,
    );
    // BINARY overrides implicit column collation.
    assert_eq!(
        query_scalar(session, "SELECT BINARY 'a' = 'A'"),
        Value::BigInt(0)
    );
    assert_eq!(
        query_rows(session, "SELECT code FROM users WHERE BINARY code = 'cafe'"),
        Vec::<Vec<Value>>::new()
    );

    // ORDER BY, ORDER BY ... LIMIT (Top-K), GROUP BY, DISTINCT, UNION, HashJoin.
    exec_ok(
        session,
        "CREATE TABLE words (id INT PRIMARY KEY, w VARCHAR(32) NOT NULL)",
    );
    exec_ok(
        session,
        "INSERT INTO words VALUES (1, 'café'), (2, 'Cafe'), (3, 'apple'), (4, 'Banana'), (5, 'Straße'), (6, 'STRASSE')",
    );
    let grp = query_rows(
        session,
        "SELECT COUNT(*), MIN(w) FROM words GROUP BY w ORDER BY MIN(w)",
    );
    assert_eq!(grp.len(), 4);
    assert_eq!(grp[0], vec![Value::BigInt(1), Value::Text("apple".into())]);
    assert_eq!(grp[1], vec![Value::BigInt(1), Value::Text("Banana".into())]);
    assert_eq!(grp[2][0], Value::BigInt(2));
    assert!(Collation::Utf8mb40900AiCi.eq_str(grp[2][1].as_str().unwrap(), "café"));
    assert_eq!(grp[3][0], Value::BigInt(2));
    assert!(Collation::Utf8mb40900AiCi.eq_str(grp[3][1].as_str().unwrap(), "Straße"));
    assert_eq!(
        query_rows(session, "SELECT w FROM words ORDER BY w ASC LIMIT 2"),
        vec![
            vec![Value::Text("apple".into())],
            vec![Value::Text("Banana".into())],
        ]
    );
    assert_eq!(
        query_rows(session, "SELECT w FROM words UNION SELECT 'APPLE'"),
        vec![
            vec![Value::Text("café".into())],
            vec![Value::Text("apple".into())],
            vec![Value::Text("Banana".into())],
            vec![Value::Text("Straße".into())],
        ]
    );

    // HashJoin on CI+AI columns.
    exec_ok(
        session,
        "CREATE TABLE lhs (id INT PRIMARY KEY, k VARCHAR(32) NOT NULL)",
    );
    exec_ok(
        session,
        "CREATE TABLE rhs (id INT PRIMARY KEY, k VARCHAR(32) NOT NULL)",
    );
    exec_ok(session, "INSERT INTO lhs VALUES (1, 'Café'), (2, 'Straße')");
    exec_ok(
        session,
        "INSERT INTO rhs VALUES (10, 'CAFE'), (20, 'strasse')",
    );
    let exp = query_rows(
        session,
        "EXPLAIN SELECT l.id, r.id FROM lhs l JOIN rhs r ON l.k = r.k",
    );
    let has_hash = exp.iter().any(|row| {
        row.iter()
            .any(|v| v.as_str().is_some_and(|s| s.contains("hash join")))
    });
    assert!(has_hash, "expected hash join in EXPLAIN: {exp:?}");
    assert_eq!(
        query_rows(
            session,
            "SELECT l.id, r.id FROM lhs l JOIN rhs r ON l.k = r.k ORDER BY l.id"
        ),
        vec![
            vec![Value::Int(1), Value::Int(10)],
            vec![Value::Int(2), Value::Int(20)],
        ]
    );

    // String functions & <=>.
    assert_eq!(
        query_scalar(
            session,
            "SELECT 'Café' COLLATE utf8mb4_0900_ai_ci LIKE 'cafe%'"
        ),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(
            session,
            "SELECT LOCATE('WÖR', 'héllo wörld' COLLATE utf8mb4_0900_ai_ci)"
        ),
        Value::BigInt(7)
    );
    assert_eq!(
        query_scalar(
            session,
            "SELECT LOCATE('WOR', 'héllo wörld' COLLATE utf8mb4_0900_ai_ci)"
        ),
        Value::BigInt(0)
    );
    assert_eq!(
        query_scalar(
            session,
            "SELECT STRCMP('café' COLLATE utf8mb4_0900_ai_ci, 'CAFE')"
        ),
        Value::BigInt(0)
    );
    assert_eq!(
        query_scalar(
            session,
            "SELECT FIND_IN_SET('CAFÉ' COLLATE utf8mb4_0900_ai_ci, 'one,cafe,two')"
        ),
        Value::BigInt(2)
    );
    assert_eq!(
        query_scalar(
            session,
            "SELECT FIELD('STRASSE' COLLATE utf8mb4_0900_ai_ci, 'a', 'Straße', 'b')"
        ),
        Value::BigInt(2)
    );
    assert_eq!(
        query_scalar(session, "SELECT SUBSTRING_INDEX('a.b.c.d', '.', 2)"),
        Value::Text("a.b".into())
    );
    assert_eq!(
        query_scalar(session, "SELECT SUBSTRING_INDEX('a.b.c.d', '.', -2)"),
        Value::Text("c.d".into())
    );
    assert_eq!(
        query_scalar(session, "SELECT NULL <=> NULL"),
        Value::BigInt(1)
    );
    assert_eq!(query_scalar(session, "SELECT NULL <=> 1"), Value::BigInt(0));
    assert_eq!(query_scalar(session, "SELECT 1 <=> 1"), Value::BigInt(1));

    // Foreign key matching & ON UPDATE / ON DELETE CASCADE under CI+AI.
    exec_ok(session, "CREATE TABLE parents (k VARCHAR(32) PRIMARY KEY)");
    exec_ok(
        session,
        "CREATE TABLE children (id INT PRIMARY KEY, pk VARCHAR(32), FOREIGN KEY (pk) REFERENCES parents(k) ON DELETE CASCADE ON UPDATE CASCADE)",
    );
    exec_ok(session, "INSERT INTO parents VALUES ('Alice')");
    exec_ok(session, "INSERT INTO children VALUES (1, 'alice')");
    exec_ok(
        session,
        "UPDATE parents SET k = 'ALICE_2' WHERE k = 'aLiCe'",
    );
    assert_eq!(
        query_rows(session, "SELECT pk FROM children WHERE id = 1"),
        vec![vec![Value::Text("ALICE_2".into())]]
    );
    exec_ok(session, "DELETE FROM parents WHERE k = 'alice_2'");
    assert_eq!(
        query_rows(session, "SELECT * FROM children"),
        Vec::<Vec<Value>>::new()
    );

    // ALTER TABLE CONVERT TO CHARACTER SET duplicate-key rollback!
    exec_ok(
        session,
        "CREATE TABLE conv_t (id INT PRIMARY KEY, v VARCHAR(32) COLLATE utf8mb4_bin, UNIQUE KEY uq_v (v))",
    );
    exec_ok(session, "INSERT INTO conv_t VALUES (1, 'a'), (2, 'A')");
    assert_err_code(
        session,
        "ALTER TABLE conv_t CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
        1062,
    );
    // Original data & collation intact after failed rewrite.
    assert_eq!(
        query_scalar(
            session,
            "SELECT COLLATION_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA='ci_db' AND TABLE_NAME='conv_t' AND COLUMN_NAME='v'"
        ),
        Value::Text("utf8mb4_bin".into())
    );
    exec_ok(session, "DELETE FROM conv_t WHERE id = 2");
    exec_ok(
        session,
        "ALTER TABLE conv_t CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
    );
    assert_eq!(
        query_rows(session, "SELECT id FROM conv_t WHERE v = 'A'"),
        vec![vec![Value::Int(1)]]
    );

    // Explicit SET NAMES & collation mismatch in FK -> 3780.
    exec_ok(session, "SET NAMES utf8mb4 COLLATE utf8mb4_general_ci");
    assert_eq!(
        query_scalar(session, "SELECT @@collation_connection"),
        Value::Text("utf8mb4_general_ci".into())
    );
    exec_ok(session, "SET NAMES utf8mb4 COLLATE utf8mb4_bin");
    exec_ok(
        session,
        "CREATE TABLE fk_p (k VARCHAR(16) PRIMARY KEY COLLATE utf8mb4_bin)",
    );
    assert_err_code(
        session,
        "CREATE TABLE fk_c (id INT PRIMARY KEY, k VARCHAR(16) COLLATE utf8mb4_0900_ai_ci, FOREIGN KEY (k) REFERENCES fk_p(k))",
        3780,
    );
}

#[test]
fn collations_end_to_end_in_memory_and_persistent_backup_dump() {
    // 1. In-memory
    let mut mem = Session::new();
    run_collation_sql_suite(&mut mem);

    // 2. Persistent + reopen + verify_foreign_keys + backup/restore + logical dump/import
    let dir = TempDirGuard::new("collations_persist");
    let bak = TempDirGuard::new("collations_bak");
    let res = TempDirGuard::new("collations_res");
    let dump_sql;
    let orig_digests;
    {
        let mut s = Session::open(dir.path()).unwrap();
        run_collation_sql_suite(&mut s);
        s.flush().unwrap();
    }
    {
        let mut s = Session::open(dir.path()).unwrap();
        assert_eq!(
            query_rows(&mut s, "SELECT code FROM ci_db.users WHERE code = 'cafe'"),
            vec![vec![Value::Text("Café".into())]]
        );
        let fks = s.with_catalog_mut(verify_foreign_keys).unwrap();
        assert!(fks.is_empty(), "FK violations: {fks:?}");
        orig_digests = s.with_catalog_mut(compute_table_digests).unwrap();
        dump_sql = s.with_catalog_mut(export_logical_sql).unwrap();
    }
    // Backup + restore preserves collations and digests.
    backup_data_dir(dir.path(), bak.path()).unwrap();
    restore_backup(bak.path(), res.path()).unwrap();
    {
        let mut restored = Session::open(res.path()).unwrap();
        let d2 = restored.with_catalog_mut(compute_table_digests).unwrap();
        assert_eq!(orig_digests, d2);
    }
    // Logical dump + import round-trip.
    let mut imported = Session::new();
    import_logical_sql(&mut imported, &dump_sql).unwrap();
    assert_eq!(
        query_rows(
            &mut imported,
            "SELECT code FROM ci_db.users WHERE code = 'CAFE'"
        ),
        vec![vec![Value::Text("Café".into())]]
    );
}

#[test]
fn remaining_mysql84_types_end_to_end() {
    let dir = TempDirGuard::new("mysql_types");
    let dump_sql;
    {
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(
            &mut s,
            "CREATE TABLE all_types (
                id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                tu TINYINT UNSIGNED,
                si SMALLINT,
                su SMALLINT UNSIGNED,
                mi MEDIUMINT,
                mu MEDIUMINT UNSIGNED,
                iu INT UNSIGNED,
                zf INT(6) ZEROFILL,
                fl FLOAT,
                fl24 FLOAT(24),
                fl53 FLOAT(53),
                ch CHAR(6),
                tm TIME(3),
                yr YEAR,
                bt BIT(12),
                en ENUM('low', 'med', 'high'),
                st SET('r', 'w', 'x')
            )",
        );

        exec_ok(
            &mut s,
            "INSERT INTO all_types (tu, si, su, mi, mu, iu, zf, fl, fl24, fl53, ch, tm, yr, bt, en, st)
             VALUES (255, -32768, 65535, -8388608, 16777215, 4294967295, 42, -0.0, 1.5, 1.123456789012345, 'hi   ', '-838:59:59.000', 69, b'101010101010', 'med', 'x,r,r')",
        );
        exec_ok(
            &mut s,
            "INSERT INTO all_types (id, tu, si, su, mi, mu, iu, zf, fl, fl24, fl53, ch, tm, yr, bt, en, st)
             VALUES (18446744073709551615, 0, 32767, 0, 8388607, 0, 0, 7, 3.25, 2.5, 3.5, 'abcdef', '12:34:56.789', 70, 0b101, 1, 'w')",
        );
        exec_ok(&mut s, "INSERT INTO all_types (id, yr) VALUES (2, 0)");

        let rows = query_rows(
            &mut s,
            "SELECT id, tu, si, su, mi, mu, iu, zf, fl, ch, tm, yr, bt, en, st FROM all_types ORDER BY id",
        );
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0][0], Value::UInt(1));
        assert_eq!(rows[0][1], Value::UInt(255));
        assert_eq!(rows[0][2], Value::SmallInt(-32768));
        assert_eq!(rows[0][3], Value::UInt(65535));
        assert_eq!(rows[0][4], Value::Int(-8_388_608));
        assert_eq!(rows[0][5], Value::UInt(16_777_215));
        assert_eq!(rows[0][6], Value::UInt(4_294_967_295));
        assert_eq!(rows[0][7], Value::UInt(42));
        assert_eq!(rows[0][8], Value::Float32(0.0));
        assert!(!matches!(rows[0][8], Value::Float32(f) if f.is_sign_negative()));
        assert_eq!(rows[0][9], Value::Text("hi".into()));
        assert_eq!(
            rows[0][10],
            Value::Time(-((838 * 3600 + 59 * 60 + 59) * 1_000_000))
        );
        assert_eq!(rows[0][11], Value::Year(2069));
        assert_eq!(
            rows[0][12],
            Value::Bit {
                value: 0b101010101010,
                width: 12
            }
        );
        assert_eq!(
            rows[0][13],
            Value::Enum {
                idx: 2,
                label: "med".into()
            }
        );
        assert_eq!(
            rows[0][14],
            Value::Set {
                bits: 0b101,
                label: "r,x".into()
            }
        );

        // u64::MAX row.
        assert_eq!(rows[2][0], Value::UInt(u64::MAX));
        assert_eq!(rows[2][11], Value::Year(1970));
        // YEAR 0 -> 0000.
        assert_eq!(rows[1][11], Value::Year(0));

        // Arithmetic on FLOAT32 & BIGINT UNSIGNED.
        assert_eq!(
            query_scalar(&mut s, "SELECT fl + 1.0 FROM all_types WHERE id = 1"),
            Value::Float(1.0)
        );
        assert_eq!(
            query_scalar(
                &mut s,
                "SELECT id - 1 FROM all_types WHERE id = 18446744073709551615"
            ),
            Value::UInt(18446744073709551614)
        );

        // ENUM/SET sort by numeric index / bitmask, NOT alphabetically!
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT en FROM all_types WHERE en IS NOT NULL ORDER BY en"
            ),
            vec![
                vec![Value::Enum {
                    idx: 1,
                    label: "low".into()
                }],
                vec![Value::Enum {
                    idx: 2,
                    label: "med".into()
                }],
            ]
        );
        assert_eq!(
            query_rows(
                &mut s,
                "SELECT st FROM all_types WHERE st IS NOT NULL ORDER BY st"
            ),
            vec![
                vec![Value::Set {
                    bits: 0b010,
                    label: "w".into()
                }],
                vec![Value::Set {
                    bits: 0b101,
                    label: "r,x".into()
                }],
            ]
        );

        // TIME functions.
        assert_eq!(
            query_scalar(&mut s, "SELECT HOUR('12:34:56.789000')"),
            Value::BigInt(12)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT MINUTE('12:34:56.789000')"),
            Value::BigInt(34)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT SECOND('12:34:56.789000')"),
            Value::BigInt(56)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT MICROSECOND('12:34:56.789000')"),
            Value::BigInt(789000)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT TIME_TO_SEC('01:02:03')"),
            Value::BigInt(3723)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT SEC_TO_TIME(3723)"),
            Value::Time(3_723_000_000)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT TIMEDIFF('02:00:00', '00:30:00')"),
            Value::Time(5_400_000_000)
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT ADDTIME('01:00:00', '00:30:15')"),
            Value::Text("01:30:15".into())
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT SUBTIME('01:00:00', '00:30:15')"),
            Value::Text("00:29:45".into())
        );
        assert!(matches!(
            query_scalar(&mut s, "SELECT CURTIME(3)"),
            Value::Time(_)
        ));
        assert!(matches!(
            query_scalar(&mut s, "SELECT TIME('2026-01-02 03:04:05')"),
            Value::Time(_)
        ));

        // Validation errors: 1264 overflow, 1406 too long, 1265 invalid enum/set, 1291 dup enum/set.
        assert_err_code(&mut s, "INSERT INTO all_types (tu) VALUES (256)", 1264);
        assert_err_code(&mut s, "INSERT INTO all_types (tu) VALUES (-1)", 1264);
        assert_err_code(&mut s, "INSERT INTO all_types (si) VALUES (32768)", 1264);
        assert_err_code(&mut s, "INSERT INTO all_types (mi) VALUES (8388608)", 1264);
        assert_err_code(&mut s, "INSERT INTO all_types (yr) VALUES (1900)", 1264);
        assert_err_code(
            &mut s,
            "INSERT INTO all_types (tm) VALUES ('839:00:00')",
            1292,
        );
        assert_err_code(
            &mut s,
            "INSERT INTO all_types (ch) VALUES ('1234567')",
            1406,
        );
        assert_err_code(
            &mut s,
            "INSERT INTO all_types (bt) VALUES (b'1000000000000')",
            1406,
        );
        assert_err_code(
            &mut s,
            "INSERT INTO all_types (en) VALUES ('invalid')",
            1265,
        );
        assert_err_code(
            &mut s,
            "INSERT INTO all_types (st) VALUES ('r,invalid')",
            1265,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad_enum (id INT PRIMARY KEY, e ENUM('a', 'A') COLLATE utf8mb4_0900_ai_ci)",
            1291,
        );
        assert_err_code(
            &mut s,
            "CREATE TABLE bad_set (id INT PRIMARY KEY, s SET('a', 'a'))",
            1291,
        );

        // ALTER TABLE MODIFY ENUM remapping.
        exec_ok(
            &mut s,
            "ALTER TABLE all_types MODIFY COLUMN en ENUM('high', 'med', 'low')",
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT en FROM all_types WHERE id = 1"),
            Value::Enum {
                idx: 2,
                label: "med".into()
            }
        );

        dump_sql = s.with_catalog_mut(export_logical_sql).unwrap();
        s.flush().unwrap();
    }

    // Reopen persisted DB and verify FLOAT(53) became DOUBLE & all rows survived.
    {
        let mut s = Session::open(dir.path()).unwrap();
        let meta = query_rows(
            &mut s,
            "SELECT COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'all_types' AND COLUMN_NAME IN ('fl24', 'fl53') ORDER BY COLUMN_NAME",
        );
        assert_eq!(
            meta,
            vec![
                vec![Value::Text("fl24".into()), Value::Text("float".into())],
                vec![Value::Text("fl53".into()), Value::Text("double".into())],
            ]
        );
    }

    // Dump & import round-trip.
    let mut imp = Session::new();
    import_logical_sql(&mut imp, &dump_sql).unwrap();
    assert_eq!(
        query_scalar(&mut imp, "SELECT COUNT(*) FROM all_types"),
        Value::BigInt(3)
    );
}

#[derive(Debug)]
struct WireCol {
    _name: String,
    charset: u16,
    column_length: u32,
    col_type: u8,
    flags: u16,
    decimals: u8,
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

fn parse_wire_col(buf: &[u8]) -> WireCol {
    let mut pos = 0;
    let _catalog = read_lenenc_str(buf, &mut pos);
    let _schema = read_lenenc_str(buf, &mut pos);
    let _table = read_lenenc_str(buf, &mut pos);
    let _org_table = read_lenenc_str(buf, &mut pos);
    let name = read_lenenc_str(buf, &mut pos);
    let _org_name = read_lenenc_str(buf, &mut pos);
    let fixed = read_lenenc_int(buf, &mut pos).unwrap();
    assert_eq!(fixed, 0x0C);
    let charset = u16::from_le_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    let column_length = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
    pos += 4;
    let col_type = buf[pos];
    pos += 1;
    let flags = u16::from_le_bytes([buf[pos], buf[pos + 1]]);
    pos += 2;
    let decimals = buf[pos];
    WireCol {
        _name: name,
        charset,
        column_length,
        col_type,
        flags,
        decimals,
    }
}

struct Client(TcpStream);

impl Client {
    fn connect(port: u16, user: &str, pass: &str, db: &str) -> Self {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        let (_, g) = read_packet(&mut s, 1024 * 1024).unwrap().unwrap();
        let mut pos = 1;
        let _ver = read_nul_str(&g, &mut pos);
        pos += 4; // conn id
        let mut nonce = [0u8; 20];
        nonce[..8].copy_from_slice(&g[pos..pos + 8]);
        pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10;
        nonce[8..20].copy_from_slice(&g[pos..pos + 12]);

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
        let tok = compute_caching_sha2_scramble(pass, &nonce);
        let mut resp = Vec::new();
        resp.extend_from_slice(&caps.to_le_bytes());
        resp.extend_from_slice(&(1024u32 * 1024).to_le_bytes());
        resp.push(255);
        resp.extend_from_slice(&[0u8; 23]);
        resp.extend_from_slice(user.as_bytes());
        resp.push(0);
        write_lenenc_int(&mut resp, tok.len() as u64);
        resp.extend_from_slice(&tok);
        resp.extend_from_slice(db.as_bytes());
        resp.push(0);
        resp.extend_from_slice(AUTH_PLUGIN_CACHING_SHA2_PASSWORD.as_bytes());
        resp.push(0);
        write_packet(&mut s, 1, &resp).unwrap();
        s.flush().unwrap();

        let (_, auth_res) = read_packet(&mut s, 1024 * 1024).unwrap().unwrap();
        assert_eq!(auth_res, vec![0x01, 0x03]);
        let (_, ok) = read_packet(&mut s, 1024 * 1024).unwrap().unwrap();
        assert_eq!(ok[0], 0x00);
        Self(s)
    }

    fn query_text(&mut self, sql: &str) -> (Vec<WireCol>, Vec<Vec<Option<String>>>) {
        let mut p = Vec::with_capacity(1 + sql.len());
        p.push(COM_QUERY);
        p.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.0, 0, &p).unwrap();
        self.0.flush().unwrap();
        let (_, first) = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
        if first[0] == 0x00 {
            return (Vec::new(), Vec::new());
        }
        assert_ne!(
            first[0],
            0xFF,
            "unexpected ERR: {:?}",
            String::from_utf8_lossy(&first[3..])
        );
        let mut pos = 0;
        let ncol = read_lenenc_int(&first, &mut pos).unwrap() as usize;
        let mut cols = Vec::with_capacity(ncol);
        for _ in 0..ncol {
            let (_, cp) = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
            cols.push(parse_wire_col(&cp));
        }
        let mut rows = Vec::new();
        loop {
            let (_, rp) = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
            if rp[0] == 0xFE && rp.len() < 9 {
                break;
            }
            let mut rpos = 0;
            let mut row = Vec::with_capacity(ncol);
            for _ in 0..ncol {
                if rp[rpos] == 0xFB {
                    rpos += 1;
                    row.push(None);
                } else {
                    let len = read_lenenc_int(&rp, &mut rpos).unwrap() as usize;
                    let slice = &rp[rpos..rpos + len];
                    rpos += len;
                    row.push(Some(String::from_utf8_lossy(slice).into_owned()));
                }
            }
            rows.push(row);
        }
        (cols, rows)
    }

    fn prepare(&mut self, sql: &str) -> (u32, u16, u16) {
        let mut p = Vec::with_capacity(1 + sql.len());
        p.push(COM_STMT_PREPARE);
        p.extend_from_slice(sql.as_bytes());
        write_packet(&mut self.0, 0, &p).unwrap();
        self.0.flush().unwrap();
        let (_, ok) = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
        assert_eq!(
            ok[0],
            0x00,
            "prepare err: {:?}",
            String::from_utf8_lossy(&ok[3..])
        );
        let stmt_id = u32::from_le_bytes(ok[1..5].try_into().unwrap());
        let num_cols = u16::from_le_bytes(ok[5..7].try_into().unwrap());
        let num_params = u16::from_le_bytes(ok[7..9].try_into().unwrap());
        for _ in 0..num_params {
            let _ = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
        }
        for _ in 0..num_cols {
            let _ = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
        }
        (stmt_id, num_cols, num_params)
    }

    fn execute_raw(
        &mut self,
        stmt_id: u32,
        param_types: &[(u8, u8)],
        param_bytes: &[u8],
    ) -> (Vec<WireCol>, Vec<Vec<u8>>) {
        let mut p = Vec::new();
        p.push(COM_STMT_EXECUTE);
        p.extend_from_slice(&stmt_id.to_le_bytes());
        p.push(0); // flags
        p.extend_from_slice(&1u32.to_le_bytes()); // iter
        if !param_types.is_empty() {
            let bm_len = param_types.len().div_ceil(8);
            p.extend(std::iter::repeat_n(0u8, bm_len));
            p.push(1); // new_params_bind_flag
            for &(ft, uflag) in param_types {
                p.push(ft);
                p.push(uflag);
            }
            p.extend_from_slice(param_bytes);
        }
        write_packet(&mut self.0, 0, &p).unwrap();
        self.0.flush().unwrap();
        let (_, first) = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
        if first[0] == 0x00 {
            return (Vec::new(), Vec::new());
        }
        assert_ne!(
            first[0],
            0xFF,
            "exec err: {:?}",
            String::from_utf8_lossy(&first[3..])
        );
        let mut pos = 0;
        let ncol = read_lenenc_int(&first, &mut pos).unwrap() as usize;
        let mut cols = Vec::with_capacity(ncol);
        for _ in 0..ncol {
            let (_, cp) = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
            cols.push(parse_wire_col(&cp));
        }
        let mut rows = Vec::new();
        loop {
            let (_, rp) = read_packet(&mut self.0, 1024 * 1024).unwrap().unwrap();
            if rp[0] == 0xFE && rp.len() < 9 {
                break;
            }
            rows.push(rp);
        }
        (cols, rows)
    }

    fn close_stmt(&mut self, stmt_id: u32) {
        let mut p = [0u8; 5];
        p[0] = COM_STMT_CLOSE;
        p[1..5].copy_from_slice(&stmt_id.to_le_bytes());
        write_packet(&mut self.0, 0, &p).unwrap();
        self.0.flush().unwrap();
    }

    fn quit(mut self) {
        write_packet(&mut self.0, 0, &[COM_QUIT]).unwrap();
        let _ = self.0.flush();
    }
}

#[test]
fn wire_protocol_text_and_binary_collations_and_types() {
    let srv = LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "appdb")).unwrap();
    let mut c = Client::connect(srv.port(), "root", "pw", "appdb");

    c.query_text(
        "CREATE TABLE wt (
            id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
            zf INT(5) ZEROFILL,
            si SMALLINT,
            mi MEDIUMINT,
            fl FLOAT,
            yr YEAR,
            tm TIME(3),
            bt BIT(8),
            en ENUM('a', 'b'),
            st SET('x', 'y'),
            c_bin VARCHAR(16) COLLATE utf8mb4_bin,
            c_ai VARCHAR(16) COLLATE utf8mb4_0900_ai_ci,
            c_uni VARCHAR(16) COLLATE utf8mb4_unicode_ci,
            c_gen VARCHAR(16) COLLATE utf8mb4_general_ci,
            c_ascs VARCHAR(16) COLLATE utf8mb4_0900_as_cs,
            c_9bin VARCHAR(16) COLLATE utf8mb4_0900_bin,
            c_raw VARBINARY(16),
            ch CHAR(4) COLLATE utf8mb4_0900_ai_ci
        )",
    );
    c.query_text(
        "INSERT INTO wt (id, zf, si, mi, fl, yr, tm, bt, en, st, c_bin, c_ai, c_uni, c_gen, c_ascs, c_9bin, c_raw, ch)
         VALUES (18446744073709551615, 42, -5, 1000, 1.5, 2026, '-01:02:03.456', b'10101010', 'b', 'x,y', 'a', 'b', 'c', 'd', 'e', 'f', X'DEADBEEF', 'ok')",
    );

    let (cols, rows) = c.query_text(
        "SELECT id, zf, si, mi, fl, yr, tm, bt, en, st, c_bin, c_ai, c_uni, c_gen, c_ascs, c_9bin, c_raw, ch FROM wt",
    );
    assert_eq!(cols.len(), 18);
    assert_eq!(cols[0].col_type, MYSQL_TYPE_LONGLONG);
    assert_eq!(cols[0].column_length, 20);
    assert_ne!(cols[0].flags & FIELD_FLAG_UNSIGNED, 0);
    assert_ne!(cols[0].flags & FIELD_FLAG_AUTO_INCREMENT, 0);
    assert_ne!(cols[0].flags & FIELD_FLAG_PRI_KEY, 0);
    assert_ne!(cols[0].flags & FIELD_FLAG_NOT_NULL, 0);
    assert_ne!(cols[0].flags & FIELD_FLAG_NUM, 0);

    assert_eq!(cols[1].col_type, MYSQL_TYPE_LONG);
    assert_ne!(cols[1].flags & FIELD_FLAG_ZEROFILL, 0);
    assert_ne!(cols[1].flags & FIELD_FLAG_UNSIGNED, 0);
    assert_eq!(rows[0][1].as_deref(), Some("00042"));

    assert_eq!(cols[2].col_type, MYSQL_TYPE_SHORT);
    assert_eq!(cols[3].col_type, MYSQL_TYPE_INT24);
    assert_eq!(cols[4].col_type, MYSQL_TYPE_FLOAT);
    assert_eq!(cols[5].col_type, MYSQL_TYPE_YEAR);
    assert_eq!(cols[6].col_type, MYSQL_TYPE_TIME);
    assert_eq!(cols[6].decimals, 3);
    assert_eq!(cols[7].col_type, MYSQL_TYPE_BIT);
    assert_eq!(cols[8].col_type, MYSQL_TYPE_STRING);
    assert_ne!(cols[8].flags & FIELD_FLAG_ENUM, 0);
    assert_eq!(cols[9].col_type, MYSQL_TYPE_STRING);
    assert_ne!(cols[9].flags & FIELD_FLAG_SET, 0);
    assert_eq!(MYSQL_TYPE_ENUM, 247);
    assert_eq!(MYSQL_TYPE_SET, 248);

    // Real collation IDs & BINARY flag omission on CI/AS_CS.
    assert_eq!(cols[10].charset, 46);
    assert_ne!(cols[10].flags & FIELD_FLAG_BINARY, 0);
    assert_eq!(cols[11].charset, 255);
    assert_eq!(cols[11].flags & FIELD_FLAG_BINARY, 0);
    assert_eq!(cols[12].charset, 224);
    assert_eq!(cols[12].flags & FIELD_FLAG_BINARY, 0);
    assert_eq!(cols[13].charset, 45);
    assert_eq!(cols[13].flags & FIELD_FLAG_BINARY, 0);
    assert_eq!(cols[14].charset, 278);
    assert_eq!(cols[14].flags & FIELD_FLAG_BINARY, 0);
    assert_eq!(cols[15].charset, 309);
    assert_ne!(cols[15].flags & FIELD_FLAG_BINARY, 0);
    assert_eq!(cols[16].charset, CHARSET_BINARY);
    assert_eq!(cols[17].col_type, MYSQL_TYPE_STRING);
    assert_eq!(cols[17].charset, 255);

    // Verify all 7 IDs match Collation enum wire IDs.
    assert_eq!(rows[0][0].as_deref(), Some("18446744073709551615"));
    assert_eq!(rows[0][6].as_deref(), Some("-01:02:03.456"));
    assert_eq!(rows[0][8].as_deref(), Some("b"));
    assert_eq!(rows[0][9].as_deref(), Some("x,y"));

    // Binary prepared statement insert + select for BIGINT UNSIGNED (> i64::MAX), FLOAT (4B LE), TIME (0/8/12B).
    let (ins_id, _, _) = c.prepare("INSERT INTO wt (id, fl, tm) VALUES (?, ?, ?)");
    let big_u: u64 = (i64::MAX as u64) + 12345;
    let fl_val: f32 = 2.25;
    let mut pb = Vec::new();
    pb.extend_from_slice(&big_u.to_le_bytes());
    pb.extend_from_slice(&fl_val.to_le_bytes());
    // TIME 0 bytes (00:00:00)
    pb.push(0);
    c.execute_raw(
        ins_id,
        &[
            (MYSQL_TYPE_LONGLONG, 0x80),
            (MYSQL_TYPE_FLOAT, 0),
            (MYSQL_TYPE_TIME, 0),
        ],
        &pb,
    );
    // TIME 8 bytes (+05:06:07)
    let mut pb8 = Vec::new();
    pb8.extend_from_slice(&(big_u + 1).to_le_bytes());
    pb8.extend_from_slice(&fl_val.to_le_bytes());
    pb8.push(8);
    pb8.push(0); // positive
    pb8.extend_from_slice(&0u32.to_le_bytes()); // days
    pb8.push(5);
    pb8.push(6);
    pb8.push(7);
    c.execute_raw(
        ins_id,
        &[
            (MYSQL_TYPE_LONGLONG, 0x80),
            (MYSQL_TYPE_FLOAT, 0),
            (MYSQL_TYPE_TIME, 0),
        ],
        &pb8,
    );
    // TIME 12 bytes (-1d 02:03:04.500000)
    let mut pb12 = Vec::new();
    pb12.extend_from_slice(&(big_u + 2).to_le_bytes());
    pb12.extend_from_slice(&fl_val.to_le_bytes());
    pb12.push(12);
    pb12.push(1); // negative
    pb12.extend_from_slice(&1u32.to_le_bytes()); // days
    pb12.push(2);
    pb12.push(3);
    pb12.push(4);
    pb12.extend_from_slice(&500_000u32.to_le_bytes());
    c.execute_raw(
        ins_id,
        &[
            (MYSQL_TYPE_LONGLONG, 0x80),
            (MYSQL_TYPE_FLOAT, 0),
            (MYSQL_TYPE_TIME, 0),
        ],
        &pb12,
    );
    c.close_stmt(ins_id);

    let (sel_id, _, _) = c.prepare("SELECT id, fl, tm FROM wt WHERE id >= ? ORDER BY id");
    let mut spb = Vec::new();
    spb.extend_from_slice(&big_u.to_le_bytes());
    let (scols, srows) = c.execute_raw(sel_id, &[(MYSQL_TYPE_LONGLONG, 0x80)], &spb);
    assert_eq!(scols[0].col_type, MYSQL_TYPE_LONGLONG);
    assert_eq!(scols[1].col_type, MYSQL_TYPE_FLOAT);
    assert_eq!(scols[2].col_type, MYSQL_TYPE_TIME);
    assert_eq!(srows.len(), 4);

    // Row 0: big_u, 2.25f32, 0-byte TIME
    let r0 = &srows[0];
    assert_eq!(r0[0], 0x00);
    let mut pos = 1 + 1; // header + 1-byte null bitmap
    assert_eq!(
        u64::from_le_bytes(r0[pos..pos + 8].try_into().unwrap()),
        big_u
    );
    pos += 8;
    assert_eq!(
        f32::from_le_bytes(r0[pos..pos + 4].try_into().unwrap()),
        2.25
    );
    pos += 4;
    assert_eq!(r0[pos], 0); // 00:00:00

    // Row 1: 8-byte TIME (+05:06:07)
    let r1 = &srows[1];
    assert_eq!(r1[14..], [8, 0, 0, 0, 0, 0, 5, 6, 7]);

    // Row 2: 12-byte TIME (-1d 02:03:04.500000)
    let r2 = &srows[2];
    assert_eq!(r2[14], 12);
    assert_eq!(r2[15], 1); // negative
    assert_eq!(u32::from_le_bytes(r2[16..20].try_into().unwrap()), 1);
    assert_eq!(r2[20..23], [2, 3, 4]);
    assert_eq!(u32::from_le_bytes(r2[23..27].try_into().unwrap()), 500_000);

    // Verify TINYINT wire type constant stays exported too.
    assert_eq!(MYSQL_TYPE_TINY, 1);
    assert_eq!(MYSQL_TYPE_VAR_STRING, 253);

    c.close_stmt(sel_id);
    c.quit();
}

#[test]
fn legacy_v7_catalog_upgrade_preserves_utf8mb4_bin_and_digests() {
    let dir = TempDirGuard::new("v7_to_v8");
    let pre_digests;
    {
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(
            &mut s,
            "CREATE TABLE legacy_v7 (id INT PRIMARY KEY, name VARCHAR(32) NOT NULL)",
        );
        exec_ok(
            &mut s,
            "INSERT INTO legacy_v7 VALUES (1, 'Alice'), (2, 'alice')",
        );
        pre_digests = s.with_catalog_mut(compute_table_digests).unwrap();
        s.flush().unwrap();
    }

    // Downgrade the persisted catalog page from V8 -> authentic V7!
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
        assert_eq!(&payload[old_len - 4..old_len], &0u32.to_le_bytes()); // ext_tlv_sections = 0
        // Strip V11 trailing empty ext_tlv_sections count (4B) -> V10 payload.
        let v10_len = old_len - 4;
        assert_eq!(&payload[v10_len - 4..v10_len], &0u32.to_le_bytes());
        // Strip V10 trailing empty view_check_options count (4B) -> V9 payload.
        let v9_len = v10_len - 4;
        assert_eq!(&payload[v9_len - 4..v9_len], &0u32.to_le_bytes());
        // Strip V9 trailing empty table_stats count (4B) -> V8 payload.
        let v8_len = v9_len - 4;
        assert_eq!(&payload[v8_len - 4..v8_len], &0u32.to_le_bytes());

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

        let mut v7 = Vec::with_capacity(v8_len);
        v7.extend_from_slice(&7u32.to_le_bytes());
        let mut cursor = 4usize;
        for _ in 0..col_cnt {
            let cn_len = u16::from_le_bytes(payload[p..p + 2].try_into().unwrap()) as usize;
            p += 2 + cn_len + 1 + 4 + 1;
            v7.extend_from_slice(&payload[cursor..p]);
            p += 3; // strip collation_id(2) + ext_flags(1)
            cursor = p;
        }
        // V7 tail for 1 table, 0 checks, 0 pending_drops, default db block (16B), 0 views = 24B after table_coll.
        let v7_tail_end = v8_len - 4;
        let tbl_coll_pos = v7_tail_end - 24 - 2;
        v7.extend_from_slice(&payload[cursor..tbl_coll_pos]);
        assert_eq!(
            u16::from_le_bytes(payload[tbl_coll_pos..tbl_coll_pos + 2].try_into().unwrap()),
            46
        );
        v7.extend_from_slice(&payload[tbl_coll_pos + 2..v7_tail_end]);

        cat_page[PAGE_HEADER_SIZE..].fill(0);
        cat_page[PAGE_HEADER_SIZE..PAGE_HEADER_SIZE + v7.len()].copy_from_slice(&v7);
        hdr.aux0 = v7.len() as u32;
        hdr.aux2 = v7.len() as u32;
        hdr.encode(&mut cat_page);
        stamp_page_checksum(&mut cat_page);
        f.seek(SeekFrom::Start(cat_off)).unwrap();
        f.write_all(&cat_page).unwrap();
        f.sync_all().unwrap();
    }

    // Reopen V7 catalog on V8 engine: integrity, utf8mb4_bin case sensitivity, and unchanged digests!
    Catalog::open(dir.path())
        .unwrap()
        .verify_integrity()
        .unwrap();
    let mut s = Session::open(dir.path()).unwrap();
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT id, name FROM legacy_v7 WHERE name = 'Alice'"
        ),
        vec![vec![Value::Int(1), Value::Text("Alice".into())]]
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT COLLATION_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'legacy_v7' AND COLUMN_NAME = 'name'"
        ),
        Value::Text("utf8mb4_bin".into())
    );
    let post_digests = s.with_catalog_mut(compute_table_digests).unwrap();
    assert_eq!(pre_digests, post_digests);
}

#[test]
fn round1_c1_decode_binary_param_overflow_and_truncation() {
    use rustsql::binary_proto::{PreparedStmtStore, decode_stmt_execute};
    let mut store = PreparedStmtStore::new(16);
    let stmt_id = store.insert("SELECT ?".to_owned(), 1, 0).unwrap();

    // 0xFE FA FF FF FF FF FF FF FF = u64::MAX - 5 (overflows checked_add on 64-bit, panics on unchecked!)
    for &ftype in &[
        MYSQL_TYPE_VAR_STRING,
        MYSQL_TYPE_STRING,
        MYSQL_TYPE_BIT,
        rustsql::MYSQL_TYPE_BLOB,
        rustsql::MYSQL_TYPE_JSON,
        rustsql::MYSQL_TYPE_NEWDECIMAL,
    ] {
        let mut body = Vec::new();
        body.extend_from_slice(&stmt_id.to_le_bytes());
        body.push(0); // flags
        body.extend_from_slice(&1u32.to_le_bytes()); // iteration count
        body.push(0); // null bitmap
        body.push(1); // new_params_bind_flag
        body.push(ftype);
        body.push(0); // unsigned flag
        body.extend_from_slice(&[0xFE, 0xFA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
        let err = decode_stmt_execute(&body, &mut store)
            .expect_err(&format!("expected error for overflow len on 0x{ftype:02X}"));
        assert_eq!(err.errno, 1210);
    }

    // Truncated lenenc string payload
    let mut trunc = Vec::new();
    trunc.extend_from_slice(&stmt_id.to_le_bytes());
    trunc.push(0);
    trunc.extend_from_slice(&1u32.to_le_bytes());
    trunc.push(0);
    trunc.push(1);
    trunc.push(MYSQL_TYPE_VAR_STRING);
    trunc.push(0);
    trunc.push(10); // claims 10 bytes
    trunc.extend_from_slice(b"abc"); // only 3 bytes
    assert_eq!(
        decode_stmt_execute(&trunc, &mut store).unwrap_err().errno,
        1210
    );

    // Invalid MYSQL_TYPE_YEAR value (outside 0 and 1901..=2155)
    let mut bad_yr = Vec::new();
    bad_yr.extend_from_slice(&stmt_id.to_le_bytes());
    bad_yr.push(0);
    bad_yr.extend_from_slice(&1u32.to_le_bytes());
    bad_yr.push(0);
    bad_yr.push(1);
    bad_yr.push(MYSQL_TYPE_YEAR);
    bad_yr.push(0);
    bad_yr.extend_from_slice(&1800u16.to_le_bytes());
    assert_eq!(
        decode_stmt_execute(&bad_yr, &mut store).unwrap_err().errno,
        1264
    );
}

#[test]
fn round1_c2_cast_binary_limit() {
    let mut s = Session::new();
    assert_err_code(&mut s, "SELECT CAST('a' AS BINARY(4294967295))", 1064);
    assert_err_code(&mut s, "SELECT CAST('a' AS BINARY(16777217))", 1064);
    let v = query_scalar(&mut s, "SELECT CAST('a' AS BINARY(4))");
    assert_eq!(v, Value::Bytes(Box::from(&b"a\0\0\0"[..])));
}

#[test]
fn round1_a1_non_binary_collated_varchar_pk_joins_and_anti_join() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE p_ai (k VARCHAR(32) COLLATE utf8mb4_0900_ai_ci PRIMARY KEY, v INT)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE o_ai (id INT PRIMARY KEY, k VARCHAR(32) COLLATE utf8mb4_0900_ai_ci)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO p_ai VALUES ('Alice', 10), ('café', 20)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO o_ai VALUES (1, 'ALICE'), (2, 'CAFE'), (3, 'bob')",
    );

    assert_eq!(
        query_rows(
            &mut s,
            "SELECT o.id, p.v FROM o_ai o JOIN p_ai p ON p.k = o.k ORDER BY o.id",
        ),
        vec![
            vec![Value::Int(1), Value::Int(10)],
            vec![Value::Int(2), Value::Int(20)],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT o.id, p.v FROM o_ai o LEFT JOIN p_ai p ON p.k = o.k ORDER BY o.id",
        ),
        vec![
            vec![Value::Int(1), Value::Int(10)],
            vec![Value::Int(2), Value::Int(20)],
            vec![Value::Int(3), Value::Null],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT o.id FROM o_ai o LEFT JOIN p_ai p ON p.k = o.k WHERE p.k IS NULL ORDER BY o.id",
        ),
        vec![vec![Value::Int(3)]]
    );

    // utf8mb4_0900_as_cs (accent-sensitive, case-sensitive, decomposed == composed!)
    exec_ok(
        &mut s,
        "CREATE TABLE p_ascs (k VARCHAR(32) COLLATE utf8mb4_0900_as_cs PRIMARY KEY, v INT)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE o_ascs (id INT PRIMARY KEY, k VARCHAR(32) COLLATE utf8mb4_0900_as_cs)",
    );
    exec_ok(&mut s, "INSERT INTO p_ascs VALUES ('caf\u{00E9}', 99)");
    exec_ok(
        &mut s,
        "INSERT INTO o_ascs VALUES (1, 'cafe\u{0301}'), (2, 'cafe')",
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT o.id, p.v FROM o_ascs o LEFT JOIN p_ascs p ON p.k = o.k ORDER BY o.id",
        ),
        vec![
            vec![Value::Int(1), Value::Int(99)],
            vec![Value::Int(2), Value::Null],
        ]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT o.id FROM o_ascs o LEFT JOIN p_ascs p ON p.k = o.k WHERE p.k IS NULL ORDER BY o.id",
        ),
        vec![vec![Value::Int(2)]]
    );
}

#[test]
fn round1_b1_where_fully_covered_by_single_col_collation() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE b1 (id INT PRIMARY KEY, s VARCHAR(32) COLLATE utf8mb4_0900_ai_ci, KEY idx_s (s))",
    );
    exec_ok(&mut s, "INSERT INTO b1 VALUES (1, 'Bob'), (2, 'bob')");
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT COUNT(*) FROM b1 WHERE s >= 'a' AND s = 'bob' COLLATE utf8mb4_bin",
        ),
        Value::BigInt(1)
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT COUNT(*) FROM b1 WHERE s >= 'a' AND s = 'bob'",
        ),
        Value::BigInt(2)
    );
}

#[test]
fn round1_b2_in_subquery_collation_and_1267() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE b2_a (s VARCHAR(32) COLLATE utf8mb4_0900_ai_ci)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE b2_b (s VARCHAR(32) COLLATE utf8mb4_0900_ai_ci)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE b2_bin (s VARCHAR(32) COLLATE utf8mb4_bin)",
    );
    exec_ok(&mut s, "INSERT INTO b2_a VALUES ('Alice'), ('Charlie')");
    exec_ok(&mut s, "INSERT INTO b2_b VALUES ('ALICE'), ('bob')");
    exec_ok(&mut s, "INSERT INTO b2_bin VALUES ('ALICE')");

    assert_eq!(
        query_rows(
            &mut s,
            "SELECT s FROM b2_a WHERE s IN (SELECT s FROM b2_b) ORDER BY s",
        ),
        vec![vec![Value::Text("Alice".into())]]
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT s FROM b2_a WHERE s NOT IN (SELECT s FROM b2_b) ORDER BY s",
        ),
        vec![vec![Value::Text("Charlie".into())]]
    );
    // `_bin` wins over `_ci` as in MySQL 8.4, so 'Alice' does not match 'ALICE'.
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT s FROM b2_a WHERE s IN (SELECT s FROM b2_bin)"
        ),
        Vec::<Vec<Value>>::new()
    );
    // Conflicting explicit collations -> 1267
    assert_err_code(
        &mut s,
        "SELECT 'a' COLLATE utf8mb4_0900_ai_ci IN (SELECT 'a' COLLATE utf8mb4_bin)",
        1267,
    );
}

#[test]
fn round1_b3_coerce_set_value_reorders_and_rejects_removed() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE b3 (id INT PRIMARY KEY, s SET('a', 'b', 'c'))",
    );
    exec_ok(&mut s, "INSERT INTO b3 VALUES (1, 'a,c')");

    // Reorder members: 'a,c' must remain 'a,c' (bits shifted from 0b101 to 0b110), NOT raw bits!
    exec_ok(&mut s, "ALTER TABLE b3 MODIFY COLUMN s SET('b', 'a', 'c')");
    assert_eq!(
        query_scalar(&mut s, "SELECT s FROM b3 WHERE id = 1"),
        Value::Set {
            bits: 0b110,
            label: "a,c".into(),
        }
    );

    // Removing an existing member ('a') must fail with 1265!
    assert_err_code(&mut s, "ALTER TABLE b3 MODIFY COLUMN s SET('x', 'y')", 1265);

    // Cross-table INSERT ... SELECT must resolve labels, NOT copy raw bits!
    exec_ok(&mut s, "CREATE TABLE b3_dst (s SET('c', 'b', 'a'))");
    exec_ok(&mut s, "INSERT INTO b3_dst SELECT s FROM b3");
    assert_eq!(
        query_scalar(&mut s, "SELECT s FROM b3_dst"),
        Value::Set {
            bits: 0b101,
            label: "c,a".into(),
        }
    );
}

#[test]
fn round1_b4_b5_union_collation_and_type_preservation() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE u_ai (s VARCHAR(16) COLLATE utf8mb4_0900_ai_ci)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE u_bin (s VARCHAR(16) COLLATE utf8mb4_bin)",
    );
    exec_ok(&mut s, "INSERT INTO u_ai VALUES ('a'), ('A')");
    exec_ok(&mut s, "INSERT INTO u_bin VALUES ('a')");

    // UNION with explicit COLLATE deduplicates under utf8mb4_0900_ai_ci!
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT 'a' COLLATE utf8mb4_0900_ai_ci UNION SELECT 'A'",
        ),
        vec![vec![Value::Text("a".into())]]
    );
    // `_bin` wins over `_ci` as in MySQL 8.4; only two explicit collations are illegal.
    assert_eq!(
        query_rows(&mut s, "SELECT s FROM u_ai UNION SELECT s FROM u_bin"),
        vec![vec![Value::Text("a".into())], vec![Value::Text("A".into())]]
    );
    assert_err_code(
        &mut s,
        "SELECT 'a' COLLATE utf8mb4_0900_ai_ci UNION SELECT 'a' COLLATE utf8mb4_bin",
        1267,
    );

    // Preserve UInt, Enum, Time across UNION!
    exec_ok(
        &mut s,
        "CREATE TABLE u_types (u BIGINT UNSIGNED, e ENUM('x', 'y'), t TIME(3), ch CHAR(4))",
    );
    exec_ok(
        &mut s,
        "INSERT INTO u_types VALUES (18446744073709551615, 'y', '01:02:03.456', 'hi')",
    );
    let q = s
        .execute_one("SELECT u, e, t, ch FROM u_types UNION ALL SELECT u, e, t, ch FROM u_types")
        .unwrap();
    let QueryOutput::Rows { columns, rows } = q else {
        panic!("expected rows");
    };
    assert_eq!(
        columns[0].col_type,
        rustsql::types::ColumnType::BigIntUnsigned
    );
    assert_eq!(columns[1].col_type, rustsql::types::ColumnType::Enum);
    assert_eq!(columns[2].col_type, rustsql::types::ColumnType::Time);
    assert_eq!(columns[2].decimals, 3);
    assert_eq!(columns[3].col_type, rustsql::types::ColumnType::Char(4));
    assert_eq!(rows.len(), 2);
}

#[test]
fn round1_b6_b7_b8_null_1267_fk_collated_update_and_in_mem_info_schema() {
    let mut s = Session::new();
    assert_err_code(
        &mut s,
        "SELECT NULL = ('a' COLLATE utf8mb4_0900_ai_ci = 'b' COLLATE utf8mb4_bin)",
        1267,
    );
    exec_ok(
        &mut s,
        "CREATE TABLE b6_t (a VARCHAR(16) COLLATE utf8mb4_0900_ai_ci, b VARCHAR(16) COLLATE utf8mb4_bin)",
    );
    exec_ok(&mut s, "INSERT INTO b6_t VALUES (NULL, NULL)");
    // `_bin` wins over `_ci`, so these are legal as in MySQL 8.4.
    for predicate in [
        "a = b",
        "a LIKE b",
        "a REGEXP b",
        "a BETWEEN b AND 'z'",
        "a IN (b)",
    ] {
        assert_eq!(
            query_rows(&mut s, &format!("SELECT * FROM b6_t WHERE {predicate}")),
            Vec::<Vec<Value>>::new(),
            "{predicate}"
        );
    }

    // [B-7]: ON UPDATE SET NULL / CASCADE also fire if 'Alice' becomes 'ALICE', which is equal in the
    // collation (MySQL 8.4.10).
    exec_ok(
        &mut s,
        "CREATE TABLE fk_p (k VARCHAR(32) COLLATE utf8mb4_0900_ai_ci PRIMARY KEY)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE fk_c_null (id INT PRIMARY KEY, pk VARCHAR(32) COLLATE utf8mb4_0900_ai_ci, FOREIGN KEY (pk) REFERENCES fk_p(k) ON UPDATE SET NULL)",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE fk_c_casc (id INT PRIMARY KEY, pk VARCHAR(32) COLLATE utf8mb4_0900_ai_ci, FOREIGN KEY (pk) REFERENCES fk_p(k) ON UPDATE CASCADE)",
    );
    exec_ok(&mut s, "INSERT INTO fk_p VALUES ('Alice')");
    exec_ok(&mut s, "INSERT INTO fk_c_null VALUES (1, 'Alice')");
    exec_ok(&mut s, "INSERT INTO fk_c_casc VALUES (1, 'Alice')");
    exec_ok(&mut s, "UPDATE fk_p SET k = 'ALICE' WHERE k = 'Alice'");
    assert_eq!(
        query_scalar(&mut s, "SELECT pk FROM fk_c_null WHERE id = 1"),
        Value::Null
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT pk FROM fk_c_casc WHERE id = 1"),
        Value::Text("ALICE".into())
    );

    // [B-8]: In-memory DML reading INFORMATION_SCHEMA.SCHEMATA reflects non-default collation!
    exec_ok(
        &mut s,
        "CREATE DATABASE iso_ci DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
    );
    exec_ok(&mut s, "CREATE TABLE iso_log (c VARCHAR(64))");
    exec_ok(
        &mut s,
        "INSERT INTO iso_log SELECT DEFAULT_COLLATION_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = 'iso_ci'",
    );
    assert_eq!(
        query_scalar(&mut s, "SELECT c FROM iso_log"),
        Value::Text("utf8mb4_0900_ai_ci".into())
    );
}

#[test]
fn round1_a2_empty_db_collation_persists_and_clear_all_tables() {
    let dir = TempDirGuard::new("empty_db_coll");
    {
        let mut s = Session::open(dir.path()).unwrap();
        exec_ok(
            &mut s,
            "ALTER DATABASE `default` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
        );
    }
    {
        let mut s = Session::open(dir.path()).unwrap();
        assert_eq!(
            query_scalar(&mut s, "SELECT @@collation_database"),
            Value::Text("utf8mb4_0900_ai_ci".into())
        );
        // [B-11]: Case-insensitive @@collation_database inside persistent tx
        exec_ok(&mut s, "BEGIN");
        exec_ok(&mut s, "USE `DEFAULT`");
        assert_eq!(
            query_scalar(&mut s, "SELECT @@collation_database"),
            Value::Text("utf8mb4_0900_ai_ci".into())
        );
        exec_ok(&mut s, "ROLLBACK");

        // clear_all_tables resets database collations cleanly
        s.with_catalog_mut(|c| {
            c.persistent_store_mut()
                .expect("persistent store")
                .clear_all_tables()
        })
        .unwrap();
        assert_eq!(
            query_scalar(&mut s, "SELECT @@collation_database"),
            Value::Text("utf8mb4_bin".into())
        );
    }
}

#[test]
fn round1_a3_b13_bigint_unsigned_auto_inc_high_and_exhaustion() {
    for persistent in [false, true] {
        let dir = TempDirGuard::new(if persistent { "ai_u64_p" } else { "ai_u64_m" });
        let mut s = if persistent {
            Session::open(dir.path()).unwrap()
        } else {
            Session::new()
        };
        exec_ok(
            &mut s,
            "CREATE TABLE ai_u (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, v INT)",
        );
        exec_ok(&mut s, "INSERT INTO ai_u VALUES (9223372036854775808, 1)");
        exec_ok(&mut s, "INSERT INTO ai_u (id, v) VALUES (NULL, 2)");
        assert_eq!(
            query_rows(&mut s, "SELECT id, v FROM ai_u ORDER BY id"),
            vec![
                vec![Value::UInt(9_223_372_036_854_775_808), Value::Int(1)],
                vec![Value::UInt(9_223_372_036_854_775_809), Value::Int(2)],
            ]
        );
        exec_ok(&mut s, "INSERT INTO ai_u VALUES (18446744073709551615, 3)");
        assert_err_code(&mut s, "INSERT INTO ai_u (id, v) VALUES (NULL, 4)", 1467);
    }
}

#[test]
fn round1_c3_c5_c6_c7_c8_c10_c11_c12_c13_parser_ddl_and_dump() {
    let mut s = Session::new();

    // [C-3]: ENUM > 65535 rejected
    let many_members = (0..65_536)
        .map(|i| format!("'m{i}'"))
        .collect::<Vec<_>>()
        .join(",");
    let big_enum_sql = format!("CREATE TABLE big_en (e ENUM({many_members}))");
    let cfg = rustsql::SessionConfig {
        max_sql_bytes: big_enum_sql.len() + 64,
        ..Default::default()
    };
    let mut s_big = Session::with_config(cfg);
    assert_err_code(&mut s_big, &big_enum_sql, 1064);

    // [C-5]: FLOAT/DOUBLE/REAL UNSIGNED accepted as MySQL 8.4 does, ZEROFILL rejected
    exec_ok(&mut s, "CREATE TABLE f1 (a FLOAT UNSIGNED)");
    assert_err_code(&mut s, "CREATE TABLE f2 (a FLOAT ZEROFILL)", 1235);
    exec_ok(&mut s, "CREATE TABLE f3 (a DOUBLE UNSIGNED)");
    assert_err_code(&mut s, "CREATE TABLE f4 (a REAL ZEROFILL)", 1235);

    // [C-6]: COLLATE ... CHARACTER SET binary mismatch caught regardless of option order. For a
    // database, MySQL 8.4 sees two character sets then.
    assert_err_code(
        &mut s,
        "CREATE DATABASE bad_cs COLLATE utf8mb4_0900_ai_ci CHARACTER SET binary",
        1302,
    );
    assert_err_code(
        &mut s,
        "CREATE DATABASE bad_cs CHARACTER SET binary COLLATE utf8mb4_0900_ai_ci",
        1253,
    );
    assert_err_code(
        &mut s,
        "CREATE TABLE bad_cs_t (s VARCHAR(8) COLLATE utf8mb4_0900_ai_ci CHARACTER SET binary)",
        1253,
    );

    // [C-7]: ALTER TABLE t DEFAULT errors; DEFAULT CHARSET=binary succeeds
    exec_ok(&mut s, "CREATE TABLE alt_def (s VARCHAR(8))");
    assert_err_code(&mut s, "ALTER TABLE alt_def DEFAULT", 1064);
    exec_ok(&mut s, "ALTER TABLE alt_def DEFAULT CHARSET=binary");

    // [C-8]: INT COLLATE ... / INT BINARY rejected; VARCHAR CHARACTER SET binary -> VARBINARY
    assert_err_code(
        &mut s,
        "CREATE TABLE bad_int (a INT COLLATE utf8mb4_bin)",
        1064,
    );
    assert_err_code(&mut s, "CREATE TABLE bad_int2 (a INT BINARY)", 1064);
    exec_ok(
        &mut s,
        "CREATE TABLE bin_vc (b VARCHAR(8) CHARACTER SET binary)",
    );
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'bin_vc' AND COLUMN_NAME = 'b'",
        ),
        Value::Text("varbinary".into())
    );

    // [C-12]: Conflicting ZEROFILL/SIGNED & out-of-range display width
    assert_err_code(&mut s, "CREATE TABLE bad_zf (a INT ZEROFILL SIGNED)", 1064);
    assert_err_code(&mut s, "CREATE TABLE bad_zf2 (a INT UNSIGNED SIGNED)", 1064);
    assert_err_code(&mut s, "CREATE TABLE bad_dw (a INT(999))", 1064);
    assert_err_code(&mut s, "CREATE TABLE bad_dw0 (a INT(0))", 1064);

    // [C-13]: FLOAT(5, 99) rejected
    assert_err_code(&mut s, "CREATE TABLE bad_fl (a FLOAT(5, 99))", 1064);

    // [C-10]: Single-DB dump/import preserves collation
    let dir_src = TempDirGuard::new("dump_single_src");
    let dir_dst = TempDirGuard::new("dump_single_dst");
    let sql_dump = {
        let mut s1 = Session::open(dir_src.path()).unwrap();
        exec_ok(
            &mut s1,
            "ALTER DATABASE `default` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
        );
        exec_ok(&mut s1, "CREATE TABLE t (s VARCHAR(16))");
        exec_ok(&mut s1, "INSERT INTO t VALUES ('Alice')");
        s1.with_catalog_mut(export_logical_sql).unwrap()
    };
    assert!(
        sql_dump
            .contains("ALTER DATABASE DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"),
        "dump missing single-DB collation DDL:\n{sql_dump}"
    );
    let mut s_dst = Session::open(dir_dst.path()).unwrap();
    import_logical_sql(&mut s_dst, &sql_dump).unwrap();
    assert_eq!(
        s_dst.with_catalog(|c| c.database_collation("default")),
        Collation::Utf8mb40900AiCi.into()
    );
}

#[test]
fn round1_b9_b10_b12_a6_a7_a8_a9_misc_semantics() {
    let mut s = Session::new();

    // [B-9]: TIMEDIFF on datetime strings
    assert_eq!(
        query_scalar(
            &mut s,
            "SELECT TIMEDIFF('2026-01-02 01:00:00', '2026-01-01 00:00:00')",
        ),
        Value::Time(25 * 3600 * 1_000_000)
    );

    // [B-10]: Unsigned arithmetic overflow/underflow -> 1690
    assert_err_code(&mut s, "SELECT CAST(0 AS UNSIGNED) - 1", 1690);
    assert_err_code(
        &mut s,
        "SELECT CAST(18446744073709551615 AS UNSIGNED) + 1",
        1690,
    );

    // [B-12]: DATE '0001-01-01' -> YEAR out of range; '900:00:00' -> TIME 1292
    exec_ok(&mut s, "CREATE TABLE yr_tm (y YEAR, t TIME)");
    assert_err_code(
        &mut s,
        "INSERT INTO yr_tm (y) VALUES (CAST('0001-01-01' AS DATE))",
        1264,
    );
    assert_err_code(&mut s, "INSERT INTO yr_tm (t) VALUES ('900:00:00')", 1292);
    assert_err_code(&mut s, "INSERT INTO yr_tm (t) VALUES ('12:60:00')", 1292);

    // [A-6]: Greek tonos+dialytika ('ΐ' U+0390, 'ΰ' U+03B0) distinct from dialytika-only under as_cs
    assert_ne!(
        Collation::Utf8mb40900AsCs.cmp_str("ΐ", "ϊ"),
        std::cmp::Ordering::Equal
    );
    assert_eq!(
        Collation::Utf8mb40900AsCs.cmp_str("ΐ", "ι\u{0308}\u{0301}"),
        std::cmp::Ordering::Equal
    );
    assert_ne!(
        Collation::Utf8mb40900AsCs.cmp_str("ΰ", "ϋ"),
        std::cmp::Ordering::Equal
    );
    assert_eq!(
        Collation::Utf8mb40900AsCs.cmp_str("ΰ", "υ\u{0308}\u{0301}"),
        std::cmp::Ordering::Equal
    );

    // [A-7]: locate_char_pos large input + combining-mark needle
    let big = "a".repeat(20_000) + "é" + &"b".repeat(100);
    assert_eq!(
        Collation::Utf8mb40900AiCi.locate_char_pos(&big, "é", 1),
        20_001
    );
    assert_eq!(
        Collation::Utf8mb40900AiCi.locate_char_pos(&big, "e\u{0301}", 1),
        0
    );
    assert_eq!(
        Collation::Utf8mb40900AiCi.locate_char_pos("abc", "\u{0301}", 1),
        0
    );
    assert_eq!(
        Collation::Utf8mb40900AsCs.locate_char_pos(&big, "é", 1),
        20_001
    );
    assert_eq!(
        Collation::Utf8mb40900AsCs.locate_char_pos(&big, "e\u{0301}", 1),
        0
    );
    assert_eq!(
        Collation::Utf8mb40900AsCs.locate_char_pos("abc", "\u{0301}", 1),
        0
    );

    // [A-8]: Value::Bit Ord vs Eq consistency & -NaN canonicalization
    let b4 = Value::Bit { value: 5, width: 4 };
    let b8 = Value::Bit { value: 5, width: 8 };
    assert_ne!(b4, b8);
    assert_ne!(b4.cmp(&b8), std::cmp::Ordering::Equal);
    assert_eq!(
        rustsql::types::normalize_f64(-f64::NAN).to_bits(),
        rustsql::types::normalize_f64(f64::NAN).to_bits()
    );

    // [A-9]: verify_foreign_keys across differing numeric widths/decimal
    let dir_fk = TempDirGuard::new("verify_fk_widths");
    let mut s_fk = Session::open(dir_fk.path()).unwrap();
    exec_ok(&mut s_fk, "SET foreign_key_checks = 0");
    exec_ok(
        &mut s_fk,
        "CREATE TABLE fk_wp (id INT PRIMARY KEY, d DECIMAL(10, 0) UNIQUE)",
    );
    exec_ok(
        &mut s_fk,
        "CREATE TABLE fk_wc (id INT PRIMARY KEY, pid BIGINT, pd DECIMAL(12, 2))",
    );
    exec_ok(&mut s_fk, "INSERT INTO fk_wp VALUES (42, 10)");
    exec_ok(&mut s_fk, "INSERT INTO fk_wc VALUES (1, 42, 10.00)");
    // Attach cross-width / cross-scale FKs directly in catalog (simulating legacy/imported schema)
    s_fk.with_catalog_mut(|c| {
        let store = c.persistent_store_mut().unwrap();
        let mut ov = store.begin_overlay().unwrap();
        let mut entry = store.get_entry("fk_wc").unwrap().clone();
        std::sync::Arc::make_mut(&mut entry.schema)
            .foreign_keys
            .push(rustsql::catalog::ForeignKeyDef {
                name: "fk_cross_int".to_owned(),
                columns: vec![1],
                ref_db: None,
                ref_table: "fk_wp".to_owned(),
                ref_columns: vec!["id".to_owned()],
                on_delete: rustsql::catalog::OnDeleteAction::Restrict,
                on_update: rustsql::catalog::OnDeleteAction::Restrict,
            });
        std::sync::Arc::make_mut(&mut entry.schema)
            .foreign_keys
            .push(rustsql::catalog::ForeignKeyDef {
                name: "fk_cross_dec".to_owned(),
                columns: vec![2],
                ref_db: None,
                ref_table: "fk_wp".to_owned(),
                ref_columns: vec!["d".to_owned()],
                on_delete: rustsql::catalog::OnDeleteAction::Restrict,
                on_update: rustsql::catalog::OnDeleteAction::Restrict,
            });
        let rows: Vec<Vec<Value>> = store
            .scan_rows_in_tx(Some(&ov), "fk_wc")
            .unwrap()
            .into_iter()
            .map(|(_, r)| r)
            .collect();
        let next_ai = entry.next_auto_inc;
        store
            .alter_table_rebuild_in_tx(
                &mut ov,
                "fk_wc",
                (*entry.schema).clone(),
                rows,
                next_ai,
                None,
            )
            .unwrap();
        store.commit_overlay_owned(ov).unwrap();
    });
    let viols = s_fk.with_catalog_mut(verify_foreign_keys).unwrap();
    assert!(viols.is_empty(), "unexpected FK violations: {viols:?}");
}

#[test]
fn round1_c4_c11_and_all_new_types_wire_roundtrip() {
    let srv = LoopbackServer::bind(ServerConfig::new(0, "root", "pw", "appdb")).unwrap();
    let mut c = Client::connect(srv.port(), "root", "pw", "appdb");

    // [C-4]: TIME(3) expression decimals propagated to wire text output
    let (tcols, trows) = c.query_text(
        "SELECT CAST('12:34:56.789' AS TIME(3)), COALESCE(CAST('01:02:03.456' AS TIME(3)), NULL), CURTIME(3)",
    );
    assert_eq!(tcols[0].decimals, 3);
    assert_eq!(trows[0][0].as_deref(), Some("12:34:56.789"));
    assert_eq!(tcols[1].decimals, 3);
    assert_eq!(trows[0][1].as_deref(), Some("01:02:03.456"));
    assert_eq!(tcols[2].decimals, 3);
    assert!(
        trows[0][2].as_deref().unwrap().contains('.'),
        "CURTIME(3) should include fractional digits: {:?}",
        trows[0][2]
    );

    // [C-11]: ZEROFILL column_length respects display width
    c.query_text("CREATE TABLE zfw (a INT(15) ZEROFILL, yr YEAR)");
    let (zcols, _) = c.query_text("SELECT a, yr FROM zfw");
    assert_eq!(zcols[0].column_length, 15);
    assert_ne!(zcols[1].flags & FIELD_FLAG_NUM, 0);

    // Binary wire round-trips for ALL new types
    c.query_text(
        "CREATE TABLE brt (
            tu TINYINT UNSIGNED,
            si SMALLINT,
            su SMALLINT UNSIGNED,
            mi MEDIUMINT,
            mu MEDIUMINT UNSIGNED,
            iu INT UNSIGNED,
            yr YEAR,
            bt BIT(12),
            en ENUM('low', 'med', 'high'),
            st SET('r', 'w', 'x'),
            ch CHAR(6)
        )",
    );
    let (ins_id, _, _) = c.prepare("INSERT INTO brt VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    let mut pb = Vec::new();
    pb.push(250u8); // tu
    pb.extend_from_slice(&(-1234i16).to_le_bytes()); // si
    pb.extend_from_slice(&50000u16.to_le_bytes()); // su
    pb.extend_from_slice(&(-100_000i32).to_le_bytes()); // mi
    pb.extend_from_slice(&12_345_678u32.to_le_bytes()); // mu
    pb.extend_from_slice(&3_000_000_000u32.to_le_bytes()); // iu
    pb.extend_from_slice(&2026u16.to_le_bytes()); // yr
    let bit_bytes = [0x0Au8, 0xBCu8];
    write_lenenc_int(&mut pb, bit_bytes.len() as u64);
    pb.extend_from_slice(&bit_bytes);
    write_lenenc_int(&mut pb, 3);
    pb.extend_from_slice(b"med");
    write_lenenc_int(&mut pb, 3);
    pb.extend_from_slice(b"x,r");
    write_lenenc_int(&mut pb, 4);
    pb.extend_from_slice(b"hi  ");

    c.execute_raw(
        ins_id,
        &[
            (MYSQL_TYPE_TINY, 0x80),
            (MYSQL_TYPE_SHORT, 0),
            (MYSQL_TYPE_SHORT, 0x80),
            (MYSQL_TYPE_INT24, 0),
            (MYSQL_TYPE_INT24, 0x80),
            (MYSQL_TYPE_LONG, 0x80),
            (MYSQL_TYPE_YEAR, 0),
            (MYSQL_TYPE_BIT, 0),
            (MYSQL_TYPE_ENUM, 0),
            (MYSQL_TYPE_SET, 0),
            (MYSQL_TYPE_STRING, 0),
        ],
        &pb,
    );
    let (_, brows) =
        c.query_text("SELECT tu, si, su, mi, mu, iu, yr, HEX(bt), en, st, ch FROM brt");
    assert_eq!(brows[0][0].as_deref(), Some("250"));
    assert_eq!(brows[0][1].as_deref(), Some("-1234"));
    assert_eq!(brows[0][2].as_deref(), Some("50000"));
    assert_eq!(brows[0][3].as_deref(), Some("-100000"));
    assert_eq!(brows[0][4].as_deref(), Some("12345678"));
    assert_eq!(brows[0][5].as_deref(), Some("3000000000"));
    assert_eq!(brows[0][6].as_deref(), Some("2026"));
    assert_eq!(brows[0][7].as_deref(), Some("ABC"));
    assert_eq!(brows[0][8].as_deref(), Some("med"));
    assert_eq!(brows[0][9].as_deref(), Some("r,x"));
    assert_eq!(brows[0][10].as_deref(), Some("hi"));
}

#[test]
fn round2_b_h1_concurrent_and_local_auto_inc_exhaustion_and_zero_trigger() {
    // 1. Concurrent (SharedCatalog) BIGINT UNSIGNED AUTO_INCREMENT at u64::MAX -> 1467 (no loop!)
    let dir = TempDirGuard::new("r2_ai_conc");
    let sc = SharedCatalog::open(dir.path()).unwrap();
    let mut s1 = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    let mut s2 = Session::with_shared_catalog(SessionConfig::default(), sc.clone());
    exec_ok(
        &mut s1,
        "CREATE TABLE ai_max (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, v INT)",
    );
    exec_ok(
        &mut s1,
        "INSERT INTO ai_max VALUES (18446744073709551615, 1)",
    );
    assert_err_code(&mut s2, "INSERT INTO ai_max (v) VALUES (2)", 1467);
    assert_err_code(&mut s2, "INSERT IGNORE INTO ai_max (v) VALUES (3)", 1467);
    assert_err_code(&mut s2, "REPLACE INTO ai_max (v) VALUES (4)", 1467);
    assert_err_code(
        &mut s2,
        "INSERT INTO ai_max (v) VALUES (5) ON DUPLICATE KEY UPDATE v = 6",
        1467,
    );
    // Intra-batch explicit u64::MAX followed by NULL must also fail with 1467
    exec_ok(
        &mut s1,
        "CREATE TABLE ai_batch (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, v INT)",
    );
    assert_err_code(
        &mut s1,
        "INSERT INTO ai_batch VALUES (18446744073709551615, 1), (NULL, 2)",
        1467,
    );
    assert_err_code(
        &mut s1,
        "INSERT IGNORE INTO ai_batch VALUES (18446744073709551615, 1), (NULL, 2)",
        1467,
    );
    assert_err_code(
        &mut s1,
        "INSERT INTO ai_batch VALUES (18446744073709551615, 1), (NULL, 2) ON DUPLICATE KEY UPDATE v = 9",
        1467,
    );
    // Pre-existing u64::MAX reopened from disk (empty SharedCatalog auto_inc map) hits RetryAutoInc(u64::MAX) -> 1467
    drop(s1);
    drop(s2);
    drop(sc);
    let sc_reopen = SharedCatalog::open(dir.path()).unwrap();
    let mut sr = Session::with_shared_catalog(SessionConfig::default(), sc_reopen);
    assert_err_code(&mut sr, "INSERT INTO ai_max (v) VALUES (10)", 1467);
    assert_err_code(&mut sr, "INSERT IGNORE INTO ai_max (v) VALUES (11)", 1467);
    assert_err_code(&mut sr, "REPLACE INTO ai_max (v) VALUES (12)", 1467);
    assert_err_code(
        &mut sr,
        "INSERT INTO ai_max (v) VALUES (13) ON DUPLICATE KEY UPDATE v = 14",
        1467,
    );

    // 2. Local (in-memory & persistent) IGNORE/REPLACE/UPSERT with pre-existing u64::MAX -> 1467
    //    AND inserting 0 into SMALLINT and INT UNSIGNED AUTO_INCREMENT generates ID >= 1
    for persistent in [false, true] {
        let ldir = TempDirGuard::new(if persistent { "r2_ai_lp" } else { "r2_ai_lm" });
        let mut s = if persistent {
            Session::open(ldir.path()).unwrap()
        } else {
            Session::new()
        };
        exec_ok(
            &mut s,
            "CREATE TABLE ai_u (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, v INT)",
        );
        exec_ok(&mut s, "INSERT INTO ai_u VALUES (18446744073709551615, 1)");
        assert_err_code(&mut s, "INSERT IGNORE INTO ai_u (v) VALUES (2)", 1467);
        assert_err_code(&mut s, "REPLACE INTO ai_u (v) VALUES (3)", 1467);
        assert_err_code(
            &mut s,
            "INSERT INTO ai_u (v) VALUES (4) ON DUPLICATE KEY UPDATE v = 5",
            1467,
        );

        exec_ok(
            &mut s,
            "CREATE TABLE ai_s (id SMALLINT AUTO_INCREMENT PRIMARY KEY, v VARCHAR(8))",
        );
        exec_ok(&mut s, "INSERT INTO ai_s VALUES (0, 'a'), (0, 'b')");
        assert_eq!(
            query_rows(&mut s, "SELECT id, v FROM ai_s ORDER BY id"),
            vec![
                vec![Value::SmallInt(1), Value::Text("a".to_owned())],
                vec![Value::SmallInt(2), Value::Text("b".to_owned())],
            ]
        );

        exec_ok(
            &mut s,
            "CREATE TABLE ai_iu (id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, v VARCHAR(8))",
        );
        exec_ok(&mut s, "INSERT INTO ai_iu VALUES (0, 'x'), (0, 'y')");
        assert_eq!(
            query_rows(&mut s, "SELECT id, v FROM ai_iu ORDER BY id"),
            vec![
                vec![Value::UInt(1), Value::Text("x".to_owned())],
                vec![Value::UInt(2), Value::Text("y".to_owned())],
            ]
        );
    }
}

#[test]
fn round2_b_h2_m3_m4_m5_l7_l8_and_a_l1_regressions() {
    let mut s = Session::new();

    // [R2B-H2]: UNION ... ORDER BY col & ORDER BY 1 under utf8mb4_0900_ai_ci,
    // plus CTE and derived table preserving utf8mb4_0900_ai_ci and TIME(3) FSP
    exec_ok(
        &mut s,
        "CREATE TABLE u_ci (k VARCHAR(16) COLLATE utf8mb4_0900_ai_ci, t3 TIME(3), t0 TIME)",
    );
    exec_ok(
        &mut s,
        "INSERT INTO u_ci VALUES ('b', '01:02:03.456', '01:02:03'), ('A', '04:05:06.789', '04:05:06'), ('é', '00:00:01.005', '00:00:01')",
    );
    let expected_order = vec![
        vec![Value::Text("A".to_owned())],
        vec![Value::Text("b".to_owned())],
        vec![Value::Text("é".to_owned())],
    ];
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT k FROM u_ci UNION SELECT k FROM u_ci ORDER BY k"
        ),
        expected_order
    );
    assert_eq!(
        query_rows(
            &mut s,
            "SELECT k FROM u_ci UNION SELECT k FROM u_ci ORDER BY 1"
        ),
        expected_order
    );
    // CTE preserves utf8mb4_0900_ai_ci collation and TIME(3) FSP
    let QueryOutput::Rows {
        columns: cte_cols,
        rows: cte_rows,
    } = s
        .execute_one("WITH c AS (SELECT k, t3 FROM u_ci) SELECT k, t3 FROM c WHERE k = 'a'")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        cte_cols[0].collation_id,
        Collation::Utf8mb40900AiCi.wire_id()
    );
    assert_eq!(cte_cols[1].decimals, 3);
    assert_eq!(cte_rows.len(), 1);
    assert_eq!(cte_rows[0][0], Value::Text("A".to_owned()));

    // Derived table preserves utf8mb4_0900_ai_ci collation and TIME(3) FSP
    let QueryOutput::Rows {
        columns: dt_cols,
        rows: dt_rows,
    } = s
        .execute_one("SELECT k, t3 FROM (SELECT k, t3 FROM u_ci) d WHERE k = 'e'")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        dt_cols[0].collation_id,
        Collation::Utf8mb40900AiCi.wire_id()
    );
    assert_eq!(dt_cols[1].decimals, 3);
    assert_eq!(dt_rows.len(), 1);
    assert_eq!(dt_rows[0][0], Value::Text("é".to_owned()));

    // [R2B-M3]: Outer-scope column ref preserves collation, table, and TIME(3) FSP
    let QueryOutput::Rows {
        columns: out_cols, ..
    } = s
        .execute_one("SELECT (SELECT k), (SELECT t3) FROM u_ci WHERE k = 'A'")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        out_cols[0].collation_id,
        Collation::Utf8mb40900AiCi.wire_id()
    );
    assert_eq!(out_cols[1].decimals, 3);

    // [R2B-M3]: YEAR UNION INT & BIGINT UNSIGNED UNION BIGINT
    exec_ok(&mut s, "CREATE TABLE y_t (y YEAR)");
    exec_ok(&mut s, "INSERT INTO y_t VALUES (2026)");
    exec_ok(&mut s, "CREATE TABLE i_t (i INT)");
    exec_ok(&mut s, "INSERT INTO i_t VALUES (-5)");
    let QueryOutput::Rows {
        columns: yi_cols,
        rows: yi_rows,
    } = s
        .execute_one("SELECT y FROM y_t UNION ALL SELECT i FROM i_t")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(yi_cols[0].col_type, ColumnType::Int);
    assert_eq!(yi_rows, vec![vec![Value::Int(2026)], vec![Value::Int(-5)]]);

    exec_ok(&mut s, "CREATE TABLE bu_t (u BIGINT UNSIGNED)");
    exec_ok(&mut s, "INSERT INTO bu_t VALUES (18446744073709551615)");
    exec_ok(&mut s, "CREATE TABLE bs_t (b BIGINT)");
    exec_ok(&mut s, "INSERT INTO bs_t VALUES (-7)");
    let QueryOutput::Rows {
        columns: bubs_cols,
        rows: bubs_rows,
    } = s
        .execute_one("SELECT u FROM bu_t UNION ALL SELECT b FROM bs_t")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        bubs_cols[0].col_type,
        ColumnType::Decimal {
            precision: 20,
            scale: 0
        }
    );
    assert_eq!(
        bubs_rows,
        vec![
            vec![Value::Decimal(DecimalVal::new(u64::MAX as i128, 0))],
            vec![Value::Decimal(DecimalVal::new(-7, 0))],
        ]
    );

    // [R2B-M4]: CURTIME(-1) no wrap (errors cleanly with 1064), scalar subquery TIME(3) FSP,
    // and non-time dotted string does not inflate FSP to 6
    assert_err_code(&mut s, "SELECT CURTIME(-1)", 1064);
    let QueryOutput::Rows {
        columns: sub_cols, ..
    } = s
        .execute_one("SELECT COALESCE((SELECT t3 FROM u_ci WHERE k = 'A'), NULL), COALESCE((SELECT t3 FROM u_ci WHERE k = 'A'), CAST('00:00:00' AS TIME)), TIMEDIFF(t0, 'abc.123456'), COALESCE(t0, 'abc.123456') FROM u_ci WHERE k = 'A'")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(sub_cols[0].decimals, 3);
    assert_eq!(sub_cols[1].decimals, 3);
    // MySQL 8.4 gives TIMEDIFF of a string six digits.
    assert_eq!(sub_cols[2].decimals, 6);
    assert_eq!(sub_cols[3].decimals, 0);

    // [R2B-M5]: TIMEDIFF mixed datetime + time text strings returns NULL
    assert_eq!(
        query_rows(&mut s, "SELECT TIMEDIFF('2024-01-01 12:00:00', '01:00:00')"),
        vec![vec![Value::Null]]
    );

    // [R2B-L7]: LIKE collation mixing check fires before ESCAPE NULL early return
    assert_err_code(
        &mut s,
        "SELECT 'a' COLLATE utf8mb4_0900_ai_ci LIKE 'b' COLLATE utf8mb4_bin ESCAPE NULL",
        1267,
    );

    // [R2B-L8]: View INFORMATION_SCHEMA.COLUMNS reports time(3)
    exec_ok(&mut s, "CREATE VIEW v_t3 AS SELECT t3 FROM u_ci");
    let vcols = query_rows(
        &mut s,
        "SELECT COLUMN_TYPE, DATETIME_PRECISION FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'v_t3'",
    );
    assert_eq!(
        vcols,
        vec![vec![Value::Text("time(3)".to_owned()), Value::BigInt(3)]]
    );

    // [R2A-L1]: CHAR(0) CHARACTER SET binary rejected cleanly
    assert_err_code(
        &mut s,
        "CREATE TABLE bad_cb (c CHAR(0) CHARACTER SET binary)",
        1064,
    );
}

#[test]
fn collated_ordered_writes_case_and_aggregates() {
    let dir = TempDirGuard::new("collated_order");
    for mut s in [Session::new(), Session::open(dir.path()).unwrap()] {
        exec_ok(
            &mut s,
            "CREATE TABLE t (id INT PRIMARY KEY, g INT, v VARCHAR(10) COLLATE utf8mb4_0900_ai_ci, INDEX ix(g))",
        );
        exec_ok(&mut s, "INSERT INTO t VALUES (1,1,'Z'),(2,1,'a'),(3,1,'A')");
        let a = Value::Text("a".into());
        let z = Value::Text("Z".into());
        assert_eq!(
            query_rows(&mut s, "SELECT v FROM t ORDER BY v, id"),
            vec![
                vec![a.clone()],
                vec![Value::Text("A".into())],
                vec![z.clone()]
            ]
        );
        assert_eq!(
            query_scalar(
                &mut s,
                "SELECT CASE v WHEN 'z' THEN 'ok' ELSE 'bad' END FROM t WHERE id=1"
            ),
            Value::Text("ok".into())
        );
        assert_eq!(
            query_scalar(&mut s, "SELECT GROUP_CONCAT(DISTINCT v ORDER BY 1) FROM t"),
            Value::Text("a,Z".into())
        );
        for sql in [
            "SELECT MIN(v), MAX(v) FROM t",
            "SELECT MIN(v), MAX(v) FROM t GROUP BY g ORDER BY g",
            "SELECT MIN(l.v), MAX(r.v) FROM t l JOIN t r ON l.id=r.id",
            "SELECT MIN(LOWER(l.v)), MAX(UPPER(r.v)) FROM t l JOIN t r ON l.id=r.id",
        ] {
            assert_eq!(
                query_rows(&mut s, sql),
                vec![vec![a.clone(), z.clone()]],
                "{sql}"
            );
        }
        let rows = query_rows(
            &mut s,
            "SELECT RANK() OVER(ORDER BY v), DENSE_RANK() OVER(ORDER BY v), COUNT(*) OVER(ORDER BY v), MIN(v) OVER(), MAX(v) OVER(ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM t ORDER BY id",
        );
        for (row, (rank, dense, peers)) in rows.iter().zip([(3, 2, 3), (1, 1, 2), (1, 1, 2)]) {
            assert_eq!(
                &row[..4],
                &[
                    Value::BigInt(rank),
                    Value::BigInt(dense),
                    Value::BigInt(peers),
                    a.clone()
                ]
            );
        }
        assert_eq!(rows[1][4], z);
        exec_ok(&mut s, "UPDATE t SET g=2 ORDER BY v, id LIMIT 1");
        assert_eq!(
            query_scalar(&mut s, "SELECT id FROM t WHERE g=2"),
            Value::Int(2)
        );
        exec_ok(&mut s, "DELETE FROM t ORDER BY v, id LIMIT 1");
        assert_eq!(
            query_rows(&mut s, "SELECT id FROM t ORDER BY id"),
            vec![vec![Value::Int(1)], vec![Value::Int(3)]]
        );
    }
}

#[test]
fn unsigned_join_sum_checks_each_operation() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, g INT, u BIGINT UNSIGNED)",
    );
    exec_ok(&mut s, "INSERT INTO t VALUES (1,1,1),(2,1,2)");
    for sql in [
        "SELECT SUM(l.u-r.u) FROM t l JOIN t r ON l.g=r.g",
        "SELECT SUM(l.u-r.u), MAX(l.u+1) FROM t l JOIN t r ON l.g=r.g",
    ] {
        assert_err_code(&mut s, sql, 1690);
    }
}

#[test]
fn logical_dump_preserves_set_masks_and_rejects_unsupported_float_scale() {
    let mut s = Session::new();
    // MySQL 8.4 accepts `FLOAT(M,D)`; a scale above the precision is still an error.
    assert_err_code(&mut s, "CREATE TABLE bad (v FLOAT(2,5))", 1064);
    exec_ok(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, v SET('', 'x', 'a,b'))",
    );
    exec_ok(&mut s, "INSERT INTO t VALUES (1,0),(2,1),(3,3),(4,4)");
    let sql = "SELECT v FROM t ORDER BY id";
    let rows = query_rows(&mut s, sql);
    assert!(matches!(rows[1][0], Value::Set { bits: 1, .. }));
    let dump = s.with_catalog_mut(export_logical_sql).unwrap();
    let mut restored = Session::new();
    import_logical_sql(&mut restored, &dump).unwrap();
    assert_eq!(query_rows(&mut restored, sql), rows);
}

#[test]
fn logical_dump_preserves_binary_table_in_case_insensitive_database() {
    let mut s = Session::new();
    exec_ok(
        &mut s,
        "ALTER DATABASE `default` DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
    );
    exec_ok(
        &mut s,
        "CREATE TABLE exact_keys (k VARCHAR(10) PRIMARY KEY) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
    );
    exec_ok(&mut s, "INSERT INTO exact_keys VALUES ('A'),('a')");
    let dump = s.with_catalog_mut(export_logical_sql).unwrap();
    let mut restored = Session::new();
    import_logical_sql(&mut restored, &dump).unwrap();
    assert_eq!(
        query_scalar(&mut restored, "SELECT COUNT(*) FROM exact_keys WHERE k='a'"),
        Value::BigInt(1)
    );
    assert_eq!(
        query_rows(&mut restored, "SELECT k FROM exact_keys ORDER BY k"),
        vec![vec![Value::Text("A".into())], vec![Value::Text("a".into())]]
    );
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
fn verify_rejects_forward_foreign_keys_with_mismatched_collations() {
    let dir = TempDirGuard::new("fk_status");
    let mut s = Session::open(dir.path()).unwrap();
    exec_ok(&mut s, "SET foreign_key_checks=0");
    exec_ok(
        &mut s,
        "CREATE TABLE child (id INT PRIMARY KEY, p VARCHAR(10) COLLATE utf8mb4_0900_ai_ci, FOREIGN KEY(p) REFERENCES parent(id))",
    );
    let definition = "(id VARCHAR(10) COLLATE utf8mb4_bin PRIMARY KEY)";
    assert_err_code(&mut s, &format!("CREATE TABLE parent {definition}"), 3780);
    create_as_an_older_version(&mut s, "parent", definition);
    exec_ok(&mut s, "INSERT INTO parent VALUES ('a')");
    exec_ok(&mut s, "INSERT INTO child VALUES (1, 'A')");
    exec_ok(&mut s, "SET foreign_key_checks=1");
    assert_eq!(
        s.with_catalog_mut(verify_foreign_keys).unwrap_err().errno,
        3780
    );
    drop(s);
    let report = rustsql::admin::status_report(dir.path()).unwrap();
    assert!(!report.healthy);
    assert!(report.error.as_deref().unwrap().contains("incompatible"));
    for command in ["status", "doctor", "check"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_rustsql"))
            .args([command, "--data-dir"])
            .arg(dir.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{command}: {output:?}");
    }
}
