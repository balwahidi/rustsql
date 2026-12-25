//! Databases with the character sets `latin1`, `ascii` and `utf8mb3`, their collations in
//! expressions, and the character set of a result. Every expected value was read from MySQL 8.4,
//! whose default collation is `utf8mb4_0900_ai_ci` where it is `utf8mb4_bin` here.

mod ddl_support;

use ddl_support::*;
use rustsql::{Catalog, Session};

fn definition(s: &mut Session, of: &str) -> String {
    let text = rows(s, &format!("SHOW CREATE {of}"));
    text.split_once(',').unwrap().1.to_owned()
}

fn collations(s: &mut Session, table: &str) -> String {
    rows(
        s,
        &format!(
            "SELECT COLUMN_NAME, CHARACTER_SET_NAME, COLLATION_NAME FROM \
             INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = '{table}' ORDER BY ORDINAL_POSITION"
        ),
    )
}

#[test]
fn a_database_has_one_of_the_character_sets() {
    on_each_backend("db_charsets", |s| {
        for (options, shown) in [
            ("CHARACTER SET latin1", "latin1"),
            ("CHARACTER SET = ascii", "ascii"),
            ("CHARSET utf8mb3", "utf8mb3"),
            ("COLLATE latin1_bin", "latin1 COLLATE latin1_bin"),
            (
                "COLLATE latin1_general_ci CHARSET latin1",
                "latin1 COLLATE latin1_general_ci",
            ),
            (
                "COLLATE utf8mb3_unicode_ci",
                "utf8mb3 COLLATE utf8mb3_unicode_ci",
            ),
            ("COLLATE latin1_bin COLLATE latin1_swedish_ci", "latin1"),
            ("CHARACTER SET binary", "binary"),
        ] {
            run(s, &format!("CREATE DATABASE l {options}"));
            assert_eq!(
                definition(s, "DATABASE l"),
                format!("CREATE DATABASE `l` /*!40100 DEFAULT CHARACTER SET {shown} */"),
                "{options}"
            );
            run(s, "DROP DATABASE l");
        }
        let conflict = "Conflicting declarations: 'CHARACTER SET latin1' and 'CHARACTER SET ascii'";
        for options in [
            "CHARACTER SET latin1 CHARACTER SET ascii",
            "COLLATE latin1_bin CHARACTER SET ascii",
        ] {
            assert_eq!(
                error(s, &format!("CREATE DATABASE l {options}")),
                (1302, conflict.to_owned())
            );
        }
        assert_eq!(
            error(
                s,
                "CREATE DATABASE l CHARACTER SET latin1 COLLATE ascii_bin"
            ),
            (
                1253,
                "COLLATION 'ascii_bin' is not valid for CHARACTER SET 'latin1'".to_owned()
            )
        );
        assert_eq!(error(s, "CREATE DATABASE l CHARSET nosuch").0, 1115);
        assert_eq!(error(s, "CREATE DATABASE l COLLATE nosuch").0, 1273);
    });
}

#[test]
fn old_names_of_character_sets_give_a_warning() {
    on_each_backend("db_charset_warnings", |s| {
        run(s, "CREATE DATABASE l CHARACTER SET utf8mb3");
        assert_eq!(
            warnings(s),
            "Warning,1287,'utf8mb3' is deprecated and will be removed in a future release. \
             Please use utf8mb4 instead"
        );
        run(s, "ALTER DATABASE l CHARACTER SET utf8");
        assert!(warnings(s).starts_with("Warning,3719,'utf8' is currently an alias"));
        run(s, "ALTER DATABASE l COLLATE utf8mb3_bin");
        assert!(warnings(s).starts_with("Warning,3778,'utf8mb3_bin' is a collation of the"));
        run(s, "ALTER DATABASE l COLLATE latin1_bin");
        assert_eq!(warnings(s), "");
    });
}

#[test]
fn tables_take_the_character_set_of_their_database() {
    on_each_backend("db_charset_tables", |s| {
        run(s, "CREATE DATABASE l CHARACTER SET latin1");
        run(s, "USE l");
        run(
            s,
            "CREATE TABLE t (a VARCHAR(9), b TEXT, c CHAR(3) CHARACTER SET utf8mb4, n INT)",
        );
        let of_t = "a,latin1,latin1_swedish_ci;b,latin1,latin1_swedish_ci;\
                    c,utf8mb4,utf8mb4_bin;n,NULL,NULL";
        assert_eq!(collations(s, "t"), of_t);
        run(s, "INSERT INTO t VALUES ('é€', 'x', '😀', 1)");
        assert_eq!(rows(s, "SELECT a, c FROM t WHERE a = 'É€'"), "é€,😀");
        assert_eq!(error(s, "INSERT INTO t (a) VALUES ('ł')").0, 1366);
        run(s, "CREATE TABLE u (a VARCHAR(9)) CHARACTER SET utf8mb4");
        assert_eq!(collations(s, "u"), "a,utf8mb4,utf8mb4_bin");
        run(s, "CREATE TABLE v AS SELECT a, 'q' q, UPPER(a) w FROM t");
        assert_eq!(
            collations(s, "v"),
            "a,latin1,latin1_swedish_ci;q,utf8mb4,utf8mb4_bin;w,latin1,latin1_swedish_ci"
        );
        assert_eq!(
            rows(
                s,
                "SELECT TABLE_NAME, TABLE_COLLATION FROM INFORMATION_SCHEMA.TABLES WHERE \
                 TABLE_SCHEMA = 'l' ORDER BY 1"
            ),
            "t,latin1_swedish_ci;u,utf8mb4_bin;v,latin1_swedish_ci"
        );
        assert_eq!(
            rows(
                s,
                "SELECT DEFAULT_CHARACTER_SET_NAME, DEFAULT_COLLATION_NAME FROM \
                 INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = 'l'"
            ),
            "latin1,latin1_swedish_ci"
        );
        assert_eq!(
            rows(s, "SELECT @@character_set_database, @@collation_database"),
            "latin1,latin1_swedish_ci"
        );
        // A column with `utf8mb4` in a table with `latin1`.
        run(
            s,
            "CREATE TABLE y (a CHAR(3) CHARACTER SET utf8mb4, b CHAR(3)) CHARACTER SET latin1",
        );
        run(
            s,
            "ALTER TABLE y ADD c TEXT CHARACTER SET utf8mb4, MODIFY b CHAR(4) CHARACTER SET utf8mb4",
        );
        run(s, "INSERT INTO y VALUES ('ł', '😀', 'ż')");
        assert_eq!(
            collations(s, "y"),
            "a,utf8mb4,utf8mb4_bin;b,utf8mb4,utf8mb4_bin;c,utf8mb4,utf8mb4_bin"
        );
        assert!(
            definition(s, "TABLE y")
                .contains("`b` char(4) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin DEFAULT NULL")
        );
        // Another default is for tables that are created later.
        run(s, "ALTER DATABASE COLLATE ascii_bin");
        assert_eq!(collations(s, "t"), of_t);
        run(s, "CREATE TABLE w (a VARCHAR(9))");
        assert_eq!(collations(s, "w"), "a,ascii,ascii_bin");
        assert_eq!(error(s, "INSERT INTO w VALUES ('é')").0, 1366);
        run(s, "CREATE TEMPORARY TABLE x (a VARCHAR(9))");
        assert_eq!(rows(s, "SELECT COLLATION(MAX(a)) FROM x"), "ascii_bin");
    });
}

#[test]
fn the_character_set_of_a_database_is_kept() {
    let dir = TempDir::new("db_charset_kept");
    {
        let mut s = session(&shared(&dir));
        run(&mut s, "CREATE DATABASE l CHARACTER SET latin1");
        run(&mut s, "CREATE DATABASE m COLLATE utf8mb3_unicode_ci");
        run(&mut s, "CREATE DATABASE n COLLATE utf8mb4_unicode_ci");
        run(&mut s, "CREATE DATABASE o CHARACTER SET ascii");
        run(&mut s, "DROP DATABASE o");
        run(&mut s, "CREATE DATABASE o");
    }
    for _ in 0..2 {
        let mut s = session(&shared(&dir));
        assert_eq!(
            rows(
                &mut s,
                "SELECT SCHEMA_NAME, DEFAULT_COLLATION_NAME FROM INFORMATION_SCHEMA.SCHEMATA \
                 WHERE SCHEMA_NAME IN ('l', 'm', 'n', 'o') ORDER BY 1"
            ),
            "l,latin1_swedish_ci;m,utf8mb3_unicode_ci;n,utf8mb4_unicode_ci;o,utf8mb4_bin"
        );
        run(&mut s, "USE l");
        run(&mut s, "CREATE TABLE t (a VARCHAR(9))");
        assert_eq!(collations(&mut s, "t"), "a,latin1,latin1_swedish_ci");
        run(&mut s, "DROP TABLE t");
    }
    let mut catalog = Catalog::open(dir.0.to_str().unwrap()).unwrap();
    let dump = rustsql::admin::export_logical_sql(&mut catalog).unwrap();
    let copy = TempDir::new("db_charset_copy");
    let s = &mut session(&shared(&copy));
    rustsql::admin::import_logical_sql(s, &dump).unwrap();
    assert_eq!(
        rows(
            s,
            "SELECT SCHEMA_NAME, DEFAULT_COLLATION_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE \
             SCHEMA_NAME IN ('l', 'm', 'n', 'o') ORDER BY 1"
        ),
        "l,latin1_swedish_ci;m,utf8mb3_unicode_ci;n,utf8mb4_unicode_ci;o,utf8mb4_bin"
    );
}

#[test]
fn a_collation_has_to_belong_to_the_character_set() {
    on_each_backend("collate_charset", |s| {
        run(
            s,
            "CREATE TABLE t (l VARCHAR(9) CHARACTER SET latin1, a VARCHAR(9) CHARACTER SET ascii, \
             u VARCHAR(9) CHARACTER SET utf8mb3, m VARCHAR(9))",
        );
        run(
            s,
            "INSERT INTO t VALUES ('b', 'b', 'b', 'b'), ('B', 'B', 'B', 'B')",
        );
        let count = |s: &mut Session, condition: &str| {
            rows(s, &format!("SELECT COUNT(*) FROM t WHERE {condition}"))
        };
        assert_eq!(count(s, "l = 'b'"), "2");
        assert_eq!(count(s, "l COLLATE latin1_bin = 'b'"), "1");
        assert_eq!(count(s, "l = 'b' COLLATE utf8mb4_bin"), "1");
        assert_eq!(count(s, "a COLLATE ascii_bin LIKE 'b%'"), "1");
        assert_eq!(count(s, "u COLLATE utf8mb3_bin IN ('b', 'c')"), "1");
        assert_eq!(
            count(s, "UPPER(CONCAT(l, 'x')) COLLATE latin1_bin = 'BX'"),
            "2"
        );
        assert_eq!(
            count(s, "CONVERT(m USING latin1) COLLATE latin1_general_ci = 'b'"),
            "2"
        );
        assert_eq!(
            count(
                s,
                "CAST(m AS CHAR CHARACTER SET ascii) COLLATE ascii_general_ci = 'b'"
            ),
            "2"
        );
        assert_eq!(count(s, "l = _latin1'b' COLLATE latin1_bin"), "1");
        assert_eq!(
            error(s, "SELECT m = _latin1'b' COLLATE latin1_bin FROM t").0,
            1267
        );
        assert_eq!(
            rows(s, "SELECT l FROM t ORDER BY l COLLATE latin1_bin"),
            "B;b"
        );
        assert_eq!(
            rows(
                s,
                "SELECT COUNT(*) FROM t GROUP BY l COLLATE latin1_general_ci"
            ),
            "2"
        );
        let refused = |collation: &str, charset: &str| {
            let text =
                format!("COLLATION '{collation}' is not valid for CHARACTER SET '{charset}'");
            (1253, text)
        };
        for (expr, collation, charset) in [
            ("l", "utf8mb4_bin", "latin1"),
            ("m", "latin1_bin", "utf8mb4"),
            ("a", "latin1_bin", "ascii"),
            ("u", "utf8mb4_unicode_ci", "utf8mb3"),
            ("CONCAT(l, m)", "latin1_bin", "utf8mb4"),
            ("'a'", "latin1_bin", "utf8mb4"),
            ("CONVERT(m USING latin1)", "ascii_bin", "latin1"),
        ] {
            let sql = format!("SELECT {expr} COLLATE {collation} FROM t");
            assert_eq!(error(s, &sql), refused(collation, charset), "{sql}");
        }
        assert_eq!(error(s, "SELECT m COLLATE nosuch FROM t").0, 1273);
        assert_eq!(
            error(s, "CREATE VIEW v AS SELECT l COLLATE utf8mb4_bin c FROM t"),
            refused("utf8mb4_bin", "latin1")
        );
        run(
            s,
            "CREATE VIEW v AS SELECT l COLLATE latin1_bin c, 'a' COLLATE utf8mb4_bin d FROM t",
        );
        run(s, "SET NAMES latin1");
        assert_eq!(error(s, "SELECT 'a' COLLATE utf8mb4_bin").0, 1253);
        assert_eq!(rows(s, "SELECT 'a' COLLATE latin1_bin = 'A'"), "0");
        assert_eq!(rows(s, "SELECT COUNT(*) FROM v WHERE c = 'b'"), "1");
        run(s, "SET NAMES utf8mb4");
    });
}

#[test]
fn columns_of_two_character_sets_are_compared_in_the_wider_one() {
    on_each_backend("two_charsets", |s| {
        run(
            s,
            "CREATE TABLE t (l VARCHAR(9) CHARACTER SET latin1, a VARCHAR(9) CHARACTER SET ascii, \
             u VARCHAR(9) CHARACTER SET utf8mb3, m VARCHAR(9) COLLATE utf8mb4_bin, \
             g VARCHAR(9) COLLATE latin1_general_ci)",
        );
        run(s, "INSERT INTO t VALUES ('é', 'e', 'é', 'é', 'é')");
        assert_eq!(
            rows(
                s,
                "SELECT COLLATION(CONCAT(l, m)), COLLATION(CONCAT(l, a)), COLLATION(CONCAT(l, u)), \
                 COLLATION(CONCAT(a, 'x')), COLLATION(CONCAT(l, g)), COERCIBILITY(CONCAT(l, g)), \
                 COLLATION(CONVERT(m USING ascii)), COLLATION(CONVERT(m USING utf8mb3)) FROM t"
            ),
            "utf8mb4_bin,latin1_swedish_ci,utf8mb3_general_ci,ascii_general_ci,latin1_bin,1,\
             ascii_general_ci,utf8mb3_general_ci"
        );
        assert_eq!(rows(s, "SELECT l = m, l = u, l = a FROM t"), "1,1,1");
        assert_eq!(error(s, "SELECT l = g FROM t").0, 1267);
        assert_eq!(error(s, "SELECT l COLLATE latin1_bin = m FROM t").0, 1267);
        assert_eq!(rows(s, "SELECT a = l COLLATE latin1_bin FROM t"), "0");
    });
}

#[test]
fn a_result_has_the_character_set_of_its_arguments() {
    on_each_backend("result_charset", |s| {
        run(
            s,
            "CREATE TABLE t (l VARCHAR(9) CHARACTER SET latin1, a VARCHAR(9) CHARACTER SET ascii, \
             m VARCHAR(9))",
        );
        run(
            s,
            "CREATE VIEW v AS SELECT UPPER(l) c1, LOWER(a) c2, CONCAT(l, 1) c3, TRIM(l) c4, \
             SUBSTRING(l, 2) c5, IFNULL(l, 'x') c6, COALESCE(a, l) c7, IF(1, l, m) c8, \
             REPLACE(l, 'a', 'b') c9, HEX(l) c10, CONCAT(1) c11, CONVERT(m USING latin1) c12, \
             CAST(m AS CHAR CHARACTER SET ascii) c13, (SELECT MAX(l) FROM t) c14 FROM t",
        );
        let latin1 = "latin1,latin1_swedish_ci";
        let (ascii, utf8mb4) = ("ascii,ascii_general_ci", "utf8mb4,utf8mb4_bin");
        let expected: Vec<String> = [
            latin1, ascii, latin1, latin1, latin1, latin1, latin1, utf8mb4, latin1, utf8mb4,
            utf8mb4, latin1, ascii, latin1,
        ]
        .iter()
        .zip(1..)
        .map(|(of, n)| format!("c{n},{of}"))
        .collect();
        assert_eq!(collations(s, "v"), expected.join(";"));
        run(
            s,
            "CREATE VIEW w AS SELECT MAX(l) x, GROUP_CONCAT(a) y FROM t",
        );
        assert_eq!(
            collations(s, "w"),
            "x,latin1,latin1_swedish_ci;y,ascii,ascii_general_ci"
        );
        run(
            s,
            "CREATE VIEW x AS SELECT l AS c FROM t UNION SELECT a FROM t",
        );
        assert_eq!(collations(s, "x"), "c,latin1,latin1_swedish_ci");
        run(
            s,
            "CREATE VIEW y AS SELECT l AS c FROM t UNION SELECT m FROM t",
        );
        assert_eq!(collations(s, "y"), "c,utf8mb4,utf8mb4_bin");
        run(
            s,
            "CREATE TABLE z AS SELECT UPPER(l) x, CONCAT(a, 'q') y FROM t",
        );
        assert_eq!(
            collations(s, "z"),
            "x,latin1,latin1_swedish_ci;y,ascii,ascii_general_ci"
        );
    });
}

#[test]
fn latin1_pairs_fewer_letters() {
    on_each_backend("latin1_case", |s| {
        run(
            s,
            "CREATE TABLE t (l VARCHAR(20) CHARACTER SET latin1, m VARCHAR(20))",
        );
        run(
            s,
            "INSERT INTO t VALUES ('µÿšœžƒéþß', 'µÿšœžƒéþß'), ('ŠŒŽŸÉÞ', 'ŠŒŽŸÉÞ')",
        );
        assert_eq!(
            rows(s, "SELECT UPPER(l), UPPER(m) FROM t LIMIT 1"),
            "µÿšœžƒÉÞß,ΜŸŠŒŽƑÉÞß"
        );
        assert_eq!(
            rows(s, "SELECT LOWER(l), LOWER(m) FROM t LIMIT 1 OFFSET 1"),
            "ŠŒŽŸéþ,šœžÿéþ"
        );
        assert_eq!(
            rows(
                s,
                "SELECT UPPER(CONVERT(m USING latin1)), UPPER(CONCAT(l, m)) FROM t LIMIT 1"
            ),
            "µÿšœžƒÉÞß,ΜŸŠŒŽƑÉÞßΜŸŠŒŽƑÉÞß"
        );
        assert_eq!(rows(s, "SELECT COUNT(*) FROM t WHERE UPPER(l) = l"), "2");
    });
}

#[test]
fn an_introducer_says_what_the_bytes_are() {
    on_each_backend("introducer", |s| {
        assert_eq!(
            rows(
                s,
                "SELECT _latin1 x'E980', CHAR_LENGTH(_latin1 x'E980'), _utf8mb4 x'C3A9', \
                 _latin1 0xE9, _latin1 b'11101001', _latin1 x'E9' COLLATE latin1_bin, \
                 _latin1 x'E9' = 'é', _binary x'E9' = 'é', _ascii x'41FF'"
            ),
            "é€,2,é,é,é,é,1,0,A?"
        );
        assert_eq!(
            rows(
                s,
                "SELECT CONVERT('é€ł' USING latin1), CONVERT('é€' USING ascii)"
            ),
            "é€?,??"
        );
        run(
            s,
            "CREATE TABLE n AS SELECT _latin1 x'E9', _utf8mb4 x'41' AS b",
        );
        assert_eq!(
            rows(
                s,
                "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_NAME = 'n'"
            ),
            "_latin1 x'E9';b"
        );
        for (sql, message) in [
            (
                "SELECT _utf8mb4 x'FF'",
                "Invalid utf8mb4 character string: 'FF'",
            ),
            (
                "SELECT _utf8mb3 x'41F09F9880'",
                "Invalid utf8mb3 character string: 'F09F98'",
            ),
        ] {
            assert_eq!(error(s, sql), (1300, message.to_owned()));
        }
    });
}
