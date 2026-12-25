//! Comments of tables, columns and indexes in `INFORMATION_SCHEMA` and `SHOW`, the order of indexes,
//! and the lists of character sets and collations. Every expected value was read from MySQL 8.4,
//! apart from what `RustSQL` does differently on purpose, as said where it does.

mod ddl_support;

use ddl_support::*;
use rustsql::{QueryOutput, Session};

const COLUMN_COMMENTS: &str = "SELECT COLUMN_NAME, COLUMN_COMMENT FROM INFORMATION_SCHEMA.COLUMNS \
     WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME =";
const INDEX_COMMENTS: &str = "SELECT INDEX_NAME, SEQ_IN_INDEX, INDEX_COMMENT \
     FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME =";

fn column_comments(s: &mut Session, table: &str) -> String {
    rows(
        s,
        &format!("{COLUMN_COMMENTS} '{table}' ORDER BY ORDINAL_POSITION"),
    )
}

fn index_comments(s: &mut Session, table: &str) -> String {
    rows(
        s,
        &format!("{INDEX_COMMENTS} '{table}' ORDER BY LOWER(INDEX_NAME), SEQ_IN_INDEX"),
    )
}

fn table_comments(s: &mut Session) -> String {
    rows(
        s,
        "SELECT TABLE_NAME, TABLE_COMMENT FROM INFORMATION_SCHEMA.TABLES \
         WHERE TABLE_SCHEMA = DATABASE() ORDER BY TABLE_NAME",
    )
}

/// The columns `picked` of what a `SHOW` statement gives.
fn shown(s: &mut Session, sql: &str, picked: &[&str]) -> String {
    let QueryOutput::Rows { columns, rows } = run(s, sql) else {
        panic!("{sql}: no rows");
    };
    let at: Vec<usize> = picked
        .iter()
        .map(|name| columns.iter().position(|c| c.name == *name).unwrap())
        .collect();
    rows.iter()
        .map(|row| {
            let row: Vec<String> = at.iter().map(|&i| row[i].to_string()).collect();
            row.join(",")
        })
        .collect::<Vec<_>>()
        .join(";")
}

#[test]
fn comments_are_in_information_schema_and_show() {
    on_each_backend("comments", |s| {
        run(
            s,
            "CREATE TABLE t (id INT PRIMARY KEY COMMENT 'the \"key\" it''s', \
             v VARCHAR(20) COMMENT 'é', w INT, KEY kv (v, w) COMMENT 'index v', \
             UNIQUE KEY uw (w) COMMENT 'one w', KEY fx ((w + 1)) COMMENT 'computed') \
             COMMENT = 'table t; it''s'",
        );
        run(
            s,
            "CREATE TABLE p (a INT, b INT, PRIMARY KEY (a, b) COMMENT 'both')",
        );
        assert_eq!(column_comments(s, "t"), "id,the \"key\" it's;v,é;w,");
        assert_eq!(
            index_comments(s, "t"),
            "fx,1,computed;kv,1,index v;kv,2,index v;PRIMARY,1,;uw,1,one w"
        );
        assert_eq!(index_comments(s, "p"), "PRIMARY,1,both;PRIMARY,2,both");
        assert_eq!(table_comments(s), "p,;t,table t; it's");
        let status = "SHOW TABLE STATUS LIKE 't'";
        assert_eq!(shown(s, status, &["Name", "Comment"]), "t,table t; it's");
        assert_eq!(
            shown(s, "SHOW INDEX FROM t", &["Key_name", "Index_comment"]),
            "PRIMARY,;uw,one w;kv,index v;kv,index v;fx,computed"
        );

        run(
            s,
            "ALTER TABLE t COMMENT 'new', MODIFY v VARCHAR(20) COMMENT 'changed', \
             RENAME INDEX kv TO kv2, DROP PRIMARY KEY, ADD PRIMARY KEY (id) COMMENT 'pk now', \
             ADD KEY later (id) COMMENT 'altered in'",
        );
        run(s, "CREATE INDEX made ON t (v) COMMENT 'made later'");
        assert_eq!(column_comments(s, "t"), "id,the \"key\" it's;v,changed;w,");
        let after = "fx,1,computed;kv2,1,index v;kv2,2,index v;later,1,altered in;\
             made,1,made later;PRIMARY,1,pk now;uw,1,one w";
        assert_eq!(index_comments(s, "t"), after);

        run(s, "CREATE TABLE l LIKE t");
        run(s, "CREATE TABLE q COMMENT 'copied' AS SELECT id, v FROM t");
        assert_eq!(index_comments(s, "l"), after);
        assert_eq!(column_comments(s, "q"), "id,the \"key\" it's;v,changed");
        run(s, "ALTER TABLE t COMMENT ''");
        assert_eq!(table_comments(s), "l,new;p,;q,copied;t,");
    });
}

#[test]
fn a_temporary_table_shows_its_comments() {
    on_each_backend("comments_temp", |s| {
        run(
            s,
            "CREATE TEMPORARY TABLE t (a INT COMMENT 'the a', KEY k (a) COMMENT 'by a') \
             COMMENT 'temp'",
        );
        let columns = shown(s, "SHOW FULL COLUMNS FROM t", &["Field", "Comment"]);
        assert_eq!(columns, "a,the a");
        let indexes = shown(s, "SHOW INDEX FROM t", &["Key_name", "Index_comment"]);
        assert_eq!(indexes, "k,by a");
    });
}

#[test]
fn a_view_shows_the_comments_of_table_columns() {
    on_each_backend("comments_views", |s| {
        run(
            s,
            "CREATE TABLE a (id INT PRIMARY KEY COMMENT 'ca', \
             v VARCHAR(10) CHARACTER SET latin1 COMMENT 'va', d INT COMMENT 'dd')",
        );
        run(
            s,
            "CREATE TABLE b (id INT PRIMARY KEY COMMENT 'cb', w INT COMMENT 'wb')",
        );
        for (view, query, comments) in [
            (
                "v1",
                "SELECT id AS x, v, id + 1 AS e, (d) AS p FROM a",
                "x,ca;v,va;e,;p,dd",
            ),
            ("v2", "SELECT * FROM v1", "x,ca;v,va;e,;p,dd"),
            (
                "v3 (c1, c2, c3)",
                "SELECT a.id, b.id, w FROM a LEFT JOIN b ON a.id = b.id",
                "c1,ca;c2,cb;c3,wb",
            ),
            (
                "v4",
                "SELECT q.id, q.v FROM (SELECT id, v FROM a) q",
                "id,ca;v,va",
            ),
            ("v5", "SELECT id FROM a UNION SELECT id FROM b", "id,"),
            (
                "v6",
                "SELECT d, MIN(id) AS m, COUNT(v) AS n FROM a GROUP BY d",
                "d,dd;m,ca;n,",
            ),
            (
                "v7",
                "WITH c AS (SELECT id, v FROM a) SELECT id, v FROM c",
                "id,ca;v,va",
            ),
            (
                "v8",
                "SELECT (SELECT id FROM a LIMIT 1) AS s, 'x' AS l",
                "s,;l,",
            ),
            ("v9", "SELECT id FROM a JOIN b USING (id)", "id,ca"),
        ] {
            run(s, &format!("CREATE VIEW {view} AS {query}"));
            let name = view.split(' ').next().unwrap();
            assert_eq!(column_comments(s, name), comments, "{view}");
            let shown = shown(
                s,
                &format!("SHOW FULL COLUMNS FROM {name}"),
                &["Field", "Comment"],
            );
            assert_eq!(shown, comments, "{view}");
        }
        let charset = "SELECT CHARACTER_SET_NAME, COLLATION_NAME, CHARACTER_OCTET_LENGTH \
             FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() \
             AND TABLE_NAME = 'v4' AND COLUMN_NAME = 'v'";
        assert_eq!(rows(s, charset), "latin1,latin1_swedish_ci,10");
        run(s, "CREATE TABLE q AS SELECT x, v FROM v1");
        assert_eq!(column_comments(s, "q"), "x,ca;v,va");

        // The comment is that of now, and a view that lost a column says so.
        run(
            s,
            "ALTER TABLE a MODIFY id INT COMMENT 'later', DROP COLUMN d",
        );
        assert_eq!(column_comments(s, "v3"), "c1,later;c2,cb;c3,wb");
        let views = rows(
            s,
            "SELECT TABLE_NAME, TABLE_COMMENT LIKE 'View ''%.v_'' references invalid table(s) or \
             column(s) or function(s) or definer/invoker of view lack rights to use them' \
             FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = DATABASE() \
             AND TABLE_NAME LIKE 'v%' ORDER BY TABLE_NAME",
        );
        assert_eq!(views, "v1,1;v2,1;v3,0;v4,0;v5,0;v6,1;v7,0;v8,0;v9,0");
    });
}

#[test]
fn a_comment_has_a_longest_length() {
    let long = "é".repeat(1025);
    let longer = "é".repeat(2049);
    let table = |name: &str| {
        let message = format!("Comment for table '{name}' is too long (max = 2048)");
        (1628, message)
    };
    let field = |name: &str| {
        let message = format!("Comment for field '{name}' is too long (max = 1024)");
        (1629, message)
    };
    let index = |name: &str| {
        let message = format!("Comment for index '{name}' is too long (max = 1024)");
        (1688, message)
    };
    on_each_backend("comments_length", |s| {
        let fits = "é".repeat(1024);
        run(
            s,
            &format!(
                "CREATE TABLE x (a INT COMMENT '{fits}', KEY k (a) COMMENT '{fits}') \
                 COMMENT '{fits}{fits}'"
            ),
        );
        let all =
            format!("(a INT COMMENT '{long}', b INT, KEY (b) COMMENT '{long}') COMMENT '{longer}'");
        for (sql, expected) in [
            (format!("CREATE TABLE y {all}"), table("y")),
            (
                format!("CREATE TABLE y (a INT COMMENT '{long}', KEY (a) COMMENT '{long}')"),
                field("a"),
            ),
            (
                format!("CREATE TEMPORARY TABLE x (a INT COMMENT '{long}')"),
                field("a"),
            ),
            (
                format!("CREATE TABLE y (a INT, KEY (a) COMMENT '{long}')"),
                index("a"),
            ),
            (
                format!("CREATE TABLE y (a INT, PRIMARY KEY (a) COMMENT '{long}')"),
                index("PRIMARY"),
            ),
            (format!("ALTER TABLE x COMMENT '{longer}'"), table("x")),
            (
                format!("ALTER TABLE x CHANGE a c INT COMMENT '{long}'"),
                field("c"),
            ),
            (
                format!("ALTER TABLE x ADD c INT COMMENT '{long}'"),
                field("c"),
            ),
            (
                format!("ALTER TABLE x ADD PRIMARY KEY (a) COMMENT '{long}'"),
                index("PRIMARY"),
            ),
            (
                format!("CREATE INDEX z ON x (a) COMMENT '{long}'"),
                index("z"),
            ),
        ] {
            assert_eq!(error(s, &sql), expected);
        }
        // Other errors come first.
        assert_eq!(error(s, &format!("CREATE TABLE x {all}")).0, 1050);
        let modify = format!("ALTER TABLE x MODIFY nope INT COMMENT '{long}'");
        assert_eq!(error(s, &modify).0, 1054);
        let alter = format!("ALTER TABLE nope COMMENT '{longer}'");
        assert_eq!(error(s, &alter).0, 1146);

        run(s, "SET sql_mode = ''");
        let warned = |expected: &[(u16, String)]| {
            let lines: Vec<String> = expected
                .iter()
                .map(|(code, message)| format!("Warning,{code},{message}"))
                .collect();
            lines.join(";")
        };
        run(s, &format!("CREATE TABLE y {all}"));
        assert_eq!(warnings(s), warned(&[table("y"), field("a"), index("b")]));
        run(
            s,
            &format!("ALTER TABLE y ADD c INT COMMENT '{long}', COMMENT '{longer}'"),
        );
        assert_eq!(warnings(s), warned(&[table("y"), field("c")]));
        run(s, &format!("CREATE INDEX z ON y (c) COMMENT '{long}'"));
        assert_eq!(warnings(s), warned(&[index("z")]));
        run(
            s,
            &format!("CREATE TEMPORARY TABLE y (a INT COMMENT '{long}')"),
        );
        assert_eq!(warnings(s), warned(&[field("a")]));
        run(s, "DROP TEMPORARY TABLE y");
        let of = |what: &str, from: &str| {
            format!(
                "SELECT CHAR_LENGTH({what}) FROM INFORMATION_SCHEMA.{from} \
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'y'"
            )
        };
        assert_eq!(rows(s, &of("TABLE_COMMENT", "TABLES")), "2048");
        let columns = of("COLUMN_COMMENT", "COLUMNS") + " ORDER BY ORDINAL_POSITION";
        assert_eq!(rows(s, &columns), "1024;0;1024");
        assert_eq!(rows(s, &of("INDEX_COMMENT", "STATISTICS")), "1024;1024");
    });
}

#[test]
fn indexes_are_listed_as_in_mysql() {
    on_each_backend("index_order", |s| {
        run(
            s,
            "CREATE TABLE s1 (a INT NOT NULL, b VARCHAR(20), g INT AS (a + 1), \
             h INT AS (a + 2) STORED, KEY k1 (g), FULLTEXT KEY f (b), KEY k2 (a), \
             KEY k3 ((a + 1)), KEY k4 (h), UNIQUE KEY v1 (g), UNIQUE KEY p (b(3)), \
             UNIQUE KEY n (b), UNIQUE KEY z (a), UNIQUE KEY y (a, b))",
        );
        let expected = "z,a,0;n,b,0;y,a,0;y,b,0;v1,g,0;p,b,0;k2,a,1;k4,h,1;k1,g,1;k3,NULL,1;f,b,1";
        let index = "SHOW INDEX FROM s1";
        let columns = ["Key_name", "Column_name", "Non_unique"];
        assert_eq!(shown(s, index, &columns), expected);
        let ddl = rows(s, "SHOW CREATE TABLE s1");
        let keys: Vec<&str> = ddl
            .lines()
            .filter(|line| line.contains("KEY `"))
            .map(|line| line.split('`').nth(1).unwrap())
            .collect();
        assert_eq!(
            keys,
            ["z", "n", "y", "v1", "p", "k2", "k4", "k1", "k3", "f"]
        );

        run(
            s,
            "CREATE TABLE o (a INT, b INT, c INT, PRIMARY KEY (a DESC, b), KEY k (b, c DESC))",
        );
        let directions = "PRIMARY,a,D;PRIMARY,b,A;k,b,A;k,c,D";
        let columns = ["Key_name", "Column_name", "Collation"];
        assert_eq!(shown(s, "SHOW INDEX FROM o", &columns), directions);
        let statistics = "SELECT INDEX_NAME, COLUMN_NAME, COLLATION \
             FROM INFORMATION_SCHEMA.STATISTICS WHERE TABLE_SCHEMA = DATABASE() \
             AND TABLE_NAME = 'o' ORDER BY NON_UNIQUE, SEQ_IN_INDEX";
        assert_eq!(rows(s, statistics), directions);
    });
}

/// The default collation of `utf8mb4` is `utf8mb4_bin` here, and the `_bin` collations compare
/// spaces at the end, which the padding says.
#[test]
fn every_character_set_and_collation_is_listed() {
    on_each_backend("charsets", |s| {
        let charsets = "ascii,US ASCII,ascii_general_ci,1;\
             binary,Binary pseudo charset,binary,1;\
             latin1,cp1252 West European,latin1_swedish_ci,1;\
             utf8mb3,UTF-8 Unicode,utf8mb3_general_ci,3;\
             utf8mb4,UTF-8 Unicode,utf8mb4_bin,4";
        assert_eq!(rows(s, "SHOW CHARACTER SET"), charsets);
        assert_eq!(
            rows(
                s,
                "SELECT CHARACTER_SET_NAME, DESCRIPTION, DEFAULT_COLLATE_NAME, MAXLEN \
                 FROM INFORMATION_SCHEMA.CHARACTER_SETS ORDER BY 1"
            ),
            charsets
        );
        assert_eq!(
            rows(s, "SHOW CHARSET LIKE 'LATIN%'"),
            "latin1,cp1252 West European,latin1_swedish_ci,1"
        );

        let collations = "ascii_bin,ascii,65,,Yes,1,NO PAD;\
             ascii_general_ci,ascii,11,Yes,Yes,1,PAD SPACE;\
             binary,binary,63,Yes,Yes,1,NO PAD;\
             latin1_bin,latin1,47,,Yes,1,NO PAD;\
             latin1_general_ci,latin1,48,,Yes,1,PAD SPACE;\
             latin1_general_cs,latin1,49,,Yes,1,NO PAD;\
             latin1_swedish_ci,latin1,8,Yes,Yes,1,PAD SPACE;\
             utf8mb3_bin,utf8mb3,83,,Yes,1,NO PAD;\
             utf8mb3_general_ci,utf8mb3,33,Yes,Yes,1,PAD SPACE;\
             utf8mb3_unicode_ci,utf8mb3,192,,Yes,8,PAD SPACE;\
             utf8mb4_0900_ai_ci,utf8mb4,255,,Yes,0,NO PAD;\
             utf8mb4_0900_as_cs,utf8mb4,278,,Yes,0,NO PAD;\
             utf8mb4_0900_bin,utf8mb4,309,,Yes,1,NO PAD;\
             utf8mb4_bin,utf8mb4,46,Yes,Yes,1,NO PAD;\
             utf8mb4_general_ci,utf8mb4,45,,Yes,1,PAD SPACE;\
             utf8mb4_unicode_ci,utf8mb4,224,,Yes,8,PAD SPACE";
        assert_eq!(rows(s, "SHOW COLLATION"), collations);
        let table = "SELECT * FROM INFORMATION_SCHEMA.COLLATIONS ORDER BY 1";
        assert_eq!(rows(s, table), collations);
        let pairs: Vec<String> = collations
            .split(';')
            .map(|row| row.splitn(3, ',').take(2).collect::<Vec<_>>().join(","))
            .collect();
        let applicability =
            "SELECT * FROM INFORMATION_SCHEMA.COLLATION_CHARACTER_SET_APPLICABILITY ORDER BY 1";
        assert_eq!(rows(s, applicability), pairs.join(";"));

        // What is listed is accepted.
        for pair in pairs {
            let (collation, charset) = pair.split_once(',').unwrap();
            run(s, &format!("SET NAMES {charset} COLLATE {collation}"));
            let create = format!(
                "CREATE TABLE c (a VARCHAR(5)) CHARACTER SET {charset} COLLATE {collation}"
            );
            if collation == "latin1_general_cs" {
                // Only for connections: no collation here sorts as this one does.
                assert_eq!(error(s, &create).0, 1273);
                continue;
            }
            run(s, &create);
            run(s, "DROP TABLE c");
        }
    });
}

#[test]
fn text_columns_name_their_character_set() {
    on_each_backend("charset_columns", |s| {
        run(
            s,
            "CREATE TABLE t (a VARCHAR(5), b ENUM('é','bb') CHARACTER SET utf8mb3, \
             c SET('a','bb'), d CHAR(4) COLLATE latin1_bin, e TEXT, \
             f VARCHAR(5) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci, i INT) \
             CHARACTER SET latin1",
        );
        assert_eq!(
            rows(
                s,
                "SELECT COLUMN_NAME, CHARACTER_SET_NAME, COLLATION_NAME, \
                 CHARACTER_MAXIMUM_LENGTH, CHARACTER_OCTET_LENGTH \
                 FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE() \
                 AND TABLE_NAME = 't' ORDER BY ORDINAL_POSITION"
            ),
            "a,latin1,latin1_swedish_ci,5,5;b,utf8mb3,utf8mb3_general_ci,2,6;\
             c,latin1,latin1_swedish_ci,4,4;d,latin1,latin1_bin,4,4;\
             e,latin1,latin1_swedish_ci,65535,65535;f,utf8mb4,utf8mb4_unicode_ci,5,20;\
             i,NULL,NULL,NULL,NULL"
        );
        assert_eq!(
            shown(s, "SHOW FULL COLUMNS FROM t", &["Collation"]),
            "latin1_swedish_ci;utf8mb3_general_ci;latin1_swedish_ci;latin1_bin;\
             latin1_swedish_ci;utf8mb4_unicode_ci;NULL"
        );
        let status = shown(s, "SHOW TABLE STATUS LIKE 't'", &["Collation"]);
        assert_eq!(status, "latin1_swedish_ci");
        let collation = "SELECT TABLE_COLLATION FROM INFORMATION_SCHEMA.TABLES \
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 't'";
        assert_eq!(rows(s, collation), "latin1_swedish_ci");
    });
}

#[test]
fn utf8mb3_is_deprecated() {
    let charset = "Warning,1287,'utf8mb3' is deprecated and will be removed in a future release. Please use \
         utf8mb4 instead";
    let alias = "Warning,3719,'utf8' is currently an alias for the character set UTF8MB3, but will \
         be an alias for UTF8MB4 in a future release. Please consider using UTF8MB4 in order to be \
         unambiguous.";
    let collation = |name: &str| {
        format!(
            "Warning,3778,'{name}' is a collation of the deprecated character set UTF8MB3. Please \
             consider using UTF8MB4 with an appropriate collation instead."
        )
    };
    on_each_backend("utf8mb3", |s| {
        run(
            s,
            "CREATE TABLE t (a VARCHAR(5) COLLATE utf8mb3_bin, \
             b VARCHAR(5) CHARACTER SET utf8mb3 COLLATE utf8_general_ci) COLLATE utf8mb3_unicode_ci",
        );
        let expected = [
            collation("utf8mb3_bin"),
            charset.to_owned(),
            collation("utf8mb3_general_ci"),
            collation("utf8mb3_unicode_ci"),
        ];
        assert_eq!(warnings(s), expected.join(";"));
        run(
            s,
            "CREATE TABLE u (a INT) CHARACTER SET utf8 COLLATE utf8_bin",
        );
        let expected = format!("{alias};{}", collation("utf8mb3_bin"));
        assert_eq!(warnings(s), expected);
        run(
            s,
            "ALTER TABLE u CONVERT TO CHARACTER SET utf8mb3 COLLATE utf8mb3_bin",
        );
        let expected = format!("{charset};{}", collation("utf8mb3_bin"));
        assert_eq!(warnings(s), expected);
    });
}

#[test]
fn strings_compare_with_the_collation_of_the_connection() {
    on_each_backend("connection_collation", |s| {
        for (names, equal) in [
            ("latin1", "1,1"),
            ("latin1 COLLATE latin1_bin", "0,0"),
            ("ascii", "1,1"),
            ("utf8mb3", "1,1"),
            ("utf8mb3 COLLATE utf8mb3_bin", "0,0"),
            ("utf8mb4", "1,1"),
        ] {
            run(s, &format!("SET NAMES {names}"));
            assert_eq!(rows(s, "SELECT 'a' = 'A', 'a' LIKE 'A'"), equal, "{names}");
        }
    });
}

#[test]
fn routines_have_a_comment_column() {
    on_each_backend("routines", |s| {
        let QueryOutput::Rows { columns, rows } = run(
            s,
            "SELECT * FROM INFORMATION_SCHEMA.ROUTINES WHERE ROUTINE_SCHEMA = 'none'",
        ) else {
            panic!("no rows");
        };
        assert!(rows.is_empty());
        let names: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "SPECIFIC_NAME",
                "ROUTINE_CATALOG",
                "ROUTINE_SCHEMA",
                "ROUTINE_NAME",
                "ROUTINE_TYPE",
                "DATA_TYPE",
                "CHARACTER_MAXIMUM_LENGTH",
                "CHARACTER_OCTET_LENGTH",
                "NUMERIC_PRECISION",
                "NUMERIC_SCALE",
                "DATETIME_PRECISION",
                "CHARACTER_SET_NAME",
                "COLLATION_NAME",
                "DTD_IDENTIFIER",
                "ROUTINE_BODY",
                "ROUTINE_DEFINITION",
                "EXTERNAL_NAME",
                "EXTERNAL_LANGUAGE",
                "PARAMETER_STYLE",
                "IS_DETERMINISTIC",
                "SQL_DATA_ACCESS",
                "SQL_PATH",
                "SECURITY_TYPE",
                "CREATED",
                "LAST_ALTERED",
                "SQL_MODE",
                "ROUTINE_COMMENT",
                "DEFINER",
                "CHARACTER_SET_CLIENT",
                "COLLATION_CONNECTION",
                "DATABASE_COLLATION",
            ]
        );
    });
}
