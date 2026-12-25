//! `ALTER TABLE` that changes the type of a column, the rows that it reports, `ALGORITHM` and `LOCK`,
//! and the defaults of `TIMESTAMP` columns. Every expected value was read from MySQL 8.4.

mod ddl_support;

use ddl_support::*;
use rustsql::Session;

/// 2023-11-14 22:13:20 UTC.
const NOW: &str = "SET timestamp = 1700000000";

/// Rows, warnings and affected rows of `ALTER TABLE t MODIFY v ..` for the values of a column.
fn modified(s: &mut Session, from: &str, values: &str, to: &str) -> (String, String) {
    run(s, "DROP TABLE IF EXISTS t");
    run(s, &format!("CREATE TABLE t (id INT PRIMARY KEY, v {from})"));
    run(s, &format!("INSERT INTO t VALUES {values}"));
    run(s, &format!("ALTER TABLE t MODIFY v {to}"));
    let warnings = warnings(s);
    (rows(s, "SELECT v FROM t ORDER BY id"), warnings)
}

fn refused(s: &mut Session, from: &str, value: &str, to: &str) -> (u16, String) {
    run(s, "DROP TABLE IF EXISTS t");
    run(s, &format!("CREATE TABLE t (id INT PRIMARY KEY, v {from})"));
    run(s, &format!("INSERT INTO t VALUES (1, {value})"));
    error(s, &format!("ALTER TABLE t MODIFY v {to}"))
}

fn data(text: &str) -> (String, String) {
    (text.to_owned(), String::new())
}

#[test]
fn a_time_becomes_that_time_of_today() {
    on_each_backend("alter_time", |s| {
        run(s, NOW);
        let times = "(1, '12:34:56'), (2, '-01:02:03'), (3, '838:59:59'), (4, NULL)";
        let moments = "2023-11-14 12:34:56;2023-11-13 22:57:57;2023-12-18 22:59:59;NULL";
        for to in ["DATETIME", "TIMESTAMP NULL"] {
            assert_eq!(modified(s, "TIME", times, to), data(moments));
        }
        let (dates, notes) = modified(s, "TIME", "(1, '12:34:56'), (2, '36:00:00')", "DATE");
        assert_eq!(dates, "2023-11-14;2023-11-15");
        assert_eq!(
            notes,
            "Note,1292,Incorrect date value: '12:34:56' for column 'v' at row 1;\
             Note,1292,Incorrect date value: '36:00:00' for column 'v' at row 2"
        );
        // A year is read from the digits.
        assert_eq!(modified(s, "TIME", "(1, '00:20:12')", "YEAR"), data("2012"));
        assert_eq!(refused(s, "TIME", "'12:34:56'", "YEAR").0, 1264);

        run(s, "CREATE TABLE n (t TIME, d DATETIME, k TIMESTAMP NULL)");
        run(s, "INSERT INTO n (t) VALUES ('10:00:00')");
        run(s, "UPDATE n SET d = t, k = t");
        run(s, "INSERT INTO n SELECT t, t, t FROM n");
        let row = "10:00:00,2023-11-14 10:00:00,2023-11-14 10:00:00";
        assert_eq!(rows(s, "SELECT * FROM n"), format!("{row};{row}"));
        assert_eq!(
            modified(s, "DATE", "(1, '2020-02-03')", "TIME"),
            data("00:00:00")
        );
    });
}

#[test]
fn today_is_a_day_of_the_session() {
    let dir = TempDir::new("alter_time_zone");
    let mut s = session(&shared(&dir));
    run(&mut s, NOW);
    run(&mut s, "SET time_zone = '+05:00'");
    let to = "TIMESTAMP NULL";
    assert_eq!(
        modified(&mut s, "TIME", "(1, '01:00:00')", to),
        data("2023-11-15 01:00:00")
    );
    run(&mut s, "SET time_zone = '+00:00'");
    assert_eq!(rows(&mut s, "SELECT v FROM t"), "2023-11-14 20:00:00");
}

#[test]
fn a_date_column_notes_a_lost_time() {
    on_each_backend("alter_notes", |s| {
        run(s, "CREATE TABLE a (d DATE, m TIME)");
        let lost = |kind: &str, column: &str, row: u32| {
            format!(
                "Note,1292,Incorrect {kind} value: '2020-01-01 10:00:00' for column '{column}' \
                 at row {row}"
            )
        };
        run(
            s,
            "INSERT INTO a (d) VALUES ('2020-01-01 00:00:00'), ('2020-01-01 10:00:00')",
        );
        assert_eq!(warnings(s), lost("date", "d", 2));
        run(s, "INSERT INTO a (m) VALUES ('2020-01-01 10:00:00')");
        assert_eq!(warnings(s), lost("time", "m", 1));
        run(s, "INSERT IGNORE INTO a (d) VALUES ('2020-01-01 10:00:00')");
        assert_eq!(
            warnings(s),
            "Note,1265,Data truncated for column 'd' at row 1"
        );
        // Half a second before midnight is the next day.
        run(s, "INSERT INTO a (d) VALUES ('2020-01-01 23:59:59.7')");
        assert_eq!(warnings(s), "");
        assert_eq!(
            rows(s, "SELECT * FROM a"),
            "2020-01-01,NULL;2020-01-01,NULL;NULL,10:00:00;2020-01-01,NULL;2020-01-02,NULL"
        );
        let (dates, notes) = modified(s, "DATETIME", "(1, '2020-01-01 10:00:00')", "DATE");
        assert_eq!(
            (dates.as_str(), notes),
            ("2020-01-01", lost("date", "v", 1))
        );
        run(s, "SET sql_mode = ''");
        let (_, notes) = modified(s, "DATETIME", "(1, '2020-01-01 10:00:00')", "DATE");
        assert_eq!(notes, "Note,1265,Data truncated for column 'v' at row 1");
    });
}

#[test]
fn values_change_type_as_from_column_to_column() {
    on_each_backend("alter_matrix", |s| {
        for (from, value, to, expected) in [
            ("INT", "2012", "JSON", "2012"),
            (
                "BIGINT UNSIGNED",
                "18446744073709551615",
                "JSON",
                "18446744073709551615",
            ),
            ("DECIMAL(5,2)", "1.50", "JSON", "1.5"),
            ("DECIMAL(5,2)", "2", "JSON", "2.0"),
            ("BIT(10)", "700", "VARCHAR(10)", "700"),
            ("INT(5) ZEROFILL", "42", "VARCHAR(10)", "00042"),
            ("ENUM('x','y')", "'y'", "INT", "2"),
            ("ENUM('x','y')", "'y'", "DECIMAL(5,1)", "2.0"),
            ("ENUM('x','y')", "'y'", "SET('y','x')", "y"),
            ("VARCHAR(10)", "''", "TIME", "00:00:00"),
            ("DECIMAL(5,2)", "1.50", "VARCHAR(10)", "1.50"),
        ] {
            let values = format!("(1, {value})");
            assert_eq!(
                modified(s, from, &values, to),
                data(expected),
                "{from} -> {to}"
            );
        }
        modified(s, "BIT(10)", "(1, 700)", "BLOB");
        assert_eq!(rows(s, "SELECT HEX(v) FROM t"), "02BC");
        for (from, value, to, errno, message) in [
            (
                "VARCHAR(9)",
                "'12abc'",
                "INT",
                1265,
                "Data truncated for column 'v' at row 1",
            ),
            (
                "VARCHAR(9)",
                "'abc'",
                "INT",
                1366,
                "Incorrect integer value: 'abc' for column 'v' at row 1",
            ),
            (
                "VARCHAR(9)",
                "'1x'",
                "DECIMAL(5,1)",
                1292,
                "Truncated incorrect DECIMAL value: '1x'",
            ),
            (
                "VARCHAR(9)",
                "'abc'",
                "VARCHAR(2)",
                1265,
                "Data truncated for column 'v' at row 1",
            ),
            (
                "VARCHAR(99)",
                "'abc'",
                "VARCHAR(2)",
                1406,
                "Data too long for column 'v' at row 1",
            ),
            (
                "INT",
                "12345",
                "VARCHAR(2)",
                1406,
                "Data too long for column 'v' at row 1",
            ),
            (
                "VARCHAR(9)",
                "NULL",
                "VARCHAR(9) NOT NULL",
                1138,
                "Invalid use of NULL value",
            ),
            (
                "VARCHAR(9)",
                "NULL",
                "INT NOT NULL",
                1265,
                "Data truncated for column 'v' at row 1",
            ),
            (
                "DATETIME",
                "'2020-01-01'",
                "YEAR",
                1264,
                "Out of range value for column 'v' at row 1",
            ),
        ] {
            let expected = (errno, message.to_owned());
            assert_eq!(refused(s, from, value, to), expected, "{from} -> {to}");
        }
        run(s, "SET sql_mode = ''");
        let truncated = "Warning,1265,Data truncated for column 'v' at row 1";
        for (from, value, to, expected) in [
            ("VARCHAR(9)", "'12abc'", "INT", "12"),
            ("VARCHAR(9)", "'abc'", "VARCHAR(2)", "ab"),
            ("VARCHAR(9)", "NULL", "INT NOT NULL", "0"),
            ("VARCHAR(9)", "'a,q'", "SET('a','b')", ""),
        ] {
            let expected = (expected.to_owned(), truncated.to_owned());
            assert_eq!(
                modified(s, from, &format!("(1, {value})"), to),
                expected,
                "{from} -> {to}"
            );
        }
        assert_eq!(refused(s, "VARCHAR(9)", "'12abc'", "JSON").0, 3140);
        run(s, "CREATE TABLE j (j JSON)");
        assert_eq!(error(s, "INSERT INTO j VALUES ('12abc')").0, 3140);
    });
}

const TABLE: &str = "CREATE TABLE t (id INT PRIMARY KEY, v VARCHAR(20) COLLATE utf8mb4_bin, \
     w VARCHAR(20) COLLATE utf8mb4_bin, l VARCHAR(20) CHARACTER SET latin1, \
     u3 VARCHAR(20) CHARACTER SET utf8mb3, c CHAR(10), e ENUM('a','b'), i INT, n INT NOT NULL, \
     dt DATETIME, g INT AS (n + 1) VIRTUAL, p INT AS (n + 1) STORED, KEY iv (v), KEY ii (i), \
     CONSTRAINT ck CHECK (n < 100), CONSTRAINT off CHECK (dt > '2000-01-01') NOT ENFORCED)";

/// The affected rows of `ALTER TABLE t ..` on a new table with three rows.
fn copied(s: &mut Session, change: &str) -> u64 {
    run(s, "DROP TABLE IF EXISTS t");
    run(s, TABLE);
    run(s, "INSERT INTO t (id, n) VALUES (1, 1), (2, 2), (3, 3)");
    affected(s, &format!("ALTER TABLE t {change}"))
}

#[test]
fn alter_reports_the_rows_that_mysql_copies() {
    on_each_backend("alter_rows", |s| {
        for change in [
            "ADD x INT",
            "ADD x INT DEFAULT 5 FIRST",
            "ADD x INT AS (id) VIRTUAL",
            "DROP w",
            "DROP v",
            "RENAME COLUMN w TO z",
            "CHANGE w z VARCHAR(20) COLLATE utf8mb4_bin",
            "MODIFY w VARCHAR(63) COLLATE utf8mb4_bin",
            "MODIFY w VARCHAR(20) COLLATE utf8mb4_0900_ai_ci",
            "MODIFY u3 VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin",
            "MODIFY e ENUM('a','b','c')",
            "MODIFY i INT DEFAULT 5",
            "MODIFY i INT COMMENT 'x'",
            "MODIFY i INT AFTER c",
            "MODIFY n INT",
            "MODIFY i INT(5)",
            "MODIFY g INT AS (`N`+1) VIRTUAL",
            "ALTER i SET DEFAULT 3",
            "ADD KEY (w)",
            "ADD UNIQUE KEY (n)",
            "DROP KEY iv",
            "RENAME KEY iv TO vi",
            "DROP CHECK ck",
            "ADD CHECK (n > 5) NOT ENFORCED",
            "ALTER CHECK ck NOT ENFORCED",
            "COMMENT = 'x'",
            "AUTO_INCREMENT = 50",
            "FORCE",
            "ENGINE = InnoDB",
            "RENAME TO t",
            "DROP PRIMARY KEY, ADD PRIMARY KEY (n)",
        ] {
            assert_eq!(copied(s, change), 0, "{change}");
        }
        for change in [
            "MODIFY i BIGINT",
            "MODIFY i INT UNSIGNED",
            "MODIFY w VARCHAR(10) COLLATE utf8mb4_bin",
            "MODIFY w VARCHAR(64) COLLATE utf8mb4_bin",
            "MODIFY w TEXT",
            "MODIFY v VARCHAR(20) COLLATE utf8mb4_0900_ai_ci",
            "MODIFY l VARCHAR(20) CHARACTER SET utf8mb4",
            "MODIFY c CHAR(11)",
            "MODIFY e ENUM('b','a')",
            "MODIFY dt DATETIME(3)",
            "MODIFY id INT AUTO_INCREMENT",
            "MODIFY p INT AS (n + 2) STORED",
            "MODIFY p INT",
            "ADD x INT AS (id) STORED",
            "ADD x INT DEFAULT (id)",
            "ADD CHECK (n > 0)",
            "ADD x INT CHECK (x > 0)",
            "ALTER CHECK off ENFORCED",
            "DROP PRIMARY KEY",
            "ORDER BY n",
            "ALGORITHM = COPY",
            "ADD x INT, ALGORITHM = COPY",
        ] {
            assert_eq!(copied(s, change), 3, "{change}");
        }
        run(s, "SET sql_mode = ''");
        assert_eq!(
            copied(s, "MODIFY w VARCHAR(20) COLLATE utf8mb4_bin NOT NULL"),
            3
        );
        assert_eq!(copied(s, "ADD KEY (w)"), 0);
        assert_eq!(affected(s, "CREATE INDEX x ON t (n)"), 0);
        assert_eq!(affected(s, "CREATE INDEX y ON t (n) ALGORITHM = COPY"), 3);
        assert_eq!(affected(s, "DROP INDEX x ON t LOCK = NONE"), 0);
        assert_eq!(
            affected(s, "DROP INDEX y ON t ALGORITHM = COPY LOCK = SHARED"),
            3
        );
        assert_eq!(
            error(s, "CREATE INDEX x ON t (n) ALGORITHM = COPY LOCK = NONE"),
            (
                1846,
                "LOCK=NONE is not supported. Reason: COPY algorithm requires a lock. Try \
                 LOCK=SHARED."
                    .to_owned()
            )
        );
    });
}

#[test]
fn algorithm_and_lock_refuse_what_mysql_refuses() {
    on_each_backend("alter_algorithm", |s| {
        run(s, TABLE);
        run(s, "INSERT INTO t (id, n) VALUES (1, 1)");
        let retype = "Reason: Cannot change column type INPLACE. Try ALGORITHM=COPY.";
        let rebuild = "Reason: Need to rebuild the table to change column type. Try \
                       ALGORITHM=COPY/INPLACE.";
        for (change, errno, message) in [
            (
                "MODIFY w INT, ALGORITHM = INPLACE",
                1846,
                format!("ALGORITHM=INPLACE is not supported. {retype}"),
            ),
            (
                "MODIFY w INT, ALGORITHM = INSTANT",
                1846,
                format!("ALGORITHM=INSTANT is not supported. {rebuild}"),
            ),
            (
                "ADD CHECK (n > 0), ALGORITHM = INPLACE",
                1845,
                "ALGORITHM=INPLACE is not supported for this operation. Try ALGORITHM=COPY.".into(),
            ),
            (
                "ADD KEY (w), ALGORITHM = INSTANT",
                1845,
                "ALGORITHM=INSTANT is not supported for this operation. Try \
                 ALGORITHM=COPY/INPLACE."
                    .into(),
            ),
            (
                "DROP PRIMARY KEY, ALGORITHM = INPLACE",
                1846,
                "ALGORITHM=INPLACE is not supported. Reason: Dropping a primary key is not \
                 allowed without also adding a new primary key. Try ALGORITHM=COPY."
                    .into(),
            ),
            (
                "ADD x INT, ALGORITHM = COPY, LOCK = NONE",
                1846,
                "LOCK=NONE is not supported. Reason: COPY algorithm requires a lock. Try \
                 LOCK=SHARED."
                    .into(),
            ),
            (
                "ADD x INT, ALGORITHM = INSTANT, LOCK = NONE",
                1221,
                "Incorrect usage of ALGORITHM=INSTANT and LOCK=NONE/SHARED/EXCLUSIVE".into(),
            ),
            (
                "RENAME TO z, LOCK = NONE",
                1845,
                "LOCK=NONE/SHARED is not supported for this operation. Try LOCK=EXCLUSIVE.".into(),
            ),
            (
                "MODIFY g INT AS (n + 1) STORED",
                3106,
                "'Changing the STORED status' is not supported for generated columns.".into(),
            ),
        ] {
            let sql = format!("ALTER TABLE t {change}");
            assert_eq!(error(s, &sql), (errno, message), "{change}");
        }
        for change in [
            "ADD x INT, ALGORITHM = INSTANT",
            "ALTER i SET DEFAULT 5, ALGORITHM = INSTANT",
            "ADD KEY (w), ALGORITHM = INPLACE, LOCK = NONE",
            "DROP CHECK ck, ALGORITHM = INSTANT",
        ] {
            run(s, &format!("ALTER TABLE t {change}"));
        }
    });
}

#[test]
fn a_timestamp_default_is_a_moment() {
    let dir = TempDir::new("alter_moment");
    let catalog = shared(&dir);
    let mut s = session(&catalog);
    run(&mut s, "SET time_zone = '+02:00'");
    run(
        &mut s,
        "CREATE TABLE t (id INT PRIMARY KEY, a TIMESTAMP NOT NULL DEFAULT '2020-01-01 12:00:00', \
         b TIMESTAMP(3) NULL DEFAULT '2020-01-01 12:00:00.5', \
         d DATETIME DEFAULT '2020-01-01 12:00:00')",
    );
    run(&mut s, "INSERT INTO t (id) VALUES (1)");
    let all = "SELECT * FROM t ORDER BY id";
    let row = "2020-01-01 12:00:00,2020-01-01 12:00:00.500,2020-01-01 12:00:00";
    assert_eq!(
        rows(&mut s, all).replace("500000", "500"),
        format!("1,{row}")
    );
    drop(s);
    drop(catalog);

    // It is still one after a restart.
    let catalog = shared(&dir);
    let mut s = session(&catalog);
    run(&mut s, "SET time_zone = '-05:00'");
    run(&mut s, "INSERT INTO t (id) VALUES (2)");
    run(
        &mut s,
        "INSERT INTO t VALUES (3, DEFAULT, DEFAULT(b), DEFAULT)",
    );
    let row = "2020-01-01 05:00:00,2020-01-01 05:00:00.500,2020-01-01 12:00:00";
    assert_eq!(
        rows(&mut s, all).replace("500000", "500"),
        format!("1,{row};2,{row};3,{row}")
    );
    let created = rows(&mut s, "SHOW CREATE TABLE t");
    for line in [
        "`a` timestamp NOT NULL DEFAULT '2020-01-01 05:00:00'",
        "`b` timestamp(3) NULL DEFAULT '2020-01-01 05:00:00.500'",
        "`d` datetime DEFAULT '2020-01-01 12:00:00'",
    ] {
        assert!(created.contains(line), "{line}: {created}");
    }
    run(
        &mut s,
        "ALTER TABLE t ADD c TIMESTAMP NOT NULL DEFAULT '2021-01-01 00:00:00'",
    );
    run(
        &mut s,
        "ALTER TABLE t ALTER b SET DEFAULT '2022-01-01 00:00:00'",
    );
    run(
        &mut s,
        "ALTER TABLE t MODIFY a TIMESTAMP NOT NULL DEFAULT '2022-01-01 00:00:00'",
    );
    assert_eq!(
        rows(&mut s, "SELECT c FROM t WHERE id = 1"),
        "2021-01-01 00:00:00"
    );
    run(&mut s, "CREATE TABLE copy LIKE t");
    run(&mut s, "SET time_zone = '+00:00'");
    run(&mut s, "INSERT INTO copy (id) VALUES (1)");
    assert_eq!(
        rows(&mut s, "SELECT a, b, c FROM copy").replace(".000000", ""),
        "2022-01-01 05:00:00,2022-01-01 05:00:00,2021-01-01 05:00:00"
    );
    run(&mut s, "UPDATE t SET a = DEFAULT WHERE id = 1");
    assert_eq!(
        rows(&mut s, "SELECT a FROM t WHERE id = 1"),
        "2022-01-01 05:00:00"
    );
}

#[test]
fn a_timestamp_is_checked_in_utc() {
    let dir = TempDir::new("alter_range");
    let mut s = session(&shared(&dir));
    run(&mut s, "SET time_zone = '+03:00'");
    let invalid = (1067, "Invalid default value for 'a'".to_owned());
    for (default, valid) in [
        ("1970-01-01 03:00:00", false),
        ("1970-01-01 03:00:01", true),
        ("2038-01-19 06:14:07", true),
        ("2038-01-19 06:14:08", false),
    ] {
        run(&mut s, "DROP TABLE IF EXISTS t, u");
        run(&mut s, "CREATE TABLE u (a TIMESTAMP)");
        let insert = format!("INSERT INTO u VALUES ('{default}')");
        let create = format!("CREATE TABLE t (a TIMESTAMP NOT NULL DEFAULT '{default}')");
        if valid {
            run(&mut s, &insert);
            assert_eq!(rows(&mut s, "SELECT a FROM u"), default);
            run(&mut s, &create);
        } else {
            assert_eq!(error(&mut s, &insert).0, 1292, "{default}");
            assert_eq!(error(&mut s, &create), invalid, "{default}");
        }
    }
}

#[test]
fn a_default_that_does_not_fit_is_invalid() {
    on_each_backend("alter_invalid", |s| {
        let invalid = (1067, "Invalid default value for 'a'".to_owned());
        run(s, "CREATE TABLE t (a INT, b INT)");
        for definition in [
            "INT DEFAULT 'x'",
            "TINYINT DEFAULT 1000",
            "VARCHAR(2) DEFAULT 'abc'",
            "ENUM('a') DEFAULT 'b'",
            "DATE DEFAULT 'x'",
            "DECIMAL(3,1) DEFAULT 1000",
            "BIT(2) DEFAULT 9",
            "INT NOT NULL DEFAULT NULL",
        ] {
            let create = format!("CREATE TABLE u (a {definition})");
            assert_eq!(error(s, &create), invalid, "{definition}");
            let modify = format!("ALTER TABLE t MODIFY a {definition}");
            assert_eq!(error(s, &modify), invalid, "{definition}");
        }
        assert_eq!(error(s, "ALTER TABLE t ALTER a SET DEFAULT 'x'"), invalid);
    });
}

#[test]
fn a_dropped_default_has_to_be_given() {
    on_each_backend("alter_no_default", |s| {
        let missing = (1364, "Field 'a' doesn't have a default value".to_owned());
        run(
            s,
            "CREATE TABLE t (a TIMESTAMP NULL DEFAULT '2020-01-01 12:00:00', b INT)",
        );
        run(s, "ALTER TABLE t ALTER a DROP DEFAULT");
        let created = |s: &mut Session| rows(s, "SHOW CREATE TABLE t");
        assert!(
            created(s).contains("`a` timestamp NULL,\n"),
            "{}",
            created(s)
        );
        for sql in [
            "INSERT INTO t (b) VALUES (1)",
            "INSERT INTO t (b) SELECT 1",
            "INSERT INTO t VALUES (DEFAULT, 1)",
            "INSERT INTO t VALUES (DEFAULT(a), 1)",
        ] {
            assert_eq!(error(s, sql), missing, "{sql}");
        }
        run(s, "INSERT INTO t VALUES (NULL, 1)");
        assert_eq!(error(s, "UPDATE t SET a = DEFAULT"), missing);
        assert_eq!(error(s, "SELECT DEFAULT(a) FROM t"), missing);
        let warned = format!("Warning,1364,{}", missing.1);
        run(s, "INSERT IGNORE INTO t (b) VALUES (2), (3)");
        assert_eq!(warnings(s), warned);
        run(s, "SET sql_mode = ''");
        run(s, "INSERT INTO t (b) VALUES (4), (5)");
        assert_eq!(warnings(s), warned);
        assert_eq!(rows(s, "SELECT COUNT(*), COUNT(a) FROM t"), "5,0");
        run(s, "SET sql_mode = 'STRICT_ALL_TABLES'");

        run(s, "CREATE VIEW v AS SELECT a, b FROM t");
        assert_eq!(
            error(s, "INSERT INTO v (b) VALUES (6)").0,
            1423,
            "the view is named, not the table"
        );
        run(s, "ALTER TABLE t ADD KEY (b)");
        assert!(
            created(s).contains("`a` timestamp NULL,\n"),
            "{}",
            created(s)
        );
        run(s, "ALTER TABLE t MODIFY a TIMESTAMP NULL");
        assert!(
            created(s).contains("`a` timestamp NULL DEFAULT NULL"),
            "{}",
            created(s)
        );
        run(s, "INSERT INTO t (b) VALUES (6)");
        run(
            s,
            "ALTER TABLE t ALTER b DROP DEFAULT, ALTER a SET DEFAULT NULL",
        );
        assert_eq!(error(s, "INSERT INTO t () VALUES ()").0, 1364);
        run(s, "ALTER TABLE t ALTER b SET DEFAULT NULL");
        run(s, "INSERT INTO t () VALUES ()");
    });
}
