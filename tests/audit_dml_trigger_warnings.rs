//! Audit regressions for bad values in the statements of a trigger: which of them fail, and that
//! their warnings are gone when the statement that fired the trigger ends well. The expectations are
//! what MySQL 8.4 does.

mod dml_support;

/// No warning of a trigger remains.
#[test]
fn warnings_of_a_trigger_are_not_shown() {
    dml_support::check_everywhere(
        "warnings_of_a_trigger_are_not_shown",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT, d DATE, s VARCHAR(3))
        0: CREATE TABLE u(k INT PRIMARY KEY, c INT)
        0: CREATE TRIGGER ti AFTER INSERT ON t FOR EACH ROW INSERT INTO u VALUES (NEW.v, 1) ON DUPLICATE KEY UPDATE c = c + VALUES(c)
        A: INSERT INTO t VALUES (1,1),(2,1) -> 2
        A: SHOW WARNINGS ->
        0: CREATE TRIGGER tu AFTER UPDATE ON t FOR EACH ROW INSERT IGNORE INTO lg(n,d,s) VALUES (NEW.v*100, '2024-02-31', 'abcdef')
        A: UPDATE t SET v=v+1 -> 1264 Out of range value for column 'n' at row 1
        A: SHOW WARNINGS -> Error,1264,Out of range value for column 'n' at row 1
        A: SELECT * FROM lg ->
        0: CREATE TRIGGER td BEFORE DELETE ON t FOR EACH ROW BEGIN INSERT IGNORE INTO u VALUES (OLD.v, 'x'); SET @a = CAST('12abc' AS UNSIGNED); END
        A: DELETE FROM t WHERE id=1 -> 1366 Incorrect integer value: 'x' for column 'c' at row 1
        A: SHOW WARNINGS -> Error,1366,Incorrect integer value: 'x' for column 'c' at row 1
        "#,
    );
}

/// Those of the statement itself do.
#[test]
fn own_warnings_remain() {
    dml_support::check_everywhere(
        "own_warnings_remain",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TRIGGER ti AFTER INSERT ON t FOR EACH ROW INSERT IGNORE INTO lg(n) VALUES (NEW.v*10)
        A: INSERT IGNORE INTO t VALUES (1,1000) -> 1 | 1264 Out of range value for column 'v' at row 1
        A: SHOW WARNINGS -> Warning,1264,Out of range value for column 'v' at row 1
        A: INSERT IGNORE INTO t VALUES (1,1),(2,2),(3,300)
        A: INSERT IGNORE INTO t VALUES (4,50),(1,1) -> 1 | 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: SHOW WARNINGS -> Warning,1062,Duplicate entry '1' for key 't.PRIMARY'
        0: CREATE TRIGGER bu BEFORE UPDATE ON t FOR EACH ROW INSERT IGNORE INTO lg(n) VALUES (NEW.v*10)
        A: UPDATE IGNORE t SET v=v+1000 WHERE id<3 -> 2 | 1264 Out of range value for column 'v' at row 1 | 1264 Out of range value for column 'v' at row 2
        A: SHOW WARNINGS -> Warning,1264,Out of range value for column 'v' at row 1; Warning,1264,Out of range value for column 'v' at row 2
        A: UPDATE t SET v=20 WHERE id=1 -> 1264 Out of range value for column 'n' at row 1
        A: SHOW WARNINGS -> Error,1264,Out of range value for column 'n' at row 1
        "#,
    );
}

/// `SIGNAL` of a warning, and values for `NEW` that do not fit.
#[test]
fn signals_and_conversions_of_new() {
    dml_support::check_everywhere(
        "signals_and_conversions_of_new",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT, s VARCHAR(3))
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN IF NEW.id=1 THEN SIGNAL SQLSTATE '01000' SET MESSAGE_TEXT='careful', MYSQL_ERRNO=1642; END IF; SET NEW.s = 'x'; END
        A: INSERT INTO t VALUES (1,1,'a') -> 1
        A: SHOW WARNINGS ->
        A: INSERT INTO t VALUES (2,1,'a') -> 1
        A: SHOW WARNINGS ->
        0: DROP TRIGGER bi
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW SET NEW.v = '12abc', NEW.s='abcdef'
        A: INSERT INTO t VALUES (3,1,'a') -> 1265 Data truncated for column 'v' at row 1
        A: INSERT IGNORE INTO t VALUES (3,1,'a') -> 1265 Data truncated for column 'v' at row 1
        A: SHOW WARNINGS -> Error,1265,Data truncated for column 'v' at row 1
        A: SET sql_mode='' -> 0
        0: SET GLOBAL sql_mode=@@global.sql_mode
        A: INSERT INTO t VALUES (4,1,'a') -> 1265 Data truncated for column 'v' at row 1
        A: SHOW WARNINGS -> Error,1265,Data truncated for column 'v' at row 1
        A: SELECT * FROM t -> 1,1,x; 2,1,x
        "#,
    );
}

/// The mode the trigger was created with counts.
#[test]
fn triggers_created_without_strict_mode() {
    dml_support::check_everywhere(
        "triggers_created_without_strict_mode",
        r#"
        0: SET sql_mode='NO_ENGINE_SUBSTITUTION'
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT, s VARCHAR(3))
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.v = '12abc'; INSERT INTO lg(n) VALUES (1000); SET NEW.s='abcdef'; END
        A: INSERT INTO t VALUES (3,1,'a') -> 1
        A: SHOW WARNINGS ->
        A: INSERT INTO t VALUES (4,1,'a') -> 1
        A: SHOW WARNINGS ->
        0: DROP TRIGGER bi
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT INTO lg(n) VALUES (1000); SET @x=1; END
        A: INSERT INTO t VALUES (5,1,'a') -> 1
        A: SHOW WARNINGS ->
        0: DROP TRIGGER bi
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT INTO lg(n) VALUES (1000); END
        A: INSERT INTO t VALUES (6,1,'a') -> 1
        A: SHOW WARNINGS ->
        0: DROP TRIGGER bi
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW INSERT INTO lg(n) VALUES (1000)
        A: INSERT INTO t VALUES (7,1,'a') -> 1
        A: SHOW WARNINGS ->
        0: DROP TRIGGER bi
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW SET NEW.v=1000
        A: INSERT INTO t VALUES (8,1,'a') -> 1
        A: SHOW WARNINGS ->
        "#,
    );
}

/// Nor do warnings of the statements before the one that fails.
#[test]
fn warnings_before_an_error() {
    dml_support::check_everywhere(
        "warnings_before_an_error",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE lg(n TINYINT PRIMARY KEY)
        0: CREATE TRIGGER ti AFTER INSERT ON t FOR EACH ROW BEGIN INSERT IGNORE INTO lg VALUES (NEW.v); INSERT INTO lg VALUES (5); END
        A: INSERT INTO t VALUES (1,1000) -> 1264 Out of range value for column 'n' at row 1
        A: SHOW WARNINGS -> Error,1264,Out of range value for column 'n' at row 1
        A: INSERT INTO t VALUES (2,1000) -> 1264 Out of range value for column 'n' at row 1
        A: SHOW WARNINGS -> Error,1264,Out of range value for column 'n' at row 1
        0: CREATE TRIGGER bu BEFORE UPDATE ON t FOR EACH ROW BEGIN INSERT IGNORE INTO lg VALUES (NEW.v); SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='no'; END
        A: UPDATE t SET v=2000 -> 0
        A: SHOW WARNINGS ->
        "#,
    );
}

/// Expressions in `SET` and `IF`.
#[test]
fn expressions_in_a_trigger() {
    dml_support::check_everywhere(
        "expressions_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TRIGGER ti BEFORE INSERT ON t FOR EACH ROW SET NEW.v = (SELECT 1/0)
        A: INSERT INTO t VALUES (1,1) -> 1
        A: INSERT IGNORE INTO t VALUES (1,1) -> 0 | 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: SHOW WARNINGS -> Warning,1062,Duplicate entry '1' for key 't.PRIMARY'
        0: DROP TRIGGER ti
        0: CREATE TRIGGER ti BEFORE INSERT ON t FOR EACH ROW BEGIN SET @z = 1/0; SET NEW.v = 5; END
        A: INSERT INTO t VALUES (2,1) -> 1
        A: SHOW WARNINGS ->
        0: DROP TRIGGER ti
        0: CREATE TRIGGER ti BEFORE INSERT ON t FOR EACH ROW SET @z = CAST('5x' AS SIGNED)
        A: INSERT INTO t VALUES (3,1) -> 1
        A: SHOW WARNINGS ->
        0: DROP TRIGGER ti
        0: CREATE TRIGGER ti BEFORE INSERT ON t FOR EACH ROW BEGIN IF NEW.v = '7q' THEN SET @w = 1; END IF; END
        A: INSERT INTO t VALUES (4,1) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: SHOW WARNINGS -> Error,1292,Truncated incorrect DOUBLE value: '7q'
        "#,
    );
}

/// A bad value for an `INSERT IGNORE` in a trigger fails if it would in the statement that fired the trigger.
#[test]
fn insert_ignore_in_a_trigger() {
    dml_support::check_everywhere(
        "insert_ignore_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT IGNORE INTO lg(n) VALUES (1000); END
        A: INSERT INTO t VALUES (1,3) -> 1264 Out of range value for column 'n' at row 1
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 3,3,0
        "#,
    );
}

/// The same for `NULL` in a `NOT NULL` column.
#[test]
fn null_for_insert_ignore_in_a_trigger() {
    dml_support::check_everywhere(
        "null_for_insert_ignore_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT IGNORE INTO nn(a) VALUES (NULL); END
        A: INSERT INTO t VALUES (1,3) -> 1048 Column 'a' cannot be null
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 3,0,1
        "#,
    );
}

/// The same in a trigger created without strict mode.
#[test]
fn null_in_a_trigger_without_strict_mode() {
    dml_support::check_everywhere(
        "null_in_a_trigger_without_strict_mode",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: SET sql_mode='NO_ENGINE_SUBSTITUTION'
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT IGNORE INTO nn(a) VALUES (NULL); END
        A: INSERT INTO t VALUES (1,3) -> 1
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 4,0,1
        "#,
    );
}

/// `INSERT IGNORE` skips duplicates always, and its counts are not those of the statement.
#[test]
fn duplicates_in_a_trigger() {
    dml_support::check_everywhere(
        "duplicates_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT IGNORE INTO nn VALUES (1),(1); END
        A: INSERT INTO t VALUES (1,3) -> 1
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 4,0,1
        "#,
    );
}

/// The value of a user variable never fails.
#[test]
fn user_variables_take_any_value() {
    dml_support::check_everywhere(
        "user_variables_take_any_value",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN SET @x = CAST('5x' AS SIGNED); END
        A: INSERT INTO t VALUES (1,3) -> 1
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 4,0,0
        "#,
    );
}

/// A condition fails only if the statement that fired the trigger does on bad values.
#[test]
fn conditions_in_a_trigger() {
    dml_support::check_everywhere(
        "conditions_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN IF NEW.id = '7q' THEN SET @w = 1; END IF; END
        A: INSERT INTO t VALUES (1,3) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 3,0,0
        "#,
    );
}

/// A statement without `IGNORE` fails always.
#[test]
fn statements_in_a_trigger() {
    dml_support::check_everywhere(
        "statements_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN UPDATE lg SET n = 1 WHERE id = '7q'; END
        A: INSERT INTO t VALUES (1,3) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 0,0,0
        "#,
    );
}

/// So does a value for `NEW`.
#[test]
fn new_columns_in_a_trigger() {
    dml_support::check_everywhere(
        "new_columns_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN SET NEW.v = 1000; END
        A: INSERT INTO t VALUES (1,3) -> 1264 Out of range value for column 'v' at row 1
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1264 Out of range value for column 'v' at row 1
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1264 Out of range value for column 'v' at row 1
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1264 Out of range value for column 'v' at row 1
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 0,0,0
        "#,
    );
}

/// Deprecations are warnings too.
#[test]
fn deprecations_in_a_trigger() {
    dml_support::check_everywhere(
        "deprecations_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(id INT AUTO_INCREMENT PRIMARY KEY, n TINYINT)
        0: CREATE TABLE nn(a INT NOT NULL PRIMARY KEY)
        0: SET sql_mode='NO_ENGINE_SUBSTITUTION'
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT INTO nn VALUES (5) ON DUPLICATE KEY UPDATE a = VALUES(a); END
        A: INSERT INTO t VALUES (1,3) -> 1
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1
        A: INSERT IGNORE INTO t VALUES (4,3) -> 1
        A: SELECT (SELECT COUNT(*) FROM t), (SELECT COUNT(*) FROM lg), (SELECT COUNT(*) FROM nn) -> 4,0,1
        "#,
    );
}

/// With an error there are the warnings of the statement itself and of the statement in the trigger that failed, in this order.
#[test]
fn warnings_with_an_error() {
    dml_support::check_everywhere(
        "warnings_with_an_error",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: CREATE TABLE lg(n TINYINT PRIMARY KEY)
        0: SET sql_mode='NO_ENGINE_SUBSTITUTION'
        0: CREATE TRIGGER ti BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT INTO lg VALUES (NEW.id*1000); IF NEW.id<0 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='no'; END IF; END
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (1,1000) -> 1 | 1264 Out of range value for column 'v' at row 1
        A: SHOW WARNINGS -> Warning,1264,Out of range value for column 'v' at row 1
        A: DELETE FROM lg -> 1
        A: INSERT INTO t VALUES (2,1000),(-1,1000) -> 1644 no | 1264 Out of range value for column 'v' at row 1 | 1264 Out of range value for column 'v' at row 2
        A: SHOW WARNINGS -> Warning,1264,Out of range value for column 'v' at row 1; Warning,1264,Out of range value for column 'v' at row 2; Error,1644,no
        A: INSERT INTO t VALUES (3,1000),(4,1000) -> 1062 Duplicate entry '127' for key 'lg.PRIMARY' | 1264 Out of range value for column 'v' at row 1 | 1264 Out of range value for column 'v' at row 2 | 1264 Out of range value for column 'n' at row 1
        A: SHOW WARNINGS -> Warning,1264,Out of range value for column 'v' at row 1; Warning,1264,Out of range value for column 'v' at row 2; Warning,1264,Out of range value for column 'n' at row 1; Error,1062,Duplicate entry '127' for key 'lg.PRIMARY'
        A: SELECT * FROM t -> 1,127
        "#,
    );
}

/// The same with a `SIGNAL`.
#[test]
fn signals_after_warnings() {
    dml_support::check_everywhere(
        "signals_after_warnings",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT)
        0: SET sql_mode='NO_ENGINE_SUBSTITUTION'
        0: CREATE TRIGGER ti AFTER INSERT ON t FOR EACH ROW BEGIN SIGNAL SQLSTATE '01000' SET MESSAGE_TEXT='w'; IF NEW.id=3 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='no'; END IF; END
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (1,1000),(2,1),(3,1) -> 1644 no | 1264 Out of range value for column 'v' at row 1
        A: SHOW WARNINGS -> Warning,1264,Out of range value for column 'v' at row 1; Error,1644,no
        A: INSERT INTO t VALUES (1,1000),(2,1) -> 2 | 1264 Out of range value for column 'v' at row 1
        A: SHOW WARNINGS -> Warning,1264,Out of range value for column 'v' at row 1
        A: CREATE TABLE ct (n TINYINT) -> 0
        A: SHOW WARNINGS ->
        "#,
    );
}

/// A cast in the value of a column.
#[test]
fn bad_casts_for_new() {
    dml_support::check_everywhere(
        "bad_casts_for_new",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW SET NEW.v = CAST('5x' AS SIGNED)
        A: INSERT INTO t VALUES (1,3) -> 1292 Truncated incorrect INTEGER value: '5x'
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1292 Truncated incorrect INTEGER value: '5x'
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1292 Truncated incorrect INTEGER value: '5x'
        A: SELECT * FROM t ->
        "#,
    );
}

/// A comparison in the value of a column.
#[test]
fn bad_comparisons_for_new() {
    dml_support::check_everywhere(
        "bad_comparisons_for_new",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW SET NEW.v = (NEW.id < '7q')
        A: INSERT INTO t VALUES (1,3) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1292 Truncated incorrect DOUBLE value: '7q'
        A: SELECT * FROM t ->
        "#,
    );
}

/// Comparisons and subqueries for a user variable.
#[test]
fn user_variables_from_queries() {
    dml_support::check_everywhere(
        "user_variables_from_queries",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN SET @a = (NEW.id < '7q'); SET @b = (SELECT COUNT(*) FROM t WHERE id > '0q'); SET @c = CAST('x' AS DATE); SET @d = 1/0; END
        A: INSERT INTO t VALUES (1,3) -> 1
        A: SELECT @a,@b,@c,@d -> 1,0,NULL,NULL
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: SET sql_mode='STRICT_ALL_TABLES,ERROR_FOR_DIVISION_BY_ZERO' -> 0 | 3135 'NO_ZERO_DATE', 'NO_ZERO_IN_DATE' and 'ERROR_FOR_DIVISION_BY_ZERO' sql modes should be used with strict mode. They will be merged with strict mode in a future release.
        A: INSERT INTO t VALUES (3,3) -> 1
        A: SELECT @a,@b,@c,@d -> 1,2,NULL,NULL
        "#,
    );
}

/// Division by zero follows the same rules.
#[test]
fn division_by_zero_in_a_trigger() {
    dml_support::check_everywhere(
        "division_by_zero_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: SET sql_mode='STRICT_ALL_TABLES,ERROR_FOR_DIVISION_BY_ZERO'
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW BEGIN SET @d = 1/0; IF NEW.id = 1/0 THEN SET @e = 1; END IF; IF NEW.id > 5 THEN SET NEW.v = 1/0; END IF; END
        A: INSERT INTO t VALUES (1,3) -> 1365 Division by 0
        A: INSERT IGNORE INTO t VALUES (2,3) -> 1
        A: INSERT INTO t VALUES (6,3) -> 1365 Division by 0
        A: INSERT IGNORE INTO t VALUES (7,3) -> 1365 Division by 0
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (3,3) -> 1
        A: INSERT INTO t VALUES (8,3) -> 1365 Division by 0
        A: SELECT * FROM t -> 2,3; 3,3
        "#,
    );
}

/// A trigger that fires another one.
#[test]
fn triggers_of_triggers() {
    dml_support::check_everywhere(
        "triggers_of_triggers",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY)
        0: CREATE TABLE u(id INT PRIMARY KEY)
        0: CREATE TABLE lg(n TINYINT)
        0: CREATE TRIGGER a1 AFTER INSERT ON t FOR EACH ROW INSERT IGNORE INTO u VALUES (NEW.id)
        0: CREATE TRIGGER a2 AFTER INSERT ON u FOR EACH ROW INSERT IGNORE INTO lg VALUES (1000)
        A: INSERT INTO t VALUES (1) -> 1264 Out of range value for column 'n' at row 1
        A: INSERT IGNORE INTO t VALUES (2) -> 1
        A: SELECT (SELECT COUNT(*) FROM t),(SELECT COUNT(*) FROM u),(SELECT COUNT(*) FROM lg) -> 1,1,1
        "#,
    );
}

/// Any statement on the way without `IGNORE` counts.
#[test]
fn triggers_of_triggers_without_ignore() {
    dml_support::check_everywhere(
        "triggers_of_triggers_without_ignore",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY)
        0: CREATE TABLE u(id INT PRIMARY KEY)
        0: CREATE TABLE lg(n TINYINT)
        0: CREATE TRIGGER a1 AFTER INSERT ON t FOR EACH ROW INSERT INTO u VALUES (NEW.id)
        0: CREATE TRIGGER a2 AFTER INSERT ON u FOR EACH ROW INSERT IGNORE INTO lg VALUES (1000)
        A: INSERT INTO t VALUES (1) -> 1264 Out of range value for column 'n' at row 1
        A: INSERT IGNORE INTO t VALUES (2) -> 1264 Out of range value for column 'n' at row 1
        A: SELECT (SELECT COUNT(*) FROM t),(SELECT COUNT(*) FROM u),(SELECT COUNT(*) FROM lg) -> 0,0,0
        "#,
    );
}

/// The mode of the trigger itself decides whether bad values can fail.
#[test]
fn triggers_of_triggers_without_strict_mode() {
    dml_support::check_everywhere(
        "triggers_of_triggers_without_strict_mode",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY)
        0: CREATE TABLE u(id INT PRIMARY KEY)
        0: CREATE TABLE lg(n TINYINT)
        0: SET sql_mode='NO_ENGINE_SUBSTITUTION'
        0: CREATE TRIGGER a1 AFTER INSERT ON t FOR EACH ROW INSERT INTO u VALUES (NEW.id)
        0: SET sql_mode='STRICT_ALL_TABLES'
        0: CREATE TRIGGER a2 AFTER INSERT ON u FOR EACH ROW INSERT IGNORE INTO lg VALUES (1000)
        A: INSERT INTO t VALUES (1) -> 1264 Out of range value for column 'n' at row 1
        A: INSERT IGNORE INTO t VALUES (2) -> 1
        A: SELECT (SELECT COUNT(*) FROM t),(SELECT COUNT(*) FROM u),(SELECT COUNT(*) FROM lg) -> 1,1,1
        "#,
    );
}

/// Foreign keys, checks and missing defaults.
#[test]
fn other_errors_with_ignore_in_a_trigger() {
    dml_support::check_everywhere(
        "other_errors_with_ignore_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY)
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT, CHECK (id < 100), FOREIGN KEY (p) REFERENCES p(id))
        0: CREATE TRIGGER a1 AFTER INSERT ON t FOR EACH ROW BEGIN IF NEW.id = 1 THEN INSERT IGNORE INTO c VALUES (1, 5); END IF; IF NEW.id = 2 THEN INSERT IGNORE INTO c VALUES (200, NULL); END IF; IF NEW.id = 3 THEN INSERT IGNORE INTO c VALUES ('3x', NULL); END IF; IF NEW.id = 4 THEN INSERT IGNORE INTO c(p) VALUES (NULL); END IF; END
        A: INSERT INTO t VALUES (1) -> 1
        A: INSERT INTO t VALUES (2) -> 1
        A: INSERT INTO t VALUES (3) -> 1265 Data truncated for column 'id' at row 1
        A: INSERT INTO t VALUES (4) -> 1364 Field 'id' doesn't have a default value
        A: INSERT IGNORE INTO t VALUES (1) -> 0 | 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: INSERT IGNORE INTO t VALUES (2) -> 0 | 1062 Duplicate entry '2' for key 't.PRIMARY'
        A: INSERT IGNORE INTO t VALUES (3) -> 1
        A: INSERT IGNORE INTO t VALUES (4) -> 1
        A: SELECT * FROM c -> 0,NULL; 3,NULL
        A: SELECT * FROM t -> 1; 2; 3; 4
        "#,
    );
}

/// `UPDATE IGNORE`.
#[test]
fn update_ignore_in_a_trigger() {
    dml_support::check_everywhere(
        "update_ignore_in_a_trigger",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY)
        0: CREATE TABLE c(id INT PRIMARY KEY, n TINYINT NOT NULL)
        0: INSERT INTO c VALUES (1,1),(2,2)
        0: CREATE TRIGGER a1 AFTER INSERT ON t FOR EACH ROW BEGIN IF NEW.id = 1 THEN UPDATE IGNORE c SET n = 1000 WHERE id = 1; END IF; IF NEW.id = 2 THEN UPDATE IGNORE c SET n = NULL WHERE id = 1; END IF; IF NEW.id = 3 THEN UPDATE IGNORE c SET id = 2 WHERE id = 1; END IF; IF NEW.id = 4 THEN UPDATE IGNORE c SET n = 5 WHERE id = '1x'; END IF; END
        A: INSERT INTO t VALUES (1) -> 1264 Out of range value for column 'n' at row 1
        A: INSERT INTO t VALUES (2) -> 1048 Column 'n' cannot be null
        A: INSERT INTO t VALUES (3) -> 1
        A: INSERT INTO t VALUES (4) -> 1292 Truncated incorrect DOUBLE value: '1x'
        A: INSERT IGNORE INTO t VALUES (1) -> 1
        A: SELECT * FROM c -> 1,127; 2,2
        A: INSERT IGNORE INTO t VALUES (2) -> 1
        A: SELECT * FROM c -> 1,0; 2,2
        A: INSERT IGNORE INTO t VALUES (3) -> 0 | 1062 Duplicate entry '3' for key 't.PRIMARY'
        A: INSERT IGNORE INTO t VALUES (4) -> 1
        A: SELECT * FROM c -> 1,5; 2,2
        A: SELECT * FROM t -> 1; 2; 3; 4
        "#,
    );
}

/// Triggers of `UPDATE` and `DELETE`.
#[test]
fn warnings_of_update_and_delete_triggers() {
    dml_support::check_everywhere(
        "warnings_of_update_and_delete_triggers",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE lg(n TINYINT)
        0: INSERT INTO t VALUES (1,1),(2,2),(3,3),(4,4)
        0: SET sql_mode='NO_ENGINE_SUBSTITUTION'
        0: CREATE TRIGGER a1 AFTER DELETE ON t FOR EACH ROW INSERT INTO lg VALUES (OLD.id*1000)
        0: CREATE TRIGGER a2 AFTER UPDATE ON t FOR EACH ROW INSERT INTO lg VALUES (OLD.id*1000)
        0: SET sql_mode='STRICT_ALL_TABLES'
        A: UPDATE t SET v = v + 1 -> 4
        A: SHOW WARNINGS ->
        A: UPDATE t SET v = v + 1 WHERE id = '2x' -> 1292 Truncated incorrect DOUBLE value: '2x'
        A: UPDATE IGNORE t SET v = v + 1 WHERE id = '2x'
        A: DELETE FROM t WHERE id < 3 -> 2
        A: SHOW WARNINGS ->
        A: DELETE t FROM t JOIN t AS x ON x.id = t.id -> 2
        A: SHOW WARNINGS ->
        A: SELECT * FROM lg -> 127; 127; 127; 127; 127; 127; 127; 127; 127
        "#,
    );
}

/// The error is the last of the diagnostics.
#[test]
fn errors_come_after_warnings() {
    dml_support::check_everywhere(
        "errors_come_after_warnings",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v TINYINT, w TINYINT NOT NULL)
        A: SET sql_mode='NO_ENGINE_SUBSTITUTION' -> 0
        A: INSERT INTO t VALUES (1,1000,1),(1,2000,2) -> 1062 Duplicate entry '1' for key 't.PRIMARY' | 1264 Out of range value for column 'v' at row 1 | 1264 Out of range value for column 'v' at row 2
        A: SHOW WARNINGS -> Warning,1264,Out of range value for column 'v' at row 1; Warning,1264,Out of range value for column 'v' at row 2; Error,1062,Duplicate entry '1' for key 't.PRIMARY'
        A: INSERT INTO t VALUES (1,'5x',1),(2,1000,2),(3,'8y',NULL)
        A: UPDATE t SET v = '7x', w = NULL WHERE id < '3q'
        "#,
    );
}
