//! Audit regressions for tables that run out of `AUTO_INCREMENT` values: the last value of the
//! column is used again and again. The expectations are what MySQL 8.4 does.

mod dml_support;

/// A new row gets the last value again and is a duplicate, also with `IGNORE`, `REPLACE` and `ON DUPLICATE KEY UPDATE`.
#[test]
fn the_last_value_is_used_again() {
    dml_support::check_everywhere(
        "the_last_value_is_used_again",
        r#"
        0: CREATE TABLE a (id INT PRIMARY KEY AUTO_INCREMENT, e VARCHAR(32) UNIQUE)
        A: INSERT INTO a VALUES (2147483646,'a') -> 1
        A: INSERT INTO a(e) VALUES ('b') -> 1
        A: SELECT LAST_INSERT_ID() -> 2147483647
        A: INSERT INTO a(e) VALUES ('c') -> 1062 Duplicate entry '2147483647' for key 'a.PRIMARY'
        A: SELECT LAST_INSERT_ID() -> 2147483647
        A: INSERT IGNORE INTO a(e) VALUES ('c'),('d') -> 0 | 1062 Duplicate entry '2147483647' for key 'a.PRIMARY' | 1062 Duplicate entry '2147483647' for key 'a.PRIMARY'
        A: SHOW WARNINGS -> Warning,1062,Duplicate entry '2147483647' for key 'a.PRIMARY'; Warning,1062,Duplicate entry '2147483647' for key 'a.PRIMARY'
        A: INSERT INTO a(e) VALUES ('c') ON DUPLICATE KEY UPDATE e='z' -> 2
        A: SELECT * FROM a -> 2147483646,a; 2147483647,z
        A: REPLACE INTO a(e) VALUES ('r') -> 1062 Duplicate entry '2147483647' for key 'a.PRIMARY'
        A: SELECT * FROM a -> 2147483646,a; 2147483647,z
        A: DELETE FROM a WHERE id=2147483647 -> 1
        A: INSERT INTO a(e) VALUES ('c') -> 1
        A: SELECT * FROM a -> 2147483646,a; 2147483647,c
        "#,
    );
}

/// A statement of several rows that needs more values than there are fails.
#[test]
fn several_rows_run_out_of_values() {
    dml_support::check_everywhere(
        "several_rows_run_out_of_values",
        r#"
        0: CREATE TABLE a (id INT PRIMARY KEY AUTO_INCREMENT, e VARCHAR(32) UNIQUE)
        A: INSERT INTO a VALUES (2147483645,'a') -> 1
        A: INSERT INTO a(e) VALUES ('b'),('c'),('d'),('e') -> 1467 Failed to read auto-increment value from storage engine
        A: SELECT * FROM a -> 2147483645,a
        "#,
    );
}

/// The same for `BIGINT`.
#[test]
fn bigint_runs_out_of_values() {
    dml_support::check_everywhere(
        "bigint_runs_out_of_values",
        r#"
        0: CREATE TABLE a (id BIGINT PRIMARY KEY AUTO_INCREMENT, e INT)
        A: INSERT INTO a VALUES (9223372036854775806,1) -> 1
        A: INSERT INTO a(e) VALUES (2) -> 1
        A: INSERT INTO a(e) VALUES (3) -> 1062 Duplicate entry '9223372036854775807' for key 'a.PRIMARY'
        "#,
    );
}

/// `ON DUPLICATE KEY UPDATE` does not take a row of its own statement for a duplicate.
#[test]
fn upserts_run_out_of_values() {
    dml_support::check_everywhere(
        "upserts_run_out_of_values",
        r#"
        0: CREATE TABLE a (id TINYINT PRIMARY KEY AUTO_INCREMENT, e VARCHAR(32) UNIQUE)
        0: INSERT INTO a VALUES (126,'a')
        A: INSERT INTO a(e) VALUES ('b'),('c') ON DUPLICATE KEY UPDATE e='z' -> 1467 Failed to read auto-increment value from storage engine
        A: SELECT * FROM a ORDER BY 1 -> 126,a
        A: INSERT INTO a(e) VALUES ('a') ON DUPLICATE KEY UPDATE e='q' -> 2
        A: SELECT * FROM a ORDER BY 1 -> 126,q
        A: INSERT INTO a(e) SELECT 'c' ON DUPLICATE KEY UPDATE e='y' -> 1
        A: SELECT * FROM a ORDER BY 1 -> 126,q; 127,c
        "#,
    );
}

/// The assignments of an upsert read the value that the new row would have got, also beside
/// triggers and subqueries.
#[test]
fn upserts_read_the_made_value() {
    dml_support::check_everywhere(
        "upserts_read_the_made_value",
        r#"
        0: CREATE TABLE p (id INT PRIMARY KEY AUTO_INCREMENT, code VARCHAR(6) UNIQUE, n INT)
        0: INSERT INTO p VALUES (3,'',1),(12,'A',1)
        0: CREATE TRIGGER p_au AFTER UPDATE ON p FOR EACH ROW SET @x = CONCAT(OLD.id, '>', NEW.id)
        A: INSERT INTO p (id, code, n) VALUES (NULL, 'A', 5) AS w ON DUPLICATE KEY UPDATE id = w.id -> 2
        A: SELECT * FROM p ORDER BY id -> 3,,1; 13,A,1
        A: SELECT @x -> 12>13
        A: INSERT INTO p (id, code) VALUES (0, 'q'), (0, 'q') AS w ON DUPLICATE KEY UPDATE id = w.id, n = 7 -> 3
        A: SELECT * FROM p ORDER BY id -> 3,,1; 13,A,1; 15,q,7
        A: INSERT INTO p (code) VALUES ('new') -> 1
        A: DROP TRIGGER p_au -> 0
        A: INSERT INTO p (id, code) VALUES (0, 'A') AS w ON DUPLICATE KEY UPDATE id = w.id, n = (SELECT 8) -> 2
        A: SELECT * FROM p ORDER BY id -> 3,,1; 15,q,7; 16,new,NULL; 17,A,8
        "#,
    );
}
