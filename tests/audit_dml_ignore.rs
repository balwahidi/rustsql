//! Audit regressions for `UPDATE IGNORE`, `DELETE IGNORE` and `INSERT IGNORE`: which rows stay as
//! they are, what is counted and which warnings remain. The expectations are what MySQL 8.4 does.

mod dml_support;

/// Each row that would be a duplicate stays as it is.
#[test]
fn multi_table_updates_skip_duplicates() {
    dml_support::check_everywhere(
        "multi_table_updates_skip_duplicates",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, u INT UNIQUE, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, u INT UNIQUE, a INT)
        0: INSERT INTO a VALUES (1,1,0),(2,2,0),(3,3,0)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2),(3,3,3)
        A: UPDATE a JOIN b ON b.a=a.id SET a.u=2 WHERE a.id<3 -> 1062 Duplicate entry '2' for key 'a.u'
        A: UPDATE IGNORE a JOIN b ON b.a=a.id SET a.u=2, a.v=a.v+1 -> 3 | 1062 Duplicate entry '2' for key 'a.u' | 1062 Duplicate entry '2' for key 'a.u' # Rows matched: 3  Changed: 1  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,1,0; 2,2,1; 3,3,0
        A: UPDATE IGNORE a JOIN b ON b.a=a.id SET a.u=a.u+1, b.u=b.u+1
        A: SELECT * FROM a ORDER BY 1 -> 1,1,0; 2,2,1; 3,4,0
        A: SELECT * FROM b ORDER BY 1 -> 1,1,1; 2,2,2; 3,4,3
        A: UPDATE IGNORE a, b SET a.id=b.id+1 WHERE a.id=b.id -> 3 | 1062 Duplicate entry '2' for key 'a.PRIMARY' | 1062 Duplicate entry '3' for key 'a.PRIMARY' # Rows matched: 3  Changed: 1  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,1,0; 2,2,1; 4,4,0
        A: UPDATE IGNORE a JOIN b ON b.a=a.id SET a.v='x', b.u=NULL -> 4 | 1366 Incorrect integer value: 'x' for column 'v' at row 1 | 1366 Incorrect integer value: 'x' for column 'v' at row 2 # Rows matched: 4  Changed: 3  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,1,0; 2,2,0; 4,4,0
        A: SELECT * FROM b ORDER BY 1 -> 1,NULL,1; 2,NULL,2; 3,4,3
        "#,
    );
}

/// Without `IGNORE` the first duplicate ends the statement.
#[test]
fn multi_table_updates_check_row_by_row() {
    dml_support::check_everywhere(
        "multi_table_updates_check_row_by_row",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, u INT UNIQUE, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, u INT UNIQUE, a INT)
        0: INSERT INTO a VALUES (1,1,0),(2,2,0),(3,3,0)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2),(3,3,3)
        A: UPDATE a JOIN b ON b.a=a.id SET a.u=a.u+1 -> 1062 Duplicate entry '2' for key 'a.u'
        A: UPDATE a JOIN b ON b.a=a.id SET a.u=a.u-1 -> 3 # Rows matched: 3  Changed: 3  Warnings: 0
        A: SELECT * FROM a ORDER BY 1 -> 1,0,0; 2,1,0; 3,2,0
        A: UPDATE a JOIN b ON b.a=a.id SET b.u=b.u+1 -> 1062 Duplicate entry '2' for key 'b.u'
        A: UPDATE a JOIN b ON b.a=a.id SET b.u=b.u-1 -> 3 # Rows matched: 3  Changed: 3  Warnings: 0
        A: UPDATE a JOIN b ON b.a=a.id SET a.id=a.id+1 -> 1062 Duplicate entry '2' for key 'a.PRIMARY'
        A: UPDATE a JOIN b ON b.a=a.id SET a.id=a.id-1 -> 3 # Rows matched: 3  Changed: 3  Warnings: 0
        A: SELECT * FROM a ORDER BY 1 -> 0,0,0; 1,1,0; 2,2,0
        "#,
    );
}

/// Rows that break a foreign key stay as they are.
#[test]
fn multi_table_updates_skip_foreign_keys() {
    dml_support::check_everywhere(
        "multi_table_updates_skip_foreign_keys",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT, u INT UNIQUE, FOREIGN KEY (p) REFERENCES p(id))
        0: INSERT INTO p VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO c VALUES (1,1,1),(2,2,2)
        A: UPDATE p JOIN c ON c.p=p.id SET c.p=99 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE IGNORE p JOIN c ON c.p=p.id SET c.p=IF(c.id=1,99,3) -> 2 | 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`)) # Rows matched: 2  Changed: 1  Warnings: 1
        A: SELECT * FROM c ORDER BY 1 -> 1,1,1; 2,3,2
        A: UPDATE IGNORE p JOIN c ON c.p=p.id SET p.id=p.id+10 -> 2 | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`)) | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`)) # Rows matched: 2  Changed: 0  Warnings: 2
        A: SELECT * FROM p ORDER BY 1 -> 1,1; 2,2; 3,3
        A: UPDATE IGNORE p JOIN c ON c.p=p.id SET c.u=1, c.p=99 -> 2 | 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`)) | 1062 Duplicate entry '1' for key 'c.u' # Rows matched: 2  Changed: 0  Warnings: 2
        A: UPDATE IGNORE p JOIN c ON c.p=p.id SET c.u=1, p.v=50 -> 4 | 1062 Duplicate entry '1' for key 'c.u' # Rows matched: 4  Changed: 2  Warnings: 1
        A: SELECT * FROM p ORDER BY 1 -> 1,50; 2,2; 3,50
        A: SELECT * FROM c ORDER BY 1 -> 1,1,1; 2,3,2
        "#,
    );
}

/// Parents of other rows stay.
#[test]
fn multi_table_deletes_skip_parents() {
    dml_support::check_everywhere(
        "multi_table_deletes_skip_parents",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES p(id))
        0: CREATE TABLE x(id INT PRIMARY KEY)
        0: INSERT INTO p VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO c VALUES (1,1)
        0: INSERT INTO x VALUES (1),(2),(3)
        A: DELETE p FROM p JOIN x ON x.id=p.id -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: DELETE IGNORE p FROM p JOIN x ON x.id=p.id -> 2 | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: SELECT * FROM p ORDER BY 1 -> 1,1
        A: DELETE IGNORE p, x FROM p JOIN x ON x.id=p.id -> 1 | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: SELECT * FROM p ORDER BY 1 -> 1,1
        A: SELECT * FROM x ORDER BY 1 -> 2; 3
        A: DELETE IGNORE p, c FROM p JOIN c ON c.p=p.id -> 1 | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: SELECT * FROM p ORDER BY 1 -> 1,1
        A: SELECT * FROM c ORDER BY 1 ->
        "#,
    );
}

/// `CHECK` and `NOT NULL`.
#[test]
fn updates_skip_checks_and_store_defaults() {
    dml_support::check_everywhere(
        "updates_skip_checks_and_store_defaults",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, v INT, CHECK (v<10))
        0: CREATE TABLE b(id INT PRIMARY KEY, w INT)
        0: INSERT INTO a VALUES (1,1,1),(2,2,2)
        0: INSERT INTO b VALUES (1,20),(2,3)
        A: UPDATE a JOIN b ON b.id=a.id SET a.v=b.w -> 3819 Check constraint 'a_chk_1' is violated.
        A: UPDATE IGNORE a JOIN b ON b.id=a.id SET a.v=b.w -> 2 | 3819 Check constraint 'a_chk_1' is violated. # Rows matched: 2  Changed: 1  Warnings: 1
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,3
        A: UPDATE IGNORE a JOIN b ON b.id=a.id SET a.n=NULL -> 2 | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null # Rows matched: 2  Changed: 2  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,0,1; 2,0,3
        A: UPDATE a JOIN b ON b.id=a.id SET a.n=NULL -> 1048 Column 'n' cannot be null
        A: UPDATE IGNORE a JOIN b ON b.id=a.id SET a.n='q' -> 2 | 1366 Incorrect integer value: 'q' for column 'n' at row 1 | 1366 Incorrect integer value: 'q' for column 'n' at row 2 # Rows matched: 2  Changed: 0  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,0,1; 2,0,3
        "#,
    );
}

/// What a trigger does to a row that is skipped.
#[test]
fn updates_with_triggers_that_fail() {
    dml_support::check_everywhere(
        "updates_with_triggers_that_fail",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, u INT UNIQUE)
        0: CREATE TABLE b(id INT PRIMARY KEY)
        0: CREATE TABLE log(m VARCHAR(50))
        0: INSERT INTO a VALUES (1,1,1),(2,2,2),(3,3,3)
        0: INSERT INTO b VALUES (1),(2),(3)
        0: CREATE TRIGGER bu BEFORE UPDATE ON a FOR EACH ROW BEGIN INSERT INTO log VALUES (CONCAT('b',OLD.id)); IF NEW.n=77 THEN SET NEW.n=NULL; END IF; END
        0: CREATE TRIGGER au AFTER UPDATE ON a FOR EACH ROW INSERT INTO log VALUES (CONCAT('a',OLD.id))
        A: UPDATE a SET n=77 WHERE id=1 -> 1048 Column 'n' cannot be null
        A: UPDATE IGNORE a SET n=77 WHERE id=1 -> 0
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        A: UPDATE IGNORE a SET n=77 -> 0
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        A: UPDATE IGNORE a SET u=2 -> 3 | 1062 Duplicate entry '2' for key 'a.u' | 1062 Duplicate entry '2' for key 'a.u' # Rows matched: 3  Changed: 0  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        A: SELECT * FROM log ORDER BY 1 -> a2; b1; b1; b1; b2; b3
        A: DELETE FROM log -> 6
        A: UPDATE IGNORE a JOIN b ON a.id=b.id SET a.n=77 -> 0
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        A: UPDATE IGNORE a JOIN b ON a.id=b.id SET a.u=3 -> 3 | 1062 Duplicate entry '3' for key 'a.u' | 1062 Duplicate entry '3' for key 'a.u' # Rows matched: 3  Changed: 0  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        A: SELECT * FROM log ORDER BY 1 -> a3; b1; b1; b2; b3
        "#,
    );
}

/// A `BEFORE INSERT` trigger that sets a `NOT NULL` column to `NULL`.
#[test]
fn inserts_with_triggers_that_set_null() {
    dml_support::check_everywhere(
        "inserts_with_triggers_that_set_null",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, s VARCHAR(5) NOT NULL)
        0: CREATE TRIGGER bi BEFORE INSERT ON a FOR EACH ROW SET NEW.n=NULL, NEW.s=NULL
        A: INSERT INTO a VALUES (1,1,'a') -> 1048 Column 'n' cannot be null
        A: INSERT INTO a VALUES (1,1,'a'),(2,2,'b') -> 1048 Column 'n' cannot be null
        A: INSERT IGNORE INTO a VALUES (1,1,'a'),(2,2,'b') -> 0
        A: SELECT * FROM a ORDER BY 1 ->
        "#,
    );
}

/// `UPDATE IGNORE` ends without a word at the row for which a trigger sets a `NOT NULL` column to `NULL`. The rows before it stay changed.
#[test]
fn a_null_of_a_trigger_ends_an_update() {
    dml_support::check_everywhere(
        "a_null_of_a_trigger_ends_an_update",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, u INT UNIQUE)
        0: CREATE TABLE log(m VARCHAR(50))
        0: INSERT INTO a VALUES (1,1,1),(2,2,2),(3,3,3)
        0: CREATE TRIGGER bu BEFORE UPDATE ON a FOR EACH ROW BEGIN INSERT INTO log VALUES (CONCAT('b',OLD.id)); IF OLD.id=2 THEN SET NEW.n=NULL; END IF; END
        A: UPDATE IGNORE a SET n=n+10 -> 0
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null
        A: SELECT ROW_COUNT() -> -1
        A: SELECT * FROM a ORDER BY 1 -> 1,11,1; 2,2,2; 3,3,3
        A: SELECT * FROM log ORDER BY 1 -> b1; b2
        A: BEGIN -> 0
        A: UPDATE IGNORE a SET n=n+10 -> 0
        A: SELECT * FROM a ORDER BY 1 -> 1,21,1; 2,2,2; 3,3,3
        A: ROLLBACK -> 0
        A: SELECT * FROM a ORDER BY 1 -> 1,11,1; 2,2,2; 3,3,3
        A: UPDATE a SET n=n+10 -> 1048 Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,11,1; 2,2,2; 3,3,3
        A: UPDATE IGNORE a SET n=n+10 WHERE id>2 -> 1 # Rows matched: 1  Changed: 1  Warnings: 0
        A: SELECT * FROM a ORDER BY 1 -> 1,11,1; 2,2,2; 3,13,3
        "#,
    );
}

/// The same for `INSERT IGNORE`.
#[test]
fn a_null_of_a_trigger_ends_an_insert() {
    dml_support::check_everywhere(
        "a_null_of_a_trigger_ends_an_insert",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, u INT UNIQUE)
        0: CREATE TABLE log(m VARCHAR(50))
        0: CREATE TRIGGER bi BEFORE INSERT ON a FOR EACH ROW BEGIN INSERT INTO log VALUES (CONCAT('b',NEW.id)); IF NEW.id=2 THEN SET NEW.n=NULL; END IF; END
        A: INSERT IGNORE INTO a VALUES (1,1,1),(2,2,2),(3,3,3) -> 0
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1
        A: SELECT * FROM log ORDER BY 1 -> b1; b2
        A: INSERT IGNORE INTO a SELECT id+10,n,u+10 FROM a -> 1 # Records: 1  Duplicates: 0  Warnings: 0
        A: INSERT IGNORE INTO a VALUES (2,2,2) -> 0
        A: INSERT INTO a VALUES (5,5,5),(2,2,2),(6,6,6) -> 1048 Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 11,1,11
        A: INSERT IGNORE INTO a SELECT 1+v,v,v FROM (SELECT 6 v UNION ALL SELECT 1 UNION ALL SELECT 7) x -> 2 | 1048 Column 'n' cannot be null | 1062 Duplicate entry '1' for key 'a.u' # Records: 3  Duplicates: 1  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 7,6,6; 8,7,7; 11,1,11
        A: REPLACE INTO a VALUES (7,8,9),(2,2,2) -> 1048 Column 'n' cannot be null
        "#,
    );
}

/// The same for `ON DUPLICATE KEY UPDATE`.
#[test]
fn a_null_of_a_trigger_ends_an_upsert() {
    dml_support::check_everywhere(
        "a_null_of_a_trigger_ends_an_upsert",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, u INT UNIQUE)
        0: INSERT INTO a VALUES (1,1,1),(2,2,2),(3,3,3)
        0: CREATE TRIGGER bu BEFORE UPDATE ON a FOR EACH ROW IF OLD.id=2 THEN SET NEW.n=NULL; END IF
        A: INSERT IGNORE INTO a VALUES (1,1,1),(2,2,2),(3,3,3) ON DUPLICATE KEY UPDATE n=n+100 -> 0
        A: SELECT * FROM a ORDER BY 1 -> 1,101,1; 2,2,2; 3,3,3
        A: INSERT INTO a VALUES (1,1,1),(2,2,2),(3,3,3) ON DUPLICATE KEY UPDATE n=n+100 -> 1048 Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,101,1; 2,2,2; 3,3,3
        "#,
    );
}

/// The same for an `UPDATE` of several tables.
#[test]
fn a_null_of_a_trigger_ends_a_multi_table_update() {
    dml_support::check_everywhere(
        "a_null_of_a_trigger_ends_a_multi_table_update",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, u INT UNIQUE)
        0: CREATE TABLE b(id INT PRIMARY KEY)
        0: INSERT INTO a VALUES (1,1,1),(2,2,2),(3,3,3)
        0: INSERT INTO b VALUES (1),(2),(3)
        0: CREATE TRIGGER bu BEFORE UPDATE ON a FOR EACH ROW IF OLD.id=2 THEN SET NEW.n=NULL; END IF
        A: UPDATE IGNORE a JOIN b USING (id) SET n=n+10 -> 0
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,11,1; 2,2,2; 3,3,3
        "#,
    );
}

/// A `SIGNAL` in a trigger is an error all the same.
#[test]
fn signals_of_triggers_are_not_ignored() {
    dml_support::check_everywhere(
        "signals_of_triggers_are_not_ignored",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, u INT UNIQUE)
        0: CREATE TABLE d(k INT PRIMARY KEY)
        0: INSERT INTO a VALUES (1,1,1),(2,2,2),(3,3,3)
        0: INSERT INTO d VALUES (2)
        0: CREATE TRIGGER bu BEFORE UPDATE ON a FOR EACH ROW INSERT INTO d VALUES (OLD.id)
        A: UPDATE IGNORE a SET n=n+10 -> 1062 Duplicate entry '2' for key 'd.PRIMARY'
        A: SHOW WARNINGS -> Error,1062,Duplicate entry '2' for key 'd.PRIMARY'
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        A: SELECT * FROM d ORDER BY 1 -> 2
        A: DROP TRIGGER bu -> 0
        A: CREATE TRIGGER bd BEFORE DELETE ON a FOR EACH ROW INSERT INTO d VALUES (OLD.id) -> 0
        A: DELETE FROM d WHERE k<>2 -> 0
        A: DELETE IGNORE FROM a -> 1062 Duplicate entry '2' for key 'd.PRIMARY'
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        A: SELECT * FROM d ORDER BY 1 -> 2
        A: DROP TRIGGER bd -> 0
        A: CREATE TRIGGER bd BEFORE DELETE ON a FOR EACH ROW IF OLD.id=2 THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT='no'; END IF -> 0
        A: DELETE IGNORE FROM a -> 1644 no
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        "#,
    );
}

/// A `NULL` of the statement that the trigger leaves alone.
#[test]
fn nulls_of_the_statement_with_a_trigger() {
    dml_support::check_everywhere(
        "nulls_of_the_statement_with_a_trigger",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, m INT NOT NULL)
        0: INSERT INTO a VALUES (1,1,1),(2,2,2),(3,3,3)
        0: CREATE TRIGGER bu BEFORE UPDATE ON a FOR EACH ROW SET @x=1
        0: CREATE TRIGGER bi BEFORE INSERT ON a FOR EACH ROW SET @x=1
        A: UPDATE IGNORE a SET n=NULL -> 3 | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null # Rows matched: 3  Changed: 3  Warnings: 3
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,0,1; 2,0,2; 3,0,3
        A: INSERT IGNORE INTO a VALUES (4,NULL,NULL),(5,5,5) -> 2 | 1048 Column 'n' cannot be null | 1048 Column 'm' cannot be null # Records: 2  Duplicates: 0  Warnings: 2
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'm' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,0,1; 2,0,2; 3,0,3; 4,0,0; 5,5,5
        A: INSERT IGNORE INTO a SELECT 6,NULL,NULL UNION SELECT 7,7,7 -> 2 | 1048 Column 'n' cannot be null | 1048 Column 'm' cannot be null # Records: 2  Duplicates: 0  Warnings: 2
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'm' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,0,1; 2,0,2; 3,0,3; 4,0,0; 5,5,5; 6,0,0; 7,7,7
        A: INSERT INTO a VALUES (8,8,8),(9,NULL,9) -> 1048 Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,0,1; 2,0,2; 3,0,3; 4,0,0; 5,5,5; 6,0,0; 7,7,7
        A: SET sql_mode='' -> 0
        A: UPDATE a SET n=NULL -> 7 | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null | 1048 Column 'n' cannot be null # Rows matched: 7  Changed: 2  Warnings: 7
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,0,1; 2,0,2; 3,0,3; 4,0,0; 5,0,5; 6,0,0; 7,0,7
        A: INSERT INTO a VALUES (14,NULL,NULL),(15,5,5) -> 2 | 1048 Column 'n' cannot be null | 1048 Column 'm' cannot be null # Records: 2  Duplicates: 0  Warnings: 2
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null; Warning,1048,Column 'm' cannot be null
        A: INSERT INTO a VALUES (16,NULL,NULL) -> 1048 Column 'n' cannot be null
        A: UPDATE a SET n=NULL WHERE id=1 -> 1 | 1048 Column 'n' cannot be null # Rows matched: 1  Changed: 0  Warnings: 1
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,0,1; 2,0,2; 3,0,3; 4,0,0; 5,0,5; 6,0,0; 7,0,7; 14,0,0; 15,5,5
        "#,
    );
}

/// The same without strict mode.
#[test]
fn nulls_of_triggers_without_strict_mode() {
    dml_support::check_everywhere(
        "nulls_of_triggers_without_strict_mode",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, m INT NOT NULL)
        0: INSERT INTO a VALUES (1,1,1),(2,2,2),(3,3,3)
        0: CREATE TRIGGER bu BEFORE UPDATE ON a FOR EACH ROW SET NEW.n=NULL, NEW.m=NULL
        0: CREATE TRIGGER bi BEFORE INSERT ON a FOR EACH ROW SET NEW.n=NULL, NEW.m=NULL
        A: SET sql_mode='' -> 0
        A: UPDATE a SET m=5 -> 1048 Column 'n' cannot be null
        A: SHOW WARNINGS -> Error,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        A: UPDATE IGNORE a SET m=5 -> 0
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null
        A: INSERT INTO a VALUES (4,4,4) -> 1048 Column 'n' cannot be null
        A: INSERT INTO a VALUES (4,4,4),(5,5,5) -> 1048 Column 'n' cannot be null
        A: SHOW WARNINGS -> Error,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1; 2,2,2; 3,3,3
        "#,
    );
}

/// `INSERT IGNORE ... SELECT` stores the implicit default instead.
#[test]
fn a_null_of_a_trigger_in_insert_select() {
    dml_support::check_everywhere(
        "a_null_of_a_trigger_in_insert_select",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, n INT NOT NULL, u INT, s VARCHAR(5) NOT NULL DEFAULT 'x')
        0: CREATE TRIGGER bi BEFORE INSERT ON a FOR EACH ROW IF NEW.id=2 THEN SET NEW.n=NULL; END IF
        A: INSERT IGNORE INTO a(id,n,u) SELECT 1,1,1 UNION ALL SELECT 2,2,2 UNION ALL SELECT 3,3,3 -> 3 | 1048 Column 'n' cannot be null # Records: 3  Duplicates: 0  Warnings: 1
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1,x; 2,0,2,x; 3,3,3,x
        A: INSERT IGNORE INTO a(id,n,u) SELECT 2,5,5 -> 0 | 1048 Column 'n' cannot be null | 1062 Duplicate entry '2' for key 'a.PRIMARY' # Records: 1  Duplicates: 1  Warnings: 2
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1,x; 2,0,2,x; 3,3,3,x
        A: INSERT INTO a(id,n,u) SELECT 4,1,1 UNION ALL SELECT 2,2,2 UNION ALL SELECT 5,3,3 -> 1048 Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1,x; 2,0,2,x; 3,3,3,x
        A: INSERT IGNORE INTO a(id,n,u) SELECT 6,1,1 UNION ALL SELECT 2,2,2 UNION ALL SELECT 7,3,3 ON DUPLICATE KEY UPDATE u=9 -> 4 | 1048 Column 'n' cannot be null # Records: 3  Duplicates: 0  Warnings: 1
        A: SELECT * FROM a ORDER BY 1 -> 1,1,1,x; 2,0,9,x; 3,3,3,x; 6,1,1,x; 7,3,3,x
        0: CREATE TRIGGER bu BEFORE UPDATE ON a FOR EACH ROW IF NEW.id=3 THEN SET NEW.n=NULL; END IF
        A: INSERT IGNORE INTO a(id,n,u) SELECT 1,1,1 UNION ALL SELECT 3,2,2 UNION ALL SELECT 8,3,3 ON DUPLICATE KEY UPDATE u=u+20 -> 0
        A: SHOW WARNINGS -> Warning,1048,Column 'n' cannot be null
        A: SELECT * FROM a ORDER BY 1 -> 1,1,21,x; 2,0,9,x; 3,3,3,x; 6,1,1,x; 7,3,3,x
        "#,
    );
}
