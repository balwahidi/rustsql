//! Audit regressions for the order in which a statement changes and checks its rows. InnoDB does
//! it row by row and key by key, which decides whether the statement fails and with what. The
//! expectations are what MySQL 8.4 does.

mod dml_support;

/// `SET id = id + 1` meets the rows that are still to be changed.
#[test]
fn updates_check_row_by_row() {
    dml_support::check_everywhere(
        "updates_check_row_by_row",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, u INT UNIQUE, v INT)
        0: INSERT INTO t VALUES (1,10,3),(2,11,2),(3,12,1)
        A: UPDATE t SET id=id+1 -> 1062 Duplicate entry '2' for key 't.PRIMARY'
        A: UPDATE t SET id=id-1 -> 3
        A: SELECT * FROM t ORDER BY 1 -> 0,10,3; 1,11,2; 2,12,1
        A: UPDATE t SET id=id+1 ORDER BY id -> 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: UPDATE t SET id=id+1 ORDER BY id DESC -> 3
        A: SELECT * FROM t ORDER BY 1 -> 1,10,3; 2,11,2; 3,12,1
        A: UPDATE t SET id=id+1 ORDER BY v -> 3
        A: SELECT * FROM t ORDER BY 1 -> 2,10,3; 3,11,2; 4,12,1
        A: UPDATE t SET u=u+1 -> 1062 Duplicate entry '11' for key 't.u'
        A: UPDATE t SET u=u-1 -> 3
        A: SELECT * FROM t ORDER BY 1 -> 2,9,3; 3,10,2; 4,11,1
        A: UPDATE t SET u=u+1 ORDER BY u DESC -> 3
        A: SELECT * FROM t ORDER BY 1 -> 2,10,3; 3,11,2; 4,12,1
        A: UPDATE t SET u=u+1 WHERE u>=12 -> 1
        A: UPDATE t SET u=u-1 WHERE u>=12 -> 1
        A: SELECT * FROM t ORDER BY 1 -> 2,10,3; 3,11,2; 4,12,1
        A: UPDATE t SET id=id+1 WHERE id>=4 -> 1
        A: UPDATE t SET id=6-id+4 -> 3
        A: SELECT * FROM t ORDER BY 1 -> 5,12,1; 7,11,2; 8,10,3
        A: UPDATE t SET id=CASE id WHEN 4 THEN 5 WHEN 5 THEN 4 ELSE id END -> 3
        A: UPDATE t SET u=CASE u WHEN 11 THEN 12 WHEN 12 THEN 11 ELSE u END -> 1062 Duplicate entry '11' for key 't.u'
        A: UPDATE t SET id=7 -> 1062 Duplicate entry '7' for key 't.PRIMARY'
        A: UPDATE t SET u=NULL -> 3
        A: UPDATE IGNORE t SET id=id+1 -> 3 | 1062 Duplicate entry '8' for key 't.PRIMARY'
        A: SELECT * FROM t ORDER BY id -> 5,NULL,1; 7,NULL,2; 9,NULL,3
        "#,
    );
}

/// `LIMIT` takes the rows in the order of the index that the statement reads.
#[test]
fn updates_with_limit() {
    dml_support::check_everywhere(
        "updates_with_limit",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, u INT UNIQUE, v INT, KEY(v))
        0: INSERT INTO t VALUES (1,13,3),(2,12,2),(3,11,1),(4,10,0)
        A: UPDATE t SET v=v+100 LIMIT 2 -> 2
        A: SELECT * FROM t ORDER BY id -> 1,13,103; 2,12,102; 3,11,1; 4,10,0
        A: UPDATE t SET v=v+100 WHERE u<13 LIMIT 1 -> 1
        A: SELECT * FROM t ORDER BY id -> 1,13,103; 2,12,102; 3,11,1; 4,10,100
        A: UPDATE t SET id=id+10 WHERE v<1000 LIMIT 1 -> 1
        A: SELECT * FROM t ORDER BY id -> 1,13,103; 2,12,102; 4,10,100; 13,11,1
        A: DELETE FROM t LIMIT 1 -> 1
        A: SELECT * FROM t ORDER BY id -> 2,12,102; 4,10,100; 13,11,1
        A: UPDATE t SET u=u+5 LIMIT 2 -> 2
        A: SELECT * FROM t ORDER BY id -> 2,17,102; 4,15,100; 13,11,1
        A: UPDATE t SET v=1 WHERE v>1 LIMIT 1 -> 1
        A: SELECT * FROM t ORDER BY id -> 2,17,102; 4,15,1; 13,11,1
        A: UPDATE t SET u=u+1 ORDER BY u LIMIT 2 -> 2
        A: UPDATE t SET u=u+1 ORDER BY u DESC LIMIT 2 -> 2
        A: SELECT * FROM t ORDER BY id -> 2,18,102; 4,17,1; 13,12,1
        "#,
    );
}

/// Tables without a primary key are read by row id.
#[test]
fn updates_without_a_primary_key() {
    dml_support::check_everywhere(
        "updates_without_a_primary_key",
        r#"
        0: CREATE TABLE t(a INT, b INT, UNIQUE(b))
        0: INSERT INTO t VALUES (1,3),(2,2),(3,1)
        A: UPDATE t SET b=b+1 -> 3
        A: UPDATE t SET b=b-1 -> 1062 Duplicate entry '3' for key 't.b'
        A: SELECT * FROM t ORDER BY 1 -> 1,4; 2,3; 3,2
        A: UPDATE t SET b=b+10 LIMIT 1 -> 1
        A: SELECT * FROM t ORDER BY 1 -> 1,14; 2,3; 3,2
        0: CREATE TABLE n(a INT, b INT NOT NULL, UNIQUE(b))
        0: INSERT INTO n VALUES (1,3),(2,2),(3,1)
        A: UPDATE n SET b=b+1 -> 1062 Duplicate entry '2' for key 'n.b'
        A: UPDATE n SET b=b-1 -> 3
        A: UPDATE n SET b=b+10 LIMIT 1 -> 1
        A: SELECT * FROM n ORDER BY 1 -> 1,2; 2,1; 3,10
        A: DELETE FROM n LIMIT 1 -> 1
        A: SELECT * FROM n ORDER BY 1 -> 1,2; 3,10
        A: DELETE FROM t LIMIT 1 -> 1
        A: SELECT * FROM t ORDER BY 1 -> 2,3; 3,2
        "#,
    );
}

/// Keys on several columns and on expressions.
#[test]
fn updates_of_composite_and_computed_keys() {
    dml_support::check_everywhere(
        "updates_of_composite_and_computed_keys",
        r#"
        0: CREATE TABLE t(a INT, b INT, v INT, PRIMARY KEY(a,b), UNIQUE KEY f((v*2)))
        0: INSERT INTO t VALUES (1,1,1),(1,2,2),(2,1,3)
        A: UPDATE t SET b=b+1 -> 1062 Duplicate entry '1-2' for key 't.PRIMARY'
        A: UPDATE t SET b=b-1 -> 3
        A: UPDATE t SET b=b-1 ORDER BY b -> 3
        A: SELECT * FROM t ORDER BY 1 -> 1,-1,1; 1,0,2; 2,-1,3
        A: UPDATE t SET v=v+1 -> 1062 Duplicate entry '4' for key 't.f'
        A: UPDATE t SET v=v-1 -> 3
        A: SELECT * FROM t ORDER BY 1 -> 1,-1,0; 1,0,1; 2,-1,2
        A: UPDATE t SET v=v+1 ORDER BY v DESC -> 3
        A: SELECT * FROM t ORDER BY 1 -> 1,-1,1; 1,0,2; 2,-1,3
        "#,
    );
}

/// The first fault of the first bad row is reported.
#[test]
fn inserts_check_row_by_row() {
    dml_support::check_everywhere(
        "inserts_check_row_by_row",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT, u INT, w INT NOT NULL, UNIQUE KEY(u), CHECK (w<100), FOREIGN KEY (p) REFERENCES p(id))
        0: INSERT INTO p VALUES (1),(2)
        0: INSERT INTO c VALUES (1,1,1,1)
        A: INSERT INTO c VALUES (2,9,1,2) -> 1062 Duplicate entry '1' for key 'c.u'
        A: INSERT INTO c VALUES (1,9,5,2) -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: INSERT INTO c VALUES (2,9,5,2),(1,1,5,2) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (1,1,5,2),(2,9,5,2) -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: INSERT INTO c VALUES (2,1,5,2),(3,1,5,2),(4,9,6,2) -> 1062 Duplicate entry '5' for key 'c.u'
        A: INSERT INTO c VALUES (2,1,5,2),(3,9,6,2),(4,1,5,2) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (1,1,5,200) -> 3819 Check constraint 'c_chk_1' is violated.
        A: INSERT INTO c VALUES (1,1,5,2),(2,1,5,200) -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: INSERT INTO c VALUES (2,1,5,200),(1,1,5,2) -> 3819 Check constraint 'c_chk_1' is violated.
        A: INSERT INTO c VALUES (3,9,5,2),(2,1,5,200) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (1,1,5,2),(2,1,6,'x') -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: INSERT INTO c VALUES (1,1,5,2),(2,1,6,NULL) -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: INSERT INTO c VALUES (2,1,6,NULL),(1,1,5,2) -> 1048 Column 'w' cannot be null
        A: INSERT INTO c VALUES (3,1,6,3),(3,1,7,3),(4,1,8,'x') -> 1062 Duplicate entry '3' for key 'c.PRIMARY'
        A: INSERT INTO c VALUES (3,9,6,3),(4,1,8,'x') -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (1,1,5,2),(2,1,6) -> 1136 Column count doesn't match value count at row 2
        A: INSERT INTO c SELECT 1,1,5,2 UNION ALL SELECT 2,1,6,200 -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: INSERT INTO c SELECT 3,9,5,2 UNION ALL SELECT 1,1,6,2 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c SELECT 3,1,5,2 UNION ALL SELECT 3,1,6,2 UNION ALL SELECT 4,1,7,'x' -> 1062 Duplicate entry '3' for key 'c.PRIMARY'
        A: SELECT * FROM c ORDER BY 1 -> 1,1,1,1
        A: REPLACE INTO c VALUES (1,9,1,1) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: REPLACE INTO c VALUES (2,1,1,1),(3,9,3,3) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: REPLACE INTO c VALUES (2,1,1,200) -> 3819 Check constraint 'c_chk_1' is violated.
        A: REPLACE INTO c VALUES (2,9,2,2),(3,1,1,200) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: SELECT * FROM c ORDER BY 1 -> 1,1,1,1
        A: INSERT INTO c VALUES (1,9,1,1) ON DUPLICATE KEY UPDATE w=w+1 -> 2
        A: INSERT INTO c VALUES (1,1,1,200) ON DUPLICATE KEY UPDATE w=w+1 -> 3819 Check constraint 'c_chk_1' is violated.
        A: INSERT INTO c VALUES (5,9,5,5),(6,1,6,200) ON DUPLICATE KEY UPDATE w=w+1 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (1,1,1,1) ON DUPLICATE KEY UPDATE w=w+500 -> 3819 Check constraint 'c_chk_1' is violated.
        A: INSERT INTO c VALUES (1,1,1,1) ON DUPLICATE KEY UPDATE p=77 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (5,1,5,5) -> 1
        A: INSERT INTO c VALUES (1,1,1,1) ON DUPLICATE KEY UPDATE p=77,u=5 -> 1062 Duplicate entry '5' for key 'c.u'
        A: INSERT INTO c VALUES (1,1,1,1) ON DUPLICATE KEY UPDATE p=77,id=5 -> 1062 Duplicate entry '5' for key 'c.PRIMARY'
        A: SELECT * FROM c ORDER BY 1 -> 1,1,1,2; 5,1,5,5
        A: INSERT IGNORE INTO c VALUES (5,9,6,200),(6,9,1,1),(7,1,7,7),(7,9,9,9),(8,1,7,200) -> 1 | 3819 Check constraint 'c_chk_1' is violated. | 1062 Duplicate entry '1' for key 'c.u' | 1062 Duplicate entry '7' for key 'c.PRIMARY' | 3819 Check constraint 'c_chk_1' is violated.
        A: SHOW WARNINGS -> Warning,3819,Check constraint 'c_chk_1' is violated.; Warning,1062,Duplicate entry '1' for key 'c.u'; Warning,1062,Duplicate entry '7' for key 'c.PRIMARY'; Warning,3819,Check constraint 'c_chk_1' is violated.
        A: SELECT * FROM c ORDER BY 1 -> 1,1,1,2; 5,1,5,5; 7,1,7,7
        A: INSERT IGNORE INTO c VALUES (7,1,1,200) ON DUPLICATE KEY UPDATE w=300 -> 0 | 3819 Check constraint 'c_chk_1' is violated.
        A: INSERT IGNORE INTO c VALUES (7,1,1,2) ON DUPLICATE KEY UPDATE w=300 -> 1 | 3819 Check constraint 'c_chk_1' is violated.
        A: INSERT IGNORE INTO c VALUES (7,1,1,2) ON DUPLICATE KEY UPDATE p=99,u=5 -> 1 | 1062 Duplicate entry '5' for key 'c.u'
        A: SHOW WARNINGS -> Warning,1062,Duplicate entry '5' for key 'c.u'
        A: SELECT * FROM c ORDER BY 1 -> 1,1,1,2; 5,1,5,5; 7,1,7,7
        "#,
    );
}

/// Each foreign key is checked with the index that it uses.
#[test]
fn new_rows_check_keys_in_order() {
    dml_support::check_everywhere(
        "new_rows_check_keys_in_order",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: CREATE TABLE c(id INT PRIMARY KEY, a INT, p INT, UNIQUE KEY zz(a), UNIQUE KEY pu(p,a), KEY k(p), FOREIGN KEY (p) REFERENCES p(id))
        0: INSERT INTO p VALUES (1)
        0: INSERT INTO c VALUES (1,1,1)
        A: INSERT INTO c VALUES (2,1,9) -> 1062 Duplicate entry '1' for key 'c.zz'
        A: INSERT INTO c VALUES (2,2,9) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        0: CREATE TABLE d(id INT PRIMARY KEY, a INT, p INT, UNIQUE KEY pu(p,a), UNIQUE KEY zz(a), FOREIGN KEY (p) REFERENCES p(id))
        0: INSERT INTO d VALUES (1,1,1)
        A: INSERT INTO d VALUES (2,1,9) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`d`, CONSTRAINT `d_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO d VALUES (2,1,1) -> 1062 Duplicate entry '1-1' for key 'd.pu'
        A: INSERT INTO d VALUES (1,1,9) -> 1062 Duplicate entry '1' for key 'd.PRIMARY'
        A: UPDATE d SET p=9 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`d`, CONSTRAINT `d_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO d VALUES (2,2,1) -> 1
        A: UPDATE d SET p=9,a=1 WHERE id=2 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`d`, CONSTRAINT `d_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE c SET p=9,a=1 WHERE id=1 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        "#,
    );
}

/// The check option of a view comes before the constraints.
#[test]
fn inserts_check_the_view_first() {
    dml_support::check_everywhere(
        "inserts_check_the_view_first",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, CHECK (v<100))
        0: CREATE VIEW w AS SELECT * FROM t WHERE v>0 WITH CHECK OPTION
        0: INSERT INTO t VALUES (1,1),(2,2)
        A: INSERT INTO w VALUES (1,-1) -> 1369 CHECK OPTION failed 'app.w'
        A: INSERT INTO w VALUES (1,5),(3,-1) -> 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: INSERT INTO w VALUES (3,-1),(1,5) -> 1369 CHECK OPTION failed 'app.w'
        A: INSERT INTO w VALUES (1,500) -> 3819 Check constraint 't_chk_1' is violated.
        A: INSERT INTO w VALUES (3,-200) -> 1369 CHECK OPTION failed 'app.w'
        A: UPDATE w SET id=2,v=-1 WHERE id=1 -> 1369 CHECK OPTION failed 'app.w'
        A: UPDATE w SET id=2,v=200 WHERE id=1 -> 3819 Check constraint 't_chk_1' is violated.
        A: UPDATE w SET id=id+1,v=v-2 -> 1369 CHECK OPTION failed 'app.w'
        A: UPDATE w SET v=IF(id=1,-1,200) -> 1369 CHECK OPTION failed 'app.w'
        A: UPDATE w SET id=IF(id=1,2,5),v=IF(id=1,1,200) -> 3819 Check constraint 't_chk_1' is violated.
        A: UPDATE w SET id=IF(id=1,2,5),v=IF(id=1,1,'x') -> 1366 Incorrect integer value: 'x' for column 'v' at row 1
        A: UPDATE w SET id=IF(id=1,8,5),v=IF(id=1,1,'x') -> 1366 Incorrect integer value: 'x' for column 'v' at row 1
        A: INSERT IGNORE INTO w VALUES (3,-1),(1,-1),(4,4) -> 1 | 1369 CHECK OPTION failed 'app.w' | 1369 CHECK OPTION failed 'app.w'
        A: SHOW WARNINGS -> Warning,1369,CHECK OPTION failed 'app.w'; Warning,1369,CHECK OPTION failed 'app.w'
        A: SELECT * FROM t ORDER BY 1 -> 1,1; 2,2; 4,4
        "#,
    );
}

/// 1062 comes before 1452.
#[test]
fn duplicates_come_before_missing_parents() {
    dml_support::check_everywhere(
        "duplicates_come_before_missing_parents",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: INSERT INTO p VALUES (1),(2),(3)
        0: CREATE TABLE c(id INT PRIMARY KEY, u INT UNIQUE, p INT, FOREIGN KEY fp(p) REFERENCES p(id))
        0: INSERT INTO c VALUES (1,1,1),(2,2,2)
        A: INSERT INTO c VALUES (1,9,99) -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: INSERT INTO c VALUES (9,1,99) -> 1062 Duplicate entry '1' for key 'c.u'
        A: INSERT INTO c VALUES (9,9,99) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT IGNORE INTO c VALUES (1,9,99),(9,1,99),(9,9,99) -> 0 | 1062 Duplicate entry '1' for key 'c.PRIMARY' | 1062 Duplicate entry '1' for key 'c.u' | 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE c SET u=1, p=99 WHERE id=2 -> 1062 Duplicate entry '1' for key 'c.u'
        A: UPDATE c SET id=1, p=99 WHERE id=2 -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: UPDATE IGNORE c SET u=1, p=99 WHERE id=2 -> 1 | 1062 Duplicate entry '1' for key 'c.u'
        A: INSERT INTO c VALUES (1,5,5) ON DUPLICATE KEY UPDATE u=2, p=99 -> 1062 Duplicate entry '2' for key 'c.u'
        A: INSERT INTO c VALUES (1,5,99) ON DUPLICATE KEY UPDATE u=5 -> 2
        A: REPLACE INTO c VALUES (1,1,99) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: SELECT * FROM c ORDER BY 1 -> 1,5,1; 2,2,2
        "#,
    );
}

/// A foreign key on a unique column comes before the duplicate check of that column.
#[test]
fn foreign_keys_on_unique_columns() {
    dml_support::check_everywhere(
        "foreign_keys_on_unique_columns",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: INSERT INTO p VALUES (1),(2),(3)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT UNIQUE, u INT, UNIQUE(u), FOREIGN KEY (p) REFERENCES p(id))
        0: INSERT INTO c VALUES (1,1,1),(2,2,2)
        A: INSERT INTO c VALUES (1,99,9) -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: INSERT INTO c VALUES (9,99,1) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (9,1,1) -> 1062 Duplicate entry '1' for key 'c.p'
        A: UPDATE c SET p=99, u=1 WHERE id=2 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        0: CREATE TABLE d(id INT PRIMARY KEY, u INT, p INT, UNIQUE(u), UNIQUE(p), FOREIGN KEY (p) REFERENCES p(id))
        0: INSERT INTO d VALUES (1,1,1),(2,2,2)
        A: INSERT INTO d VALUES (9,1,99) -> 1062 Duplicate entry '1' for key 'd.u'
        A: UPDATE d SET p=99, u=1 WHERE id=2 -> 1062 Duplicate entry '1' for key 'd.u'
        0: CREATE TABLE e(id INT PRIMARY KEY, v INT, FOREIGN KEY (id) REFERENCES p(id))
        0: INSERT INTO e VALUES (1,1),(2,2)
        A: INSERT INTO e VALUES (1,1) -> 1062 Duplicate entry '1' for key 'e.PRIMARY'
        A: UPDATE e SET id=99 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`e`, CONSTRAINT `e_ibfk_1` FOREIGN KEY (`id`) REFERENCES `p` (`id`))
        0: CREATE TABLE f(a INT, b INT, p INT, UNIQUE(b), KEY kp(p), UNIQUE(a), FOREIGN KEY (p) REFERENCES p(id))
        0: INSERT INTO f VALUES (1,1,1),(2,2,2)
        A: INSERT INTO f VALUES (1,9,99) -> 1062 Duplicate entry '1' for key 'f.a'
        A: INSERT INTO f VALUES (9,1,99) -> 1062 Duplicate entry '1' for key 'f.b'
        A: INSERT INTO f VALUES (1,1,99) -> 1062 Duplicate entry '1' for key 'f.b'
        "#,
    );
}

/// `NOT NULL` and `CHECK` come before all keys.
#[test]
fn not_null_and_check_come_first() {
    dml_support::check_everywhere(
        "not_null_and_check_come_first",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: INSERT INTO p VALUES (1),(2),(3)
        0: CREATE TABLE c(id INT PRIMARY KEY, u INT NOT NULL UNIQUE, p INT, CHECK (u<100), FOREIGN KEY fp(p) REFERENCES p(id))
        0: INSERT INTO c VALUES (1,1,1),(2,2,2)
        A: INSERT INTO c VALUES (1,NULL,99) -> 1048 Column 'u' cannot be null
        A: INSERT INTO c VALUES (1,200,99) -> 3819 Check constraint 'c_chk_1' is violated.
        A: UPDATE c SET id=1, u=200, p=99 WHERE id=2 -> 3819 Check constraint 'c_chk_1' is violated.
        "#,
    );
}

/// A missing parent of one row comes before the duplicate of the next.
#[test]
fn foreign_keys_are_checked_row_by_row() {
    dml_support::check_everywhere(
        "foreign_keys_are_checked_row_by_row",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: INSERT INTO p VALUES (1),(2),(3)
        0: CREATE TABLE c(id INT PRIMARY KEY, u INT UNIQUE, p INT, FOREIGN KEY fp(p) REFERENCES p(id))
        0: INSERT INTO c VALUES (1,1,1),(2,2,2),(3,3,3)
        A: INSERT INTO c VALUES (4,4,99),(1,1,1) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (1,1,1),(4,4,99) -> 1062 Duplicate entry '1' for key 'c.PRIMARY'
        A: UPDATE c SET u=IF(id=3,1,u), p=IF(id=2,99,p) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE c SET u=IF(id=2,1,u), p=IF(id=3,99,p) -> 1062 Duplicate entry '1' for key 'c.u'
        A: UPDATE c SET u=IF(id=2,1,u), p=IF(id=3,99,p) ORDER BY id DESC -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        "#,
    );
}

/// The parent side of a key.
#[test]
fn restricted_parents() {
    dml_support::check_everywhere(
        "restricted_parents",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY, u INT UNIQUE)
        0: INSERT INTO p VALUES (1,1),(2,2),(3,3)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT, FOREIGN KEY fp(p) REFERENCES p(id))
        0: INSERT INTO c VALUES (1,2)
        A: UPDATE p SET id=1, u=9 WHERE id=2 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE p SET id=9, u=1 WHERE id=2 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE p SET id=9 WHERE id=2 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE p SET id=id+10 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE IGNORE p SET id=id+10 -> 3 | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: SELECT * FROM p ORDER BY 1 -> 2,2; 11,1; 13,3
        A: DELETE IGNORE FROM p -> 2 | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: SELECT * FROM p ORDER BY 1 -> 2,2
        "#,
    );
}

/// The unique keys are checked in the order in which `CREATE TABLE` sorts them.
#[test]
fn unique_keys_are_checked_in_order() {
    dml_support::check_everywhere(
        "unique_keys_are_checked_in_order",
        r#"
        0: CREATE TABLE o (id INT PRIMARY KEY, a INT, b INT NOT NULL, c INT, s VARCHAR(10), v INT DEFAULT 0, UNIQUE KEY ks (s(2)), UNIQUE KEY ka (a), UNIQUE KEY kb (b), UNIQUE KEY kc (c))
        0: INSERT INTO o VALUES (1,1,1,1,'aaa',0),(2,2,2,2,'bbb',0),(3,3,3,3,'ccc',0),(4,4,4,4,'ddd',0)
        0: INSERT INTO o VALUES (9,1,2,3,'ddd',0) -> 1062 Duplicate entry '2' for key 'o.kb'
        0: INSERT INTO o VALUES (9,1,2,3,'ddd',0) ON DUPLICATE KEY UPDATE v=v+1
        0: INSERT INTO o VALUES (9,1,9,3,'ddd',0) ON DUPLICATE KEY UPDATE v=v+1
        0: INSERT INTO o VALUES (9,9,9,3,'ddd',0) ON DUPLICATE KEY UPDATE v=v+1
        0: SELECT id,v FROM o ORDER BY id
        0: UPDATE o SET a=2, b=3, c=4, s='bbb' WHERE id=1 -> 1062 Duplicate entry '3' for key 'o.kb'
        0: SHOW INDEX FROM o
        0: REPLACE INTO o VALUES (9,1,2,3,'ddd',0)
        0: SELECT * FROM o ORDER BY 1
        "#,
    );
}

/// A check option sees 0 for an `AUTO_INCREMENT` value that is not given.
#[test]
fn view_checks_with_generated_ids() {
    dml_support::check_everywhere(
        "view_checks_with_generated_ids",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY AUTO_INCREMENT, v INT, u INT UNIQUE)
        0: CREATE VIEW w AS SELECT * FROM t WHERE id > 0 WITH CHECK OPTION
        0: CREATE VIEW w2 AS SELECT * FROM t WHERE id < 3 WITH CHECK OPTION
        A: INSERT INTO w(v,u) VALUES (1,1) -> 1369 CHECK OPTION failed 'app.w'
        A: INSERT IGNORE INTO w(v,u) VALUES (1,1) -> 0 | 1369 CHECK OPTION failed 'app.w'
        A: INSERT INTO w2(v,u) VALUES (1,1),(2,2) -> 2
        A: INSERT INTO w2(v,u) VALUES (1,3),(2,4) -> 2
        A: INSERT IGNORE INTO w2(v,u) VALUES (1,3),(2,4),(5,5) -> 1 | 1062 Duplicate entry '3' for key 't.u' | 1062 Duplicate entry '4' for key 't.u'
        A: INSERT IGNORE INTO w2(v,u) VALUES (1,3),(2,14),(5,15) -> 2 | 1062 Duplicate entry '3' for key 't.u'
        "#,
    );
}

/// A foreign key is checked before the keys that come after its index.
#[test]
fn upserts_check_foreign_keys_before_later_keys() {
    dml_support::check_everywhere(
        "upserts_check_foreign_keys_before_later_keys",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: INSERT INTO p VALUES (1)
        0: CREATE TABLE c(id INT PRIMARY KEY, a INT, b INT, UNIQUE KEY ka(a), UNIQUE KEY kb(b), FOREIGN KEY (a) REFERENCES p(id))
        0: CREATE TABLE d(id INT PRIMARY KEY, a INT, b INT, UNIQUE KEY ka(a), UNIQUE KEY kb(b), FOREIGN KEY (b) REFERENCES p(id))
        0: INSERT INTO c VALUES (1,1,1)
        0: INSERT INTO d VALUES (1,1,1)
        A: INSERT INTO c VALUES (2,9,1) ON DUPLICATE KEY UPDATE id=id+10 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`a`) REFERENCES `p` (`id`))
        A: INSERT INTO c VALUES (1,9,1) ON DUPLICATE KEY UPDATE id=id+10 -> 2
        A: INSERT INTO c VALUES (11,9,1) ON DUPLICATE KEY UPDATE id=id+10 -> 2
        A: INSERT IGNORE INTO c VALUES (2,9,1) ON DUPLICATE KEY UPDATE id=id+10 -> 0 | 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`a`) REFERENCES `p` (`id`))
        A: REPLACE INTO c VALUES (2,9,1) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`a`) REFERENCES `p` (`id`))
        A: INSERT INTO d VALUES (2,1,9) ON DUPLICATE KEY UPDATE id=id+10 -> 2
        A: INSERT INTO d VALUES (2,2,9) ON DUPLICATE KEY UPDATE id=id+10 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`d`, CONSTRAINT `d_ibfk_1` FOREIGN KEY (`b`) REFERENCES `p` (`id`))
        A: REPLACE INTO d VALUES (2,1,9) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`d`, CONSTRAINT `d_ibfk_1` FOREIGN KEY (`b`) REFERENCES `p` (`id`))
        A: SELECT * FROM c ORDER BY 1 -> 21,1,1
        A: SELECT * FROM d ORDER BY 1 -> 11,1,1
        "#,
    );
}

/// The same for `UPDATE`.
#[test]
fn updates_check_the_view_first() {
    dml_support::check_everywhere(
        "updates_check_the_view_first",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, CHECK (v<100))
        0: CREATE VIEW w AS SELECT * FROM t WHERE v<50 WITH CHECK OPTION
        0: INSERT INTO t VALUES (1,1),(2,2)
        A: INSERT INTO w VALUES (3,200) -> 1369 CHECK OPTION failed 'app.w'
        A: UPDATE w SET v=200 WHERE id=1 -> 1369 CHECK OPTION failed 'app.w'
        A: INSERT INTO w VALUES (1,1) ON DUPLICATE KEY UPDATE v=200 -> 1369 CHECK OPTION failed 'app.w'
        A: REPLACE INTO w VALUES (1,200) -> 1369 CHECK OPTION failed 'app.w'
        A: UPDATE IGNORE w SET v=200 WHERE id=1 -> 1 | 1369 CHECK OPTION failed 'app.w'
        A: UPDATE IGNORE w SET v=60 WHERE id=1 -> 1 | 1369 CHECK OPTION failed 'app.w'
        A: UPDATE IGNORE w SET v=IF(id=1,60,7) -> 2 | 1369 CHECK OPTION failed 'app.w'
        A: INSERT IGNORE INTO w VALUES (1,1) ON DUPLICATE KEY UPDATE v=60 -> 1 | 1369 CHECK OPTION failed 'app.w'
        A: INSERT IGNORE INTO w VALUES (1,1),(3,3),(2,2) ON DUPLICATE KEY UPDATE v=200 -> 3 | 1369 CHECK OPTION failed 'app.w' | 1369 CHECK OPTION failed 'app.w'
        A: INSERT IGNORE INTO w VALUES (1,1),(3,3),(2,2) ON DUPLICATE KEY UPDATE v=v -> 3
        A: SELECT * FROM t ORDER BY 1 -> 1,1; 2,7; 3,3
        "#,
    );
}

/// A name that does not exist is an error even if an earlier row is bad.
#[test]
fn wrong_names_come_first() {
    dml_support::check_everywhere(
        "wrong_names_come_first",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES (1,1)
        A: INSERT INTO t VALUES (1,1),(2,nope) -> 1054 Unknown column 'nope' in 'field list'
        A: INSERT INTO t VALUES (1,1),(2,2,2) -> 1136 Column count doesn't match value count at row 2
        A: INSERT INTO t VALUES (2,'x'),(3,nope) -> 1054 Unknown column 'nope' in 'field list'
        A: INSERT INTO t VALUES (1,1),(2,t.zz) -> 1054 Unknown column 't.zz' in 'field list'
        A: INSERT INTO t VALUES (1,1),(2,ABS(1,2)) -> 1582 Incorrect parameter count in the call to native function 'ABS'
        A: INSERT INTO t VALUES (1,1),(2,(SELECT 1,2)) -> 1241 Operand should contain 1 column(s)
        A: INSERT INTO t VALUES (1,1),(2,(SELECT 1 UNION SELECT 2)) -> 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: INSERT INTO t VALUES (2,(SELECT 1 UNION SELECT 2)),(1,1) -> 1242 Subquery returns more than 1 row
        A: INSERT INTO t VALUES (1,1),(2,9999999999) -> 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: INSERT INTO t VALUES (2,9999999999),(1,1) -> 1264 Out of range value for column 'v' at row 1
        A: SELECT * FROM t ORDER BY 1 -> 1,1
        "#,
    );
}
