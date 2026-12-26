//! Audit regressions for subqueries in `VALUES` and `ON DUPLICATE KEY UPDATE`. The expectations are
//! what MySQL 8.4 does.

mod dml_support;

use rustsql::{QueryOutput, Session, SessionConfig};

/// Runs a script in which `<values>` and `<values of another table>` stand for the warnings about
/// the deprecated `VALUES()`.
fn check(tag: &str, script: &str) {
    let script = script
        .replace("<values>", DEPRECATED_VALUES)
        .replace("<values of another table>", VALUES_OF_OTHER);
    dml_support::check(tag, &script);
}

const DEPRECATED_VALUES: &str = "1287 'VALUES function' is deprecated and will be removed in a future release. Please \
     use an alias (INSERT INTO ... VALUES (...) AS alias) and replace VALUES(col) in the \
     ON DUPLICATE KEY UPDATE clause with alias.col instead";

const VALUES_OF_OTHER: &str = "1287 The VALUES function is deprecated and will be removed in a future release. It \
     always returns NULL in this context. If you meant to access a value from the VALUES \
     clause of the INSERT statement, consider using an alias (INSERT INTO ... VALUES (...) \
     AS alias) and reference alias.col instead of VALUES(col) in the ON DUPLICATE KEY \
     UPDATE clause.";

/// Subqueries of `ON DUPLICATE KEY UPDATE` read the row that is there, the new row and other tables.
#[test]
fn subqueries_in_on_duplicate_key_update() {
    check(
        "subqueries_in_on_duplicate_key_update",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT, n VARCHAR(10))
        0: INSERT INTO s VALUES (1,10,'a'),(2,20,'b'),(3,30,'c')
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, w INT)
        0: INSERT INTO t VALUES (1,1,1),(2,2,2)
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=2) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,20,1; 2,2,2
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE s.id=t.id) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,10,1; 2,2,2
        A: INSERT INTO t VALUES (1,3,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE s.id=VALUES(v)) -> 2 | <values>
        A: SELECT * FROM t ORDER BY id -> 1,30,1; 2,2,2
        A: INSERT INTO t VALUES (1,2,5) AS new ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE s.id=new.v)+1 -> 2
        A: SELECT * FROM t ORDER BY id -> 1,21,1; 2,2,2
        A: INSERT INTO t VALUES (1,2,5),(2,3,6),(3,4,7) AS new(a,b,c) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE s.id=b), w=(SELECT COUNT(*) FROM s WHERE id<=c) -> 5
        A: SELECT * FROM t ORDER BY id -> 1,20,3; 2,30,3; 3,4,7
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=(SELECT MAX(v) FROM t) -> 1093 You can't specify target table 't' for update in FROM clause
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=(SELECT m FROM (SELECT MAX(v) m FROM t) d) -> 1093 You can't specify target table 't' for update in FROM clause
        A: SELECT * FROM t ORDER BY id -> 1,20,3; 2,30,3; 3,4,7
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s) -> 1242 Subquery returns more than 1 row
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=(SELECT x,id FROM s) -> 1241 Operand should contain 1 column(s)
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=(SELECT nosuch FROM s) -> 1054 Unknown column 'nosuch' in 'field list'
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM nosuch) -> 1146 Table 'app.nosuch' doesn't exist
        A: INSERT INTO t VALUES (9,2,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s) -> 1
        A: INSERT INTO t VALUES (9,2,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s) -> 1242 Subquery returns more than 1 row
        A: INSERT IGNORE INTO t VALUES (9,2,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s) -> 2 | 1242 Subquery returns more than 1 row
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=IF(EXISTS(SELECT 1 FROM s WHERE id=1),7,8), w=v -> 2
        A: SELECT * FROM t ORDER BY id -> 1,7,7; 2,30,3; 3,4,7; 9,NULL,5
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=v+(SELECT SUM(x) FROM s), w=(SELECT v) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,67,67; 2,30,3; 3,4,7; 9,NULL,5
        A: INSERT INTO t VALUES (1,2,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=99) -> 2
        A: INSERT INTO t SELECT id, x, 0 FROM s ON DUPLICATE KEY UPDATE v=(SELECT MIN(x) FROM s), w=x -> 6
        A: SELECT * FROM t ORDER BY id -> 1,10,10; 2,10,20; 3,10,30; 9,NULL,5
        A: INSERT INTO t SELECT id, x, 0 FROM s ON DUPLICATE KEY UPDATE v=(SELECT s2.x+t.id FROM s s2 WHERE s2.id=s.id) -> 6
        A: SELECT * FROM t ORDER BY id -> 1,11,10; 2,22,20; 3,33,30; 9,NULL,5
        A: INSERT INTO t SET id=2, v=1 ON DUPLICATE KEY UPDATE w=(SELECT n FROM s WHERE id=1) -> 1366 Incorrect integer value: 'a' for column 'w' at row 1
        A: INSERT INTO t VALUES (2,1,1) ON DUPLICATE KEY UPDATE id=(SELECT 3) -> 1062 Duplicate entry '3' for key 't.PRIMARY'
        A: INSERT INTO t VALUES (2,1,1) ON DUPLICATE KEY UPDATE id=(SELECT 44) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,11,10; 3,33,30; 9,NULL,5; 44,22,20
        A: INSERT INTO t VALUES (3,1,1) ON DUPLICATE KEY UPDATE v=(WITH c AS (SELECT 5 z) SELECT z FROM c), w=2 IN (SELECT id FROM s) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,11,10; 3,5,1; 9,NULL,5; 44,22,20
        A: PREPARE p FROM 'INSERT INTO t VALUES (3,1,1) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=?)'
        A: SET @a=3
        A: EXECUTE p USING @a -> 2
        A: SELECT * FROM t ORDER BY id -> 1,11,10; 3,30,1; 9,NULL,5; 44,22,20
        "#,
    );
}

/// Which row a name in such a subquery stands for.
#[test]
fn names_in_on_duplicate_key_update() {
    check(
        "names_in_on_duplicate_key_update",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT, v INT)
        0: INSERT INTO s VALUES (1,10,100),(2,20,200),(3,30,300)
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, w INT)
        0: INSERT INTO t VALUES (1,1,1),(2,2,2)
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT MAX(v) FROM t t2) -> 2
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(WITH c AS (SELECT MAX(v) m FROM t) SELECT m FROM c) -> 1093 You can't specify target table 't' for update in FROM clause
        A: INSERT INTO t SELECT id,x,v FROM s ON DUPLICATE KEY UPDATE v=(SELECT MAX(v) FROM t) -> 3
        A: INSERT INTO t SELECT id,1,1 FROM t ON DUPLICATE KEY UPDATE v=(SELECT MAX(x) FROM s) -> 5
        A: SELECT * FROM t ORDER BY id -> 1,30,1; 2,30,2; 3,30,300
        A: INSERT INTO t VALUES (1,2,5) AS new ON DUPLICATE KEY UPDATE v=(SELECT new.v FROM s WHERE id=new.v), w=(SELECT v FROM s WHERE id=2) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,2,200; 2,30,2; 3,30,300
        A: INSERT INTO t VALUES (1,2,5) AS new(a,b,c) ON DUPLICATE KEY UPDATE v=(SELECT b), w=(SELECT c+w) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,2,205; 2,30,2; 3,30,300
        A: INSERT INTO t VALUES (1,2,5) AS new(a,b,c) ON DUPLICATE KEY UPDATE v=(SELECT new.v) -> 1054 Unknown column 'new.v' in 'field list'
        A: INSERT INTO t VALUES (1,2,5) AS new(a,x,c) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=1), w=(SELECT new.x FROM s WHERE id=1) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,10,2; 2,30,2; 3,30,300
        A: INSERT INTO t VALUES (1,2,5) AS new ON DUPLICATE KEY UPDATE v=(SELECT w), w=(SELECT zz) -> 1052 Column 'w' in field list is ambiguous
        A: INSERT INTO t VALUES (1,2,5) AS new ON DUPLICATE KEY UPDATE v=(SELECT v+new.v+VALUES(v)) -> 1052 Column 'v' in field list is ambiguous
        A: SELECT * FROM t ORDER BY id -> 1,10,2; 2,30,2; 3,30,300
        A: INSERT INTO t(id,v) VALUES (1,2) ON DUPLICATE KEY UPDATE v=(SELECT COALESCE(VALUES(w),77)) -> 2 | <values>
        A: SELECT * FROM t ORDER BY id -> 1,77,2; 2,30,2; 3,30,300
        A: INSERT INTO t(id,v) VALUES (1,2) ON DUPLICATE KEY UPDATE v=(SELECT s.x FROM s WHERE s.id=(SELECT MIN(s3.id)+t.id FROM s s3 WHERE s3.id>=VALUES(v)-1)) -> 2 | <values of another table>
        A: SELECT * FROM t ORDER BY id -> 1,NULL,2; 2,30,2; 3,30,300
        A: INSERT INTO t SELECT id, x, 5 FROM s s9 ON DUPLICATE KEY UPDATE v=(SELECT COUNT(*) FROM s WHERE s.id<=s9.id), w=s9.v -> 6
        A: SELECT * FROM t ORDER BY id -> 1,1,100; 2,2,200; 3,3,300
        A: INSERT INTO t SELECT id, x, 5 FROM s s9 ON DUPLICATE KEY UPDATE v=(SELECT s9.x) -> 6
        A: SELECT * FROM t ORDER BY id -> 1,10,100; 2,20,200; 3,30,300
        A: INSERT INTO t VALUES (1,1,1) ON DUPLICATE KEY UPDATE v=(SELECT 3), v=(SELECT v+1) -> 2
        A: SELECT * FROM t WHERE id=1 -> 1,4,100
        A: INSERT INTO t VALUES (1,1,1) ON DUPLICATE KEY UPDATE v=(SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='app' AND table_name='s') -> 2
        A: SELECT * FROM t WHERE id=1 -> 1,1,100
        "#,
    );
}

/// `VALUES()` and the row alias in subqueries, and `IGNORE` with a subquery of more than one row.
#[test]
fn values_in_subqueries() {
    check(
        "values_in_subqueries",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT, v INT)
        0: INSERT INTO s VALUES (1,10,100),(2,20,200)
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, w INT)
        0: INSERT INTO t VALUES (1,1,1),(2,2,2)
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=VALUES(v)+VALUES(w), w=VALUES(w) -> 2 | <values> | <values> | <values>
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT VALUES(v) FROM s LIMIT 1), w=(SELECT VALUES(w)) -> 2 | <values of another table> | <values>
        A: SELECT * FROM t -> 1,NULL,5; 2,2,2
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT VALUES(zz)) -> 1054 Unknown column 'zz' in 'field list'
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=VALUES(zz)) -> 1054 Unknown column 'zz' in 'where clause'
        A: INSERT INTO t(id,w) VALUES (1,5) AS new ON DUPLICATE KEY UPDATE v=(SELECT v+10) -> 1
        A: INSERT INTO t(id,w) VALUES (1,5) AS new ON DUPLICATE KEY UPDATE v=(SELECT v+w) -> 1052 Column 'w' in field list is ambiguous
        A: INSERT INTO t(id,w) VALUES (1,5) AS new ON DUPLICATE KEY UPDATE v=(SELECT new.v) -> 1054 Unknown column 'new.v' in 'field list'
        A: INSERT INTO t(id,w) VALUES (1,5) AS new ON DUPLICATE KEY UPDATE v=(SELECT t.w+new.w FROM s WHERE s.id=new.id) -> 2
        A: INSERT INTO t(id,w) VALUES (1,5) AS new(v,x) ON DUPLICATE KEY UPDATE v=(SELECT t.v) -> 1
        A: INSERT INTO t(id,w) VALUES (1,5) AS new(a,x) ON DUPLICATE KEY UPDATE v=x+w+v+a+(SELECT 100+v) -> 2
        A: SELECT * FROM t -> 1,131,5; 2,2,2
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT id FROM s WHERE id=1 ORDER BY t.id LIMIT 1) -> 2
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT x+w y FROM s GROUP BY y ORDER BY y LIMIT 1) -> 2
        A: INSERT INTO t VALUES (1,5,5) ON DUPLICATE KEY UPDATE v=(SELECT 7 UNION SELECT w ORDER BY 1 LIMIT 1) -> 2
        A: SELECT * FROM t -> 1,5,5; 2,2,2
        A: INSERT INTO t SELECT id,x,v FROM s ON DUPLICATE KEY UPDATE v=(SELECT s.v+t.v), w=x -> 4
        A: INSERT INTO t SELECT id,x,v FROM s ON DUPLICATE KEY UPDATE v=(SELECT v) -> 1052 Column 'v' in field list is ambiguous
        A: INSERT INTO t SELECT s.id,x,1 FROM s WHERE id>99 ON DUPLICATE KEY UPDATE v=(SELECT nosuch) -> 1054 Unknown column 'nosuch' in 'field list'
        A: SELECT * FROM t ORDER BY id -> 1,105,10; 2,202,20
        A: UPDATE IGNORE t SET v=(SELECT id FROM s) WHERE id=1 -> 1 | 1242 Subquery returns more than 1 row
        A: DELETE IGNORE FROM t WHERE v=(SELECT id FROM s) -> 0 | 1242 Subquery returns more than 1 row
        A: INSERT IGNORE INTO t SELECT 7,(SELECT id FROM s),3 -> 1 | 1242 Subquery returns more than 1 row
        A: SELECT * FROM t ORDER BY id -> 1,NULL,10; 2,202,20; 7,NULL,3
        "#,
    );
}

/// The columns of views, derived tables and `WITH` tables hide those of the new row.
#[test]
fn names_of_views_and_derived_tables() {
    check(
        "names_of_views_and_derived_tables",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT, v INT)
        0: INSERT INTO s VALUES (1,10,100),(2,20,200)
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, w INT)
        0: CREATE VIEW vs AS SELECT * FROM s
        0: CREATE VIEW vx(id, q) AS SELECT id, x FROM s
        0: INSERT INTO t VALUES (1,1,1),(2,2,2)
        A: INSERT INTO t VALUES (1,5,6) ON DUPLICATE KEY UPDATE v=(SELECT VALUES(v)+q FROM vx WHERE id=1), w=(SELECT VALUES(w)+x FROM vs WHERE id=1) -> 2 | <values> | <values>
        A: SELECT * FROM t -> 1,15,16; 2,2,2
        A: INSERT INTO t VALUES (1,5,6) ON DUPLICATE KEY UPDATE v=(SELECT VALUES(w)+x FROM (SELECT * FROM (SELECT * FROM s) d) e WHERE id=1), w=(WITH c AS (SELECT s.* FROM s) SELECT VALUES(w)+c.x FROM c WHERE id=2) -> 2 | <values> | <values>
        A: SELECT * FROM t -> 1,16,26; 2,2,2
        A: INSERT INTO t VALUES (1,5,6) ON DUPLICATE KEY UPDATE v=(WITH RECURSIVE c AS (SELECT 1 n UNION ALL SELECT n+1 FROM c WHERE n<VALUES(v)) SELECT SUM(n) FROM c) -> 2 | <values>
        A: INSERT INTO t VALUES (1,5,6) AS new ON DUPLICATE KEY UPDATE v=(WITH RECURSIVE c AS (SELECT 1 n UNION ALL SELECT n+1 FROM c WHERE n<new.v) SELECT SUM(n) FROM c) -> 1
        A: SELECT * FROM t -> 1,15,26; 2,2,2
        A: INSERT INTO t VALUES (1,5,6) AS new ON DUPLICATE KEY UPDATE v=(SELECT SUM(d.id) FROM (SELECT id FROM s WHERE id<new.v) d) -> 2
        A: SELECT * FROM t -> 1,3,26; 2,2,2
        "#,
    );
}

/// A view as the target.
#[test]
fn subqueries_through_views() {
    check(
        "subqueries_through_views",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, n VARCHAR(10))
        0: INSERT INTO s VALUES (1,'abc')
        0: CREATE TABLE t(id INT PRIMARY KEY, n VARCHAR(30), v INT)
        0: CREATE VIEW vt AS SELECT id, n FROM t WHERE id<100 WITH CHECK OPTION
        0: CREATE VIEW vr(k, m, w) AS SELECT id, n, v FROM t
        0: INSERT INTO t VALUES (1,'p',1),(2,'q',2)
        A: INSERT INTO vt(id,n) VALUES (1,'q') ON DUPLICATE KEY UPDATE n=(SELECT CONCAT(n,VALUES(n)) FROM s) -> 2 | <values of another table>
        A: INSERT INTO vt(id,n) VALUES (2,'q') ON DUPLICATE KEY UPDATE id=(SELECT 100+id FROM s) -> 1369 CHECK OPTION failed 'app.vt'
        A: SELECT id,n FROM t ORDER BY id -> 1,NULL; 2,q
        A: INSERT INTO vt(id,n) VALUES ((SELECT 7),(SELECT n FROM s)) -> 1
        A: INSERT INTO vt(id,n) VALUES ((SELECT 700),(SELECT n FROM s)) -> 1369 CHECK OPTION failed 'app.vt'
        A: INSERT INTO vr VALUES (2,'z',5) ON DUPLICATE KEY UPDATE m=(SELECT CONCAT(n,VALUES(m)) FROM s), w=(SELECT w+VALUES(w)+k) -> 2 | <values> | <values>
        A: INSERT INTO vr VALUES (1,'z',5) ON DUPLICATE KEY UPDATE m=(SELECT CONCAT(n,vr.k) FROM s) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,abc1,1; 2,abcz,9; 7,abc,NULL
        "#,
    );
}

/// The columns of a view in the subqueries of `UPDATE` and `DELETE`.
#[test]
fn updates_of_views_with_subqueries() {
    check(
        "updates_of_views_with_subqueries",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, n VARCHAR(10), z INT)
        0: INSERT INTO s VALUES (1,'abc',7),(2,'def',8)
        0: CREATE TABLE t(id INT PRIMARY KEY, n VARCHAR(30), v INT)
        0: CREATE VIEW vr(k, m, w) AS SELECT id, n, v FROM t
        0: INSERT INTO t VALUES (1,'p',1),(2,'q',2)
        A: UPDATE vr SET w=(SELECT w+k) -> 2
        A: UPDATE vr SET w=(SELECT z+w+k FROM s WHERE id=k) -> 2
        A: UPDATE vr SET m=(SELECT CONCAT(n,m) FROM s WHERE id=k) -> 2
        A: UPDATE vr SET m=(SELECT CONCAT(n,vr.m) FROM s WHERE id=vr.k) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,abcabcp,10; 2,defdefq,14
        A: UPDATE vr x SET m=(SELECT CONCAT(n,x.m,m) FROM s WHERE id=x.k) -> 2
        A: DELETE FROM vr WHERE w=(SELECT z+w-7 FROM s WHERE id=k) -> 1
        A: SELECT * FROM t ORDER BY id -> 2,defdefdefqdefdefq,14
        "#,
    );
}

/// An `INSERT` in a trigger may have all of this too.
#[test]
fn inserts_in_triggers() {
    check(
        "inserts_in_triggers",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT)
        0: INSERT INTO s VALUES (1,10),(2,20)
        0: CREATE TABLE a(id INT PRIMARY KEY)
        0: CREATE TABLE l1(id INT PRIMARY KEY, v INT, w INT)
        0: CREATE TABLE l2(id INT PRIMARY KEY, v INT, w INT)
        0: CREATE TABLE l3(id INT PRIMARY KEY, v INT, w INT)
        0: CREATE TABLE l4(id INT PRIMARY KEY, v INT, w INT)
        0: CREATE TABLE l5(id INT PRIMARY KEY, v INT, w INT)
        0: CREATE TRIGGER t1 AFTER INSERT ON a FOR EACH ROW INSERT INTO l1 VALUES (1,1,1) AS n(p,q,r) ON DUPLICATE KEY UPDATE v=v+q, w=NEW.id
        0: CREATE TRIGGER t2 AFTER INSERT ON a FOR EACH ROW INSERT INTO l2 SELECT 1,x,x FROM s WHERE id=1 ON DUPLICATE KEY UPDATE v=v+x
        0: CREATE TRIGGER t3 AFTER INSERT ON a FOR EACH ROW INSERT INTO l3 VALUES (1,1,NEW.id) AS n ON DUPLICATE KEY UPDATE v=l3.v+(SELECT x FROM s WHERE id=NEW.id), w=(SELECT l3.w+n.w)
        0: CREATE TRIGGER t4 AFTER INSERT ON a FOR EACH ROW INSERT INTO l4 SET id=NEW.id, v=(SELECT id+x FROM s WHERE s.id=NEW.id), w=(SELECT v+1)
        0: CREATE TRIGGER t5 AFTER INSERT ON a FOR EACH ROW REPLACE INTO l5 VALUES (1,(SELECT x FROM s WHERE s.id=NEW.id),(SELECT v+NEW.id))
        A: INSERT INTO a VALUES (1),(2) -> 2
        A: SELECT * FROM l1 -> 1,2,2
        A: SELECT * FROM l2 -> 1,20,10
        A: SELECT * FROM l3 -> 1,21,3
        A: SELECT * FROM l4 -> 1,11,12; 2,22,23
        A: SELECT * FROM l5 -> 1,20,22
        A: DROP TRIGGER t4
        A: CREATE TRIGGER t4 AFTER INSERT ON a FOR EACH ROW INSERT INTO l4 VALUES (3,(SELECT MAX(v) FROM l4),1)
        A: INSERT INTO a VALUES (3) -> 1093 You can't specify target table 'l4' for update in FROM clause
        A: SELECT * FROM a -> 1; 2
        "#,
    );
}

/// A string that is no number is shown, one that starts with a number is truncated.
#[test]
fn errors_name_the_value() {
    check(
        "errors_name_the_value",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, n VARCHAR(20))
        0: INSERT INTO s VALUES (1,'a'),(2,'12x'),(3,'99999999999')
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, b BIGINT, f DOUBLE, c DECIMAL(5,2), e ENUM('x','y'), d DATE, u TINYINT UNSIGNED)
        A: INSERT INTO t(id,v) VALUES (1,'a') -> 1366 Incorrect integer value: 'a' for column 'v' at row 1
        A: INSERT INTO t(id,v) VALUES (1,'12x') -> 1265 Data truncated for column 'v' at row 1
        A: INSERT INTO t(id,v) VALUES (1,'99999999999') -> 1264 Out of range value for column 'v' at row 1
        A: INSERT INTO t(id,v) VALUES (1,'') -> 1366 Incorrect integer value: '' for column 'v' at row 1
        A: INSERT INTO t(id,b) VALUES (1,'a') -> 1366 Incorrect integer value: 'a' for column 'b' at row 1
        A: INSERT INTO t(id,f) VALUES (1,'a') -> 1265 Data truncated for column 'f' at row 1
        A: INSERT INTO t(id,f) VALUES (1,'1.5x') -> 1265 Data truncated for column 'f' at row 1
        A: INSERT INTO t(id,c) VALUES (1,'a') -> 1366 Incorrect decimal value: 'a' for column 'c' at row 1
        A: INSERT INTO t(id,c) VALUES (1,'1.5x') -> 1366 Incorrect decimal value: '1.5x' for column 'c' at row 1
        A: INSERT INTO t(id,e) VALUES (1,'a') -> 1265 Data truncated for column 'e' at row 1
        A: INSERT INTO t(id,d) VALUES (1,'a') -> 1292 Incorrect date value: 'a' for column 'd' at row 1
        A: INSERT INTO t(id,u) VALUES (1,'-1') -> 1264 Out of range value for column 'u' at row 1
        A: INSERT INTO t(id,v) SELECT 1,n FROM s WHERE id=1 -> 1366 Incorrect integer value: 'a' for column 'v' at row 1
        A: INSERT INTO t(id,v) SELECT 1,n FROM s WHERE id=2 -> 1265 Data truncated for column 'v' at row 1
        A: INSERT INTO t(id,v) VALUES (5,5) -> 1
        A: UPDATE t SET v='a' -> 1366 Incorrect integer value: 'a' for column 'v' at row 1
        A: UPDATE t SET v='12x' -> 1265 Data truncated for column 'v' at row 1
        A: UPDATE t SET v=(SELECT n FROM s WHERE id=1) -> 1366 Incorrect integer value: 'a' for column 'v' at row 1
        A: UPDATE t SET v=(SELECT n FROM s WHERE id=2) -> 1265 Data truncated for column 'v' at row 1
        A: UPDATE t SET v=(SELECT n FROM s WHERE id=3) -> 1264 Out of range value for column 'v' at row 1
        "#,
    );
}

/// The same for temporary tables.
#[test]
fn subqueries_with_temporary_tables() {
    check(
        "subqueries_with_temporary_tables",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT)
        0: INSERT INTO s VALUES (1,10),(2,20)
        A: CREATE TEMPORARY TABLE t(id INT PRIMARY KEY, v INT)
        A: INSERT INTO t VALUES (1,1),(2,2) -> 2
        A: INSERT INTO t VALUES (1,1),(2,1) ON DUPLICATE KEY UPDATE v=(SELECT x+t.id+VALUES(v) FROM s WHERE s.id=t.id) -> 4 | <values>
        A: INSERT INTO t VALUES (3,(SELECT id+x FROM s WHERE s.id=1)),(4,(SELECT t.id)) -> 2
        A: SELECT * FROM t ORDER BY id -> 1,12; 2,23; 3,11; 4,4
        A: CREATE TEMPORARY TABLE u(id INT PRIMARY KEY, x INT)
        A: INSERT INTO u VALUES (1,99) -> 1
        A: INSERT INTO t VALUES (1,1) ON DUPLICATE KEY UPDATE v=(SELECT x FROM u) -> 2
        A: INSERT INTO s VALUES (1,1) ON DUPLICATE KEY UPDATE x=(SELECT x+1 FROM u) -> 2
        A: SELECT * FROM t WHERE id=1 -> 1,99
        A: SELECT * FROM s WHERE id=1 -> 1,100
        "#,
    );
}

/// A trigger may not change any table that the statement reads.
#[test]
fn triggers_may_not_change_tables_that_are_read() {
    check(
        "triggers_may_not_change_tables_that_are_read",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT)
        0: INSERT INTO s VALUES (1,10),(2,20)
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE q(id INT PRIMARY KEY, v INT)
        0: INSERT INTO q VALUES (1,1)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW UPDATE s SET x=x+1 WHERE id=NEW.id
        0: CREATE TRIGGER bu BEFORE UPDATE ON q FOR EACH ROW UPDATE s SET x=x+1 WHERE id=NEW.id
        0: CREATE TRIGGER bd BEFORE DELETE ON q FOR EACH ROW UPDATE s SET x=x+1 WHERE id=OLD.id
        A: INSERT INTO t SELECT * FROM s -> 1442 Can't update table 's' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: INSERT INTO t VALUES (1,(SELECT x FROM s WHERE id=1)) -> 1442 Can't update table 's' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: INSERT INTO t VALUES (1,1) -> 1
        A: UPDATE q SET v=(SELECT x FROM s WHERE id=1) -> 1442 Can't update table 's' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: UPDATE q SET v=2 WHERE id IN (SELECT id FROM s) -> 1442 Can't update table 's' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: UPDATE q SET v=2 WHERE id=1 -> 1
        A: UPDATE q JOIN s ON s.id=q.id SET q.v=5 -> 1442 Can't update table 's' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: DELETE FROM q WHERE id IN (SELECT id FROM s) -> 1442 Can't update table 's' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: DELETE q FROM q JOIN s ON s.id=q.id -> 1442 Can't update table 's' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: DELETE FROM q -> 1
        A: SELECT * FROM s ORDER BY id -> 1,13; 2,20
        A: SELECT * FROM t -> 1,1
        A: SELECT * FROM q ->
        "#,
    );
}

/// Subqueries in `VALUES` may read the columns before them.
#[test]
fn subqueries_in_values() {
    check(
        "subqueries_in_values",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT, n VARCHAR(10))
        0: INSERT INTO s VALUES (1,10,'a'),(2,20,'b'),(3,30,'c')
        0: CREATE TABLE t(id INT PRIMARY KEY AUTO_INCREMENT, v INT, w INT NOT NULL DEFAULT 7, g INT AS (v+1))
        A: INSERT INTO t(id,v) VALUES (4,(SELECT x FROM s WHERE id=1)) -> 1
        A: INSERT INTO t(v,w) VALUES ((SELECT x FROM s WHERE id=1),(SELECT id FROM s WHERE id=2)),((SELECT MAX(x) FROM s),3) -> 2
        A: INSERT INTO t(id,v) VALUES (10, id+1) -> 1
        A: INSERT INTO t(id,v) VALUES (11, (SELECT id+1)) -> 1
        A: INSERT INTO t(id,v) VALUES (12, (SELECT x FROM s WHERE s.id=t.id-11)) -> 1
        A: INSERT INTO t(id,v) VALUES (13, (SELECT MAX(v) FROM t)) -> 1093 You can't specify target table 't' for update in FROM clause
        A: INSERT INTO t(id,v) VALUES (13, (SELECT m FROM (SELECT MAX(v) m FROM t) d)) -> 1
        A: INSERT INTO t(id,w) VALUES (14, (SELECT x FROM s WHERE id=99)) -> 1048 Column 'w' cannot be null
        A: INSERT IGNORE INTO t(id,w) VALUES (14, (SELECT x FROM s WHERE id=99)) -> 1 | 1048 Column 'w' cannot be null
        A: INSERT INTO t(id,w) VALUES (15, (SELECT x FROM s)) -> 1242 Subquery returns more than 1 row
        A: INSERT IGNORE INTO t(id,w) VALUES (15, (SELECT x FROM s)) -> 1 | 1242 Subquery returns more than 1 row | 1048 Column 'w' cannot be null
        A: INSERT INTO t(id,w) VALUES (16, (SELECT x,id FROM s)) -> 1241 Operand should contain 1 column(s)
        A: INSERT INTO t(id,w) VALUES (16, DEFAULT),((SELECT 17),DEFAULT(w)+(SELECT 1)) -> 2
        A: INSERT INTO t VALUES ((SELECT 18),(SELECT 1),(SELECT 2),DEFAULT) -> 1
        A: INSERT INTO t VALUES ROW((SELECT 19),(SELECT 1),(SELECT 2),DEFAULT) -> 1
        A: INSERT INTO t SET id=(SELECT 20), v=(SELECT id FROM s WHERE id=3), w=(SELECT v+1) -> 1
        A: REPLACE INTO t(id,v) VALUES (20,(SELECT x FROM s WHERE id=2)) -> 2
        A: REPLACE INTO t SET id=21, v=(SELECT x FROM s WHERE id=2) -> 1
        A: INSERT INTO t(id,v) VALUES (22, 5 IN (SELECT id FROM s)), (23, EXISTS(SELECT 1 FROM s)), (24, 5 > ALL (SELECT id FROM s)) -> 3
        A: INSERT INTO t(id,v) VALUES (25, (SELECT n FROM s WHERE id=1)) -> 1366 Incorrect integer value: 'a' for column 'v' at row 1
        A: INSERT INTO t(id,v) VALUES (26, (SELECT '12x')) -> 1265 Data truncated for column 'v' at row 1
        A: INSERT IGNORE INTO t(id,v) VALUES (26, (SELECT '12x')) -> 1 | 1265 Data truncated for column 'v' at row 1
        A: INSERT INTO t(id,v) VALUES (27, (SELECT x FROM nosuch)) -> 1146 Table 'app.nosuch' doesn't exist
        A: INSERT INTO t(id,v) VALUES (27, (SELECT nosuch FROM s)) -> 1054 Unknown column 'nosuch' in 'field list'
        A: INSERT INTO t(id,v) VALUES ((SELECT id FROM s WHERE id=1),1),(1,2) -> 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: INSERT INTO t(id,v) VALUES (28, (SELECT x FROM s WHERE id=(SELECT MIN(id) FROM s))), (29, (SELECT 1 UNION SELECT 1)) -> 2
        A: SELECT * FROM t ORDER BY id -> 4,10,7,11; 5,10,2,11; 6,30,3,31; 10,11,7,12; 11,12,7,13; 12,10,7,11; 13,30,7,31; 14,NULL,0,NULL; 15,NULL,0,NULL; 16,NULL,7,NULL; 17,NULL,8,NULL; 18,1,2,2; 19,1,2,2; 20,20,7,21; 21,20,7,21; 22,0,7,1; 23,1,7,2; 24,1,7,2; 26,12,7,13; 28,10,7,11; 29,1,7,2
        A: PREPARE p FROM 'INSERT INTO t(id,v) VALUES (?,(SELECT x FROM s WHERE id=?))'
        A: SET @a=30,@b=2
        A: EXECUTE p USING @a,@b -> 1
        A: SELECT * FROM t WHERE id=30 -> 30,20,7,21
        "#,
    );
}

/// Triggers see the values of the subqueries.
#[test]
fn subqueries_with_triggers() {
    check(
        "subqueries_with_triggers",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT)
        0: INSERT INTO s VALUES (1,10),(2,20)
        0: CREATE TABLE l(m VARCHAR(50))
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, u INT UNIQUE)
        0: CREATE TRIGGER bi BEFORE INSERT ON t FOR EACH ROW SET NEW.v=NEW.v+1
        0: CREATE TRIGGER bu BEFORE UPDATE ON t FOR EACH ROW INSERT INTO l VALUES (CONCAT(OLD.v,'>',NEW.v))
        A: INSERT INTO t VALUES (1,(SELECT x FROM s WHERE id=1),1) -> 1
        A: INSERT INTO t VALUES (1,(SELECT x FROM s WHERE id=1),1) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=2) -> 2
        A: INSERT INTO t VALUES (1,1,1) ON DUPLICATE KEY UPDATE v=(SELECT COUNT(*) FROM l)+VALUES(v) -> 1442 Can't update table 'l' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: INSERT INTO t VALUES (2,1,1),(3,1,1) ON DUPLICATE KEY UPDATE v=(SELECT COUNT(*) FROM l)+100, u=(SELECT NULL) -> 1442 Can't update table 'l' in stored function/trigger because it is already used by statement which invoked this stored function/trigger.
        A: SELECT * FROM t ORDER BY id -> 1,20,1
        A: SELECT * FROM l -> 11>20
        "#,
    );
}

/// The rows that the subqueries read are locked.
#[test]
fn subqueries_lock_what_they_read() {
    check(
        "subqueries_lock_what_they_read",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT)
        0: INSERT INTO s VALUES (1,10),(2,20)
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES (1,1)
        A: BEGIN
        A: INSERT INTO t VALUES (1,1) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=2) -> 2
        B? UPDATE s SET x=5 WHERE id=1 -> 1
        B? UPDATE s SET x=5 WHERE id=2 -> waits
        A: ROLLBACK
        B. -> 1
        A: INSERT INTO t VALUES (1,1) ON DUPLICATE KEY UPDATE v=(SELECT 1/0) -> 2
        A: INSERT IGNORE INTO t VALUES (1,1) ON DUPLICATE KEY UPDATE v=(SELECT 1/0) -> 1
        A: INSERT INTO t VALUES (5,1) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=1) -> 1
        B: BEGIN
        B: UPDATE s SET x=77 WHERE id=1 -> 1
        A? INSERT INTO t VALUES (1,1) ON DUPLICATE KEY UPDATE v=(SELECT x FROM s WHERE id=1) -> waits
        B: COMMIT
        A. -> 2
        A: SELECT * FROM t -> 1,77; 5,1
        "#,
    );
}

/// A table that a subquery read keeps its definition until the transaction ends.
#[test]
fn subqueries_keep_table_definitions() {
    check(
        "subqueries_keep_table_definitions",
        r#"
        0: CREATE TABLE s(id INT PRIMARY KEY, x INT)
        0: INSERT INTO s VALUES (1,10),(2,20)
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        A: BEGIN
        A: INSERT INTO t VALUES (1,(SELECT x FROM s WHERE id=1)) -> 1
        B? ALTER TABLE s ADD y INT -> waits for the table
        A: COMMIT
        B. -> 0
        A: BEGIN
        A: UPDATE t SET v=(SELECT x+1 FROM s WHERE id=1) -> 1
        B? ALTER TABLE s ADD z INT -> waits for the table
        A: COMMIT
        B. -> 0
        A: BEGIN
        A: INSERT INTO t VALUES (1,1) ON DUPLICATE KEY UPDATE v=(SELECT x+5 FROM s WHERE id=1) -> 2
        B? ALTER TABLE s ADD zz INT -> waits for the table
        A: COMMIT
        B. -> 0
        A: SELECT * FROM t -> 1,15
        "#,
    );
}

/// With triggers and a foreign key, a new row that is in the way of another one before it has its
/// `AUTO_INCREMENT` value.
#[test]
fn a_row_without_a_value_yet_beside_a_foreign_key() {
    dml_support::check_everywhere(
        "a_row_without_a_value_yet_beside_a_foreign_key",
        r#"
        0: CREATE TABLE p (id INT PRIMARY KEY) -> 0
        0: CREATE TABLE c (id INT PRIMARY KEY AUTO_INCREMENT, pid INT, s VARCHAR(6) UNIQUE, n INT DEFAULT 0, FOREIGN KEY (pid) REFERENCES p (id)) -> 0
        0: CREATE TRIGGER c_bu BEFORE UPDATE ON c FOR EACH ROW SET NEW.n = OLD.n + 1 -> 0
        A: INSERT INTO c (id, s) VALUES (1, 'a'), (1, 'a'), (NULL, 'a') ON DUPLICATE KEY UPDATE s = VALUES(s) -> 5 | 1287 'VALUES function' is deprecated and will be removed in a future release. Please use an alias (INSERT INTO ... VALUES (...) AS alias) and replace VALUES(col) in the ON DUPLICATE KEY UPDATE clause with alias.col instead id=1
        A: SELECT id, s, n FROM c -> 1,a,2
        A: INSERT INTO c (s) VALUES ('a') ON DUPLICATE KEY UPDATE n = 7 -> 2 id=1
        A: SELECT id, s, n FROM c -> 1,a,3
        "#,
    );
}

/// What MySQL counts as a change although the row stays as it is.
#[test]
fn what_counts_as_a_change() {
    dml_support::check_everywhere(
        "what_counts_as_a_change",
        r#"
        -- A NULL set to NULL over a default that is neither zero nor empty: the record changes, the row
        -- does not. An upsert counts such a row once more and names its id.
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, c INT DEFAULT 5, z INT DEFAULT 0, e VARCHAR(4) DEFAULT '', w INT) -> 0
        0: INSERT INTO t (id, c, z, e) VALUES (7, NULL, NULL, NULL), (8, NULL, NULL, NULL), (9, 1, 1, 'a') -> 3
        A: UPDATE t SET c = NULL WHERE id = 7 -> 1 # Rows matched: 1  Changed: 0  Warnings: 0
        A: INSERT INTO t (id) VALUES (7) ON DUPLICATE KEY UPDATE z = NULL, e = e -> 1 id=0
        A: INSERT INTO t (id) VALUES (7) ON DUPLICATE KEY UPDATE w = NULL -> 1 id=0
        A: INSERT INTO t (id) VALUES (7) ON DUPLICATE KEY UPDATE c = c -> 2 id=7
        A: INSERT INTO t (id) VALUES (7), (8), (9) ON DUPLICATE KEY UPDATE c = NULL -> 6 # Records: 3  Duplicates: 3  Warnings: 0 id=9
        A: INSERT INTO t (id) SELECT 7 UNION ALL SELECT 8 ON DUPLICATE KEY UPDATE c = NULL, w = w -> 4 # Records: 2  Duplicates: 0  Warnings: 0 id=0
        A: INSERT IGNORE INTO t (id) VALUES (7), (9) ON DUPLICATE KEY UPDATE c = NULL -> 4 # Records: 2  Duplicates: 0  Warnings: 0 id=9
        A: SELECT id, c, z, e, w FROM t -> 7,NULL,NULL,NULL,NULL; 8,NULL,NULL,NULL,NULL; 9,NULL,1,a,NULL
        -- A trigger that takes a change back: the row was still written once for an upsert, not for an update.
        0: CREATE TABLE r (id INT PRIMARY KEY, c INT, d INT DEFAULT 5) -> 0
        0: INSERT INTO r VALUES (1, 1, NULL), (2, 2, NULL) -> 2
        0: CREATE TRIGGER r_bu BEFORE UPDATE ON r FOR EACH ROW BEGIN SET NEW.c = OLD.c; IF OLD.id = 2 THEN SET NEW.d = OLD.d; END IF; END -> 0
        A: INSERT INTO r (id) VALUES (1) ON DUPLICATE KEY UPDATE c = 7 -> 2
        A: INSERT INTO r (id) VALUES (1) ON DUPLICATE KEY UPDATE c = c -> 1
        A: INSERT INTO r (id) VALUES (1) ON DUPLICATE KEY UPDATE c = 1 -> 1
        A: INSERT INTO r (id) VALUES (1), (2) ON DUPLICATE KEY UPDATE id = id -> 3 # Records: 2  Duplicates: 2  Warnings: 0
        A: INSERT INTO r (id) SELECT id FROM r ON DUPLICATE KEY UPDATE r.c = 7 -> 4 # Records: 2  Duplicates: 0  Warnings: 0
        A: UPDATE r SET c = 7 -> 2 # Rows matched: 2  Changed: 0  Warnings: 0
        A: SELECT * FROM r -> 1,1,NULL; 2,2,NULL
        -- ON UPDATE CURRENT_TIMESTAMP follows what the assignments change, before any trigger.
        0: CREATE TABLE s (id INT PRIMARY KEY, c INT DEFAULT 5, d INT, u TIMESTAMP NOT NULL DEFAULT '2000-01-01' ON UPDATE CURRENT_TIMESTAMP) -> 0
        0: INSERT INTO s (id, c) VALUES (1, NULL), (2, NULL), (3, NULL) -> 3
        A: UPDATE s SET d = d -> 3 # Rows matched: 3  Changed: 0  Warnings: 0
        A: SELECT id, u > '2001-01-01' FROM s -> 1,0; 2,0; 3,0
        A: UPDATE s SET c = c WHERE id = 1 -> 1 # Rows matched: 1  Changed: 1  Warnings: 0
        A: INSERT INTO s (id) VALUES (2) ON DUPLICATE KEY UPDATE c = NULL -> 2
        A: INSERT INTO s (id) VALUES (3) ON DUPLICATE KEY UPDATE c = NULL, u = u -> 2
        A: SELECT id, u > '2001-01-01' FROM s -> 1,1; 2,1; 3,0
        "#,
    );
}

/// A client without `CLIENT_FOUND_ROWS` sees such a row of an upsert as one, not as none.
#[test]
fn what_counts_as_a_change_without_found_rows() {
    let config = SessionConfig {
        database: Some("app".to_owned()),
        ..SessionConfig::default()
    };
    let mut session = Session::with_config(config);
    let mut affected = |sql: &str| match session.execute_one(sql).unwrap() {
        QueryOutput::Exec { affected_rows, .. } => affected_rows,
        QueryOutput::Rows { .. } => panic!("{sql}"),
    };
    affected("CREATE TABLE t (id INT PRIMARY KEY, c INT DEFAULT 5, z INT)");
    affected("INSERT INTO t (id, c) VALUES (1, NULL), (2, NULL)");
    assert_eq!(affected("UPDATE t SET c = NULL"), 0);
    let upsert = "INSERT INTO t (id) VALUES (1), (2) ON DUPLICATE KEY UPDATE";
    assert_eq!(affected(&format!("{upsert} c = NULL")), 2);
    assert_eq!(
        session.last_info(),
        Some("Records: 2  Duplicates: 0  Warnings: 0")
    );
    let QueryOutput::Exec { affected_rows, .. } =
        session.execute_one(&format!("{upsert} z = NULL")).unwrap()
    else {
        panic!("an upsert");
    };
    assert_eq!(affected_rows, 0);
}
