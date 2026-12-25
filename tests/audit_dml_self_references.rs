//! Audit regressions for tables with foreign keys on themselves, and for what a cascade does to the
//! rows that a statement comes to later. The expectations are what MySQL 8.4 does.

mod dml_support;

/// A new row may refer to itself and to the rows before it.
#[test]
fn new_rows_refer_to_rows_before_them() {
    dml_support::check_everywhere(
        "new_rows_refer_to_rows_before_them",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t(id))
        A: INSERT INTO t VALUES (1,2),(2,NULL) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: INSERT INTO t VALUES (1,1),(2,1),(3,2) -> 3
        A: INSERT IGNORE INTO t VALUES (4,5),(5,NULL) -> 1 | 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: UPDATE t SET p=9 WHERE id=1 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: UPDATE t SET id=id+10 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: UPDATE t SET p=id -> 4
        A: UPDATE t SET id=id+10 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: UPDATE t SET p=NULL -> 4
        A: UPDATE t SET id=id+10, p=id -> 4
        A: SELECT * FROM t ORDER BY 1 -> 11,11; 12,12; 13,13; 15,15
        A: DELETE FROM t -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: INSERT INTO t VALUES (1,1),(2,1),(3,2) -> 3
        A: DELETE FROM t -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: DELETE FROM t ORDER BY id DESC -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: SELECT * FROM t ORDER BY 1 -> 1,1; 2,1; 3,2; 11,11; 12,12; 13,13; 15,15
        A: REPLACE INTO t VALUES (1,1),(2,1) -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: REPLACE INTO t VALUES (1,1) -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: SELECT * FROM t ORDER BY 1 -> 1,1; 2,1; 3,2; 11,11; 12,12; 13,13; 15,15
        "#,
    );
}

/// A row cannot go before those that refer to it.
#[test]
fn deletes_go_row_by_row() {
    dml_support::check_everywhere(
        "deletes_go_row_by_row",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t(id))
        0: INSERT INTO t VALUES (3,NULL),(2,3),(1,2)
        A: DELETE FROM t -> 3
        A: INSERT INTO t VALUES (1,NULL),(2,1),(3,2) -> 3
        A: DELETE IGNORE FROM t -> 1 | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`)) | 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: SELECT * FROM t ORDER BY 1 -> 1,NULL; 2,1
        A: DELETE FROM t WHERE id IN (2,3) -> 1
        A: DELETE FROM t WHERE id>1 ORDER BY id DESC -> 0
        A: SELECT * FROM t ORDER BY 1 -> 1,NULL
        "#,
    );
}

/// A row that refers to itself.
#[test]
fn rows_that_refer_to_themselves() {
    dml_support::check_everywhere(
        "rows_that_refer_to_themselves",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t(id))
        0: INSERT INTO t VALUES (1,1)
        A: DELETE FROM t WHERE id=1 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: SELECT * FROM t ORDER BY 1 -> 1,1
        A: UPDATE t SET id=2 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: UPDATE t SET id=2,p=2 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: UPDATE t SET id=3,p=NULL -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: SELECT * FROM t ORDER BY 1 -> 1,1
        "#,
    );
}

/// The same with `CASCADE`.
#[test]
fn rows_that_refer_to_themselves_and_cascade() {
    dml_support::check_everywhere(
        "rows_that_refer_to_themselves_and_cascade",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t(id) ON DELETE CASCADE)
        0: INSERT INTO t VALUES (1,1),(2,1),(3,2)
        A: DELETE FROM t WHERE id=1 -> 1
        A: SELECT * FROM t ORDER BY 1 ->
        0: INSERT INTO t VALUES (1,1),(2,1),(3,2)
        A: DELETE FROM t -> 1
        A: SELECT * FROM t ORDER BY 1 ->
        "#,
    );
}

/// The same with `SET NULL`.
#[test]
fn rows_that_refer_to_themselves_and_set_null() {
    dml_support::check_everywhere(
        "rows_that_refer_to_themselves_and_set_null",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t(id) ON DELETE SET NULL)
        0: INSERT INTO t VALUES (1,1),(2,1),(3,2)
        A: DELETE FROM t WHERE id<3 -> 2
        A: SELECT * FROM t ORDER BY 1 -> 3,NULL
        "#,
    );
}

/// An update never cascades to the table that it changes.
#[test]
fn updates_do_not_cascade_to_their_own_table() {
    dml_support::check_everywhere(
        "updates_do_not_cascade_to_their_own_table",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t(id) ON UPDATE CASCADE)
        0: INSERT INTO t VALUES (1,1),(2,1),(3,2)
        A: UPDATE t SET id=9 WHERE id=1 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`) ON UPDATE CASCADE)
        A: UPDATE t SET id=9 WHERE id=3 -> 1
        A: SELECT * FROM t ORDER BY 1 -> 1,1; 2,1; 9,2
        "#,
    );
}

/// Rows that refer to each other in a chain.
#[test]
fn chains_of_rows() {
    dml_support::check_everywhere(
        "chains_of_rows",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t(id))
        0: INSERT INTO t VALUES (1,NULL),(2,1),(3,2)
        A: DELETE FROM t -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: DELETE FROM t ORDER BY id DESC -> 3
        A: SELECT * FROM t ORDER BY 1 ->
        "#,
    );
}

/// The same through a unique key.
#[test]
fn chains_through_a_unique_key() {
    dml_support::check_everywhere(
        "chains_through_a_unique_key",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, u INT UNIQUE, p INT, FOREIGN KEY (p) REFERENCES t(u))
        0: INSERT INTO t VALUES (1,5,NULL),(2,6,5),(3,7,6)
        A: DELETE FROM t -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`u`))
        A: UPDATE t SET u=u+1 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`u`))
        A: UPDATE t SET u=u+1,p=NULL -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`u`))
        A: DELETE FROM t WHERE p IS NOT NULL OR id=1 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`u`))
        A: SELECT * FROM t ORDER BY 1 -> 1,5,NULL; 2,6,5; 3,7,6
        "#,
    );
}

/// A later row takes over the key that an earlier one gives up.
#[test]
fn keys_taken_over_by_later_rows() {
    dml_support::check_everywhere(
        "keys_taken_over_by_later_rows",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES p(id))
        0: INSERT INTO p VALUES (1),(2),(3)
        0: INSERT INTO c VALUES (1,2)
        A: UPDATE p SET id=id-1 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE p SET id=id+1 ORDER BY id DESC -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`id`))
        A: UPDATE p SET id=id+10 WHERE id<>2 -> 2
        A: SELECT * FROM p ORDER BY 1 -> 2; 11; 13
        "#,
    );
}

/// The same through a unique key.
#[test]
fn unique_keys_taken_over_by_later_rows() {
    dml_support::check_everywhere(
        "unique_keys_taken_over_by_later_rows",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY, u INT UNIQUE)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES p(u))
        0: INSERT INTO p VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO c VALUES (1,2)
        A: UPDATE p SET u=u-1 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`u`))
        A: UPDATE p SET u=IF(id=2,NULL,IF(id=3,2,u)) -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `c_ibfk_1` FOREIGN KEY (`p`) REFERENCES `p` (`u`))
        A: SELECT * FROM p ORDER BY 1 -> 1,1; 2,2; 3,3
        "#,
    );
}

/// Two tables that refer to each other.
#[test]
fn cycles_of_tables() {
    dml_support::check_everywhere(
        "cycles_of_tables",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, x INT UNIQUE)
        0: CREATE TABLE b(id INT PRIMARY KEY, x INT UNIQUE, FOREIGN KEY (x) REFERENCES a(x) ON UPDATE CASCADE ON DELETE CASCADE)
        0: INSERT INTO a VALUES (1,1),(2,2)
        0: INSERT INTO b VALUES (1,1),(2,2)
        0: ALTER TABLE a ADD FOREIGN KEY (x) REFERENCES b(x) ON UPDATE CASCADE ON DELETE CASCADE
        A: UPDATE a SET x=5 WHERE id=1 -> 1
        A: UPDATE b SET x=5 WHERE id=1 -> 1
        A: DELETE FROM a WHERE id=1 -> 1
        A: SELECT * FROM a ORDER BY 1 -> 2,2
        A: SELECT * FROM b ORDER BY 1 -> 2,2
        A: DELETE FROM a -> 1
        A: SELECT COUNT(*) FROM b -> 0
        "#,
    );
}

/// `ON UPDATE SET NULL` in the own table restricts.
#[test]
fn updates_set_null_in_their_own_table() {
    dml_support::check_everywhere(
        "updates_set_null_in_their_own_table",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t(id) ON UPDATE SET NULL)
        0: INSERT INTO t VALUES (1,NULL),(2,1),(3,2)
        A: UPDATE t SET id=9 WHERE id=1 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`) ON UPDATE SET NULL)
        A: UPDATE t SET id=9 WHERE id=3 -> 1
        A: SELECT * FROM t ORDER BY 1 -> 1,NULL; 2,1; 9,2
        "#,
    );
}

/// A matched row that a cascade has removed is not counted.
#[test]
fn rows_removed_by_a_cascade_are_not_counted() {
    dml_support::check_everywhere(
        "rows_removed_by_a_cascade_are_not_counted",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, p INT, k INT, FOREIGN KEY (p) REFERENCES t(id) ON DELETE CASCADE)
        0: INSERT INTO t VALUES (1,NULL,0),(2,1,1),(3,2,0),(4,NULL,0),(5,1,0)
        A: DELETE FROM t WHERE k=0 -> 2
        A: SELECT * FROM t ORDER BY 1 ->
        0: INSERT INTO t VALUES (1,NULL,0),(2,1,1),(3,2,0),(4,NULL,0),(5,1,0)
        A: DELETE FROM t WHERE k=0 ORDER BY id DESC -> 4
        A: SELECT * FROM t ORDER BY 1 ->
        A: DELETE FROM t -> 0
        "#,
    );
}

/// The same if the cascade goes through another table.
#[test]
fn cascades_through_another_table_are_not_counted() {
    dml_support::check_everywhere(
        "cascades_through_another_table_are_not_counted",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, x INT, KEY(x))
        0: CREATE TABLE b(id INT PRIMARY KEY, x INT, FOREIGN KEY (x) REFERENCES a(id) ON DELETE CASCADE)
        0: ALTER TABLE a ADD FOREIGN KEY (x) REFERENCES b(id) ON DELETE CASCADE
        0: INSERT INTO a VALUES (1,NULL),(2,NULL)
        0: INSERT INTO b VALUES (1,1)
        0: UPDATE a SET x=1 WHERE id=2
        A: DELETE FROM a -> 1
        A: SELECT COUNT(*) FROM b -> 0
        "#,
    );
}

/// The same for a `DELETE` of several tables.
#[test]
fn multi_table_deletes_do_not_count_cascades() {
    dml_support::check_everywhere(
        "multi_table_deletes_do_not_count_cascades",
        r#"
        0: CREATE TABLE p(id INT PRIMARY KEY)
        0: CREATE TABLE c(id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES p(id) ON DELETE CASCADE)
        0: INSERT INTO p VALUES (1),(2)
        0: INSERT INTO c VALUES (1,1),(2,2),(3,2)
        A: DELETE p, c FROM p STRAIGHT_JOIN c ON c.p=p.id -> 2
        A: SELECT COUNT(*) FROM c -> 0
        0: INSERT INTO p VALUES (1),(2)
        0: INSERT INTO c VALUES (1,1),(2,2),(3,2)
        A: DELETE p, c FROM c STRAIGHT_JOIN p ON c.p=p.id -> 5
        A: SELECT COUNT(*) FROM c -> 0
        "#,
    );
}

/// A reference that is a part of the primary key.
#[test]
fn references_within_the_primary_key() {
    dml_support::check_everywhere(
        "references_within_the_primary_key",
        r#"
        0: CREATE TABLE t(p INT, id INT, PRIMARY KEY(p,id), UNIQUE KEY(id), FOREIGN KEY (p) REFERENCES t(id))
        A: INSERT INTO t VALUES (1,1) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: SELECT * FROM t ORDER BY 1 ->
        "#,
    );
}

/// A reference that is checked before the key that it refers to.
#[test]
fn references_before_the_unique_key() {
    dml_support::check_everywhere(
        "references_before_the_unique_key",
        r#"
        0: CREATE TABLE t(a INT PRIMARY KEY, p INT, id INT, KEY(p), UNIQUE KEY(id), FOREIGN KEY (p) REFERENCES t(id))
        A: INSERT INTO t VALUES (1,1,1) -> 1
        A: SELECT * FROM t ORDER BY 1 -> 1,1,1
        "#,
    );
}

/// The same for a key that was added later.
#[test]
fn added_references_before_the_unique_key() {
    dml_support::check_everywhere(
        "added_references_before_the_unique_key",
        r#"
        0: CREATE TABLE t(a INT PRIMARY KEY, p INT, id INT, KEY(p))
        0: ALTER TABLE t ADD UNIQUE KEY(id)
        0: ALTER TABLE t ADD FOREIGN KEY (p) REFERENCES t(id)
        A: INSERT INTO t VALUES (1,1,1) -> 1
        A: INSERT INTO t VALUES (1,NULL,1) -> 1062 Duplicate entry '1' for key 't.PRIMARY'
        A: UPDATE t SET p=1 -> 1
        A: DELETE FROM t -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`t`, CONSTRAINT `t_ibfk_1` FOREIGN KEY (`p`) REFERENCES `t` (`id`))
        A: SELECT * FROM t ORDER BY 1 -> 1,1,1
        "#,
    );
}

/// The message names the database of the parent if it is another.
#[test]
fn messages_name_the_other_database() {
    dml_support::check_everywhere(
        "messages_name_the_other_database",
        r#"
        0: DROP DATABASE IF EXISTS other
        0: CREATE DATABASE other
        0: CREATE TABLE other.p(id INT, b INT, v INT, PRIMARY KEY(id,b))
        0: INSERT INTO other.p VALUES (1,1,1)
        0: CREATE TABLE c(id INT PRIMARY KEY, x INT, y INT, CONSTRAINT `f``k` FOREIGN KEY (x,y) REFERENCES other.p(id,b) ON UPDATE CASCADE ON DELETE SET NULL)
        0: INSERT INTO c VALUES (1,1,1)
        A: INSERT INTO c VALUES (2,2,2) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `f``k` FOREIGN KEY (`x`, `y`) REFERENCES `other`.`p` (`id`, `b`) ON DELETE SET NULL ON UPDATE CASCADE)
        A: UPDATE c SET x=3 -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`c`, CONSTRAINT `f``k` FOREIGN KEY (`x`, `y`) REFERENCES `other`.`p` (`id`, `b`) ON DELETE SET NULL ON UPDATE CASCADE)
        A: CREATE TABLE d(x INT, y INT, CONSTRAINT dd FOREIGN KEY (x,y) REFERENCES other.p(id,b)) -> 0
        A: INSERT INTO d VALUES (1,1) -> 1
        A: DELETE FROM other.p -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`d`, CONSTRAINT `dd` FOREIGN KEY (`x`, `y`) REFERENCES `other`.`p` (`id`, `b`))
        A: UPDATE other.p SET id=4 -> 1451 Cannot delete or update a parent row: a foreign key constraint fails (`app`.`d`, CONSTRAINT `dd` FOREIGN KEY (`x`, `y`) REFERENCES `other`.`p` (`id`, `b`))
        A: DROP TABLE d -> 0
        A: CREATE TABLE d(x INT, y INT, CONSTRAINT dd FOREIGN KEY (x,y) REFERENCES other.p(id,b) ON DELETE NO ACTION ON UPDATE RESTRICT) -> 0
        A: DROP TABLE d -> 0
        A: CREATE TABLE d(x INT, y INT, CONSTRAINT dd FOREIGN KEY (x,y) REFERENCES other.p(id,b) ON DELETE CASCADE) -> 0
        A: INSERT INTO d VALUES (1,2) -> 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`d`, CONSTRAINT `dd` FOREIGN KEY (`x`, `y`) REFERENCES `other`.`p` (`id`, `b`) ON DELETE CASCADE)
        A: ALTER TABLE c DROP FOREIGN KEY `f``k` -> 0
        A: INSERT INTO c VALUES (3,3,3) -> 1
        A: DROP TABLE c, d -> 0
        A: DROP DATABASE other -> 1
        "#,
    );
}
