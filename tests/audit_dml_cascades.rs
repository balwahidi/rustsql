//! Audit regressions for deletes that go through foreign keys and for `REPLACE`: which row goes
//! first decides between an error and success. The expectations are what MySQL 8.4 does.

mod dml_support;

const RESTRICT: &str = "Cannot delete or update a parent row: a foreign key constraint fails";

/// Rows that refer to each other in one chain, from 1 to `length`.
fn chain(table: &str, length: u32) -> String {
    let rows: Vec<String> = (1..=length)
        .map(|id| match id {
            1 => "(1,NULL)".to_owned(),
            _ => format!("({id},{})", id - 1),
        })
        .collect();
    format!("INSERT INTO {table} VALUES {}", rows.join(","))
}

/// A cascade goes 15 rows deep, the row of the statement included.
#[test]
fn cascades_stop_at_their_depth_limit() {
    let rows = chain("t", 17);
    let nulls = chain("n", 40);
    dml_support::check_everywhere(
        "cascades_stop_at_their_depth_limit",
        &format!(
            r#"
            0: CREATE TABLE t (id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t (id) ON DELETE CASCADE)
            0: {rows}
            A: DELETE FROM t WHERE id = 1 -> 3008 Foreign key cascade delete/update exceeds max depth of 15.
            A: DELETE FROM t WHERE id = 2 -> 3008 Foreign key cascade delete/update exceeds max depth of 15.
            A: DELETE IGNORE FROM t WHERE id = 1 -> 3008 Foreign key cascade delete/update exceeds max depth of 15.
            A: REPLACE INTO t VALUES (1,NULL) -> 3008 Foreign key cascade delete/update exceeds max depth of 15.
            A: SELECT COUNT(*) FROM t -> 17
            A: BEGIN
            A: DELETE FROM t WHERE id = 17 -> 1
            A: DELETE FROM t WHERE id = 2 -> 1
            A: DELETE FROM t WHERE id = 99 -> 0
            A: SELECT * FROM t -> 1,NULL
            A: ROLLBACK
            A: SELECT COUNT(*) FROM t -> 17
            0: CREATE TABLE n (id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES n (id) ON DELETE SET NULL)
            0: {nulls}
            A: DELETE FROM n WHERE id = 1 -> 1
            A: SELECT COUNT(*) FROM n WHERE p IS NULL -> 1
            "#
        ),
    );
}

/// The same through one table after the other.
#[test]
fn cascades_through_tables_stop_at_their_depth_limit() {
    let mut script = String::from("0: CREATE TABLE t0 (id INT PRIMARY KEY)\n");
    for level in 1..16 {
        let above = level - 1;
        script += &format!(
            "0: CREATE TABLE t{level} (id INT PRIMARY KEY, \
             FOREIGN KEY (id) REFERENCES t{above} (id) ON DELETE CASCADE)\n"
        );
    }
    for level in 0..16 {
        script += &format!("0: INSERT INTO t{level} VALUES (1)\n");
    }
    script += "A: DELETE FROM t0 -> 3008 Foreign key cascade delete/update exceeds max depth of 15.\n\
               A: SELECT * FROM t15 -> 1\n\
               A: DELETE FROM t1 -> 1\n\
               A: SELECT * FROM t15 ->\n";
    dml_support::check_everywhere("cascades_through_tables", &script);
}

/// The keys of one parent are followed by the index they refer to and then by their names.
#[test]
fn keys_are_followed_by_name() {
    dml_support::check_everywhere(
        "keys_are_followed_by_name",
        &format!(
            r#"
            0: CREATE TABLE p (id INT PRIMARY KEY)
            0: CREATE TABLE c (id INT PRIMARY KEY, a INT, b INT, CONSTRAINT z_keep FOREIGN KEY (a) REFERENCES p (id), CONSTRAINT a_go FOREIGN KEY (b) REFERENCES p (id) ON DELETE CASCADE)
            0: CREATE TABLE q (id INT PRIMARY KEY)
            0: CREATE TABLE d (id INT PRIMARY KEY, a INT, b INT, CONSTRAINT a_keep FOREIGN KEY (a) REFERENCES q (id), CONSTRAINT z_go FOREIGN KEY (b) REFERENCES q (id) ON DELETE CASCADE)
            0: INSERT INTO p VALUES (1)
            0: INSERT INTO q VALUES (1)
            0: INSERT INTO c VALUES (10,1,1)
            0: INSERT INTO d VALUES (10,1,1)
            A: DELETE FROM p -> 1
            A: SELECT COUNT(*) FROM c -> 0
            A: DELETE FROM q -> 1451 {RESTRICT} (`app`.`d`, CONSTRAINT `a_keep` FOREIGN KEY (`a`) REFERENCES `q` (`id`))
            A: SELECT COUNT(*) FROM d -> 1
            "#
        ),
    );
}

/// A parent can go only once those that refer to it are gone, also if a cascade of the same
/// statement takes them later.
#[test]
fn a_later_cascade_does_not_free_an_earlier_parent() {
    dml_support::check_everywhere(
        "a_later_cascade_does_not_free_an_earlier_parent",
        &format!(
            r#"
            0: CREATE TABLE p (id INT PRIMARY KEY)
            0: CREATE TABLE c (id INT PRIMARY KEY, r INT, k INT, CONSTRAINT r FOREIGN KEY (r) REFERENCES p (id), CONSTRAINT k FOREIGN KEY (k) REFERENCES p (id) ON DELETE CASCADE)
            0: INSERT INTO p VALUES (1),(2)
            0: INSERT INTO c VALUES (10,1,2)
            A: DELETE FROM p -> 1451 {RESTRICT} (`app`.`c`, CONSTRAINT `r` FOREIGN KEY (`r`) REFERENCES `p` (`id`))
            A: DELETE FROM p ORDER BY id DESC -> 2
            A: SELECT COUNT(*) FROM c -> 0
            "#
        ),
    );
}

/// The rows of the first table of the join go while it is read, the others afterwards.
#[test]
fn a_delete_of_several_tables_follows_the_join() {
    let refused = format!(
        "1451 {RESTRICT} (`app`.`i`, CONSTRAINT `i_ibfk_1` FOREIGN KEY (`o`) REFERENCES `o` (`id`))"
    );
    dml_support::check_everywhere(
        "a_delete_of_several_tables_follows_the_join",
        &format!(
            r#"
            0: CREATE TABLE o (id INT PRIMARY KEY)
            0: CREATE TABLE i (id INT PRIMARY KEY, o INT, FOREIGN KEY (o) REFERENCES o (id))
            0: INSERT INTO o VALUES (1),(2),(3)
            0: INSERT INTO i VALUES (11,1),(12,2),(13,3),(14,3)
            A: DELETE o, i FROM o JOIN i ON i.o = o.id WHERE o.id = 1 -> {refused}
            A: DELETE o, i FROM o STRAIGHT_JOIN i ON i.o = o.id WHERE o.id = 1 -> {refused}
            A: DELETE o, i FROM i STRAIGHT_JOIN o ON i.o = o.id WHERE o.id = 1 -> 2
            A: DELETE i, o FROM i JOIN o ON i.o = o.id WHERE i.id = 12 -> 2
            A: DELETE o, i FROM i STRAIGHT_JOIN o ON i.o = o.id -> 3
            A: SELECT COUNT(*) FROM o -> 0
            A: SELECT COUNT(*) FROM i -> 0
            "#
        ),
    );
}

/// With triggers the rows are deleted one by one in the same order.
#[test]
fn triggers_see_the_order_of_the_join() {
    let refused = format!(
        "1451 {RESTRICT} (`app`.`i`, CONSTRAINT `i_ibfk_1` FOREIGN KEY (`o`) REFERENCES `o` (`id`))"
    );
    dml_support::check_everywhere(
        "triggers_see_the_order_of_the_join",
        &format!(
            r#"
            0: CREATE TABLE o (id INT PRIMARY KEY)
            0: CREATE TABLE i (id INT PRIMARY KEY, o INT, FOREIGN KEY (o) REFERENCES o (id))
            0: CREATE TABLE log (n INT AUTO_INCREMENT PRIMARY KEY, what VARCHAR(20))
            0: CREATE TRIGGER ti BEFORE DELETE ON i FOR EACH ROW INSERT INTO log (what) VALUES (CONCAT('i', OLD.id))
            0: CREATE TRIGGER tb BEFORE DELETE ON o FOR EACH ROW INSERT INTO log (what) VALUES (CONCAT('o', OLD.id))
            0: INSERT INTO o VALUES (1),(2)
            0: INSERT INTO i VALUES (11,1),(12,2),(13,2)
            A: DELETE o, i FROM o STRAIGHT_JOIN i ON i.o = o.id -> {refused}
            A: DELETE o, i FROM i STRAIGHT_JOIN o ON i.o = o.id -> 5
            A: SELECT what FROM log ORDER BY n -> i11; i12; i13; o1; o2
            "#
        ),
    );
}

/// `REPLACE` takes the rows in its way one by one, and counts those that it deletes itself.
#[test]
fn replace_counts_the_rows_it_deletes() {
    dml_support::check_everywhere(
        "replace_counts_the_rows_it_deletes",
        r#"
        0: CREATE TABLE p (id INT PRIMARY KEY, u INT UNIQUE, par INT, FOREIGN KEY (par) REFERENCES p (id) ON DELETE CASCADE)
        0: INSERT INTO p VALUES (1,1,NULL),(2,2,1),(3,3,2)
        A: BEGIN
        A: REPLACE INTO p VALUES (1,2,NULL) -> 2
        A: SELECT * FROM p -> 1,2,NULL
        A: ROLLBACK
        A: BEGIN
        A: REPLACE INTO p VALUES (2,1,NULL) -> 3
        A: ROLLBACK
        A: REPLACE INTO p VALUES (9,1,NULL),(9,2,NULL) -> 4
        A: SELECT * FROM p -> 9,2,NULL
        0: CREATE TABLE s (id INT PRIMARY KEY, u INT UNIQUE, FOREIGN KEY (u) REFERENCES s (id) ON DELETE SET NULL)
        0: INSERT INTO s VALUES (1,NULL),(2,1),(3,2)
        A: BEGIN
        A: REPLACE INTO s VALUES (1,1) -> 2
        A: ROLLBACK
        A: REPLACE INTO s VALUES (1,2) -> 3
        "#,
    );
}

/// Each row of `REPLACE` sees what the cascades of the rows before it did.
#[test]
fn replace_reads_row_by_row() {
    dml_support::check_everywhere(
        "replace_reads_row_by_row",
        r#"
        0: CREATE TABLE p (id INT PRIMARY KEY, y INT)
        0: CREATE TABLE c (id INT PRIMARY KEY, p INT, y INT, FOREIGN KEY (p) REFERENCES p (id) ON DELETE CASCADE)
        0: INSERT INTO p VALUES (1,0),(2,0),(3,0)
        0: INSERT INTO c VALUES (1,1,100),(2,2,200),(3,3,300)
        A: BEGIN
        A: REPLACE INTO p SELECT id + 1, y FROM c -> 3
        A: SELECT * FROM p -> 1,0; 2,100; 3,0; 4,300
        A: SELECT * FROM c -> 1,1,100; 3,3,300
        A: ROLLBACK
        A: BEGIN
        A: REPLACE INTO p SELECT id + 1, (SELECT SUM(y) FROM c) FROM c -> 3
        A: SELECT * FROM p -> 1,0; 2,600; 3,0; 4,600
        A: ROLLBACK
        -- A sort reads all rows first.
        A: BEGIN
        A: REPLACE INTO p SELECT id + 1, y FROM c ORDER BY y -> 5
        A: ROLLBACK
        A: BEGIN
        A: REPLACE INTO p VALUES (1,(SELECT SUM(y) FROM c)), (2,(SELECT SUM(y) FROM c)), (3,(SELECT SUM(y) FROM c)) -> 6
        A: SELECT * FROM p -> 1,600; 2,500; 3,300
        A: ROLLBACK
        0: DROP TABLE c
        0: CREATE TABLE c (id INT PRIMARY KEY, p INT, y INT, FOREIGN KEY (p) REFERENCES p (id) ON DELETE SET NULL)
        0: INSERT INTO c VALUES (1,1,100),(2,2,200),(3,3,300)
        -- The query reads the index on `p`, where the row that gets `NULL` has been passed.
        A: REPLACE INTO p SELECT id + 1, COALESCE(p, -1) FROM c -> 3
        A: SELECT * FROM p -> 1,0; 2,1; 3,0; 4,3
        A: SELECT * FROM c ORDER BY id -> 1,1,100; 2,NULL,200; 3,3,300
        "#,
    );
}

/// A condition with a subquery sees the cascades of the rows before, unless all rows are found
/// first.
#[test]
fn a_condition_sees_the_cascades_of_earlier_rows() {
    dml_support::check_everywhere(
        "a_condition_sees_the_cascades_of_earlier_rows",
        r#"
        0: CREATE TABLE p (id INT PRIMARY KEY, x INT, KEY (x))
        0: CREATE TABLE c (id INT PRIMARY KEY, p INT, v INT, FOREIGN KEY (p) REFERENCES p (id) ON DELETE CASCADE)
        0: INSERT INTO p VALUES (1,0),(2,0),(3,0),(4,0)
        0: INSERT INTO c VALUES (10,1,1),(20,2,1),(30,3,1),(40,4,1)
        A: BEGIN
        A: DELETE FROM p WHERE id = 1 OR NOT EXISTS (SELECT 1 FROM c WHERE c.p = p.id - 1) -> 4
        A: ROLLBACK
        -- A subquery that becomes a join is read first, unless there is a `LIMIT`.
        A: BEGIN
        A: DELETE FROM p WHERE id IN (SELECT p + 1 FROM c) -> 3
        A: ROLLBACK
        A: BEGIN
        A: DELETE FROM p WHERE id IN (SELECT p + 1 FROM c) ORDER BY id LIMIT 10 -> 2
        A: SELECT id FROM p ORDER BY id -> 1; 3
        A: ROLLBACK
        A: BEGIN
        A: DELETE FROM p WHERE id IN (SELECT p + 1 FROM c) OR id = 1 ORDER BY x LIMIT 10 -> 4
        A: ROLLBACK
        -- The index of the order is read instead of a sort where the `LIMIT` leaves rows out.
        A: BEGIN
        A: DELETE FROM p WHERE id IN (SELECT p + 1 FROM c) OR id = 1 ORDER BY x LIMIT 3 -> 2
        A: ROLLBACK
        -- It is looked up row by row where the table of the subquery has an index for it.
        A: BEGIN
        A: DELETE FROM p WHERE EXISTS (SELECT 1 FROM c WHERE c.p = p.id + 1) -> 3
        A: ROLLBACK
        -- A subquery that reads only the rows of the row itself changes nothing for others.
        A: DELETE FROM p WHERE EXISTS (SELECT 1 FROM c WHERE c.p = p.id AND c.v = 1) ORDER BY id LIMIT 2 -> 2
        A: SELECT id FROM p ORDER BY id -> 3; 4
        0: CREATE TABLE t (id INT PRIMARY KEY, a INT, FOREIGN KEY (a) REFERENCES t (id) ON DELETE SET NULL)
        0: INSERT INTO t VALUES (1,1),(2,1),(3,2)
        A: DELETE FROM t WHERE a IS NOT NULL -> 2
        A: SELECT * FROM t -> 2,NULL
        "#,
    );
}

/// A row that a cascade has taken does not count to the `LIMIT` of the statement.
#[test]
fn a_limit_counts_the_rows_that_are_deleted() {
    dml_support::check_everywhere(
        "a_limit_counts_the_rows_that_are_deleted",
        r#"
        0: CREATE TABLE t (id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES t (id) ON DELETE CASCADE)
        0: INSERT INTO t VALUES (1,1),(2,1),(3,3),(4,3),(5,5)
        A: BEGIN
        A: DELETE FROM t ORDER BY id LIMIT 2 -> 2
        A: SELECT * FROM t -> 5,5
        A: ROLLBACK
        A: BEGIN
        A: DELETE IGNORE FROM t LIMIT 2 -> 2
        A: SELECT * FROM t -> 5,5
        A: ROLLBACK
        A: DELETE FROM t WHERE id > 1 ORDER BY id LIMIT 2 -> 2
        A: SELECT * FROM t -> 1,1; 5,5
        0: CREATE TABLE a (id INT PRIMARY KEY, b INT, k INT)
        0: CREATE TABLE b (id INT PRIMARY KEY, a INT, FOREIGN KEY (a) REFERENCES a (id) ON DELETE CASCADE)
        0: ALTER TABLE a ADD FOREIGN KEY (b) REFERENCES b (id) ON DELETE CASCADE
        0: INSERT INTO a (id) VALUES (1),(2),(3),(4)
        0: INSERT INTO b VALUES (10,1),(30,3)
        0: UPDATE a SET b = 10 WHERE id = 2
        A: DELETE FROM a ORDER BY id LIMIT 2 -> 2
        A: SELECT id FROM a -> 4
        0: CREATE TABLE s (id INT PRIMARY KEY, a INT, FOREIGN KEY (a) REFERENCES s (id) ON DELETE SET NULL)
        0: INSERT INTO s VALUES (1,1),(2,1),(3,1)
        A: BEGIN
        A: DELETE FROM s WHERE a IS NOT NULL ORDER BY id LIMIT 2 -> 2
        A: SELECT * FROM s -> 3,NULL
        A: ROLLBACK
        "#,
    );
}
