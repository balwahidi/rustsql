//! Audit regressions for user variables in an `INSERT ... SELECT` into a table with triggers.
//! The expectations are what MySQL 8.4 does.

mod dml_support;

/// A subquery is not in the temporary table: it sees the variables as the triggers leave them.
#[test]
fn a_subquery_runs_when_its_row_is_taken_from_the_temporary_table() {
    dml_support::check_everywhere(
        "a_subquery_runs_when_its_row_is_taken_from_the_temporary_table",
        r#"
        0: CREATE TABLE s (a INT PRIMARY KEY, k INT, name VARCHAR(5)) -> 0
        0: INSERT INTO s VALUES (1,3,'x'),(2,2,'y'),(3,1,'z') -> 3
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, src INT, val VARCHAR(20), w INT) -> 0
        0: CREATE TRIGGER t_bi BEFORE INSERT ON t FOR EACH ROW SET @v = @v + 100 -> 0
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT SQL_BUFFER_RESULT a, (SELECT a + @v), @v FROM s -> 3
        A: SELECT src,val,w FROM t -> 1,11,10; 2,12,110; 3,13,210
        A: DELETE FROM t -> 3
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT DISTINCT a, (SELECT @v + a), @v := a FROM s -> 3
        A: SELECT src,val,w,@v FROM t -> 1,11,1,103; 2,103,2,103; 3,105,3,103
        A: DELETE FROM t -> 3
        "#,
    );
}

/// A derived table of a subquery that reads the row is made for each row, and one that does not once.
#[test]
fn a_derived_table_in_a_subquery_is_made_again_only_for_a_row_that_it_reads() {
    dml_support::check_everywhere(
        "a_derived_table_in_a_subquery_is_made_again_only_for_a_row_that_it_reads",
        r#"
        0: CREATE TABLE s (a INT PRIMARY KEY, k INT, name VARCHAR(5)) -> 0
        0: INSERT INTO s VALUES (1,3,'x'),(2,2,'y'),(3,1,'z') -> 3
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, src INT, val VARCHAR(20), w INT) -> 0
        0: CREATE TRIGGER t_bi BEFORE INSERT ON t FOR EACH ROW SET @v = @v + 100 -> 0
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT a, @v, (SELECT z.w FROM (SELECT @v := a * 100 AS w) z) FROM s -> 3
        A: SELECT src,val,w FROM t -> 1,10,100; 2,200,200; 3,300,300
        A: DELETE FROM t -> 3
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT a, (SELECT z.w FROM (SELECT @v := @v + 100 AS w) z), @v FROM s -> 3
        A: SELECT src,val,w,@v FROM t -> 1,110,110,410; 2,110,210,410; 3,110,310,410
        A: DELETE FROM t -> 3
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT a, @v, (SELECT z.w FROM (SELECT @v := 500 AS w) z) FROM s -> 3
        A: SELECT src,val,w,@v FROM t -> 1,500,500,800; 2,600,500,800; 3,700,500,800
        A: DELETE FROM t -> 3
        "#,
    );
}

/// A temporary table that takes out repeated rows or groups them assigns a variable again.
#[test]
fn a_grouping_temporary_table_assigns_a_variable_again() {
    dml_support::check_everywhere(
        "a_grouping_temporary_table_assigns_a_variable_again",
        r#"
        0: CREATE TABLE s (a INT PRIMARY KEY, k INT, name VARCHAR(5)) -> 0
        0: INSERT INTO s VALUES (1,3,'x'),(2,2,'y'),(3,1,'z') -> 3
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, src INT, val VARCHAR(20), w INT) -> 0
        0: CREATE TRIGGER t_bi BEFORE INSERT ON t FOR EACH ROW SET @v = @v + 100 -> 0
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT DISTINCT a, @v := a, @v FROM s -> 3
        A: SELECT src,val,w,@v FROM t -> 1,1,1,103; 2,2,2,103; 3,3,3,103
        A: DELETE FROM t -> 3
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT a, @v := @v + 1, (SELECT @v) FROM s GROUP BY a -> 3
        A: SELECT src,val,w,@v FROM t -> 1,11,11,313; 2,112,112,313; 3,213,213,313
        A: DELETE FROM t -> 3
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT a, COUNT(*) + (@v := a * 10), (SELECT @v) FROM s GROUP BY a -> 3
        A: SELECT src,val,w,@v FROM t -> 1,11,10,130; 2,21,20,130; 3,31,30,130
        A: DELETE FROM t -> 3
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val,w) SELECT a, @v := COUNT(*) * 10, (SELECT @v) FROM s GROUP BY a -> 3
        A: SELECT src,val,w,@v FROM t -> 1,10,10,110; 2,10,10,110; 3,10,10,110
        A: DELETE FROM t -> 3
        "#,
    );
}

/// `WHERE`, `ON` and `HAVING` assign row by row where MySQL reads so.
#[test]
fn conditions_assign_row_by_row() {
    dml_support::check_everywhere(
        "conditions_assign_row_by_row",
        r#"
        0: CREATE TABLE s (a INT PRIMARY KEY, k INT, name VARCHAR(5)) -> 0
        0: INSERT INTO s VALUES (1,3,'x'),(2,2,'y'),(3,1,'z') -> 3
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, src INT, val VARCHAR(20), w INT) -> 0
        0: CREATE TRIGGER t_bi BEFORE INSERT ON t FOR EACH ROW SET @v = @v + 100 -> 0
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val) SELECT a, @w FROM s WHERE (@w := a * 100) > 0 AND k > 0 -> 3
        A: SELECT src,val FROM t -> 1,100; 2,200; 3,300
        A: DELETE FROM t -> 3
        A: INSERT INTO t (src,val) SELECT s.a, CONCAT(@w, '/', @u) FROM s JOIN s r ON r.a = s.a AND (@u := r.k) >= 0 WHERE (@w := s.name) <> '' -> 3
        A: SELECT src,val FROM t -> 1,x/3; 2,y/2; 3,z/1
        A: DELETE FROM t -> 3
        A: INSERT INTO t (src,val) SELECT a, @w FROM s HAVING (@w := a + 1000) > 0 -> 3
        A: SELECT src,val FROM t -> 1,1001; 2,1002; 3,1003
        A: DELETE FROM t -> 3
        A: INSERT INTO t (src,val) SELECT a, @w FROM s WHERE (@w := a * 100) > 0 ORDER BY k -> 3
        A: SELECT src,val FROM t -> 3,300; 2,300; 1,300
        A: DELETE FROM t -> 3
        "#,
    );
}

/// A derived table that only reads variables is merged and read row by row, and a table of one
/// constant row does not make a join that has to be sorted.
#[test]
fn a_derived_table_that_reads_variables_is_merged() {
    dml_support::check_everywhere(
        "a_derived_table_that_reads_variables_is_merged",
        r#"
        0: CREATE TABLE s (a INT PRIMARY KEY, k INT, name VARCHAR(5)) -> 0
        0: INSERT INTO s VALUES (1,3,'x'),(2,2,'y'),(3,1,'z') -> 3
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, src INT, val VARCHAR(20), w INT) -> 0
        0: CREATE TRIGGER t_bi BEFORE INSERT ON t FOR EACH ROW SET @v = @v + 100 -> 0
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val) SELECT d.a, d.u FROM (SELECT a, @v AS u FROM s) d -> 3
        A: SELECT src,val FROM t -> 1,10; 2,110; 3,210
        A: DELETE FROM t -> 3
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val) SELECT d.a, d.u + 1 FROM (SELECT a, @v + a AS u FROM s WHERE a > 1) d WHERE d.a < 4 -> 2
        A: SELECT src,val FROM t -> 2,13; 3,114
        A: DELETE FROM t -> 2
        A: SET @v = 10 -> 0
        A: INSERT INTO t (src,val) SELECT a, @v FROM s, (SELECT 1 one) o ORDER BY a -> 3
        A: SELECT src,val FROM t -> 1,10; 2,110; 3,210

        "#,
    );
}
