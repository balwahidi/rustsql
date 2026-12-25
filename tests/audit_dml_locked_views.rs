//! Audit regressions for `SELECT ... FOR UPDATE` and `FOR SHARE` on views, which lock the rows of
//! the tables below. The expectations are what MySQL 8.4 does.

mod dml_support;

/// The rows below a view are locked, also below a view of a view.
#[test]
fn views_of_one_table() {
    dml_support::check(
        "views_of_one_table",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, u INT UNIQUE)
        0: INSERT INTO t VALUES (1,10,100),(2,20,200),(3,30,300),(4,40,400)
        0: CREATE VIEW w AS SELECT id, v AS x FROM t WHERE id<4
        0: CREATE VIEW ww AS SELECT x, id FROM w WHERE x>10
        A: BEGIN -> 0
        A: SELECT * FROM w WHERE id=1 FOR UPDATE -> 1,10
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3; 4
        B: SELECT * FROM w FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT * FROM w FOR SHARE SKIP LOCKED -> 2,20; 3,30
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM ww WHERE id=2 FOR UPDATE -> 20,2
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 3; 4
        A: SELECT * FROM ww FOR SHARE -> 20,2; 30,3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM w ORDER BY x DESC LIMIT 1 FOR UPDATE -> 3,30
        A: COMMIT -> 0
        "#,
    );
}

/// `OF` takes the name of a view as it is in the statement, and no name of a table below.
#[test]
fn names_of_views_in_of() {
    dml_support::check(
        "names_of_views_in_of",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE s(id INT PRIMARY KEY, t INT)
        0: INSERT INTO t VALUES (1,10),(2,20),(3,30)
        0: INSERT INTO s VALUES (1,1),(2,2),(3,9)
        0: CREATE VIEW w AS SELECT id, v AS x FROM t
        0: CREATE VIEW j AS SELECT t.id, t.v, s.id AS sid FROM t JOIN s ON s.t=t.id
        A: BEGIN -> 0
        A: SELECT * FROM w JOIN s ON s.t=w.id WHERE s.id=1 FOR UPDATE OF w -> 1,10,1,1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3
        B: SELECT id FROM s FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM w JOIN s ON s.t=w.id WHERE s.id=1 FOR UPDATE OF s -> 1,10,1,1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        B: SELECT id FROM s FOR UPDATE SKIP LOCKED -> 2; 3
        A: COMMIT -> 0
        A: SELECT * FROM w FOR UPDATE OF t -> 3568 Unresolved table name `t` in locking clause.
        A: SELECT * FROM w AS q FOR UPDATE OF w -> 3568 Unresolved table name `w` in locking clause.
        A: SELECT * FROM w AS q FOR UPDATE OF q -> 1,10; 2,20; 3,30
        A: BEGIN -> 0
        A: SELECT * FROM j WHERE id=1 FOR UPDATE -> 1,10,1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM j WHERE id=1 FOR UPDATE OF j -> 1,10,1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3
        A: COMMIT -> 0
        A: SELECT * FROM j FOR UPDATE OF t -> 3568 Unresolved table name `t` in locking clause.
        A: SELECT * FROM j WHERE id=1 FOR UPDATE OF j FOR SHARE OF j -> 3569 Table `j` appears in multiple locking clauses.
        "#,
    );
}

/// A view that groups, limits or unites rows is read without locks, like a derived table.
#[test]
fn views_that_are_not_merged() {
    dml_support::check(
        "views_that_are_not_merged",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES (1,10),(2,20),(3,30)
        0: CREATE VIEW g AS SELECT v>10 AS k, COUNT(*) AS n FROM t GROUP BY v>10
        0: CREATE VIEW d AS SELECT DISTINCT v FROM t WHERE id<3
        0: CREATE VIEW l AS SELECT id FROM t ORDER BY id LIMIT 1
        0: CREATE VIEW un AS SELECT id FROM t WHERE id=1 UNION SELECT id FROM t WHERE id=2
        0: CREATE ALGORITHM=TEMPTABLE VIEW tt AS SELECT id FROM t WHERE id=1
        0: CREATE VIEW sq AS SELECT id, (SELECT MAX(v) FROM t) AS m FROM t WHERE id=1
        0: CREATE VIEW c AS SELECT 1 AS one
        0: CREATE VIEW dt AS SELECT * FROM (SELECT id FROM t WHERE id=2) x
        A: BEGIN -> 0
        A: SELECT * FROM g FOR UPDATE -> 0,1; 1,2
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM d FOR UPDATE -> 10; 20
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM l FOR UPDATE -> 1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM un FOR UPDATE -> 1; 2
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM tt FOR UPDATE -> 1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM sq FOR UPDATE -> 1,30
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM c FOR UPDATE -> 1
        A: SELECT * FROM c, t WHERE id=1 FOR UPDATE -> 1,1,10
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM dt FOR UPDATE -> 2
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM (SELECT id FROM t WHERE id=1) x FOR UPDATE -> 1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM t WHERE id IN (SELECT id FROM tt) FOR UPDATE -> 1,10
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: WITH q AS (SELECT id FROM t WHERE id=1) SELECT * FROM q FOR UPDATE -> 1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        "#,
    );
}

/// The tables below are read as they are now, not from the snapshot.
#[test]
fn the_newest_rows() {
    dml_support::check(
        "the_newest_rows",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES (1,10),(2,20)
        0: CREATE VIEW w AS SELECT * FROM t WHERE v<100
        A: BEGIN -> 0
        A: SELECT * FROM w -> 1,10; 2,20
        B: UPDATE t SET v=11 WHERE id=1 -> 1
        B: UPDATE t SET v=200 WHERE id=2 -> 1
        B: INSERT INTO t VALUES (3,30) -> 1
        A: SELECT * FROM w -> 1,10; 2,20
        A: SELECT * FROM w FOR UPDATE -> 1,11; 3,30
        A: SELECT * FROM w LOCK IN SHARE MODE -> 1,11; 3,30
        A: SELECT * FROM w -> 1,10; 2,20
        A: COMMIT -> 0
        B: BEGIN -> 0
        B: UPDATE t SET v=12 WHERE id=1 -> 1
        A? SELECT * FROM w WHERE id=1 FOR UPDATE -> waits
        B: COMMIT -> 0
        A. -> 1,12
        "#,
    );
}

/// What else a view can be made of.
#[test]
fn joins_subqueries_and_aggregates_in_views() {
    dml_support::check(
        "joins_subqueries_and_aggregates_in_views",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, k INT, KEY(k))
        0: CREATE TABLE s(id INT PRIMARY KEY, t INT)
        0: INSERT INTO t VALUES (1,10,1),(2,20,1),(3,30,2)
        0: INSERT INTO s VALUES (1,1),(2,2),(3,9)
        0: CREATE VIEW ag AS SELECT MAX(v) AS m FROM t WHERE id=1
        0: CREATE VIEW hv AS SELECT id, v AS x FROM t HAVING x>10
        0: CREATE VIEW wn AS SELECT id, ROW_NUMBER() OVER (ORDER BY id DESC) AS n FROM t
        0: CREATE VIEW wi AS WITH q AS (SELECT id FROM s WHERE id=2) SELECT t.id, t.v FROM t JOIN q ON q.id=t.id
        0: CREATE VIEW ob AS SELECT id, v FROM t ORDER BY v DESC
        0: CREATE VIEW isq AS SELECT id, v FROM t WHERE id IN (SELECT t FROM s WHERE id=1)
        0: CREATE VIEW lj AS SELECT s.id AS sid, t.id, t.v FROM s LEFT JOIN t ON t.id=s.t
        0: CREATE VIEW mix AS SELECT ag.m, s.id FROM ag JOIN s ON s.id=3
        0: CREATE VIEW fu AS SELECT id FROM t WHERE id=3 FOR UPDATE
        0: CREATE VIEW inf AS SELECT TABLE_NAME AS n FROM information_schema.TABLES WHERE TABLE_SCHEMA='app' AND TABLE_NAME='s'
        A: BEGIN -> 0
        A: SELECT * FROM ag FOR UPDATE -> 10
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM hv FOR UPDATE -> 2,20; 3,30
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM wn FOR UPDATE -> 3,1; 2,2; 1,3
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED ->
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM wi FOR UPDATE -> 2,20
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 3
        B: SELECT id FROM s FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM ob FOR UPDATE -> 3,30; 2,20; 1,10
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED ->
        A: SELECT * FROM ob LIMIT 2 FOR UPDATE -> 3,30; 2,20
        A: SELECT id FROM ob ORDER BY id FOR UPDATE -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM isq FOR UPDATE -> 1,10
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3
        B: SELECT id FROM s FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM lj WHERE sid>1 ORDER BY sid FOR UPDATE -> 2,2,20; 3,NULL,NULL
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 3
        B: SELECT id FROM s FOR UPDATE SKIP LOCKED -> 1
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM mix FOR UPDATE -> 10,3
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 2; 3
        B: SELECT id FROM s FOR UPDATE SKIP LOCKED -> 1; 2
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM fu -> 3
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM fu FOR UPDATE -> 3
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 2
        A: COMMIT -> 0
        A: SELECT * FROM inf FOR UPDATE -> s
        A: BEGIN -> 0
        A: SELECT s.id, ob.v FROM s LEFT JOIN ob ON ob.id=s.t WHERE s.id=2 FOR UPDATE OF ob -> 2,20
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 3
        B: SELECT id FROM s FOR UPDATE SKIP LOCKED -> 1; 2; 3
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT COUNT(*), MAX(v) FROM ob WHERE k IS NULL FOR UPDATE -> 1054 Unknown column 'k' in 'where clause'
        A: SELECT COUNT(*), MAX(v) FROM ob WHERE id<3 FOR UPDATE -> 2,20
        B: SELECT id FROM t WHERE id<3 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: SELECT a.id, b.id FROM ob a JOIN ob b ON b.id=a.id+1 WHERE a.id=1 FOR UPDATE OF b -> 1,2
        A: SELECT DISTINCT v FROM lj WHERE sid=1 FOR SHARE -> 10
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT v INTO @x FROM ob WHERE id=2 FOR UPDATE -> 1
        B: SELECT @x, (SELECT 1) -> NULL,1
        B: SELECT id FROM t FOR UPDATE SKIP LOCKED -> 1; 3
        A: SELECT @x -> 20
        A: COMMIT -> 0
        A: SELECT nosuch FROM ob FOR UPDATE -> 1054 Unknown column 'nosuch' in 'field list'
        "#,
    );
}

/// All rows that an aggregate or a window function reads are locked, whatever the query returns.
#[test]
fn aggregates_and_windows_in_views() {
    dml_support::check(
        "aggregates_and_windows_in_views",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES (1,10),(2,20),(3,30)
        0: CREATE VIEW nw AS SELECT id, ROW_NUMBER() OVER w AS n FROM t WHERE id<3 WINDOW w AS (ORDER BY id DESC)
        0: CREATE VIEW ah AS SELECT MAX(v) AS m FROM t WHERE id<3 HAVING m>0
        0: CREATE VIEW ac AS SELECT COUNT(*) AS c FROM t WHERE id<3
        0: CREATE VIEW ua AS (SELECT id FROM t WHERE id<3)
        0: CREATE VIEW dv AS SELECT x.id FROM t x, (SELECT id FROM t WHERE id=2) y WHERE x.id=1
        B: SET SESSION innodb_lock_wait_timeout = 1 -> 0
        A: BEGIN -> 0
        A: SELECT * FROM nw FOR UPDATE -> 2,1; 1,2
        B: SELECT id FROM t WHERE id<3 FOR UPDATE SKIP LOCKED ->
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM ah FOR UPDATE -> 20
        B: SELECT id FROM t WHERE id<3 FOR UPDATE SKIP LOCKED -> 1; 2
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM ac WHERE c>5 FOR UPDATE ->
        B: SELECT id FROM t WHERE id<3 FOR UPDATE SKIP LOCKED ->
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT id FROM t WHERE id=1 FOR UPDATE -> 1
        B: SELECT * FROM ac FOR UPDATE SKIP LOCKED -> 1
        B: SELECT * FROM ac FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT * FROM ac FOR UPDATE -> 1205 Lock wait timeout exceeded; try restarting transaction
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM ua FOR UPDATE -> 1; 2
        B: SELECT id FROM t WHERE id<3 FOR UPDATE SKIP LOCKED ->
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM dv FOR UPDATE -> 1
        B: SELECT id FROM t WHERE id<3 FOR UPDATE SKIP LOCKED -> 2
        A: COMMIT -> 0
        A: SELECT * FROM t -> 1,10; 2,20; 3,30
        B: UPDATE t SET v=99 WHERE id=1 -> 1
        A: BEGIN -> 0
        A: SELECT * FROM t -> 1,99; 2,20; 3,30
        B: UPDATE t SET v=100 WHERE id=1 -> 1
        A: SELECT * FROM ac JOIN t ON t.id=c-1 FOR UPDATE OF ac -> 2,1,99
        A: SELECT * FROM ac JOIN t ON t.id=c-1 FOR UPDATE OF t -> 2,1,100
        A: COMMIT -> 0
        "#,
    );
}

/// The rows are read again after a wait.
#[test]
fn views_wait_for_other_transactions() {
    dml_support::check(
        "views_wait_for_other_transactions",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT, st INT, KEY(st))
        0: INSERT INTO t VALUES (1,10,0),(2,20,0),(3,30,1)
        0: CREATE VIEW w AS SELECT id, v*2 AS d, st FROM t WHERE st=0
        A: BEGIN -> 0
        A: UPDATE t SET v=11 WHERE id=1 -> 1
        B? SELECT * FROM w WHERE id=1 FOR UPDATE -> waits
        A: COMMIT -> 0
        B. -> 1,22,0
        A: BEGIN -> 0
        A: UPDATE t SET st=1 WHERE id=1 -> 1
        B? SELECT * FROM w WHERE id=1 FOR UPDATE -> waits
        A: COMMIT -> 0
        B. ->
        A: UPDATE t SET st=0 WHERE id=3 -> 1
        A: BEGIN -> 0
        A: SELECT * FROM w WHERE d>50 FOR UPDATE -> 3,60,0
        B? UPDATE t SET v=0 WHERE id=3 -> waits
        A: COMMIT -> 0
        B. -> 1
        A: SELECT * FROM w ORDER BY id -> 2,40,0; 3,0,0
        "#,
    );
}

/// A view shows what its own transaction has changed.
#[test]
fn own_changes_below_views() {
    dml_support::check_everywhere(
        "own_changes_below_views",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES (1,10),(2,20)
        0: CREATE VIEW w AS SELECT id, v FROM t WHERE v<50
        0: CREATE VIEW n AS SELECT COUNT(*) AS n, SUM(v) AS s FROM t
        A: BEGIN -> 0
        A: INSERT INTO t VALUES (3,30) -> 1
        A: UPDATE t SET v=99 WHERE id=1 -> 1
        A: SELECT * FROM w FOR UPDATE -> 2,20; 3,30
        A: SELECT * FROM n FOR UPDATE -> 3,149
        A: UPDATE w SET v=v+1 -> 2
        A: SELECT * FROM w FOR SHARE -> 2,21; 3,31
        A: DELETE FROM w WHERE id=2 -> 1
        A: SELECT * FROM w FOR UPDATE -> 3,31
        A: ROLLBACK -> 0
        A: SELECT * FROM w FOR UPDATE -> 1,10; 2,20
        "#,
    );
}

/// The same with `PREPARE`.
#[test]
fn prepared_locking_reads_of_views() {
    dml_support::check(
        "prepared_locking_reads_of_views",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE s(id INT PRIMARY KEY, t INT)
        0: INSERT INTO t VALUES (1,10),(2,20),(3,30)
        0: INSERT INTO s VALUES (1,1),(2,2),(3,9)
        0: CREATE VIEW w AS SELECT id, v FROM t
        A: PREPARE p FROM 'SELECT * FROM w WHERE id=? FOR UPDATE' -> 0
        A: PREPARE j FROM 'SELECT s.id, w.v FROM s JOIN w ON w.id=s.t WHERE s.id>=? ORDER BY s.id FOR SHARE' -> 0
        A: SET @i=2 -> 0
        A: BEGIN -> 0
        A: EXECUTE p USING @i -> 2,20
        B: SELECT id FROM t WHERE id=2 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: UPDATE t SET v=11 WHERE id=1 -> 1
        A: COMMIT -> 0
        A: SET @i=1 -> 0
        A: BEGIN -> 0
        A: EXECUTE j USING @i -> 1,11; 2,20
        B: SELECT id FROM s WHERE id=1 FOR SHARE NOWAIT -> 1
        B: SELECT id FROM s WHERE id=1 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT id FROM t WHERE id=2 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: COMMIT -> 0
        "#,
    );
}

/// `SERIALIZABLE` also locks what the view reads in a subquery.
#[test]
fn views_under_serializable() {
    dml_support::check(
        "views_under_serializable",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE s(id INT PRIMARY KEY, t INT)
        0: INSERT INTO t VALUES (1,10),(2,20),(3,30)
        0: INSERT INTO s VALUES (1,1),(2,2),(3,9)
        0: CREATE VIEW w AS SELECT id, v FROM t WHERE id IN (SELECT t FROM s WHERE id=2)
        A: SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE -> 0
        A: BEGIN -> 0
        A: SELECT * FROM w FOR UPDATE -> 2,20
        B: SELECT id FROM t WHERE id=2 FOR SHARE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT id FROM s WHERE id=2 FOR SHARE NOWAIT -> 2
        B: SELECT id FROM s WHERE id=2 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM w -> 2,20
        B: SELECT id FROM t WHERE id=2 FOR SHARE NOWAIT -> 2
        B: SELECT id FROM t WHERE id=2 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: COMMIT -> 0
        "#,
    );
}

/// A table that is named itself and through a view.
#[test]
fn tables_named_twice() {
    dml_support::check(
        "tables_named_twice",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: INSERT INTO t VALUES (1,10),(2,20),(3,30)
        0: CREATE VIEW w AS SELECT id, v FROM t
        A: BEGIN -> 0
        A: SELECT w.id, t.v FROM w JOIN t ON t.id=w.id+1 WHERE w.id=1 FOR SHARE OF w FOR UPDATE OF t -> 1,20
        B: SELECT id FROM t WHERE id=1 FOR SHARE NOWAIT -> 1
        B: SELECT id FROM t WHERE id=1 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT id FROM t WHERE id=2 FOR SHARE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT * FROM t WHERE id=3 FOR UPDATE NOWAIT -> 3,30
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT w.id, t.v FROM w JOIN t ON t.id=w.id WHERE w.id=1 FOR SHARE OF w FOR UPDATE OF t -> 1,10
        B: SELECT id FROM t WHERE id=1 FOR SHARE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: COMMIT -> 0
        "#,
    );
}

/// A locking read of a view leaves the snapshot to the first plain read.
#[test]
fn snapshots_and_locked_views() {
    dml_support::check(
        "snapshots_and_locked_views",
        r#"
        0: CREATE TABLE t(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE s(id INT PRIMARY KEY, t INT)
        0: INSERT INTO t VALUES (1,10),(2,20)
        0: INSERT INTO s VALUES (1,1),(2,2)
        0: CREATE VIEW w AS SELECT id, v FROM t
        0: CREATE VIEW g AS SELECT v, COUNT(*) AS n FROM t GROUP BY v
        A: BEGIN -> 0
        A: SELECT * FROM w FOR UPDATE -> 1,10; 2,20
        B: UPDATE s SET t=5 WHERE id=1 -> 1
        A: SELECT * FROM s -> 1,5; 2,2
        A: COMMIT -> 0
        A: BEGIN -> 0
        A: SELECT * FROM g FOR UPDATE -> 10,1; 20,1
        B: UPDATE s SET t=6 WHERE id=1 -> 1
        B: UPDATE t SET v=12 WHERE id=1 -> 1
        A: SELECT * FROM s -> 1,5; 2,2
        A: SELECT * FROM g FOR UPDATE -> 10,1; 20,1
        A: SELECT * FROM w FOR UPDATE -> 1,12; 2,20
        A: SELECT * FROM w -> 1,10; 2,20
        A: COMMIT -> 0
        "#,
    );
}
