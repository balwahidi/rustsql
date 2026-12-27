//! Audit regressions for `SELECT ... FOR UPDATE` and `FOR SHARE` with `OF`, `NOWAIT` and
//! `SKIP LOCKED`, and for the locks of `SERIALIZABLE`. The expectations are what MySQL 8.4 does.

mod dml_support;

use dml_support::{TempDir, check, session};
use rustsql::{QueryOutput, SharedCatalog, Value};

/// Each table is locked by the clause that names it.
#[test]
fn of_locks_only_the_tables_it_names() {
    check(
        "of_basics",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, a_id INT, v INT, KEY(a_id))
        0: INSERT INTO a VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2),(3,3,3)
        A: BEGIN
        A: SELECT a.id,b.id FROM a JOIN b ON a.id=b.a_id WHERE a.id=1 FOR UPDATE OF a -> 1,1
        B? UPDATE b SET v=0 WHERE id=1 -> 1
        B? UPDATE a SET v=0 WHERE id=1 -> waits
        A: ROLLBACK
        B. -> 1
        A: BEGIN
        A: SELECT a.id,b.id FROM a JOIN b ON a.id=b.a_id WHERE a.id=2 FOR UPDATE OF b -> 2,2
        B? UPDATE a SET v=0 WHERE id=2 -> 1
        B? UPDATE b SET v=0 WHERE id=2 -> waits
        A: ROLLBACK
        B. -> 1
        A: BEGIN
        A: SELECT x.id,y.id FROM a x JOIN b y ON x.id=y.a_id WHERE x.id=2 FOR SHARE OF x FOR UPDATE OF y -> 2,2
        B? SELECT * FROM a WHERE id=2 FOR SHARE -> 2,0
        B? SELECT * FROM b WHERE id=2 FOR SHARE -> waits
        A: ROLLBACK
        B. -> 2,2,0
        A: BEGIN
        A: SELECT x.id,y.id FROM a x JOIN b y ON x.id=y.a_id WHERE x.id=2 FOR SHARE OF x, y -> 2,2
        B? SELECT * FROM b WHERE id=2 FOR SHARE -> 2,2,0
        A: ROLLBACK
        ",
    );
}

/// Each clause has its own way to deal with locked rows.
#[test]
fn of_with_nowait_and_skip_locked() {
    check(
        "of_wait",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, a_id INT, v INT, KEY(a_id))
        0: INSERT INTO a VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2),(3,3,3)
        A: BEGIN
        A: UPDATE b SET v=9 WHERE id=2 -> 1
        B: SELECT a.id FROM a JOIN b ON a.id=b.a_id ORDER BY a.id FOR UPDATE OF a NOWAIT -> 1; 2; 3
        B: SELECT a.id FROM a JOIN b ON a.id=b.a_id ORDER BY a.id FOR UPDATE OF b NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT a.id FROM a JOIN b ON a.id=b.a_id ORDER BY a.id FOR UPDATE OF b SKIP LOCKED -> 1; 3
        B: SELECT a.id FROM a JOIN b ON a.id=b.a_id ORDER BY a.id FOR UPDATE OF a SKIP LOCKED -> 1; 2; 3
        B: SELECT a.id FROM a JOIN b ON a.id=b.a_id ORDER BY a.id FOR SHARE OF a SKIP LOCKED FOR UPDATE OF b SKIP LOCKED -> 1; 3
        B: SELECT a.id FROM a JOIN b ON a.id=b.a_id ORDER BY a.id FOR SHARE OF a FOR UPDATE OF b NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: ROLLBACK
        A: BEGIN
        A: UPDATE a SET v=9 WHERE id=3 -> 1
        B: SELECT id FROM a FOR UPDATE OF a SKIP LOCKED -> 1; 2
        B: SELECT id FROM a FOR SHARE OF a SKIP LOCKED -> 1; 2
        B: SELECT id FROM a WHERE id=3 FOR SHARE OF a NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: ROLLBACK
        ",
    );
}

/// Names are looked up before anything else, as they are written.
#[test]
fn of_checks_its_names() {
    check(
        "of_names",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, a_id INT, v INT, KEY(a_id))
        0: CREATE VIEW va AS SELECT * FROM a
        0: INSERT INTO a VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2),(3,3,3)
        A: SELECT * FROM a FOR UPDATE OF b -> 3568 Unresolved table name `b` in locking clause.
        A: SELECT * FROM a x FOR UPDATE OF a -> 3568 Unresolved table name `a` in locking clause.
        A: SELECT * FROM a x FOR UPDATE OF x -> 1,1; 2,2; 3,3
        A: SELECT * FROM a FOR UPDATE OF app.a -> 1,1; 2,2; 3,3
        A: SELECT * FROM a FOR UPDATE OF a, a -> 3569 Table `a` appears in multiple locking clauses.
        A: SELECT * FROM a JOIN b FOR UPDATE OF a FOR SHARE OF a -> 3569 Table `a` appears in multiple locking clauses.
        A: SELECT * FROM a JOIN b FOR UPDATE OF a FOR SHARE -> 3569 Table a appears in multiple locking clauses.
        A: SELECT * FROM a JOIN b FOR UPDATE FOR SHARE OF a -> 3569 Table `a` appears in multiple locking clauses.
        A: SELECT * FROM a JOIN b FOR UPDATE FOR SHARE -> 3569 Table a appears in multiple locking clauses.
        A: SELECT * FROM va WHERE id=1 FOR UPDATE OF a -> 3568 Unresolved table name `a` in locking clause.
        A: SELECT * FROM (SELECT * FROM a) d WHERE id=1 FOR UPDATE OF d -> 3569 Table `d` appears in multiple locking clauses.
        A: SELECT * FROM (SELECT * FROM a) d WHERE id=1 FOR UPDATE OF a -> 3568 Unresolved table name `a` in locking clause.
        A: WITH d AS (SELECT * FROM a) SELECT * FROM d WHERE id=1 FOR UPDATE OF d -> 1,1
        A: SELECT 1 FOR UPDATE OF a -> 3568 Unresolved table name `a` in locking clause.
        A: SELECT * FROM A WHERE id=1 FOR UPDATE OF a -> 3568 Unresolved table name `a` in locking clause.
        A: SELECT * FROM a WHERE id=1 FOR UPDATE OF A -> 3568 Unresolved table name `A` in locking clause.
        A: PREPARE s FROM 'SELECT * FROM a WHERE id=? FOR UPDATE OF a SKIP LOCKED'
        A: SET @i=2
        A: EXECUTE s USING @i -> 2,2
        A: SELECT v INTO @q FROM a WHERE id=1 FOR UPDATE OF a -> 1
        A: SELECT v FROM a WHERE id=1 FOR UPDATE OF a INTO @q -> 1
        A: SELECT v FROM a WHERE id=1 INTO @q FOR UPDATE OF a -> 1 | 3962 The INTO clause is deprecated inside query blocks of query expressions and will be removed in a future release. Please move the INTO clause to the end of statement instead.
        ",
    );
}

/// A name can have a database in front.
#[test]
fn of_takes_qualified_names() {
    check(
        "of_qualified",
        "
        0: CREATE DATABASE IF NOT EXISTS app2
        0: DROP TABLE IF EXISTS app2.a
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE app2.a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, a_id INT, v INT, KEY(a_id))
        0: INSERT INTO a VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO app2.a VALUES (1,10),(2,20)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2),(3,3,3)
        0: CREATE VIEW va AS SELECT * FROM a WHERE id<3
        A: SELECT 1 FROM a x FOR UPDATE OF app.x -> 1; 1; 1
        A: SELECT 1 FROM a x FOR UPDATE OF app.a -> 3568 Unresolved table name `app`.`a` in locking clause.
        A: SELECT 1 FROM a FOR UPDATE OF app2.a -> 3568 Unresolved table name `app2`.`a` in locking clause.
        A: SELECT 1 FROM a FOR UPDATE OF app.zz -> 3568 Unresolved table name `app`.`zz` in locking clause.
        A: SELECT 1 FROM a JOIN app2.a ON a.id=app2.a.id FOR UPDATE OF a -> 1052 Column 'a.id' in on clause is ambiguous
        A: SELECT 1 FROM a JOIN app2.a ON 1=1 FOR UPDATE OF app2.a FOR SHARE OF app.a -> 1; 1; 1; 1; 1; 1
        A: SELECT 1 FROM a JOIN app2.a ON 1=1 FOR UPDATE OF app2.a FOR SHARE OF app2.a -> 3569 Table `app2`.`a` appears in multiple locking clauses.
        A: SELECT nosuch FROM a FOR UPDATE OF zz -> 3568 Unresolved table name `zz` in locking clause.
        A: SELECT 1 FROM nosuch FOR UPDATE OF zz -> 3568 Unresolved table name `zz` in locking clause.
        A: PREPARE s FROM 'SELECT 1 FROM a FOR UPDATE OF zz' -> 3568 Unresolved table name `zz` in locking clause.
        A: SELECT 1 FROM (SELECT 1) d JOIN a FOR UPDATE OF a -> 1; 1; 1
        A: SELECT 1 FROM (SELECT 1) d JOIN a FOR UPDATE OF a FOR SHARE -> 3569 Table a appears in multiple locking clauses.
        A: SELECT 1 FROM (SELECT 1) d FOR UPDATE -> 1
        A: SELECT 1 FROM a FOR UPDATE OF a FOR UPDATE OF b -> 3568 Unresolved table name `b` in locking clause.
        A: BEGIN
        A: SELECT va.id, b.id AS bid FROM va JOIN b ON va.id=b.a_id FOR UPDATE OF b -> 1,1; 2,2
        B? UPDATE a SET v=9 WHERE id=1 -> 1
        B? UPDATE b SET v=9 WHERE id=1 -> waits
        A: ROLLBACK
        B. -> 1
        ",
    );
}

/// What is not locked shows what a plain read would.
#[test]
fn unnamed_tables_are_read_from_the_snapshot() {
    check(
        "of_snapshot",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, a_id INT, v INT, KEY(a_id))
        0: INSERT INTO a VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2),(3,3,3)
        A: BEGIN
        A: SELECT * FROM a -> 1,1; 2,2; 3,3
        B: UPDATE a SET v=50 WHERE id=1 -> 1
        B: UPDATE b SET v=60 WHERE id=1 -> 1
        A: SELECT a.v,b.v FROM a JOIN b ON a.id=b.a_id WHERE a.id=1 FOR UPDATE OF b -> 1,60
        A: SELECT a.v,b.v FROM a JOIN b ON a.id=b.a_id WHERE a.id=1 FOR UPDATE OF a -> 50,1
        A: SELECT a.v,b.v FROM a JOIN b ON a.id=b.a_id WHERE a.id=1 FOR UPDATE -> 50,60
        A: SELECT a.v,(SELECT v FROM b WHERE b.id=a.id) FROM a WHERE a.id=1 FOR UPDATE -> 50,1
        A: SELECT a.v,b.v FROM a JOIN b ON a.id=b.a_id WHERE a.id=1 -> 1,1
        A: COMMIT
        A: BEGIN
        A: UPDATE a SET v=51 WHERE id=1 -> 1
        B? SELECT a.v,b.v FROM a JOIN b ON a.id=b.a_id WHERE a.id=1 FOR UPDATE OF b -> 50,60
        A: ROLLBACK
        ",
    );
}

/// Subqueries, derived tables and CTEs of a locking read are plain reads.
#[test]
fn subqueries_of_locking_reads_use_the_snapshot() {
    check(
        "sub_snapshot",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, a_id INT, v INT, KEY(a_id))
        0: INSERT INTO a VALUES (1,1),(2,2)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2)
        A: BEGIN
        A: SELECT * FROM a WHERE id=2 -> 2,2
        B: UPDATE a SET v=50 WHERE id=1 -> 1
        B: INSERT INTO b VALUES (3,1,3) -> 1
        A: SELECT v, (SELECT COUNT(*) FROM b) AS n FROM a WHERE id=1 FOR UPDATE -> 50,2
        A: SELECT id FROM a WHERE id=(SELECT COUNT(*) FROM b)-1 FOR UPDATE -> 1
        A: SELECT id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE b.id=3) FOR UPDATE ->
        A: SELECT id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE b.id=3) FOR UPDATE SKIP LOCKED ->
        A: SELECT id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE b.id=3) FOR UPDATE NOWAIT ->
        A: WITH c AS (SELECT COUNT(*) n FROM b) SELECT a.v, c.n FROM a JOIN c WHERE a.id=1 FOR UPDATE -> 50,2
        A: SELECT a.v, d.n FROM a JOIN (SELECT COUNT(*) n FROM b) d WHERE a.id=1 FOR UPDATE -> 50,2
        A: SELECT COUNT(*) n FROM b -> 2
        A: UPDATE a SET v=(SELECT COUNT(*) FROM b) WHERE id=2 -> 1
        A: SELECT * FROM a ORDER BY id FOR SHARE -> 1,50; 2,3
        A: COMMIT
        ",
    );
}

/// The snapshot of a transaction is taken once the locks are there.
#[test]
fn a_first_read_that_waits_sees_what_it_waited_for() {
    check(
        "first_read",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, v INT)
        0: INSERT INTO a VALUES (1,1),(2,2)
        0: INSERT INTO b VALUES (1,1)
        A: BEGIN
        A: UPDATE a SET v=10 WHERE id=1 -> 1
        A: UPDATE b SET v=10 WHERE id=1 -> 1
        B: BEGIN
        B? SELECT a.v AS av, b.v AS bv FROM a JOIN b ON a.id=b.id WHERE a.id=1 FOR UPDATE OF a -> waits
        A: COMMIT
        B. -> 10,10
        B: SELECT v FROM b -> 10
        B: COMMIT
        A: BEGIN
        A: UPDATE a SET v=11 WHERE id=1 -> 1
        A: UPDATE b SET v=11 WHERE id=1 -> 1
        B: BEGIN
        B? SELECT v, (SELECT v FROM b WHERE b.id=a.id) AS bv FROM a WHERE a.id=1 FOR UPDATE -> waits
        A: COMMIT
        B. -> 11,11
        B: SELECT v FROM b -> 11
        B: COMMIT
        A: BEGIN
        A: UPDATE a SET v=12 WHERE id=1 -> 1
        A: UPDATE b SET v=12 WHERE id=1 -> 1
        B: BEGIN
        B? SELECT v FROM a WHERE a.id=1 FOR UPDATE -> waits
        C: UPDATE a SET v=13 WHERE id=2 -> 1
        A: COMMIT
        B. -> 12
        B: SELECT * FROM b -> 1,12
        B: COMMIT
        ",
    );
}

/// An outer join has NULLs in place of a row that is skipped.
#[test]
fn a_skipped_row_counts_as_absent() {
    check(
        "skip_outer",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, a_id INT, v INT, KEY(a_id))
        0: INSERT INTO a VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO b VALUES (1,1,1),(2,2,2)
        C: BEGIN
        C: UPDATE b SET v=20 WHERE id=2 -> 1
        A: BEGIN
        A: SELECT a.id, b.v FROM a LEFT JOIN b ON b.a_id=a.id ORDER BY a.id FOR UPDATE OF b SKIP LOCKED -> 1,1; 2,NULL; 3,NULL
        A: SELECT a.id, b.v FROM a LEFT JOIN b ON b.a_id=a.id ORDER BY a.id FOR UPDATE OF a SKIP LOCKED -> 1,1; 2,2; 3,NULL
        A: SELECT COUNT(*), SUM(b.v) AS s FROM a JOIN b ON b.a_id=a.id FOR UPDATE OF a -> 2,3
        A: SELECT COUNT(*), SUM(b.v) AS s FROM a JOIN b ON b.a_id=a.id FOR UPDATE OF b SKIP LOCKED -> 1,1
        A: SELECT DISTINCT a.v FROM a JOIN b ON b.a_id=a.id ORDER BY 1 FOR SHARE OF a -> 1; 2
        A: ROLLBACK
        C: ROLLBACK
        0: CREATE TABLE r_tbl (id INT PRIMARY KEY, v INT NOT NULL)
        0: INSERT INTO r_tbl VALUES (1, 100)
        A: BEGIN
        A: WITH ids(id) AS (SELECT 1 UNION ALL SELECT 2) SELECT ids.id, r.v FROM ids LEFT JOIN r_tbl r ON ids.id = r.id ORDER BY ids.id LIMIT 1 FOR UPDATE SKIP LOCKED -> 1,100
        B: BEGIN
        B: SELECT id FROM r_tbl WHERE id = 1 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: WITH ids(id) AS (SELECT 1 UNION ALL SELECT 2) SELECT ids.id, r.v FROM ids LEFT JOIN r_tbl r ON ids.id = r.id ORDER BY ids.id LIMIT 1 FOR UPDATE SKIP LOCKED -> 1,NULL
        B: WITH ids(id) AS (SELECT 1 UNION ALL SELECT 2) SELECT ids.id, r.v FROM ids LEFT JOIN r_tbl r ON ids.id = r.id ORDER BY ids.id FOR UPDATE SKIP LOCKED -> 1,NULL; 2,NULL
        B: ROLLBACK
        A: ROLLBACK
        ",
    );
}

/// `INTO` may stand on either side of the locking clause.
#[test]
fn locking_clauses_go_with_into() {
    check(
        "into",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: INSERT INTO a VALUES (1,1),(2,2),(3,3)
        A: SELECT v FROM a WHERE id=1 INTO @q FOR UPDATE -> 1 | 3962 The INTO clause is deprecated inside query blocks of query expressions and will be removed in a future release. Please move the INTO clause to the end of statement instead.
        A: SELECT v FROM a WHERE id=1 INTO @q LOCK IN SHARE MODE -> 1 | 3962 The INTO clause is deprecated inside query blocks of query expressions and will be removed in a future release. Please move the INTO clause to the end of statement instead.
        A: SELECT v INTO @q FROM a WHERE id=1 FOR UPDATE INTO @r -> 3953 Multiple INTO clauses in one query block.
        A: SELECT v FROM a WHERE id=1 FOR UPDATE LOCK IN SHARE MODE -> 3569 Table a appears in multiple locking clauses.
        A: SELECT v FROM a WHERE id=1 LOCK IN SHARE MODE FOR UPDATE -> 3569 Table a appears in multiple locking clauses.
        A: SELECT v FROM a WHERE id=1 FOR UPDATE NOWAIT INTO @q -> 1
        A: SELECT @q -> 1
        A: (SELECT v FROM a WHERE id=1) FOR UPDATE -> 1
        A: (SELECT v FROM a WHERE id=1 FOR SHARE) FOR UPDATE -> 3569 Table a appears in multiple locking clauses.
        A: SELECT 1 FOR UPDATE -> 1
        A: SELECT 1 FROM dual FOR UPDATE -> 1
        A: SELECT * FROM (SELECT 1 x) d FOR UPDATE SKIP LOCKED -> 1
        ",
    );
}

/// In a transaction, every read takes shared locks, also in subqueries and `UNION`.
#[test]
fn serializable_reads_lock_all_they_read() {
    check(
        "serializable",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, v INT)
        0: CREATE TABLE b(id INT PRIMARY KEY, v INT)
        0: INSERT INTO a VALUES (1,1),(2,2),(3,3)
        0: INSERT INTO b VALUES (1,1),(2,2),(3,3)
        A: SET SESSION TRANSACTION ISOLATION LEVEL SERIALIZABLE
        A: BEGIN
        A: SELECT * FROM a WHERE id=1 UNION ALL SELECT * FROM b WHERE id=2 -> 1,1; 2,2
        B? UPDATE a SET v=9 WHERE id=1 -> waits
        A: ROLLBACK
        B. -> 1
        A: BEGIN
        A: SELECT * FROM a WHERE id=1 UNION ALL SELECT * FROM b WHERE id=2 -> 1,9; 2,2
        B? UPDATE b SET v=9 WHERE id=2 -> waits
        A: ROLLBACK
        B. -> 1
        A: BEGIN
        A: SELECT * FROM a WHERE id=(SELECT v FROM b WHERE id=3) -> 3,3
        B? UPDATE b SET v=8 WHERE id=3 -> waits
        A: ROLLBACK
        B. -> 1
        A: BEGIN
        A: SELECT COUNT(*) n FROM a -> 3
        B? INSERT INTO a VALUES (4,4) -> waits
        A: ROLLBACK
        B. -> 1
        A: BEGIN
        A: SELECT * FROM a WHERE id=1 -> 1,9
        B: UPDATE a SET v=7 WHERE id=2 -> 1
        B: UPDATE b SET v=7 WHERE id=1 -> 1
        A: SELECT * FROM a WHERE id=2 -> 2,7
        A: SELECT a.id FROM a JOIN b ON a.id=b.id WHERE a.id=1 AND b.v=7 FOR UPDATE OF a -> 1
        B? UPDATE b SET v=6 WHERE id=1 -> waits
        A: ROLLBACK
        B. -> 1
        A: BEGIN
        A: SELECT id, (SELECT v FROM b WHERE b.id=2) AS bv FROM a WHERE id=1 FOR UPDATE -> 1,9
        B? UPDATE b SET v=6 WHERE id=2 -> waits
        A: ROLLBACK
        B. -> 1
        A: SELECT * FROM a WHERE id=1 -> 1,9
        B: UPDATE a SET v=6 WHERE id=1 -> 1
        A: BEGIN
        A: SELECT * FROM a WHERE id=1 -> 1,6
        C: BEGIN
        C: SELECT * FROM a WHERE id=1 FOR SHARE -> 1,6
        B? UPDATE a SET v=5 WHERE id=1 -> waits
        A: COMMIT
        C: COMMIT
        B. -> 1
        ",
    );
}

/// Workers that take jobs with `SKIP LOCKED` get each job once and never wait.
#[test]
fn workers_share_a_queue() {
    share_a_queue("job");
}

/// The same through a view.
#[test]
fn workers_share_a_view_of_a_queue() {
    share_a_queue("open_job");
}

fn share_a_queue(from: &'static str) {
    const JOBS: i64 = 120;
    let tmp = TempDir::new("queue");
    for sc in [SharedCatalog::open(&tmp.0).unwrap(), SharedCatalog::new()] {
        let mut setup = session(&sc);
        setup
            .execute_one(
                "CREATE TABLE job (id INT PRIMARY KEY, state INT, worker INT, KEY (state))",
            )
            .unwrap();
        setup
            .execute_one(
                "CREATE VIEW open_job AS SELECT id, worker, state FROM job WHERE state < 1",
            )
            .unwrap();
        for id in 0..JOBS {
            setup
                .execute_one(&format!("INSERT INTO job VALUES ({id}, 0, NULL)"))
                .unwrap();
        }
        let workers: Vec<_> = (0..4)
            .map(|worker| {
                let mut session = session(&sc);
                std::thread::spawn(move || {
                    let mut taken = 0;
                    loop {
                        session.execute_one("BEGIN").unwrap();
                        let order = ["", "ORDER BY id DESC"][worker % 2];
                        let next = format!(
                            "SELECT id, worker FROM {from} WHERE state = 0 {order} LIMIT 1 \
                             FOR UPDATE SKIP LOCKED"
                        );
                        let QueryOutput::Rows { rows, .. } = session.execute_one(&next).unwrap()
                        else {
                            unreachable!();
                        };
                        let Some(row) = rows.first() else {
                            session.execute_one("COMMIT").unwrap();
                            return taken;
                        };
                        assert_eq!(row[1], Value::Null, "taken twice");
                        let update = format!(
                            "UPDATE job SET state = 1, worker = {worker} WHERE id = {}",
                            row[0]
                        );
                        session.execute_one(&update).unwrap();
                        let end = if taken % 7 == 3 { "ROLLBACK" } else { "COMMIT" };
                        session.execute_one(end).unwrap();
                        taken += i64::from(end == "COMMIT");
                        if end == "ROLLBACK" {
                            session.execute_one(&update).unwrap();
                            taken += 1;
                        }
                    }
                })
            })
            .collect();
        let taken: i64 = workers.into_iter().map(|w| w.join().unwrap()).sum();
        assert!(taken >= JOBS);
        let QueryOutput::Rows { rows, .. } = setup
            .execute_one("SELECT COUNT(*) FROM job WHERE state = 0")
            .unwrap()
        else {
            unreachable!();
        };
        assert_eq!(rows[0][0], Value::BigInt(0));
        assert_eq!(sc.lock_metrics().active_waiters, 0);
        assert_eq!(sc.lock_mgr().metrics().active_locks, 0);
    }
}

#[test]
fn locked_point_join_rechecks_the_customer_and_overlays_local_writes() {
    check(
        "locked_point_join",
        "
        0: CREATE TABLE orders(id INT PRIMARY KEY, customer_id INT)
        0: CREATE TABLE customers(id INT PRIMARY KEY)
        0: INSERT INTO customers VALUES (1),(2)
        0: INSERT INTO orders VALUES (10,1),(11,NULL)
        A: BEGIN
        A: UPDATE orders SET customer_id=2 WHERE id=10 -> 1
        B: BEGIN
        B? SELECT o.id,c.id FROM orders o LEFT JOIN customers c ON c.id=o.customer_id WHERE o.id=10 FOR SHARE -> waits
        A: COMMIT
        B. -> 10,2
        A: SELECT id FROM customers WHERE id=2 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: SELECT id FROM orders WHERE id=11 FOR UPDATE NOWAIT -> 11
        B: DELETE FROM customers WHERE id=2 -> 1
        B: SELECT o.id,c.id FROM orders o LEFT JOIN customers c ON c.id=o.customer_id WHERE o.id=10 FOR UPDATE -> 10,NULL
        B: SELECT o.id,c.id FROM orders o LEFT JOIN customers c ON c.id=o.customer_id WHERE o.id=11 FOR UPDATE -> 11,NULL
        B: ROLLBACK
        A: SELECT c.id FROM orders o JOIN customers c ON o.customer_id=c.id WHERE 10=o.id FOR UPDATE -> 2
        ",
    );
}

#[test]
fn integer_join_buckets_preserve_duplicates_nulls_and_lock_identity() {
    check(
        "locked_integer_buckets",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, k BIGINT)
        0: CREATE TABLE b(id INT PRIMARY KEY, k BIGINT UNSIGNED)
        0: INSERT INTO a VALUES (1,7),(2,NULL),(3,-1),(4,7)
        0: INSERT INTO b VALUES (10,7),(11,7),(12,NULL),(13,18446744073709551615)
        A: BEGIN
        A: SELECT a.id,b.id FROM a JOIN b ON b.k=a.k FOR UPDATE -> 1,10; 1,11; 4,10; 4,11
        B: SELECT id FROM b WHERE id=11 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT id FROM b WHERE id=12 FOR UPDATE NOWAIT -> 12
        A: SELECT a.id,b.id FROM a LEFT JOIN b ON a.k=b.k ORDER BY a.id,b.id FOR SHARE -> 1,10; 1,11; 2,NULL; 3,NULL; 4,10; 4,11
        A: SELECT a.id,b.id FROM a RIGHT JOIN b ON b.k=a.k ORDER BY b.id,a.id FOR SHARE -> 1,10; 4,10; 1,11; 4,11; NULL,12; NULL,13
        A: ROLLBACK
        ",
    );
}

#[test]
fn comma_prefix_survives_unmatched_right_rows() {
    check(
        "locked_right_chain",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY)
        0: CREATE TABLE b(id INT PRIMARY KEY)
        0: CREATE TABLE c(id INT PRIMARY KEY)
        0: INSERT INTO a VALUES (1),(2)
        0: INSERT INTO c VALUES (5),(6)
        A: BEGIN
        A: SELECT a.id,b.id,c.id FROM a, b RIGHT JOIN c ON b.id=c.id ORDER BY a.id,c.id FOR UPDATE -> 1,NULL,5; 1,NULL,6; 2,NULL,5; 2,NULL,6
        B: SELECT id FROM a WHERE id=2 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        A: ROLLBACK
        A: SELECT b.id,a.id,c.id FROM b, a RIGHT JOIN c ON a.id=c.id FOR UPDATE ->
        A: INSERT INTO b VALUES (5),(7) -> 2
        A: SELECT a.id,b.id,c.id FROM a, b RIGHT JOIN c ON b.id=c.id ORDER BY a.id,c.id FOR UPDATE -> 1,5,5; 1,NULL,6; 2,5,5; 2,NULL,6
        ",
    );
}

#[test]
fn indexed_purge_join_dml_respects_reprints_overlays_and_concurrent_writes() {
    check(
        "indexed_purge_join_dml",
        "
        0: CREATE TABLE pq(id BIGINT PRIMARY KEY, status VARCHAR(16), reprint_of BIGINT NULL, KEY idx_reprint(reprint_of))
        0: INSERT INTO pq VALUES (1,'failed',NULL),(2,'failed',NULL),(3,'failed',NULL),(4,'printed',1)
        A: BEGIN
        A: INSERT INTO pq VALUES (5,'printed',3) -> 1
        A: UPDATE pq q LEFT JOIN pq c ON c.reprint_of=q.id SET q.status='canceled' WHERE q.id IN (1,2,3) AND q.status='failed' AND c.id IS NULL -> 1
        A: SELECT id,status FROM pq WHERE id IN (1,2,3) ORDER BY id -> 1,failed; 2,canceled; 3,failed
        A: DELETE q FROM pq q LEFT JOIN pq c ON c.reprint_of=q.id WHERE q.id IN (1,2,3) AND c.id IS NULL -> 1
        A: SELECT id FROM pq WHERE id IN (1,2,3) ORDER BY id -> 1; 3
        A: ROLLBACK
        A: BEGIN
        A: UPDATE pq SET status='failed' WHERE id=2 -> 1
        A: INSERT INTO pq VALUES (6,'printed',2) -> 1
        B: BEGIN
        B? UPDATE pq q LEFT JOIN pq c ON c.reprint_of=q.id SET q.status='canceled' WHERE q.id IN (1,2,3) AND q.status='failed' AND c.id IS NULL -> waits
        A: COMMIT
        B. -> 1
        B: SELECT id,status FROM pq WHERE id IN (1,2,3) ORDER BY id -> 1,failed; 2,failed; 3,canceled
        B: ROLLBACK
        A: BEGIN
        A: UPDATE pq q IGNORE INDEX (PRIMARY) LEFT JOIN pq c IGNORE INDEX (idx_reprint) ON c.reprint_of=q.id SET q.status='canceled' WHERE q.id IN (1,2,3) AND q.status='failed' AND c.id IS NULL -> 1
        A: SELECT id,status FROM pq WHERE id IN (1,2,3) ORDER BY id -> 1,failed; 2,failed; 3,canceled
        A: ROLLBACK
        ",
    );
}

#[test]
fn indexed_derived_union_update_probes_primary_key() {
    check(
        "indexed_derived_union_update",
        "
        0: CREATE TABLE products(id BIGINT PRIMARY KEY, sort_order INT NOT NULL)
        0: INSERT INTO products VALUES (1,0),(2,0),(3,0),(4,0)
        A: BEGIN
        A: INSERT INTO products VALUES (5,0) -> 1
        A: UPDATE products p JOIN (SELECT 2 AS id, 20 AS s UNION ALL SELECT 5, 50 UNION ALL SELECT 99, 99) v ON v.id=p.id SET p.sort_order=v.s -> 2
        A: SELECT id,sort_order FROM products ORDER BY id -> 1,0; 2,20; 3,0; 4,0; 5,50
        A: ROLLBACK
        A: BEGIN
        A: UPDATE products p IGNORE INDEX (PRIMARY) JOIN (SELECT 2 AS id, 20 AS s UNION ALL SELECT 4, 40) v ON v.id=p.id SET p.sort_order=v.s -> 2
        A: SELECT id,sort_order FROM products ORDER BY id -> 1,0; 2,20; 3,0; 4,40
        A: ROLLBACK
        ",
    );
}

#[test]
fn text_and_compound_keyed_join_preserves_collation_and_locking() {
    check(
        "text_compound_keyed_join",
        "
        0: CREATE TABLE items(id INT PRIMARY KEY, sku VARCHAR(32) COLLATE utf8mb4_0900_ai_ci NOT NULL, active INT NOT NULL, KEY idx_sku(sku))
        0: CREATE TABLE balances(id INT PRIMARY KEY, sku VARCHAR(32) COLLATE utf8mb4_0900_ai_ci NOT NULL, qty INT NOT NULL, KEY idx_bsku(sku))
        0: INSERT INTO items VALUES (1,'Sku-A',1),(2,'sku-b',0),(3,'SKU-C',1)
        0: INSERT INTO balances VALUES (10,'sku-a',5),(11,'SKU-B',7),(12,'sku-c',9)
        A: BEGIN
        A: SELECT i.id,b.id FROM items i JOIN balances b ON b.sku=i.sku AND i.active=1 ORDER BY i.id FOR UPDATE -> 1,10; 3,12
        B: SELECT id FROM balances WHERE id=10 FOR UPDATE NOWAIT -> 3572 Statement aborted because lock(s) could not be acquired immediately and NOWAIT is set.
        B: SELECT id FROM balances WHERE id=11 FOR UPDATE NOWAIT -> 11
        A: UPDATE balances b JOIN items i ON i.sku=b.sku AND i.active=1 SET b.qty=b.qty+1 WHERE i.sku='SKU-A' -> 1
        A: SELECT id,qty FROM balances ORDER BY id -> 10,6; 11,7; 12,9
        A: ROLLBACK
        ",
    );
}

#[test]
fn enum_and_set_reordered_members_match_full_scan_in_indexed_and_hash_joins() {
    check(
        "enum_set_reordered_joins",
        "
        0: CREATE TABLE src(id INT PRIMARY KEY, st ENUM('new','paid') NOT NULL, tags SET('a','b') NOT NULL, KEY idx_st(st), KEY idx_tags(tags))
        0: CREATE TABLE dst(id INT PRIMARY KEY, st ENUM('paid','new') NOT NULL, tags SET('b','a') NOT NULL, v INT NOT NULL, KEY idx_st(st), KEY idx_tags(tags))
        0: INSERT INTO src VALUES (1,'paid','a,b'),(2,'new','a')
        0: INSERT INTO dst VALUES (10,'paid','b,a',0),(11,'new','a',0),(12,'paid','b',0)
        A: BEGIN
        A: SELECT s.id,d.id FROM src s JOIN dst d ON d.st=s.st WHERE s.id=1 ORDER BY d.id FOR UPDATE -> 1,10; 1,12
        A: SELECT s.id,d.id FROM src s IGNORE INDEX (PRIMARY,idx_st) JOIN dst d IGNORE INDEX (idx_st) ON d.st=s.st WHERE s.id=1 ORDER BY d.id FOR UPDATE -> 1,10; 1,12
        A: UPDATE dst d JOIN src s ON d.st=s.st SET d.v=d.v+1 WHERE s.id=1 -> 2
        A: SELECT id,v FROM dst ORDER BY id -> 10,1; 11,0; 12,1
        A: ROLLBACK
        A: BEGIN
        A: UPDATE dst d IGNORE INDEX (idx_st) JOIN src s IGNORE INDEX (PRIMARY,idx_st) ON d.st=s.st SET d.v=d.v+1 WHERE s.id=1 -> 2
        A: SELECT id,v FROM dst ORDER BY id -> 10,1; 11,0; 12,1
        A: ROLLBACK
        A: BEGIN
        A: SELECT s.id,d.id FROM src s JOIN dst d ON d.tags=s.tags ORDER BY s.id,d.id FOR UPDATE -> 2,11
        A: SELECT s.id,d.id FROM src s IGNORE INDEX (idx_tags) JOIN dst d IGNORE INDEX (idx_tags) ON d.tags=s.tags ORDER BY s.id,d.id FOR UPDATE -> 2,11
        A: UPDATE dst d JOIN src s ON d.tags=s.tags SET d.v=9 WHERE s.id=2 -> 1
        A: SELECT id,v FROM dst ORDER BY id -> 10,0; 11,9; 12,0
        A: ROLLBACK
        ",
    );
}

#[test]
fn on_user_var_assignment_matches_full_scan_in_indexed_and_hash_joins() {
    check(
        "on_user_var_side_effects",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, saved INT NULL)
        0: CREATE TABLE b(id INT PRIMARY KEY)
        0: INSERT INTO a VALUES (1,NULL),(2,NULL)
        0: INSERT INTO b VALUES (1),(2)
        A: BEGIN
        A: SET @picked=0 -> 0
        A: UPDATE a JOIN b ON a.id=b.id AND (@picked := a.id) SET a.saved=@picked WHERE a.id=1 -> 1
        A: SELECT id,saved FROM a ORDER BY id -> 1,2; 2,NULL
        A: SELECT @picked -> 2
        A: ROLLBACK
        A: BEGIN
        A: SET @picked=0 -> 0
        A: UPDATE a IGNORE INDEX (PRIMARY) JOIN b IGNORE INDEX (PRIMARY) ON a.id=b.id AND (@picked := a.id) SET a.saved=@picked WHERE a.id=1 -> 1
        A: SELECT id,saved FROM a ORDER BY id -> 1,2; 2,NULL
        A: SELECT @picked -> 2
        A: ROLLBACK
        ",
    );
}

#[test]
fn on_predicate_error_is_not_suppressed_by_hash_or_indexed_join() {
    check(
        "on_predicate_errors",
        r#"
        0: CREATE TABLE a(id INT PRIMARY KEY, k INT NOT NULL, v INT NOT NULL, KEY idx_k(k))
        0: CREATE TABLE b(id INT PRIMARY KEY, k INT NOT NULL, KEY idx_k(k))
        0: INSERT INTO a VALUES (1,10,0),(2,20,0)
        0: INSERT INTO b VALUES (10,30),(11,40)
        A: SELECT a.id FROM a JOIN b ON a.k=b.k AND JSON_EXTRACT('{bad', '$') IS NOT NULL FOR UPDATE -> 3141 Invalid JSON text in argument 1 to function json_extract: Invalid JSON text: "Missing a name for object member." at position 1 in value
        A: SELECT a.id FROM a IGNORE INDEX (PRIMARY,idx_k) JOIN b IGNORE INDEX (idx_k) ON a.k=b.k AND JSON_EXTRACT('{bad', '$') IS NOT NULL FOR UPDATE -> 3141 Invalid JSON text in argument 1 to function json_extract: Invalid JSON text: "Missing a name for object member." at position 1 in value
        A: UPDATE a JOIN b ON a.k=b.k AND JSON_EXTRACT('{bad', '$') IS NOT NULL SET a.v=1 WHERE a.id=1 -> 3141 Invalid JSON text in argument 1 to function json_extract: Invalid JSON text: "Missing a name for object member." at position 1 in value
        A: UPDATE a IGNORE INDEX (PRIMARY,idx_k) JOIN b IGNORE INDEX (idx_k) ON a.k=b.k AND JSON_EXTRACT('{bad', '$') IS NOT NULL SET a.v=1 WHERE a.id=1 -> 3141 Invalid JSON text in argument 1 to function json_extract: Invalid JSON text: "Missing a name for object member." at position 1 in value
        "#,
    );
}

#[test]
fn strict_cross_type_on_conversion_error_is_not_hidden_by_indexed_pruning() {
    check(
        "strict_cross_type_on_error",
        "
        0: CREATE TABLE a(id INT PRIMARY KEY, code INT NOT NULL, weight DECIMAL(4,0) NOT NULL, qty INT NOT NULL)
        0: CREATE TABLE b(id INT PRIMARY KEY, code VARCHAR(16) NOT NULL, active INT NOT NULL)
        0: CREATE TABLE c(id INT PRIMARY KEY, weight INT NOT NULL)
        0: INSERT INTO a VALUES (1,10,1,0)
        0: INSERT INTO b VALUES (1,'10',1),(2,'bad',1)
        0: INSERT INTO c VALUES (1,1)
        A: UPDATE a JOIN b ON a.code=b.code AND b.active=1 SET a.qty=1 WHERE b.id=1 -> 1292 Truncated incorrect DOUBLE value: 'bad'
        A: UPDATE a IGNORE INDEX (PRIMARY) JOIN b IGNORE INDEX (PRIMARY) ON a.code=b.code AND b.active=1 SET a.qty=1 WHERE b.id=1 -> 1292 Truncated incorrect DOUBLE value: 'bad'
        A: UPDATE a JOIN b USING (code) JOIN c ON a.weight=c.weight SET a.qty=1 WHERE b.id=1 -> 1292 Truncated incorrect DOUBLE value: 'bad'
        A: UPDATE a IGNORE INDEX (PRIMARY) JOIN b IGNORE INDEX (PRIMARY) USING (code) JOIN c ON a.weight=c.weight SET a.qty=1 WHERE b.id=1 -> 1292 Truncated incorrect DOUBLE value: 'bad'
        A: SELECT qty FROM a WHERE id=1 -> 0
        ",
    );
}
