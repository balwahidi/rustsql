//! Audit regressions for `AUTO_INCREMENT` values and `LAST_INSERT_ID()`. The expectations are what
//! MySQL 8.4 does.

mod dml_support;

use rustsql::SharedCatalog;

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

/// The values that a statement reserves and does not use stay unused: a block for the rows of
/// `VALUES`, blocks of 1, 2, 4 .. for a query, also after an error and a rollback.
#[test]
fn gaps_are_those_of_mysql() {
    dml_support::check(
        "gaps_are_those_of_mysql",
        r#"
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE, v INT DEFAULT 0, CHECK (v < 100)) -> 0
        -- A block for all rows of VALUES, also for those that bring a value along or are skipped.
        A: INSERT INTO t (id,u) VALUES (NULL,1),(50,2),(NULL,3),(0,4) -> 4 id=1
        A: INSERT INTO t (u) VALUES (5) -> 1 id=53
        A: INSERT IGNORE INTO t (u) VALUES (1),(1),(6) -> 1 | 1062 Duplicate entry '1' for key 't.u' | 1062 Duplicate entry '1' for key 't.u' id=54
        A: INSERT INTO t (u) VALUES (7) -> 1 id=57
        A: INSERT INTO t (u) VALUES (1),(8) ON DUPLICATE KEY UPDATE v=v+1 -> 3 id=58
        A: INSERT INTO t (u) VALUES (9) -> 1 id=60
        -- A query reserves 1, 2, 4 .. as it goes.
        A: INSERT INTO t (u) SELECT 11 UNION ALL SELECT 12 UNION ALL SELECT 13 UNION ALL SELECT 14 UNION ALL SELECT 15 -> 5 id=61
        A: INSERT INTO t (u) VALUES (16) -> 1 id=68
        A: SELECT id, u, v FROM t ORDER BY id -> 1,1,1; 50,2,0; 51,3,0; 52,4,0; 53,5,0; 54,6,0; 57,7,0; 58,8,0; 60,9,0; 61,11,0; 62,12,0; 63,13,0; 64,14,0; 65,15,0; 68,16,0
        -- A statement that fails keeps what it reserved and what the rows before the failure wrote.
        A: INSERT INTO t (u,v) VALUES (21,0),(22,200),(23,0) -> 3819 Check constraint 't_chk_1' is violated.
        A: INSERT INTO t (u) VALUES (24) -> 1 id=72
        A: INSERT INTO t (u) VALUES (25),(1),(26) -> 1062 Duplicate entry '1' for key 't.u'
        A: INSERT INTO t (u) VALUES (27) -> 1 id=76
        A: INSERT INTO t (id,u) VALUES (500,28),(NULL,1) -> 1062 Duplicate entry '1' for key 't.u'
        A: INSERT INTO t (u) VALUES (29) -> 1 id=503
        A: INSERT INTO t (id,u) VALUES (600,1) -> 1062 Duplicate entry '1' for key 't.u'
        A: INSERT INTO t (u) VALUES (30) -> 1 id=504
        A: INSERT IGNORE INTO t (id,u) VALUES (700,1) -> 0 | 1062 Duplicate entry '1' for key 't.u'
        A: INSERT INTO t (u) VALUES (31) -> 1 id=505
        A: INSERT INTO t (id,u) SELECT 800, 1 -> 1062 Duplicate entry '1' for key 't.u'
        A: INSERT INTO t (u) VALUES (32) -> 1 id=801
        A: BEGIN -> 0
        A: INSERT INTO t (u) VALUES (33),(34) -> 2 id=802
        A: ROLLBACK -> 0
        A: INSERT INTO t (u) VALUES (35) -> 1 id=804
        A: REPLACE INTO t (u) VALUES (35),(36),(35) -> 5 id=805
        A: INSERT INTO t (u) VALUES (37) -> 1 id=808
        A: SELECT id, u FROM t WHERE u > 20 ORDER BY id -> 72,24; 76,27; 503,29; 504,30; 505,31; 801,32; 806,36; 807,35; 808,37
        "#,
    );
}

/// The `CHECK OPTION` of a view sees a new row before it has its value.
#[test]
fn a_view_refuses_before_the_value_is_made() {
    dml_support::check(
        "a_view_refuses_before_the_value_is_made",
        r#"
        -- The check option of a view sees 0, before the row gets its value.
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE) -> 0
        0: CREATE VIEW zero AS SELECT * FROM t WHERE id = 0 WITH CHECK OPTION -> 0
        0: CREATE VIEW some AS SELECT * FROM t WHERE id > 0 OR u > 100 WITH CHECK OPTION -> 0
        A: INSERT INTO zero (u) VALUES (1),(2) -> 2 id=1
        A: INSERT INTO some (u) VALUES (3) -> 1369 CHECK OPTION failed 'app.some'
        A: INSERT INTO some (u) VALUES (101),(102),(103),(4),(105) -> 1369 CHECK OPTION failed 'app.some'
        A: INSERT INTO t (u) VALUES (5) -> 1 id=8
        A: INSERT INTO some (u) SELECT 106 UNION ALL SELECT 107 UNION ALL SELECT 108 UNION ALL SELECT 6 -> 1369 CHECK OPTION failed 'app.some'
        A: INSERT INTO t (u) VALUES (7) -> 1 id=12
        A: INSERT IGNORE INTO some (u) VALUES (109),(8),(110) -> 2 | 1369 CHECK OPTION failed 'app.some' id=13
        A: INSERT INTO t (u) VALUES (9) -> 1 id=16
        A: SELECT id, u FROM t ORDER BY id -> 1,1; 2,2; 8,5; 12,7; 13,109; 14,110; 16,9
        "#,
    );
}

/// The counter jumps to the largest value early, and `BIGINT UNSIGNED` stops one value before it.
#[test]
fn the_counter_near_the_largest_value() {
    dml_support::check(
        "the_counter_near_the_largest_value",
        r#"
        -- Near the largest value the counter jumps to it, and no statement gets the same value twice.
        0: CREATE TABLE a (id TINYINT PRIMARY KEY AUTO_INCREMENT, u INT) -> 0
        0: ALTER TABLE a AUTO_INCREMENT = 121 -> 0
        A: INSERT INTO a (u) VALUES (1),(2),(3),(4),(5) -> 5 id=121
        A: INSERT INTO a (u) VALUES (6) -> 1 id=127
        A: INSERT INTO a (u) VALUES (7) -> 1062 Duplicate entry '127' for key 'a.PRIMARY'
        A: DELETE FROM a WHERE id = 127 -> 1
        A: INSERT INTO a (u) VALUES (8),(9) -> 1467 Failed to read auto-increment value from storage engine
        A: INSERT INTO a (u) VALUES (10) -> 1 id=127
        A: SELECT id, u FROM a ORDER BY id -> 121,1; 122,2; 123,3; 124,4; 125,5; 127,10
        -- MySQL never makes the largest BIGINT UNSIGNED.
        0: CREATE TABLE b (id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT, u INT) -> 0
        A: INSERT INTO b VALUES (18446744073709551613, 1) -> 1 id=18446744073709551613
        A: INSERT INTO b (u) VALUES (2) -> 1 id=18446744073709551614
        A: INSERT INTO b (u) VALUES (3) -> 1467 Failed to read auto-increment value from storage engine
        A: INSERT IGNORE INTO b (u) VALUES (3) -> 1467 Failed to read auto-increment value from storage engine
        A: SELECT id, u FROM b ORDER BY id -> 18446744073709551613,1; 18446744073709551614,2
        0: CREATE TABLE c (id BIGINT UNSIGNED PRIMARY KEY AUTO_INCREMENT, u INT) -> 0
        A: ALTER TABLE c AUTO_INCREMENT = 18446744073709551615 -> 0
        A: INSERT INTO c (u) VALUES (1) -> 1467 Failed to read auto-increment value from storage engine
        0: CREATE TABLE d (id SMALLINT PRIMARY KEY AUTO_INCREMENT, u INT) -> 0
        A: ALTER TABLE d AUTO_INCREMENT = 40000 -> 0
        A: INSERT INTO d (u) VALUES (1) -> 1467 Failed to read auto-increment value from storage engine
        A: INSERT INTO d VALUES (5, 2) -> 1 id=5
        A: INSERT INTO d (u) VALUES (3) -> 1467 Failed to read auto-increment value from storage engine
        A: SELECT id, u FROM d ORDER BY id -> 5,2
        "#,
    );
}

/// An upsert gets error 1869 if it assigns a value that the statement has reserved.
#[test]
fn upserts_keep_off_reserved_values() {
    dml_support::check(
        "upserts_keep_off_reserved_values",
        r#"
        -- An upsert must not assign the AUTO_INCREMENT column a value that the statement has reserved.
        0: CREATE TABLE a (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE, v INT DEFAULT 0) -> 0
        A: INSERT INTO a (u) VALUES (1),(1) ON DUPLICATE KEY UPDATE v = 2 -> 3 id=1
        A: INSERT INTO a (u) VALUES (2),(2) ON DUPLICATE KEY UPDATE id = id -> 1869 Auto-increment value in UPDATE conflicts with internally generated values
        A: INSERT IGNORE INTO a (u) VALUES (2),(2) ON DUPLICATE KEY UPDATE id = id -> 1869 Auto-increment value in UPDATE conflicts with internally generated values
        A: SELECT id, u, v FROM a ORDER BY id -> 1,1,2
        0: CREATE TABLE b (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE, v INT DEFAULT 0) -> 0
        A: INSERT INTO b (u) VALUES (1),(2) -> 2 id=1
        A: INSERT INTO b (id,u) VALUES (NULL,10),(100,1),(NULL,11) ON DUPLICATE KEY UPDATE id = 4 -> 4 id=3
        A: SELECT id, u FROM b ORDER BY id -> 2,2; 3,10; 4,1
        A: INSERT INTO b (u) VALUES (20),(10) ON DUPLICATE KEY UPDATE id = id -> 2 id=6
        A: INSERT INTO b (u) VALUES (30),(10) ON DUPLICATE KEY UPDATE id = 500 -> 3 id=8
        A: INSERT INTO b (u) VALUES (40) -> 1 id=501
        A: SELECT id, u FROM b ORDER BY id -> 2,2; 4,1; 6,20; 8,30; 500,10; 501,40
        "#,
    );
}

/// `LAST_INSERT_ID()` and the insert id of the OK packet, also after statements that fail.
#[test]
fn the_last_id_is_that_of_mysql() {
    dml_support::check(
        "the_last_id_is_that_of_mysql",
        r#"
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE, v INT) -> 0
        0: CREATE TABLE logged (id INT PRIMARY KEY AUTO_INCREMENT, n INT) -> 0
        0: CREATE TABLE l (n INT) -> 0
        0: CREATE TRIGGER logged_bi BEFORE INSERT ON logged FOR EACH ROW INSERT INTO l VALUES (NEW.n) -> 0
        A: INSERT INTO t (u) VALUES (1) -> 1 id=1
        A: INSERT INTO t (u) VALUES (1) -> 1062 Duplicate entry '1' for key 't.u'
        A: SELECT LAST_INSERT_ID() -> 1
        A: INSERT INTO t (u) VALUES (2),(1) -> 1062 Duplicate entry '1' for key 't.u'
        A: SELECT LAST_INSERT_ID() -> 3
        A: INSERT INTO t (id,u) VALUES (10,3),(NULL,1) -> 1062 Duplicate entry '1' for key 't.u'
        A: SELECT LAST_INSERT_ID() -> 3
        -- Without a new value the OK packet names the value of the last row that was handed over.
        A: INSERT INTO t (id,u) VALUES (20,4),(21,5) -> 2 id=21
        A: INSERT INTO t (id,u) VALUES (-3,6) -> 1 id=18446744073709551613
        A: INSERT IGNORE INTO t (id,u) VALUES (30,7),(31,1) -> 1 | 1062 Duplicate entry '1' for key 't.u' id=31
        A: INSERT IGNORE INTO t (id,u) VALUES (31,1) -> 0 | 1062 Duplicate entry '1' for key 't.u' id=0
        A: INSERT IGNORE INTO t (u) VALUES (1) -> 0 | 1062 Duplicate entry '1' for key 't.u' id=0
        A: REPLACE INTO t (id,u) VALUES (40,7) -> 2 id=40
        A: REPLACE INTO t (u) VALUES (7) -> 2 id=41
        A: INSERT INTO t (id,u) VALUES (50,8) ON DUPLICATE KEY UPDATE v=1 -> 1 id=50
        A: INSERT INTO t (id,u) VALUES (50,8) ON DUPLICATE KEY UPDATE v=1 -> 2 id=50
        A: INSERT INTO t (id,u) VALUES (50,8) ON DUPLICATE KEY UPDATE v=2 -> 2 id=50
        A: INSERT INTO t (id,u) SELECT 60, 9 -> 1 id=60
        A: INSERT INTO t (id,u) SELECT 60, 9 ON DUPLICATE KEY UPDATE v=3 -> 2 id=0
        -- LAST_INSERT_ID(x), which a new value wins over.
        A: INSERT INTO t (id,u,v) VALUES (70,10,LAST_INSERT_ID(123)) -> 1 id=123
        A: SELECT LAST_INSERT_ID() -> 123
        A: INSERT INTO t (u,v) VALUES (11,LAST_INSERT_ID(124)) -> 1 id=71
        A: INSERT INTO logged (n) SELECT LAST_INSERT_ID(125) -> 1 id=1
        A: SELECT LAST_INSERT_ID() -> 1
        A: INSERT INTO logged (id,n) SELECT 90, LAST_INSERT_ID(126) -> 1 id=0
        A: SELECT LAST_INSERT_ID() -> 126
        A: INSERT INTO logged (id,n) VALUES (91, LAST_INSERT_ID(127)) -> 1 id=91
        A: INSERT INTO logged (id,n) SELECT 92, 1 -> 1 id=0
        A: INSERT INTO logged (id,n) VALUES (93, 1) -> 1 id=93
        A: UPDATE t SET v = LAST_INSERT_ID(128) WHERE u = 11 -> 1 id=128
        A: UPDATE t SET v = 0 WHERE u = 11 -> 1 id=0
        A: DELETE FROM t WHERE u = LAST_INSERT_ID(11) -> 1 id=0
        A: SELECT LAST_INSERT_ID() -> 11
        "#,
    );
}

/// The same values with triggers, which insert rows of their own.
#[test]
fn ids_beside_triggers() {
    dml_support::check(
        "ids_beside_triggers",
        r#"
        0: CREATE TABLE t (id INT PRIMARY KEY AUTO_INCREMENT, u INT UNIQUE, v INT) -> 0
        0: CREATE TABLE log (id INT PRIMARY KEY AUTO_INCREMENT, n INT) -> 0
        0: CREATE TRIGGER t_ai AFTER INSERT ON t FOR EACH ROW INSERT INTO log (n) VALUES (NEW.id) -> 0
        0: CREATE TRIGGER t_bi BEFORE INSERT ON t FOR EACH ROW SET @seen = CONCAT(@seen, ' ', NEW.id), NEW.v = IF(NEW.u = 99, 1 DIV 0, NEW.v) -> 0
        0: SET @seen = '' -> 0
        A: SET @seen = '' -> 0
        A: INSERT INTO t (u) VALUES (1),(2),(3) -> 3 id=1
        A: SELECT LAST_INSERT_ID() -> 1
        A: INSERT INTO t (u) VALUES (4),(1) -> 1062 Duplicate entry '1' for key 't.u'
        A: SELECT LAST_INSERT_ID() -> 4
        A: INSERT INTO t (u) VALUES (99) -> 1 id=6
        A: SELECT LAST_INSERT_ID() -> 6
        A: INSERT INTO t (u) VALUES (5),(99) -> 1062 Duplicate entry '99' for key 't.u'
        A: SELECT LAST_INSERT_ID() -> 7
        A: INSERT INTO t (id,u) VALUES (NULL,6),(30,7),(NULL,8) -> 3 id=9
        A: REPLACE INTO t (u) VALUES (6),(9) -> 3 id=33
        A: INSERT INTO t (u) VALUES (10) -> 1 id=35
        A: REPLACE INTO t (id,u) VALUES (50,10) -> 2 id=50
        A: REPLACE INTO t (id,u) VALUES (40,10),(NULL,11) -> 3 id=51
        A: INSERT INTO t (u) VALUES (12) -> 1 id=53
        A: REPLACE INTO t (u) SELECT 12 UNION ALL SELECT 13 -> 3 id=54
        A: INSERT IGNORE INTO t (u) VALUES (1),(14),(1),(15) -> 2 | 1062 Duplicate entry '1' for key 't.u' | 1062 Duplicate entry '1' for key 't.u' id=57
        A: INSERT INTO t (u) VALUES (1),(16) ON DUPLICATE KEY UPDATE v = 5 -> 3 id=61
        A: INSERT INTO t (u) VALUES (17) -> 1 id=63
        A: SELECT id, u FROM t ORDER BY id -> 1,1; 2,2; 3,3; 6,99; 30,7; 31,8; 33,6; 34,9; 40,10; 51,11; 54,12; 55,13; 57,14; 58,15; 61,16; 63,17
        A: SELECT id, n FROM log ORDER BY id -> 1,1; 2,2; 3,3; 5,6; 7,9; 8,30; 9,31; 10,33; 11,34; 12,35; 13,50; 14,40; 15,51; 16,53; 17,54; 18,55; 19,57; 20,58; 21,61; 22,63
        A: SELECT @seen ->  0 0 0 0 0 0 0 0 0 30 0 0 0 0 50 40 0 0 0 0 0 0 0 0 0 0 0
        "#,
    );
}

/// The rows of one `VALUES` get consecutive values also while other sessions insert into the same
/// table: clients count them from `LAST_INSERT_ID()`.
#[test]
fn one_statement_gets_consecutive_values() {
    let tmp = dml_support::TempDir::new("consecutive");
    for sc in [SharedCatalog::open(&tmp.0).unwrap(), SharedCatalog::new()] {
        let mut setup = dml_support::session(&sc);
        for sql in [
            "CREATE TABLE plain (id INT PRIMARY KEY AUTO_INCREMENT, w INT, n INT)",
            "CREATE TABLE logged (id INT PRIMARY KEY AUTO_INCREMENT, w INT, n INT)",
            "CREATE TABLE log (id INT PRIMARY KEY AUTO_INCREMENT, n INT)",
            "CREATE TRIGGER logged_ai AFTER INSERT ON logged FOR EACH ROW INSERT INTO log (n) VALUES (NEW.id)",
            "CREATE TABLE ups (id INT PRIMARY KEY AUTO_INCREMENT, w INT, n INT, UNIQUE (w, n))",
        ] {
            setup.execute_one(sql).unwrap();
        }
        let threads: Vec<_> = (1..=4)
            .map(|w| {
                let sc = sc.clone();
                std::thread::spawn(move || {
                    let mut session = dml_support::session(&sc);
                    for n in 0..40 {
                        // The row with a value of its own takes none of the statement's.
                        let values = format!(
                            "(NULL,{w},{n}),(-{w}{n:03},{w},{}),(0,{w},{}),(NULL,{w},{})",
                            n + 1000,
                            n + 2000,
                            n + 3000
                        );
                        for table in ["plain", "logged", "ups"] {
                            let upsert = if table == "ups" {
                                " ON DUPLICATE KEY UPDATE n = n"
                            } else {
                                ""
                            };
                            let sql =
                                format!("INSERT INTO {table} (id,w,n) VALUES {values}{upsert}");
                            session.execute_one(&sql).unwrap();
                            let first = session.last_insert_id();
                            let sql = format!(
                                "SELECT GROUP_CONCAT(id ORDER BY n) FROM {table} \
                                 WHERE w = {w} AND id > 0 AND n % 1000 = {n}"
                            );
                            let result = session.execute_one(&sql);
                            let ids = dml_support::shown(&session, result);
                            let expected = format!("{first},{},{}", first + 1, first + 2);
                            assert_eq!(ids, expected, "{table}");
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
    }
}

/// The insert id of an upsert whose update is refused.
#[test]
fn a_refused_update_of_an_upsert() {
    dml_support::check(
        "a_refused_update_of_an_upsert",
        r#"
        -- The OK packet names the value of the row as the update leaves it, also if it is refused, and no
        -- value if nothing was inserted or changed.
        0: CREATE TABLE p (id INT PRIMARY KEY) -> 0
        0: CREATE TABLE plain (id INT PRIMARY KEY AUTO_INCREMENT, pid INT, v INT, FOREIGN KEY (pid) REFERENCES p (id)) -> 0
        0: CREATE TABLE trg (id INT PRIMARY KEY AUTO_INCREMENT, pid INT, v INT, FOREIGN KEY (pid) REFERENCES p (id)) -> 0
        0: CREATE TRIGGER trg_bu BEFORE UPDATE ON trg FOR EACH ROW SET @x = NEW.id -> 0
        A: INSERT INTO plain (id, v) VALUES (3, 1) -> 1 id=3
        A: INSERT IGNORE INTO plain (id, v) VALUES (3, 2) ON DUPLICATE KEY UPDATE pid = 1 -> 1 | 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`plain`, CONSTRAINT `plain_ibfk_1` FOREIGN KEY (`pid`) REFERENCES `p` (`id`)) id=0
        A: INSERT IGNORE INTO plain (id, v) VALUES (3, 2), (14, 3), (14, 4) ON DUPLICATE KEY UPDATE id = 11 -> 4 | 1062 Duplicate entry '11' for key 'plain.PRIMARY' id=11
        A: INSERT INTO trg (id, v) VALUES (3, 1) -> 1 id=3
        A: INSERT IGNORE INTO trg (id, v) VALUES (3, 2) ON DUPLICATE KEY UPDATE pid = 1 -> 1 | 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`trg`, CONSTRAINT `trg_ibfk_1` FOREIGN KEY (`pid`) REFERENCES `p` (`id`)) id=0
        A: INSERT IGNORE INTO trg (id, v) VALUES (3, 2), (14, 3), (14, 4) ON DUPLICATE KEY UPDATE id = 11 -> 4 | 1062 Duplicate entry '11' for key 'trg.PRIMARY' id=11
        A: INSERT IGNORE INTO trg (id, v) VALUES (11, 9), (20, 5) ON DUPLICATE KEY UPDATE pid = 1, id = LAST_INSERT_ID(id) -> 2 | 1452 Cannot add or update a child row: a foreign key constraint fails (`app`.`trg`, CONSTRAINT `trg_ibfk_1` FOREIGN KEY (`pid`) REFERENCES `p` (`id`)) id=20
        "#,
    );
}
