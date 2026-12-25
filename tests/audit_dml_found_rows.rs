//! Audit regressions for `SQL_CALC_FOUND_ROWS`. The expectations are what MySQL 8.4 does.

mod dml_support;

/// Runs a script in which `<counts>` and `<found>` stand for the warnings about
/// `SQL_CALC_FOUND_ROWS` and `FOUND_ROWS()`.
fn check(tag: &str, script: &str) {
    let script = script
        .replace(
            "<counts>",
            "1287 SQL_CALC_FOUND_ROWS is deprecated and will be removed in a future release. \
             Consider using two separate queries instead.",
        )
        .replace(
            "<found>",
            "1287 FOUND_ROWS() is deprecated and will be removed in a future release. Consider \
             using COUNT(*) instead.",
        );
    dml_support::check_everywhere(tag, &script);
}

/// `FOUND_ROWS()` counts the rows of the whole union without its `LIMIT`.
#[test]
fn found_rows_of_a_union() {
    check(
        "found_rows_of_a_union",
        r#"
        0: CREATE TABLE q(id INT PRIMARY KEY)
        0: INSERT INTO q VALUES (1),(2),(3)
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q UNION SELECT 9 LIMIT 1 -> 1 | <counts>
        A: SELECT FOUND_ROWS() -> 4 | <found>
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q UNION SELECT 9 ORDER BY id DESC LIMIT 1 -> 9 | <counts>
        A: SHOW WARNINGS -> Warning,1287,SQL_CALC_FOUND_ROWS is deprecated and will be removed in a future release. Consider using two separate queries instead.
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q UNION SELECT 9 ORDER BY id DESC LIMIT 1 -> 9 | <counts>
        A: SELECT FOUND_ROWS() -> 4 | <found>
        A: SELECT id FROM q UNION SELECT 9 LIMIT 1 -> 1
        A: SELECT FOUND_ROWS() -> 1 | <found>
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q UNION ALL SELECT 1 LIMIT 2 -> 1; 2 | <counts>
        A: SELECT FOUND_ROWS() -> 4 | <found>
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q UNION ALL SELECT 1 LIMIT 0 -> | <counts>
        A: SELECT FOUND_ROWS() -> 4 | <found>
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q UNION ALL SELECT 1 LIMIT 2,1 -> 3 | <counts>
        A: SELECT FOUND_ROWS() -> 4 | <found>
        A: SELECT id FROM q UNION ALL SELECT 1 LIMIT 2,1 -> 3
        A: SELECT id FROM q UNION ALL SELECT SQL_CALC_FOUND_ROWS 1 LIMIT 1 -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: (SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 1) UNION ALL SELECT 1 LIMIT 1 -> 1 | <counts>
        A: SELECT FOUND_ROWS() -> 2 | <found>
        A: (SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 1) UNION ALL SELECT 1 -> 1; 1 | <counts>
        A: SELECT FOUND_ROWS() -> 2 | <found>
        A: (SELECT SQL_CALC_FOUND_ROWS id FROM q) UNION ALL (SELECT 1) LIMIT 1 -> 1 | <counts>
        A: SELECT FOUND_ROWS() -> 4 | <found>
        A: SELECT * FROM (SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 1) d -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: SELECT FOUND_ROWS() -> 1 | <found>
        A: SELECT * FROM (SELECT SQL_CALC_FOUND_ROWS id FROM q UNION SELECT 9 LIMIT 1) d -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: SELECT FOUND_ROWS() -> 1 | <found>
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q INTERSECT SELECT 1 LIMIT 0 -> | <counts>
        A: SELECT FOUND_ROWS() -> 1 | <found>
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q EXCEPT SELECT 1 LIMIT 1 -> 2 | <counts>
        A: SELECT FOUND_ROWS() -> 2 | <found>
        A: (SELECT SQL_CALC_FOUND_ROWS id FROM q) LIMIT 1 -> 1 | <counts>
        A: SELECT FOUND_ROWS() -> 3 | <found>
        A: (SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 2) LIMIT 1 -> 1 | <counts>
        A: WITH c AS (SELECT 5 UNION SELECT 6) SELECT SQL_CALC_FOUND_ROWS id FROM q UNION SELECT * FROM c LIMIT 1 -> 1 | <counts>
        A: SELECT FOUND_ROWS() -> 5 | <found>
        "#,
    );
}

/// Only the first `SELECT` of a statement may say it.
#[test]
fn misplaced_found_rows() {
    check(
        "misplaced_found_rows",
        r#"
        0: CREATE TABLE q(id INT PRIMARY KEY)
        0: INSERT INTO q VALUES (1),(2),(3)
        0: CREATE TABLE r(id INT)
        A: INSERT INTO r SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 1
        A: INSERT INTO r SELECT SQL_CALC_FOUND_ROWS id FROM q UNION SELECT 9 LIMIT 1
        A: CREATE TABLE s SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 1
        A: CREATE VIEW v AS SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 1
        A: SELECT * FROM v -> 1
        A: SELECT (SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 1) -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: SELECT 1 WHERE EXISTS (SELECT SQL_CALC_FOUND_ROWS id FROM q) -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: SELECT SQL_CALC_FOUND_ROWS id FROM q WHERE id IN (SELECT SQL_CALC_FOUND_ROWS id FROM q) -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: SELECT id FROM q UNION SELECT SQL_CALC_FOUND_ROWS 1 -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: WITH c AS (SELECT SQL_CALC_FOUND_ROWS 1) SELECT * FROM c -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: SELECT 1 UNION (SELECT SQL_CALC_FOUND_ROWS 1 UNION SELECT 2) -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: (SELECT SQL_CALC_FOUND_ROWS 1 UNION SELECT 2 LIMIT 1) UNION SELECT 3 LIMIT 1 -> 1 | <counts>
        A: UPDATE r SET id=(SELECT SQL_CALC_FOUND_ROWS id FROM q LIMIT 1) -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: SELECT SQL_CALC_FOUND_ROWS id INTO @a FROM q LIMIT 1 -> 1 | <counts>
        A: DO (SELECT SQL_CALC_FOUND_ROWS 1) -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        A: SET @x=(SELECT SQL_CALC_FOUND_ROWS 1) -> 1234 Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'
        "#,
    );
}
