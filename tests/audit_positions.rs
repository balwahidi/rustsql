//! Queries that used to return wrong rows without an error. Every expected value here was read
//! from MySQL 8.4.9:
//! 1. positional `ORDER BY` / `GROUP BY`
//! 2. name resolution between table columns and select aliases
//! 3. `SELECT *` column order for right joins with common columns
//! 4. `CASE` / `IF` / `IFNULL` / `COALESCE` mixing strings with numbers and dates
//! 5. `MIN` / `MAX` of `ENUM` and `SET`
//! 6. collation of window functions, scalar subqueries and string functions
//! 7. coercibility between `_bin` and `_ci` collations

use rustsql::{QueryOutput, Session, Value};

/// The collation id clients read as "this is binary data, not text".
const BINARY_CHARSET: u16 = 63;

fn session(setup: &[&str]) -> Session {
    let mut s = Session::new();
    for sql in setup {
        s.execute_one(sql)
            .unwrap_or_else(|e| panic!("setup `{sql}`: {e:?}"));
    }
    s
}

fn text_rows(rows: &[Vec<Value>]) -> Vec<String> {
    rows.iter()
        .map(|row| {
            row.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect()
}

fn output(s: &mut Session, sql: &str) -> (Vec<String>, Vec<u16>, Vec<String>) {
    match s
        .execute_one(sql)
        .unwrap_or_else(|e| panic!("`{sql}`: {} {}", e.errno, e.message))
    {
        QueryOutput::Rows { columns, rows } => (
            columns.iter().map(|c| c.name.clone()).collect(),
            columns.iter().map(|c| c.collation_id).collect(),
            text_rows(&rows),
        ),
        other => panic!("expected rows for `{sql}`, got {other:?}"),
    }
}

#[track_caller]
fn check(s: &mut Session, sql: &str, expected: &[&str]) {
    assert_eq!(output(s, sql).2, expected, "rows of `{sql}`");
}

#[track_caller]
fn check_cols(s: &mut Session, sql: &str, names: &[&str], expected: &[&str]) {
    let (cols, _, rows) = output(s, sql);
    assert_eq!(cols, names, "columns of `{sql}`");
    assert_eq!(rows, expected, "rows of `{sql}`");
}

#[track_caller]
fn check_err(s: &mut Session, sql: &str, errno: u16, message: &str) {
    match s.execute_one(sql) {
        Ok(out) => panic!("expected errno {errno} for `{sql}`, got {out:?}"),
        Err(e) => {
            assert_eq!(e.errno, errno, "errno of `{sql}`: {}", e.message);
            assert!(
                e.message.contains(message),
                "message of `{sql}`: {}",
                e.message
            );
        }
    }
}

const POSITION_SETUP: &[&str] = &[
    "create table t (id int primary key, a int, b int, c varchar(10), key ka (a))",
    "insert into t values (1,3,10,'x'),(2,1,30,'y'),(3,2,20,'z'),(4,1,5,'x')",
];

#[test]
fn order_by_position_refers_to_select_item() {
    let mut s = session(POSITION_SETUP);
    check(
        &mut s,
        "select b, a from t order by 2 desc, 1",
        &["10,3", "20,2", "5,1", "30,1"],
    );
    check(
        &mut s,
        "select * from t order by 3 desc limit 2",
        &["2,1,30,y", "3,2,20,z"],
    );
    check(
        &mut s,
        "select t.*, a from t order by 2, 1 limit 3",
        &["2,1,30,y,1", "4,1,5,x,1", "3,2,20,z,2"],
    );
    // Secondary-index order with LIMIT must pick the rows of the selected column.
    check(&mut s, "select a from t order by 1 limit 2", &["1", "1"]);
    check(
        &mut s,
        "select a, b from t order by +2 limit 2",
        &["1,5", "3,10"],
    );
    check(
        &mut s,
        "select a, b from t order by (2) limit 2",
        &["1,5", "3,10"],
    );
    // Anything that is not a bare unsigned integer is a constant.
    check(
        &mut s,
        "select id, b from t order by 1+1 limit 2",
        &["1,10", "2,30"],
    );
    check(
        &mut s,
        "select id, b from t order by '1' limit 2",
        &["1,10", "2,30"],
    );
    check(
        &mut s,
        "select distinct a, c from t order by 2 desc, 1",
        &["2,z", "1,y", "1,x", "3,x"],
    );
    check_err(
        &mut s,
        "select id from t order by 2",
        1054,
        "Unknown column '2' in 'order clause'",
    );
    check_err(
        &mut s,
        "select id from t order by 0",
        1054,
        "Unknown column '0' in 'order clause'",
    );
    check_err(
        &mut s,
        "select 1 order by 2",
        1054,
        "Unknown column '2' in 'order clause'",
    );
    for sql in [
        "select id from t order by 9 limit 1",
        "select id from t where id = 1 order by 9",
        "select id from t order by 9 for update",
        "select * from (select id, a from t order by 3) x",
        "select exists(select id, a from t order by 3)",
    ] {
        check_err(&mut s, sql, 1054, "in 'order clause'");
    }
    match s.execute_with_params(
        "select id, b from t order by ? limit 2",
        &[Value::BigInt(2)],
    ) {
        Ok(QueryOutput::Rows { rows, .. }) => assert_eq!(text_rows(&rows), ["1,10", "2,30"]),
        other => panic!("a parameter is never a position: {other:?}"),
    }
}

#[test]
fn group_by_position_refers_to_select_item() {
    let mut s = session(POSITION_SETUP);
    check(
        &mut s,
        "select a, count(*) from t group by 1 order by 1",
        &["1,2", "2,1", "3,1"],
    );
    check(
        &mut s,
        "select c, sum(b) from t group by 1 order by 2 desc",
        &["y,30", "z,20", "x,15"],
    );
    check_err(
        &mut s,
        "select id from t group by 2",
        1054,
        "Unknown column '2' in 'group statement'",
    );
    check_err(
        &mut s,
        "select count(*) from t group by 1",
        1056,
        "Can't group on 'count(*)'",
    );
    check_err(
        &mut s,
        "select a, count(*)+1 from t group by 2",
        1056,
        "Can't group on 'count(*)+1'",
    );
}

#[test]
fn positions_in_subqueries_views_sets_and_group_concat() {
    let mut s = session(POSITION_SETUP);
    check(
        &mut s,
        "select x.a from (select a, b from t order by 2 desc limit 3) x order by 1",
        &["1", "2", "3"],
    );
    check(
        &mut s,
        "select id, (select b from t u order by 1 desc limit 1) as m from t order by 2, 1 limit 1",
        &["1,30"],
    );
    check(
        &mut s,
        "with q as (select a, b from t order by 2 desc) select * from q order by 2 limit 2",
        &["1,5", "3,10"],
    );
    check(
        &mut s,
        "select a from t union select b from t order by 1 desc limit 3",
        &["30", "20", "10"],
    );
    check(
        &mut s,
        "(select a from t) union all (select id from t) order by +1 limit 4",
        &["1", "1", "1", "2"],
    );
    check(
        &mut s,
        "select group_concat(id, b order by 2) from t",
        &["45,110,320,230"],
    );
    check(
        &mut s,
        "select group_concat(a, ':', b order by 1, 3 desc) from t",
        &["1:30,1:5,2:20,3:10"],
    );
    check(
        &mut s,
        "select group_concat(b order by 1 desc separator '|') from t",
        &["30|20|10|5"],
    );
    check_err(
        &mut s,
        "select group_concat(b order by 2) from t",
        1054,
        "Unknown column '2' in 'order clause'",
    );

    s.execute_one("create view v as select a, b from t order by 2 desc")
        .unwrap();
    check(&mut s, "select * from v", &["1,30", "2,20", "3,10", "1,5"]);
    s.execute_one("create view v2 as select c, count(*) as n from t group by 1")
        .unwrap();
    check(
        &mut s,
        "select * from v2 order by 1",
        &["x,2", "y,1", "z,1"],
    );
    check_err(
        &mut s,
        "create view v3 as select * from t order by 9",
        1054,
        "Unknown column '9' in 'order clause'",
    );
    check_err(
        &mut s,
        "create view v4 as select count(*) from t group by 1",
        1056,
        "Can't group on 'count(*)'",
    );
}

#[test]
fn positions_are_rejected_in_windows_and_dml() {
    let mut s = session(POSITION_SETUP);
    for sql in [
        "select row_number() over (order by 1) from t",
        "select sum(a) over (partition by 1) from t",
    ] {
        check_err(&mut s, sql, 3592, "legacy position indication");
    }
    check(
        &mut s,
        "select id, row_number() over (order by 1+1, id) as r from t order by 1 limit 2",
        &["1,1", "2,2"],
    );
    for sql in [
        "delete from t order by 1 limit 1",
        "update t set b = b order by 1",
    ] {
        check_err(&mut s, sql, 1054, "Unknown column '1' in 'order clause'");
    }
    check(&mut s, "select count(*) from t", &["4"]);
}

#[test]
fn group_by_prefers_table_columns_and_order_by_prefers_aliases() {
    let mut s = session(POSITION_SETUP);
    // GROUP BY: a column of the FROM tables wins over an alias.
    check(
        &mut s,
        "select a as id, count(*) from t group by id order by 1, 2",
        &["1,1", "1,1", "2,1", "3,1"],
    );
    check(
        &mut s,
        "select b as a, count(*) from t group by a order by 1",
        &["10,1", "20,1", "30,2"],
    );
    check(
        &mut s,
        "select a as x, count(*) from t group by x order by x",
        &["1,2", "2,1", "3,1"],
    );
    // ORDER BY: a bare name is a select alias first, a name inside an expression a column first.
    check(
        &mut s,
        "select -a as a from t order by a limit 2",
        &["-3", "-2"],
    );
    check(
        &mut s,
        "select id, -a as a from t order by a, id limit 2",
        &["1,-3", "3,-2"],
    );
    check(
        &mut s,
        "select -a as a from t order by a+0 limit 2",
        &["-1", "-1"],
    );
    check(
        &mut s,
        "select a+0 as b from t order by b limit 2",
        &["1", "1"],
    );
    check(
        &mut s,
        "select id as k, -id as k from t order by k limit 2",
        &["4,-4", "3,-3"],
    );
    check_err(
        &mut s,
        "select a, b as a from t order by a",
        1052,
        "Column 'a' in order clause is ambiguous",
    );
    check_err(
        &mut s,
        "select a, b as a from t group by a",
        1052,
        "Column 'a' in group statement is ambiguous",
    );
    check_err(
        &mut s,
        "select c as k, id as k from t order by k",
        1052,
        "Column 'k' in order clause is ambiguous",
    );

    s.execute_one("create table u (id int primary key, a int)")
        .unwrap();
    s.execute_one("insert into u values (1,7),(2,8)").unwrap();
    check(
        &mut s,
        "select t.a from t join u on t.id=u.id order by a",
        &["1", "3"],
    );
    check_err(
        &mut s,
        "select t.a as x from t join u on t.id=u.id order by a",
        1052,
        "Column 'a' in order clause is ambiguous",
    );
    check_err(
        &mut s,
        "select t.a as x from t join u on t.id=u.id group by a",
        1052,
        "Column 'a' in group statement is ambiguous",
    );
}

#[test]
fn having_sees_group_columns_and_select_items_only() {
    let mut s = session(POSITION_SETUP);
    check_err(
        &mut s,
        "select id from t having a > 2",
        1054,
        "Unknown column 'a' in 'having clause'",
    );
    check_err(
        &mut s,
        "select count(*) from t having a > 2",
        1054,
        "Unknown column 'a' in 'having clause'",
    );
    check(
        &mut s,
        "select a as x, count(*) from t group by x having x > 1 order by 1",
        &["2,1", "3,1"],
    );
    check(
        &mut s,
        "select id, id*10 as a from t having a > 15 order by 1",
        &["2,20", "3,30", "4,40"],
    );
    // The grouped column wins over the alias of the same name.
    check(
        &mut s,
        "select -id as id from t group by id having id < 0",
        &[],
    );
    check(
        &mut s,
        "select c, sum(b) as s from t group by c having s > 10 order by 1",
        &["x,15", "y,30", "z,20"],
    );
    check(&mut s, "select * from t having a > 2", &["1,3,10,x"]);
}

#[test]
fn right_joins_with_common_columns_list_the_right_table_first() {
    let mut s = session(&[
        "create table l (a int, id int, lx int)",
        "create table r (id int, ry int, a int)",
        "insert into l values (1,1,100),(2,2,200)",
        "insert into r values (1,11,1),(3,33,3)",
    ]);
    for sql in [
        "select * from l natural right join r order by 1",
        "select * from l right join r using (id, a) order by 1",
    ] {
        check_cols(
            &mut s,
            sql,
            &["id", "a", "ry", "lx"],
            &["1,1,11,100", "3,3,33,NULL"],
        );
    }
    check_cols(
        &mut s,
        "select * from l natural left join r order by 1",
        &["a", "id", "lx", "ry"],
        &["1,1,100,11", "2,2,200,NULL"],
    );
    check_cols(
        &mut s,
        "select * from l right join r on l.id=r.id order by 4",
        &["a", "id", "lx", "id", "ry", "a"],
        &["1,1,100,1,11,1", "NULL,NULL,NULL,3,33,3"],
    );
}

#[test]
fn case_and_if_convert_the_chosen_value_to_the_result_type() {
    let mut s = session(&[
        "create table s (id int primary key, i int, v varchar(10), d date, n decimal(6,2))",
        "insert into s values (1,10,'9','2024-01-02',1.50),(2,9,'10','2023-05-05',12.00),(3,100,'abc',null,null)",
    ]);
    check(
        &mut s,
        "select id from s where if(id<3, i, v) between '1' and '9' order by id",
        &["1", "2"],
    );
    check(
        &mut s,
        "select id from s where case when id<3 then i else v end < '2' order by id",
        &["1"],
    );
    check(
        &mut s,
        "select max(if(id=3, v, i)) from s where id < 3",
        &["9"],
    );
    check(
        &mut s,
        "select min(coalesce(if(id=1,null,i), v)) from s",
        &["100"],
    );
    check(
        &mut s,
        "select case when id=1 then i else v end as k from s order by k",
        &["10", "10", "abc"],
    );
    check(
        &mut s,
        "select ifnull(d, 'none') as k from s order by k",
        &["2023-05-05", "2024-01-02", "none"],
    );
    check(
        &mut s,
        "select coalesce(n, v) as k, count(*) from s group by k order by k",
        &["1.50,1", "12.00,1", "abc,1"],
    );
    check(
        &mut s,
        "select id from s where if(id=1, i, 'a') = '10' order by id",
        &["1"],
    );
    check(
        &mut s,
        "select if(id=1, i, '5')+1 from s order by id",
        &["11", "6", "6"],
    );
    check(&mut s, "select sum(if(id<3, i, '0')) from s", &["19"]);
    // NULLIF keeps the type of its first argument.
    check(
        &mut s,
        "select id from s where nullif(i, '10') < '2' order by id",
        &[],
    );
    check(
        &mut s,
        "select max(case when id<3 then d else 'a' end) from s",
        &["a"],
    );
}

#[test]
fn min_and_max_compare_enum_and_set_as_text() {
    let mut s = session(&[
        "create table e (id int primary key, g int, en enum('z','a','M'), st set('q','b','C'))",
        "insert into e values (1,1,'z','q'),(2,1,'a','b'),(3,1,'M','C'),(4,2,'a','q,b'),(5,2,'z','b,C')",
    ]);
    check(
        &mut s,
        "select min(en), max(en), min(st), max(st) from e",
        &["M,z,C,q,b"],
    );
    check(
        &mut s,
        "select g, min(en), max(en), min(st), max(st) from e group by g order by g",
        &["1,M,z,C,q", "2,a,z,b,C,q,b"],
    );
    check(
        &mut s,
        "select id, min(en) over (), max(en) over (order by id), max(st) over (partition by g) from e order by id",
        &["1,M,z,q", "2,M,z,q", "3,M,z,q", "4,M,z,q,b", "5,M,z,q,b"],
    );
    check(
        &mut s,
        "select id, min(en) over (order by id rows between 1 preceding and current row) from e order by id",
        &["1,z", "2,a", "3,M", "4,M", "5,a"],
    );
    check(
        &mut s,
        "select min(en)<'b', en+0 from e group by en order by en",
        &["0,1", "1,2", "1,3"],
    );
    // ORDER BY the column, or a MIN/MAX of it, still follows the declaration order.
    check(
        &mut s,
        "select g, min(en) as m from e group by g order by m",
        &["2,a", "1,M"],
    );
    check(
        &mut s,
        "select en from e order by en",
        &["z", "z", "a", "a", "M"],
    );
    check(
        &mut s,
        "select max(distinct en), min(if(g=1,en,null)) from e",
        &["z,M"],
    );
}

const COLLATION_SETUP: &[&str] = &[
    "create table w (id int primary key, ci varchar(10) collate utf8mb4_0900_ai_ci, \
     bn varchar(10) collate utf8mb4_bin, gc varchar(10) collate utf8mb4_general_ci, i int, d date, j json)",
    "insert into w values (1,'a','a','a',1,'2024-01-01','{\"k\":\"a\"}'),\
     (2,'A','A','A',2,'2024-01-02','{\"k\":\"A\"}'),(3,'b','b','b',3,null,null)",
];

#[test]
fn window_and_subquery_results_keep_their_collation() {
    let mut s = session(COLLATION_SETUP);
    check(
        &mut s,
        "select id from (select id, lag(ci) over (order by id) as p from w) x where p = 'A' order by id",
        &["2", "3"],
    );
    check(
        &mut s,
        "select p, count(*) from (select first_value(ci) over (partition by id) as p from w) x group by p order by 2",
        &["b,1", "a,2"],
    );
    check(
        &mut s,
        "select count(distinct p) from (select max(ci) over (partition by id) as p from w) x",
        &["2"],
    );
    check(
        &mut s,
        "select count(distinct (select ci from w u where u.id = w.id)) from w",
        &["2"],
    );
    check(
        &mut s,
        "select id from w where (select ci from w u where u.id=1) = 'A' order by id",
        &["1", "2", "3"],
    );
    check(
        &mut s,
        "select x.id, y.id from (select id, lead(ci,0) over (order by id) p from w) x join w y on x.p = y.ci order by 1,2",
        &["1,1", "1,2", "2,1", "2,2", "3,3"],
    );
}

#[test]
fn text_results_are_not_sent_as_binary() {
    let mut s = session(COLLATION_SETUP);
    for expr in [
        "lag(ci) over (order by id)",
        "first_value(bn) over ()",
        "(select ci from w limit 1)",
        "(select 'x')",
        "concat(i, i)",
        "concat(d, i)",
        "lower(i)",
        "substring(d, 1)",
        "trim(i)",
        "replace(i, '1', 'a')",
        "lpad(i, 3, '0')",
        "j->>'$.k'",
        "json_unquote(j->'$.k')",
        "json_type(j)",
        "date_add('2024-01-01', interval 1 day)",
        "cast(i as char)",
        "substring_index(i, 'a', 1)",
        "concat_ws(',', i, d)",
        "group_concat(i)",
        "if(true, i, 'q')",
    ] {
        let sql = format!("select {expr} from w");
        let (_, collations, _) = output(&mut s, &sql);
        assert_ne!(collations[0], BINARY_CHARSET, "charset of `{sql}`");
    }
    for expr in ["i + 1", "date_add(d, interval 1 day)", "if(true, i, i)"] {
        let sql = format!("select {expr} from w");
        let (_, collations, _) = output(&mut s, &sql);
        assert_eq!(collations[0], BINARY_CHARSET, "charset of `{sql}`");
    }
}

#[test]
fn bin_collation_wins_over_ci_and_other_mixes_stay_errors() {
    let mut s = session(COLLATION_SETUP);
    check(
        &mut s,
        "select id from w where ci = bn order by id",
        &["1", "2", "3"],
    );
    check(
        &mut s,
        "select id from w where bn = gc order by id",
        &["1", "2", "3"],
    );
    check(
        &mut s,
        "select id from w where bn in (select ci from w) order by id",
        &["1", "2", "3"],
    );
    check(
        &mut s,
        "select ci from w union select bn from w order by 1",
        &["A", "a", "b"],
    );
    check(
        &mut s,
        "select id from w where coalesce(ci, bn) = 'a' order by id",
        &["1"],
    );
    check(
        &mut s,
        "select id from w where concat(bn, ci) = 'aa' order by id",
        &["1"],
    );
    check(
        &mut s,
        "select count(*) from w x join w y on x.bn = y.ci",
        &["3"],
    );
    check(
        &mut s,
        "select id from w where ci in ('a', bn) order by id",
        &["1", "2", "3"],
    );
    for sql in [
        "select id from w where ci = gc",
        "select concat(ci,gc) = 'aa' from w",
        "select count(*) from w x join w y on x.ci = y.gc",
        "select id from w where ci in (select gc from w)",
    ] {
        check_err(&mut s, sql, 1267, "Illegal mix of collations");
    }
    check_err(
        &mut s,
        "select ci from w union select gc from w",
        1271,
        "Illegal mix of collations",
    );
}

#[test]
fn set_operations_combine_collations_from_left_to_right() {
    let mut s = session(COLLATION_SETUP);
    // A `_bin` operand met before two other collations clash settles the collation, however the
    // operands are grouped, and the inner operations compare under it.
    for sql in [
        "select bn from w union select ci from w union select gc from w order by 1",
        "select ci from w union select bn from w union select gc from w order by 1",
        "select bn from w union (select ci from w union select gc from w) order by 1",
    ] {
        check(&mut s, sql, &["A", "a", "b"]);
    }
    check(
        &mut s,
        "select bn from w union all select ci from w intersect select gc from w order by 1",
        &["A", "A", "a", "a", "b", "b"],
    );
    for sql in [
        "select ci from w union select gc from w union select bn from w",
        "select ci from w intersect select gc from w union all select bn from w",
        "(select ci from w union select gc from w) union select bn from w",
        "(select ci from w union select gc from w) order by 1 limit 1",
    ] {
        check_err(&mut s, sql, 1271, "Illegal mix of collations");
    }
}

#[test]
fn numeric_parameters_and_variables_stay_numbers_in_case_and_coalesce() {
    let mut s = session(&[
        "create table t (id int primary key, i int)",
        "insert into t values (1, 10), (2, null), (3, 9)",
        "set @n = 5",
    ]);
    check(
        &mut s,
        "select coalesce(i, @n) from t order by 1",
        &["5", "9", "10"],
    );
    check(
        &mut s,
        "select if(id = 2, @n, i) from t order by 1",
        &["5", "9", "10"],
    );
    s.execute_one("set @n = 'a'").expect("string variable");
    check(
        &mut s,
        "select coalesce(i, @n) from t order by 1",
        &["10", "9", "a"],
    );
    let sql = "select coalesce(i, ?) from t order by 1";
    match s
        .execute_with_params(sql, &[Value::Int(5)])
        .expect("execute")
    {
        QueryOutput::Rows { rows, .. } => assert_eq!(text_rows(&rows), ["5", "9", "10"]),
        other => panic!("expected rows, got {other:?}"),
    }
}
