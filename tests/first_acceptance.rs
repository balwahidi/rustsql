use std::io::Write;
use std::process::{Command, Stdio};

use rustsql::{
    ColumnMeta, ColumnType, ErrorCategory, MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG,
    MYSQL_TYPE_VAR_STRING, QueryOutput, Session, SessionConfig, Value, parse_statement,
    split_statements,
};

const ACCEPTANCE_SCRIPT: [&str; 8] = [
    "SELECT 1;",
    "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
    "INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10);",
    "INSERT INTO stock (id, item, qty) VALUES (2, 'Tea', 5);",
    "UPDATE stock SET qty = qty - 3 WHERE id = 1;",
    "SELECT item, qty FROM stock WHERE id = 1;",
    "DELETE FROM stock WHERE id = 2;",
    "SELECT item, qty FROM stock WHERE id = 2;",
];

fn run_acceptance_on_fresh_session(config: SessionConfig) -> Session {
    let mut session = Session::with_config(config);

    // 1. SELECT 1;
    let out = session.execute_one(ACCEPTANCE_SCRIPT[0]).unwrap();
    assert_eq!(
        out,
        QueryOutput::Rows {
            columns: vec![ColumnMeta::new("1", "", ColumnType::BigInt, true, false)],
            rows: vec![vec![Value::BigInt(1)]],
        }
    );
    if let QueryOutput::Rows { columns, .. } = &out {
        assert_eq!(columns[0].mysql_type, MYSQL_TYPE_LONGLONG);
    }

    // 2. CREATE TABLE stock (...)
    let out = session.execute_one(ACCEPTANCE_SCRIPT[1]).unwrap();
    assert_eq!(
        out,
        QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        }
    );

    // 3. INSERT Coffee
    let out = session.execute_one(ACCEPTANCE_SCRIPT[2]).unwrap();
    assert_eq!(
        out,
        QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 1,
            affected_rows: 1,
        }
    );

    // 4. INSERT Tea
    let out = session.execute_one(ACCEPTANCE_SCRIPT[3]).unwrap();
    assert_eq!(
        out,
        QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 1,
            affected_rows: 1,
        }
    );

    // 5. UPDATE Coffee qty = qty - 3
    let out = session.execute_one(ACCEPTANCE_SCRIPT[4]).unwrap();
    assert_eq!(
        out,
        QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 1,
            affected_rows: 1,
        }
    );

    // 6. SELECT item, qty FROM stock WHERE id = 1
    let expected_cols = vec![
        ColumnMeta::new("item", "stock", ColumnType::Varchar(64), true, false),
        ColumnMeta::new("qty", "stock", ColumnType::Int, true, false),
    ];
    assert_eq!(expected_cols[0].mysql_type, MYSQL_TYPE_VAR_STRING);
    assert_eq!(expected_cols[1].mysql_type, MYSQL_TYPE_LONG);

    let out = session.execute_one(ACCEPTANCE_SCRIPT[5]).unwrap();
    assert_eq!(
        out,
        QueryOutput::Rows {
            columns: expected_cols.clone(),
            rows: vec![vec![Value::Text("Coffee".into()), Value::Int(7)]],
        }
    );

    // 7. DELETE FROM stock WHERE id = 2
    let out = session.execute_one(ACCEPTANCE_SCRIPT[6]).unwrap();
    assert_eq!(
        out,
        QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 1,
            affected_rows: 1,
        }
    );

    // 8. SELECT item, qty FROM stock WHERE id = 2 -> empty result preserving columns!
    let out = session.execute_one(ACCEPTANCE_SCRIPT[7]).unwrap();
    assert_eq!(
        out,
        QueryOutput::Rows {
            columns: expected_cols,
            rows: vec![],
        }
    );

    session
}

fn assert_only_coffee_7_remains(session: &mut Session) {
    let out = session
        .execute_one("SELECT id, item, qty FROM stock ORDER BY id;")
        .unwrap();
    assert_eq!(
        out,
        QueryOutput::Rows {
            columns: vec![
                ColumnMeta::new("id", "stock", ColumnType::Int, true, true),
                ColumnMeta::new("item", "stock", ColumnType::Varchar(64), true, false),
                ColumnMeta::new("qty", "stock", ColumnType::Int, true, false),
            ],
            rows: vec![vec![
                Value::Int(1),
                Value::Text("Coffee".into()),
                Value::Int(7),
            ]],
        }
    );
}

#[test]
fn acceptance_script_runs_twice_in_independent_fresh_sessions() {
    let mut s1 = run_acceptance_on_fresh_session(SessionConfig::default());
    let mut s2 = run_acceptance_on_fresh_session(SessionConfig::default());
    assert_only_coffee_7_remains(&mut s1);
    assert_only_coffee_7_remains(&mut s2);

    // Mutating s1 does not affect s2.
    s1.execute_one("UPDATE stock SET qty = 99 WHERE id = 1;")
        .unwrap();
    assert_only_coffee_7_remains(&mut s2);
}

#[test]
fn first_failure_tests_preserve_row_and_session_usability() {
    let mut session = run_acceptance_on_fresh_session(SessionConfig::default());

    // Failure 1: duplicate primary key
    let err = session
        .execute_one("INSERT INTO stock (id, item, qty) VALUES (1, 'Duplicate', 99);")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Constraint);
    assert_eq!(err.errno, 1062);
    assert_eq!(err.sqlstate, "23000");
    assert_only_coffee_7_remains(&mut session);

    // Failure 2: strict signed 32-bit INT overflow
    let err = session
        .execute_one("UPDATE stock SET qty = 2147483648 WHERE id = 1;")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::RangeOverflow);
    assert_eq!(err.errno, 1264);
    assert_eq!(err.sqlstate, "22003");
    assert_only_coffee_7_remains(&mut session);

    // Failure 3: unknown column
    let err = session
        .execute_one("SELECT missing FROM stock WHERE id = 1;")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::UnknownColumn);
    assert_eq!(err.errno, 1054);
    assert_eq!(err.sqlstate, "42S22");
    assert_only_coffee_7_remains(&mut session);

    // Failure 4: trailing garbage syntax error
    let err = session
        .execute_one("DELETE FROM stock WHERE id = 1 unexpected;")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Syntax);
    assert_eq!(err.errno, 1064);
    assert_eq!(err.sqlstate, "42000");
    assert!(err.span.is_some());
    assert_only_coffee_7_remains(&mut session);
}

#[test]
fn update_zero_match_and_noop_respect_found_rows_mode() {
    // CLI mode: found_rows = false (affected == changed)
    let mut cli_session = run_acceptance_on_fresh_session(SessionConfig {
        found_rows: false,
        ..SessionConfig::default()
    });
    let zero = cli_session
        .execute_one("UPDATE stock SET qty = 0 WHERE id = 2;")
        .unwrap();
    assert_eq!(
        zero,
        QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        }
    );
    let noop_cli = cli_session
        .execute_one("UPDATE stock SET qty = qty WHERE id = 1;")
        .unwrap();
    assert_eq!(
        noop_cli,
        QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 0,
            affected_rows: 0,
        }
    );

    // mysql2 CLIENT_FOUND_ROWS mode: found_rows = true (affected == matched)
    let mut driver_session = run_acceptance_on_fresh_session(SessionConfig {
        found_rows: true,
        ..SessionConfig::default()
    });
    let zero_driver = driver_session
        .execute_one("UPDATE stock SET qty = 0 WHERE id = 2;")
        .unwrap();
    assert_eq!(
        zero_driver,
        QueryOutput::Exec {
            matched_rows: 0,
            changed_rows: 0,
            affected_rows: 0,
        }
    );
    let noop_driver = driver_session
        .execute_one("UPDATE stock SET qty = qty WHERE id = 1;")
        .unwrap();
    assert_eq!(
        noop_driver,
        QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 0,
            affected_rows: 1,
        }
    );
}

#[test]
fn multirow_insert_duplicate_second_key_rolls_back_atomically() {
    let mut session = run_acceptance_on_fresh_session(SessionConfig::default());

    // Duplicate against existing key 1 on the second tuple -> key 3 must NOT be inserted.
    let err = session
        .execute_one(
            "INSERT INTO stock (id, item, qty) VALUES (3, 'Milk', 1), (1, 'Duplicate', 99);",
        )
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Constraint);
    assert_eq!(err.errno, 1062);
    assert_eq!(err.sqlstate, "23000");
    assert_only_coffee_7_remains(&mut session);

    // Intra-batch duplicate key 3 -> key 3 must NOT be inserted.
    let err = session
        .execute_one("INSERT INTO stock (id, item, qty) VALUES (3, 'Milk', 1), (3, 'Again', 2);")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Constraint);
    assert_eq!(err.errno, 1062);
    assert_eq!(err.sqlstate, "23000");
    assert_only_coffee_7_remains(&mut session);

    // Valid multi-row insert succeeds atomically.
    let out = session
        .execute_one("INSERT INTO stock (id, item, qty) VALUES (3, 'Milk', 1), (4, 'Sugar', 8);")
        .unwrap();
    assert_eq!(
        out,
        QueryOutput::Exec {
            matched_rows: 2,
            changed_rows: 2,
            affected_rows: 2,
        }
    );
}

#[test]
fn multirow_update_overflow_rolls_back_atomically() {
    let mut session = Session::new();
    session
        .execute_one(
            "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);",
        )
        .unwrap();
    session
        .execute_one(
            "INSERT INTO stock (id, item, qty) VALUES (1, 'Safe', 10), (2, 'Min', -2147483647);",
        )
        .unwrap();

    // Row 1 succeeds (7), row 2 underflows i32 (-2147483650) -> neither row may change!
    let err = session
        .execute_one("UPDATE stock SET qty = qty - 3;")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::RangeOverflow);
    assert_eq!(err.errno, 1264);
    assert_eq!(err.sqlstate, "22003");

    let out = session
        .execute_one("SELECT id, qty FROM stock ORDER BY id;")
        .unwrap();
    assert_eq!(
        out,
        QueryOutput::Rows {
            columns: vec![
                ColumnMeta::new("id", "stock", ColumnType::Int, true, true),
                ColumnMeta::new("qty", "stock", ColumnType::Int, true, false),
            ],
            rows: vec![
                vec![Value::Int(1), Value::Int(10)],
                vec![Value::Int(2), Value::Int(-2147483647)],
            ],
        }
    );
}

#[test]
fn schema_validation_constraints_and_varchar_utf8_limits() {
    let mut session = Session::new();
    session
        .execute_one(
            "CREATE TABLE t (id INT PRIMARY KEY, label VARCHAR(2) NOT NULL, qty INT NOT NULL);",
        )
        .unwrap();

    // Duplicate table
    let err = session
        .execute_one("CREATE TABLE t (id INT PRIMARY KEY);")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::DuplicateTable);
    assert_eq!(err.errno, 1050);
    assert_eq!(err.sqlstate, "42S01");

    // Duplicate column
    let err = session
        .execute_one("CREATE TABLE t2 (id INT PRIMARY KEY, id INT NOT NULL);")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::DuplicateColumn);
    assert_eq!(err.errno, 1060);
    assert_eq!(err.sqlstate, "42S21");

    // Multiple PKs
    let err = session
        .execute_one("CREATE TABLE t3 (a INT PRIMARY KEY, b INT PRIMARY KEY);")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Constraint);
    assert_eq!(err.errno, 1068);

    // Unknown column type and invalid VARCHAR(0)
    assert_eq!(
        session
            .execute_one("CREATE TABLE bad1 (id BOGUS);")
            .unwrap_err()
            .errno,
        1064
    );
    assert_eq!(
        session
            .execute_one("CREATE TABLE bad2 (name VARCHAR(0));")
            .unwrap_err()
            .errno,
        1064
    );

    // Missing table
    let err = session.execute_one("SELECT id FROM nope;").unwrap_err();
    assert_eq!(err.category, ErrorCategory::UnknownTable);
    assert_eq!(err.errno, 1146);
    assert_eq!(err.sqlstate, "42S02");

    // Column count mismatch
    let err = session
        .execute_one("INSERT INTO t (id, label, qty) VALUES (1, 'a');")
        .unwrap_err();
    assert_eq!(err.errno, 1136);
    assert_eq!(err.sqlstate, "21S01");

    // Missing required column
    let err = session
        .execute_one("INSERT INTO t (id, label) VALUES (1, 'a');")
        .unwrap_err();
    assert_eq!(err.category, ErrorCategory::Constraint);
    assert_eq!(err.errno, 1364);

    // UTF-8 multi-byte chars count by Unicode char, not byte: 2 CJK chars fit VARCHAR(2).
    session
        .execute_one("INSERT INTO t (id, label, qty) VALUES (1, '茶茶', -2147483648);")
        .unwrap();

    // 3 chars exceeds VARCHAR(2) in strict mode -> 1406 / 22001.
    let err = session
        .execute_one("INSERT INTO t (id, label, qty) VALUES (2, '茶茶茶', 1);")
        .unwrap_err();
    assert_eq!(err.errno, 1406);
    assert_eq!(err.sqlstate, "22001");
}

#[test]
fn lexer_semicolon_in_string_comments_and_backslash_modes() {
    let script = "SELECT 'a;b;c'; --\tcomment ; ignored\n/* block ; ignored */ SELECT 'd''e;f'; # hash ; ignored\n";
    let stmts = split_statements(script, false);
    assert_eq!(stmts.len(), 2);

    let mut session = Session::new();
    let r1 = session.execute_one(stmts[0]).unwrap();
    assert_eq!(
        r1,
        QueryOutput::Rows {
            columns: vec![ColumnMeta::new(
                "a;b;c",
                "",
                ColumnType::Varchar(5),
                true,
                false
            )],
            rows: vec![vec![Value::Text("a;b;c".into())]],
        }
    );
    let r2 = session.execute_one(stmts[1]).unwrap();
    assert_eq!(
        r2,
        QueryOutput::Rows {
            columns: vec![ColumnMeta::new(
                "d'e;f",
                "",
                ColumnType::Varchar(5),
                true,
                false
            )],
            rows: vec![vec![Value::Text("d'e;f".into())]],
        }
    );

    // Default mode (no_backslash_escapes = false): backslash escapes quotes and backslashes.
    let escaped = session.execute_one(r"SELECT 'it\'s \\ ok';").unwrap();
    if let QueryOutput::Rows { rows, .. } = escaped {
        assert_eq!(rows[0][0], Value::Text(r"it's \ ok".into()));
    } else {
        panic!("expected rows");
    }
    // Trailing backslash before closing quote leaves string unterminated in default mode.
    assert!(session.execute_one(r"SELECT 'abc\';").is_err());

    // NO_BACKSLASH_ESCAPES mode: backslash is literal.
    let mut no_bs = Session::with_config(SessionConfig {
        no_backslash_escapes: true,
        ..SessionConfig::default()
    });
    let literal_bs = no_bs.execute_one(r"SELECT 'abc\';").unwrap();
    if let QueryOutput::Rows { rows, .. } = literal_bs {
        assert_eq!(rows[0][0], Value::Text(r"abc\".into()));
    } else {
        panic!("expected rows");
    }

    // `--` followed by tab, newline, or EOF are all comments; `--1` is double unary minus.
    let cfg = SessionConfig::default();
    assert!(parse_statement("SELECT 1; --\tcomment", &cfg).is_ok());
    assert!(parse_statement("SELECT 1; --\n", &cfg).is_ok());
    assert!(parse_statement("SELECT 1; --", &cfg).is_ok());
    let dbl_neg = session.execute_one("SELECT --1;").unwrap();
    if let QueryOutput::Rows { rows, .. } = dbl_neg {
        assert_eq!(rows[0][0], Value::BigInt(1));
    } else {
        panic!("expected rows");
    }

    // Unbound placeholder parses cleanly but fails if executed without params.
    assert!(parse_statement("SELECT ?;", &cfg).is_ok());
    assert_eq!(
        session.execute_one("SELECT ?;").unwrap_err().category,
        ErrorCategory::Unsupported
    );
}

fn run_cli(args: &[&str], stdin_sql: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustsql"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rustsql binary");

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_sql.as_bytes())
        .expect("write stdin");

    child.wait_with_output().expect("wait for rustsql binary")
}

#[test]
fn cli_acceptance_script_stdout_stderr_exit_code() {
    let script = ACCEPTANCE_SCRIPT.join("\n");
    let out = run_cli(&[], &script);

    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());

    let stdout = String::from_utf8(out.stdout).unwrap();
    let expected = "\
1\n\
1\n\
1 row(s) in set\n\
Query OK, 0 row(s) affected (matched: 0, changed: 0)\n\
Query OK, 1 row(s) affected (matched: 1, changed: 1)\n\
Query OK, 1 row(s) affected (matched: 1, changed: 1)\n\
Query OK, 1 row(s) affected (matched: 1, changed: 1)\n\
item\tqty\n\
Coffee\t7\n\
1 row(s) in set\n\
Query OK, 1 row(s) affected (matched: 1, changed: 1)\n\
item\tqty\n\
0 row(s) in set\n";
    assert_eq!(stdout, expected);
}

#[test]
fn cli_continue_on_error_survives_all_four_failures() {
    let script = format!(
        "{}\n\
         INSERT INTO stock (id, item, qty) VALUES (1, 'Duplicate', 99);\n\
         SELECT item, qty FROM stock WHERE id = 1;\n\
         UPDATE stock SET qty = 2147483648 WHERE id = 1;\n\
         SELECT item, qty FROM stock WHERE id = 1;\n\
         SELECT missing FROM stock WHERE id = 1;\n\
         SELECT item, qty FROM stock WHERE id = 1;\n\
         DELETE FROM stock WHERE id = 1 unexpected;\n\
         SELECT item, qty FROM stock WHERE id = 1;\n",
        ACCEPTANCE_SCRIPT.join("\n")
    );

    // Without --continue-on-error: stops at the first error.
    let fail_fast = run_cli(&[], &script);
    assert!(!fail_fast.status.success());
    let ff_stderr = String::from_utf8(fail_fast.stderr).unwrap();
    assert!(ff_stderr.contains("ERROR 1062 (23000):"));
    assert!(!ff_stderr.contains("ERROR 1264 (22003):"));

    // With --continue-on-error: runs all statements, reports all 4 errors, keeps Coffee/7 intact!
    let cont = run_cli(&["--continue-on-error"], &script);
    assert!(!cont.status.success());
    let stderr = String::from_utf8(cont.stderr).unwrap();
    assert!(stderr.contains("ERROR 1062 (23000):"));
    assert!(stderr.contains("ERROR 1264 (22003):"));
    assert!(stderr.contains("ERROR 1054 (42S22):"));
    assert!(stderr.contains("ERROR 1064 (42000):"));

    let stdout = String::from_utf8(cont.stdout).unwrap();
    // Initial SELECT (1) + 4 post-failure SELECTs = 5 occurrences of Coffee\t7.
    assert_eq!(stdout.matches("Coffee\t7").count(), 5);
}

#[test]
fn cli_found_rows_and_semicolon_in_string_flags() {
    let script = "\
        CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL);\n\
        INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee; Dark', 7);\n\
        UPDATE stock SET qty = qty WHERE id = 1;\n\
        SELECT item, qty FROM stock WHERE id = 1;\n";

    let default_out = run_cli(&[], script);
    assert!(default_out.status.success());
    let default_stdout = String::from_utf8(default_out.stdout).unwrap();
    assert!(default_stdout.contains("Query OK, 0 row(s) affected (matched: 1, changed: 0)"));
    assert!(default_stdout.contains("Coffee; Dark\t7"));

    let found_out = run_cli(&["--found-rows"], script);
    assert!(found_out.status.success());
    let found_stdout = String::from_utf8(found_out.stdout).unwrap();
    assert!(found_stdout.contains("Query OK, 1 row(s) affected (matched: 1, changed: 0)"));

    let bs_out = run_cli(&["--no-backslash-escapes"], r"SELECT 'abc\';");
    assert!(bs_out.status.success());
    let bs_stdout = String::from_utf8(bs_out.stdout).unwrap();
    assert!(bs_stdout.contains("abc\\\n"));
}
