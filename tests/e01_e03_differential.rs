use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use rustsql::{
    MYSQL_TYPE_LONG, MYSQL_TYPE_LONGLONG, MYSQL_TYPE_VAR_STRING, QueryOutput, Session,
    SessionConfig, Value, parse_statement, split_statements,
};

// Minimal zero-dependency JSON parser for loading Wave A E01 reference fixtures.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Self::Obj(m) => m,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Self::Arr(a) => a,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("expected JSON integer, got {other:?}"),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(src: &'a str) -> Json {
        let mut p = Self {
            bytes: src.as_bytes(),
            pos: 0,
        };
        let v = p.parse_value();
        p.skip_ws();
        assert_eq!(p.pos, p.bytes.len(), "trailing JSON input");
        v
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> u8 {
        self.bytes[self.pos]
    }

    fn expect(&mut self, b: u8) {
        assert_eq!(self.bytes[self.pos], b, "unexpected byte at {}", self.pos);
        self.pos += 1;
    }

    fn parse_value(&mut self) -> Json {
        self.skip_ws();
        match self.peek() {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => Json::Str(self.parse_str()),
            b't' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"true");
                self.pos += 4;
                Json::Bool(true)
            }
            b'f' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 5], b"false");
                self.pos += 5;
                Json::Bool(false)
            }
            b'n' => {
                assert_eq!(&self.bytes[self.pos..self.pos + 4], b"null");
                self.pos += 4;
                Json::Null
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            other => panic!("unexpected JSON byte {other} at {}", self.pos),
        }
    }

    fn parse_obj(&mut self) -> Json {
        self.expect(b'{');
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == b'}' {
            self.pos += 1;
            return Json::Obj(map);
        }
        loop {
            self.skip_ws();
            let k = self.parse_str();
            self.skip_ws();
            self.expect(b':');
            let v = self.parse_value();
            map.insert(k, v);
            self.skip_ws();
            if self.peek() == b',' {
                self.pos += 1;
            } else {
                self.expect(b'}');
                break;
            }
        }
        Json::Obj(map)
    }

    fn parse_arr(&mut self) -> Json {
        self.expect(b'[');
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == b']' {
            self.pos += 1;
            return Json::Arr(arr);
        }
        loop {
            arr.push(self.parse_value());
            self.skip_ws();
            if self.peek() == b',' {
                self.pos += 1;
            } else {
                self.expect(b']');
                break;
            }
        }
        Json::Arr(arr)
    }

    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return out;
            }
            if b == b'\\' {
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0C'),
                    b'u' => {
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).unwrap();
                        let cp = u32::from_str_radix(hex, 16).unwrap();
                        self.pos += 4;
                        out.push(char::from_u32(cp).unwrap());
                    }
                    other => panic!("unsupported JSON escape \\{}", other as char),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                let start = self.pos - 1;
                let s = std::str::from_utf8(&self.bytes[start..]).unwrap();
                let ch = s.chars().next().unwrap();
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_num(&mut self) -> Json {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit()
                || matches!(self.bytes[self.pos], b'.' | b'e' | b'E' | b'+' | b'-'))
        {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).unwrap();
        Json::Num(s.parse::<i64>().expect("integer JSON number"))
    }
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn json_cell_matches_value(expected: &Json, actual: &Value) -> bool {
    match (expected, actual) {
        (Json::Num(n), Value::Int(v)) => *n == i64::from(*v),
        (Json::Num(n), Value::BigInt(v)) => *n == *v,
        (Json::Str(s), Value::Text(v)) => s == v,
        (Json::Null, Value::Null) => true,
        _ => false,
    }
}

#[test]
fn e01_mysql_8_4_9_lab_text_1_differential() {
    let fixture = manifest_dir()
        .join(".planning")
        .join("runs")
        .join("E01")
        .join("20261217-003")
        .join("8.4.9")
        .join("lab_text_1.json");
    if !fixture.exists() {
        eprintln!(
            "skipping local .planning E01 differential fixture (not present in CI): {}",
            fixture.display()
        );
        return;
    }

    let raw = fs::read_to_string(&fixture).expect("read lab_text_1.json");
    let root = JsonParser::parse(&raw);
    let cases = root.as_obj().get("cases").unwrap().as_arr();
    assert_eq!(
        cases.len(),
        21,
        "expected all 21 cases from lab_text_1.json"
    );

    // mysql2 negotiates CLIENT_FOUND_ROWS, matching SessionConfig { found_rows: true }.
    let mut session = Session::with_config(SessionConfig {
        found_rows: true,
        ..SessionConfig::default()
    });

    for (idx, case_json) in cases.iter().enumerate() {
        let obj = case_json.as_obj();
        let stmt = obj.get("statement").unwrap().as_str();

        // In lab_text_1.json, mysql2 bound parameter [1] on the final `id=?` query.
        let result = if stmt.contains('?') {
            session.execute_with_params(stmt, &[Value::Int(1)])
        } else {
            session.execute_one(stmt)
        };

        if let Some(err_obj) = obj.get("error") {
            let err_map = err_obj.as_obj();
            let expected_errno = err_map.get("errno").unwrap().as_i64() as u16;
            let expected_state = err_map.get("state").unwrap().as_str();

            let actual = result.expect_err(&format!(
                "case {idx} ({stmt}) expected error {expected_errno}/{expected_state} but succeeded"
            ));
            assert_eq!(
                actual.errno, expected_errno,
                "case {idx} ({stmt}) errno mismatch: {actual:?}"
            );
            assert_eq!(
                actual.sqlstate, expected_state,
                "case {idx} ({stmt}) sqlstate mismatch: {actual:?}"
            );
        } else if let Some(expected_rows_json) = obj.get("rows") {
            let expected_fields = obj.get("fields").unwrap().as_arr();
            let expected_rows = expected_rows_json.as_arr();
            let output = result.unwrap_or_else(|e| {
                panic!("case {idx} ({stmt}) expected Rows but failed with {e:?}")
            });
            let QueryOutput::Rows { columns, rows } = output else {
                panic!("case {idx} ({stmt}) expected QueryOutput::Rows, got {output:?}");
            };

            assert_eq!(
                columns.len(),
                expected_fields.len(),
                "case {idx} ({stmt}) column count mismatch"
            );
            for (c_idx, (actual_col, exp_field)) in
                columns.iter().zip(expected_fields.iter()).enumerate()
            {
                let fm = exp_field.as_obj();
                let exp_name = fm.get("name").unwrap().as_str();
                let exp_table = fm.get("table").unwrap().as_str();
                let exp_type = fm.get("type").unwrap().as_i64() as u8;
                assert_eq!(
                    actual_col.name, exp_name,
                    "case {idx} col {c_idx} name mismatch"
                );
                assert_eq!(
                    actual_col.table, exp_table,
                    "case {idx} col {c_idx} table mismatch"
                );
                assert_eq!(
                    actual_col.mysql_type, exp_type,
                    "case {idx} col {c_idx} MySQL wire type mismatch"
                );
            }

            assert_eq!(
                rows.len(),
                expected_rows.len(),
                "case {idx} ({stmt}) row count mismatch"
            );
            for (r_idx, (actual_row, exp_row)) in rows.iter().zip(expected_rows.iter()).enumerate()
            {
                let exp_cells = exp_row.as_arr();
                assert_eq!(actual_row.len(), exp_cells.len());
                for (c_idx, (actual_val, exp_cell)) in
                    actual_row.iter().zip(exp_cells.iter()).enumerate()
                {
                    assert!(
                        json_cell_matches_value(exp_cell, actual_val),
                        "case {idx} row {r_idx} col {c_idx} mismatch: expected {exp_cell:?}, got {actual_val:?}"
                    );
                }
            }
        } else if let Some(exp_affected) = obj.get("affected") {
            let expected_affected = exp_affected.as_i64() as u64;
            let output = result.unwrap_or_else(|e| {
                panic!("case {idx} ({stmt}) expected Exec but failed with {e:?}")
            });
            let QueryOutput::Exec { affected_rows, .. } = output else {
                panic!("case {idx} ({stmt}) expected QueryOutput::Exec, got {output:?}");
            };
            assert_eq!(
                affected_rows, expected_affected,
                "case {idx} ({stmt}) affected_rows mismatch under found_rows=true"
            );
        } else {
            panic!("case {idx} ({stmt}) had unexpected JSON shape: {obj:?}");
        }
    }
}

#[test]
fn e01_embedded_mysql_8_4_9_contract_for_ci() {
    // Runs unconditionally (including in CI without `.planning/`) to guard the verified
    // MySQL 8.4.9 wire types, error numbers, SQLSTATEs, and FOUND_ROWS vs CLI semantics.
    let mut driver = Session::with_config(SessionConfig {
        found_rows: true,
        ..SessionConfig::default()
    });
    let mut cli = Session::with_config(SessionConfig {
        found_rows: false,
        ..SessionConfig::default()
    });

    for s in [&mut driver, &mut cli] {
        let out = s.execute_one("SELECT 1").unwrap();
        let QueryOutput::Rows { columns, rows } = out else {
            panic!("expected rows");
        };
        assert_eq!(columns[0].name, "1");
        assert_eq!(columns[0].table, "");
        assert_eq!(columns[0].mysql_type, MYSQL_TYPE_LONGLONG);
        assert_eq!(rows, vec![vec![Value::BigInt(1)]]);

        assert_eq!(
            s.execute_one(
                "CREATE TABLE stock (id INT PRIMARY KEY, item VARCHAR(64) NOT NULL, qty INT NOT NULL)"
            )
            .unwrap(),
            QueryOutput::Exec {
                matched_rows: 0,
                changed_rows: 0,
                affected_rows: 0
            }
        );
        s.execute_one("INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10)")
            .unwrap();
        s.execute_one("UPDATE stock SET qty = qty - 3 WHERE id = 1")
            .unwrap();

        let QueryOutput::Rows { columns, rows } = s
            .execute_one("SELECT item, qty FROM stock WHERE id = 1")
            .unwrap()
        else {
            panic!("expected rows");
        };
        assert_eq!(columns[0].mysql_type, MYSQL_TYPE_VAR_STRING);
        assert_eq!(columns[1].mysql_type, MYSQL_TYPE_LONG);
        assert_eq!(
            rows,
            vec![vec![Value::Text("Coffee".into()), Value::Int(7)]]
        );
    }

    // No-op matched UPDATE diverges cleanly between driver (FOUND_ROWS=1) and CLI (FOUND_ROWS=0).
    assert_eq!(
        driver
            .execute_one("UPDATE stock SET qty=qty WHERE id=1")
            .unwrap(),
        QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 0,
            affected_rows: 1,
        }
    );
    assert_eq!(
        cli.execute_one("UPDATE stock SET qty=qty WHERE id=1")
            .unwrap(),
        QueryOutput::Exec {
            matched_rows: 1,
            changed_rows: 0,
            affected_rows: 0,
        }
    );

    // Parameterized lookup matches E01 final case.
    let QueryOutput::Rows { rows, .. } = driver
        .execute_with_params("SELECT item,qty FROM stock WHERE id=?", &[Value::Int(1)])
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![vec![Value::Text("Coffee".into()), Value::Int(7)]]
    );
}

#[test]
fn e03_parser_corpus_and_regressions() {
    let cfg = SessionConfig::default();

    // 1. Load the actual Wave A E03 cases.tsv when present locally and assert 34/34 match.
    let corpus_path = manifest_dir()
        .join(".planning")
        .join("runs")
        .join("E03")
        .join("20261217-002")
        .join("cases.tsv");
    if corpus_path.exists() {
        let raw = fs::read_to_string(&corpus_path).expect("read E03 cases.tsv");
        let mut count = 0usize;
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let mut parts = line.splitn(3, '\t');
            let id = parts.next().expect("case id");
            let mut expected = parts.next().expect("expected bool") == "true";
            let sql = parts.next().expect("sql text");
            // Block B6: MySQL executable comments (`/*!...*/`, `/*!NNNNN ... */`) are now supported
            // matching MySQL 8.4.9, while MariaDB `/*M!...*/` remains rejected. `deep` is 96 nested
            // parentheses, which MySQL 8.4.9 also accepts.
            if matches!(
                id,
                "executable" | "future-comment" | "comment-after-literal" | "deep"
            ) {
                expected = true;
            }
            let actual = parse_statement(sql, &cfg).is_ok();
            assert_eq!(
                actual, expected,
                "E03 corpus mismatch on case '{id}': expected {expected}, got {actual}, sql={sql:?}"
            );
            count += 1;
        }
        assert_eq!(count, 34, "expected 34 cases in E03 corpus");
    }

    // 2. Always-on embedded regression cases (covers E03 key contracts + Wave A fixes in CI).
    let deep_nested = format!("SELECT {}1{};", "(".repeat(96), ")".repeat(96));
    let oversized = format!("SELECT '{}';", "a".repeat(cfg.max_sql_bytes));
    let embedded_cases: Vec<(&str, bool, &str)> = vec![
        (
            "quoted",
            true,
            "SELECT `item`, `qty` FROM `stock` WHERE `id` = 1;",
        ),
        ("utf8", true, "SELECT 'café; 茶';"),
        ("escape", true, "SELECT 'it''s; ?';"),
        (
            "placeholder",
            true,
            "SELECT item, qty FROM stock WHERE id = ?;",
        ),
        ("comment", true, "/* note */ SELECT 1; -- end"),
        ("backtick", true, "SELECT `a``b` FROM stock WHERE id = 1;"),
        ("second", false, "SELECT 1; DELETE FROM stock WHERE id = 1;"),
        ("dangling", false, "SELECT 1; garbage"),
        ("reserved", false, "SELECT FROM;"),
        (
            "quoted-keyword",
            true,
            "SELECT `from` FROM stock WHERE id = 1;",
        ),
        ("mixed-keyword", false, "SeLeCt FrOm;"),
        ("executable", true, "SELECT 1 /*!80000 + 2 */;"),
        ("future-comment", true, "SELECT 1 /*!99999 + 2 */;"),
        ("maria-comment", false, "SELECT 1 /*M! + 2 */;"),
        ("comment-literal", true, "SELECT 'it''s /*!80000 + 2 */';"),
        (
            "comment-identifier",
            true,
            "SELECT `x/*!1*/` FROM stock WHERE id = 1;",
        ),
        ("comment-after-literal", true, "SELECT 'x' /*!80000 + 2 */;"),
        ("open-string", false, "SELECT 'never closed;"),
        ("open-comment", false, "SELECT 1 /* unfinished"),
        ("deep", true, &deep_nested),
        ("size", false, &oversized),
        // 7 new Wave A regression & Stage 1 edge cases:
        ("tab-comment", true, "SELECT 1; --\tcomment after tab"),
        ("backslash-escape", true, r"SELECT 'it\'s \\ escaped';"),
        ("select-no-where", true, "SELECT item, qty FROM stock;"),
        (
            "multirow-insert",
            true,
            "INSERT INTO stock (id, item, qty) VALUES (1, 'Coffee', 10), (2, 'Tea', 5);",
        ),
        ("negative-int", true, "SELECT -42;"),
        ("semicolon-in-string", true, "SELECT 'alpha;beta;gamma';"),
    ];

    for (id, expected, sql) in embedded_cases {
        let actual = parse_statement(sql, &cfg).is_ok();
        assert_eq!(
            actual, expected,
            "embedded E03/regression mismatch on '{id}': expected {expected}, got {actual}"
        );
    }

    // Mode-aware backslash escape regression (`backslash-no-escape-exec`):
    assert!(parse_statement(r"SELECT 'abc\';", &cfg).is_err());
    let no_bs_cfg = SessionConfig {
        no_backslash_escapes: true,
        ..SessionConfig::default()
    };
    assert!(parse_statement(r"SELECT 'abc\';", &no_bs_cfg).is_ok());

    let mut no_bs_session = Session::with_config(no_bs_cfg.clone());
    let QueryOutput::Rows { rows, .. } = no_bs_session.execute_one(r"SELECT 'abc\';").unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows[0][0], Value::Text(r"abc\".into()));

    // Exact Wave A mode-aware backslash escape test (`SELECT 'x\' /*!80000 , 1 */ -- ';`):
    // - Default mode: `\'` escapes quote, so `/*!80000` is safely inside the string literal.
    // - NO_BACKSLASH_ESCAPES: `\` is literal, `'` closes the string, and Block B6 executes
    //   `/*!80000 , 1 */` as a second projection column (matching MySQL 8.4.9).
    let exec_after_bs = r"SELECT 'x\' /*!80000 , 1 */ -- ';";
    let mut default_session = Session::new();
    let QueryOutput::Rows { rows, .. } = default_session.execute_one(exec_after_bs).unwrap() else {
        panic!("expected string literal row in default mode");
    };
    assert_eq!(rows[0][0], Value::Text("x' /*!80000 , 1 */ -- ".into()));
    let QueryOutput::Rows {
        rows: no_bs_rows, ..
    } = no_bs_session.execute_one(exec_after_bs).unwrap()
    else {
        panic!("expected 2-column row under NO_BACKSLASH_ESCAPES with executable comment");
    };
    assert_eq!(
        no_bs_rows,
        vec![vec![Value::Text(r"x\".into()), Value::BigInt(1)]]
    );

    // Semicolon inside string never splits statement.
    assert_eq!(
        split_statements("SELECT 'alpha;beta;gamma';", false).len(),
        1
    );
}
