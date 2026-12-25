//! Index keys of up to 3,072 bytes. The limits, errors and warnings were read from MySQL 8.4; the
//! random rows are compared with the same rows in a table without indexes.

mod ddl_support;

use std::fs;
use std::path::Path;

use ddl_support::*;
use rustsql::{Catalog, Session, SessionConfig, SharedCatalog, Value};

const TOO_LONG: &str = "Specified key was too long; max key length is 3072 bytes";
const RETURNS_TEXT: &str = "Cannot create a functional index on an expression that returns a \
                            BLOB or TEXT. Please consider using CAST.";

/// The part of `SHOW CREATE TABLE` between the columns and the table options.
fn keys_of(s: &mut Session, table: &str) -> String {
    let shown = rows(s, &format!("SHOW CREATE TABLE {table}"));
    let keys: Vec<&str> = shown
        .lines()
        .map(|line| line.trim().trim_end_matches(','))
        .filter(|line| line.contains("KEY `") || line.starts_with("PRIMARY KEY"))
        .collect();
    keys.join(", ")
}

#[test]
fn the_declared_bytes_of_a_key_have_a_limit() {
    on_each_backend("long_limits", |s| {
        for (n, (columns, fits)) in [
            ("v VARCHAR(768), KEY (v)", true),
            ("v VARCHAR(769), KEY (v)", false),
            ("v VARCHAR(768) PRIMARY KEY", true),
            ("v VARCHAR(769) PRIMARY KEY", false),
            ("v VARCHAR(769) UNIQUE", false),
            ("v VARCHAR(700), w VARCHAR(69), PRIMARY KEY (v, w)", false),
            ("v VARCHAR(700), w VARCHAR(68), PRIMARY KEY (v, w)", true),
            ("v VARCHAR(800), KEY (v(768))", true),
            ("v TEXT, KEY (v(769))", false),
            ("v BLOB, KEY (v(3072))", true),
            ("v BLOB, KEY (v(3073))", false),
            ("v VARBINARY(3072) PRIMARY KEY", true),
            ("v VARBINARY(3073) PRIMARY KEY", false),
            ("v VARCHAR(3072) CHARACTER SET latin1, KEY (v)", true),
            ("v VARCHAR(3073) CHARACTER SET ascii, KEY (v)", false),
            ("v VARCHAR(1024) CHARACTER SET utf8mb3, KEY (v)", true),
            ("v VARCHAR(1025) CHARACTER SET utf8mb3, KEY (v)", false),
            // Each type adds the bytes that it takes in a row.
            ("v VARCHAR(767), a INT, KEY (v, a)", true),
            ("v VARCHAR(767), a BIGINT, KEY (v, a)", false),
            ("v VARCHAR(767), a FLOAT, KEY (v, a)", true),
            ("v VARCHAR(767), a DOUBLE, KEY (v, a)", false),
            ("v VARCHAR(767), a YEAR, b DATE, KEY (v, a, b)", true),
            (
                "v VARCHAR(767), a YEAR, b DATE, c TINYINT, KEY (v, a, b, c)",
                false,
            ),
            ("v VARCHAR(767), a TIME, b TINYINT, KEY (v, a, b)", true),
            ("v VARCHAR(767), a TIME(1), b TINYINT, KEY (v, a, b)", false),
            ("v VARCHAR(767), a TIMESTAMP, KEY (v, a)", true),
            (
                "v VARCHAR(766), a DATETIME(3), b TINYINT, KEY (v, a, b)",
                true,
            ),
            ("v VARCHAR(766), a DATETIME(6), KEY (v, a)", true),
            (
                "v VARCHAR(766), a DATETIME(6), b TINYINT, KEY (v, a, b)",
                false,
            ),
            ("v VARCHAR(767), a DECIMAL(9,0), KEY (v, a)", true),
            ("v VARCHAR(767), a DECIMAL(9,2), KEY (v, a)", false),
            ("v VARCHAR(767), a BIT(9), b SMALLINT, KEY (v, a, b)", true),
            (
                "v VARCHAR(767), a BIT(17), b SMALLINT, KEY (v, a, b)",
                false,
            ),
            (
                "v VARCHAR(767), a ENUM('x'), b SET('x','y'), c SMALLINT, KEY (v, a, b, c)",
                true,
            ),
            (
                "v VARCHAR(767), a ENUM('x'), b SET('x','y'), c MEDIUMINT, KEY (v, a, b, c)",
                false,
            ),
            ("v VARCHAR(5000), FULLTEXT KEY (v)", true),
        ]
        .into_iter()
        .enumerate()
        {
            let sql = format!("CREATE TABLE t{n} ({columns})");
            if fits {
                run(s, &sql);
            } else {
                assert_eq!(error(s, &sql), (1071, TOO_LONG.to_owned()), "{sql}");
            }
        }
        let columns: Vec<String> = (0..17).map(|n| format!("c{n} INT")).collect();
        let names: Vec<String> = (0..17).map(|n| format!("c{n}")).collect();
        for kind in ["KEY", "PRIMARY KEY"] {
            let (columns, names) = (columns.join(", "), names.join(", "));
            assert_eq!(
                error(s, &format!("CREATE TABLE p ({columns}, {kind} ({names}))")),
                (
                    1070,
                    "Too many key parts specified; max 16 parts allowed".to_owned()
                )
            );
        }
    });
}

#[test]
fn alter_table_and_create_index_have_the_same_limit() {
    on_each_backend("long_alter", |s| {
        run(
            s,
            "CREATE TABLE t (v VARCHAR(800), w VARCHAR(768), k VARCHAR(10), KEY kw (k, w(700)))",
        );
        run(
            s,
            "INSERT INTO t VALUES (REPEAT('v', 800), REPEAT('w', 768), 'k')",
        );
        for sql in [
            "CREATE INDEX i ON t (v)",
            "CREATE UNIQUE INDEX i ON t (w, k)",
            "ALTER TABLE t ADD KEY (v)",
            "ALTER TABLE t ADD UNIQUE (v)",
            "ALTER TABLE t ADD PRIMARY KEY (v)",
            "ALTER TABLE t ADD x VARCHAR(800) UNIQUE",
            "ALTER TABLE t ADD x VARCHAR(800) PRIMARY KEY",
            "ALTER TABLE t ADD x VARCHAR(800), ADD KEY (x)",
            "ALTER TABLE t MODIFY k VARCHAR(100)",
        ] {
            assert_eq!(error(s, sql), (1071, TOO_LONG.to_owned()), "{sql}");
        }
        assert_eq!(keys_of(s, "t"), "KEY `kw` (`k`,`w`(700))");
        run(s, "ALTER TABLE t ADD PRIMARY KEY (w), MODIFY k VARCHAR(68)");
        run(
            s,
            "ALTER TABLE t DROP PRIMARY KEY, DROP KEY kw, MODIFY w VARCHAR(900)",
        );
        assert_eq!(keys_of(s, "t"), "");

        run(
            s,
            "CREATE TABLE c (v VARCHAR(3000) CHARACTER SET latin1, KEY (v))",
        );
        let wider = "ALTER TABLE c CONVERT TO CHARACTER SET utf8mb4";
        assert_eq!(error(s, wider), (1071, TOO_LONG.to_owned()));
        run(s, "CREATE TEMPORARY TABLE d (v VARCHAR(768), KEY (v))");
        let long = "CREATE TEMPORARY TABLE e (v VARCHAR(769), KEY (v))";
        assert_eq!(error(s, long), (1071, TOO_LONG.to_owned()));
    });
}

#[test]
fn without_strict_mode_a_key_that_is_not_unique_is_cut() {
    on_each_backend("long_cut", |s| {
        run(s, "SET sql_mode = ''");
        let warning = format!("Warning,1071,{TOO_LONG}");
        run(
            s,
            "CREATE TABLE a (v VARCHAR(1000), w VARCHAR(10), KEY k (v), KEY l (w))",
        );
        assert_eq!(warnings(s), warning);
        assert_eq!(keys_of(s, "a"), "KEY `k` (`v`(768)), KEY `l` (`w`)");
        run(
            s,
            "CREATE TABLE b (v VARCHAR(5000) CHARACTER SET latin1, KEY (v), t TEXT, b BLOB)",
        );
        assert_eq!(warnings(s), warning);
        run(s, "CREATE INDEX i ON b (t(900))");
        assert_eq!(warnings(s), warning);
        run(s, "ALTER TABLE b ADD KEY j (b(5000)), ADD KEY l (t(1000))");
        assert_eq!(warnings(s), format!("{warning};{warning}"));
        assert_eq!(
            keys_of(s, "b"),
            "KEY `v` (`v`(3072)), KEY `i` (`t`(768)), KEY `j` (`b`(3072)), KEY `l` (`t`(768))"
        );
        for sql in [
            "CREATE TABLE c (v VARCHAR(1000), w VARCHAR(10), KEY k (v, w))",
            "CREATE TABLE c (v VARCHAR(1000) UNIQUE)",
            "CREATE TABLE c (v VARCHAR(1000) PRIMARY KEY)",
        ] {
            assert_eq!(error(s, sql), (1071, TOO_LONG.to_owned()), "{sql}");
        }
        run(s, "CREATE TABLE d (v VARCHAR(700), KEY k (v))");
        run(s, "INSERT INTO d VALUES (REPEAT('d', 700))");
        run(s, "ALTER TABLE d MODIFY v VARCHAR(900)");
        assert_eq!(warnings(s), warning);
        assert_eq!(keys_of(s, "d"), "KEY `k` (`v`(768))");
        run(
            s,
            "INSERT INTO d VALUES (REPEAT('d', 900)), (CONCAT(REPEAT('d', 899), 'e'))",
        );
        assert_eq!(
            rows(s, "SELECT CHAR_LENGTH(v) FROM d WHERE v = REPEAT('d', 900)"),
            "900"
        );
        run(s, "SET sql_mode = DEFAULT");
        // The prefix is declared now.
        run(s, "ALTER TABLE d MODIFY v VARCHAR(950)");
        assert_eq!(keys_of(s, "d"), "KEY `k` (`v`(768))");
    });
}

#[test]
fn a_prefix_that_is_the_whole_column_is_none() {
    on_each_backend("long_prefix", |s| {
        run(
            s,
            "CREATE TABLE a (v VARCHAR(900), t TEXT, KEY k (v(700)), KEY l (v(500)), KEY m (t(20)))",
        );
        run(s, "ALTER TABLE a MODIFY v VARCHAR(600)");
        assert_eq!(
            keys_of(s, "a"),
            "KEY `k` (`v`), KEY `l` (`v`(500)), KEY `m` (`t`(20))"
        );
        run(s, "ALTER TABLE a MODIFY v INT, MODIFY t VARCHAR(20)");
        assert_eq!(
            keys_of(s, "a"),
            "KEY `k` (`v`), KEY `l` (`v`), KEY `m` (`t`)"
        );
        assert_eq!(error(s, "ALTER TABLE a MODIFY t TEXT").0, 1170);
        run(s, "CREATE TABLE b (v VARCHAR(100), UNIQUE KEY k (v(100)))");
        assert_eq!(keys_of(s, "b"), "UNIQUE KEY `k` (`v`)");
        run(s, "CREATE TABLE c (v VARCHAR(100), UNIQUE KEY k (v(50)))");
        run(s, "INSERT INTO c VALUES (REPEAT('a', 40))");
        run(s, "ALTER TABLE c MODIFY v VARCHAR(45)");
        run(s, "INSERT INTO c VALUES (REPEAT('a', 41))");
        assert_eq!(error(s, "INSERT INTO c VALUES (REPEAT('a', 41))").0, 1062);
    });
}

#[test]
fn an_expression_longer_than_512_characters_is_a_text() {
    on_each_backend("long_expr", |s| {
        for (n, (columns, result)) in [
            ("v VARCHAR(512), KEY ((UPPER(v)))", Ok(())),
            ("v VARCHAR(513), KEY ((UPPER(v)))", Err(3757)),
            (
                "v VARCHAR(513) CHARACTER SET latin1, KEY ((UPPER(v)))",
                Err(3757),
            ),
            ("v VARCHAR(500), KEY ((UPPER(v)), v)", Err(1071)),
            (
                "v VARCHAR(384), w VARCHAR(384), KEY ((LOWER(v)), w)",
                Ok(()),
            ),
            ("v TEXT, KEY ((CAST(v AS CHAR(512))))", Ok(())),
            ("v TEXT, KEY ((CAST(v AS CHAR)))", Err(3757)),
            (
                "v VARCHAR(512), i INT, KEY ((CAST(v AS CHAR)), (CAST(i AS CHAR)))",
                Ok(()),
            ),
            ("v TEXT, KEY ((CAST(v AS CHAR(513))))", Err(3757)),
            ("v TEXT, KEY ((CAST(v AS BINARY(513))))", Err(3757)),
            ("v TEXT, KEY ((MD5(v)), (SHA2(v, 256)))", Ok(())),
            ("v TEXT, KEY ((UPPER(v)))", Err(3757)),
            ("v VARCHAR(20), KEY ((RPAD(v, 512, '0')))", Ok(())),
            ("v VARCHAR(20), KEY ((RPAD(v, 513, '0')))", Err(3757)),
            ("v VARCHAR(20), KEY ((REPEAT(v, 25)))", Ok(())),
            ("v VARCHAR(20), KEY ((REPEAT(v, 26)))", Err(3757)),
            ("v VARCHAR(512), KEY ((REPLACE(v, 'a', 'b')))", Ok(())),
            ("v VARCHAR(400), KEY ((REPLACE(v, 'ab', 'bcd')))", Err(3757)),
            ("v VARCHAR(64), KEY ((HEX(v)))", Ok(())),
            ("v VARCHAR(65), KEY ((HEX(v)))", Err(3757)),
            ("v INT, d DATETIME, KEY ((HEX(v)), (HEX(d)))", Ok(())),
            ("v JSON, KEY ((JSON_TYPE(v)))", Ok(())),
            ("v JSON, KEY ((v->>'$.a'))", Err(3757)),
            ("v JSON, KEY ((v->'$.a'))", Err(3753)),
        ]
        .into_iter()
        .enumerate()
        {
            let sql = format!("CREATE TABLE t{n} ({columns})");
            match result {
                Ok(()) => drop(run(s, &sql)),
                Err(1071) => assert_eq!(error(s, &sql), (1071, TOO_LONG.to_owned())),
                Err(3757) => assert_eq!(error(s, &sql), (3757, RETURNS_TEXT.to_owned())),
                Err(errno) => assert_eq!(error(s, &sql).0, errno),
            }
        }
        run(
            s,
            "INSERT INTO t0 VALUES (REPEAT('a', 512)), (REPEAT('ß', 512)), ('b')",
        );
        assert_eq!(
            rows(
                s,
                "SELECT LEFT(v, 2) FROM t0 WHERE UPPER(v) = REPEAT('A', 512)"
            ),
            "aa"
        );
        run(s, "INSERT INTO t10 VALUES ('a'), ('b')");
        assert_eq!(rows(s, "SELECT v FROM t10 WHERE MD5(v) = MD5('b')"), "b");
    });
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    /// Text of up to `max` characters, most of it the same, so that the ends decide.
    fn text(&mut self, max: usize, chars: &[char]) -> String {
        let len = match self.below(4) {
            0 => self.below(20),
            1 => max,
            _ => max - self.below(max / 3),
        };
        let mut text = vec![chars[self.below(2)]; len];
        for _ in 0..self.below(4) {
            if len > 0 {
                let at = [self.below(len), len - 1][self.below(2)];
                text[at] = chars[self.below(chars.len())];
            }
        }
        text.into_iter().collect()
    }
}

/// Tables `t`, with indexes, and `p`, without; both always get the same rows.
struct Pair<'a> {
    name: &'a str,
    /// The type of the column `v`, and the characters to fill it with.
    column: &'a str,
    max: usize,
    chars: &'a [char],
}

impl Pair<'_> {
    fn value(&self, rng: &mut Rng) -> Value {
        let text = rng.text(self.max, self.chars);
        match self.column.starts_with("VARBINARY") {
            true => Value::Bytes(text.into_bytes().into()),
            false => Value::Text(text),
        }
    }

    fn create(&self, s: &mut Session) {
        let (name, column) = (self.name, self.column);
        run(
            s,
            &format!("CREATE TABLE p{name} (id INT, v {column}, n INT)"),
        );
        run(
            s,
            &format!(
                "CREATE TABLE t{name} (id INT, v {column}, n INT, PRIMARY KEY (id), KEY kv (v))"
            ),
        );
        // The primary key itself is long.
        run(
            s,
            &format!(
                "CREATE TABLE q{name} (id INT, v {column} NOT NULL, n INT, PRIMARY KEY (v), \
                 UNIQUE KEY kn (id))"
            ),
        );
    }

    fn change(&self, s: &mut Session, rng: &mut Rng, id: i32) {
        let name = self.name;
        let value = self.value(rng);
        let mut both = |sql: &str, params: &[Value]| {
            for table in ["p", "t"] {
                let sql = sql.replace("{t}", &format!("{table}{name}"));
                s.execute_with_params(&sql, params).unwrap();
            }
        };
        match rng.below(10) {
            0..6 => both(
                "INSERT INTO {t} VALUES (?, ?, ?)",
                &[Value::Int(id), value.clone(), Value::Int(id % 7)],
            ),
            6 | 7 => both(
                "UPDATE {t} SET v = ? WHERE id = ?",
                &[value.clone(), Value::Int(rng.below(id as usize + 1) as i32)],
            ),
            8 => both(
                "DELETE FROM {t} WHERE id = ?",
                &[Value::Int(rng.below(id as usize + 1) as i32)],
            ),
            _ => both(
                "DELETE FROM {t} WHERE v < ? AND n = 3",
                std::slice::from_ref(&value),
            ),
        }
        let sql = format!("INSERT INTO q{name} VALUES (?, ?, 1) ON DUPLICATE KEY UPDATE n = n + 1");
        s.execute_with_params(&sql, &[Value::Int(id), value])
            .unwrap();
    }

    fn check(&self, s: &mut Session, rng: &mut Rng) {
        let name = self.name;
        let ids = |s: &mut Session, sql: &str, params: &[Value]| match s
            .execute_with_params(sql, params)
            .unwrap()
        {
            rustsql::QueryOutput::Rows { rows, .. } => rows,
            rustsql::QueryOutput::Exec { .. } => panic!("{sql}"),
        };
        for _ in 0..12 {
            let known = format!(
                "SELECT v FROM p{name} ORDER BY id LIMIT {}, 1",
                rng.below(60)
            );
            let mut bounds = Vec::new();
            for _ in 0..2 {
                let found = ids(s, &known, &[]).pop().and_then(|mut row| row.pop());
                bounds.push(match rng.below(3) {
                    0 => self.value(rng),
                    _ => found.unwrap_or_else(|| self.value(rng)),
                });
            }
            for (condition, count) in [("v = ?", 1), ("v >= ? AND v < ?", 2), ("v > ?", 1)] {
                let result = |s: &mut Session, table: &str| {
                    let sql = format!("SELECT id, v FROM {table} WHERE {condition} ORDER BY id");
                    ids(s, &sql, &bounds[..count])
                };
                let expected = result(s, &format!("p{name}"));
                let found = result(s, &format!("t{name} FORCE INDEX (kv)"));
                assert!(found == expected, "{name}: {condition}");
            }
        }
        for order in ["v, id", "v DESC, id DESC"] {
            let of = |table: &str| format!("SELECT id FROM {table} ORDER BY {order}");
            let expected = ids(s, &of(&format!("p{name}")), &[]);
            assert_eq!(
                ids(s, &of(&format!("t{name} FORCE INDEX (kv)")), &[]),
                expected
            );
        }
        // Each value once, found by the long primary key.
        for row in ids(s, &format!("SELECT v, id FROM q{name}"), &[]) {
            let sql = format!("SELECT id FROM q{name} WHERE v = ?");
            assert_eq!(ids(s, &sql, &row[..1]), [[row[1].clone()]]);
        }
        let grouped = format!("SELECT COUNT(*), COUNT(DISTINCT v) FROM q{name}");
        let counts = ids(s, &grouped, &[]).remove(0);
        assert_eq!(counts[0], counts[1], "{name}");
    }
}

const PAIRS: [Pair<'static>; 5] = [
    Pair {
        name: "ci",
        column: "VARCHAR(768) COLLATE utf8mb4_0900_ai_ci",
        max: 768,
        chars: &['a', 'b', 'A', 'é', '😀', ' ', '\0'],
    },
    // The longest keys of all: 'ΐ' has a base letter and two marks.
    Pair {
        name: "cs",
        column: "VARCHAR(768) COLLATE utf8mb4_0900_as_cs",
        max: 768,
        chars: &['ΐ', 'Ϊ', 'a', 'A', 'á', '\0'],
    },
    Pair {
        name: "bin",
        column: "VARCHAR(768) COLLATE utf8mb4_bin",
        max: 768,
        chars: &['😀', '😁', 'a', '\0'],
    },
    Pair {
        name: "latin",
        column: "VARCHAR(3072) CHARACTER SET latin1",
        max: 3072,
        chars: &['a', 'é', 'É', 'b', ' '],
    },
    Pair {
        name: "bytes",
        column: "VARBINARY(3072)",
        max: 3072,
        chars: &['\0', '\u{1}', 'a', '\u{7f}'],
    },
];

#[test]
fn random_long_values_are_found_by_their_index() {
    on_each_backend("long_random", |s| {
        let mut rng = Rng(0x1234_5678_9ABC);
        for pair in &PAIRS {
            pair.create(s);
            for id in 0..70 {
                pair.change(s, &mut rng, id);
            }
            pair.check(s, &mut rng);
        }
    });
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn verify(catalog: &SharedCatalog) {
    let mut catalog = catalog.lock();
    catalog.verify_integrity().unwrap();
}

/// After each round the database is opened a second time from a copy of its files, as after a crash,
/// and then closed and opened again.
#[test]
fn long_keys_survive_a_crash_and_a_restart() {
    let dir = TempDir::new("long_reopen");
    let mut rng = Rng(0xFEED_F00D);
    let mut next_id = 0;
    for round in 0..4 {
        let catalog = shared(&dir);
        let mut s = session(&catalog);
        for pair in &PAIRS {
            if round == 0 {
                pair.create(&mut s);
            }
            // One transaction that is rolled back and one that is committed.
            run(&mut s, "START TRANSACTION");
            for id in 0..5 {
                pair.change(&mut s, &mut rng, 10_000 + id);
            }
            run(&mut s, "ROLLBACK");
            run(&mut s, "START TRANSACTION");
            for id in next_id..next_id + 20 {
                pair.change(&mut s, &mut rng, id);
            }
            run(&mut s, "COMMIT");
        }
        next_id += 20;
        let copy = TempDir::new("long_crash");
        copy_dir(&dir.0, &copy.0);
        let crashed = shared(&copy);
        verify(&crashed);
        let mut after = session(&crashed);
        for pair in &PAIRS {
            pair.check(&mut after, &mut rng);
        }
        for table in ["p", "t", "q"] {
            for pair in &PAIRS {
                let sql = format!("SELECT * FROM {table}{} ORDER BY id", pair.name);
                assert!(rows(&mut after, &sql) == rows(&mut s, &sql), "{sql}");
            }
        }
        drop((s, after));
        verify(&catalog);
    }
    let mut s = session(&shared(&dir));
    for pair in &PAIRS {
        pair.check(&mut s, &mut rng);
        let name = pair.name;
        run(
            &mut s,
            &format!("ALTER TABLE t{name} DROP KEY kv, ADD KEY kv (v(700), id)"),
        );
        pair.check(&mut s, &mut rng);
        run(&mut s, &format!("TRUNCATE TABLE q{name}"));
        run(&mut s, &format!("DROP TABLE t{name}"));
    }
    drop(s);
    verify(&shared(&dir));
}

/// Another session waits for the row lock of a long key.
#[test]
fn a_unique_long_key_is_unique_between_transactions() {
    let dir = TempDir::new("long_unique");
    let catalog = shared(&dir);
    let (mut a, mut b) = (session(&catalog), session(&catalog));
    run(
        &mut a,
        "CREATE TABLE t (id INT PRIMARY KEY, v VARBINARY(3072) UNIQUE)",
    );
    // The keys differ behind the bytes that an index page has of them.
    run(
        &mut a,
        "INSERT INTO t VALUES (1, CONCAT(REPEAT(0x00, 3071), 'a'))",
    );
    run(&mut a, "BEGIN");
    run(
        &mut a,
        "INSERT INTO t VALUES (2, CONCAT(REPEAT(0x00, 3071), 'b'))",
    );
    run(&mut b, "SET innodb_lock_wait_timeout = 1");
    run(
        &mut b,
        "INSERT INTO t VALUES (3, CONCAT(REPEAT(0x00, 3071), 'c'))",
    );
    let same = "INSERT INTO t VALUES (4, CONCAT(REPEAT(0x00, 3071), 'b'))";
    assert_eq!(error(&mut b, same).0, 1205);
    run(&mut a, "COMMIT");
    assert_eq!(error(&mut b, same).0, 1062);
    assert_eq!(
        rows(
            &mut b,
            "SELECT id FROM t WHERE v > REPEAT(0x00, 3072) ORDER BY v DESC"
        ),
        "3;2;1"
    );
}

#[test]
fn a_session_with_its_own_file_reopens_long_keys() {
    let dir = TempDir::new("long_owned");
    let open = || {
        let catalog = Catalog::open(dir.0.to_str().unwrap()).unwrap();
        Session::with_owned_catalog(SessionConfig::default(), catalog)
    };
    let mut rng = Rng(99);
    let mut s = open();
    PAIRS[1].create(&mut s);
    for id in 0..40 {
        PAIRS[1].change(&mut s, &mut rng, id);
    }
    drop(s);
    PAIRS[1].check(&mut open(), &mut rng);
}

/// Some characters weigh as much as many others. A key of such a text ends with a hash, which is no
/// end of a range, so the condition has to be tested for each row.
#[test]
fn a_shortened_key_does_not_widen_a_range() {
    on_each_backend("long_shortened", |s| {
        let columns = "n INT, v VARCHAR(60) COLLATE utf8mb4_0900_ai_ci";
        for (table, key) in [
            ("p", ", PRIMARY KEY (v)"),
            ("k", ", KEY (v)"),
            ("e", ", KEY ((LOWER(v)))"),
            ("plain", ""),
        ] {
            run(s, &format!("CREATE TABLE {table} ({columns}{key})"));
            for (n, start) in ["a", "b", "c", "d"].iter().enumerate() {
                let long = "\u{FDFA}".repeat(50);
                run(
                    s,
                    &format!(
                        "INSERT INTO {table} VALUES ({n}, '{start}'), ({n} + 10, '{start}{long}')"
                    ),
                );
            }
        }
        let end = format!("b{}", "\u{FDFA}".repeat(50));
        for condition in ["< ?", "<= ?", "> ?", ">= ?", "= ?", "BETWEEN 'a' AND ?"] {
            let condition = condition.replace('?', &format!("'{end}'"));
            for (select, rest) in [
                ("COUNT(*)", ""),
                ("n", "ORDER BY n LIMIT 3"),
                ("LEFT(v, 1)", "ORDER BY v LIMIT 3"),
            ] {
                let sql =
                    |table, v| format!("SELECT {select} FROM {table} WHERE {v} {condition} {rest}");
                let expected = rows(s, &sql("plain", "v"));
                for (table, v) in [("p", "v"), ("k", "v"), ("e", "LOWER(v)")] {
                    assert_eq!(
                        rows(s, &sql(table, v)),
                        expected,
                        "{table} {condition} {rest}"
                    );
                }
            }
        }
    });
}

/// The end of a shortened key says nothing about the order of the texts, so neither the order nor the
/// first rows of a `LIMIT` come from an index then.
#[test]
fn a_shortened_key_does_not_change_an_order() {
    let long = |start: &str, end: &str| format!("{start}{}{end}", "\u{FDFA}".repeat(50));
    let mut texts: Vec<String> = ["", "a", "ab", "b", "z"].map(str::to_owned).to_vec();
    for start in ["", "a", "b"] {
        // The first one is shorter than the others, which have a shortened key.
        texts.push(format!("{start}{}", "\u{FDFA}".repeat(7)));
        texts.push(format!("{start}{}zz", "\u{FDFA}".repeat(7)));
        for end in ["", "a", "b", "c", "d", "e", "f"] {
            texts.push(long(start, end));
        }
    }
    let count = texts.len();
    let statements = [
        "SELECT n FROM t ORDER BY v",
        "SELECT n FROM t ORDER BY v DESC",
        "SELECT n, v FROM t ORDER BY v LIMIT 4",
        "SELECT n FROM t ORDER BY v DESC LIMIT 7, 5",
        "SELECT n FROM t WHERE v > 'a' ORDER BY v LIMIT 5",
        "SELECT n FROM t WHERE v BETWEEN 'a' AND 'b' ORDER BY v DESC LIMIT 5",
        "SELECT n FROM t WHERE v > 'a' ORDER BY v",
        "SELECT n FROM t WHERE g = 1 ORDER BY v LIMIT 5",
        "SELECT MIN(v), MAX(v) FROM t WHERE v > 'b'",
        "SELECT MAX(v) FROM t WHERE v < 'b'",
        "SELECT MIN(v) FROM t WHERE g = 1 AND v > 'ab'",
        "SELECT DISTINCT v FROM t ORDER BY v LIMIT 9",
        "SELECT v, COUNT(*) FROM t GROUP BY v ORDER BY v DESC LIMIT 9",
        "SELECT x.n FROM t x JOIN plain y ON x.n = y.n ORDER BY x.v LIMIT 9",
        "SELECT x.n FROM t x LEFT JOIN plain y ON x.n = y.n ORDER BY x.v DESC LIMIT 9",
        "SELECT o.n, (SELECT i.n FROM t i WHERE i.v > o.v ORDER BY i.v LIMIT 1) FROM plain o \
         ORDER BY o.n",
        "SELECT n, ROW_NUMBER() OVER (ORDER BY v) FROM t ORDER BY n",
        "SELECT n FROM t ORDER BY v LIMIT 9 FOR UPDATE",
    ];
    let compare = |s: &mut Session| {
        for sql in statements {
            let of = |table: &str, v: &str| {
                sql.replace("FROM t ", &format!("FROM {table} "))
                    .replace("BY v", &format!("BY {v}"))
                    .replace("WHERE v", &format!("WHERE {v}"))
            };
            let expected = rows(s, &of("plain", "v"));
            for (table, v) in [("p", "v"), ("k", "v"), ("g", "v"), ("e", "LOWER(v)")] {
                // With `GROUP BY LOWER(v)` there is no `v` to select.
                if table != "e" || !sql.contains("GROUP BY") && !sql.contains("DISTINCT") {
                    assert_eq!(rows(s, &of(table, v)), expected, "{}", of(table, v));
                }
            }
        }
    };
    on_each_backend("long_order", |s| {
        let columns = "n INT, g INT, v VARCHAR(60) COLLATE utf8mb4_0900_ai_ci";
        for (table, key) in [
            ("p", ", PRIMARY KEY (v)"),
            ("k", ", PRIMARY KEY (n), KEY (v)"),
            ("g", ", KEY (g, v), KEY (v, n)"),
            ("e", ", KEY ((LOWER(v)))"),
            ("plain", ""),
        ] {
            run(s, &format!("CREATE TABLE {table} ({columns}{key})"));
            for i in 0..count {
                // Not in the order of the texts.
                let n = i * 7 % count;
                let sql = format!("INSERT INTO {table} VALUES ({n}, {n} % 2, '{}')", texts[n]);
                run(s, &sql);
            }
        }
        // As MySQL 8.4 gives them.
        let in_order = [
            0, 1, 2, 14, 15, 16, 17, 18, 19, 20, 21, 22, 3, 23, 24, 25, 26, 27, 28, 29, 30, 31, 4,
            5, 6, 7, 8, 9, 10, 11, 12, 13,
        ];
        let lines = |numbers: &[i32]| {
            let numbers: Vec<String> = numbers.iter().map(i32::to_string).collect();
            numbers.join(";")
        };
        for table in ["p", "k", "g", "plain"] {
            let sql = format!("SELECT n FROM {table} ORDER BY v");
            assert_eq!(rows(s, &sql), lines(&in_order), "{table}");
            let sql = format!("SELECT n FROM {table} ORDER BY v LIMIT 14, 8");
            assert_eq!(rows(s, &sql), lines(&in_order[14..22]), "{table}");
        }
        compare(s);
        // With changes that only this transaction sees.
        run(s, "BEGIN");
        for table in ["p", "k", "g", "e", "plain"] {
            run(s, &format!("DELETE FROM {table} WHERE n % 5 = 0"));
            run(s, &format!("UPDATE {table} SET g = 1 - g WHERE n % 3 = 0"));
        }
        compare(s);
        for order in ["v LIMIT 5", "v DESC LIMIT 5"] {
            for table in ["p", "k", "g", "plain"] {
                run(s, &format!("UPDATE {table} SET g = 7 ORDER BY {order}"));
                run(s, &format!("DELETE FROM {table} ORDER BY {order}"));
            }
        }
        let all = |table| format!("SELECT n, g FROM {table} ORDER BY n");
        let expected = rows(s, &all("plain"));
        for table in ["p", "k", "g"] {
            assert_eq!(rows(s, &all(table)), expected, "{table}");
        }
        run(s, "ROLLBACK");
    });
}

/// Texts of usual length keep the order of the index, so that a `LIMIT` reads a few pages only.
#[test]
fn usual_texts_are_read_in_the_order_of_their_index() {
    let dir = TempDir::new("long_usual");
    let catalog = shared(&dir);
    let s = &mut session(&catalog);
    let v = "v VARCHAR(60) COLLATE utf8mb4_0900_ai_ci";
    run(
        s,
        &format!("CREATE TABLE k (n INT PRIMARY KEY, g INT, {v}, KEY (v), KEY (g, v))"),
    );
    run(
        s,
        &format!("CREATE TABLE p ({v} PRIMARY KEY, n INT, x VARCHAR(200))"),
    );
    for from in (0..6000).step_by(500) {
        let name = |n: i32| format!("Zoë {:05} of the café", n * 7 % 6000);
        let of_k: Vec<String> = (from..from + 500)
            .map(|n| format!("({n}, {}, '{}')", n % 3, name(n)))
            .collect();
        run(s, &format!("INSERT INTO k VALUES {}", of_k.join(", ")));
        let of_p: Vec<String> = (from..from + 500)
            .map(|n| format!("('{}', {n}, REPEAT('x', 200))", name(n)))
            .collect();
        run(s, &format!("INSERT INTO p VALUES {}", of_p.join(", ")));
    }
    let mut pages = |sql: &str| {
        let read = || {
            let pager = catalog.pager_metrics().unwrap();
            pager.cache_hits + pager.cache_misses
        };
        let before = read();
        let found = rows(s, sql);
        assert!(!found.is_empty());
        read() - before
    };
    let all = pages("SELECT n FROM p ORDER BY x, v");
    for sql in [
        "SELECT n FROM k ORDER BY v LIMIT 5",
        "SELECT n FROM k ORDER BY v DESC LIMIT 5",
        "SELECT n FROM k WHERE v > 'Zoe 03' ORDER BY v LIMIT 5",
        "SELECT n FROM k WHERE g = 1 ORDER BY v LIMIT 5",
        "SELECT MIN(v), MAX(v) FROM k",
        "SELECT DISTINCT v FROM k ORDER BY v LIMIT 5",
        "SELECT n FROM p ORDER BY v LIMIT 5",
        "SELECT n FROM p ORDER BY v LIMIT 5 FOR UPDATE",
        "SELECT p.n FROM p JOIN k ON p.n = k.n ORDER BY p.v LIMIT 5",
    ] {
        let few = pages(sql);
        assert!(few * 4 < all, "{sql}: {few} of {all} pages");
    }
}
