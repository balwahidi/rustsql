//! Audit regressions for operations: dump and import, startup checks, shutdown, logging,
//! page checksums, WAL archive verification, spill cleanup and AUTO_INCREMENT after a restart.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustsql::{QueryOutput, Session, export_logical_sql_from_dir, import_logical_sql};

// ============================================================================
// Temporary directories and in-process sessions
// ============================================================================

static SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rustsql_audit_ops_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(session: &mut Session, sql: &str) {
    if let Err(err) = session.execute_one(sql) {
        panic!("{sql}\n  -> {err}");
    }
}

fn rows(session: &mut Session, sql: &str) -> Vec<String> {
    match session.execute_one(sql) {
        Ok(QueryOutput::Rows { rows, .. }) => rows.iter().map(|r| format!("{r:?}")).collect(),
        other => panic!("{sql}\n  -> {other:?}"),
    }
}

/// Dumps `source`, imports the dump into an empty directory and checks that every query gives the
/// same rows there. Returns the dump text.
fn dump_and_import(tmp: &TempDir, source: &Path, queries: &[&str]) -> String {
    let dump = export_logical_sql_from_dir(source).unwrap();
    let target = tmp.join("imported");
    {
        let mut session = Session::open(&target).unwrap();
        if let Err(err) = import_logical_sql(&mut session, &dump) {
            panic!("import failed: {err}\n{dump}");
        }
    }
    let mut a = Session::open(source).unwrap();
    let mut b = Session::open(&target).unwrap();
    for sql in queries {
        assert_eq!(rows(&mut a, sql), rows(&mut b, sql), "{sql}\n{dump}");
    }
    dump
}

// ============================================================================
// 1. Dumps of self-referencing tables and foreign key cycles
// ============================================================================

#[test]
fn dump_of_self_referencing_and_cyclic_foreign_keys_imports() {
    let tmp = TempDir::new("fk");
    let source = tmp.join("source");
    {
        let mut s = Session::open(&source).unwrap();
        for sql in [
            // A child row with a smaller key than its parent: any key order is wrong.
            "CREATE TABLE tree (id INT PRIMARY KEY, parent_id INT, FOREIGN KEY (parent_id) REFERENCES tree(id))",
            "INSERT INTO tree VALUES (3, NULL)",
            "INSERT INTO tree VALUES (2, 3)",
            "INSERT INTO tree VALUES (1, 2)",
            // Self reference to a unique key that is not the primary key.
            "CREATE TABLE code (id INT PRIMARY KEY, code INT NOT NULL, up INT, UNIQUE KEY uq (code), \
             FOREIGN KEY (up) REFERENCES code(code))",
            "INSERT INTO code VALUES (2, 20, NULL)",
            "INSERT INTO code VALUES (1, 10, 20)",
            // A cycle between two tables, with rows that point at each other.
            "CREATE TABLE cyc_a (id INT PRIMARY KEY, b_id INT)",
            "CREATE TABLE cyc_b (id INT PRIMARY KEY, a_id INT, FOREIGN KEY (a_id) REFERENCES cyc_a(id))",
            "ALTER TABLE cyc_a ADD CONSTRAINT fk_a_b FOREIGN KEY (b_id) REFERENCES cyc_b(id) ON DELETE SET NULL",
            "INSERT INTO cyc_a VALUES (1, NULL)",
            "INSERT INTO cyc_b VALUES (1, 1)",
            "UPDATE cyc_a SET b_id = 1",
            // A cycle across two databases.
            "CREATE DATABASE other",
            "CREATE TABLE other.peer (id INT PRIMARY KEY, x INT)",
            "CREATE TABLE home (id INT PRIMARY KEY, peer INT, FOREIGN KEY (peer) REFERENCES other.peer(id))",
            "ALTER TABLE other.peer ADD CONSTRAINT fk_back FOREIGN KEY (x) REFERENCES `default`.home(id)",
            "INSERT INTO other.peer VALUES (7, NULL)",
            "INSERT INTO home VALUES (1, 7)",
            "UPDATE other.peer SET x = 1",
        ] {
            run(&mut s, sql);
        }
    }
    let dump = dump_and_import(
        &tmp,
        &source,
        &[
            "SELECT * FROM tree ORDER BY id",
            "SELECT * FROM code ORDER BY id",
            "SELECT * FROM cyc_a",
            "SELECT * FROM cyc_b",
            "SELECT * FROM home",
            "SELECT * FROM other.peer",
            "SHOW CREATE TABLE tree",
            "SHOW CREATE TABLE cyc_a",
            "SHOW CREATE TABLE other.peer",
        ],
    );
    assert!(dump.contains("FOREIGN_KEY_CHECKS=0"), "{dump}");

    // The import leaves foreign key checks on for its caller, and the constraints hold.
    let mut b = Session::open(tmp.join("imported")).unwrap();
    for sql in [
        "INSERT INTO tree VALUES (9, 99)",
        "INSERT INTO cyc_a VALUES (2, 99)",
        "DELETE FROM other.peer",
    ] {
        assert!(b.execute_one(sql).is_err(), "{sql}");
    }
}
