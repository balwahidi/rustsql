//! Rows without their parent row, which `SET foreign_key_checks = 0` allows, are reported by
//! backups and restores and do not stop them. Damaged files still do.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use rustsql::{
    Catalog, PersistentStoreConfig, QueryOutput, Session, SessionConfig, SharedCatalog,
    integrity_check,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("rustsql_broken_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn arg(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn rows(s: &mut Session, sql: &str) -> Vec<Vec<String>> {
    match s.execute_one(sql).unwrap_or_else(|e| panic!("{sql}: {e}")) {
        QueryOutput::Rows { rows, .. } => rows
            .iter()
            .map(|row| row.iter().map(ToString::to_string).collect())
            .collect(),
        QueryOutput::Exec { .. } => Vec::new(),
    }
}

fn open(dir: &str, archive: &str) -> Session {
    let config = PersistentStoreConfig {
        wal_archive_dir: Some(archive.into()),
        ..PersistentStoreConfig::default()
    };
    let catalog = SharedCatalog::from_catalog(Catalog::open_with_config(dir, config).unwrap());
    Session::with_shared_catalog(SessionConfig::default(), catalog)
}

/// The output of a command that has to succeed.
fn rustsql(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_rustsql"))
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {text}{err}");
    text
}

fn child_rows(dir: &str) -> Vec<Vec<String>> {
    let mut s = Session::open(Path::new(dir)).unwrap();
    rows(&mut s, "SELECT id, parent FROM c ORDER BY id")
}

#[test]
fn rows_without_a_parent_do_not_stop_backups_or_restores() {
    let tmp = TempDir::new("rows");
    let [data, archive, before] = ["data", "archive", "before"].map(|name| tmp.arg(name));
    let mut s = open(&data, &archive);
    for sql in [
        "CREATE TABLE p (id INT PRIMARY KEY)",
        "CREATE TABLE c (id INT PRIMARY KEY, parent INT, CONSTRAINT c_p FOREIGN KEY (parent) REFERENCES p (id))",
        "INSERT INTO p VALUES (1)",
        "INSERT INTO c VALUES (1, 1), (2, NULL)",
    ] {
        rows(&mut s, sql);
    }
    drop(s);
    let clean = rustsql(&["backup", "--data-dir", &data, "--output", &before]);
    assert!(!clean.contains("warning"), "{clean}");

    let mut s = open(&data, &archive);
    rows(&mut s, "SET foreign_key_checks = 0");
    rows(&mut s, "INSERT INTO c VALUES (3, 998), (4, 999)");
    let all = [["1", "1"], ["2", "NULL"], ["3", "998"], ["4", "999"]];
    let warning = "foreign key 'c_p' of c: 2 row(s) without a parent row (parent) -> p (id)";

    // The running server.
    let hot = tmp.arg("hot");
    rows(&mut s, &format!("BACKUP DATABASE TO '{hot}'"));
    let warnings = rows(&mut s, "SHOW WARNINGS");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0][2].contains(warning), "{warnings:?}");
    drop(s);

    // The stopped one.
    let cold = tmp.arg("cold");
    let text = rustsql(&["backup", "--data-dir", &data, "--output", &cold]);
    assert!(text.contains(&format!("warning: {warning}")), "{text}");

    for backup in [&hot, &cold] {
        let target = format!("{backup}-restored");
        for text in [
            rustsql(&["verify", "--backup-dir", backup]),
            rustsql(&["restore", "--backup-dir", backup, "--target-dir", &target]),
        ] {
            assert!(text.contains("fk_integrity_ok: false"), "{text}");
            assert!(text.contains("\nverified: true"), "{text}");
            assert!(text.contains(&format!("warning: {warning}")), "{text}");
        }
        assert_eq!(child_rows(&target), all);
    }

    // The earlier backup and the log since then.
    let target = tmp.arg("pitr");
    let wal = format!("{data}/rustsql.wal");
    let text = rustsql(&[
        "restore",
        "--backup-dir",
        &before,
        "--target-dir",
        &target,
        "--wal-archive",
        &archive,
        "--live-wal",
        &wal,
    ]);
    assert!(text.contains(&format!("warning: {warning}")), "{text}");
    assert_eq!(child_rows(&target), all);

    // A replica starts from such a backup too.
    let target = tmp.arg("replica");
    let text = rustsql(&[
        "replica-init",
        "--backup-dir",
        &hot,
        "--target-dir",
        &target,
    ]);
    assert!(text.contains(&format!("warning: {warning}")), "{text}");

    // The check of the data itself still fails.
    assert!(integrity_check(&data).is_err());
}

#[test]
fn a_missing_parent_table_does_not_stop_a_backup() {
    let tmp = TempDir::new("table");
    let [data, archive, hot] = ["data", "archive", "hot"].map(|name| tmp.arg(name));
    let mut s = open(&data, &archive);
    rows(&mut s, "SET foreign_key_checks = 0");
    rows(
        &mut s,
        "CREATE TABLE c (id INT PRIMARY KEY, parent INT, CONSTRAINT c_p FOREIGN KEY (parent) REFERENCES p (id))",
    );
    rows(&mut s, "INSERT INTO c VALUES (1, 1)");
    rows(&mut s, &format!("BACKUP DATABASE TO '{hot}'"));
    let warnings = rows(&mut s, "SHOW WARNINGS");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0][2].contains("the parent table is missing"),
        "{warnings:?}"
    );
    let text = rustsql(&["verify", "--backup-dir", &hot]);
    assert!(text.contains("the parent table is missing"), "{text}");
}

#[test]
fn a_damaged_backup_is_still_refused() {
    let tmp = TempDir::new("damage");
    let [data, archive, hot] = ["data", "archive", "hot"].map(|name| tmp.arg(name));
    let mut s = open(&data, &archive);
    rows(&mut s, "CREATE TABLE t (id INT PRIMARY KEY)");
    rows(&mut s, "INSERT INTO t VALUES (1)");
    rows(&mut s, &format!("BACKUP DATABASE TO '{hot}'"));
    let file = Path::new(&hot).join("rustsql.db");
    let mut bytes = fs::read(&file).unwrap();
    let last = bytes.len() - 100;
    bytes[last] ^= 1;
    fs::write(&file, bytes).unwrap();
    assert!(rustsql::verify_backup(&hot).is_err());
}
