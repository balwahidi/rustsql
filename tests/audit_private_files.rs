//! Only the owner may read the files with the data of all accounts.
#![cfg(unix)]

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use rustsql::{LoopbackServer, ServerConfig};

#[path = "support/wire.rs"]
mod wire;
use wire::{Login, TempDir};

fn rustsql(args: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_rustsql"))
        .args(args)
        .output()
        .unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{args:?}: {error}");
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// The directory and everything in it, with their modes.
fn assert_private(dir: &Path) {
    assert_eq!(mode(dir), 0o700, "{}", dir.display());
    let mut files = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            assert_private(&path);
        } else {
            assert_eq!(mode(&path), 0o600, "{}", path.display());
        }
        files += 1;
    }
    assert!(files > 0, "{} is empty", dir.display());
}

#[test]
fn backups_archives_and_dumps_are_for_their_owner() {
    let dir = TempDir::new("private_files");
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
    let data = path("data");
    let sql_backup = path("backups/sql");
    {
        let config = ServerConfig::new(0, "root", "root", "app")
            .with_data_dir(&data)
            .with_backup_dir(path("backups"));
        let server = LoopbackServer::bind(config).unwrap();
        let mut client = Login::new("root", "root")
            .db("app")
            .connect(server.port())
            .unwrap();
        client.ok("CREATE TABLE t (id INT PRIMARY KEY)");
        client.ok("INSERT INTO t VALUES (1)");
        client.ok("GRANT SUPER ON *.* TO 'root'@'127.0.0.1'");
        client.cell("BACKUP DATABASE TO 'sql'");
    }
    assert_private(sql_backup.as_ref());

    // As a build from before this rule could have left them.
    for file in ["rustsql.db", "rustsql.wal"] {
        fs::set_permissions(Path::new(&data).join(file), Permissions::from_mode(0o644)).unwrap();
    }
    let (backup, archive) = (path("new/backup"), path("archive"));
    rustsql(&[
        "backup",
        "--data-dir",
        &data,
        "--output",
        &backup,
        "--wal-archive-dir",
        &archive,
    ]);
    for made in [&path("new"), &archive] {
        assert_eq!(mode(made.as_ref()), 0o700, "{made}");
    }
    assert_private(backup.as_ref());
    let restored = path("restored");
    rustsql(&[
        "restore",
        "--backup-dir",
        &backup,
        "--target-dir",
        &restored,
    ]);
    assert_private(restored.as_ref());

    let dump = path("dump.sql");
    rustsql(&["dump", "--data-dir", &data, "--output", &dump]);
    assert_eq!(mode(dump.as_ref()), 0o600);
    // The group of a file that is there may be meant.
    fs::set_permissions(&dump, Permissions::from_mode(0o644)).unwrap();
    rustsql(&["dump", "--data-dir", &data, "--output", &dump]);
    assert_eq!(mode(dump.as_ref()), 0o640);
    assert!(fs::read_to_string(&dump).unwrap().contains("CREATE TABLE"));
}
