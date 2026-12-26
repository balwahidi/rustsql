//! The client half of `strace_disk.py`, which copies it to `tests/` for one run. Not part of the
//! test suite. With `DISK_TRACE_PORT` it only sends the workload to that server. With
//! `DISK_TRACE_ROOT` it also runs the server itself, watches what goes through
//! `rustsql::storage::disk` and writes that to `<root>.ops`.

#[path = "support/wire.rs"]
mod wire;

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustsql::storage::disk::{self, DiskObserver, FileId, Op};
use rustsql::{LoopbackServer, ServerConfig};

/// The statements of one start of the server.
fn workload(port: u16, part: &str) {
    let mut client = wire::Login::new("app", "auditpass")
        .db("app_db")
        .connect(port)
        .expect("log in");
    let statements: &[&str] = match part {
        "1" => &[
            "CREATE TABLE t (id INT PRIMARY KEY, k INT NOT NULL, v LONGTEXT, KEY k_idx (k))",
            "INSERT INTO t VALUES (1, 1, 'one'), (2, 2, 'two')",
            "INSERT INTO t VALUES (3, 3, REPEAT('x', 300000))",
            "UPDATE t SET v = 'changed' WHERE id = 1",
            "DELETE FROM t WHERE id = 2",
            "BEGIN",
            "INSERT INTO t VALUES (4, 4, 'rolled back')",
            "ROLLBACK",
            "ALTER TABLE t ADD COLUMN c INT",
            "CREATE INDEX c_idx ON t (c)",
            "CREATE USER u IDENTIFIED BY 'p'",
            "GRANT SELECT ON app_db.* TO u",
            "SET PERSIST local_infile = ON",
            "GRANT SUPER ON *.* TO 'app'@'127.0.0.1'",
            "BACKUP DATABASE TO 'b1'",
        ],
        _ => &[
            "INSERT INTO t VALUES (5, 5, 'after a restart', 5)",
            "DROP INDEX c_idx ON t",
            "CREATE TABLE u (id INT PRIMARY KEY)",
            "DROP TABLE u",
            "RESET PERSIST",
            "DROP USER u",
        ],
    };
    for sql in statements {
        client.ok(sql);
    }
}

#[derive(Default)]
struct Trace {
    /// What each open file is called now.
    names: HashMap<FileId, PathBuf>,
    ops: Vec<String>,
}

struct Watch {
    root: PathBuf,
    trace: Mutex<Trace>,
}

impl DiskObserver for Watch {
    fn after(&self, _: u64, op: &Op<'_>, ok: bool) {
        if !ok {
            return;
        }
        let mut trace = self.trace.lock().unwrap();
        let short = |path: &Path| match path.strip_prefix(&self.root).unwrap_or(path) {
            path if path.as_os_str().is_empty() => ".".to_owned(),
            path => path.display().to_string(),
        };
        let named = |trace: &Trace, file: &FileId, path: &Path| {
            let known = trace.names.get(file);
            short(known.map_or(path, PathBuf::as_path))
        };
        let line = match op {
            Op::Create { path, file } => {
                if let Some(id) = file {
                    trace.names.insert(*id, path.to_path_buf());
                }
                format!("create {}", short(path))
            }
            Op::Write {
                path, file, data, ..
            } => format!("write {} {}", named(&trace, file, path), data.len()),
            Op::SetLen { path, file, len } => {
                format!("truncate {} {len}", named(&trace, file, path))
            }
            Op::Sync { path, file, .. } => format!("sync {}", named(&trace, file, path)),
            Op::SyncDir { path } => format!("sync {}", short(path)),
            Op::Rename { from, to } => {
                for name in trace.names.values_mut() {
                    if let Ok(rest) = name.strip_prefix(from) {
                        *name = match rest.as_os_str().is_empty() {
                            true => to.to_path_buf(),
                            false => to.join(rest),
                        };
                    }
                }
                format!("rename {} {}", short(from), short(to))
            }
            Op::Remove { path } => format!("unlink {}", short(path)),
            Op::Mkdir { path } => format!("mkdir {}", short(path)),
            Op::Rmdir { path } => format!("rmdir {}", short(path)),
        };
        trace.ops.push(line);
    }
}

#[test]
fn run() -> io::Result<()> {
    let part = std::env::var("DISK_TRACE_PART").unwrap_or_default();
    if let Ok(port) = std::env::var("DISK_TRACE_PORT") {
        workload(port.parse().expect("DISK_TRACE_PORT"), &part);
        return Ok(());
    }
    let root = PathBuf::from(std::env::var("DISK_TRACE_ROOT").expect("run strace_disk.py"));
    let root = root.canonicalize()?;
    let watch = Arc::new(Watch {
        root: root.clone(),
        trace: Mutex::default(),
    });
    let watching = disk::observe(&root, watch.clone())?;
    for part in ["1", "2"] {
        // As `rustsql serve` sets it up with the flags of the script.
        let config = ServerConfig::new(0, "app", "auditpass", "app_db")
            .with_data_dir(root.join("data"))
            .with_backup_dir(root.join("backup"))
            .with_wal_archive_dir(root.join("archive"));
        let mut server = LoopbackServer::bind(config)?;
        workload(server.port(), part);
        server.shutdown_gracefully().expect("shut down");
    }
    drop(watching);
    let mut ops = watch.trace.lock().unwrap().ops.join("\n");
    ops.push_str(&format!("\n# pid {}\n", std::process::id()));
    std::fs::write(root.with_extension("ops"), ops)
}
