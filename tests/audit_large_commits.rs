//! A commit of many pages goes to the log in several writes: a crash or a full disk between two
//! of them must leave nothing of it.
#![forbid(unsafe_code)]

use std::io;

use rustsql::{
    Catalog, FaultDiskBackend, PersistentStore, PersistentStoreConfig, QueryOutput, Session,
    SessionConfig, Value,
};

fn open(disk: &FaultDiskBackend) -> Session {
    let (pages, log) = disk.new_handles();
    let config = PersistentStoreConfig::default();
    let (store, _) =
        PersistentStore::open_with_stores(Box::new(pages), Box::new(log), config).unwrap();
    Session::with_owned_catalog(
        SessionConfig::default(),
        Catalog::from_persistent_store(store),
    )
}

/// The number of rows and the bytes in them, of a store whose pages are intact.
fn contents(session: &mut Session) -> (i64, i64) {
    session
        .with_catalog_mut(|catalog| catalog.verify_integrity().unwrap())
        .unwrap();
    let sql = "SELECT COUNT(*), CAST(SUM(LENGTH(s)) AS SIGNED) FROM t";
    let QueryOutput::Rows { rows, .. } = session.execute_one(sql).unwrap() else {
        panic!("no rows");
    };
    let number = |value: &Value| value.to_string().parse().unwrap();
    (number(&rows[0][0]), number(&rows[0][1]))
}

/// 12 MB, which are three writes.
const LARGE: &str = "INSERT INTO t WITH RECURSIVE r (i) AS (SELECT 2 UNION ALL SELECT i + 1 FROM r WHERE i < 13) SELECT i, REPEAT('x', 1000000) FROM r";

#[test]
fn a_large_commit_is_in_the_log_as_a_whole_or_not_at_all() {
    let disk = FaultDiskBackend::new();
    let mut session = open(&disk);
    session
        .execute_one("CREATE TABLE t (id INT PRIMARY KEY, s LONGTEXT)")
        .unwrap();
    session
        .execute_one("INSERT INTO t VALUES (1, 'a')")
        .unwrap();
    let before = (1, 1);
    assert_eq!(contents(&mut session), before);

    // The disk is full at the first, the second and the third write.
    for written in 0..3 {
        disk.arm_short_wal_append(written, 5000, io::ErrorKind::StorageFull);
        let error = session.execute_one(LARGE).unwrap_err();
        assert!(error.message.contains("full"), "{error:?}");
        assert_eq!(contents(&mut session), before, "{written}");
    }
    let log_before = disk.durable_wal_bytes().len();
    session.execute_one(LARGE).unwrap();
    let after = (13, 12_000_001);
    assert_eq!(contents(&mut session), after);
    drop(session);
    disk.simulate_power_loss();
    assert_eq!(contents(&mut open(&disk.clone_snapshot())), after);

    // Only a part of the last commit has reached the disk.
    let log = disk.durable_wal_bytes().len();
    assert!(log > log_before + 12_000_000, "{log_before} and then {log}");
    for quarter in 1..4 {
        let crashed = disk.clone_snapshot();
        let end = log_before + (log - log_before) / 4 * quarter;
        crashed.mutate_durable_wal(|log| log.truncate(end));
        crashed.simulate_power_loss();
        assert_eq!(contents(&mut open(&crashed)), before, "{quarter}");
    }
}
