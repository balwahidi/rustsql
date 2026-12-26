//! The simulation is only worth something if it sees a loss when there is one: each test takes a
//! sync that the server needs away from the disk, and the harness must report it.

use std::sync::Arc;

use crate::disk_model::SyncInfo;
use crate::harness::{Settings, Workload, check};
use crate::workloads;

/// Runs `workload` on a disk that does not do the syncs that `forgotten` picks, and returns the
/// first failure.
fn loss_without(
    workload: &Workload,
    forgotten: impl Fn(&SyncInfo<'_>) -> bool + Send + Sync + 'static,
) -> String {
    let mut settings = Settings::from_env();
    settings.forget = Some(Arc::new(forgotten));
    settings.first_only = true;
    let report = check(workload, &settings);
    assert!(report.counts.syncs_forgotten > 0, "no sync was taken away");
    assert!(report.failures > 0, "no loss was seen: {:?}", report.counts);
    report.messages[0].clone()
}

fn file(sync: &SyncInfo<'_>, name: &str) -> bool {
    !sync.dir && sync.path.rsplit('/').next() == Some(name)
}

#[test]
fn without_the_sync_of_the_log_at_a_commit() {
    let message = loss_without(&workloads::AUTOCOMMIT, |sync| {
        sync.data_only && file(sync, "rustsql.wal")
    });
    assert!(message.contains("lost "), "{message}");
}

/// The next commit syncs the new log whole, so only a cut before that one sees this: the name is
/// then on a log without its header.
#[test]
fn without_the_sync_of_a_new_log_before_its_rename() {
    let message = loss_without(&workloads::CHECKPOINT, |sync| file(sync, "rustsql.wal.new"));
    assert!(message.contains("does not open"), "{message}");
}

/// The commits after it go into a file that has no name after the power failure.
#[test]
fn without_the_sync_of_the_directory_after_the_rename_of_the_log() {
    let message = loss_without(&workloads::CHECKPOINT, |sync| {
        sync.dir
            && sync
                .renames
                .iter()
                .any(|(from, to)| from == "rustsql.wal.new" && to == "rustsql.wal")
    });
    assert!(message.contains("lost "), "{message}");
}

#[test]
fn without_the_sync_of_the_database_before_the_log_is_recycled() {
    let message = loss_without(&workloads::CHECKPOINT, |sync| file(sync, "rustsql.db"));
    assert!(message.contains("does not open"), "{message}");
}

/// The cut of the log in place has nothing to fall back on but Page 0.
#[test]
fn without_the_sync_of_the_database_before_the_log_is_cut_in_place() {
    loss_without(&workloads::FULL_DISK_LOG, |sync| file(sync, "rustsql.db"));
}
