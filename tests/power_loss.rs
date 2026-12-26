//! Proves that no committed data is lost when the power fails: workloads run with the real
//! storage code on real files while every file operation is recorded, and from the recording
//! disks are built as a power cut could have left them. `power_loss/harness.rs` says how to add
//! a workload and how to run longer.
#![cfg(unix)]

#[path = "power_loss/accounts.rs"]
mod accounts;
#[path = "power_loss/archive.rs"]
mod archive;
#[path = "power_loss/backup.rs"]
mod backup;
#[path = "power_loss/disk_model.rs"]
mod disk_model;
#[path = "power_loss/harness.rs"]
mod harness;
#[path = "power_loss/negative.rs"]
mod negative;
#[path = "power_loss/replica.rs"]
mod replica;
#[path = "power_loss/restore.rs"]
mod restore;
#[path = "power_loss/schema.rs"]
mod schema;
#[path = "power_loss/sql.rs"]
mod sql;
#[path = "power_loss/upgrade.rs"]
mod upgrade;
#[path = "power_loss/workloads.rs"]
mod workloads;

use harness::assert_no_loss;

#[test]
fn autocommit() {
    assert_no_loss(&workloads::AUTOCOMMIT);
}

#[test]
fn group_commit() {
    assert_no_loss(&workloads::GROUP_COMMIT);
}

#[test]
fn large_transaction() {
    assert_no_loss(&workloads::LARGE_TRANSACTION);
}

#[test]
fn checkpoint() {
    assert_no_loss(&workloads::CHECKPOINT);
}

#[test]
fn creation() {
    assert_no_loss(&workloads::CREATION);
}

#[test]
fn ddl() {
    assert_no_loss(&schema::DDL);
}

#[test]
fn alter() {
    assert_no_loss(&schema::ALTER);
}

#[test]
fn load_data() {
    assert_no_loss(&schema::LOAD_DATA);
}

#[test]
fn index_rebuild() {
    assert_no_loss(&upgrade::INDEX_REBUILD);
}

#[test]
fn backup() {
    assert_no_loss(&backup::BACKUP);
}

#[test]
fn restore() {
    assert_no_loss(&restore::RESTORE);
}

#[test]
fn archive() {
    assert_no_loss(&archive::ARCHIVE);
}

#[test]
fn replica() {
    assert_no_loss(&replica::APPLY);
    replica::stop_primary();
}

#[test]
fn promote_offline() {
    assert_no_loss(&replica::PROMOTE_OFFLINE);
}

#[test]
fn promote_online() {
    assert_no_loss(&replica::PROMOTE_ONLINE);
}

#[test]
fn accounts() {
    assert_no_loss(&accounts::ACCOUNTS);
}

#[test]
fn full_disk_log() {
    assert_no_loss(&workloads::FULL_DISK_LOG);
}
