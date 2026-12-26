//! Proves that no committed data is lost when the power fails: workloads run with the real
//! storage code on real files while every file operation is recorded, and from the recording
//! disks are built as a power cut could have left them.

#[path = "power_loss/disk_model.rs"]
mod disk_model;
