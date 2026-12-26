//! Waiting for the server to say that a session waits, in place of a guess with a sleep. The limit
//! only ends a test that would hang, so it is far above what a busy machine needs.
#![allow(dead_code)]

use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustsql::SharedCatalog;

/// No machine is that slow. Whatever a test waits for has not happened by then.
pub const HANG: Duration = Duration::from_secs(60);

#[track_caller]
pub fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + HANG;
    while !done() {
        assert!(Instant::now() < end, "timed out waiting: {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

/// Waits until `waiters` transactions wait for a lock on a row, a unique key or a table's rows.
/// `handle` runs one of them, and must not have ended.
#[track_caller]
pub fn until_row_lock_wait<T>(sc: &SharedCatalog, waiters: usize, handle: &JoinHandle<T>) {
    wait_until("a row lock wait", || {
        assert!(!handle.is_finished(), "should wait for a lock");
        sc.lock_mgr().metrics().active_waiters >= waiters
    });
}
