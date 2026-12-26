//! What queries hold in memory, and how much of it they may hold.
//!
//! Everything that can grow with the data is counted: rows that are sorted, grouped, joined or kept
//! for the client, the states of aggregates and the arguments of functions. A query that needs more
//! than its limit fails with error 1038, and so does one for which the server as a whole has
//! nothing left, so that no query can use up the memory of the machine.

use std::cell::{Cell, RefCell};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{ErrorCategory, SqlError};
use crate::spill::{estimate_row_bytes, memory_for_spill_limit};
use crate::storage::format::StorageError;
use crate::types::Value;

/// Without it no server is useful, however small the machine is.
const MIN_QUERY_BYTES: u64 = 64 * 1024 * 1024;

/// The memory a machine is taken to have if it does not tell.
const ASSUMED_MACHINE_BYTES: u64 = 8 << 30;

/// Memory limits in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryLimits {
    /// For one query.
    pub query: u64,
    /// For all queries of the server together.
    pub total: u64,
}

impl MemoryLimits {
    /// A quarter of the machine's memory for one query, and half of it for all of them.
    pub fn of_machine() -> Self {
        Self::for_machine(machine_bytes().unwrap_or(ASSUMED_MACHINE_BYTES))
    }

    /// These limits with those that somebody has chosen. The server never has less than one query
    /// may take.
    pub fn with(self, query: Option<u64>, total: Option<u64>) -> Result<Self, String> {
        const LOWEST: u64 = 1024 * 1024;
        if query.is_some_and(|n| n < LOWEST) || total.is_some_and(|n| n < LOWEST) {
            return Err(format!("a limit on query memory must be at least {LOWEST}"));
        }
        let limits = match (query, total) {
            (Some(query), Some(total)) if query > total => {
                return Err(
                    "--max-query-memory-bytes is more than --max-total-query-memory-bytes"
                        .to_owned(),
                );
            }
            (Some(query), Some(total)) => Self { query, total },
            (Some(query), None) => Self {
                query,
                total: self.total.max(query),
            },
            (None, Some(total)) => Self {
                query: self.query.min(total),
                total,
            },
            (None, None) => self,
        };
        Ok(limits)
    }

    fn for_machine(bytes: u64) -> Self {
        Self {
            query: (bytes / 4).max(MIN_QUERY_BYTES),
            total: (bytes / 2).max(MIN_QUERY_BYTES),
        }
    }
}

/// The physical memory of the machine, or of the container if that has less.
fn machine_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let read = |path: &str| std::fs::read_to_string(path).ok();
        let machine = read("/proc/meminfo").and_then(|text| meminfo_bytes(&text));
        let limit = |path: String| read(&path)?.trim().parse::<u64>().ok();
        // This process may be some levels down, and each of them can have a limit.
        let groups = read("/proc/self/cgroup").unwrap_or_default();
        let group = (groups.lines())
            .find_map(|line| line.strip_prefix("0::"))
            .unwrap_or("/");
        let levels = std::path::Path::new(group).ancestors();
        let container = levels
            .filter_map(|dir| limit(format!("/sys/fs/cgroup{}/memory.max", dir.display())))
            .chain(limit(
                "/sys/fs/cgroup/memory/memory.limit_in_bytes".to_owned(),
            ));
        machine.into_iter().chain(container).min()
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        let name = match cfg!(target_os = "macos") {
            true => "hw.memsize",
            false => "hw.physmem",
        };
        let output = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", name])
            .output()
            .or_else(|_| {
                std::process::Command::new("/sbin/sysctl")
                    .args(["-n", name])
                    .output()
            })
            .ok()?;
        std::str::from_utf8(&output.stdout)
            .ok()?
            .trim()
            .parse()
            .ok()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "freebsd")))]
    None
}

/// `MemTotal` of `/proc/meminfo`.
#[cfg(any(target_os = "linux", test))]
fn meminfo_bytes(text: &str) -> Option<u64> {
    let line = text.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

/// Bytes in use, of a limited number.
#[derive(Debug)]
pub struct MemoryPool {
    used: AtomicU64,
    limit: u64,
}

impl MemoryPool {
    pub fn new(limit: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit,
        }
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Takes `bytes`, unless more than `limit` would be in use then.
    fn take(&self, bytes: u64, limit: u64) -> bool {
        let before = self.used.fetch_add(bytes, Ordering::Relaxed);
        let fits = before.saturating_add(bytes) <= limit;
        if !fits {
            self.give_back(bytes);
        }
        fits
    }

    fn give_back(&self, bytes: u64) {
        self.used.fetch_sub(bytes, Ordering::Relaxed);
    }
}

/// The memory that the statements of a session hold, and its share of that of the server.
#[derive(Clone)]
pub struct SessionMemory(Arc<Account>);

struct Account {
    own: MemoryPool,
    server: Option<Arc<MemoryPool>>,
    /// What the last result takes until the client has it.
    result: AtomicU64,
    /// What the variables of the user take.
    variables: AtomicU64,
}

impl SessionMemory {
    /// `limit` is that of one query. `server` counts what all sessions hold.
    pub fn new(limit: u64, server: Option<Arc<MemoryPool>>) -> Self {
        Self(Arc::new(Account {
            own: MemoryPool::new(limit),
            server,
            result: AtomicU64::new(0),
            variables: AtomicU64::new(0),
        }))
    }

    /// What one query may hold.
    pub(crate) fn limit(&self) -> u64 {
        self.0.own.limit
    }

    /// The same limits, but nothing in use.
    pub(crate) fn for_new_session(&self) -> Self {
        Self::new(self.0.own.limit, self.0.server.clone())
    }

    /// For what has a limit of its own and counts only for the server.
    pub(crate) fn of_server(&self) -> Self {
        Self::new(u64::MAX, self.0.server.clone())
    }

    pub fn used(&self) -> u64 {
        self.0.own.used()
    }

    /// A charge that counts for this session, which may hold `limit` bytes if that is less than
    /// its own limit.
    pub(crate) fn charge(&self, limit: u64) -> Charge {
        Charge {
            limit: limit.min(self.0.own.limit),
            memory: self.clone(),
            bytes: 0,
        }
    }

    fn take(&self, bytes: u64, limit: u64) -> Result<(), SqlError> {
        let too_much = |whose: &str, limit: u64| {
            out_of_memory(format!(
                "Out of sort memory; {whose} memory limit of {limit} bytes"
            ))
        };
        if !self.0.own.take(bytes, limit) {
            return Err(too_much("the query needs more than its", limit));
        }
        if let Some(server) = &self.0.server
            && !server.take(bytes, server.limit)
        {
            self.0.own.give_back(bytes);
            let whose = "all queries together need more than the server's";
            return Err(too_much(whose, server.limit));
        }
        Ok(())
    }

    fn give_back(&self, bytes: u64) {
        self.0.own.give_back(bytes);
        if let Some(server) = &self.0.server {
            server.give_back(bytes);
        }
    }

    /// Counts `bytes` for the result of a query, until the next one or [`Self::result_is_gone`].
    pub(crate) fn hold_result(&self, bytes: u64) -> Result<(), SqlError> {
        self.result_is_gone();
        self.take(bytes, self.0.own.limit)?;
        self.0.result.store(bytes, Ordering::Relaxed);
        Ok(())
    }

    pub(crate) fn result_is_gone(&self) {
        let bytes = self.0.result.swap(0, Ordering::Relaxed);
        self.give_back(bytes);
    }

    pub(crate) fn variable_bytes(&self) -> u64 {
        self.0.variables.load(Ordering::Relaxed)
    }

    /// Counts `bytes` in all for the variables of the user.
    pub(crate) fn hold_variables(&self, bytes: u64) -> Result<(), SqlError> {
        let before = self.variable_bytes();
        if bytes > before {
            self.take(bytes - before, self.0.own.limit)?;
        } else {
            self.give_back(before - bytes);
        }
        self.0.variables.store(bytes, Ordering::Relaxed);
        Ok(())
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        // Every charge is gone, but there may be a result that nobody has asked for.
        if let Some(server) = &self.server {
            server.give_back(self.own.used());
        }
    }
}

/// A session of its own, as in a program that uses the library.
impl Default for SessionMemory {
    fn default() -> Self {
        static OF_MACHINE: std::sync::OnceLock<MemoryLimits> = std::sync::OnceLock::new();
        Self::new(OF_MACHINE.get_or_init(MemoryLimits::of_machine).query, None)
    }
}

impl std::fmt::Debug for SessionMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionMemory")
    }
}

impl Eq for SessionMemory {}

/// What a session holds is not part of the value of its configuration.
impl PartialEq for SessionMemory {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

pub(crate) fn out_of_memory(message: String) -> SqlError {
    SqlError::new(ErrorCategory::LimitExceeded, 1038, "HY001", message, None)
}

/// Memory that a statement is using, counted until this is dropped.
#[derive(Debug)]
pub(crate) struct Charge {
    memory: SessionMemory,
    limit: u64,
    bytes: u64,
}

/// What [`Charge::grow_to`] adds at once, so that not every row costs an update.
const STEP_BYTES: u64 = 64 * 1024;

impl Charge {
    pub(crate) fn add(&mut self, bytes: usize) -> Result<(), SqlError> {
        self.memory.take(bytes as u64, self.limit)?;
        self.bytes += bytes as u64;
        Ok(())
    }

    pub(crate) fn bytes(&self) -> usize {
        self.bytes as usize
    }

    /// Hands `bytes` of this charge to one of their own, which gives them back when it is dropped.
    pub(crate) fn split_off(&mut self, bytes: usize) -> Charge {
        let bytes = (bytes as u64).min(self.bytes);
        self.bytes -= bytes;
        Charge {
            memory: self.memory.clone(),
            limit: self.limit,
            bytes,
        }
    }

    pub(crate) fn sub(&mut self, bytes: usize) {
        let bytes = (bytes as u64).min(self.bytes);
        self.memory.give_back(bytes);
        self.bytes -= bytes;
    }

    pub(crate) fn rows(&mut self, rows: &[Vec<Value>]) -> Result<(), SqlError> {
        self.add(rows.iter().map(|row| estimate_row_bytes(row)).sum())
    }

    /// Counts at least `bytes` in all.
    pub(crate) fn grow_to(&mut self, bytes: usize) -> Result<(), SqlError> {
        let more = (bytes as u64).saturating_sub(self.bytes);
        if more == 0 {
            return Ok(());
        }
        let more = more.max(STEP_BYTES);
        self.memory.take(more, self.limit)?;
        self.bytes += more;
        Ok(())
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.memory.give_back(self.bytes);
    }
}

thread_local! {
    /// A charge without bytes, for the statement that runs on this thread.
    static STATEMENT: RefCell<Option<Charge>> = const { RefCell::new(None) };
    /// The rows of [`count_rows_read`].
    static ROWS_READ: RefCell<Option<Charge>> = const { RefCell::new(None) };
    static COUNTS_ROWS: Cell<bool> = const { Cell::new(false) };
    /// The charge of [`count_parsing`].
    static PARSED: RefCell<Option<Charge>> = const { RefCell::new(None) };
}

/// The parser counts its statement every so many tokens, so that a small one costs nothing.
pub(crate) const PARSE_STEP_TOKENS: usize = 4096;

/// What a token of a large statement is taken to need while the statement runs: a node of its tree
/// and the first copy of a value.
const PARSED_TOKEN_BYTES: usize = 128;

/// Runs `parse`, which reads the statement of a client. What the tree of a large one holds counts
/// for the query until the charge is dropped.
pub(crate) fn count_parsing<T>(memory: &SessionMemory, parse: impl FnOnce() -> T) -> (T, Charge) {
    let before = PARSED.replace(Some(memory.charge(u64::MAX)));
    let parsed = parse();
    let charge = PARSED.replace(before).expect("put there above");
    (parsed, charge)
}

/// The parser has taken another [`PARSE_STEP_TOKENS`].
#[cold]
pub(crate) fn tokens_were_parsed() -> Result<(), SqlError> {
    PARSED.with_borrow_mut(|charge| match charge {
        Some(charge) => charge.add(PARSE_STEP_TOKENS * PARSED_TOKEN_BYTES),
        None => Ok(()),
    })
}

/// Restores what the thread had before.
pub(crate) struct StatementGuard(Option<Charge>);

impl Drop for StatementGuard {
    fn drop(&mut self) {
        STATEMENT.set(self.0.take());
    }
}

/// Lets code that has no session at hand count for `memory`, on this thread. `max_spill_bytes` is
/// the setting of the session.
pub(crate) fn enter(memory: &SessionMemory, max_spill_bytes: u64) -> StatementGuard {
    let charge = memory.charge(memory_for_spill_limit(max_spill_bytes));
    StatementGuard(STATEMENT.replace(Some(charge)))
}

/// A charge for the statement that runs on this thread. What is not part of one has no limit.
pub(crate) fn charge() -> Charge {
    STATEMENT.with_borrow(|statement| match statement {
        Some(charge) => charge.memory.charge(charge.limit),
        None => SessionMemory::new(u64::MAX, None).charge(u64::MAX),
    })
}

/// A charge for something that has a limit of its own and lasts longer than the statement.
pub(crate) fn server_charge() -> Charge {
    STATEMENT.with_borrow(|statement| match statement {
        Some(charge) => charge.memory.of_server().charge(u64::MAX),
        None => SessionMemory::new(u64::MAX, None).charge(u64::MAX),
    })
}

/// While this exists, rows that are decoded on this thread count for the statement.
pub(crate) struct RowsReadGuard(Option<Charge>);

impl Drop for RowsReadGuard {
    fn drop(&mut self) {
        COUNTS_ROWS.set(self.0.is_some());
        ROWS_READ.set(self.0.take());
    }
}

/// For code that reads many rows before it returns any of them.
pub(crate) fn count_rows_read() -> RowsReadGuard {
    let before = ROWS_READ.replace(Some(charge()));
    COUNTS_ROWS.set(true);
    RowsReadGuard(before)
}

/// While this exists, nothing on this thread counts for its statement: the thread does the work of
/// another one.
pub(crate) fn work_of_others() -> (StatementGuard, RowsReadGuard) {
    COUNTS_ROWS.set(false);
    (
        StatementGuard(STATEMENT.take()),
        RowsReadGuard(ROWS_READ.take()),
    )
}

/// Counts a row that was decoded, for [`count_rows_read`].
#[inline]
pub(crate) fn row_was_read(row: &[Value]) -> Result<(), StorageError> {
    if !COUNTS_ROWS.get() {
        return Ok(());
    }
    ROWS_READ.with_borrow_mut(|charge| match charge {
        Some(charge) => {
            (charge.add(estimate_row_bytes(row))).map_err(|e| StorageError::OutOfMemory(e.message))
        }
        None => Ok(()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limits_follow_the_machine() {
        let text = "MemTotal:       16316412 kB\nMemFree:         1000000 kB\n";
        assert_eq!(meminfo_bytes(text), Some(16_316_412 * 1024));
        assert_eq!(meminfo_bytes("MemFree: 1 kB\n"), None);
        let limits = MemoryLimits::for_machine(16 << 30);
        assert_eq!((limits.query, limits.total), (4 << 30, 8 << 30));
        let limits = MemoryLimits::for_machine(100 << 20);
        assert_eq!(limits.query, MIN_QUERY_BYTES);
        #[cfg(target_os = "linux")]
        assert!(machine_bytes().is_some());
    }

    #[test]
    fn a_session_and_the_server_have_a_limit() {
        let server = Arc::new(MemoryPool::new(1000));
        let one = SessionMemory::new(700, Some(Arc::clone(&server)));
        let two = SessionMemory::new(700, Some(Arc::clone(&server)));
        let mut a = one.charge(u64::MAX);
        a.add(600).unwrap();
        let err = a.add(101).unwrap_err();
        assert_eq!(err.errno, 1038);
        assert!(err.message.contains("limit of 700 bytes"), "{err:?}");
        let mut b = two.charge(u64::MAX);
        let err = b.add(401).unwrap_err();
        assert!(err.message.contains("limit of 1000 bytes"), "{err:?}");
        b.add(400).unwrap();
        a.sub(100);
        two.hold_result(100).unwrap();
        assert_eq!((one.used(), two.used(), server.used()), (500, 500, 1000));
        two.hold_result(50).unwrap();
        assert_eq!(two.used(), 450);
        drop(b);
        drop(two);
        assert_eq!(server.used(), 500);
        // A smaller limit of one charge.
        assert!(one.charge(520).add(21).is_err());
        one.charge(520).add(20).unwrap();
        drop(a);
        assert_eq!((one.used(), server.used()), (0, 0));
    }
}
