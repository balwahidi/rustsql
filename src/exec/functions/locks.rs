//! User-level locks: `GET_LOCK` and its relatives.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use super::misc::{POLL, deadline_after};
use super::*;

/// Longest lock name, in characters.
const MAX_NAME_CHARS: usize = 64;

/// The session a lock belongs to.
#[derive(Clone, Copy)]
pub(super) struct Owner {
    /// Unique among the sessions of the process.
    pub key: u64,
    /// What `IS_USED_LOCK` reports.
    pub connection_id: u32,
}

struct Held {
    owner: Owner,
    /// Times the owner has taken it.
    count: u64,
}

#[derive(Default)]
struct Table {
    held: HashMap<String, Held>,
    /// The lock each waiting session waits for.
    waiting: HashMap<u64, String>,
}

impl Table {
    /// Whether waiting for `name` would close a circle of sessions that wait for one another.
    fn deadlocks(&self, key: u64, name: &str) -> bool {
        let mut name = name;
        for _ in 0..=self.waiting.len() {
            let Some(held) = self.held.get(name) else {
                return false;
            };
            if held.owner.key == key {
                return true;
            }
            let Some(next) = self.waiting.get(&held.owner.key) else {
                return false;
            };
            name = next;
        }
        false
    }

    fn take(&mut self, owner: Owner, name: &str) -> bool {
        match self.held.get_mut(name) {
            Some(held) if held.owner.key == owner.key => held.count += 1,
            Some(_) => return false,
            None => {
                self.held.insert(name.to_owned(), Held { owner, count: 1 });
            }
        }
        true
    }
}

/// Why a lock was not waited for to the end.
pub(super) enum Refused {
    Deadlock,
    Interrupted,
}

/// The user-level locks of a server.
#[derive(Default)]
pub struct UserLocks {
    table: Mutex<Table>,
    released: Condvar,
}

impl std::fmt::Debug for UserLocks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UserLocks")
    }
}

impl UserLocks {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many sessions wait for a lock.
    pub(crate) fn waiting(&self) -> usize {
        self.table().waiting.len()
    }

    /// Takes `name` for `owner`, waiting until `until` (`None` without limit). `false` means the
    /// time ran out.
    fn acquire(
        &self,
        owner: Owner,
        name: &str,
        until: Option<Instant>,
        interrupted: impl Fn() -> bool,
    ) -> Result<bool, Refused> {
        let mut table = self.table();
        let out = loop {
            if table.take(owner, name) {
                break Ok(true);
            }
            let left = until.map_or(POLL, |u| u.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                break Ok(false);
            }
            if table.deadlocks(owner.key, name) {
                break Err(Refused::Deadlock);
            }
            table.waiting.insert(owner.key, name.to_owned());
            table = self
                .released
                .wait_timeout(table, left.min(POLL))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
            if interrupted() {
                break Err(Refused::Interrupted);
            }
        };
        table.waiting.remove(&owner.key);
        out
    }

    /// `Some(true)` if `owner` gave up one hold of `name`, `Some(false)` if another session holds
    /// it, `None` if nobody does.
    fn release(&self, owner: u64, name: &str) -> Option<bool> {
        let mut table = self.table();
        let held = table.held.get_mut(name)?;
        if held.owner.key != owner {
            return Some(false);
        }
        held.count -= 1;
        if held.count == 0 {
            table.held.remove(name);
            self.released.notify_all();
        }
        Some(true)
    }

    /// Releases every lock of `owner` and counts the holds it had.
    pub(super) fn release_all(&self, owner: u64) -> u64 {
        let mut table = self.table();
        let mut count = 0;
        table.held.retain(|_, held| {
            if held.owner.key != owner {
                return true;
            }
            count += held.count;
            false
        });
        if count > 0 {
            self.released.notify_all();
        }
        count
    }

    fn holder(&self, name: &str) -> Option<u32> {
        self.table().held.get(name).map(|h| h.owner.connection_id)
    }
}

/// The lock name in argument 0, in lower case since names ignore it.
fn lock_name(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<String, SqlError> {
    let name = call
        .string(0)?
        .map(|s| String::from_utf8_lossy(&s.bytes).into_owned());
    let shown = name.as_deref().unwrap_or("NULL");
    let chars = shown.chars().count();
    if name.as_deref().is_none_or(str::is_empty) {
        return Err(SqlError::new(
            ErrorCategory::TypeError,
            3057,
            "42000",
            format!(
                "Incorrect user-level lock name '{shown}'. The name is empty, NULL, or can not be \
                 expressed in the current character-set."
            ),
            Some(call.span),
        ));
    }
    if chars > MAX_NAME_CHARS {
        return Err(SqlError::new(
            ErrorCategory::TypeError,
            4163,
            "42000",
            format!("User-level lock name '{shown}' should not exceed 64 characters."),
            Some(call.span),
        ));
    }
    Ok(shown.to_lowercase())
}

fn get_lock(call: &mut Call<'_, '_, '_, '_, '_>) -> Result<EvalValue<'static>, SqlError> {
    let name = lock_name(call)?;
    let v = call.value(1)?;
    let seconds = match v {
        EvalValue::Null => 0.0,
        ref v => call.real(1, v),
    };
    let until = if seconds < 0.0 {
        None
    } else {
        deadline_after(seconds)
    };
    let ctx = call.ctx;
    let session = &ctx.config.functions;
    let (locks, owner) = session.locks(ctx.config.connection_id);
    let interrupted = || ctx.check_cancelled().is_err() || session.client_gone();
    match locks.acquire(owner, &name, until, interrupted) {
        Ok(taken) => Ok(EvalValue::Int(i128::from(taken))),
        Err(Refused::Interrupted) => Err(SqlError::query_interrupted()),
        Err(Refused::Deadlock) => Err(SqlError::new(
            ErrorCategory::LimitExceeded,
            3058,
            "HY000",
            "Deadlock found when trying to get user-level lock; try rolling back \
             transaction/releasing locks and restarting lock acquisition.",
            Some(call.span),
        )),
    }
}

/// A function of a lock name.
fn named(
    call: &mut Call<'_, '_, '_, '_, '_>,
    test: fn(&UserLocks, Owner, &str) -> EvalValue<'static>,
) -> Result<EvalValue<'static>, SqlError> {
    let name = lock_name(call)?;
    let config = call.ctx.config;
    let (locks, owner) = config.functions.locks(config.connection_id);
    Ok(test(&locks, owner, &name))
}

const LOCK: Function = Function {
    min_args: 1,
    max_args: 1,
    volatile: |_| true,
    check_ok: false,
    result: |_| Ok(ResultType::int(1, false)),
    ..Function::PURE
};

pub(super) const FUNCTIONS: &[Function] = &[
    Function {
        names: &["GET_LOCK"],
        min_args: 2,
        max_args: 2,
        eval: get_lock,
        ..LOCK
    },
    Function {
        names: &["RELEASE_LOCK"],
        eval: |call| {
            named(call, |locks, owner, name| {
                locks
                    .release(owner.key, name)
                    .map_or(EvalValue::Null, |own| EvalValue::Int(i128::from(own)))
            })
        },
        ..LOCK
    },
    Function {
        names: &["IS_FREE_LOCK"],
        eval: |call| {
            named(call, |locks, _, name| {
                EvalValue::Int(i128::from(locks.holder(name).is_none()))
            })
        },
        ..LOCK
    },
    Function {
        names: &["IS_USED_LOCK"],
        result: |_| Ok(ResultType::new(ColumnType::BigIntUnsigned, false).len(21)),
        eval: |call| {
            named(call, |locks, _, name| {
                locks
                    .holder(name)
                    .map_or(EvalValue::Null, |id| EvalValue::UInt(u64::from(id)))
            })
        },
        ..LOCK
    },
    Function {
        names: &["RELEASE_ALL_LOCKS"],
        min_args: 0,
        max_args: 0,
        result: |_| Ok(ResultType::new(ColumnType::BigIntUnsigned, true).len(21)),
        eval: |call| {
            let config = call.ctx.config;
            let (locks, owner) = config.functions.locks(config.connection_id);
            Ok(EvalValue::UInt(locks.release_all(owner.key)))
        },
        ..LOCK
    },
];
