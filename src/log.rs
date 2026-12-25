//! Operator log lines on standard error: `<UTC time> [LEVEL] message`.
//!
//! `serve` turns logging on; a program that embeds the library stays silent. Events of the server
//! and its storage are logged, never statements or passwords.

use std::io::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How much `serve` logs; each level includes the ones before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Off,
    Error,
    Warn,
    Info,
}

impl LogLevel {
    /// Parses the value of `--log-level`.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "off" => Some(Self::Off),
            "error" => Some(Self::Error),
            "warn" => Some(Self::Warn),
            "info" => Some(Self::Info),
            _ => None,
        }
    }
}

static LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Off as u8);

pub(crate) fn set_level(level: LogLevel) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

/// Writes one line. A failure to write it is ignored: the server goes on without its log.
pub(crate) fn write(level: LogLevel, message: &str) {
    if level as u8 > LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let us = crate::types::current_utc_datetime_us_precise();
    let seconds = crate::types::format_datetime(us - us % 1_000_000).replace(' ', "T");
    let name = match level {
        LogLevel::Off => return,
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN",
        LogLevel::Info => "INFO",
    };
    // One event is one line, whatever text it carries.
    let message = message.replace(char::is_control, " ");
    let _ = writeln!(
        std::io::stderr().lock(),
        "{seconds}.{:06}Z [{name}] {message}",
        us % 1_000_000
    );
}

/// Lets a few lines through in each period and counts the others.
struct RateLimit(Mutex<(Option<Instant>, u32, u64)>);

const BURST: u32 = 5;
const PERIOD: Duration = Duration::from_secs(10);

impl RateLimit {
    const fn new() -> Self {
        Self(Mutex::new((None, 0, 0)))
    }

    fn write(&self, level: LogLevel, message: &str) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let (since, written, dropped) = &mut *state;
        if since.is_none_or(|start| start.elapsed() >= PERIOD) {
            *since = Some(Instant::now());
            *written = 0;
        }
        if *written >= BURST {
            *dropped += 1;
            return;
        }
        *written += 1;
        match std::mem::take(dropped) {
            0 => write(level, message),
            n => write(level, &format!("{message} ({n} such lines were left out)")),
        }
    }
}

/// A rejected sign-in. The password is not known here and is never logged.
pub(crate) fn login_failed(user: &str, peer: &str, reason: &str) {
    static LIMIT: RateLimit = RateLimit::new();
    let user: String = user.chars().take(80).collect();
    LIMIT.write(
        LogLevel::Warn,
        &format!("login failed for user {user:?} from {peer}: {reason}"),
    );
}

/// A storage operation failed and the statement that needed it got an error.
pub(crate) fn storage_error(message: &str) {
    static LIMIT: RateLimit = RateLimit::new();
    LIMIT.write(LogLevel::Error, &format!("storage: {message}"));
}

/// The store stopped taking writes. The same cause, reported from two layers, is logged once.
pub(crate) fn storage_halted(reason: &str) {
    static LAST: Mutex<String> = Mutex::new(String::new());
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    if *last != reason {
        reason.clone_into(&mut last);
        write(
            LogLevel::Error,
            &format!("storage: writes are stopped until the server is restarted: {reason}"),
        );
    }
}
