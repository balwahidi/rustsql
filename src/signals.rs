//! Stops the server on `SIGTERM` and `SIGINT` as `SHUTDOWN` does. Only Unix has these.

use std::io;

#[cfg(unix)]
pub struct StopSignals {
    received: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(unix)]
impl StopSignals {
    /// From here on the first signal is only noted. A second one ends the process at once.
    pub fn listen() -> io::Result<Self> {
        use signal_hook::consts::{SIGINT, SIGTERM};
        use signal_hook::flag;

        let received = std::sync::Arc::default();
        let is_second = std::sync::Arc::default();
        for signal in [SIGTERM, SIGINT] {
            // In this order, as the handlers run in the order in which they are added.
            let exit_code = 128 + signal;
            flag::register_conditional_shutdown(
                signal,
                exit_code,
                std::sync::Arc::clone(&is_second),
            )?;
            flag::register(signal, std::sync::Arc::clone(&is_second))?;
            let number = usize::try_from(signal).unwrap_or_default();
            flag::register_usize(signal, std::sync::Arc::clone(&received), number)?;
        }
        Ok(Self { received })
    }

    /// The name of the signal that came last.
    pub fn received(&self) -> Option<&'static str> {
        let signal = self.received.load(std::sync::atomic::Ordering::Acquire);
        let signal = i32::try_from(signal).ok().filter(|&signal| signal != 0)?;
        signal_hook::low_level::signal_name(signal)
    }
}

#[cfg(not(unix))]
pub struct StopSignals;

#[cfg(not(unix))]
impl StopSignals {
    pub fn listen() -> io::Result<Self> {
        Ok(Self)
    }

    pub fn received(&self) -> Option<&'static str> {
        None
    }
}
