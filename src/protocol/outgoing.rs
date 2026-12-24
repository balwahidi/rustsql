//! Results on their way to the client, which are sent while they are encoded.

use std::io::{self, Write};

use crate::observability::ObservabilityRegistry;

use super::{ConnStream, flush_wire_buf};

/// How much is encoded before it is sent.
const CHUNK_BYTES: usize = 1024 * 1024;

/// Packets for the client, of which only the last ones are in memory.
pub(super) struct Outgoing<'a> {
    /// Without it all of them stay in `buf`.
    pub(super) to: Option<(&'a mut ConnStream, &'a ObservabilityRegistry)>,
    pub(super) buf: &'a mut Vec<u8>,
    /// Bytes that are gone.
    pub(super) sent: u64,
}

impl Outgoing<'_> {
    /// Sends what there is, if that is worth it.
    pub(super) fn send_if_full(&mut self) -> io::Result<()> {
        if self.buf.len() >= CHUNK_BYTES
            && let Some((conn, observability)) = &mut self.to
        {
            self.sent += flush_wire_buf(conn, self.buf, observability)?;
        }
        Ok(())
    }
}

impl Write for Outgoing<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(bytes);
        self.send_if_full()?;
        Ok(bytes.len())
    }

    /// The end of a result is sent by the connection, maybe with more.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
