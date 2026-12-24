//! Rows of a result that leave for the client while the query is still running.
//!
//! The query may hold locks, so writing never waits: what the socket does not take at once stays
//! here, and the connection sends it after the query. A client that is slow costs memory, as much as
//! the rest of the result, but never holds up another one.

use std::io::{ErrorKind, Write};
use std::net::TcpStream;
use std::sync::Arc;

use crate::types::ColumnMeta;

/// Bytes that are worth a system call.
const CHUNK_BYTES: usize = 64 * 1024;

/// What a connection has agreed on about results.
#[derive(Debug, Clone)]
pub struct ResultFormat {
    pub schema: String,
    pub deprecate_eof: bool,
    pub status_flags: u16,
    pub binary_results: bool,
}

/// The way of a result to a client.
#[derive(Debug)]
pub struct RowStream {
    socket: Arc<TcpStream>,
    format: ResultFormat,
    /// Packets, of which the first `sent` bytes are gone.
    out: Vec<u8>,
    sent: usize,
    /// How many bytes have to wait before the next attempt to send them.
    next_attempt: usize,
    seq: u8,
    rows: u64,
    bytes_sent: u64,
    has_begun: bool,
    is_broken: bool,
}

impl RowStream {
    pub fn new(socket: Arc<TcpStream>, format: ResultFormat, seq: u8) -> Self {
        Self {
            socket,
            format,
            out: Vec::new(),
            sent: 0,
            next_attempt: CHUNK_BYTES,
            seq,
            rows: 0,
            bytes_sent: 0,
            has_begun: false,
            is_broken: false,
        }
    }

    /// Writes one row. `write` appends its values; if that fails, there is nothing of the row.
    pub(crate) fn row<E>(
        &mut self,
        columns: &[ColumnMeta],
        write: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) -> Result<(), E> {
        if !self.has_begun {
            self.has_begun = true;
            self.out.reserve(4096);
            let format = &self.format;
            self.seq = crate::protocol::write_result_head(
                &mut self.out,
                self.seq,
                columns,
                &format.schema,
                format.deprecate_eof,
                format.status_flags,
                format.binary_results,
            );
        }
        let start = self.out.len();
        let mut result = Ok(());
        let seq = crate::protocol::write_packet_in_place(&mut self.out, self.seq, |out| {
            result = write(out);
        });
        if result.is_err() {
            self.out.truncate(start);
            return result;
        }
        self.seq = seq;
        self.rows += 1;
        if self.pending() >= self.next_attempt {
            self.send();
        }
        Ok(())
    }

    /// Sends what the socket takes without waiting.
    fn send(&mut self) {
        if self.is_broken || self.socket.set_nonblocking(true).is_err() {
            self.is_broken = true;
            return;
        }
        while self.sent < self.out.len() {
            match (&*self.socket).write(&self.out[self.sent..]) {
                Ok(0) => self.is_broken = true,
                Ok(n) => {
                    self.sent += n;
                    self.bytes_sent += n as u64;
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => self.is_broken = e.kind() != ErrorKind::WouldBlock,
            }
            break;
        }
        // The connection expects its reads and writes to wait.
        self.is_broken |= self.socket.set_nonblocking(false).is_err();
        if self.sent == self.out.len() {
            self.out.clear();
            self.sent = 0;
        } else if self.sent > self.out.len() / 2 {
            self.out.drain(..self.sent);
            self.sent = 0;
        }
        self.next_attempt = self.pending() + CHUNK_BYTES;
    }

    /// Bytes that have not been sent.
    pub(crate) fn pending(&self) -> usize {
        self.out.len() - self.sent
    }

    /// Whether the client can no longer be reached, so that the rest of the rows is of no use.
    pub(crate) fn is_broken(&self) -> bool {
        self.is_broken
    }

    /// Whether a result has been begun here.
    pub(crate) fn has_begun(&self) -> bool {
        self.has_begun
    }

    pub fn rows(&self) -> u64 {
        self.rows
    }

    pub fn bytes_sent(&self) -> u64 {
        self.bytes_sent
    }

    /// The bytes that are left to send, and the number of the packet that has to follow.
    pub fn into_rest(mut self) -> (Vec<u8>, u8) {
        self.out.drain(..self.sent);
        (self.out, self.seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ColumnType;
    use std::io::Read;
    use std::net::TcpListener;

    /// A client that does not read must not hold up the query, and must get every byte in the end.
    #[test]
    fn a_slow_client_does_not_block_and_loses_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = Arc::new(listener.accept().unwrap().0);
        let format = ResultFormat {
            schema: "app".to_owned(),
            deprecate_eof: true,
            status_flags: 2,
            binary_results: false,
        };
        let columns = [ColumnMeta::new("a", "t", ColumnType::Int, false, false)];
        let mut stream = RowStream::new(Arc::clone(&server), format.clone(), 1);
        let mut expected = Vec::new();
        let mut seq = crate::protocol::write_result_head(
            &mut expected,
            1,
            &columns,
            &format.schema,
            format.deprecate_eof,
            format.status_flags,
            format.binary_results,
        );
        // Far more than the buffers of a socket hold.
        for i in 0..40_000u32 {
            let row = [i.to_le_bytes(); 256].concat();
            let write = |out: &mut Vec<u8>| -> Result<(), ()> {
                out.extend_from_slice(&row);
                Ok(())
            };
            stream.row(&columns, write).unwrap();
            seq = crate::protocol::write_packet_in_place(&mut expected, seq, |out| {
                write(out).unwrap();
            });
            if i % 1000 == 0 {
                let failed = stream.row(&columns, |out| {
                    out.push(1);
                    Err(())
                });
                assert_eq!(failed, Err(()));
            }
        }
        assert_eq!(stream.rows(), 40_000);
        assert!(stream.bytes_sent() > 0, "nothing was sent early");
        assert!(stream.pending() > 0, "the client was not slow enough");
        assert!(!stream.is_broken());
        let reader = std::thread::spawn(move || {
            let mut all = Vec::new();
            client.read_to_end(&mut all).unwrap();
            all
        });
        let (rest, next) = stream.into_rest();
        assert_eq!(next, seq);
        // Writes wait again, so the rest arrives in one call.
        (&*server).write_all(&rest).unwrap();
        server.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(reader.join().unwrap() == expected);
    }
}
