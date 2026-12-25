//! Rows of a result that leave for the client while the query is still running.
//!
//! The query may hold locks, so writing never waits: what the socket does not take at once stays
//! here, and the connection sends it after the query. A client that is slow costs memory, and then
//! disk space, as much as the rest of the result, but never holds up another one.

use std::io::{self, ErrorKind, Write};
use std::net::TcpStream;
use std::sync::Arc;

use crate::error::SqlError;
use crate::spill::SpillQueue;
use crate::types::ColumnMeta;

/// Bytes that are worth a system call.
const CHUNK_BYTES: usize = 64 * 1024;

/// Most bytes that wait in memory. More of them go to disk.
const MAX_WAITING_BYTES: u64 = 16 * 1024 * 1024;

/// What is written to disk, or read from it, at once.
const DISK_CHUNK_BYTES: usize = 1024 * 1024;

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
    /// `None` if nothing can be sent before the query ends.
    socket: Option<Arc<TcpStream>>,
    format: ResultFormat,
    /// Packets that are sent first, of which `sent` bytes are gone.
    front: Vec<u8>,
    sent: usize,
    /// Packets that are sent after `front`.
    disk: Option<SpillQueue>,
    max_disk_bytes: u64,
    /// How many bytes wait in memory before others go to disk.
    max_waiting: usize,
    /// Packets that are sent last.
    out: Vec<u8>,
    /// How many bytes have to wait before the next attempt to send them.
    next_attempt: usize,
    seq: u8,
    rows: u64,
    bytes_sent: u64,
    has_begun: bool,
    is_broken: bool,
}

impl RowStream {
    /// For a query that may use `max_bytes` of memory, and `max_disk_bytes` of disk space.
    pub fn new(
        socket: Option<Arc<TcpStream>>,
        format: ResultFormat,
        seq: u8,
        max_bytes: u64,
        max_disk_bytes: u64,
    ) -> Self {
        Self {
            socket,
            format,
            front: Vec::new(),
            sent: 0,
            disk: None,
            max_disk_bytes,
            max_waiting: (max_bytes / 4).min(MAX_WAITING_BYTES) as usize,
            out: Vec::new(),
            next_attempt: CHUNK_BYTES,
            seq,
            rows: 0,
            bytes_sent: 0,
            has_begun: false,
            is_broken: false,
        }
    }

    /// Writes one row. `write` appends its values; if that fails, there is nothing of the row.
    pub(crate) fn row(
        &mut self,
        columns: &[ColumnMeta],
        write: impl FnOnce(&mut Vec<u8>) -> Result<(), SqlError>,
    ) -> Result<(), SqlError> {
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
        if self.pending() > self.max_waiting || self.disk.is_some() {
            self.move_to_disk()?;
        }
        Ok(())
    }

    /// Makes room in memory for the next rows.
    fn move_to_disk(&mut self) -> Result<(), SqlError> {
        let Some(disk) = &mut self.disk else {
            // What has come first stays in memory.
            if self.sent == self.front.len() {
                self.front = std::mem::take(&mut self.out);
                self.sent = 0;
            }
            self.disk = Some(SpillQueue::new(self.max_disk_bytes)?);
            return Ok(());
        };
        if self.out.len() >= DISK_CHUNK_BYTES {
            disk.push(&self.out)?;
            self.out.clear();
            self.out.shrink_to(DISK_CHUNK_BYTES);
            self.send();
        }
        Ok(())
    }

    /// Sends what the socket takes without waiting.
    fn send(&mut self) {
        let Some(socket) = self.socket.clone() else {
            self.next_attempt = usize::MAX;
            return;
        };
        if self.is_broken || socket.set_nonblocking(true).is_err() {
            self.is_broken = true;
            return;
        }
        loop {
            if self.sent == self.front.len() {
                match self.next_front() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_) => {
                        self.is_broken = true;
                        break;
                    }
                }
            }
            match (&*socket).write(&self.front[self.sent..]) {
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
        self.is_broken |= socket.set_nonblocking(false).is_err();
        self.next_attempt = self.pending() + CHUNK_BYTES;
    }

    /// Puts the next bytes that wait into `front`, which is all gone. Returns whether there are any.
    fn next_front(&mut self) -> io::Result<bool> {
        self.front.clear();
        self.sent = 0;
        match &mut self.disk {
            Some(disk) if disk.len() > 0 => {
                self.front.shrink_to(DISK_CHUNK_BYTES);
                disk.pop(DISK_CHUNK_BYTES, &mut self.front)?;
            }
            _ => {
                // Rows wait in memory again.
                self.disk = None;
                std::mem::swap(&mut self.front, &mut self.out);
            }
        }
        Ok(!self.front.is_empty())
    }

    /// Bytes in memory that have not been sent.
    pub(crate) fn pending(&self) -> usize {
        self.front.len() - self.sent + self.out.len()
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

    /// Sends the rest, except for a last part that is returned with the number of the packet that
    /// has to follow it.
    pub fn finish(
        mut self,
        mut send: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<(Vec<u8>, u8)> {
        while self.disk.is_some() {
            send(&self.front[self.sent..])?;
            self.next_front()?;
        }
        if self.out.is_empty() {
            self.front.drain(..self.sent);
            return Ok((self.front, self.seq));
        }
        send(&self.front[self.sent..])?;
        Ok((self.out, self.seq))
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
        run_slow_client(12_000, true, |_| 0);
        run_slow_client(40_000, true, |_| 0);
        run_slow_client(40_000, false, |_| 0);
        // It catches up in between, so that rows wait in memory again, and then falls behind.
        run_slow_client(90_000, true, |i| if i == 50_000 { usize::MAX } else { 0 });
        run_slow_client(60_000, true, |i| if i > 30_000 { 900 } else { 0 });
        run_slow_client(10, false, |_| 0);
    }

    /// `reads` says how many bytes the client takes after a row.
    fn run_slow_client(rows: u32, has_socket: bool, reads: impl Fn(u32) -> usize) {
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
        let socket = has_socket.then(|| Arc::clone(&server));
        let mut stream = RowStream::new(socket, format.clone(), 1, u64::MAX, 1 << 30);
        let mut received = Vec::new();
        let mut most_waiting = 0;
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
        for i in 0..rows {
            let row = [i.to_le_bytes(); 256].concat();
            let write = |out: &mut Vec<u8>| -> Result<(), SqlError> {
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
                    Err(SqlError::query_interrupted())
                });
                assert_eq!(failed.unwrap_err().errno, 1317);
            }
            most_waiting = stream.pending().max(most_waiting);
            let (start, sent) = (received.len(), stream.bytes_sent() as usize);
            let wanted = reads(i).min(sent - start);
            while received.len() - start < wanted {
                let mut buffer = vec![0; (start + wanted - received.len()).min(1 << 16)];
                let n = client.read(&mut buffer).unwrap();
                received.extend_from_slice(&buffer[..n]);
            }
        }
        assert_eq!(stream.rows(), u64::from(rows));
        assert_eq!(stream.bytes_sent() > 0, has_socket);
        assert!(stream.pending() > 0, "the client was not slow enough");
        assert!(most_waiting < MAX_WAITING_BYTES as usize + 2 * DISK_CHUNK_BYTES);
        assert_eq!(stream.disk.is_some(), rows > 20_000);
        assert!(!stream.is_broken());
        let reader = std::thread::spawn(move || {
            client.read_to_end(&mut received).unwrap();
            received
        });
        // Writes wait again.
        let (rest, next) = (stream.finish(|bytes| (&*server).write_all(bytes))).unwrap();
        assert_eq!(next, seq);
        (&*server).write_all(&rest).unwrap();
        server.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(reader.join().unwrap() == expected);
    }
}
