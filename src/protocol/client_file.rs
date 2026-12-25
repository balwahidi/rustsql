//! The file that a client sends for `LOAD DATA LOCAL INFILE`.

use std::io::{self, Read};

use crate::error::SqlError;
use crate::memory::Charge;
use crate::spill::SpillQueue;

/// Smaller files stay in memory.
const MEMORY_BYTES: usize = 1 << 20;
const READ_BYTES: usize = 64 << 10;

/// Takes the whole file before any of it is read, so that the statement does not wait for the
/// client while it holds locks.
pub(super) struct ClientFile {
    start: Vec<u8>,
    rest: Option<SpillQueue>,
    max_disk_bytes: u64,
    /// What [`Read`] has taken out of `start`, or out of the current piece of `rest`.
    read: usize,
    _memory: Charge,
}

impl ClientFile {
    pub(super) fn new(max_disk_bytes: u64, memory: Charge) -> Self {
        Self {
            start: Vec::new(),
            rest: None,
            max_disk_bytes,
            read: 0,
            _memory: memory,
        }
    }

    pub(super) fn push(&mut self, bytes: &[u8]) -> Result<(), SqlError> {
        if self.rest.is_none() && self.start.len() + bytes.len() <= MEMORY_BYTES {
            self.start.extend_from_slice(bytes);
            return self._memory.grow_to(self.start.capacity());
        }
        let rest = match &mut self.rest {
            Some(rest) => rest,
            None => self.rest.insert(SpillQueue::new(self.max_disk_bytes)?),
        };
        rest.push(bytes)
    }
}

impl Read for ClientFile {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.read == self.start.len()
            && let Some(rest) = &mut self.rest
        {
            self.start.clear();
            self.read = 0;
            rest.pop(READ_BYTES, &mut self.start)?;
        }
        let bytes = (&self.start[self.read..]).read(out)?;
        self.read += bytes;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_comes_back_as_it_was_sent() {
        for pieces in [0, 1, 40, 300] {
            let mut file = ClientFile::new(100 << 20, crate::memory::charge());
            let mut sent = Vec::new();
            for i in 0..pieces {
                let piece = vec![i as u8; 10_000 + i];
                file.push(&piece).unwrap();
                sent.extend(piece);
            }
            assert_eq!(file.rest.is_some(), sent.len() > MEMORY_BYTES);
            let mut read = Vec::new();
            file.read_to_end(&mut read).unwrap();
            assert!(read == sent, "{pieces}");
        }
    }

    #[test]
    fn a_file_larger_than_the_limit_is_refused() {
        let mut file = ClientFile::new(1000, crate::memory::charge());
        file.push(&vec![0; MEMORY_BYTES]).unwrap();
        file.push(&[0; 1000]).unwrap();
        assert!(file.push(&[0; 1]).is_err());
    }
}
