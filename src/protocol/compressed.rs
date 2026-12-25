//! The compressed protocol. After the login the packets of both sides travel in frames, whose
//! contents are a zlib stream or, if that would not be shorter, the packets themselves. The frames
//! are numbered from 0 for each command, and the numbers of the packets in them do not count.

use std::fmt;
use std::io::{self, Read, Write};

use super::{ConnStream, PacketReadError};
use crate::exec::{zlib_pack, zlib_unpack};

/// Three bytes for the length, the number, and three bytes for the length of the contents, which is
/// 0 if they are not compressed.
const HEADER: usize = 7;
const MAX_CONTENTS: usize = 0xFF_FFFF;
/// MySQL does not compress less.
const MIN_COMPRESSED: usize = 50;
const READ_STEP: usize = 64 * 1024;

pub struct Compressed {
    pub(super) stream: ConnStream,
    /// The number of the next frame, whichever side sends it.
    next: u8,
    /// What has arrived of a frame.
    frame: Vec<u8>,
    contents: Vec<u8>,
    /// How much of `contents` has been read.
    read: usize,
}

/// A frame that cannot be read, wrapped in an `io::Error` on its way to the reader of packets.
#[derive(Debug)]
pub(super) enum BadFrame {
    OutOfOrder { expected: u8 },
    Corrupted { seq: u8 },
}

impl fmt::Display for BadFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unreadable compressed packet: {self:?}")
    }
}

impl std::error::Error for BadFrame {}

impl From<BadFrame> for io::Error {
    fn from(frame: BadFrame) -> Self {
        Self::new(io::ErrorKind::InvalidData, frame)
    }
}

impl From<BadFrame> for PacketReadError {
    fn from(frame: BadFrame) -> Self {
        match frame {
            BadFrame::OutOfOrder { expected } => Self::OutOfOrder { expected },
            BadFrame::Corrupted { seq } => Self::Corrupted { seq },
        }
    }
}

impl Compressed {
    pub(super) fn new(stream: ConnStream) -> Self {
        Self {
            stream,
            next: 0,
            frame: Vec::new(),
            contents: Vec::new(),
            read: 0,
        }
    }

    pub(super) fn begin_command(&mut self) {
        self.next = 0;
    }

    /// Reads one frame. What has arrived of it stays here if the read times out. Returns whether
    /// there is one.
    fn receive(&mut self) -> io::Result<bool> {
        loop {
            let have = self.frame.len();
            let needed = match self.frame.first_chunk::<HEADER>() {
                None => HEADER,
                Some(&[a, b, c, seq, ..]) => {
                    if seq != self.next {
                        let expected = self.next;
                        return Err(BadFrame::OutOfOrder { expected }.into());
                    }
                    HEADER + u32::from_le_bytes([a, b, c, 0]) as usize
                }
            };
            if have >= HEADER && have == needed {
                break;
            }
            self.frame.resize(needed.min(have + READ_STEP), 0);
            let read = self.stream.read(&mut self.frame[have..]);
            self.frame.truncate(have + *read.as_ref().unwrap_or(&0));
            if read? == 0 {
                return match have {
                    0 => Ok(false),
                    _ => Err(io::ErrorKind::UnexpectedEof.into()),
                };
            }
        }
        let seq = self.next;
        self.next = self.next.wrapping_add(1);
        let frame = std::mem::take(&mut self.frame);
        let length = u32::from_le_bytes([frame[4], frame[5], frame[6], 0]) as usize;
        let contents = match length {
            0 => Some(frame[HEADER..].to_vec()),
            _ => zlib_unpack(&frame[HEADER..], length).filter(|c| c.len() == length),
        };
        self.contents = contents
            .filter(|contents| !contents.is_empty())
            .ok_or(BadFrame::Corrupted { seq })?;
        self.read = 0;
        Ok(true)
    }
}

impl Read for Compressed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.read == self.contents.len() && !self.receive()? {
            return Ok(0);
        }
        let n = (&self.contents[self.read..]).read(buf)?;
        self.read += n;
        if self.read == self.contents.len() {
            // An idle connection keeps no memory.
            (self.contents, self.read) = (Vec::new(), 0);
        }
        Ok(n)
    }
}

impl Write for Compressed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let contents = &buf[..buf.len().min(MAX_CONTENTS)];
        if contents.is_empty() {
            return Ok(0);
        }
        let mut frame = vec![0; HEADER];
        if contents.len() >= MIN_COMPRESSED {
            frame = zlib_pack(contents, frame);
        }
        let mut length = contents.len();
        if frame.len() == HEADER || frame.len() - HEADER >= contents.len() {
            frame.truncate(HEADER);
            frame.extend_from_slice(contents);
            length = 0;
        }
        let size = (frame.len() - HEADER) as u32;
        frame[..3].copy_from_slice(&size.to_le_bytes()[..3]);
        frame[3] = self.next;
        frame[4..HEADER].copy_from_slice(&(length as u32).to_le_bytes()[..3]);
        self.next = self.next.wrapping_add(1);
        self.stream.write_all(&frame)?;
        Ok(contents.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}
