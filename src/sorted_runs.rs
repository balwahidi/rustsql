//! Records in the order of their keys, of any number, in bounded memory.

use std::cmp::Reverse;
use std::collections::BinaryHeap;

use crate::error::SqlError;
use crate::memory::Charge;
use crate::spill::{MAX_MERGE_FAN_IN, SpillArena, SpillReader};

/// Collects records. What does not fit into memory goes to temporary files.
pub(crate) struct RecordSorter<'a> {
    arena: &'a SpillArena,
    /// Sorted runs of records are written once there are so many bytes.
    max_bytes: usize,
    records: Records,
    runs: Vec<SpillReader<'a>>,
    memory: Charge,
}

/// Records one after the other: the length of the key, that of all, the key and the rest.
#[derive(Default)]
struct Records {
    bytes: Vec<u8>,
    starts: Vec<u32>,
    /// Whether each came behind the one before.
    are_sorted: bool,
}

const HEADER_BYTES: usize = 8;

/// The key of a record and the rest of it.
type KeyAndRest<'r> = (&'r [u8], &'r [u8]);

/// The key and the rest of a record.
fn split(record: &[u8]) -> KeyAndRest<'_> {
    let (header, record) = record.split_at(HEADER_BYTES);
    let word =
        |at| u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]]);
    record[..word(4) as usize].split_at(word(0) as usize)
}

/// Sorts like its key, and like the rest for equal keys.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Head {
    key: Vec<u8>,
    rest: Vec<u8>,
    run: usize,
}

impl Records {
    fn push(&mut self, key: &[u8], rest: &[u8]) {
        if let Some(&last) = self.starts.last() {
            self.are_sorted &= split(&self.bytes[last as usize..]) <= (key, rest);
        } else {
            self.are_sorted = true;
        }
        self.starts.push(self.bytes.len() as u32);
        self.bytes.extend((key.len() as u32).to_le_bytes());
        self.bytes
            .extend(((key.len() + rest.len()) as u32).to_le_bytes());
        self.bytes.extend_from_slice(key);
        self.bytes.extend_from_slice(rest);
    }

    fn get(&self, i: usize) -> Option<KeyAndRest<'_>> {
        let start = *self.starts.get(i)? as usize;
        Some(split(&self.bytes[start..]))
    }

    fn sort(&mut self) {
        if !self.are_sorted {
            let bytes = &self.bytes;
            self.starts.sort_unstable_by(|&a, &b| {
                split(&bytes[a as usize..]).cmp(&split(&bytes[b as usize..]))
            });
            self.are_sorted = true;
        }
    }

    fn held_bytes(&self) -> usize {
        self.bytes.capacity() + self.starts.capacity() * size_of::<u32>()
    }

    fn clear(&mut self) {
        self.bytes.clear();
        self.starts.clear();
    }
}

impl<'a> RecordSorter<'a> {
    /// `max_bytes` of records are kept in memory.
    pub(crate) fn new(arena: &'a SpillArena, max_bytes: usize) -> Self {
        Self {
            arena,
            max_bytes: max_bytes.clamp(1024, u32::MAX as usize / 2),
            records: Records::default(),
            runs: Vec::new(),
            memory: crate::memory::charge(),
        }
    }

    pub(crate) fn push(&mut self, key: &[u8], rest: &[u8]) -> Result<(), SqlError> {
        let len = HEADER_BYTES + key.len() + rest.len();
        if !self.records.starts.is_empty()
            && self.records.bytes.len() + self.records.starts.len() * 4 + len > self.max_bytes
        {
            self.write_run()?;
        }
        self.records.push(key, rest);
        self.memory.grow_to(self.records.held_bytes())
    }

    fn write_run(&mut self) -> Result<(), SqlError> {
        self.records.sort();
        let mut file = self.arena.create_file("run")?;
        for &start in &self.records.starts {
            let bytes = &self.records.bytes[start as usize..];
            let (key, rest) = split(bytes);
            file.write_record(&bytes[..HEADER_BYTES + key.len() + rest.len()])?;
        }
        self.arena.budget().record_run();
        self.runs.push(file.finish_for_read()?);
        self.records.clear();
        Ok(())
    }

    /// Writes several runs as one.
    fn merge_runs(&mut self, count: usize) -> Result<(), SqlError> {
        let mut merged = Merge {
            runs: self.runs.drain(..count).collect(),
            ..Merge::default()
        };
        merged.restart()?;
        let mut file = self.arena.create_file("run")?;
        let mut record = Vec::new();
        while let Some((key, rest)) = merged.next()? {
            record.clear();
            record.extend((key.len() as u32).to_le_bytes());
            record.extend(((key.len() + rest.len()) as u32).to_le_bytes());
            record.extend_from_slice(key);
            record.extend_from_slice(rest);
            file.write_record(&record)?;
        }
        self.arena.budget().record_merge_pass();
        self.runs.push(file.finish_for_read()?);
        Ok(())
    }

    /// The records in their order.
    pub(crate) fn finish(mut self) -> Result<SortedRecords<'a>, SqlError> {
        if self.runs.is_empty() {
            self.records.sort();
        } else {
            if !self.records.starts.is_empty() {
                self.write_run()?;
            }
            self.records = Records::default();
            self.memory = crate::memory::charge();
            while self.runs.len() > MAX_MERGE_FAN_IN {
                self.merge_runs(MAX_MERGE_FAN_IN)?;
            }
        }
        Ok(SortedRecords {
            records: self.records,
            next: 0,
            merge: Merge {
                runs: self.runs,
                ..Merge::default()
            },
            _memory: self.memory,
        })
    }
}

/// Runs that are read together.
#[derive(Default)]
struct Merge<'a> {
    runs: Vec<SpillReader<'a>>,
    heads: BinaryHeap<Reverse<Head>>,
    current: Option<Head>,
}

impl Merge<'_> {
    fn restart(&mut self) -> Result<(), SqlError> {
        self.heads.clear();
        self.current = None;
        for run in 0..self.runs.len() {
            self.runs[run].seek_record(0)?;
            self.advance(run)?;
        }
        Ok(())
    }

    fn advance(&mut self, run: usize) -> Result<(), SqlError> {
        if let Some(record) = self.runs[run].read_record()? {
            let (key, rest) = split(&record);
            self.heads.push(Reverse(Head {
                key: key.to_vec(),
                rest: rest.to_vec(),
                run,
            }));
        }
        Ok(())
    }

    fn next(&mut self) -> Result<Option<KeyAndRest<'_>>, SqlError> {
        if let Some(run) = self.current.as_ref().map(|head| head.run) {
            self.advance(run)?;
        }
        self.current = self.heads.pop().map(|Reverse(head)| head);
        Ok(self
            .current
            .as_ref()
            .map(|head| (head.key.as_slice(), head.rest.as_slice())))
    }
}

/// Sorted records that can be read any number of times.
pub(crate) struct SortedRecords<'a> {
    /// Unless there are runs.
    records: Records,
    next: usize,
    merge: Merge<'a>,
    _memory: Charge,
}

impl SortedRecords<'_> {
    /// Goes back to the first record.
    pub(crate) fn restart(&mut self) -> Result<(), SqlError> {
        self.next = 0;
        self.merge.restart()
    }

    /// The key and the rest of the next record. [`Self::restart`] comes before the first.
    pub(crate) fn next(&mut self) -> Result<Option<KeyAndRest<'_>>, SqlError> {
        if !self.merge.runs.is_empty() {
            return self.merge.next();
        }
        self.next += 1;
        Ok(self.records.get(self.next - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spill::DEFAULT_MAX_SPILL_BYTES;

    #[test]
    fn records_come_back_in_order_however_little_memory_there_is() {
        for max_bytes in [1024, 20_000, 10_000_000] {
            let arena = SpillArena::new(DEFAULT_MAX_SPILL_BYTES);
            let mut sorter = RecordSorter::new(&arena, max_bytes);
            let mut expected = Vec::new();
            for i in 0..20_000u64 {
                let key = (i * 7919 % 9001).to_be_bytes();
                sorter.push(&key, &i.to_be_bytes()).unwrap();
                expected.push((key.to_vec(), i.to_be_bytes().to_vec()));
            }
            expected.sort();
            let mut sorted = sorter.finish().unwrap();
            assert_eq!(arena.temp_dir_path().is_some(), max_bytes < 100_000);
            for _ in 0..2 {
                sorted.restart().unwrap();
                for (key, rest) in &expected {
                    let next = sorted.next().unwrap().unwrap();
                    assert_eq!(next, (key.as_slice(), rest.as_slice()));
                }
                assert!(sorted.next().unwrap().is_none());
            }
        }
    }

    #[test]
    fn records_may_be_empty_or_larger_than_the_memory() {
        let arena = SpillArena::new(DEFAULT_MAX_SPILL_BYTES);
        let mut sorted = RecordSorter::new(&arena, 1024).finish().unwrap();
        sorted.restart().unwrap();
        assert!(sorted.next().unwrap().is_none());
        let mut sorter = RecordSorter::new(&arena, 1024);
        let large = vec![7; 100_000];
        for key in [&b"b"[..], b"", b"a"] {
            sorter.push(key, &large).unwrap();
        }
        sorter.push(b"c", b"").unwrap();
        let mut sorted = sorter.finish().unwrap();
        sorted.restart().unwrap();
        for key in [&b""[..], b"a", b"b"] {
            assert_eq!(sorted.next().unwrap(), Some((key, large.as_slice())));
        }
        assert_eq!(sorted.next().unwrap(), Some((&b"c"[..], &b""[..])));
    }
}
