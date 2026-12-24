//! `ORDER BY` through binary keys: the sort values of a row become bytes that compare as the
//! values do, and only those bytes are moved, compared and, past `sort_buffer_size`, spilled.
//! The rows themselves stay where they are until their order is known.

use super::scan::{KeyKind, append_key};
use super::*;
use crate::spill::{MAX_MERGE_FAN_IN, SpillFile, SpillReader};
use std::ops::Range;

/// One `ORDER BY` item: its direction and the collation of its text.
pub(super) type SortTerm = (SortDirection, Collation);

/// Rows between two looks at the cancel flag.
const CANCEL_CHECK_ROWS: usize = 256;

/// Size at which a block of spilled keys is written.
const SPILL_BLOCK_BYTES: usize = 32 * 1024;

/// Turns sort values into keys. All values of one item have to be of one kind.
pub(super) struct KeyMaker<'s> {
    terms: &'s [SortTerm],
    kinds: Vec<Option<KeyKind>>,
}

impl<'s> KeyMaker<'s> {
    pub(super) fn new(terms: &'s [SortTerm]) -> Self {
        Self {
            terms,
            kinds: vec![None; terms.len()],
        }
    }

    /// Appends the bytes of the value for item `term`. Returns `false` if it has none.
    pub(super) fn append(&mut self, term: usize, value: EvalValue<'_>, out: &mut Vec<u8>) -> bool {
        let (direction, collation) = self.terms[term];
        let from = out.len();
        let value = match value {
            // A quotient is ordered by all of its digits.
            EvalValue::Decimal(d) => EvalValue::Decimal(d.unhidden()),
            other => other,
        };
        if !append_key(&value, collation, &mut self.kinds[term], out) {
            return false;
        }
        if direction == SortDirection::Desc {
            // Keys mark their own end, so none is the beginning of another.
            out[from..].iter_mut().for_each(|b| *b = !*b);
        }
        true
    }
}

#[derive(Clone, Copy)]
struct Entry {
    /// Eight bytes of the key, taken after the part that all keys of the run share.
    prefix: u64,
    start: usize,
    len: u32,
    row: u32,
}

/// Keys that are sorted in memory.
#[derive(Default)]
pub(super) struct Run {
    bytes: Vec<u8>,
    entries: Vec<Entry>,
}

impl Run {
    fn size(&self) -> usize {
        self.bytes.len() + self.entries.len() * size_of::<Entry>()
    }

    pub(super) fn clear(&mut self) {
        self.bytes.clear();
        self.entries.clear();
    }

    pub(super) fn push(&mut self, key: &[u8], row: u32) {
        self.entries.push(Entry {
            prefix: 0,
            start: self.bytes.len(),
            len: key.len() as u32,
            row,
        });
        self.bytes.extend_from_slice(key);
    }

    fn key(&self, entry: &Entry) -> &[u8] {
        &self.bytes[entry.start..entry.start + entry.len as usize]
    }

    /// Sets the prefixes. Keys of a column often begin alike, which would make them useless.
    fn set_prefixes(&mut self) {
        let Some((first, rest)) = self.entries.split_first() else {
            return;
        };
        let key = |e: &Entry| &self.bytes[e.start..e.start + e.len as usize];
        let first = key(first);
        let shared = rest.iter().fold(first.len(), |shared, e| {
            let key = key(e);
            if shared <= key.len() && key[..shared] == first[..shared] {
                return shared;
            }
            first
                .iter()
                .zip(key)
                .take_while(|(a, b)| a == b)
                .count()
                .min(shared)
        });
        for e in &mut self.entries {
            let tail = &self.bytes[e.start + shared..e.start + e.len as usize];
            let mut prefix = [0; 8];
            let n = tail.len().min(8);
            prefix[..n].copy_from_slice(&tail[..n]);
            e.prefix = u64::from_be_bytes(prefix);
        }
    }

    /// The rows in the order that the keys have now.
    pub(super) fn rows(&self) -> impl Iterator<Item = u32> {
        self.entries.iter().map(|e| e.row)
    }

    pub(super) fn sort(&mut self) {
        self.set_prefixes();
        let bytes = &self.bytes;
        self.entries
            .sort_unstable_by(|a, b| compare_entries(bytes, a, b));
    }

    /// Drops all but the first `keep` rows of the order, which must be fewer than there are.
    /// Returns the key of the last one kept.
    fn keep_first(&mut self, keep: usize) -> Vec<u8> {
        self.set_prefixes();
        let bytes = &self.bytes;
        self.entries
            .select_nth_unstable_by(keep - 1, |a, b| compare_entries(bytes, a, b));
        self.entries.truncate(keep);
        let last = self.key(&self.entries[keep - 1]).to_vec();
        self.entries.sort_unstable_by_key(|e| e.start);
        let mut to = 0;
        for e in &mut self.entries {
            let len = e.len as usize;
            self.bytes.copy_within(e.start..e.start + len, to);
            e.start = to;
            to += len;
        }
        self.bytes.truncate(to);
        last
    }
}

/// Rows with equal keys keep the order they came in.
#[inline]
fn compare_entries(bytes: &[u8], a: &Entry, b: &Entry) -> Ordering {
    let key = |e: &Entry| &bytes[e.start..e.start + e.len as usize];
    a.prefix
        .cmp(&b.prefix)
        .then_with(|| key(a).cmp(key(b)))
        .then_with(|| a.row.cmp(&b.row))
}

/// The order of the rows of a query.
pub(super) struct SortedRows {
    /// Positions of the rows, in order.
    pub(super) order: Vec<u32>,
    /// Only the first rows were wanted, and the rest was never sorted.
    pub(super) top_k: bool,
}

/// Sorts rows by keys that are given one at a time.
pub(super) struct KeySorter<'s> {
    maker: KeyMaker<'s>,
    ctx: EvalCtx<'s>,
    /// The number of rows wanted, if that is fewer than there may be.
    keep: Option<usize>,
    run: Run,
    spilled: Option<RunFile<'s>>,
    /// The last of the first `keep` keys so far.
    worst: Option<Vec<u8>>,
    /// The key of the row at hand.
    key: Vec<u8>,
}

impl<'s> KeySorter<'s> {
    pub(super) fn new(terms: &'s [SortTerm], keep: Option<usize>, ctx: EvalCtx<'s>) -> Self {
        Self {
            maker: KeyMaker::new(terms),
            ctx,
            keep,
            run: Run::default(),
            spilled: None,
            worst: None,
            key: Vec::new(),
        }
    }

    /// Begins the key of the next row.
    pub(super) fn start(&mut self) {
        self.key.clear();
    }

    /// Adds the value of item `term` to the key. Returns `false` if the values of that item have
    /// no common binary form.
    pub(super) fn append(&mut self, term: usize, value: EvalValue<'_>) -> bool {
        self.maker.append(term, value, &mut self.key)
    }

    /// Whether the row at hand can be among the first `keep`.
    pub(super) fn is_wanted(&self) -> bool {
        self.worst.as_ref().is_none_or(|worst| self.key < *worst)
    }

    /// Adds the row at hand, whose number is higher than those before. Returns whether other rows
    /// were dropped for good, so that [`Self::renumber`] can tell which ones are left.
    pub(super) fn push(&mut self, row: u32) -> Result<bool, SqlError> {
        let budget = self.ctx.config.sort_buffer_size;
        let full = self.ctx.spill_arena.is_some()
            && !self.run.entries.is_empty()
            && self.run.size() + self.key.len() + size_of::<Entry>() > budget;
        let mut dropped = false;
        if let Some(k) = self.keep
            && self.run.entries.len() > k
            && (full || self.run.entries.len() >= k.saturating_mul(2).max(1024))
        {
            self.worst = Some(self.run.keep_first(k));
            dropped = self.spilled.is_none();
        }
        if full
            && self.run.size() + self.key.len() > budget / 2
            && let Some(arena) = self.ctx.spill_arena
        {
            let file = match &mut self.spilled {
                Some(file) => file,
                None => self.spilled.insert(RunFile::new(arena)?),
            };
            file.spill(&mut self.run, &self.ctx)?;
            arena.budget().record_run();
            dropped = false;
        }
        self.run.push(&self.key, row);
        Ok(dropped)
    }

    /// Numbers the rows that are left from 0, and returns the numbers they had.
    pub(super) fn renumber(&mut self) -> Vec<u32> {
        let rows = self.run.entries.iter_mut().zip(0..);
        rows.map(|(entry, number)| std::mem::replace(&mut entry.row, number))
            .collect()
    }

    /// Length of the key of the row at hand, as far as it has been given.
    pub(super) fn key_len(&self) -> usize {
        self.key.len()
    }

    /// The order of the rows, or of the first `keep` of them.
    pub(super) fn finish(mut self, keep: Option<usize>) -> Result<Vec<u32>, SqlError> {
        if self.spilled.is_none() {
            self.sort_in_memory();
            let mut order: Vec<u32> = self.run.rows().collect();
            if let Some(k) = keep {
                order.truncate(k);
            }
            return Ok(order);
        }
        let wanted = keep.unwrap_or(usize::MAX);
        let mut order = Vec::new();
        self.visit(|_, row| {
            order.push(row);
            Ok(order.len() < wanted)
        })?;
        Ok(order)
    }

    fn sort_in_memory(&mut self) {
        if let Some(k) = self.keep
            && k > 0
            && self.run.entries.len() > k
        {
            self.run.keep_first(k);
        }
        self.run.sort();
    }

    /// Passes the keys and rows to `emit` in order, until it returns `false`.
    pub(super) fn visit(
        mut self,
        mut emit: impl FnMut(&[u8], u32) -> Result<bool, SqlError>,
    ) -> Result<(), SqlError> {
        let (Some(mut spilled), Some(arena)) = (self.spilled.take(), self.ctx.spill_arena) else {
            self.sort_in_memory();
            for (i, entry) in self.run.entries.iter().enumerate() {
                if i.is_multiple_of(CANCEL_CHECK_ROWS) {
                    self.ctx.check_cancelled()?;
                }
                if !emit(self.run.key(entry), entry.row)? {
                    break;
                }
            }
            return Ok(());
        };
        let budget = arena.budget();
        if !self.run.entries.is_empty() {
            spilled.spill(&mut self.run, &self.ctx)?;
            budget.record_run();
        }
        drop(self.run);
        budget.record_spill_op();
        while spilled.runs.len() > MAX_MERGE_FAN_IN {
            let mut file = spilled.file.finish_for_read()?;
            let mut merged = RunFile::new(arena)?;
            for runs in spilled.runs.chunks(MAX_MERGE_FAN_IN) {
                merged.add_run(|out| {
                    merge(runs, &mut file, &self.ctx, |key, row| {
                        out.push(key, row).map(|()| true)
                    })
                })?;
                budget.record_merge_pass();
                budget.record_run();
            }
            spilled = merged;
        }
        let mut file = spilled.file.finish_for_read()?;
        merge(&spilled.runs, &mut file, &self.ctx, emit)?;
        budget.record_merge_pass();
        Ok(())
    }
}

/// Sorts `count` rows by the values that `value(row, item)` gives and returns their order, up to
/// `keep` rows. `None`: the values have no common binary form, and nothing was done.
pub(super) fn sort_rows<'v>(
    count: usize,
    terms: &[SortTerm],
    keep: Option<usize>,
    ctx: EvalCtx<'_>,
    value: impl Fn(usize, usize) -> &'v Value,
) -> Result<Option<SortedRows>, SqlError> {
    if u32::try_from(count).is_err() {
        return Ok(None);
    }
    if keep == Some(0) {
        return Ok(Some(SortedRows {
            order: Vec::new(),
            top_k: true,
        }));
    }
    // Selecting pays off for a small part of the rows only.
    let selecting = keep.filter(|&k| should_use_top_k(count, k));
    let mut sorter = KeySorter::new(terms, selecting, ctx);
    for row in 0..count {
        if row.is_multiple_of(CANCEL_CHECK_ROWS) {
            ctx.check_cancelled()?;
        }
        sorter.start();
        for term in 0..terms.len() {
            if !sorter.append(term, value_to_eval(value(row, term))) {
                return Ok(None);
            }
        }
        if sorter.is_wanted() {
            sorter.push(row as u32)?;
        }
    }
    Ok(Some(SortedRows {
        order: sorter.finish(keep)?,
        top_k: selecting.is_some(),
    }))
}

/// Takes the rows at the positions of `order`, each of which occurs once.
pub(super) fn take_rows<T: Default>(rows: &mut [T], order: &[u32]) -> Vec<T> {
    order
        .iter()
        .map(|&row| std::mem::take(&mut rows[row as usize]))
        .collect()
}

/// Sorted runs in one file. A file for each would cost more than what is in it.
struct RunFile<'a> {
    file: SpillFile<'a>,
    /// Where each run is.
    runs: Vec<Range<u64>>,
}

impl<'a> RunFile<'a> {
    fn new(arena: &'a SpillArena) -> Result<Self, SqlError> {
        Ok(Self {
            file: arena.create_file("sort")?,
            runs: Vec::new(),
        })
    }

    /// Adds a run of the entries that `fill` writes.
    fn add_run(
        &mut self,
        fill: impl FnOnce(&mut BlockWriter<'_, 'a>) -> Result<(), SqlError>,
    ) -> Result<(), SqlError> {
        let from = self.file.position();
        let mut out = BlockWriter {
            file: &mut self.file,
            block: Vec::with_capacity(SPILL_BLOCK_BYTES),
        };
        fill(&mut out)?;
        out.flush()?;
        self.runs.push(from..self.file.position());
        Ok(())
    }

    /// Sorts the keys of `run` and moves them to the file.
    fn spill(&mut self, run: &mut Run, ctx: &EvalCtx<'_>) -> Result<(), SqlError> {
        ctx.check_cancelled()?;
        run.sort();
        self.add_run(|out| {
            for (i, entry) in run.entries.iter().enumerate() {
                if i.is_multiple_of(CANCEL_CHECK_ROWS) {
                    ctx.check_cancelled()?;
                }
                out.push(run.key(entry), entry.row)?;
            }
            Ok(())
        })?;
        run.clear();
        Ok(())
    }
}

/// Writes entries in blocks: `key length, row, key`, one after the other.
struct BlockWriter<'f, 'a> {
    file: &'f mut SpillFile<'a>,
    block: Vec<u8>,
}

impl BlockWriter<'_, '_> {
    fn push(&mut self, key: &[u8], row: u32) -> Result<(), SqlError> {
        if self.block.len() + key.len() + 8 > SPILL_BLOCK_BYTES {
            self.flush()?;
        }
        self.block
            .extend_from_slice(&(key.len() as u32).to_le_bytes());
        self.block.extend_from_slice(&row.to_le_bytes());
        self.block.extend_from_slice(key);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), SqlError> {
        if !self.block.is_empty() {
            self.file.write_record(&self.block)?;
            self.block.clear();
        }
        Ok(())
    }
}

/// The current entry of a spilled run.
struct RunCursor {
    /// The blocks that are still to be read.
    unread: Range<u64>,
    block: Vec<u8>,
    key: Range<usize>,
    row: u32,
}

impl RunCursor {
    /// The run at its first entry, or `None` if it has none.
    fn open(run: Range<u64>, file: &mut SpillReader<'_>) -> Result<Option<Self>, SqlError> {
        let mut cursor = Self {
            unread: run,
            block: Vec::new(),
            key: 0..0,
            row: 0,
        };
        Ok(cursor.advance(file)?.then_some(cursor))
    }

    fn key(&self) -> &[u8] {
        &self.block[self.key.clone()]
    }

    /// Goes to the next entry. Returns `false` at the end.
    fn advance(&mut self, file: &mut SpillReader<'_>) -> Result<bool, SqlError> {
        let corrupt = || SqlError::storage("corrupt block in a sort run");
        let mut at = self.key.end;
        if at == self.block.len() {
            if self.unread.is_empty() {
                return Ok(false);
            }
            file.seek_record(self.unread.start)?;
            self.block = file.read_record()?.ok_or_else(corrupt)?;
            self.unread.start = file.position();
            at = 0;
        }
        let number = |at: usize| {
            let bytes = self.block.get(at..at + 4)?;
            Some(u32::from_le_bytes(bytes.try_into().ok()?))
        };
        let (len, row) = number(at).zip(number(at + 4)).ok_or_else(corrupt)?;
        let start = at + 8;
        let key = start..start + len as usize;
        if key.end > self.block.len() {
            return Err(corrupt());
        }
        self.key = key;
        self.row = row;
        Ok(true)
    }
}

/// Passes the entries of sorted runs to `emit` in order, until it returns `false`.
fn merge(
    runs: &[Range<u64>],
    file: &mut SpillReader<'_>,
    ctx: &EvalCtx<'_>,
    mut emit: impl FnMut(&[u8], u32) -> Result<bool, SqlError>,
) -> Result<(), SqlError> {
    let mut cursors = Vec::with_capacity(runs.len());
    for run in runs {
        cursors.extend(RunCursor::open(run.clone(), file)?);
    }
    // A binary heap of positions in `cursors`, smallest entry first.
    let mut heap: Vec<usize> = (0..cursors.len()).collect();
    for at in (0..heap.len() / 2).rev() {
        sift_down(&mut heap, &cursors, at);
    }
    let mut emitted = 0usize;
    while let Some(&first) = heap.first() {
        if emitted.is_multiple_of(CANCEL_CHECK_ROWS) {
            ctx.check_cancelled()?;
        }
        emitted += 1;
        let cursor = &mut cursors[first];
        if !emit(cursor.key(), cursor.row)? {
            return Ok(());
        }
        if !cursor.advance(file)? {
            heap.swap_remove(0);
        }
        sift_down(&mut heap, &cursors, 0);
    }
    Ok(())
}

/// Moves the cursor at `at` down the heap to where it belongs.
fn sift_down(heap: &mut [usize], cursors: &[RunCursor], mut at: usize) {
    let less = |a: usize, b: usize| {
        let (a, b) = (&cursors[a], &cursors[b]);
        (a.key(), a.row) < (b.key(), b.row)
    };
    loop {
        let mut least = at;
        for child in [2 * at + 1, 2 * at + 2] {
            if child < heap.len() && less(heap[child], heap[least]) {
                least = child;
            }
        }
        if least == at {
            return;
        }
        heap.swap(at, least);
        at = least;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0 % n
        }
    }

    fn random_value(kind: u64, rng: &mut Rng) -> Value {
        if rng.below(8) == 0 {
            return Value::Null;
        }
        match kind {
            0 => Value::BigInt(rng.below(40) as i64 - 20),
            1 => Value::UInt(u64::MAX - rng.below(5)),
            2 => Value::Decimal(DecimalVal::new(i128::from(rng.below(900)) - 450, 2)),
            3 => Value::Float((rng.below(60) as f64 - 30.0) / 7.0),
            4 => Value::Bytes(vec![rng.below(3) as u8; rng.below(4) as usize].into()),
            5 => Value::Date(rng.below(30) as i32 - 15),
            6 => Value::Float32((rng.below(60) as f32 - 30.0) / 7.0),
            // Quotients that look alike and differ in digits that are not shown.
            7 => Value::Decimal(DecimalVal::with_shown(
                i128::from(rng.below(90)) - 45,
                4,
                rng.below(4) as u8,
            )),
            8 => match rng.below(3) {
                0 => Value::TinyInt(rng.below(5) as i8 - 2),
                1 => Value::Int(rng.below(5) as i32 - 2),
                _ => Value::UInt(rng.below(3)),
            },
            9 => Value::DateTime(rng.below(9) as i64 * 700_000 - 2_800_000),
            10 => Value::Time(rng.below(9) as i64 * 700_000 - 2_800_000),
            11 => Value::Year(1899 + rng.below(4) as u16),
            12 => Value::Bit {
                value: rng.below(4) << 62,
                width: 64,
            },
            13 => {
                let idx = rng.below(4) as u16;
                Value::Enum {
                    idx,
                    label: ["", "z", "a", "m"][idx as usize].into(),
                }
            }
            14 => {
                let bits = rng.below(4);
                Value::Set {
                    bits,
                    label: ["", "z", "a", "z,a"][bits as usize].into(),
                }
            }
            // The keys of numbers are as long as the numbers.
            16 => {
                let n = 1i64 << rng.below(63);
                Value::BigInt([n, -n, n - 1, 1 - n, -n - 1][rng.below(5) as usize])
            }
            17 => {
                let digits = i128::from(rng.below(u64::MAX) as i64 >> rng.below(64));
                Value::Decimal(DecimalVal::new(digits, rng.below(37) as u8))
            }
            _ => {
                let letters = ["a", "B", "b", "é", "z", " ", "\0"];
                Value::Text(
                    (0..rng.below(5))
                        .map(|_| letters[rng.below(7) as usize])
                        .collect(),
                )
            }
        }
    }

    /// The bytes of two values compare as `sql_cmp_values_with_collation` compares the values.
    #[test]
    fn keys_order_like_the_values() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for collation in [
            Collation::Utf8mb4Bin,
            Collation::Utf8mb40900AiCi,
            Collation::Utf8mb40900AsCs,
            Collation::Utf8mb4UnicodeCi,
        ] {
            for direction in [SortDirection::Asc, SortDirection::Desc] {
                for kind in 0..18 {
                    // A second item shows that no key runs into the one after it.
                    let terms = [(direction, collation), (SortDirection::Asc, collation)];
                    let mut maker = KeyMaker::new(&terms);
                    let rows: Vec<([Value; 2], Vec<u8>)> = (0..120)
                        .map(|_| {
                            let row = [random_value(kind, &mut rng), random_value(15, &mut rng)];
                            let mut key = Vec::new();
                            for (i, v) in row.iter().enumerate() {
                                assert!(maker.append(i, value_to_eval(v), &mut key));
                            }
                            (row, key)
                        })
                        .collect();
                    for (a, a_key) in &rows {
                        for (b, b_key) in &rows {
                            let first = sql_cmp_values_with_collation(&a[0], &b[0], collation);
                            let first = match direction {
                                SortDirection::Asc => first,
                                SortDirection::Desc => first.reverse(),
                            };
                            let expected = first.then_with(|| {
                                sql_cmp_values_with_collation(&a[1], &b[1], collation)
                            });
                            assert_eq!(a_key.cmp(b_key), expected, "{a:?} and {b:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn keeping_the_first_rows_keeps_their_order_of_arrival() {
        let mut run = Run::default();
        for (row, key) in ["d", "a", "c", "a", "b", "a"].iter().enumerate() {
            run.push(key.as_bytes(), row as u32);
        }
        assert_eq!(run.keep_first(4), b"b");
        let kept: Vec<(u32, &[u8])> = run.entries.iter().map(|e| (e.row, run.key(e))).collect();
        assert_eq!(
            kept,
            [(1, &b"a"[..]), (3, b"a"), (4, b"b"), (5, b"a")],
            "rows 1, 3, 4 and 5 in the order they came"
        );
    }
}
