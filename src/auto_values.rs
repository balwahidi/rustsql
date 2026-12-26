//! `AUTO_INCREMENT` values as MySQL hands them out. A statement reserves a block of values and
//! uses them one by one, and the counter of a table is where the next block starts. It stops at
//! the largest value of the column, and only `ALTER TABLE` sets it beyond.

use crate::catalog::TableSchema;
use crate::types::ColumnType;

/// The largest value of an integer column.
pub(crate) const fn largest(col_type: ColumnType) -> u64 {
    match col_type {
        ColumnType::TinyInt => i8::MAX as u64,
        ColumnType::TinyIntUnsigned => u8::MAX as u64,
        ColumnType::SmallInt => i16::MAX as u64,
        ColumnType::SmallIntUnsigned => u16::MAX as u64,
        ColumnType::MediumInt => 8_388_607,
        ColumnType::MediumIntUnsigned => 16_777_215,
        ColumnType::Int => i32::MAX as u64,
        ColumnType::IntUnsigned => u32::MAX as u64,
        ColumnType::BigIntUnsigned => u64::MAX,
        _ => i64::MAX as u64,
    }
}

/// `auto_increment_increment` and `auto_increment_offset` of the statement.
fn series() -> (u64, u64) {
    let env = crate::stmt_env::get();
    let step = env.auto_inc_step.max(1);
    // MySQL ignores an offset larger than the increment.
    let offset = if env.auto_inc_offset > step {
        1
    } else {
        env.auto_inc_offset.max(1)
    };
    (step, offset)
}

/// Why there is no value.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Exhausted {
    /// The counter is past the column: error 1467.
    NoValue,
    /// The next value of the series does not fit: error 1264, or without strict mode this one.
    OutOfRange(u64),
}

/// Reserved values.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Block {
    pub(crate) first: u64,
    /// The counter of the table before this block.
    pub(crate) before: u64,
    /// The counter of the table from now on.
    pub(crate) counter: u64,
}

/// Reserves `need` values from the larger of `counter` and `cursor` on, for a column whose largest
/// value is `last`.
pub(crate) fn reserve(
    counter: u64,
    cursor: u128,
    need: u64,
    last: u64,
) -> Result<Block, Exhausted> {
    let from = cursor.max(u128::from(counter.max(1)));
    if from > u128::from(last) || from >= u128::from(u64::MAX) {
        return Err(Exhausted::NoValue);
    }
    let (step, offset) = series();
    let first = crate::stmt_env::align_auto_inc(from);
    let Some(first) = u64::try_from(first).ok().filter(|first| *first <= last) else {
        let below = last.saturating_sub(offset) / step * step + offset;
        return Err(Exhausted::OutOfRange(below.min(last)));
    };
    Ok(Block {
        first,
        before: counter,
        counter: counter_after(first, need, last),
    })
}

/// InnoDB's counter after `need` values from `current` on. Close to the largest value of the
/// column it jumps there, before the values in between are used.
fn counter_after(current: u64, need: u64, last: u64) -> u64 {
    let (step, offset) = series();
    let block = need.saturating_mul(step);
    let offset = if offset > block { 0 } else { offset };
    if current >= last || last - current < offset || last - current - offset <= block {
        return last;
    }
    current.abs_diff(offset) / step * step + block + offset
}

/// The counter after a row was written whose value `id` was given, not made. `reserved` says
/// whether the statement has reserved values before it.
pub(crate) fn counter_after_row(id: u64, reserved: bool, last: u64) -> u64 {
    if reserved {
        counter_after(id, 1, last)
    } else {
        id.saturating_add(1).min(last)
    }
}

/// The counter of a table of `schema` after a row with the value `id`.
pub(crate) fn counter_of(schema: &TableSchema, id: u64) -> u64 {
    let last = schema
        .auto_increment_index()
        .map_or(u64::MAX, |column| largest(schema.columns[column].col_type));
    counter_after_row(id, false, last)
}

/// Most values that MySQL reserves at once for rows that it has not counted.
const MAX_BLOCK: u64 = 0xFFFF;

/// What the statement at hand has reserved, and what its OK packet and `LAST_INSERT_ID()` will
/// say.
#[derive(Debug, Clone, Default)]
pub(crate) struct Statement {
    /// The rows of `VALUES`, for which the first block has room. 0 for rows of a query or file.
    rows: u64,
    /// What blocks were reserved for and is not written yet.
    remaining: u64,
    /// The next value, 0 before the first block.
    cursor: u128,
    /// The counter that the values given by rows so far ask for.
    given: u64,
    /// Every block and where it ends; the first `used` of them are in use. The others are used
    /// again when the statement starts over.
    blocks: Vec<(Block, u128)>,
    used: usize,
    /// The value made for the row at hand.
    made: Option<u64>,
    /// The first value made for a row that was written.
    pub(crate) first_written: Option<u64>,
    /// The `AUTO_INCREMENT` column of the last row, negative ones as their two's complement.
    pub(crate) last_value: u64,
    /// Whether a row was inserted or changed.
    pub(crate) has_changed: bool,
    /// Rows that an upsert has handed to the engine and that stayed as they were.
    pub(crate) rewritten: u64,
    /// Whether the statement is one of a trigger that uses a table, or has run one.
    has_used_table: bool,
}

impl Statement {
    pub(crate) fn begin(rows: u64) -> Self {
        Self {
            rows,
            ..Self::default()
        }
    }

    /// The statement starts over: what it has reserved is handed out again.
    pub(crate) fn rewind(&mut self) {
        let blocks = std::mem::take(&mut self.blocks);
        *self = Self {
            blocks,
            ..Self::begin(self.rows)
        };
    }

    /// Whether the rows of the statement were not counted before: a query or a file has them.
    pub(crate) fn counts_no_rows(&self) -> bool {
        self.rows == 0
    }

    pub(crate) fn has_reserved(&self) -> bool {
        self.used > 0
    }

    /// How many blocks are in use.
    pub(crate) fn blocks_used(&self) -> usize {
        self.used
    }

    /// Gives up the blocks after the first `keep`: MySQL would not have come to them. Returns the
    /// counter before them and after them.
    pub(crate) fn retract(&mut self, keep: usize) -> Option<(u64, u64)> {
        let before = self.blocks.get(keep)?.0.before;
        let after = self.blocks.last()?.0.counter;
        self.blocks.truncate(keep);
        self.used = self.used.min(keep);
        Some((before, after))
    }

    fn block(&self) -> Option<(u64, u128)> {
        let (block, end) = self.blocks.get(self.used.checked_sub(1)?)?;
        Some((block.first, *end))
    }

    /// Where the next value comes from, for a table whose counter is `counter`.
    pub(crate) fn peek(&self, counter: u64) -> u128 {
        match self.block() {
            Some((_, end)) if self.cursor < end => self.cursor,
            _ => self.cursor.max(u128::from(counter)),
        }
    }

    /// The next value. `reserve` is asked for a new block when the last one is used up, with where
    /// it is to start at least and how many values it is to have.
    pub(crate) fn take<E>(
        &mut self,
        reserve: impl FnOnce(u128, u64) -> Result<Block, E>,
    ) -> Result<u128, E> {
        let step = u128::from(series().0);
        let value = match self.block() {
            Some((_, end)) if self.cursor < end => self.cursor,
            _ => {
                let need = match self.remaining {
                    0 if self.used == 0 && self.rows > 0 => self.rows,
                    0 => (1u64 << self.used.min(16)).min(MAX_BLOCK),
                    left => left,
                };
                let first = match self.blocks.get(self.used) {
                    Some((block, _)) => block.first,
                    None => {
                        let block = reserve(self.cursor.max(u128::from(self.given)), need)?;
                        let end = u128::from(block.first) + u128::from(need) * step;
                        self.blocks.push((block, end));
                        block.first
                    }
                };
                self.used += 1;
                self.remaining = need;
                u128::from(first)
            }
        };
        self.cursor = value + step;
        self.made = u64::try_from(value).ok();
        Ok(value)
    }

    /// Before a row: what [`Self::put_back`] restores if the row is not inserted.
    pub(crate) fn mark(&mut self) -> u128 {
        self.made = None;
        self.cursor
    }

    /// The row was not inserted: the next one gets its value.
    pub(crate) fn put_back(&mut self, mark: u128) {
        self.cursor = match mark {
            0 => self.made.map_or(0, u128::from),
            mark => mark,
        };
    }

    /// A row has the given value `id`: the values go on after it.
    pub(crate) fn given(&mut self, id: u64, last: u64) {
        let counter = counter_after_row(id, self.has_reserved(), last);
        self.given = self.given.max(counter);
        if self.cursor > 0 && u128::from(id) >= self.cursor {
            self.cursor = crate::stmt_env::align_auto_inc(u128::from(id) + 1);
        }
    }

    /// A row has been handed to the table, whether it took it or not.
    pub(crate) fn row_done(&mut self) {
        self.remaining = self.remaining.saturating_sub(1);
    }

    /// The update of an upsert gave the row in the way the value `id`, after `made` was made for
    /// the new row. `false` if `id` is another one of those reserved, which MySQL refuses.
    pub(crate) fn may_update_to(&mut self, made: u64, id: u64) -> bool {
        let Some((first, end)) = self.block() else {
            return true;
        };
        if id < first || u128::from(id) >= end {
            return true;
        }
        if id != made {
            return false;
        }
        self.cursor = u128::from(id) + u128::from(series().0);
        true
    }

    /// A trigger has run a statement that uses a table: InnoDB keeps the number of rows that are
    /// left for the transaction, and the end of such a statement clears it.
    pub(crate) fn used_a_table(&mut self) {
        self.has_used_table = true;
    }

    /// Goes on after a trigger, which had `of_trigger` to itself.
    pub(crate) fn after_trigger(&mut self, of_trigger: &Self) {
        if of_trigger.has_used_table {
            self.remaining = 0;
            self.has_used_table = true;
        }
    }

    /// The row that got `id` gets another one: rows after it, which have theirs already, have not
    /// been there yet.
    pub(crate) fn retry_after(&mut self, id: u64) {
        self.cursor = u128::from(id) + u128::from(series().0);
    }

    /// The value made for the row at hand.
    pub(crate) fn made(&self) -> Option<u64> {
        self.made
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_counter_jumps_to_the_largest_value() {
        assert_eq!(counter_after(120, 5, 127), 125);
        assert_eq!(counter_after(121, 5, 127), 127);
        assert_eq!(counter_after_row(125, false, 127), 126);
        assert_eq!(counter_after_row(125, true, 127), 127);
        assert!(matches!(reserve(127, 128, 1, 127), Err(Exhausted::NoValue)));
        assert!(matches!(
            reserve(u64::MAX, 0, 1, u64::MAX),
            Err(Exhausted::NoValue)
        ));
    }

    #[test]
    fn blocks_grow_and_are_used_again() {
        let mut statement = Statement::begin(0);
        let mut counter = 1;
        let mut reserve_at = |cursor: u128, need: u64| {
            let block = reserve(counter, cursor, need, 1000)?;
            counter = block.counter;
            Ok::<_, Exhausted>(block)
        };
        let mut values = Vec::new();
        for _ in 0..4 {
            values.push(statement.take(&mut reserve_at).unwrap());
            statement.row_done();
        }
        assert_eq!(values, [1, 2, 3, 4]);
        statement.rewind();
        assert_eq!(statement.take(&mut reserve_at), Ok(1));
        assert_eq!(counter, 8);
    }
}
