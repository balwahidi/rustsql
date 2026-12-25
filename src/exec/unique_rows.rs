//! Rows without duplicates, for `DISTINCT` and set operations.

use super::scan::batches::NO_SPAN;
use super::scan::key_table::KeyTable;
use super::scan::{KeyKind, append_key};
use super::*;
use crate::fast_hash::FastMap;
use std::collections::hash_map::Entry;

/// Rows of which no two are equal, in the order in which they were added.
pub(super) struct UniqueRows {
    rows: Vec<Vec<Value>>,
    collations: Vec<Collation>,
    numbers: Numbers,
    /// The key of the row looked for last.
    key: Vec<u8>,
    /// For the keys. The rows are counted by whoever adds them.
    memory: Charge,
}

/// The position of each row.
enum Numbers {
    /// Rows of one integer.
    Ints(FastMap<Option<i64>, u32>),
    /// By the keys of [`append_key`], with the kind of value in each column.
    Encoded(KeyTable, Vec<Option<KeyKind>>),
    /// For values that have no such key, or that are of more than one kind in a column.
    Compared(BTreeMap<Vec<GroupKey>, u32>),
}

pub(super) fn column_collations(columns: &[ColumnMeta]) -> Vec<Collation> {
    let collation =
        |m: &ColumnMeta| Collation::from_wire_id(m.collation_id).unwrap_or(Collation::Utf8mb4Bin);
    columns.iter().map(collation).collect()
}

/// The value of a one-column row of integers.
fn as_int(row: &[EvalValue<'_>]) -> Option<Option<i64>> {
    match row {
        [EvalValue::Null] => Some(None),
        [EvalValue::Int(n)] => i64::try_from(*n).ok().map(Some),
        [EvalValue::UInt(n)] => i64::try_from(*n).ok().map(Some),
        [EvalValue::Bool(b)] => Some(Some(i64::from(*b))),
        _ => None,
    }
}

impl UniqueRows {
    /// Strings are equal if they are in the collation of their column.
    pub(super) fn new(collations: Vec<Collation>, ctx: EvalCtx<'_>) -> Self {
        Self {
            rows: Vec::new(),
            numbers: if collations.len() == 1 {
                Numbers::Ints(FastMap::default())
            } else {
                Self::encoded(collations.len())
            },
            collations,
            key: Vec::new(),
            memory: memory_charge(ctx),
        }
    }

    fn encoded(columns: usize) -> Numbers {
        Numbers::Encoded(KeyTable::default(), vec![None; columns])
    }

    pub(super) fn rows(&self) -> &[Vec<Value>] {
        &self.rows
    }

    pub(super) fn into_rows(self) -> Vec<Vec<Value>> {
        self.rows
    }

    /// The position of the row that is equal to `row`. If there is none and `add` is set, the row
    /// has to be given to [`Self::push`] next.
    fn look_up(&mut self, row: &[EvalValue<'_>], add: bool) -> Result<Option<usize>, SqlError> {
        loop {
            let next = u32::try_from(self.rows.len())
                .map_err(|_| SqlError::unsupported("More than 4 billion different rows", None))?;
            let found = match &mut self.numbers {
                Numbers::Ints(numbers) => as_int(row).map(|n| match numbers.entry(n) {
                    Entry::Occupied(number) => Some(*number.get()),
                    Entry::Vacant(place) => {
                        if add {
                            place.insert(next);
                        }
                        None
                    }
                }),
                Numbers::Encoded(numbers, kinds) => {
                    self.key.clear();
                    let mut columns = row.iter().zip(&self.collations).zip(kinds);
                    let is_key = columns.all(|((v, &collation), kind)| {
                        append_key(v, collation, kind, &mut self.key)
                    });
                    if !is_key {
                        None
                    } else if add {
                        let added = numbers.insert(&self.key);
                        added.map(|(number, is_new)| (!is_new).then_some(number))
                    } else {
                        Some(numbers.find(&self.key))
                    }
                }
                Numbers::Compared(numbers) => {
                    let key = compared(row, &self.collations)?;
                    let found = numbers.get(&key).copied();
                    if found.is_none() && add {
                        numbers.insert(key, next);
                    }
                    Some(found)
                }
            };
            match found {
                Some(number) => return Ok(number.map(|n| n as usize)),
                None => self.use_general_keys()?,
            }
        }
    }

    fn look_up_values(&mut self, row: &[Value], add: bool) -> Result<Option<usize>, SqlError> {
        if let [value] = row {
            return self.look_up(&[value_to_eval(value)], add);
        }
        let row: Vec<EvalValue<'_>> = row.iter().map(value_to_eval).collect();
        self.look_up(&row, add)
    }

    /// Whether no row is equal to `row`, which has to be given to [`Self::push`] then.
    pub(super) fn is_new(&mut self, row: &[EvalValue<'_>]) -> Result<bool, SqlError> {
        Ok(self.look_up(row, true)?.is_none())
    }

    /// Adds the row that was found to be new.
    pub(super) fn push(&mut self, mut row: Vec<Value>) {
        for value in &mut row {
            if let Value::Decimal(d) = value {
                *d = d.with_all_digits();
            }
        }
        self.rows.push(row);
    }

    /// Adds `row` unless there is one that equals it. Returns the position of that one.
    pub(super) fn insert(&mut self, row: Vec<Value>) -> Result<Option<usize>, SqlError> {
        let found = self.look_up_values(&row, true)?;
        if found.is_none() {
            let bytes = match &self.numbers {
                Numbers::Ints(numbers) => numbers.len() * size_of::<(Option<i64>, u32, u64)>(),
                Numbers::Encoded(numbers, _) => numbers.bytes(),
                // The value and its key, besides those of all others.
                Numbers::Compared(_) => self.memory.bytes() + 2 * estimate_row_bytes(&row),
            };
            self.memory.grow_to(bytes)?;
            self.push(row);
        }
        Ok(found)
    }

    /// Goes on with keys that more rows have.
    fn use_general_keys(&mut self) -> Result<(), SqlError> {
        self.numbers = match self.numbers {
            Numbers::Ints(_) => Self::encoded(1),
            _ => Numbers::Compared(BTreeMap::new()),
        };
        for row in std::mem::take(&mut self.rows) {
            self.insert(row)?;
        }
        Ok(())
    }
}

fn compared(row: &[EvalValue<'_>], collations: &[Collation]) -> Result<Vec<GroupKey>, SqlError> {
    row.iter()
        .zip(collations)
        .map(|(v, &collation)| {
            Ok(GroupKey::with_collation(
                v.to_sql_value(NO_SPAN)?,
                collation,
            ))
        })
        .collect()
}

/// `rows` without those that equal an earlier one.
pub(super) fn distinct_rows(
    rows: impl IntoIterator<Item = Vec<Value>>,
    columns: &[ColumnMeta],
    ctx: EvalCtx<'_>,
) -> Result<Vec<Vec<Value>>, SqlError> {
    let mut unique = UniqueRows::new(column_collations(columns), ctx);
    for (i, row) in rows.into_iter().enumerate() {
        if i.is_multiple_of(256) {
            ctx.check_cancelled()?;
        }
        unique.insert(row)?;
    }
    Ok(unique.into_rows())
}

/// The rows of `left` that `INTERSECT` or `EXCEPT` keeps.
pub(super) fn matched_rows(
    left: Vec<Vec<Value>>,
    right: Vec<Vec<Value>>,
    columns: &[ColumnMeta],
    keep_found: bool,
    all: bool,
    ctx: EvalCtx<'_>,
) -> Result<Vec<Vec<Value>>, SqlError> {
    let mut unique = UniqueRows::new(column_collations(columns), ctx);
    // How often each row is on the right. With `ALL`, one of them stands for one on the left.
    let mut counts: Vec<usize> = Vec::new();
    for (i, row) in right.into_iter().enumerate() {
        if i.is_multiple_of(256) {
            ctx.check_cancelled()?;
        }
        match unique.insert(row)? {
            Some(at) => counts[at] += 1,
            None => counts.push(1),
        }
    }
    let mut kept = Vec::new();
    for (i, row) in left.into_iter().enumerate() {
        if i.is_multiple_of(256) {
            ctx.check_cancelled()?;
        }
        let found = unique
            .look_up_values(&row, false)?
            .filter(|&at| counts[at] > 0);
        if let (Some(at), true) = (found, all) {
            counts[at] -= 1;
        }
        if found.is_some() == keep_found {
            kept.push(row);
        }
    }
    if all {
        Ok(kept)
    } else {
        distinct_rows(kept, columns, ctx)
    }
}

/// The rows of a recursive query so far.
pub(super) enum TotalRows {
    /// With `UNION`.
    Unique(Box<UniqueRows>),
    /// With `UNION ALL`.
    All(Vec<Vec<Value>>),
}

impl TotalRows {
    /// Adds rows and returns those that are to be worked on next.
    pub(super) fn add(&mut self, rows: Vec<Vec<Value>>) -> Result<Vec<Vec<Value>>, SqlError> {
        match self {
            Self::Unique(unique) => {
                let before = unique.rows().len();
                for row in rows {
                    unique.insert(row)?;
                }
                Ok(unique.rows()[before..].to_vec())
            }
            Self::All(all) => {
                all.extend_from_slice(&rows);
                Ok(rows)
            }
        }
    }

    pub(super) fn rows(&self) -> &[Vec<Value>] {
        match self {
            Self::Unique(unique) => unique.rows(),
            Self::All(all) => all,
        }
    }

    pub(super) fn into_rows(self) -> Vec<Vec<Value>> {
        match self {
            Self::Unique(unique) => unique.into_rows(),
            Self::All(all) => all,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values that often equal each other, of one kind or of several.
    fn value(kind: u64, n: u64) -> Value {
        if n.is_multiple_of(7) {
            return Value::Null;
        }
        let few = (n / 7 % 5) as i64;
        match kind {
            0 => match n % 3 {
                0 => Value::TinyInt(few as i8 - 2),
                1 => Value::BigInt(few - 2),
                _ => Value::UInt(few as u64),
            },
            1 => Value::UInt(u64::MAX - few as u64),
            // Quotients that look alike and differ in digits that are not shown.
            2 => Value::Decimal(DecimalVal::with_shown(i128::from(few) - 2, 4, 2)),
            3 => Value::Float([0.0, -0.0, 1.5, -1.5, 3.0][few as usize]),
            4 => Value::Text(["a", "A", "á", "b", ""][few as usize].to_owned()),
            5 => Value::Bytes(vec![0; few as usize].into()),
            6 => Value::Json(["1", "1.0", "\"a\"", "[1]", "null"][few as usize].into()),
            7 => Value::Date(few as i32),
            // Later rows need another kind of key than the first ones.
            8 if n > 3000 => Value::Text(few.to_string()),
            9 if n > 3000 => Value::Json(few.to_string().into()),
            _ => Value::Int(few as i32),
        }
    }

    #[test]
    fn rows_are_equal_if_their_values_compare_as_equal() {
        for collation in [Collation::Utf8mb4Bin, Collation::Utf8mb40900AiCi] {
            for kinds in [
                vec![0],
                vec![1],
                vec![2],
                vec![3],
                vec![4],
                vec![5],
                vec![6],
                vec![7],
                vec![8],
                vec![9],
                vec![0, 4],
                vec![4, 5],
                vec![2, 8],
                vec![6, 3],
                vec![9, 1, 4],
            ] {
                let collations = vec![collation; kinds.len()];
                let mut unique = UniqueRows::new(
                    collations.clone(),
                    EvalCtx::bare(&SessionConfig::default(), true),
                );
                let mut expected: Vec<Vec<GroupKey>> = Vec::new();
                let mut seed = 1u64;
                for _ in 0..600 {
                    let row: Vec<Value> = kinds
                        .iter()
                        .map(|&kind| {
                            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(9);
                            value(kind, (seed >> 40) % 6000)
                        })
                        .collect();
                    let key: Vec<GroupKey> = row
                        .iter()
                        .map(|v| GroupKey::with_collation(v.clone(), collation))
                        .collect();
                    let before = expected.iter().position(|other| *other == key);
                    assert_eq!(unique.insert(row).unwrap(), before, "{key:?} {kinds:?}");
                    if before.is_none() {
                        expected.push(key);
                    }
                }
                assert_eq!(unique.rows().len(), expected.len());
            }
        }
    }
}
