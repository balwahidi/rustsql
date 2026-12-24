//! The rows that a query with groups still needs once the aggregates are computed.

use super::key_table::KeyTable;
use crate::types::Value;

/// One row of each group, all in one buffer. Of the columns, only those are there that are not
/// `NULL` in some row: a query needs few columns, and reads the others as `NULL`.
#[derive(Default)]
pub(in crate::exec) struct FirstRows {
    values: Vec<Value>,
    columns: Vec<usize>,
    /// The number of columns that the rows had.
    width: usize,
    count: usize,
}

impl FirstRows {
    pub(super) fn len(&self) -> usize {
        self.count
    }

    /// Returns `false` if the row has another number of columns than those before it.
    pub(super) fn push(&mut self, mut row: Vec<Value>) -> bool {
        if self.count == 0 {
            self.width = row.len();
        } else if row.len() != self.width {
            return false;
        }
        let mut known = self.columns.iter().copied().peekable();
        let is_known = |(column, value): (usize, &Value)| {
            known.next_if_eq(&column).is_some() || matches!(value, Value::Null)
        };
        if !row.iter().enumerate().all(is_known) {
            self.add_columns(&row);
        }
        self.count += 1;
        let value = |&column: &usize| std::mem::replace(&mut row[column], Value::Null);
        let values = self.columns.iter().map(value);
        self.values.extend(values);
        true
    }

    /// Makes room for all columns that `row` has.
    fn add_columns(&mut self, row: &[Value]) {
        let before = std::mem::take(&mut self.columns);
        let is_wanted = |c: &usize| before.contains(c) || !matches!(row[*c], Value::Null);
        self.columns = (0..row.len()).filter(is_wanted).collect();
        let mut values = std::mem::take(&mut self.values).into_iter();
        for _ in 0..self.count {
            for column in &self.columns {
                let value = before.contains(column).then(|| values.next()).flatten();
                self.values.push(value.unwrap_or(Value::Null));
            }
        }
    }

    /// Exchanges the values of a row with those in `with`, which has all columns.
    fn swap(&mut self, number: u32, with: &mut [Value]) {
        let start = number as usize * self.columns.len();
        for (value, &column) in self.values[start..].iter_mut().zip(&self.columns) {
            std::mem::swap(value, &mut with[column]);
        }
    }
}

/// The rows of each group.
pub(in crate::exec) enum GroupRows {
    /// Only the first one, as the aggregates are computed.
    First {
        rows: FirstRows,
        /// The number that each group has in `rows`.
        order: Vec<u32>,
        /// The keys by which the groups are still to be sorted.
        keys: Option<Box<KeyTable>>,
        /// The row that was asked for last, which is missing in `rows`, and its number there.
        loaded: [Vec<Value>; 1],
        number: Option<u32>,
    },
    All(Vec<Vec<Vec<Value>>>),
}

impl GroupRows {
    pub(super) fn first(rows: FirstRows, order: Vec<u32>) -> Self {
        let loaded = [vec![Value::Null; rows.width]];
        Self::First {
            rows,
            order,
            keys: None,
            loaded,
            number: None,
        }
    }

    /// Groups in the order in which they came, for [`Self::sort`] to sort.
    pub(super) fn unsorted(rows: FirstRows, by: KeyTable) -> Self {
        let order = (0..rows.len() as u32).collect();
        let mut groups = Self::first(rows, order);
        if let Self::First { keys, .. } = &mut groups {
            *keys = Some(Box::new(by));
        }
        groups
    }

    pub(in crate::exec) fn is_sorted(&self) -> bool {
        !matches!(self, Self::First { keys: Some(_), .. })
    }

    /// Puts the groups in the order of their keys, if they are not in it.
    pub(in crate::exec) fn sort(&mut self) {
        if let Self::First { order, keys, .. } = self
            && let Some(keys) = keys.take()
        {
            *order = keys.sort(std::mem::take(order));
        }
    }

    pub(in crate::exec) fn len(&self) -> usize {
        match self {
            Self::First { order, .. } => order.len(),
            Self::All(groups) => groups.len(),
        }
    }

    /// The number under which the aggregates of a group are to be found.
    pub(in crate::exec) fn number(&self, group: usize) -> usize {
        match self {
            Self::First { order, .. } => order[group] as usize,
            Self::All(_) => group,
        }
    }

    pub(in crate::exec) fn get(&mut self, group: usize) -> &[Vec<Value>] {
        match self {
            Self::First {
                rows,
                order,
                loaded,
                number,
                ..
            } => {
                if let Some(before) = number.replace(order[group]) {
                    rows.swap(before, &mut loaded[0]);
                }
                rows.swap(order[group], &mut loaded[0]);
                loaded
            }
            Self::All(groups) => &groups[group],
        }
    }

    /// The rows of all groups at once.
    pub(in crate::exec) fn all(&mut self) -> &[Vec<Vec<Value>>] {
        if let Self::First { .. } = self {
            let copy = (0..self.len()).map(|group| self.get(group).to_vec());
            *self = Self::All(copy.collect());
        }
        match self {
            Self::First { .. } => &[],
            Self::All(groups) => groups,
        }
    }

    /// Keeps the groups at these places, which are in order.
    pub(in crate::exec) fn keep(&mut self, places: &[usize]) {
        if places.len() == self.len() {
            return;
        }
        match self {
            Self::First { order, .. } => *order = places.iter().map(|&n| order[n]).collect(),
            Self::All(groups) => {
                let kept = places.iter().map(|&n| std::mem::take(&mut groups[n]));
                *groups = kept.collect();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gives_each_row_as_often_as_asked() {
        let row = |n: i64| vec![Value::BigInt(n), Value::Text(n.to_string())];
        let mut rows = FirstRows::default();
        assert!((0..5).all(|n| rows.push(row(n))));
        let mut groups = GroupRows::first(rows, vec![3, 1, 4, 0, 2]);
        for _ in 0..2 {
            for (group, n) in [3, 1, 4, 0, 2].into_iter().enumerate() {
                assert_eq!(groups.get(group), [row(n)]);
                assert_eq!(groups.get(group), [row(n)]);
            }
        }
        groups.keep(&[0, 2, 3]);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups.get(1), [row(4)]);
        assert_eq!(groups.all(), [[row(3)], [row(4)], [row(0)]]);
        groups.keep(&[2]);
        assert_eq!(groups.get(0), [row(0)]);
        let mut uneven = FirstRows::default();
        assert!(uneven.push(row(1)));
        assert!(!uneven.push(vec![]));
    }

    #[test]
    fn rows_can_have_values_in_other_columns_than_the_first() {
        let row = |n: i64| -> Vec<Value> {
            let value = |column: i32| match n >> column & 1 {
                0 => Value::Null,
                _ => Value::BigInt(n),
            };
            (0..5).map(value).collect()
        };
        let mut rows = FirstRows::default();
        let mut keys = KeyTable::default();
        let numbers = [0, 8, 0, 1, 9, 22, 31, 4];
        for (i, n) in numbers.into_iter().enumerate() {
            assert!(rows.push(row(n)));
            assert_eq!(keys.insert(&[90 - i as u8]), Some((i as u32, true)));
        }
        let mut groups = GroupRows::unsorted(rows, keys);
        for (group, n) in numbers.into_iter().enumerate() {
            assert_eq!(groups.get(group), [row(n)]);
        }
        groups.keep(&[1, 2, 5, 7]);
        assert!(!groups.is_sorted());
        groups.sort();
        assert!(groups.is_sorted());
        let found: Vec<_> = (0..4).map(|group| groups.number(group)).collect();
        assert_eq!(found, [7, 5, 2, 1]);
        for (group, n) in [4, 22, 0, 8].into_iter().enumerate() {
            assert_eq!(groups.get(group), [row(n)]);
        }
    }
}
