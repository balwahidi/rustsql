//! The rows that a query with groups still needs once the aggregates are computed.

use crate::types::Value;

/// One row of each group, all in one buffer.
#[derive(Default)]
pub(in crate::exec) struct FirstRows {
    values: Vec<Value>,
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
        }
        self.count += 1;
        self.values.append(&mut row);
        self.values.len() == self.count * self.width
    }

    fn row(&mut self, number: u32) -> &mut [Value] {
        let start = number as usize * self.width;
        &mut self.values[start..start + self.width]
    }
}

/// The rows of each group.
pub(in crate::exec) enum GroupRows {
    /// Only the first one, as the aggregates are computed.
    First {
        rows: FirstRows,
        /// The number that each group has in `rows`.
        order: Vec<u32>,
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
            loaded,
            number: None,
        }
    }

    pub(in crate::exec) fn len(&self) -> usize {
        match self {
            Self::First { order, .. } => order.len(),
            Self::All(groups) => groups.len(),
        }
    }

    pub(in crate::exec) fn get(&mut self, group: usize) -> &[Vec<Value>] {
        match self {
            Self::First {
                rows,
                order,
                loaded,
                number,
            } => {
                if let Some(before) = number.replace(order[group]) {
                    rows.row(before).swap_with_slice(&mut loaded[0]);
                }
                rows.row(order[group]).swap_with_slice(&mut loaded[0]);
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

    /// Keeps the groups with these numbers, which are in order.
    pub(in crate::exec) fn keep(&mut self, numbers: &[usize]) {
        if numbers.len() == self.len() {
            return;
        }
        match self {
            Self::First { order, .. } => *order = numbers.iter().map(|&n| order[n]).collect(),
            Self::All(groups) => {
                let kept = numbers.iter().map(|&n| std::mem::take(&mut groups[n]));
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
}
