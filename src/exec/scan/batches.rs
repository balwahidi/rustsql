//! Rows of one table for a join: only the columns that the statement uses, a batch at a time.

use crate::fast_hash::FastSet;
use std::collections::VecDeque;

use super::*;

/// Rows of one table. They hold only some of its columns, next to each other.
pub(in crate::exec) struct TableRows {
    /// Position in the table of each column that is held.
    columns: Vec<usize>,
    /// The values, row by row. Those after the last row are left from rows that were removed, so
    /// that their buffers can be used again.
    values: Vec<Value>,
    len: usize,
    /// Of strings and the like, which are not in `values` themselves.
    text_bytes: usize,
}

impl TableRows {
    /// `columns` are positions in the table, in any order.
    pub(in crate::exec) fn new(columns: impl IntoIterator<Item = usize>) -> Self {
        let mut columns: Vec<usize> = columns.into_iter().collect();
        columns.sort_unstable();
        columns.dedup();
        Self {
            columns,
            values: Vec::new(),
            len: 0,
            text_bytes: 0,
        }
    }

    /// Rows that have been read in full, `width` columns each.
    pub(in crate::exec) fn of(rows: Vec<Vec<Value>>, width: usize) -> Self {
        let mut out = Self::new(0..width);
        out.values.reserve(rows.len() * width);
        for row in rows {
            debug_assert_eq!(row.len(), width);
            out.text_bytes += row.iter().map(text_bytes).sum::<usize>();
            out.values.extend(row);
            out.len += 1;
        }
        out
    }

    pub(in crate::exec) fn len(&self) -> usize {
        self.len
    }

    pub(in crate::exec) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Memory that the rows take.
    pub(in crate::exec) fn bytes(&self) -> usize {
        self.values.len() * size_of::<Value>() + self.text_bytes
    }

    /// Positions in the table of the values of [`Self::row`].
    pub(in crate::exec) fn columns(&self) -> &[usize] {
        &self.columns
    }

    /// Where [`Self::row`] has a column of the table.
    pub(in crate::exec) fn position(&self, column: usize) -> Option<usize> {
        self.columns.binary_search(&column).ok()
    }

    #[inline]
    pub(in crate::exec) fn row(&self, i: usize) -> &[Value] {
        let width = self.columns.len();
        &self.values[i * width..(i + 1) * width]
    }

    pub(in crate::exec) fn iter(&self) -> impl Iterator<Item = &[Value]> {
        (0..self.len).map(|i| self.row(i))
    }

    /// Writes a row to its table's part of a joined row, reusing string buffers.
    #[inline]
    pub(in crate::exec) fn write(&self, i: usize, out: &mut [Value]) {
        write_columns(&self.columns, self.row(i), out);
    }

    /// Like [`Self::write`] for a row that is not needed again.
    #[inline]
    pub(in crate::exec) fn take(&mut self, i: usize, out: &mut [Value]) {
        let width = self.columns.len();
        let row = &mut self.values[i * width..(i + 1) * width];
        for (&column, value) in self.columns.iter().zip(row) {
            std::mem::swap(&mut out[column], value);
        }
    }

    pub(in crate::exec) fn clear(&mut self) {
        self.len = 0;
        self.text_bytes = 0;
    }

    /// The rows one by one, without the columns that are not held.
    pub(in crate::exec) fn into_rows(mut self) -> impl Iterator<Item = Vec<Value>> {
        let width = self.columns.len();
        self.values.truncate(self.len * width);
        let mut values = self.values.into_iter();
        (0..self.len).map(move |_| values.by_ref().take(width).collect())
    }

    pub(in crate::exec) fn push(&mut self, row: &RowRef<'_>) -> Result<(), SqlError> {
        self.push_with(row, &mut [])
    }

    /// Adds a row with the values of its last columns, which it does not have itself.
    pub(in crate::exec) fn push_with(
        &mut self,
        row: &RowRef<'_>,
        computed: &mut [Value],
    ) -> Result<(), SqlError> {
        let start = self.len * self.columns.len();
        let end = start + self.columns.len();
        if self.values.len() < end {
            self.values.resize(end, Value::Null);
        }
        let (own, rest) = self.values[start..end].split_at_mut(self.columns.len() - computed.len());
        for (&column, slot) in self.columns.iter().zip(own) {
            row.read_column(column, slot)?;
            self.text_bytes += text_bytes(slot);
        }
        for (value, slot) in computed.iter_mut().zip(rest) {
            self.text_bytes += text_bytes(value);
            std::mem::swap(value, slot);
        }
        self.len += 1;
        Ok(())
    }
}

/// Writes `values` to the given positions of `out`, reusing string buffers.
#[inline]
pub(in crate::exec) fn write_columns(columns: &[usize], values: &[Value], out: &mut [Value]) {
    for (&column, value) in columns.iter().zip(values) {
        match (&mut out[column], value) {
            (Value::Text(out), Value::Text(value)) => out.clone_from(value),
            (out, value) => *out = value.clone(),
        }
    }
}

#[inline]
fn text_bytes(value: &Value) -> usize {
    match value {
        Value::Text(s) => s.len(),
        Value::Json(s) => s.len(),
        Value::Bytes(b) => b.len(),
        Value::Enum { label, .. } | Value::Set { label, .. } => label.len(),
        _ => 0,
    }
}

impl RowRef<'_> {
    /// Reads a column as [`Self::column_value`] does, reusing the buffer of the string that `out`
    /// may hold.
    #[inline]
    fn read_column(&self, idx: usize, out: &mut Value) -> Result<(), SqlError> {
        *out = match &self.cells {
            Cells::Values(values) => {
                if let (Value::Text(out), Value::Text(text)) = (&mut *out, &values[idx]) {
                    out.clone_from(text);
                    return Ok(());
                }
                values[idx].clone()
            }
            Cells::Encoded { row, columns, .. } => {
                match (row.column(idx)?, columns[idx].col_type, &mut *out) {
                    (ValueRef::Null, ..) => Value::Null,
                    (ValueRef::Int(n), ColumnType::BigInt, _) => Value::BigInt(n),
                    (ValueRef::Text(text), _, Value::Text(out)) => {
                        out.clear();
                        out.push_str(text);
                        return Ok(());
                    }
                    _ => self.column_value(idx, NO_SPAN)?,
                }
            }
        };
        Ok(())
    }
}

/// A stored value always has a SQL form, so no error points at this.
pub(in crate::exec) const NO_SPAN: Span = Span::new(0, 0, 0, 0);

/// Which rows of a table to read, and which of its columns.
pub(in crate::exec) struct TableRead<'e, 't> {
    pub(in crate::exec) bt: &'e BoundTable,
    pub(in crate::exec) method: &'e AccessMethod,
    /// Columns the statement uses.
    pub(in crate::exec) needed: &'t FastSet<usize>,
    /// Conditions on this table alone, in the scope of `env`.
    pub(in crate::exec) terms: &'t [&'e Expr<'e>],
    pub(in crate::exec) env: Env<'e>,
}

impl<'e> TableRead<'e, '_> {
    fn scan(&self) -> Scan<'e> {
        Scan {
            bt: self.bt,
            method: self.method,
            needed: needed_cols_to_mask(self.needed, self.bt.schema.columns.len()),
        }
    }

    /// The conditions, and how many leading columns of a row they and the result read directly.
    fn compile(&self, rows: &TableRows) -> Option<(RowFilter<'e>, usize)> {
        // Virtual columns are computed when rows are decoded, which compiled reads skip.
        if self.bt.schema.has_virtual_column() {
            return None;
        }
        let compiler = Compiler::new(self.env);
        let filter = compiler.filter(None, self.terms)?;
        for &column in rows.columns() {
            compiler.column(column);
        }
        Some((filter, compiler.width()))
    }

    /// The conditions, for rows that are read in another way. `None` if one has no compiled form.
    pub(in crate::exec) fn filter(&self) -> Option<TableFilter<'e>> {
        let (filter, width) = self.compile(&TableRows::new([]))?;
        Some(TableFilter {
            filter,
            env: self.env,
            needed: self.scan().needed,
            width,
            starts: std::cell::RefCell::default(),
            passed: std::cell::Cell::default(),
        })
    }

    /// Adds the rows that meet the conditions to `rows`, until those take more than `max_bytes`.
    /// Returns how many rows were read, or `None`, with no row added, if the normal path has to
    /// do it.
    pub(in crate::exec) fn read_all(
        &self,
        store: &mut QueryStore<'_>,
        rows: &mut TableRows,
        max_bytes: usize,
    ) -> Result<Option<u64>, SqlError> {
        let Some((filter, width)) = self.compile(rows) else {
            return Ok(None);
        };
        let scan = self.scan();
        let found_keys = match self.method {
            AccessMethod::FullScan | AccessMethod::CoveringPkScan => {
                scan.only_found_keys(store, &filter)?
            }
            _ => None,
        };
        let scan = Scan {
            method: found_keys.as_ref().unwrap_or(self.method),
            ..scan
        };
        let mut read = 0;
        let done = scan.run(store, self.env.ctx, width, &mut |row| {
            read += 1;
            if filter.matches(&row, &self.env)? {
                rows.push(&row)?;
            }
            Ok(rows.bytes() <= max_bytes)
        })?;
        Ok(done.then_some(read))
    }
}

/// A read of a table that stops after some rows and goes on from there.
pub(in crate::exec) struct BatchScan<'e, 's> {
    scan: Scan<'e>,
    env: Env<'e>,
    filter: RowFilter<'e>,
    width: usize,
    changes: Option<Changes<'s>>,
    in_key_order: bool,
    /// What is still to be read.
    ranges: VecDeque<KeyRange>,
    /// Rows read so far, whether or not they met the conditions.
    pub(in crate::exec) read: u64,
}

impl<'e, 's> BatchScan<'e, 's> {
    /// Returns `None` if the table cannot be read like this. `rows` has the columns to read.
    pub(in crate::exec) fn open(
        store: &QueryStore<'s>,
        table: &TableRead<'e, '_>,
        rows: &TableRows,
    ) -> Result<Option<Self>, SqlError> {
        if !table.bt.is_user_table() || key_elsewhere(&table.bt.table_name).is_some() {
            return Ok(None);
        }
        let ranges = match table.method {
            AccessMethod::FullScan | AccessMethod::CoveringPkScan => VecDeque::from([KeyRange {
                start: None,
                start_inc: true,
                end: None,
                end_inc: true,
            }]),
            AccessMethod::PrimaryRange { ranges, .. } => ranges.iter().cloned().collect(),
            _ => return Ok(None),
        };
        let Some((filter, width)) = table.compile(rows) else {
            return Ok(None);
        };
        let scan = table.scan();
        let changes = store
            .snapshot_change_flags(&table.bt.table_name)?
            .filter(|&(_, has_local, has_history, _)| has_local || has_history)
            .map(|(table_id, _, has_history, snap)| {
                Changes::new(table_id, has_history, snap, &table.bt.schema)
            })
            .transpose()?;
        let in_key_order = scan.in_key_order(store);
        // Changed rows then come last, after the rows of which the last key is known.
        if !in_key_order
            && (changes.is_some() || matches!(table.method, AccessMethod::PrimaryRange { .. }))
        {
            return Ok(None);
        }
        Ok(Some(Self {
            scan,
            env: table.env,
            filter,
            width,
            changes,
            in_key_order,
            ranges,
            read: 0,
        }))
    }

    /// Adds rows that meet the conditions until there are `want`, or no more. Returns whether
    /// there may be more.
    pub(in crate::exec) fn read(
        &mut self,
        store: &mut QueryStore<'_>,
        rows: &mut TableRows,
        want: usize,
    ) -> Result<bool, SqlError> {
        while rows.len() < want {
            let Some(range) = self.ranges.front() else {
                return Ok(false);
            };
            let mut last = None;
            let (read, filter, env) = (&mut self.read, &self.filter, &self.env);
            let went_on = self.scan.visit_range(
                store,
                self.changes.as_ref(),
                range,
                self.in_key_order,
                self.width,
                &mut |row| {
                    if read.is_multiple_of(CANCEL_CHECK_ROWS) {
                        env.ctx.check_cancelled()?;
                    }
                    *read += 1;
                    if filter.matches(&row, env)? {
                        rows.push(&row)?;
                        if rows.len() >= want {
                            last = Some(row.key.to_vec());
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            )?;
            if went_on {
                self.ranges.pop_front();
            } else if let Some(range) = self.ranges.front_mut() {
                range.start = last;
                range.start_inc = false;
            }
        }
        Ok(!self.ranges.is_empty())
    }
}
