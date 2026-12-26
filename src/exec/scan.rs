//! One pass over a table: filters and aggregates are computed on the stored rows.
//!
//! The normal path decodes every row into a `Vec<Value>`, filters the rows with the expression
//! interpreter and collects the rows of each group before it aggregates them. Here `WHERE` terms,
//! group keys and aggregate arguments are compiled once per statement (names resolved, collations
//! chosen, constants folded, patterns parsed) and then run on rows that are still encoded, so a row
//! that is filtered out or only counted is never copied. Whatever has no compiled form is given to
//! the interpreter, so results are the same. Callers get `None` or `false` for the shapes this
//! module leaves to the normal path.

pub(super) mod batches;
mod cases;
mod concat;
mod group_rows;
pub(super) mod key_table;
mod known_values;
mod membership;
mod native;
pub(super) mod projection;
mod windows;

use std::cell::{OnceCell, RefCell};
use std::rc::Rc;

use self::cases::{Cases, InList};
use self::concat::{Concat, Texts};
use self::group_rows::FirstRows;
pub(super) use self::group_rows::GroupRows;
use self::key_table::KeyTable;
use self::known_values::KnownValues;
use self::membership::{Candidate, Membership};
use self::native::Native;
use self::projection::{Added, Output, Projected, ProjectedRows, Projection};
use super::functions::datetime::DatePart;
use super::operators::Operator;
use super::text_rows::{append_decimal, append_digits, append_str, append_value};
use super::*;
use crate::collation::LikePattern;
use crate::fast_hash::{FastMap, FastSet};
use crate::regex::CompiledRegex;
use crate::stmt_env;
use crate::storage::format::{
    EncodedRow, INVALID_PAGE_ID, ValueRef, decode_row_projected, reconstruct_set_label,
};
use crate::types::MICROS_PER_DAY;

/// Rows between two checks for cancellation.
const CANCEL_CHECK_ROWS: u64 = 256;

// ---------------------------------------------------------------------------------------------
// Rows
// ---------------------------------------------------------------------------------------------

/// A row during a scan, encoded or decoded.
pub(super) struct RowRef<'a> {
    cells: Cells<'a>,
    /// Where the row stands in the table. Empty for rows of which nobody asks.
    key: &'a [u8],
    /// The decoded form of an encoded row, made when the interpreter needs it.
    decoded: OnceCell<Vec<Value>>,
}

enum Cells<'a> {
    Encoded {
        row: EncodedRow<'a>,
        bytes: &'a [u8],
        columns: &'a [ColumnDef],
        /// Columns the statement uses.
        needed: Option<u64>,
    },
    Values(&'a [Value]),
}

/// A stored value of `column`.
#[inline]
fn stored_value<'a>(value: ValueRef<'a>, column: &'a ColumnDef) -> EvalValue<'a> {
    match value {
        ValueRef::Null => EvalValue::Null,
        ValueRef::Int(n) => EvalValue::Int(i128::from(n)),
        ValueRef::UInt(n) => EvalValue::UInt(n),
        ValueRef::Float32(v) => EvalValue::Float32(v),
        ValueRef::Float(v) => EvalValue::Float(v),
        ValueRef::Decimal(v) => EvalValue::Decimal(v),
        ValueRef::Date(v) => EvalValue::Date(v),
        ValueRef::DateTime(v) => {
            EvalValue::DateTime(crate::storage::format::session_us(column.col_type, v))
        }
        ValueRef::Time(v) => EvalValue::Time(v),
        ValueRef::Year(v) => EvalValue::Year(v),
        ValueRef::Bit { value, width } => EvalValue::Bit { value, width },
        ValueRef::Enum(n) => EvalValue::Enum {
            idx: n,
            label: Cow::Borrowed(
                usize::from(n)
                    .checked_sub(1)
                    .and_then(|i| column.enum_values.get(i))
                    .map_or("", String::as_str),
            ),
        },
        ValueRef::Set(bits) => EvalValue::Set {
            bits,
            label: Cow::Owned(reconstruct_set_label(&column.enum_values, bits).into_string()),
        },
        ValueRef::Text(s) => EvalValue::Text(Cow::Borrowed(s)),
        ValueRef::Json(s) => EvalValue::Json(Cow::Borrowed(s)),
        ValueRef::Bytes(b) => EvalValue::Bytes(Cow::Borrowed(b)),
    }
}

impl<'a> RowRef<'a> {
    pub(super) fn values(row: &'a [Value]) -> Self {
        Self {
            cells: Cells::Values(row),
            key: &[],
            decoded: OnceCell::new(),
        }
    }

    fn at(self, key: &'a [u8]) -> Self {
        Self { key, ..self }
    }

    /// The value of a column if it is `NULL` or fits an `i64`.
    #[inline]
    fn int(&self, idx: usize) -> Result<Option<i64>, NotInt> {
        match &self.cells {
            Cells::Values(values) => match values[idx] {
                Value::Null => Ok(None),
                Value::TinyInt(n) => Ok(Some(n.into())),
                Value::SmallInt(n) => Ok(Some(n.into())),
                Value::Int(n) => Ok(Some(n.into())),
                Value::BigInt(n) => Ok(Some(n)),
                _ => Err(NotInt),
            },
            Cells::Encoded { row, .. } => match row.column(idx) {
                Ok(ValueRef::Null) => Ok(None),
                Ok(ValueRef::Int(n)) => Ok(Some(n)),
                _ => Err(NotInt),
            },
        }
    }

    /// The value of a column if it is `NULL` or text.
    #[inline]
    fn text(&self, idx: usize) -> Result<Option<&str>, NotInt> {
        match &self.cells {
            Cells::Values(values) => match &values[idx] {
                Value::Null => Ok(None),
                Value::Text(s) => Ok(Some(s)),
                _ => Err(NotInt),
            },
            Cells::Encoded { row, .. } => match row.column(idx) {
                Ok(ValueRef::Null) => Ok(None),
                Ok(ValueRef::Text(s)) => Ok(Some(s)),
                _ => Err(NotInt),
            },
        }
    }

    /// `SUBSTRING` of a stored text up to whose end the text is ASCII, which only reads that much of
    /// it. `None`: it has to be found another way.
    #[inline]
    fn ascii_part(&self, idx: usize, position: i128, length: Option<i128>) -> Option<&str> {
        let Cells::Encoded { row, .. } = &self.cells else {
            return None;
        };
        let text = row.text_bytes(idx)?;
        let start = usize::try_from(position).ok()?.checked_sub(1)?;
        let end = start.checked_add(usize::try_from(length?).ok()?)?;
        let head = &text[..end.min(text.len())];
        head.is_ascii()
            .then(|| std::str::from_utf8(head.get(start..).unwrap_or_default()).ok())?
    }

    /// Appends a column as the text protocol sends it.
    #[inline]
    fn append_text(
        &self,
        idx: usize,
        meta: &ColumnMeta,
        out: &mut Vec<u8>,
    ) -> Result<(), SqlError> {
        if let Cells::Encoded { row, columns, .. } = &self.cells {
            match row.column(idx)? {
                ValueRef::Null => out.push(0xFB),
                ValueRef::Int(n) => append_digits(out, n < 0, n.unsigned_abs(), 0, 1),
                ValueRef::Text(s) | ValueRef::Json(s) => append_str(out, s.as_bytes()),
                ValueRef::Decimal(number) => append_decimal(out, number),
                other => append_value(out, Some(meta), &stored_value(other, &columns[idx])),
            }
        } else {
            append_value(out, Some(meta), &self.column(idx)?);
        }
        Ok(())
    }

    /// A date, or a date and time in the session's time zone, in microseconds since 1970.
    #[inline]
    fn micros(&self, idx: usize) -> Result<Option<i64>, NotInt> {
        let days = |d: i32| i64::from(d) * MICROS_PER_DAY;
        match &self.cells {
            Cells::Values(values) => match values[idx] {
                Value::Null => Ok(None),
                Value::Date(d) => Ok(Some(days(d))),
                Value::DateTime(us) => Ok(Some(us)),
                _ => Err(NotInt),
            },
            Cells::Encoded { row, columns, .. } => match row.column(idx) {
                Ok(ValueRef::Null) => Ok(None),
                Ok(ValueRef::Date(d)) => Ok(Some(days(d))),
                Ok(ValueRef::DateTime(us)) => {
                    let col_type = columns[idx].col_type;
                    Ok(Some(crate::storage::format::session_us(col_type, us)))
                }
                _ => Err(NotInt),
            },
        }
    }

    #[inline]
    pub(super) fn column(&self, idx: usize) -> Result<EvalValue<'a>, SqlError> {
        match &self.cells {
            Cells::Values(values) => Ok(value_to_eval(&values[idx])),
            Cells::Encoded { row, columns, .. } => {
                Ok(stored_value(row.column(idx)?, &columns[idx]))
            }
        }
    }

    /// A column as the normal path would give it, with the integer type of the column.
    fn column_value(&self, idx: usize, span: Span) -> Result<Value, SqlError> {
        let (row, columns) = match &self.cells {
            Cells::Values(values) => return Ok(values[idx].clone()),
            Cells::Encoded { row, columns, .. } => (row, columns),
        };
        let exact = match (row.column(idx)?, columns[idx].col_type) {
            (ValueRef::Int(n), ColumnType::TinyInt) => i8::try_from(n).map(Value::TinyInt),
            (ValueRef::Int(n), ColumnType::SmallInt) => i16::try_from(n).map(Value::SmallInt),
            (ValueRef::Int(n), ColumnType::MediumInt | ColumnType::Int) => {
                i32::try_from(n).map(Value::Int)
            }
            _ => return self.column(idx)?.to_sql_value(span),
        };
        exact.map_err(|_| SqlError::storage(format!("corrupt integer in column {idx}")))
    }

    /// A stored row, of which the first `width` columns can be read directly.
    fn encoded(
        bytes: &'a [u8],
        columns: &'a [ColumnDef],
        needed: Option<u64>,
        width: usize,
        starts: &'a mut Vec<u32>,
    ) -> Result<Self, SqlError> {
        Ok(Self {
            cells: Cells::Encoded {
                row: EncodedRow::locate(bytes, columns.len(), width, starts)?,
                bytes,
                columns,
                needed,
            },
            key: &[],
            decoded: OnceCell::new(),
        })
    }

    /// The row as the interpreter takes it. Columns the statement does not use are `NULL`.
    fn decoded(&self) -> Result<&[Value], SqlError> {
        match &self.cells {
            Cells::Values(values) => Ok(values),
            Cells::Encoded { .. } => {
                if let Some(values) = self.decoded.get() {
                    return Ok(values);
                }
                let values = self.decode()?;
                Ok(self.decoded.get_or_init(|| values))
            }
        }
    }

    fn decode(&self) -> Result<Vec<Value>, SqlError> {
        match &self.cells {
            Cells::Values(values) => Ok(values.to_vec()),
            Cells::Encoded {
                bytes,
                columns,
                needed,
                ..
            } => Ok(decode_row_projected(bytes, columns, *needed, None)?.unwrap_or_default()),
        }
    }

    pub(super) fn into_values(mut self) -> Result<Vec<Value>, SqlError> {
        match self.decoded.take() {
            Some(values) => Ok(values),
            None => self.decode(),
        }
    }

    fn to_values(&self) -> Result<Vec<Value>, SqlError> {
        match self.decoded.get() {
            Some(values) => Ok(values.clone()),
            None => self.decode(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------------------------------

/// What to read from a table.
pub(super) struct Scan<'a> {
    pub(super) bt: &'a BoundTable,
    pub(super) method: &'a AccessMethod,
    /// Columns the statement uses.
    pub(super) needed: Option<u64>,
}

/// `visit`, with the canonical key of every row noted if `noted`.
fn noting<'f>(
    table: &'f str,
    noted: bool,
    visit: &'f mut dyn FnMut(RowRef<'_>) -> Result<bool, SqlError>,
) -> impl FnMut(RowRef<'_>) -> Result<bool, SqlError> + 'f {
    move |row| {
        if noted {
            read_log::note_key(table, row.key);
        }
        visit(row)
    }
}

/// A read of an index.
struct IndexRead<'a> {
    idx_pos: usize,
    /// The parts of it that are read, or `None` for all of it.
    ranges: Option<Cow<'a, [KeyRange]>>,
    /// Whether the index has every needed column.
    has_all: bool,
}

/// Rows that passed a filter.
struct FilteredRows {
    rows: Vec<Vec<Value>>,
    read: u64,
}

impl Scan<'_> {
    /// Passes every row to `visit` until it returns `false`. Returns `false`, having visited
    /// nothing, if the access method is not one that this module reads.
    ///
    /// Compiled expressions read the first `width` columns. Rows come in key order if
    /// [`Self::in_key_order`] says so.
    fn run(
        &self,
        store: &mut QueryStore<'_>,
        ctx: EvalCtx<'_>,
        width: usize,
        visit: &mut dyn FnMut(RowRef<'_>) -> Result<bool, SqlError>,
    ) -> Result<bool, SqlError> {
        let mut seen = 0u64;
        let mut visit = |row: RowRef<'_>| -> Result<bool, SqlError> {
            if seen.is_multiple_of(CANCEL_CHECK_ROWS) {
                ctx.check_cancelled()?;
            }
            seen += 1;
            visit(row)
        };
        if matches!(self.method, AccessMethod::Impossible) {
            return Ok(true);
        }
        let rows: Box<dyn Iterator<Item = &Vec<Value>>> = match &self.bt.source {
            BoundTableSource::UserTable if key_elsewhere(&self.bt.table_name).is_some() => {
                let mut bt = self.bt.clone();
                let scanned = store.elsewhere(&self.bt.table_name, |s, key| {
                    key.clone_into(&mut bt.table_name);
                    let scan = Scan { bt: &bt, ..*self };
                    scan.run_stored(s, width, &mut visit)
                });
                return scanned.unwrap_or(Ok(false));
            }
            BoundTableSource::UserTable => {
                return self.run_stored(store, width, &mut visit);
            }
            BoundTableSource::VirtualTable => match store.get_bound_virtual_table(self.bt) {
                Some(table) => Box::new(table.rows.values()),
                None => return Ok(true),
            },
            BoundTableSource::Derived { rows } => Box::new(rows.iter()),
            BoundTableSource::Cte { rows } => Box::new(rows.iter()),
        };
        for row in rows {
            if !visit(RowRef::values(row))? {
                break;
            }
        }
        Ok(true)
    }

    fn run_stored(
        &self,
        store: &mut QueryStore<'_>,
        width: usize,
        visit: &mut dyn FnMut(RowRef<'_>) -> Result<bool, SqlError>,
    ) -> Result<bool, SqlError> {
        let whole_table = [KeyRange {
            start: None,
            start_inc: true,
            end: None,
            end_inc: true,
        }];
        let name = &self.bt.table_name;
        let changes = store
            .snapshot_change_flags(name)?
            .filter(|&(_, has_local, has_history, _)| has_local || has_history)
            .map(|(table_id, _, has_history, snap)| {
                Changes::new(table_id, has_history, snap, &self.bt.schema)
            })
            .transpose()?;
        let ranges: &[KeyRange] = match self.method {
            AccessMethod::FullScan | AccessMethod::CoveringPkScan => &whole_table,
            AccessMethod::PrimaryRange { ranges, .. } => ranges,
            _ => {
                let Some(IndexRead {
                    idx_pos,
                    ranges,
                    has_all,
                }) = self.index()
                else {
                    return Ok(false);
                };
                if changes.is_none()
                    && !read_log::recording()
                    && let QueryStore::Persistent { store, overlay, .. } = store
                {
                    let columns = &self.bt.schema.columns;
                    let mut starts = Vec::with_capacity(width);
                    for range in ranges.as_deref().unwrap_or(&whole_table) {
                        let mut stopped = false;
                        let mut failure = None;
                        let mut go_on = |visited: Result<bool, SqlError>| {
                            let go_on = visited.unwrap_or_else(|err| {
                                failure = Some(err);
                                false
                            });
                            stopped |= !go_on;
                            Ok(go_on)
                        };
                        let (start, end) = (range.start.as_deref(), range.end.as_deref());
                        if has_all {
                            store.visit_index_rows(
                                *overlay,
                                name,
                                idx_pos,
                                start,
                                range.start_inc,
                                end,
                                range.end_inc,
                                self.needed,
                                &mut |row| go_on(visit(RowRef::values(row))),
                            )?;
                        } else {
                            store.visit_rows_by_index(
                                *overlay,
                                name,
                                idx_pos,
                                start,
                                range.start_inc,
                                end,
                                range.end_inc,
                                &mut |key, bytes| {
                                    let needed = self.needed;
                                    let row =
                                        RowRef::encoded(bytes, columns, needed, width, &mut starts);
                                    go_on(row.and_then(|row| visit(row.at(key))))
                                },
                            )?;
                        }
                        if let Some(err) = failure {
                            return Err(err);
                        }
                        if stopped {
                            break;
                        }
                    }
                    return Ok(true);
                }
                if ranges.is_some() {
                    return Ok(false);
                }
                &whole_table
            }
        };
        let in_key_order = self.in_key_order(store);
        if !in_key_order && matches!(self.method, AccessMethod::PrimaryRange { .. }) {
            return Ok(false);
        }

        for range in ranges {
            if !self.visit_range(store, changes.as_ref(), range, in_key_order, width, visit)? {
                break;
            }
        }
        Ok(true)
    }

    /// Passes the rows of one range of the table to `visit`. Returns `false` once that has.
    fn visit_range(
        &self,
        store: &mut QueryStore<'_>,
        changes: Option<&Changes<'_>>,
        range: &KeyRange,
        in_key_order: bool,
        width: usize,
        visit: &mut dyn FnMut(RowRef<'_>) -> Result<bool, SqlError>,
    ) -> Result<bool, SqlError> {
        let name = &self.bt.table_name;
        let schema = &self.bt.schema;
        let columns = &schema.columns;
        let key_columns = primary_key_columns(schema);
        let mut noted = read_log::recording();
        if noted && !read_log::has_row_keys(schema) {
            read_log::note_whole(name);
            noted = false;
        }
        let mut last_key = Vec::new();
        let mut starts = Vec::with_capacity(width);
        let mut merge = changes.map(|c| ChangeMerge::new(c, range));
        let mut stopped = false;
        match store {
            QueryStore::Persistent { store, overlay, .. } => {
                // A snapshot's changes apply to the committed table.
                let overlay = overlay.filter(|_| changes.is_none());
                let mut failure = None;
                let mut visit_entry = |key: &[u8], bytes: &[u8]| -> Result<bool, SqlError> {
                    if let Some(merge) = &mut merge {
                        let step = if in_key_order {
                            merge.before(key, &mut noting(name, noted, visit))?
                        } else {
                            let row = decode_row_projected(bytes, columns, key_columns, None)?;
                            merge.unordered(schema, &row.unwrap_or_default())?
                        };
                        match step {
                            Step::Visit => {}
                            Step::Skip => return Ok(true),
                            Step::Stop => return Ok(false),
                        }
                    }
                    if noted {
                        last_key.clear();
                        last_key.extend_from_slice(key);
                        if in_key_order {
                            read_log::note_key(name, key);
                        } else {
                            let row = decode_row_projected(bytes, columns, key_columns, None)?;
                            read_log::note_row(name, schema, &row.unwrap_or_default())?;
                        }
                    }
                    let row = RowRef::encoded(bytes, columns, self.needed, width, &mut starts)?;
                    visit(row.at(key))
                };
                store.visit_encoded_rows(
                    overlay,
                    name,
                    range.start.as_deref(),
                    range.start_inc,
                    range.end.as_deref(),
                    range.end_inc,
                    &mut |key, bytes| {
                        let go_on = visit_entry(key, bytes).unwrap_or_else(|err| {
                            failure = Some(err);
                            false
                        });
                        stopped |= !go_on;
                        Ok(go_on)
                    },
                )?;
                if let Some(err) = failure {
                    return Err(err);
                }
            }
            QueryStore::InMemory { tables, .. } => {
                let Some(table) = tables.get(name) else {
                    return Err(SqlError::unknown_table(name, None));
                };
                if let Some(bounds) = key_bounds(range) {
                    for (key, row) in table.rows.range::<[u8], _>(bounds) {
                        let step = match merge.as_mut() {
                            None => Step::Visit,
                            Some(merge) if in_key_order => {
                                merge.before(key, &mut noting(name, noted, visit))?
                            }
                            Some(merge) => merge.unordered(schema, row)?,
                        };
                        if noted && matches!(step, Step::Visit) {
                            last_key.clone_from(key);
                            read_log::note_row(name, schema, row)?;
                        }
                        let go_on = match step {
                            Step::Visit => visit(RowRef::values(row).at(key))?,
                            Step::Skip => true,
                            Step::Stop => false,
                        };
                        if !go_on {
                            stopped = true;
                            break;
                        }
                    }
                }
            }
        }
        let went_on =
            !stopped && merge.map_or(Ok(true), |m| m.rest(&mut noting(name, noted, visit)))?;
        if noted && (!went_on || range.end.is_none()) {
            let stopped_at = (!went_on).then_some(last_key.as_slice());
            read_log::note_scan(name, range.start.as_deref(), stopped_at);
        }
        Ok(went_on)
    }

    /// The index that is read, instead of the table or to find rows of it.
    fn index(&self) -> Option<IndexRead<'_>> {
        match self.method {
            AccessMethod::CoveringIndexScan { idx_pos } => Some(IndexRead {
                idx_pos: *idx_pos,
                ranges: None,
                has_all: true,
            }),
            AccessMethod::SecondaryRange {
                idx_pos,
                ranges,
                covering,
                ..
            } => Some(IndexRead {
                idx_pos: *idx_pos,
                ranges: Some(Cow::Borrowed(ranges)),
                has_all: *covering,
            }),
            AccessMethod::SecondaryRef {
                idx_pos,
                prefix,
                covering,
                ..
            } => {
                let range = KeyRange {
                    start: Some(prefix.clone()),
                    start_inc: true,
                    end: next_prefix_key(prefix),
                    end_inc: false,
                };
                Some(IndexRead {
                    idx_pos: *idx_pos,
                    ranges: Some(Cow::Owned(vec![range])),
                    has_all: *covering,
                })
            }
            _ => None,
        }
    }

    /// Up to `limit` rows that pass the filter, in key order, and the number of rows read. Returns
    /// `None` if the access method is not one that this module reads.
    fn filtered(
        &self,
        store: &mut QueryStore<'_>,
        compiler: &Compiler<'_>,
        filter: &RowFilter<'_>,
        limit: Option<usize>,
    ) -> Result<Option<FilteredRows>, SqlError> {
        let env = &compiler.env;
        // An index has an order of its own.
        let in_key_order = self.index().is_some() || self.in_key_order(store);
        let schema = &self.bt.schema;
        let scan = Scan {
            needed: if in_key_order {
                self.needed
            } else {
                // The key is needed for sorting.
                self.needed
                    .and_then(|needed| Some(needed | primary_key_columns(schema)?))
            },
            ..*self
        };
        let mut rows = Vec::new();
        let mut read = 0;
        let scanned = scan.run(store, env.ctx, compiler.width(), &mut |row| {
            read += 1;
            if filter.matches(&row, env)? {
                rows.push(row.into_values()?);
            }
            Ok(limit.is_none_or(|limit| rows.len() < limit))
        })?;
        if !in_key_order {
            // The normal path gives rows in this order.
            let mut keyed = rows
                .into_iter()
                .map(|row| Ok((encode_raw_pk(schema, &row)?, row)))
                .collect::<Result<Vec<_>, SqlError>>()?;
            keyed.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
            rows = keyed.into_iter().map(|(_, row)| row).collect();
        }
        Ok(scanned.then_some(FilteredRows { rows, read }))
    }

    /// Computes the result of the query from the rows that pass the filter. Returns `None` if the
    /// normal path has to do that.
    fn project<'e>(
        &self,
        store: &mut QueryStore<'_>,
        compiler: &Compiler<'e>,
        filter: &RowFilter<'_>,
        output: Output<'e>,
    ) -> Result<Option<Scanned<'e>>, SqlError> {
        if self.index().is_none() && !self.in_key_order(store) {
            return Ok(None);
        }
        let Some(plan) = Projection::new(compiler, output) else {
            return Ok(None);
        };
        let env = &compiler.env;
        let mut rows = ProjectedRows::new(&plan, env.ctx);
        // `run` either visits no row or all that are wanted.
        rows.send_at_once();
        let mut added = Added::More;
        let (mut read, mut kept) = (0, 0);
        let scanned = self.run(store, env.ctx, compiler.width(), &mut |row| {
            read += 1;
            if filter.matches(&row, env)? {
                kept += 1;
                added = rows.add(&row, env)?;
            }
            Ok(added == Added::More)
        })?;
        if !scanned || added == Added::Unsupported {
            return Ok(None);
        }
        let Some(projected) = rows.finish(env)? else {
            return Ok(None);
        };
        Ok(Some(Scanned {
            rows: ScannedRows::Projected(projected),
            unchecked: Vec::new(),
            read,
            kept,
            unprojectable: false,
        }))
    }

    /// The keys that a set lookup of the filter leaves over, if reading those is less work than
    /// reading the whole table.
    fn only_found_keys(
        &self,
        store: &mut QueryStore<'_>,
        filter: &RowFilter<'_>,
    ) -> Result<Option<AccessMethod>, SqlError> {
        /// Rows that can be read one after the other in the time that finding one takes.
        const ROWS_PER_LOOKUP: u64 = 8;
        let schema = &self.bt.schema;
        let &[key_column] = schema.pk_cols() else {
            return Ok(None);
        };
        if !self.bt.is_user_table() || !self.in_key_order(store) {
            return Ok(None);
        }
        let values = filter.0.iter().find_map(|pred| match pred {
            Pred::Member(set) => set.column_values().filter(|&(c, _)| c == key_column),
            _ => None,
        });
        let Some((_, values)) = values else {
            return Ok(None);
        };
        let max_ranges = store.estimated_row_count(&self.bt.table_name)? / ROWS_PER_LOOKUP;
        let column = &schema.columns[key_column];
        let mut ranges: Vec<KeyRange> = Vec::new();
        let mut last = None;
        for n in values {
            // A value that the column cannot hold is in no row.
            let Some(value) = int_of_type(n, column.col_type) else {
                continue;
            };
            let key = encode_raw_pk_val(column, &value)?;
            match ranges.last_mut() {
                Some(range) if last.is_some_and(|last: i64| last.checked_add(1) == Some(n)) => {
                    range.end = Some(key);
                }
                _ => ranges.push(KeyRange {
                    start: Some(key.clone()),
                    start_inc: true,
                    end: Some(key),
                    end_inc: true,
                }),
            }
            last = Some(n);
            if ranges.len() as u64 > max_ranges {
                return Ok(None);
            }
        }
        Ok(Some(AccessMethod::PrimaryRange {
            ranges,
            matched_cols: 1,
            covering: false,
        }))
    }

    /// Whether rows are stored by their key. Otherwise the table has row ids of its own, and its
    /// primary key is an index on them.
    fn in_key_order(&self, store: &QueryStore<'_>) -> bool {
        Self::stores_by_key(store, self.bt)
    }

    fn stores_by_key(store: &QueryStore<'_>, bt: &BoundTable) -> bool {
        let name = &bt.table_name;
        if key_elsewhere(name).is_some() {
            // Both kinds of store keep a table with row ids and a primary key in the same way.
            return !bt.has_pk_map;
        }
        !bt.is_user_table()
            || match store {
                QueryStore::Persistent { store, overlay, .. } => store
                    .get_entry_in_tx(*overlay, name)
                    .is_none_or(|e| e.pk_index_root_page == INVALID_PAGE_ID),
                QueryStore::InMemory { tables, .. } => {
                    tables.get(name).is_none_or(|t| t.pk_map.is_none())
                }
            }
    }
}

/// `n` as an integer column stores it, if it can.
fn int_of_type(n: i64, col_type: ColumnType) -> Option<Value> {
    match col_type {
        ColumnType::TinyInt => n.try_into().ok().map(Value::TinyInt),
        ColumnType::SmallInt => n.try_into().ok().map(Value::SmallInt),
        ColumnType::MediumInt | ColumnType::Int => n.try_into().ok().map(Value::Int),
        ColumnType::BigInt => Some(Value::BigInt(n)),
        ColumnType::TinyIntUnsigned
        | ColumnType::SmallIntUnsigned
        | ColumnType::MediumIntUnsigned
        | ColumnType::IntUnsigned
        | ColumnType::BigIntUnsigned => n.try_into().ok().map(Value::UInt),
        _ => None,
    }
}

/// The columns of the primary key as a mask, or `None` for all columns.
fn primary_key_columns(schema: &TableSchema) -> Option<u64> {
    schema.pk_cols().iter().try_fold(0u64, |mask, &c| {
        Some(mask | 1u64.checked_shl(u32::try_from(c).ok()?)?)
    })
}

type Bounds<'a> = (std::ops::Bound<&'a [u8]>, std::ops::Bound<&'a [u8]>);

/// The bounds of a key range, or `None` if nothing can be in it.
fn key_bounds(range: &KeyRange) -> Option<Bounds<'_>> {
    use std::ops::Bound;
    if let (Some(start), Some(end)) = (&range.start, &range.end)
        && (start > end || (start == end && !(range.start_inc && range.end_inc)))
    {
        return None;
    }
    let bound = |key: &'_ Option<Vec<u8>>, inclusive| match key {
        None => Bound::Unbounded,
        Some(_) if inclusive => Bound::Included(()),
        Some(_) => Bound::Excluded(()),
    };
    let start = bound(&range.start, range.start_inc);
    let end = bound(&range.end, range.end_inc);
    Some((
        start.map(|()| range.start.as_deref().unwrap_or_default()),
        end.map(|()| range.end.as_deref().unwrap_or_default()),
    ))
}

/// What a statement's snapshot sees on top of the stored table, by key: a changed or added row, or
/// `None` for one that is not there.
struct Changes<'a>(BTreeMap<Vec<u8>, Option<Cow<'a, [Value]>>>);

impl<'a> Changes<'a> {
    fn new(
        table_id: u32,
        has_history: bool,
        snap: SnapshotReadCtx<'a>,
        schema: &TableSchema,
    ) -> Result<Self, StorageError> {
        let mut rows = BTreeMap::new();
        if has_history {
            for (key, row) in snap.mvcc.historical_table_delta(table_id, snap.snap_seq) {
                let row = row.map(|r| session_row(Some(schema), r)).transpose()?;
                rows.insert(key, row.map(Cow::Owned));
            }
        }
        // The transaction's own changes come last.
        for (key, mutation) in snap
            .write_buf
            .and_then(|buf| buf.table_mutations(table_id))
            .into_iter()
            .flatten()
        {
            let row = match mutation {
                RowMutation::Upsert { row, .. } => Some(Cow::Borrowed(row.as_slice())),
                RowMutation::Delete => None,
            };
            rows.insert(key.clone(), row);
        }
        Ok(Self(rows))
    }
}

enum Step {
    Visit,
    Skip,
    Stop,
}

type ChangeIter<'c, 'a> =
    std::iter::Peekable<std::collections::btree_map::Range<'c, Vec<u8>, Option<Cow<'a, [Value]>>>>;

/// Puts changed rows in their place among the stored rows of one key range.
struct ChangeMerge<'c, 'a> {
    changes: &'c Changes<'a>,
    /// Those not visited yet.
    rest: Option<ChangeIter<'c, 'a>>,
}

impl<'c, 'a> ChangeMerge<'c, 'a> {
    fn new(changes: &'c Changes<'a>, range: &KeyRange) -> Self {
        Self {
            changes,
            rest: key_bounds(range).map(|bounds| changes.0.range::<[u8], _>(bounds).peekable()),
        }
    }

    /// Says what to do with a stored row when rows do not come in key order. All changed rows are
    /// then visited last.
    fn unordered(&self, schema: &TableSchema, row: &[Value]) -> Result<Step, SqlError> {
        let changed =
            encode_raw_pk(schema, row)?.is_some_and(|key| self.changes.0.contains_key(&key));
        Ok(if changed { Step::Skip } else { Step::Visit })
    }

    /// Visits the changed rows up to and including `key`, and says what to do with the stored row
    /// that has this key.
    fn before(
        &mut self,
        key: &[u8],
        visit: &mut dyn FnMut(RowRef<'_>) -> Result<bool, SqlError>,
    ) -> Result<Step, SqlError> {
        let Some(changes) = &mut self.rest else {
            return Ok(Step::Visit);
        };
        while let Some((changed_key, row)) = changes.next_if(|(k, _)| k.as_slice() <= key) {
            if let Some(row) = row
                && !visit(RowRef::values(row).at(changed_key))?
            {
                return Ok(Step::Stop);
            }
            if changed_key.as_slice() == key {
                return Ok(Step::Skip);
            }
        }
        Ok(Step::Visit)
    }

    /// Visits the changed rows after the last stored one.
    fn rest(
        self,
        visit: &mut dyn FnMut(RowRef<'_>) -> Result<bool, SqlError>,
    ) -> Result<bool, SqlError> {
        for (key, row) in self.rest.into_iter().flatten() {
            if let Some(row) = row
                && !visit(RowRef::values(row).at(key))?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------------------------
// Compiled expressions
// ---------------------------------------------------------------------------------------------

/// What expressions are compiled for and evaluated in.
#[derive(Clone, Copy)]
pub(super) struct Env<'c> {
    pub(super) scope: &'c QueryScope,
    pub(super) outer: Option<&'c OuterCtx<'c>>,
    pub(super) ctx: EvalCtx<'c>,
    pub(super) params: &'c [Value],
}

impl Env<'_> {
    fn collation(&self, expr: &Expr<'_>) -> Result<DerivedCollation, SqlError> {
        let outer = self.outer.map(OuterScope::Ctx);
        correlated_collation(expr, Some(self.scope), None, outer.as_ref(), self.ctx)
    }

    /// [`operand_collation`] with `subquery` for the collation of the column a subquery selects.
    fn operand_collation(
        &self,
        expr: &Expr<'_>,
        subquery: impl Fn(&QueryBody<'_>) -> Option<DerivedCollation>,
    ) -> Result<DerivedCollation, SqlError> {
        let outer = self.outer.map(OuterScope::Ctx);
        derive_collation(
            expr,
            Some(self.scope),
            None,
            self.ctx,
            &mut |operand| match operand {
                RuntimeOperand::Param(idx) => numeric_param_collation(self.params, idx),
                RuntimeOperand::Subquery(query) => subquery(query),
                RuntimeOperand::OuterColumn(column) => {
                    outer_column_collation(column, outer.as_ref(), self.ctx)
                }
            },
        )
    }
}

/// A value computed from a row. Columns are positions in the row of all joined tables.
enum Node<'e> {
    Const(EvalValue<'static>),
    Column(usize),
    /// `+`, `-` or `*`.
    Arith {
        op: BinaryOp,
        left: Box<Node<'e>>,
        right: Box<Node<'e>>,
        span: Span,
    },
    /// `/` or `%`.
    Divide {
        op: BinaryOp,
        left: Box<Node<'e>>,
        right: Box<Node<'e>>,
        span: Span,
    },
    /// An operator with one operand, such as `-` or `CAST`: the whole expression, its operand, and
    /// the compiled operand.
    Unary(&'e Expr<'e>, &'e Expr<'e>, Box<Node<'e>>),
    Case {
        whens: Vec<(Pred<'e>, Node<'e>)>,
        otherwise: Option<Box<Node<'e>>>,
        result: CommonType,
    },
    Bool(Box<Pred<'e>>),
    /// An integer calculation, and its general form for the rows that it is not enough for.
    Int(IntNode, Box<Node<'e>>),
    /// A bit operator, `DIV`, `XOR` or `IS TRUE`.
    Operator {
        op: Operator,
        args: Vec<Node<'e>>,
        span: Span,
    },
    Call(Box<FuncCall<'e>>),
    /// A function call that needs less than that.
    Native(Box<Native<'e>>, Span),
    /// A date and time as a string with this many fraction digits, unless there is no number of
    /// them, and a `BIT` as its bytes. Other values stay as they are.
    TimeText {
        node: Box<Node<'e>>,
        fsp: Option<u8>,
        is_binary: bool,
    },
    /// A date and time with this many fraction digits as a number.
    TimeNumber(Box<Node<'e>>, u8),
    /// A `BIT` as a number. Other values stay as they are.
    BitNumber(Box<Node<'e>>),
    /// The integers of a `ZEROFILL` column as strings with this many digits.
    ZeroFilled(Box<Node<'e>>, u8),
    /// An operand whose string is read as a number.
    Number(&'e Expr<'e>, Box<Node<'e>>),
    /// An `IF` or `CASE` whose number depends on the chosen branch.
    InterpretedNumber(&'e Expr<'e>, choices::Use),
    Interpreted(&'e Expr<'e>),
}

/// A function call with what is the same for every row.
struct FuncCall<'e> {
    func: ScalarFunc,
    name: &'e str,
    exprs: &'e [Expr<'e>],
    span: Span,
    args: Vec<Node<'e>>,
    /// The collations of the arguments and the type of the result, once a row has asked for them.
    collations: Vec<OnceCell<DerivedCollation>>,
    result: OnceCell<CommonType>,
}

/// The arguments of a call for one row.
struct RowArgs<'r, 'e, 'x, 'y> {
    call: &'r FuncCall<'e>,
    row: &'r RowRef<'x>,
    env: &'r Env<'y>,
}

/// The value of a cell, which `init` gives the first time.
fn once<T: Copy>(
    cell: &OnceCell<T>,
    init: impl FnOnce() -> Result<T, SqlError>,
) -> Result<T, SqlError> {
    match cell.get() {
        Some(value) => Ok(*value),
        None => {
            let value = init()?;
            Ok(*cell.get_or_init(|| value))
        }
    }
}

impl<'r> functions::CompiledArgs<'r> for RowArgs<'r, '_, '_, '_> {
    fn value(&self, i: usize) -> Result<EvalValue<'r>, SqlError> {
        self.call.args[i].eval(self.row, self.env)
    }

    fn collation(&self, i: usize) -> Result<DerivedCollation, SqlError> {
        once(&self.call.collations[i], || {
            self.env.collation(&self.call.exprs[i])
        })
    }

    fn outer(&self) -> Option<&OuterCtx<'_>> {
        self.env.outer
    }

    fn zerofill(&self, i: usize) -> Option<u8> {
        match self.call.args[i] {
            Node::Column(column) => zerofill::of_column(self.env.scope, column),
            _ => zerofill::width(
                &self.call.exprs[i],
                Some(self.env.scope),
                None,
                self.env.outer,
            ),
        }
    }

    fn result_type(&self, first: usize, digits: Digits) -> Result<CommonType, SqlError> {
        let Env {
            scope,
            outer,
            ctx,
            params,
        } = *self.env;
        once(&self.call.result, || {
            CommonType::of(
                self.call.exprs[first..].iter(),
                digits,
                Some(scope),
                None,
                outer,
                ctx,
                params,
                &mut |e| self.env.operand_collation(e, |_| None),
            )
        })
    }
}

/// A calculation with integer columns that stays within `i64`.
enum IntNode {
    Const(i64),
    Column(usize),
    /// `YEAR` and the like of a date column.
    DatePart(DatePart, usize),
    /// `LENGTH` or `CHAR_LENGTH` of a text column.
    Length {
        column: usize,
        in_characters: bool,
    },
    Abs(Box<IntNode>),
    /// `+`, `-`, `*` or `%`.
    Arith {
        op: BinaryOp,
        operands: Box<(IntNode, IntNode)>,
        /// Whether a result below zero is an error, which the general form reports.
        unsigned: bool,
    },
}

/// A value that an [`IntNode`] cannot work with: an overflow, a large unsigned number or something
/// else that the general form has to deal with.
struct NotInt;

impl IntNode {
    /// Whether the result is a `BIGINT UNSIGNED`. A column with a value that is one is [`NotInt`].
    const fn is_unsigned(&self) -> bool {
        match self {
            Self::DatePart(part, _) => matches!(part, DatePart::Year),
            Self::Abs(operand) => operand.is_unsigned(),
            Self::Arith { unsigned, .. } => *unsigned,
            _ => false,
        }
    }

    fn eval(&self, row: &RowRef<'_>) -> Result<Option<i64>, NotInt> {
        match self {
            Self::Const(n) => Ok(Some(*n)),
            Self::Column(idx) => row.int(*idx),
            Self::DatePart(part, idx) => match row.micros(*idx)? {
                Some(us) => part.of_micros(us).map(Some).ok_or(NotInt),
                None => Ok(None),
            },
            Self::Length {
                column,
                in_characters,
            } => Ok(row.text(*column)?.map(|text| {
                (if *in_characters {
                    text.chars().count()
                } else {
                    text.len()
                }) as i64
            })),
            Self::Abs(operand) => match operand.eval(row)? {
                Some(n) => n.checked_abs().map(Some).ok_or(NotInt),
                None => Ok(None),
            },
            Self::Arith {
                op,
                operands,
                unsigned,
            } => {
                let (Some(l), Some(r)) = (operands.0.eval(row)?, operands.1.eval(row)?) else {
                    return Ok(None);
                };
                let result = match op {
                    BinaryOp::Add => l.checked_add(r),
                    BinaryOp::Sub => l.checked_sub(r),
                    BinaryOp::Mul => l.checked_mul(r),
                    // Nothing for a division by zero, which the general form reports.
                    BinaryOp::Mod => l.checked_rem(r),
                    _ => None,
                };
                result
                    .filter(|&n| n >= 0 || !unsigned)
                    .map(Some)
                    .ok_or(NotInt)
            }
        }
    }
}

/// The date and time that a string is next to a date, if all of it is one.
fn whole_moment(text: &str) -> Option<i64> {
    let moment = convert::parse_moment(text)?;
    (!moment.truncated).then_some(moment.micros)
}

/// The operands of a comparison of which some are computed for each row. What they are decides how
/// some of their values compare (see [`mixes_kinds`]).
struct Operands<'e, const N: usize> {
    exprs: [&'e Expr<'e>; N],
    /// What the constant strings among them are next to a date, in microseconds since 1970.
    moments: [Option<i64>; N],
    /// Whether one is a `NULLIF`, whose dates and times are texts next to strings.
    has_nullif: bool,
    /// The fraction digits of their types, for a time that is compared as a text.
    digits: [u8; N],
}

impl<'e, const N: usize> Operands<'e, N> {
    fn new(exprs: [&'e Expr<'e>; N], nodes: [&Node<'_>; N]) -> Self {
        Self {
            exprs,
            digits: [0; N],
            has_nullif: exprs.iter().any(|e| choices::is_nullif(e)),
            moments: nodes.map(|node| match node {
                Node::Const(EvalValue::Text(text)) => whole_moment(text),
                _ => None,
            }),
        }
    }

    /// All values as microseconds, if each is a date or a string that is one.
    #[inline]
    fn as_moments(&self, values: [&EvalValue<'_>; N]) -> Option<[i64; N]> {
        if self.has_nullif {
            return None;
        }
        let mut all = [0; N];
        for (i, value) in values.into_iter().enumerate() {
            all[i] = match value {
                EvalValue::Date(days) => i64::from(*days) * MICROS_PER_DAY,
                EvalValue::DateTime(us) => *us,
                _ => self.moments[i]?,
            };
        }
        Some(all)
    }
}

/// Whether two values with this order are related by `op`.
fn holds(op: BinaryOp, order: Ordering) -> bool {
    match op {
        BinaryOp::Neq => order != Ordering::Equal,
        BinaryOp::Lt => order == Ordering::Less,
        BinaryOp::LtEq => order != Ordering::Greater,
        BinaryOp::Gt => order == Ordering::Greater,
        BinaryOp::GtEq => order != Ordering::Less,
        _ => order == Ordering::Equal,
    }
}

/// A condition on a row.
enum Pred<'e> {
    Const(TriBool),
    Not(Box<Pred<'e>>),
    And(Box<Pred<'e>>, Box<Pred<'e>>),
    /// Like `And`, for a condition where `NULL` is the same as false.
    All(RowFilter<'e>),
    /// One of them is true.
    Any(Vec<Pred<'e>>),
    /// The same, looked up by the value of a column.
    Cases(Box<Cases<'e>>),
    IsNull(Node<'e>),
    /// An integer column is within `low..=high`.
    IntRange {
        column: usize,
        low: i128,
        high: i128,
    },
    /// An integer column equals one of the sorted `values`.
    IntIn {
        column: usize,
        values: Vec<i128>,
        has_null: bool,
    },
    Compare {
        op: BinaryOp,
        left: Node<'e>,
        right: Node<'e>,
        collation: Collation,
        span: Span,
        /// See [`is_computed`].
        operands: Option<Box<Operands<'e, 2>>>,
    },
    IntCompare {
        op: BinaryOp,
        left: IntNode,
        right: IntNode,
        /// The same comparison for the rows that integers are not enough for.
        general: Box<Pred<'e>>,
    },
    Between {
        value: Node<'e>,
        low: Node<'e>,
        high: Node<'e>,
        /// The operands are of one kind in every row.
        one_kind: bool,
        collation: Collation,
        span: Span,
        operands: Option<Box<Operands<'e, 3>>>,
    },
    In(Node<'e>, InList<'e>),
    Like {
        value: Node<'e>,
        pattern: LikePattern,
        negated: bool,
        /// For values that are not text.
        expr: &'e Expr<'e>,
    },
    Regexp {
        value: Node<'e>,
        regex: Rc<CompiledRegex>,
        negated: bool,
        /// For values that are not text.
        expr: &'e Expr<'e>,
    },
    Truth(Node<'e>, Span),
    /// The condition of a `CASE`.
    BranchTruth(Node<'e>, Span),
    /// A subquery condition.
    Member(Box<Membership<'e>>),
    Interpreted(&'e Expr<'e>),
}

impl EvalValue<'_> {
    /// The same value without copying its text.
    pub(super) fn reborrow(&self) -> EvalValue<'_> {
        match self {
            Self::Text(s) => EvalValue::Text(Cow::Borrowed(s)),
            Self::Json(s) => EvalValue::Json(Cow::Borrowed(s)),
            Self::Bytes(b) => EvalValue::Bytes(Cow::Borrowed(b)),
            Self::RawStringBytes(b) => EvalValue::RawStringBytes(Cow::Borrowed(b)),
            Self::Enum { idx, label } => EvalValue::Enum {
                idx: *idx,
                label: Cow::Borrowed(label),
            },
            Self::Set { bits, label } => EvalValue::Set {
                bits: *bits,
                label: Cow::Borrowed(label),
            },
            other => other.clone(),
        }
    }
}

/// See [`Node::TimeText`].
fn time_as_text(value: EvalValue<'_>, fsp: Option<u8>, is_binary: bool) -> EvalValue<'_> {
    if let EvalValue::Bit { value, width } = value {
        return EvalValue::Bytes(Cow::Owned(bit_to_be_bytes(value, width)));
    }
    let Some(fsp) = fsp.filter(|_| matches!(value, EvalValue::DateTime(_) | EvalValue::Time(_)))
    else {
        return value;
    };
    let text = temporal_text(&value, fsp);
    if is_binary {
        EvalValue::Bytes(Cow::Owned(text.into_bytes()))
    } else {
        EvalValue::Text(Cow::Owned(text))
    }
}

impl<'e> Node<'e> {
    fn eval<'r>(
        &'r self,
        row: &'r RowRef<'_>,
        env: &'r Env<'_>,
    ) -> Result<EvalValue<'r>, SqlError> {
        match self {
            Self::Const(v) => Ok(v.reborrow()),
            Self::Column(idx) => row.column(*idx),
            Self::Arith {
                op,
                left,
                right,
                span,
            } => eval_arithmetic(
                *op,
                left.eval(row, env)?,
                right.eval(row, env)?,
                env.ctx,
                *span,
            ),
            Self::Divide {
                op,
                left,
                right,
                span,
            } => {
                let (left, right) = (left.eval(row, env)?, right.eval(row, env)?);
                match op {
                    BinaryOp::Div => eval_division(left, right, env.ctx, *span),
                    _ => eval_modulo(left, right, env.ctx, *span),
                }
            }
            Self::Unary(expr, operand, node) => apply_to_operand(
                expr,
                operand,
                node.eval(row, env)?,
                Some(env.scope),
                env.ctx,
            ),
            Self::Case {
                whens,
                otherwise,
                result,
            } => {
                let mut chosen = otherwise.as_deref();
                for (condition, value) in whens {
                    if condition.eval(row, env)?.is_true() {
                        chosen = Some(value);
                        break;
                    }
                }
                let value = match chosen {
                    Some(node) => node.eval(row, env)?,
                    None => EvalValue::Null,
                };
                Ok(result.convert(value))
            }
            Self::Int(int, general) => match int.eval(row) {
                Ok(Some(n)) if int.is_unsigned() => Ok(EvalValue::UInt(n as u64)),
                Ok(Some(n)) => Ok(EvalValue::Int(n.into())),
                Ok(None) => Ok(EvalValue::Null),
                Err(NotInt) => general.eval(row, env),
            },
            Self::Operator { op, args, span } => match args.as_slice() {
                [a] => op.apply(&[a.eval(row, env)?], &[], env.ctx, *span),
                [a, b] => op.apply(&[a.eval(row, env)?, b.eval(row, env)?], &[], env.ctx, *span),
                _ => unreachable!("compiled operators take one or two operands"),
            },
            Self::Call(call) => eval_scalar_func(
                call.func,
                &mut functions::Call {
                    name: call.name,
                    args: call.exprs,
                    span: call.span,
                    scope: Some(env.scope),
                    // There is a row, but it is only read through `compiled`.
                    src: EvalSource::Row(&[]),
                    aliases: None,
                    ctx: env.ctx,
                    params: env.params,
                    context: "field list",
                    upsert: None,
                    subq: None,
                    compiled: Some(&RowArgs { call, row, env }),
                    memory: None,
                },
            ),
            Self::Native(native, span) => {
                let value = native.eval(row, env)?;
                env.ctx.config.functions.check_failure(*span)?;
                Ok(value)
            }
            Self::TimeText {
                node,
                fsp,
                is_binary,
            } => Ok(time_as_text(node.eval(row, env)?, *fsp, *is_binary)),
            Self::TimeNumber(node, fsp) => Ok(exact_time::number(node.eval(row, env)?, *fsp)),
            Self::BitNumber(node) => Ok(match node.eval(row, env)? {
                EvalValue::Bit { value, .. } => EvalValue::UInt(value),
                value => value,
            }),
            Self::ZeroFilled(node, width) => Ok(zerofill::fill(node.eval(row, env)?, *width)),
            Self::Number(expr, node) => Ok(convert::operand_number(expr, node.eval(row, env)?)),
            Self::Bool(pred) => Ok(match pred.eval(row, env)? {
                TriBool::True => EvalValue::Bool(true),
                TriBool::False => EvalValue::Bool(false),
                TriBool::Unknown => EvalValue::Null,
            }),
            Self::InterpretedNumber(expr, what_for) => {
                choices::Row::of_group(Some(env.scope), row.decoded()?, env.ctx, env.params)
                    .number_for(*what_for, expr, None)
            }
            Self::Interpreted(expr) => eval_expr_with_upsert(
                expr,
                Some(env.scope),
                EvalSource::Row(row.decoded()?),
                None,
                env.ctx,
                env.params,
                "field list",
                None,
                None,
            ),
        }
    }
}

impl Pred<'_> {
    fn eval(&self, row: &RowRef<'_>, env: &Env<'_>) -> Result<TriBool, SqlError> {
        let int = |column: usize| -> Result<Option<i128>, SqlError> {
            if let Ok(n) = row.int(column) {
                return Ok(n.map(i128::from));
            }
            match row.column(column)? {
                EvalValue::Int(n) => Ok(Some(n)),
                EvalValue::UInt(n) => Ok(Some(i128::from(n))),
                EvalValue::Null => Ok(None),
                other => Err(SqlError::type_error(
                    format!("Expected an integer, found {other:?}"),
                    None,
                )),
            }
        };
        Ok(match self {
            Self::Const(v) => *v,
            Self::Not(pred) => pred.eval(row, env)?.not(),
            Self::And(left, right) => match left.eval(row, env)? {
                TriBool::False => TriBool::False,
                left => left.and(right.eval(row, env)?),
            },
            Self::All(filter) => TriBool::from_bool(filter.matches(row, env)?),
            Self::Any(preds) => cases::eval_any(preds.iter(), row, env)?,
            Self::Cases(cases) => cases.eval(row, env)?,
            Self::IsNull(node) => {
                TriBool::from_bool(matches!(node.eval(row, env)?, EvalValue::Null))
            }
            Self::IntRange { column, low, high } => match int(*column)? {
                Some(n) => TriBool::from_bool(*low <= n && n <= *high),
                None => TriBool::Unknown,
            },
            Self::IntIn {
                column,
                values,
                has_null,
            } => match int(*column)? {
                Some(n) if values.binary_search(&n).is_ok() => TriBool::True,
                Some(_) if !has_null => TriBool::False,
                _ => TriBool::Unknown,
            },
            Self::Compare {
                op,
                left,
                right,
                collation,
                span,
                operands,
            } => {
                let (left, right) = (left.eval(row, env)?, right.eval(row, env)?);
                if let (EvalValue::Text(l), EvalValue::Text(r)) = (&left, &right) {
                    return Ok(TriBool::from_bool(match op {
                        BinaryOp::Eq if collation.is_binary() => l == r,
                        BinaryOp::Neq if collation.is_binary() => l != r,
                        _ => holds(*op, collation.cmp_str(l, r)),
                    }));
                }
                match operands {
                    Some(operands) if mixes_kinds(&left, &right) || operands.has_nullif => {
                        if let Some([left, right]) = operands.as_moments([&left, &right]) {
                            return Ok(TriBool::from_bool(holds(*op, left.cmp(&right))));
                        }
                        let [l, r] = operands.exprs;
                        let digits = |i: usize| operands.digits[i];
                        let (l, r) = ((l, left), (r, right));
                        compare_operands([l, r], *op, *collation, env.ctx, *span, digits, None)?
                    }
                    _ => compare_eval_values_collated(
                        &left, &right, *op, *collation, env.ctx, *span,
                    )?,
                }
            }
            Self::IntCompare {
                op,
                left,
                right,
                general,
            } => match (left.eval(row), right.eval(row)) {
                (Ok(Some(l)), Ok(Some(r))) => TriBool::from_bool(match op {
                    BinaryOp::Eq | BinaryOp::NullSafeEq => l == r,
                    BinaryOp::Neq => l != r,
                    BinaryOp::Lt => l < r,
                    BinaryOp::LtEq => l <= r,
                    BinaryOp::Gt => l > r,
                    BinaryOp::GtEq => l >= r,
                    _ => return general.eval(row, env),
                }),
                _ => general.eval(row, env)?,
            },
            Self::Between {
                value,
                low,
                high,
                one_kind,
                collation,
                span,
                operands,
            } => {
                let mut value = value.eval(row, env)?;
                let (mut low, mut high) = (low.eval(row, env)?, high.eval(row, env)?);
                let mut kinds = convert::Kinds::default();
                if !one_kind {
                    for operand in [&value, &low, &high] {
                        kinds.add(operand);
                    }
                }
                if let Some(operands) = operands
                    && (kinds.are_mixed()
                        || matches!(value, EvalValue::Year(_))
                        || matches!(low, EvalValue::Null)
                        || matches!(high, EvalValue::Null))
                {
                    if let Some([value, low, high]) = operands.as_moments([&value, &low, &high]) {
                        return Ok(TriBool::from_bool(low <= value && value <= high));
                    }
                    let [v, l, h] = operands.exprs;
                    let values = [(v, value), (l, low), (h, high)];
                    let outer = env.outer.map(OuterScope::Ctx);
                    let type_of = |e: &Expr<'_>| {
                        let (scope, outer) = (Some(env.scope), outer.as_ref());
                        infer_expr_type(e, scope, None, outer, None, env.ctx, env.params, 0)
                    };
                    let is_stored = || false;
                    return is_between(
                        values,
                        *collation,
                        env.ctx,
                        env.params,
                        *span,
                        type_of,
                        |e| {
                            exact_time::fraction_digits(
                                e,
                                Some(env.scope),
                                None,
                                env.ctx,
                                env.params,
                                None,
                            )
                        },
                        is_stored,
                        None,
                    );
                }
                convert::between_operands(
                    [&mut value, &mut low, &mut high],
                    kinds,
                    env.ctx,
                    *span,
                )?;
                let cmp = |bound, op| {
                    compare_eval_values_collated(&value, bound, op, *collation, env.ctx, *span)
                };
                cmp(&low, BinaryOp::GtEq)?.and(cmp(&high, BinaryOp::LtEq)?)
            }
            Self::In(value, list) => list.has(&value.eval(row, env)?, env.ctx)?,
            Self::Like {
                value,
                pattern,
                negated,
                expr,
            } => match value.eval(row, env)? {
                EvalValue::Null => TriBool::Unknown,
                EvalValue::Text(s) => TriBool::from_bool(pattern.matches(&s) != *negated),
                _ => interpret_condition(expr, row, env)?,
            },
            Self::Regexp {
                value,
                regex,
                negated,
                expr,
            } => match value.eval(row, env)? {
                EvalValue::Null => TriBool::Unknown,
                EvalValue::Text(s) => {
                    let matched = regex
                        .is_match(&s)
                        .map_err(|failure| failure.error(Some(expr.span)))?;
                    TriBool::from_bool(matched != *negated)
                }
                _ => interpret_condition(expr, row, env)?,
            },
            Self::Truth(node, span) => eval_truth(&node.eval(row, env)?, env.ctx, *span)?,
            Self::BranchTruth(node, span) => branch_truth(&node.eval(row, env)?, env.ctx, *span)?,
            Self::Member(membership) => membership.eval(row, env)?,
            Self::Interpreted(expr) => interpret_condition(expr, row, env)?,
        })
    }
}

/// The node of a value whose string may be a number of its own, see [`convert::own_number`].
fn own_number_node<'e>(expr: &'e Expr<'e>, node: Node<'e>) -> Node<'e> {
    match node {
        Node::Const(value) => Node::Const(convert::operand_number(expr, value)),
        node if convert::is_own_number(expr) => Node::Number(expr, Box::new(node)),
        node => node,
    }
}

/// Whether an operand of a comparison is computed for each row. A comparison of columns and
/// constants is compiled only if their values say how they compare; what an expression gives is
/// only known for each row, and some values need more (see [`mixes_kinds`]).
fn is_computed<const N: usize>(operands: [&Node<'_>; N]) -> bool {
    !operands
        .iter()
        .all(|node| matches!(node, Node::Column(_) | Node::Const(_)))
}

/// Whether how two values compare can depend on the expressions they come from, as it does for a
/// date next to something else, a `YEAR` and a binary string.
fn mixes_kinds(left: &EvalValue<'_>, right: &EvalValue<'_>) -> bool {
    !matches!(left, EvalValue::Null)
        && !matches!(right, EvalValue::Null)
        && (is_temporal(left) != is_temporal(right)
            || matches!(left, EvalValue::Text(_)) != matches!(right, EvalValue::Text(_))
            || is_year_or_binary(left)
            || is_year_or_binary(right))
}

pub(super) fn is_temporal(value: &EvalValue<'_>) -> bool {
    matches!(
        value,
        EvalValue::Date(_) | EvalValue::DateTime(_) | EvalValue::Time(_)
    )
}

fn is_year_or_binary(value: &EvalValue<'_>) -> bool {
    matches!(value, EvalValue::Year(_) | EvalValue::Bytes(_))
}

fn interpret_condition(
    expr: &Expr<'_>,
    row: &RowRef<'_>,
    env: &Env<'_>,
) -> Result<TriBool, SqlError> {
    eval_bool_with_upsert(
        expr,
        Some(env.scope),
        EvalSource::Row(row.decoded()?),
        None,
        env.ctx,
        env.params,
        "where clause",
        None,
        None,
    )
}

/// Calls `f` with each direct operand of an expression. Subqueries are not looked into.
pub(super) fn for_each_operand<'e>(expr: &'e Expr<'e>, f: &mut dyn FnMut(&'e Expr<'e>)) {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::BitLit(_)
        | ExprKind::Placeholder(_)
        | ExprKind::Column { .. }
        | ExprKind::SysVar { .. }
        | ExprKind::UserVar(_)
        | ExprKind::ScalarSubquery(_)
        | ExprKind::Exists { .. }
        | ExprKind::CurrentUser
        | ExprKind::SelectRef(_)
        | ExprKind::ConnectionId
        | ExprKind::DefaultVal => {}
        ExprKind::MatchAgainst { query, .. } => f(query),
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::UnaryBinary(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::AssignUserVar { value: e, .. }
        | ExprKind::Cast { expr: e, .. }
        | ExprKind::Collate { expr: e, .. }
        | ExprKind::ConvertUsing { expr: e, .. }
        | ExprKind::InSubquery { expr: e, .. }
        | ExprKind::QuantifiedSubquery { expr: e, .. } => f(e),
        ExprKind::Binary { left, right, .. } => {
            f(left);
            f(right);
        }
        ExprKind::Between {
            expr, low, high, ..
        } => {
            f(expr);
            f(low);
            f(high);
        }
        ExprKind::InList { expr, list, .. } => {
            f(expr);
            list.iter().for_each(f);
        }
        ExprKind::Like {
            expr,
            pattern,
            escape,
            ..
        } => {
            f(expr);
            f(pattern);
            if let Some(e) = escape {
                f(e);
            }
        }
        ExprKind::Regexp { expr, pattern, .. } => {
            f(expr);
            f(pattern);
        }
        ExprKind::Case {
            operand,
            when_clauses,
            else_expr,
        } => {
            if let Some(e) = operand {
                f(e);
            }
            for (when, then) in when_clauses {
                f(when);
                f(then);
            }
            if let Some(e) = else_expr {
                f(e);
            }
        }
        ExprKind::FuncCall { args, .. } | ExprKind::Aggregate { args, .. } => {
            args.iter().for_each(f);
        }
        ExprKind::Window { args, over, .. } => {
            args.iter().for_each(&mut *f);
            over.partition_by.iter().for_each(&mut *f);
            over.order_by.iter().for_each(|o| f(&o.expr));
            for e in over.frame.iter().flat_map(|fr| fr.offset_exprs()).flatten() {
                f(e);
            }
        }
        ExprKind::GroupConcat {
            exprs, order_by, ..
        } => {
            exprs.iter().for_each(&mut *f);
            order_by.iter().for_each(|o| f(&o.expr));
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            f(base);
            f(amount);
        }
    }
}

pub(super) fn is_temporal_type(col: ColumnType) -> bool {
    matches!(
        col,
        ColumnType::Time | ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
    )
}

/// Whether a column holds strings or the labels of an `ENUM` or `SET`.
fn is_string_type(col: ColumnType) -> bool {
    col.is_text_like()
        || matches!(
            col,
            ColumnType::Binary(_) | ColumnType::VarBinary(_) | ColumnType::Blob
        )
}

/// Whether `test` holds for `expr` or anything in it, not counting subqueries.
pub(super) fn varies(expr: &Expr<'_>) -> bool {
    expr_any(expr, &|kind| {
        matches!(
            kind,
            ExprKind::Column { .. }
                | ExprKind::UserVar(_)
                | ExprKind::AssignUserVar { .. }
                | ExprKind::Aggregate { .. }
                | ExprKind::GroupConcat { .. }
                | ExprKind::Window { .. }
                | ExprKind::ScalarSubquery(_)
                | ExprKind::Exists { .. }
                | ExprKind::InSubquery { .. }
                | ExprKind::QuantifiedSubquery { .. }
                | ExprKind::DefaultVal
                | ExprKind::SelectRef(_)
                // Needs the index, not only the row.
                | ExprKind::MatchAgainst { .. }
        ) || matches!(kind, ExprKind::FuncCall { name, args }
            if functions::is_volatile(name, args.len()))
    })
}

pub(super) fn expr_any(expr: &Expr<'_>, test: &dyn Fn(&ExprKind<'_>) -> bool) -> bool {
    let mut found = test(&expr.kind);
    if !found {
        for_each_operand(expr, &mut |e| found = found || expr_any(e, test));
    }
    found
}

/// Whether `test` holds for `expr` or a part of it. Subqueries are not looked into.
pub(crate) fn any_part(expr: &Expr<'_>, test: &dyn Fn(&Expr<'_>) -> bool) -> bool {
    let mut found = test(expr);
    if !found {
        for_each_operand(expr, &mut |e| found = found || any_part(e, test));
    }
    found
}

/// Compiles expressions of one statement, and notes how many columns of the row they read.
pub(super) struct Compiler<'c> {
    env: Env<'c>,
    width: std::cell::Cell<usize>,
    /// Subqueries that have been run because their value is the same for every row.
    subqueries: RefCell<HashMap<usize, (EvalValue<'static>, DerivedCollation)>>,
    /// Where a row has the result of a window function, by the address of its expression.
    windows: HashMap<usize, usize>,
    /// Columns that compiled expressions read directly.
    columns: RefCell<BTreeSet<usize>>,
    /// Some expression has been left to the interpreter, which reads other columns.
    interprets: std::cell::Cell<bool>,
    /// The expression at hand is a condition, not a value.
    in_condition: std::cell::Cell<bool>,
}

impl<'c> Compiler<'c> {
    pub(super) fn new(env: Env<'c>) -> Self {
        Self {
            env,
            width: std::cell::Cell::new(0),
            subqueries: RefCell::default(),
            windows: HashMap::new(),
            columns: RefCell::default(),
            interprets: std::cell::Cell::new(false),
            in_condition: std::cell::Cell::new(false),
        }
    }

    /// A compiler for what is computed after window functions, given where a row has their results.
    fn after_windows(env: Env<'c>, windows: HashMap<usize, usize>) -> Self {
        Self {
            windows,
            ..Self::new(env)
        }
    }

    /// Number of leading columns that everything compiled so far reads directly.
    pub(super) fn width(&self) -> usize {
        self.width.get()
    }

    /// Compiles `WHERE` terms that must all be true, and the scan's own check that a column is, or
    /// is not, `NULL`. Returns `None` if a term has no compiled form.
    pub(super) fn filter<'e>(
        &self,
        null_check: Option<RowColFilter>,
        terms: &[&'e Expr<'e>],
    ) -> Option<RowFilter<'e>> {
        let null_check = null_check.map(|check| match check {
            RowColFilter::IsNull(c) => Pred::IsNull(self.column(c)),
            RowColFilter::IsNotNull(c) => Pred::Not(Box::new(Pred::IsNull(self.column(c)))),
        });
        let mut terms = terms.to_vec();
        self.conditions().sort_terms(&mut terms);
        self.in_condition.set(true);
        let preds = self.conditions_of(terms, TriBool::False);
        self.in_condition.set(false);
        let mut all: Vec<Pred<'e>> = null_check.into_iter().collect();
        all.extend(preds?);
        Some(RowFilter(all))
    }

    /// The terms of an `AND` or `OR` up to a constant one that decides it: `end`, or `NULL` for an
    /// `AND`.
    fn conditions_of<'e>(&self, terms: Vec<&'e Expr<'e>>, end: TriBool) -> Option<Vec<Pred<'e>>> {
        let mut preds = Vec::with_capacity(terms.len());
        for term in terms {
            let pred = self.condition(term)?;
            let decides = matches!(pred, Pred::Const(value)
                if value == end || end == TriBool::False && value == TriBool::Unknown);
            preds.push(pred);
            if decides {
                break;
            }
        }
        Some(preds)
    }

    fn conditions(&self) -> Conditions<'_, '_> {
        Conditions {
            scope: Some(self.env.scope),
            aliases: None,
            ctx: self.env.ctx,
            params: self.env.params,
            context: "where clause",
        }
    }

    /// A predicate that is only looked at for being true.
    fn condition<'e>(&self, expr: &'e Expr<'e>) -> Option<Pred<'e>> {
        let ExprKind::Binary {
            op: op @ (BinaryOp::And | BinaryOp::Or),
            ..
        } = &expr.kind
        else {
            return self.pred(expr);
        };
        let mut terms = Vec::new();
        flatten_chain(expr, *op, &mut terms);
        if *op == BinaryOp::And {
            self.conditions().sort_terms(&mut terms);
        } else {
            terms.sort_by_key(|term| !expr_is_deterministic_const(term));
        }
        Some(if *op == BinaryOp::And {
            Pred::All(RowFilter(self.conditions_of(terms, TriBool::False)?))
        } else {
            cases::any_of(self.conditions_of(terms, TriBool::True)?)
        })
    }

    /// The operands of an `AND` or `OR` in the order that they are evaluated in.
    fn in_order<'e>(
        &self,
        left: &'e Expr<'e>,
        right: &'e Expr<'e>,
    ) -> (&'e Expr<'e>, &'e Expr<'e>) {
        if self.in_condition.get() {
            conditions::constant_first(left, right)
        } else {
            (left, right)
        }
    }

    /// The outer side of a correlated subquery's key term.
    fn outer_key<'e>(&self, expr: &'e Expr<'e>, domain: HashJoinDomain) -> Option<Node<'e>> {
        let node = self.node(expr)?;
        let known = match &node {
            Node::Column(_) => self.column_type(&node).is_some(),
            Node::Const(value) => membership::is_in_domain(value, domain),
            _ => false,
        };
        known.then_some(node)
    }

    fn column(&self, idx: usize) -> Node<'static> {
        self.width.set(self.width.get().max(idx + 1));
        self.columns.borrow_mut().insert(idx);
        Node::Column(idx)
    }

    /// The type of a stored column. Other tables can have values that are not of the column's type.
    fn column_type(&self, node: &Node<'_>) -> Option<ColumnType> {
        match node {
            Node::Column(idx) => find_col_def_by_global(self.env.scope, *idx)
                .filter(|(table, _)| table.is_user_table())
                .map(|(_, column)| column.col_type),
            _ => None,
        }
    }

    /// The type of a column, also of a derived table, which [`Self::column_type`] leaves out.
    fn declared_type(&self, node: &Node<'_>) -> Option<ColumnType> {
        match node {
            Node::Column(idx) => {
                find_col_def_by_global(self.env.scope, *idx).map(|(_, column)| column.col_type)
            }
            _ => None,
        }
    }

    fn static_type(&self, expr: &Expr<'_>) -> Option<ColumnType> {
        let outer = self.env.outer.map(OuterScope::Ctx);
        let (scope, ctx) = (Some(self.env.scope), self.env.ctx);
        infer_expr_type(
            expr,
            scope,
            None,
            outer.as_ref(),
            None,
            ctx,
            self.env.params,
            0,
        )
        .ok()
        .map(|(col_type, _)| col_type)
    }

    /// Whether an operand is computed for each row (see [`is_computed`]) or a column of a table
    /// that has no stored types, as the result of a subquery.
    fn compares_by_row<const N: usize>(&self, operands: [&Node<'_>; N]) -> bool {
        is_computed(operands)
            || operands
                .iter()
                .any(|node| matches!(node, Node::Column(_)) && self.column_type(node).is_none())
    }

    /// The value of an expression that is the same for every row.
    fn constant(&self, expr: &Expr<'_>) -> Option<EvalValue<'static>> {
        if varies(expr) {
            return None;
        }
        eval_expr_with_upsert(
            expr,
            Some(self.env.scope),
            EvalSource::None,
            None,
            self.env.ctx,
            self.env.params,
            "field list",
            None,
            None,
        )
        .ok()
        .map(EvalValue::into_owned)
    }

    fn interpreted<'e>(&self, expr: &'e Expr<'e>) -> Node<'e> {
        self.interprets.set(true);
        Node::Interpreted(expr)
    }

    /// The node of an expression where a number is expected. `is_general` leaves out the form for
    /// integers.
    fn number_node<'e>(
        &self,
        expr: &'e Expr<'e>,
        what_for: choices::Use,
        is_general: bool,
    ) -> Option<Node<'e>> {
        if self.depends_on_use(expr) {
            return self.needs_only_the_row(expr).then(|| {
                self.interprets.set(true);
                Node::InterpretedNumber(expr, what_for)
            });
        }
        let node = if is_general {
            self.general_node(expr)?
        } else {
            self.node(expr)?
        };
        Some(match what_for {
            choices::Use::Compute => self.numeric_node(expr, node),
            choices::Use::Read => own_number_node(expr, node),
        })
    }

    /// Whether an expression gives another number than its value does.
    fn depends_on_use(&self, expr: &Expr<'_>) -> bool {
        let outer = self.env.outer.map(OuterScope::Ctx);
        choices::depends_on_use(
            expr,
            Some(self.env.scope),
            outer.as_ref(),
            self.env.ctx,
            self.env.params,
        )
    }

    /// Whether an operand gives something else than its value next to `other`.
    fn is_read_beside(&self, expr: &Expr<'_>, other: &Expr<'_>) -> bool {
        let outer = self.env.outer.map(OuterScope::Ctx);
        choices::is_read_beside(
            expr,
            other,
            Some(self.env.scope),
            outer.as_ref(),
            self.env.ctx,
            self.env.params,
        )
    }

    fn interpreted_pred<'e>(&self, expr: &'e Expr<'e>) -> Pred<'e> {
        self.interprets.set(true);
        Pred::Interpreted(expr)
    }

    /// Whether the interpreter can evaluate `expr` from the row alone.
    fn needs_only_the_row(&self, expr: &Expr<'_>) -> bool {
        self.needs_only_the_row_and(expr, false)
    }

    /// The same with the results of window functions, if `windows` is set.
    fn needs_only_the_row_and(&self, expr: &Expr<'_>, windows: bool) -> bool {
        !expr_any(expr, &|kind| {
            matches!(kind, ExprKind::Window { .. } if !windows)
                || matches!(
                    kind,
                    ExprKind::AssignUserVar { .. }
                    | ExprKind::Aggregate { .. }
                    | ExprKind::GroupConcat { .. }
                    | ExprKind::ScalarSubquery(_)
                    | ExprKind::Exists { .. }
                    | ExprKind::InSubquery { .. }
                    | ExprKind::QuantifiedSubquery { .. }
                    | ExprKind::DefaultVal
                    | ExprKind::SelectRef(_)
                    // Needs the index, not only the row.
                    | ExprKind::MatchAgainst { .. }
                )
        }) && self.has_columns_of(expr)
    }

    /// Whether the query's tables have all columns of `expr`.
    fn has_columns_of(&self, expr: &Expr<'_>) -> bool {
        collect_expr_table_refs(
            expr,
            self.env.scope,
            &mut FastSet::default(),
            &mut Vec::new(),
        )
        .is_ok()
    }

    fn node<'e>(&self, expr: &'e Expr<'e>) -> Option<Node<'e>> {
        let node = self.general_node(expr)?;
        Some(match node {
            Node::Arith { .. }
            | Node::Divide {
                op: BinaryOp::Mod, ..
            }
            | Node::Call(_) => match self.int_node(&node) {
                Some(int) => Node::Int(int, Box::new(node)),
                None => node,
            },
            node => node,
        })
    }

    fn int_node(&self, node: &Node<'_>) -> Option<IntNode> {
        match node {
            Node::Const(EvalValue::Int(n)) => i64::try_from(*n).ok().map(IntNode::Const),
            Node::Column(idx) => {
                let (_, column) = find_col_def_by_global(self.env.scope, *idx)?;
                (column.col_type.is_integer()).then_some(IntNode::Column(*idx))
            }
            Node::Arith {
                op, left, right, ..
            }
            | Node::Divide {
                op: op @ BinaryOp::Mod,
                left,
                right,
                ..
            } => {
                let (left, right) = (self.int_node(left)?, self.int_node(right)?);
                Some(IntNode::Arith {
                    op: *op,
                    unsigned: left.is_unsigned() || *op != BinaryOp::Mod && right.is_unsigned(),
                    operands: Box::new((left, right)),
                })
            }
            Node::Call(call) => {
                if let Some(int) = self.int_call(call) {
                    return Some(int);
                }
                let (part, idx) = match (call.args.as_slice(), call.exprs) {
                    ([Node::Column(idx)], _) => (DatePart::of(call.name)?, idx),
                    ([_, Node::Column(idx)], [unit, _])
                        if call.name.eq_ignore_ascii_case("EXTRACT") =>
                    {
                        let ExprKind::StrLit(unit) = &unit.kind else {
                            return None;
                        };
                        (DatePart::of(unit)?, idx)
                    }
                    _ => return None,
                };
                let (_, column) = find_col_def_by_global(self.env.scope, *idx)?;
                matches!(
                    column.col_type,
                    ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
                )
                .then_some(IntNode::DatePart(part, *idx))
            }
            Node::Int(_, general) => self.int_node(general),
            _ => None,
        }
    }

    /// The comparison of `left` with `right`, done with integers where that is possible.
    fn compare<'e>(
        &self,
        op: BinaryOp,
        left: Node<'e>,
        right: Node<'e>,
        collation: Collation,
        exprs: [&'e Expr<'e>; 2],
        span: Span,
    ) -> Pred<'e> {
        // A `TIME` that is compared as a text has all fraction digits of its type.
        let digits = exprs.map(|expr| {
            let scope = Some(self.env.scope);
            let (ctx, params) = (Some(self.env.ctx), self.env.params);
            infer_expr_temporal_fsp(expr, scope, None, None, None, None, ctx, params, 0)
        });
        let has_digits = [(&left, digits[0]), (&right, digits[1])]
            .iter()
            .any(|&(node, digits)| {
                let is_time = matches!(node, Node::Const(EvalValue::Time(_)))
                    || self.column_type(node) == Some(ColumnType::Time);
                digits > 0 && is_time
            });
        let operands = (has_digits || self.compares_by_row([&left, &right])).then(|| {
            let exprs = exprs.map(|e| choices::named(e, None));
            let mut operands = Operands::new(exprs, [&left, &right]);
            operands.digits = digits;
            Box::new(operands)
        });
        let split = |node: Node<'e>| match node {
            Node::Int(int, general) => (Some(int), *general),
            node => (self.int_node(&node), node),
        };
        let ((left_int, left), (right_int, right)) = (split(left), split(right));
        let general = Pred::Compare {
            op,
            left,
            right,
            collation,
            span,
            operands,
        };
        match (left_int, right_int) {
            (Some(left), Some(right)) => Pred::IntCompare {
                op,
                left,
                right,
                general: Box::new(general),
            },
            _ => general,
        }
    }

    fn general_node<'e>(&self, expr: &'e Expr<'e>) -> Option<Node<'e>> {
        if let Some(value) = self.constant(expr) {
            return Some(Node::Const(value));
        }
        match &expr.kind {
            ExprKind::Column {
                schema,
                table,
                column,
            } => match self.env.scope.resolve_column_or_coalesced(
                schema.as_deref(),
                table.as_ref(),
                column,
                "field list",
            ) {
                Ok(ResolvedCol::Physical { global_idx, .. }) => Some(self.column(global_idx)),
                Ok(ResolvedCol::Coalesced(_)) => Some(self.interpreted(expr)),
                Err(err) if err.errno == 1052 => None,
                // A column of an outer query has one value for the whole scan.
                Err(_) => match self
                    .env
                    .outer?
                    .resolve_value(schema.as_deref(), table.as_ref(), column, "field list")
                    .ok()?
                {
                    OuterValLookup::Found(v) => Some(Node::Const(value_to_eval(v).into_owned())),
                    OuterValLookup::FoundNull => Some(Node::Const(EvalValue::Null)),
                    OuterValLookup::NotFound => None,
                },
            },
            ExprKind::Binary {
                op: op @ (BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul),
                left,
                right,
            } => Some(Node::Arith {
                op: *op,
                left: Box::new(self.number_node(left, choices::Use::Compute, true)?),
                right: Box::new(self.number_node(right, choices::Use::Compute, true)?),
                span: expr.span,
            }),
            ExprKind::Binary {
                op: op @ (BinaryOp::Div | BinaryOp::Mod),
                left,
                right,
            } => Some(Node::Divide {
                op: *op,
                left: Box::new(self.number_node(left, choices::Use::Compute, false)?),
                right: Box::new(self.number_node(right, choices::Use::Compute, false)?),
                span: expr.span,
            }),
            ExprKind::Collate { expr: operand, .. }
            | ExprKind::ConvertUsing { expr: operand, .. }
            | ExprKind::UnaryPos(operand)
            | ExprKind::UnaryNeg(operand)
            | ExprKind::UnaryBinary(operand)
            | ExprKind::Cast { expr: operand, .. } => {
                let computes = matches!(
                    &expr.kind,
                    ExprKind::UnaryNeg(_)
                        | ExprKind::Cast {
                            target: CastType::Signed
                                | CastType::Unsigned
                                | CastType::Decimal { .. }
                                | CastType::Double
                                | CastType::Float,
                            ..
                        }
                );
                if computes && self.depends_on_use(operand) {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted(expr));
                }
                let mut node = self.node(operand)?;
                if reads_a_string(expr) {
                    node = self.string_operand(operand, node, false);
                }
                Some(Node::Unary(expr, operand, Box::new(node)))
            }
            ExprKind::ScalarSubquery(query) => {
                let known = self.subqueries.borrow();
                let (value, _) = known.get(&known_values::address(query))?;
                Some(Node::Const(value.clone()))
            }
            ExprKind::FuncCall { name, args }
                if Operator::from_name(name).is_some_and(Operator::is_compiled)
                    && matches!(args.len(), 1 | 2)
                    // What a hexadecimal literal is depends on the other operand.
                    && !args.iter().any(functions::is_number_literal) =>
            {
                Some(Node::Operator {
                    op: Operator::from_name(name)?,
                    args: args
                        .iter()
                        .map(|a| self.number_node(a, choices::Use::Compute, true))
                        .collect::<Option<_>>()?,
                    span: expr.span,
                })
            }
            ExprKind::FuncCall { name, args } => {
                let call = self.func_call(expr.span, name, args);
                self.needs_only_the_row_and(expr, call.is_some())
                    .then(|| call.unwrap_or_else(|| self.interpreted(expr)))
            }
            ExprKind::Case {
                operand: None,
                when_clauses,
                else_expr,
            } => {
                let branches = || {
                    when_clauses
                        .iter()
                        .map(|(_, then)| then)
                        .chain(else_expr.as_deref())
                };
                let result = CommonType::of(
                    branches(),
                    Digits::OfBranch,
                    Some(self.env.scope),
                    None,
                    self.env.outer,
                    self.env.ctx,
                    self.env.params,
                    &mut |e| self.operand_collation(e),
                )
                .ok()?;
                Some(Node::Case {
                    whens: when_clauses
                        .iter()
                        .map(|(when, then)| {
                            let when = if can_be_json(when) {
                                Pred::BranchTruth(
                                    self.number_node(when, choices::Use::Read, false)?,
                                    when.span,
                                )
                            } else {
                                self.pred(when)?
                            };
                            Some((when, self.branch(then, self.node(then)?, result)))
                        })
                        .collect::<Option<_>>()?,
                    otherwise: match else_expr {
                        Some(e) => Some(Box::new(self.branch(e, self.node(e)?, result))),
                        None => None,
                    },
                    result,
                })
            }
            ExprKind::Not(_)
            | ExprKind::IsNull { .. }
            | ExprKind::Between { .. }
            | ExprKind::InList { .. }
            | ExprKind::Like { .. }
            | ExprKind::Regexp { .. }
            | ExprKind::Binary {
                op:
                    BinaryOp::And
                    | BinaryOp::Or
                    | BinaryOp::Eq
                    | BinaryOp::Neq
                    | BinaryOp::NullSafeEq
                    | BinaryOp::Lt
                    | BinaryOp::LtEq
                    | BinaryOp::Gt
                    | BinaryOp::GtEq,
                ..
            } => Some(Node::Bool(Box::new(self.pred(expr)?))),
            ExprKind::Window { .. } => {
                let column = self.windows.get(&expr_ptr_key(expr))?;
                Some(Node::Column(*column))
            }
            _ => self
                .needs_only_the_row(expr)
                .then(|| self.interpreted(expr)),
        }
    }

    /// `node`, which computes `expr`, for a place that reads a string, see [`as_string_operand`].
    fn string_operand<'e>(&self, expr: &Expr<'_>, node: Node<'e>, is_binary: bool) -> Node<'e> {
        if let Some(width) = zerofill::width(expr, Some(self.env.scope), None, self.env.outer) {
            return match node {
                Node::Const(value) => Node::Const(zerofill::fill(value, width)),
                node => Node::ZeroFilled(Box::new(node), width),
            };
        }
        let is_other_column = matches!(
            self.column_type(&node),
            Some(t) if !matches!(
                t,
                ColumnType::DateTime | ColumnType::Timestamp | ColumnType::Time | ColumnType::Bit(_)
            )
        );
        let is_text = match &node {
            Node::Call(call) => matches!(call.func, ScalarFunc::Upper | ScalarFunc::Lower),
            Node::Native(native, _) => native.is_text(),
            _ => false,
        };
        if is_other_column || is_text || stmt_env::get().stored_expression {
            return node;
        }
        let outer = self.env.outer.map(OuterScope::Ctx);
        let fsp = (!stmt_env::get().stored_expression).then(|| {
            infer_expr_temporal_fsp(
                expr,
                Some(self.env.scope),
                None,
                None,
                outer.as_ref(),
                None,
                Some(self.env.ctx),
                self.env.params,
                0,
            )
        });
        match node {
            Node::Const(value) => Node::Const(time_as_text(value, fsp, is_binary)),
            node => Node::TimeText {
                node: Box::new(node),
                fsp,
                is_binary,
            },
        }
    }

    /// `node`, which computes `expr`, as an operand of arithmetic or of a sum.
    fn numeric_node<'e>(&self, expr: &'e Expr<'e>, node: Node<'e>) -> Node<'e> {
        let is_number = match &node {
            Node::Column(_) => self.column_type(&node).is_some_and(|t| {
                !matches!(
                    t,
                    ColumnType::DateTime | ColumnType::Timestamp | ColumnType::Time
                )
            }),
            Node::Arith { .. } | Node::Divide { .. } | Node::Int(..) => true,
            _ => false,
        };
        if is_number {
            return node;
        }
        let outer = self.env.outer.map(OuterScope::Ctx);
        let fsp = infer_expr_temporal_fsp(
            expr,
            Some(self.env.scope),
            None,
            None,
            outer.as_ref(),
            None,
            Some(self.env.ctx),
            self.env.params,
            0,
        );
        match own_number_node(expr, node) {
            Node::Const(value) => Node::Const(exact_time::number(value, fsp)),
            // Without digits, the value is the same number later.
            node if fsp == 0 => node,
            node => Node::TimeNumber(Box::new(node), fsp),
        }
    }

    /// `node`, which computes the branch `expr` of a `CASE` or the like with this result.
    fn branch<'e>(&self, expr: &Expr<'_>, node: Node<'e>, result: CommonType) -> Node<'e> {
        match result {
            CommonType::Text(collation) => {
                self.string_operand(expr, node, collation == Collation::Binary)
            }
            _ => node,
        }
    }

    fn func_call<'e>(&self, span: Span, name: &'e str, exprs: &'e [Expr<'e>]) -> Option<Node<'e>> {
        let func = resolve_scalar_func(name)?;
        func.validate_arity(name, exprs.len(), span).ok()?;
        let is_nullif = matches!(func, ScalarFunc::NullIf);
        if is_nullif && exprs.iter().any(|e| self.depends_on_use(e)) {
            return None;
        }
        let computes = functions::reads_numbers(name);
        let args = exprs
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let is_number = if choices::passes_a_date_on(e) {
                    functions::reads_doubles(name)
                } else {
                    computes || i == 0 && matches!(func, ScalarFunc::If)
                };
                match is_number && self.depends_on_use(e) {
                    true => self.number_node(e, choices::Use::Read, false),
                    false => self.node(e),
                }
            })
            .collect::<Option<_>>()?;
        Some(self.call_node(FuncCall {
            func,
            name,
            exprs,
            span,
            args,
            collations: vec![OnceCell::new(); exprs.len()],
            result: OnceCell::new(),
        }))
    }

    fn pred<'e>(&self, expr: &'e Expr<'e>) -> Option<Pred<'e>> {
        // How a result compares can depend on its type, which is not known here.
        if !self.windows.is_empty() && expr_any(expr, &|k| matches!(k, ExprKind::Window { .. })) {
            return None;
        }
        if self.depends_on_use(expr) {
            return Some(Pred::Truth(
                self.number_node(expr, choices::Use::Read, false)?,
                expr.span,
            ));
        }
        if let Some(value) = self.constant(expr) {
            let value = convert::operand_number(expr, value);
            return eval_truth(&value, self.env.ctx, expr.span)
                .ok()
                .map(Pred::Const);
        }
        let negate = |pred: Pred<'e>, negated: bool| {
            if negated {
                Pred::Not(Box::new(pred))
            } else {
                pred
            }
        };
        match &expr.kind {
            ExprKind::Not(e) => Some(negate(self.pred(e)?, true)),
            ExprKind::Binary {
                op: BinaryOp::And,
                left,
                right,
            } => {
                let (left, right) = self.in_order(left, right);
                Some(Pred::And(
                    Box::new(self.pred(left)?),
                    Box::new(self.pred(right)?),
                ))
            }
            ExprKind::Binary {
                op: BinaryOp::Or, ..
            } => {
                // A list of conditions can be a tree of any shape and depth.
                let mut all = Vec::new();
                let mut rest = vec![expr];
                while let Some(e) = rest.pop() {
                    match &e.kind {
                        ExprKind::Binary {
                            op: BinaryOp::Or,
                            left,
                            right,
                        } => {
                            let (left, right) = self.in_order(left, right);
                            rest.extend([right, left]);
                        }
                        _ => all.push(self.pred(e)?),
                    }
                }
                Some(cases::any_of(all))
            }
            ExprKind::IsNull { expr: e, negated } => {
                let is_null = match conditions::nullable_parts(e) {
                    [Some(left), Some(right)] => Pred::Any(vec![
                        Pred::IsNull(self.node(left)?),
                        Pred::IsNull(self.node(right)?),
                    ]),
                    _ => Pred::IsNull(self.node(e)?),
                };
                Some(negate(is_null, *negated))
            }
            ExprKind::Binary {
                op:
                    op @ (BinaryOp::Eq
                    | BinaryOp::Neq
                    | BinaryOp::NullSafeEq
                    | BinaryOp::Lt
                    | BinaryOp::LtEq
                    | BinaryOp::Gt
                    | BinaryOp::GtEq),
                left,
                right,
            } => {
                if *op != BinaryOp::NullSafeEq
                    && is_untyped_null_expr(left, self.env.params)
                    && self.env.ctx.config.functions.strict_writes()
                {
                    return Some(Pred::Const(TriBool::Unknown));
                }
                let collation = self.collation(&[left, right], expr.span)?;
                let (mut l, mut r) = (self.node(left)?, self.node(right)?);
                if self.is_read_beside(left, right)
                    || self.is_read_beside(right, left)
                    || self.is_column_pair_to_interpret(&l, &r)
                    || [&l, &r].iter().any(|node| matches!(node, Node::Column(idx) if derived::temporal_choice(self.env.scope, *idx)))
                    || self.is_day_of_outer_row([left, right], [&l, &r])
                    || self.is_result_to_interpret(left, &l, &r)
                    || self.is_result_to_interpret(right, &r, &l)
                    || self.is_invalid_date(&l, &r)
                    || self.is_invalid_date(&r, &l)
                    || self.is_no_date_parameter(left, &l, &r)
                    || self.is_no_date_parameter(right, &r, &l)
                    || self.is_binary_next_to_number(&l, &r)
                    || self.is_binary_next_to_number(&r, &l)
                {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted_pred(expr));
                }
                self.round_constant(left, &mut l, &r);
                self.round_constant(right, &mut r, &l);
                self.convert_constant(left, &mut l, &r);
                self.convert_constant(right, &mut r, &l);
                self.whole_beside_integer(left, &mut l, &r);
                self.whole_beside_integer(right, &mut r, &l);
                Some(
                    self.int_range(*op, &l, &r)
                        .or_else(|| self.int_range(swap_sides(*op), &r, &l))
                        .unwrap_or_else(|| {
                            self.compare(*op, l, r, collation, [left, right], expr.span)
                        }),
                )
            }
            ExprKind::Between {
                expr: value,
                low,
                high,
                negated,
            } => {
                let collation = self.collation(&[value, low, high], expr.span)?;
                let value_expr = value;
                let value = self.node(value)?;
                let (low_expr, high_expr) = (low, high);
                let (mut low, mut high) = (self.node(low)?, self.node(high)?);
                // A constant that is `NULL` decides by its type how the others compare.
                if [(low_expr, &low), (high_expr, &high)]
                    .iter()
                    .any(|(e, node)| {
                        matches!(node, Node::Const(EvalValue::Null))
                            && !is_null_of_no_type(e, self.env.params)
                    })
                    || [value_expr, low_expr, high_expr]
                        .iter()
                        .any(|e| self.depends_on_use(e))
                {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted_pred(expr));
                }
                let is_apart = match (self.column_type(&value), &low, &high) {
                    (Some(column), Node::Const(low), Node::Const(high)) => {
                        constants::is_constant(low_expr)
                            && constants::is_constant(high_expr)
                            && convert::are_bounds_apart(column, [low, high])
                    }
                    (
                        Some(
                            ColumnType::Date
                            | ColumnType::DateTime
                            | ColumnType::Timestamp
                            | ColumnType::Time,
                        ),
                        _,
                        _,
                    ) => constants::is_constant(low_expr) != constants::is_constant(high_expr),
                    _ => false,
                };
                if is_apart {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted_pred(expr));
                }
                // A date bound on a derived TIME retains its day. Rounding
                // each bound to TIME can even reverse the range.
                let dated_time = self.declared_type(&value) == Some(ColumnType::Time)
                    && self.column_type(&value).is_none()
                    && [&low, &high].into_iter().any(|node| {
                        matches!(
                            node,
                            Node::Const(EvalValue::Date(_) | EvalValue::DateTime(_))
                        )
                    });
                if !dated_time && !expr_has_any_column(low_expr) && !expr_has_any_column(high_expr)
                {
                    self.round_constant(low_expr, &mut low, &value);
                    self.round_constant(high_expr, &mut high, &value);
                }
                // A parameter has its type from when it was bound.
                let has_parameter = [low_expr, high_expr]
                    .iter()
                    .any(|e| matches!(e.kind, ExprKind::Placeholder(_)));
                let mixed = if !has_parameter
                    && self
                        .column_type(&value)
                        .is_some_and(convert::reads_constants)
                    && !expr_has_any_column(low_expr)
                    && !expr_has_any_column(high_expr)
                {
                    self.convert_constant(low_expr, &mut low, &value);
                    self.convert_constant(high_expr, &mut high, &value);
                    self.whole_beside_integer(low_expr, &mut low, &value);
                    self.whole_beside_integer(high_expr, &mut high, &value);
                    Some(false)
                } else if self.column_type(&value) == Some(ColumnType::Year) {
                    // A bound that is a constant is still read as a year.
                    Some(true)
                } else {
                    self.are_mixed_kinds(&[&value, &low, &high])
                };
                if mixed == Some(true) {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted_pred(expr));
                }
                // The columns of a derived table are of no known kind here.
                let is_computed = mixed.is_none() || self.compares_by_row([&value, &low, &high]);
                let pred = match (
                    self.int_range(BinaryOp::GtEq, &value, &low),
                    self.int_range(BinaryOp::LtEq, &value, &high),
                ) {
                    (
                        Some(Pred::IntRange { column, low, .. }),
                        Some(Pred::IntRange { high, .. }),
                    ) => Pred::IntRange { column, low, high },
                    _ => Pred::Between {
                        operands: is_computed.then(|| {
                            let exprs = [&**value_expr, low_expr, high_expr]
                                .map(|e| choices::named(e, None));
                            Box::new(Operands::new(exprs, [&value, &low, &high]))
                        }),
                        value,
                        low,
                        high,
                        one_kind: mixed == Some(false),
                        collation,
                        span: expr.span,
                    },
                };
                Some(negate(pred, *negated))
            }
            ExprKind::InList {
                expr: value,
                list,
                negated,
            } => {
                if self.depends_on_use(value) || choices::is_nullif(value) {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted_pred(expr));
                }
                let as_moments = list.len() > 1
                    && listed::compares_as_moments(choices::named(value, None), list, &|e| {
                        self.static_type(e)
                    });
                if as_moments {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted_pred(expr));
                }
                let node = self.node(value)?;
                let collation =
                    in_list_collation(value, list, expr.span, &mut |e| self.operand_collation(e))
                        .ok()?;
                let mut items = Vec::with_capacity(list.len());
                let listed = constants::InItems::new(list);
                if let Some(column) = self.column_type(&node)
                    && !listed.is_converted_beside(column)
                {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted_pred(expr));
                }
                for item in list {
                    let Some(constant) = self.constant(item) else {
                        return self
                            .needs_only_the_row(expr)
                            .then(|| self.interpreted_pred(expr));
                    };
                    let mut constant = Node::Const(constant);
                    if listed.is_converted() {
                        self.round_constant(item, &mut constant, &node);
                    }
                    let year_list =
                        list.len() > 1 && self.column_type(&node) == Some(ColumnType::Year);
                    if year_list
                        || self.is_binary_next_to_number(&node, &constant)
                        || list.len() == 1 && self.is_invalid_date(&constant, &node)
                    {
                        return self
                            .needs_only_the_row(expr)
                            .then(|| self.interpreted_pred(expr));
                    }
                    // Without other constants beside them, numbers are read as dates without a time.
                    if self.column_type(&node) != Some(ColumnType::Date)
                        || !convert::is_plain_number(self.constant(item).as_ref()?)
                        || listed.are_numbers()
                    {
                        self.convert_constant(item, &mut constant, &node);
                    }
                    let Node::Const(constant) = constant else {
                        return None;
                    };
                    items.push(constant);
                }
                // Next to what is no date or time, a date in a list is a text or a number.
                if list.len() > 1
                    && items.iter().any(is_temporal)
                    && !(self.declared_type(&node)).is_some_and(is_temporal_type)
                {
                    return self
                        .needs_only_the_row(expr)
                        .then(|| self.interpreted_pred(expr));
                }
                let pred = self.int_in(&node, &items).unwrap_or_else(|| {
                    let mut in_list = InList::new(items, collation, expr.span);
                    if self.compares_by_row([&node]) {
                        in_list.compare_by_expression(choices::named(value, None), listed);
                    }
                    Pred::In(node, in_list)
                });
                Some(negate(pred, *negated))
            }
            ExprKind::Like {
                expr: value,
                pattern,
                escape,
                negated,
            } => {
                if !self.needs_only_the_row(expr) {
                    return None;
                }
                let interpreted = Some(self.interpreted_pred(expr));
                let collation = self.collation(&[value, pattern], expr.span)?;
                let Some(EvalValue::Text(pattern)) = self.constant(pattern) else {
                    return interpreted;
                };
                let escape = match escape {
                    None => Some('\\'),
                    Some(e) => {
                        let Some(EvalValue::Text(e)) = self.constant(e) else {
                            return interpreted;
                        };
                        let mut chars = e.chars();
                        match (chars.next(), chars.next()) {
                            (first, None) => first,
                            _ => return interpreted,
                        }
                    }
                };
                Some(Pred::Like {
                    value: self.node(value)?,
                    pattern: collation.like_pattern(&pattern, escape),
                    negated: *negated,
                    expr,
                })
            }
            ExprKind::Regexp {
                expr: value,
                pattern,
                negated,
            } => {
                if !self.needs_only_the_row(expr) {
                    return None;
                }
                let collation = self.collation(&[value, pattern], expr.span)?;
                let compiled = match self.constant(pattern) {
                    Some(EvalValue::Text(pattern)) => {
                        let span = Some(expr.span);
                        RegexFlags::from_collation_and_match_type(collation.is_ci(), None, span)
                            .and_then(|flags| crate::regex::compiled(&pattern, flags, false, span))
                            .ok()
                    }
                    _ => None,
                };
                let Some(regex) = compiled else {
                    return Some(self.interpreted_pred(expr));
                };
                Some(Pred::Regexp {
                    value: self.node(value)?,
                    regex,
                    negated: *negated,
                    expr,
                })
            }
            // `node` calls back for the kinds above, so none of them may end up here.
            _ => match self.node(expr)? {
                Node::Interpreted(_) => Some(self.interpreted_pred(expr)),
                node => Some(Pred::Truth(own_number_node(expr, node), expr.span)),
            },
        }
    }

    fn operand_collation(&self, expr: &Expr<'_>) -> Result<DerivedCollation, SqlError> {
        self.env.operand_collation(expr, |query| {
            let known = self.subqueries.borrow();
            known
                .get(&known_values::address(query))
                .map(|&(_, collation)| collation)
        })
    }

    /// The collation the interpreter compares `operands` with.
    fn collation(&self, operands: &[&Expr<'_>], span: Span) -> Option<Collation> {
        let is_number = |e: &&Expr<'_>| {
            matches!(
                e.kind,
                ExprKind::BoolLit(_)
                    | ExprKind::IntLit(_)
                    | ExprKind::DecLit(_)
                    | ExprKind::ConnectionId
            )
        };
        if operands.iter().all(is_number) {
            return Some(Collation::Utf8mb4Bin);
        }
        let mut derived: Option<DerivedCollation> = None;
        for operand in operands {
            let next = self.operand_collation(operand).ok()?;
            derived = Some(match derived {
                None => next,
                Some(so_far) => resolve_binary_collation(so_far, next, Some(span)).ok()?,
            });
        }
        derived.map(|d| d.collation)
    }

    /// Converts a constant once if every comparison with the column on the `other` side would
    /// convert it. What cannot be converted as a whole is left as it is, for the comparison to
    /// report.
    fn convert_constant(&self, expr: &Expr<'_>, constant: &mut Node<'_>, other: &Node<'_>) {
        let (Node::Const(value), Some(col_type)) = (&mut *constant, self.column_type(other)) else {
            return;
        };
        if is_string_type(col_type) {
            if matches!(value, EvalValue::Time(_)) {
                let scope = Some(self.env.scope);
                let (ctx, params) = (Some(self.env.ctx), self.env.params);
                let digits =
                    infer_expr_temporal_fsp(expr, scope, None, None, None, None, ctx, params, 0);
                convert::time_with_digits(value, digits);
            } else {
                convert::time_as_text(value);
            }
        }
        if col_type == ColumnType::Time && matches!(expr.kind, ExprKind::Placeholder(_)) {
            convert::time_parameter(value);
        }
        // A parameter that is still a number next to a date keeps its time of day.
        if matches!(expr.kind, ExprKind::Placeholder(_))
            && col_type == ColumnType::Date
            && convert::has_time_of_day(value)
        {
            return;
        }
        // Only what is written in the statement is a constant to the comparison.
        // To a year, a column of an outer query is a number like any other.
        if matches!(expr.kind, ExprKind::ScalarSubquery(_))
            || col_type == ColumnType::Year
                && (expr_reads_columns(expr) || convert::parameterized_date(expr, value))
        {
            return;
        }
        if col_type.is_number() || matches!(col_type, ColumnType::Year | ColumnType::Bit(_)) {
            let literal = std::mem::replace(value, EvalValue::Null);
            *value = convert::literal_number(expr, literal);
        }
        // A `YEAR` reads any constant as a year, which the comparison itself does not.
        let whole = col_type != ColumnType::Year;
        if let convert::ForColumn::As(converted) = convert::for_column(col_type, value, whole) {
            *value = converted;
        }
    }

    /// See [`constants::rounded`].
    fn round_constant(&self, expr: &Expr<'_>, constant: &mut Node<'_>, mut other: &Node<'_>) {
        // A plus sign leaves a column what it is.
        while let Node::Unary(outer, _, inner) = other
            && matches!(outer.kind, ExprKind::UnaryPos(_))
        {
            other = inner;
        }
        if let (Node::Const(value), Node::Column(idx)) = (constant, other)
            && let Some((_, column)) = find_col_def_by_global(self.env.scope, *idx)
            && let Some(rounded) =
                constants::rounded(column.col_type, || column.temporal_fsp, expr, value)
        {
            *value = rounded;
        }
    }

    /// See [`convert::whole_beside_integer`].
    fn whole_beside_integer(&self, expr: &Expr<'_>, constant: &mut Node<'_>, other: &Node<'_>) {
        if let Node::Const(value) = constant
            && self.column_type(other).is_some_and(ColumnType::is_integer)
        {
            convert::whole_beside_integer(expr, value, &EvalValue::Int(0));
        }
    }

    /// Whether two columns compare otherwise than a column and a constant would: a `TIME` with a
    /// string, or a date with a number.
    fn is_column_pair_to_interpret(&self, left: &Node<'_>, right: &Node<'_>) -> bool {
        matches!(
            (self.column_type(left), self.column_type(right)),
            (Some(a), Some(b)) if is_temporal_type(a) != is_temporal_type(b)
        )
    }

    /// Whether a column compares with one of an enclosing query, which is a constant here, and one
    /// is a `DATE` and the other a string (see [`dates`]).
    fn is_day_of_outer_row(&self, exprs: [&Expr<'_>; 2], nodes: [&Node<'_>; 2]) -> bool {
        let is_date = |node: &Node<'_>| match node {
            Node::Const(value) => matches!(value, EvalValue::Date(_)),
            _ => self.column_type(node) == Some(ColumnType::Date),
        };
        nodes.iter().any(|node| matches!(node, Node::Const(_)))
            && is_date(nodes[0]) != is_date(nodes[1])
            && dates::have_no_time(exprs[0], exprs[1])
    }

    /// Whether the result of a subquery compares with a column as another column would and only one
    /// of them is a date or time. A `TIME` next to a string is converted instead, and next to a date
    /// it is read as a date.
    fn is_result_to_interpret(&self, expr: &Expr<'_>, value: &Node<'_>, other: &Node<'_>) -> bool {
        let temporal = |v: &EvalValue<'_>| {
            matches!(
                v,
                EvalValue::Time(_) | EvalValue::Date(_) | EvalValue::DateTime(_)
            )
        };
        matches!(expr.kind, ExprKind::ScalarSubquery(_))
            && matches!(
                (value, self.declared_type(other)),
                (Node::Const(v), Some(col)) if !matches!(v, EvalValue::Null)
                    && (temporal(v) != is_temporal_type(col)
                        && !(matches!(v, EvalValue::Time(_)) && is_string_type(col))
                        || matches!(v, EvalValue::Time(_))
                            && matches!(
                                col,
                                ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp
                            ))
            )
    }

    /// Whether the columns and constants among `operands` are of different kinds, as a string and
    /// a number are. `None` if that depends on the row.
    fn are_mixed_kinds(&self, operands: &[&Node<'_>]) -> Option<bool> {
        let mut kinds = convert::Kinds::default();
        let mut all_known = true;
        for operand in operands {
            match (operand, self.column_type(operand)) {
                (Node::Const(value), _) if !matches!(value, EvalValue::Null) => kinds.add(value),
                (_, Some(col)) => kinds.add_type(col),
                _ => all_known = false,
            }
        }
        (all_known || kinds.are_mixed()).then(|| kinds.are_mixed())
    }

    /// Whether a binary column is compared with a number, which the interpreter does.
    fn is_binary_next_to_number(&self, column: &Node<'_>, other: &Node<'_>) -> bool {
        let binary = |node: &Node<'_>| {
            matches!(
                self.column_type(node),
                Some(ColumnType::Binary(_) | ColumnType::VarBinary(_) | ColumnType::Blob)
            )
        };
        let number = |node: &Node<'_>| match node {
            Node::Const(EvalValue::Bytes(_)) => false,
            Node::Const(value) => convert::double(value).is_some(),
            node => self.column_type(node).is_some_and(|col| {
                col.is_integer()
                    || matches!(
                        col,
                        ColumnType::Float
                            | ColumnType::Double
                            | ColumnType::Decimal { .. }
                            | ColumnType::Year
                            | ColumnType::Bit(_)
                    )
            }),
        };
        binary(column) && number(other)
    }

    /// Whether `constant` next to `other`, a date column or the date of a subquery, is an error that
    /// the interpreter reports.
    fn is_invalid_date(&self, constant: &Node<'_>, other: &Node<'_>) -> bool {
        let is_date = match other {
            Node::Const(value) => matches!(value, EvalValue::Date(_) | EvalValue::DateTime(_)),
            _ => matches!(
                self.column_type(other),
                Some(ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp)
            ),
        };
        is_date
            && match constant {
                Node::Const(value) => match convert::numeric_text(value) {
                    Some(text) if !convert::is_plain_number(value) => {
                        convert::compared_moment(&text).is_none()
                    }
                    _ => convert::is_no_moment(value),
                },
                _ => false,
            }
    }

    /// Whether a parameter next to a date column is no date, which the interpreter handles. A
    /// `TIME` is none next to any date.
    fn is_no_date_parameter(&self, expr: &Expr<'_>, value: &Node<'_>, other: &Node<'_>) -> bool {
        if !matches!(expr.kind, ExprKind::Placeholder(_)) {
            return false;
        }
        matches!(value, Node::Const(EvalValue::Time(_))) && self.column_type(other).is_none()
            || matches!(
                self.column_type(other),
                Some(ColumnType::Date | ColumnType::DateTime | ColumnType::Timestamp)
            ) && matches!(value, Node::Const(v) if convert::stored_moment(v).is_none())
    }

    /// `column op constant` for integers.
    fn int_range(
        &self,
        op: BinaryOp,
        column: &Node<'_>,
        constant: &Node<'_>,
    ) -> Option<Pred<'static>> {
        let n = match constant {
            Node::Const(v) => int_constant(v)?,
            _ => return None,
        };
        if !self.column_type(column)?.is_integer() {
            return None;
        }
        let Node::Column(column) = *column else {
            return None;
        };
        let range = |low, high| Pred::IntRange { column, low, high };
        Some(match op {
            BinaryOp::Eq => range(n, n),
            BinaryOp::Neq => Pred::Not(Box::new(range(n, n))),
            BinaryOp::Lt => range(i128::MIN, n.checked_sub(1)?),
            BinaryOp::LtEq => range(i128::MIN, n),
            BinaryOp::Gt => range(n.checked_add(1)?, i128::MAX),
            BinaryOp::GtEq => range(n, i128::MAX),
            _ => return None,
        })
    }

    fn int_in(&self, value: &Node<'_>, items: &[EvalValue<'static>]) -> Option<Pred<'static>> {
        if !self.column_type(value)?.is_integer() {
            return None;
        }
        let Node::Column(column) = *value else {
            return None;
        };
        let mut values = Vec::with_capacity(items.len());
        let mut has_null = false;
        for item in items {
            if matches!(item, EvalValue::Null) {
                has_null = true;
            } else {
                values.push(int_constant(item)?);
            }
        }
        values.sort_unstable();
        Some(Pred::IntIn {
            column,
            values,
            has_null,
        })
    }
}

fn int_constant(value: &EvalValue<'_>) -> Option<i128> {
    match value {
        EvalValue::Int(n) => Some(*n),
        EvalValue::UInt(n) => Some(i128::from(*n)),
        EvalValue::Bool(b) => Some(i128::from(*b)),
        _ => None,
    }
}

/// The operator that gives the same result with the operands exchanged.
fn swap_sides(op: BinaryOp) -> BinaryOp {
    match op {
        BinaryOp::Lt => BinaryOp::Gt,
        BinaryOp::LtEq => BinaryOp::GtEq,
        BinaryOp::Gt => BinaryOp::Lt,
        BinaryOp::GtEq => BinaryOp::LtEq,
        other => other,
    }
}

/// Conditions that a row must all meet.
pub(super) struct RowFilter<'e>(Vec<Pred<'e>>);

impl RowFilter<'_> {
    #[inline]
    pub(super) fn matches(&self, row: &RowRef<'_>, env: &Env<'_>) -> Result<bool, SqlError> {
        for pred in &self.0 {
            if !pred.eval(row, env)?.is_true() {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------------------------------------
// Grouping
// ---------------------------------------------------------------------------------------------

struct Aggregate<'e> {
    func: AggFunc,
    distinct: bool,
    /// `None` for `COUNT(*)`.
    arg: Option<Node<'e>>,
    collation: Collation,
    expr: &'e Expr<'e>,
}

/// The group keys and aggregates of a query, compiled.
pub(super) struct GroupPlan<'e> {
    keys: Vec<(Node<'e>, Collation)>,
    aggregates: Vec<Aggregate<'e>>,
    concats: Vec<Concat<'e>>,
    /// Bytes that the texts of a `GROUP_CONCAT` may take here. The general path takes more to disk.
    max_text_bytes: Option<usize>,
    /// Whether groups can be dropped before they are sorted.
    sorts_late: bool,
}

impl<'e> GroupPlan<'e> {
    /// Whether the result is a number of rows, whatever is in them.
    pub(super) fn only_counts_rows(&self) -> bool {
        self.keys.is_empty()
            && self.concats.is_empty()
            && self.aggregates.iter().all(|a| a.arg.is_none())
    }

    /// For rows of a join, which the general path would hold in memory: that takes more than the
    /// texts do.
    pub(super) fn with_texts_in_memory(self) -> Self {
        Self {
            max_text_bytes: None,
            ..self
        }
    }

    /// Returns `None` if the query has a part that needs all rows of a group at hand.
    pub(super) fn new(
        compiler: &Compiler<'_>,
        stmt: &'e SelectStmt<'e>,
        expanded: &[ExpandedSelectItem<'e>],
    ) -> Option<Self> {
        let mut keys = Vec::with_capacity(stmt.group_by.len());
        for expr in &stmt.group_by {
            let item = match expr.kind {
                ExprKind::SelectRef(idx) => Some(&expanded[idx]),
                _ => None,
            };
            let aliases = AliasMap::new(expanded);
            let env = compiler.env;
            let collation = correlated_collation(
                expr,
                Some(env.scope),
                Some(&aliases),
                env.outer.map(OuterScope::Ctx).as_ref(),
                env.ctx,
            )
            .ok()?;
            let node = match item.map(|it| it.kind) {
                None => compiler.node(expr)?,
                Some(ExpandedSelectKind::ColumnGlobal(idx)) => compiler.column(idx),
                Some(ExpandedSelectKind::Coalesced(_)) => return None,
                Some(ExpandedSelectKind::Expr(e)) => compiler.node(e)?,
            };
            keys.push((node, collation.collation));
        }

        let mut calls = Vec::new();
        let items = expanded.iter().filter_map(|it| match it.kind {
            ExpandedSelectKind::Expr(e) => Some(e),
            _ => None,
        });
        for expr in items
            .chain(&stmt.having)
            .chain(stmt.order_by.iter().map(|o| &o.expr))
        {
            if !collect_aggregates(expr, &mut calls) {
                return None;
            }
        }
        let (concats, calls): (Vec<_>, Vec<_>) = calls
            .into_iter()
            .partition(|call| matches!(call.kind, ExprKind::GroupConcat { .. }));
        let concats = concats
            .into_iter()
            .map(|call| Concat::new(compiler, call))
            .collect::<Option<_>>()?;
        let aggregates = calls
            .into_iter()
            .map(|expr| {
                let ExprKind::Aggregate {
                    func,
                    distinct,
                    args,
                } = &expr.kind
                else {
                    return None;
                };
                let (arg, collation) = match (func, args.as_slice()) {
                    (AggFunc::CountStar, _) => (None, Collation::Utf8mb4Bin),
                    (
                        AggFunc::Count
                        | AggFunc::Sum
                        | AggFunc::Avg
                        | AggFunc::Min
                        | AggFunc::Max
                        | AggFunc::Stat(_),
                        [arg],
                    ) => {
                        // A bit aggregate of binary strings has a result of their length.
                        if matches!(func, AggFunc::Stat(_))
                            && binary_width(arg, Some(compiler.env.scope)).is_some()
                        {
                            return None;
                        }
                        let collation = compiler.operand_collation(arg).ok()?;
                        if matches!(func, AggFunc::Sum | AggFunc::Avg | AggFunc::Stat(_))
                            && compiler.depends_on_use(arg)
                        {
                            let node = compiler.number_node(arg, choices::Use::Compute, false)?;
                            return Some(Aggregate {
                                func: *func,
                                distinct: *distinct,
                                arg: Some(node),
                                collation: collation.collation,
                                expr,
                            });
                        }
                        let mut node = compiler.node(arg)?;
                        if matches!(func, AggFunc::Sum | AggFunc::Avg) {
                            node = compiler.numeric_node(arg, node);
                        }
                        (Some(node), collation.collation)
                    }
                    _ => return None,
                };
                Some(Aggregate {
                    func: *func,
                    distinct: *distinct,
                    arg,
                    collation,
                    expr,
                })
            })
            .collect::<Option<_>>()?;
        Some(Self {
            keys,
            aggregates,
            concats,
            sorts_late: stmt.having.as_ref().is_some_and(|h| !expr_is_volatile(h)),
            max_text_bytes: compiler.env.ctx.spill_arena.map(|_| {
                let config = compiler.env.ctx.config;
                config.tmp_table_size.min(config.max_heap_table_size)
            }),
        })
    }
}

/// Whether the order in which rows come can show in the result of a group.
fn has_group_concat(stmt: &SelectStmt<'_>, items: &[ExpandedSelectItem<'_>]) -> bool {
    let items = items.iter().filter_map(|item| match item.kind {
        ExpandedSelectKind::Expr(e) => Some(e),
        _ => None,
    });
    let order_by = stmt.order_by.iter().map(|by| &by.expr);
    items
        .chain(&stmt.having)
        .chain(order_by)
        .any(|e| expr_any(e, &|kind| matches!(kind, ExprKind::GroupConcat { .. })))
}

/// Collects the aggregate calls in `expr`. Returns `false` if it has one that is not handled here.
fn collect_aggregates<'e>(expr: &'e Expr<'e>, calls: &mut Vec<&'e Expr<'e>>) -> bool {
    match &expr.kind {
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } => {
            calls.push(expr);
            true
        }
        ExprKind::Window { .. } => false,
        _ => {
            let mut supported = true;
            for_each_operand(expr, &mut |e| {
                supported = supported && collect_aggregates(e, calls)
            });
            supported
        }
    }
}

enum Accumulator {
    Count(u64),
    Sum(SumAcc),
    Avg(SumAcc, u64),
    /// The smallest or largest value.
    Extreme(Option<Value>),
    Stat(Option<aggregates::Stat>),
}

/// Kinds of values that are only equal to values of the same kind when they are keys. A column of
/// keys that mixes them is left to the interpreter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyKind {
    Int,
    Year,
    Bit,
    Enum,
    Set,
    Decimal,
    Float,
    Date,
    DateTime,
    Time,
    Text,
    Bytes,
}

/// Appends an integer in as few bytes as it needs: its sign and length in one byte, which is never
/// that of a `NULL`, and then the bytes of the number.
fn append_int(n: i128, out: &mut Vec<u8>) {
    const ZERO: u8 = 0x80;
    let digits = if n < 0 { !n } else { n };
    let len = 16 - digits.leading_zeros() as usize / 8;
    // What is further from zero is longer, and comes last or, below zero, first.
    out.push(if n < 0 {
        ZERO - 1 - len as u8
    } else {
        ZERO + len as u8
    });
    out.extend_from_slice(&n.to_be_bytes()[16 - len..]);
}

/// Appends the digits before the point like [`append_int`], and those after it like
/// [`append_fraction`].
fn append_long(number: DecimalVal, out: &mut Vec<u8>) {
    const ZERO: u8 = 0x80;
    let (whole, words) = number.floor_and_digits();
    if let Some(n) = whole.small() {
        append_int(n, out);
    } else {
        let mut bytes = whole.to_wide_bytes();
        bytes.reverse();
        let sign = if whole.is_negative() { 0xFF } else { 0 };
        let digits = &bytes[bytes.iter().take_while(|&&b| b == sign).count()..];
        let len = digits.len() as u8;
        out.push(if whole.is_negative() {
            ZERO - 1 - len
        } else {
            ZERO + len
        });
        out.extend_from_slice(digits);
    }
    for (i, word) in words.iter().enumerate() {
        let more = i + 1 < words.len();
        out.extend_from_slice(&(word << 1 | u32::from(more)).to_be_bytes());
    }
}

/// Appends the digits after the point, `fraction` of `10^scale`: nine at a time, each time with a
/// bit that says whether there are others than zeros to follow.
fn append_fraction(mut fraction: u128, scale: u8, out: &mut Vec<u8>) {
    const DIGITS: u8 = 9;
    let mut unit = pow10_i128(scale).unsigned_abs();
    let mut left = scale;
    loop {
        let group;
        if left <= DIGITS {
            group = fraction as u32 * 10u32.pow(u32::from(DIGITS - left));
            fraction = 0;
            left = 0;
        } else {
            unit /= 10u128.pow(u32::from(DIGITS));
            group = (fraction / unit) as u32;
            fraction %= unit;
            left -= DIGITS;
        }
        let more = fraction != 0;
        out.extend_from_slice(&(group << 1 | u32::from(more)).to_be_bytes());
        if !more {
            return;
        }
    }
}

/// Appends bytes that are equal for equal keys and that sort like the keys do. Returns `false` for
/// a value that has no such form, or that is not of the same kind as the ones before it.
pub(super) fn append_key(
    value: &EvalValue<'_>,
    collation: Collation,
    kind: &mut Option<KeyKind>,
    out: &mut Vec<u8>,
) -> bool {
    const SIGN: u64 = 1 << 63;
    let value_kind = match value {
        EvalValue::Null => {
            out.push(0);
            return true;
        }
        EvalValue::Int(_) | EvalValue::UInt(_) | EvalValue::Bool(_) => KeyKind::Int,
        EvalValue::Year(_) => KeyKind::Year,
        EvalValue::Bit { .. } => KeyKind::Bit,
        EvalValue::Enum { .. } => KeyKind::Enum,
        EvalValue::Set { .. } => KeyKind::Set,
        EvalValue::Decimal(_) => KeyKind::Decimal,
        EvalValue::Float(_) | EvalValue::Float32(_) => KeyKind::Float,
        EvalValue::Date(_) => KeyKind::Date,
        EvalValue::DateTime(_) => KeyKind::DateTime,
        EvalValue::Time(_) => KeyKind::Time,
        EvalValue::Text(_) => KeyKind::Text,
        EvalValue::Bytes(_) | EvalValue::RawStringBytes(_) => KeyKind::Bytes,
        EvalValue::Json(_) => return false,
    };
    if *kind.get_or_insert(value_kind) != value_kind {
        return false;
    }
    if let Some(n) = int_constant(value) {
        append_int(n, out);
        return true;
    }
    out.push(1);
    match value {
        EvalValue::Null
        | EvalValue::Int(_)
        | EvalValue::UInt(_)
        | EvalValue::Bool(_)
        | EvalValue::Json(_) => return false,
        EvalValue::Year(y) => out.extend_from_slice(&y.to_be_bytes()),
        EvalValue::Enum { idx, .. } => out.extend_from_slice(&idx.to_be_bytes()),
        EvalValue::Bit { value: bits, .. } | EvalValue::Set { bits, .. } => {
            out.extend_from_slice(&bits.to_be_bytes());
        }
        EvalValue::Decimal(d) => {
            // Quotients are compared as they are shown.
            let d = d.rounded();
            let scale = d.scale();
            let Some(n) = d.small().filter(|_| scale <= 38) else {
                append_long(d, out);
                return true;
            };
            let (whole, fraction) = match (i64::try_from(n), scale) {
                (Ok(n), 0..=18) => {
                    let unit = 10i64.pow(u32::from(scale));
                    let (whole, fraction) = (n.div_euclid(unit), n.rem_euclid(unit));
                    (i128::from(whole), u128::from(fraction.unsigned_abs()))
                }
                _ => {
                    let unit = pow10_i128(scale);
                    (n.div_euclid(unit), n.rem_euclid(unit).unsigned_abs())
                }
            };
            append_int(whole, out);
            append_fraction(fraction, scale, out);
        }
        EvalValue::Float(_) | EvalValue::Float32(_) => {
            let v = match value {
                EvalValue::Float(v) => *v,
                EvalValue::Float32(v) => f64::from(*v),
                _ => return false,
            };
            let bits = normalize_f64(v).to_bits();
            let ordered = if bits & SIGN == 0 { bits | SIGN } else { !bits };
            out.extend_from_slice(&ordered.to_be_bytes());
        }
        EvalValue::Date(d) => out.extend_from_slice(&(*d ^ i32::MIN).to_be_bytes()),
        EvalValue::DateTime(t) | EvalValue::Time(t) => {
            out.extend_from_slice(&(*t ^ i64::MIN).to_be_bytes());
        }
        EvalValue::Text(s) => append_bytes(&collation.sort_key(s), out),
        EvalValue::Bytes(b) | EvalValue::RawStringBytes(b) => append_bytes(b, out),
    }
    true
}

/// Appends `bytes` with an end mark, so that another key can follow.
fn append_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    if bytes.contains(&0) {
        for &b in bytes {
            out.push(b);
            if b == 0 {
                out.push(0xff);
            }
        }
    } else {
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&[0, 0]);
}

/// The values that a `DISTINCT` aggregate has seen, with the group they are in.
#[derive(Default)]
struct SeenValues {
    kind: Option<KeyKind>,
    ints: FastSet<(u32, i64)>,
    others: FastSet<Box<[u8]>>,
    key: Vec<u8>,
}

impl SeenValues {
    /// Whether the value is new, or `None` if it cannot be compared here.
    fn insert(&mut self, group: u32, value: &EvalValue<'_>, collation: Collation) -> Option<bool> {
        // An integer that fits is always kept as `i64`, whatever its type.
        if let Some(n) = int_constant(value)
            && *self.kind.get_or_insert(KeyKind::Int) == KeyKind::Int
            && let Ok(n) = i64::try_from(n)
        {
            return Some(self.ints.insert((group, n)));
        }
        self.key.clear();
        self.key.extend_from_slice(&group.to_ne_bytes());
        if !append_key(value, collation, &mut self.kind, &mut self.key) {
            return None;
        }
        if self.others.contains(self.key.as_slice()) {
            return Some(false);
        }
        Some(self.others.insert(self.key.as_slice().into()))
    }
}

/// Groups that rows are added to one at a time.
pub(super) struct Groups<'p, 'e> {
    plan: &'p GroupPlan<'e>,
    key: Vec<u8>,
    key_kinds: Vec<Option<KeyKind>>,
    numbers: KeyTable,
    /// The first row of each group.
    first_rows: FirstRows,
    /// The accumulators of the first group, then those of the second, and so on.
    accumulators: Vec<Accumulator>,
    /// For each aggregate.
    seen: Vec<SeenValues>,
    /// For each `GROUP_CONCAT`.
    texts: Vec<Texts<'p, 'e>>,
    memory: Charge,
}

/// Groups with their aggregates computed. They are found under the number of the group.
pub(super) struct GroupedRows {
    /// The first row of each group; the only group of a query without `GROUP BY` can have none.
    pub(super) first_rows: GroupRows,
    pub(super) aggregates: WindowResults,
    /// To be kept as long as the rest.
    pub(super) memory: Charge,
}

/// Bytes that a hash table has for an entry besides what the entry points to.
const TABLE_ENTRY_BYTES: usize = 32;

impl<'p, 'e> Groups<'p, 'e> {
    pub(super) fn new(plan: &'p GroupPlan<'e>, ctx: EvalCtx<'_>) -> Self {
        let mut groups = Self {
            plan,
            key: Vec::new(),
            key_kinds: vec![None; plan.keys.len()],
            numbers: KeyTable::default(),
            first_rows: FirstRows::default(),
            accumulators: Vec::new(),
            seen: plan
                .aggregates
                .iter()
                .map(|_| SeenValues::default())
                .collect(),
            texts: plan
                .concats
                .iter()
                .map(|c| Texts::new(c, plan.max_text_bytes, ctx))
                .collect(),
            memory: memory_charge(ctx),
        };
        if plan.keys.is_empty() {
            groups.start_accumulators();
        }
        groups
    }

    fn start_accumulators(&mut self) {
        self.accumulators
            .extend(self.plan.aggregates.iter().map(|a| match a.func {
                AggFunc::Sum => Accumulator::Sum(SumAcc::Empty),
                AggFunc::Avg => Accumulator::Avg(SumAcc::Empty, 0),
                AggFunc::Min | AggFunc::Max => Accumulator::Extreme(None),
                AggFunc::Stat(_) => Accumulator::Stat(None),
                _ => Accumulator::Count(0),
            }));
    }

    /// Counts `rows` rows that were not looked at. For [`GroupPlan::only_counts_rows`].
    pub(super) fn add_counted(&mut self, rows: u64) {
        for acc in &mut self.accumulators {
            if let Accumulator::Count(n) = acc {
                *n += rows;
            }
        }
    }

    /// Adds a row. Returns `false` if it has a value that cannot be a key here; the groups are
    /// then of no use.
    pub(super) fn add(&mut self, row: &RowRef<'_>, env: &Env<'_>) -> Result<bool, SqlError> {
        let group = if self.plan.keys.is_empty() {
            if self.first_rows.len() == 0 {
                self.first_rows.push(row.to_values()?);
            }
            0
        } else {
            self.key.clear();
            for ((node, collation), kind) in self.plan.keys.iter().zip(&mut self.key_kinds) {
                if !append_key(&node.eval(row, env)?, *collation, kind, &mut self.key) {
                    return Ok(false);
                }
            }
            let Some((group, is_new)) = self.numbers.insert(&self.key) else {
                return Ok(false);
            };
            if is_new {
                let first_row = row.to_values()?;
                self.memory.add(
                    self.key.len()
                        + KeyTable::ENTRY_BYTES
                        + estimate_row_bytes(&first_row)
                        + self.plan.aggregates.len() * size_of::<Accumulator>(),
                )?;
                if !self.first_rows.push(first_row) {
                    return Ok(false);
                }
                self.start_accumulators();
            }
            group
        };
        let aggregates = &self.plan.aggregates;
        let start = group as usize * aggregates.len();
        let accumulators = &mut self.accumulators[start..start + aggregates.len()];
        for ((aggregate, acc), seen) in aggregates.iter().zip(accumulators).zip(&mut self.seen) {
            let Some(arg) = &aggregate.arg else {
                if let Accumulator::Count(n) = acc {
                    *n += 1;
                }
                continue;
            };
            let value = arg.eval(row, env)?;
            if matches!(value, EvalValue::Null) {
                continue;
            }
            let value = if aggregate.distinct {
                as_materialized(value)
            } else {
                value
            };
            if aggregate.distinct && !matches!(acc, Accumulator::Extreme(_)) {
                let exact = !matches!(
                    value,
                    EvalValue::Float(_) | EvalValue::Float32(_) | EvalValue::Text(_)
                );
                if !exact && !matches!(acc, Accumulator::Count(_)) {
                    // The sum depends on the order, which is that of the values.
                    return Ok(false);
                }
                match seen.insert(group, &value, aggregate.collation) {
                    None => return Ok(false),
                    Some(false) => continue,
                    Some(true) => self.memory.add(seen.key.len() + TABLE_ENTRY_BYTES)?,
                }
            }
            match acc {
                Accumulator::Count(n) => *n += 1,
                Accumulator::Sum(sum) => {
                    sum.add_eval(&value, env.ctx, aggregate.expr.span)?;
                }
                Accumulator::Avg(sum, n) => {
                    if sum.add_eval(&value, env.ctx, aggregate.expr.span)? {
                        *n += 1;
                    }
                }
                Accumulator::Stat(total) => {
                    let (AggFunc::Stat(stat), ExprKind::Aggregate { args, .. }) =
                        (aggregate.func, &aggregate.expr.kind)
                    else {
                        return Ok(false);
                    };
                    let row = aggregates::state(stat, &args[0], &value, env.ctx);
                    aggregates::add(stat, total, row, aggregate.expr.span)?;
                }
                Accumulator::Extreme(best) => {
                    let wanted = if aggregate.func == AggFunc::Min {
                        Ordering::Less
                    } else {
                        Ordering::Greater
                    };
                    let better = match (&*best, &value) {
                        (None, _) => true,
                        (Some(Value::Text(best)), EvalValue::Text(s)) => {
                            aggregate.collation.cmp_str(s, best) == wanted
                        }
                        (Some(best), value) => {
                            let value = value.to_sql_value(aggregate.expr.span)?;
                            minmax_cmp(&value, best, aggregate.collation) == wanted
                        }
                    };
                    if better {
                        let value = match arg {
                            Node::Column(idx) => row.column_value(*idx, aggregate.expr.span)?,
                            _ => value.to_sql_value(aggregate.expr.span)?,
                        };
                        let size = |value: &Value| estimate_row_bytes(std::slice::from_ref(value));
                        let before = best.as_ref().map_or(0, size);
                        let after = size(&value);
                        if after > before {
                            self.memory.add(after - before)?;
                        } else {
                            self.memory.sub(before - after);
                        }
                        *best = Some(value);
                    }
                }
            }
        }
        for texts in &mut self.texts {
            if !texts.add(group, row, env)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn finish(mut self, ctx: EvalCtx<'_>) -> Result<GroupedRows, SqlError> {
        let grouped = !self.plan.keys.is_empty();
        let count = if grouped { self.first_rows.len() } else { 1 };
        let mut accumulators: Vec<Option<Accumulator>> =
            self.accumulators.into_iter().map(Some).collect();
        let aggregates = &self.plan.aggregates;
        let mut values = HashMap::with_capacity(aggregates.len());
        for (i, aggregate) in aggregates.iter().enumerate() {
            let mut result = |group: usize| -> Result<Value, SqlError> {
                let span = aggregate.expr.span;
                let value = match accumulators[group * aggregates.len() + i].take() {
                    Some(Accumulator::Count(n)) => EvalValue::Int(i128::from(n)),
                    Some(Accumulator::Sum(sum)) => sum.finalize_sum_eval(),
                    Some(Accumulator::Avg(sum, n)) => sum.finalize_avg_eval(n, span)?,
                    Some(Accumulator::Extreme(Some(Value::Decimal(d)))) => {
                        return Ok(Value::Decimal(d.with_all_digits()));
                    }
                    Some(Accumulator::Extreme(best)) => return Ok(best.unwrap_or(Value::Null)),
                    Some(Accumulator::Stat(total)) => {
                        let AggFunc::Stat(stat) = aggregate.func else {
                            return Ok(Value::Null);
                        };
                        aggregates::finish(stat, total.as_ref(), None)
                    }
                    None => EvalValue::Null,
                };
                value.to_sql_value(span)
            };
            let column = (0..count).map(&mut result).collect::<Result<_, _>>()?;
            values.insert(expr_ptr_key(aggregate.expr), column);
        }
        drop(accumulators);
        let sorts_late = grouped && self.plan.sorts_late && self.texts.is_empty();
        let order = match grouped {
            true if sorts_late => Vec::new(),
            true => std::mem::take(&mut self.numbers).sorted(),
            false => vec![0],
        };
        let mut cut_texts = Vec::new();
        for (concat, texts) in self.plan.concats.iter().zip(self.texts) {
            let mut joined = texts.finish(&order, ctx)?;
            self.memory.add(estimate_row_bytes(&joined.values))?;
            cut_texts.append(&mut joined.cut);
            let mut column = vec![Value::Null; count];
            for (&group, value) in order.iter().zip(joined.values) {
                column[group as usize] = value;
            }
            values.insert(expr_ptr_key(concat.expr), column);
        }
        // Their warnings come in the order of the groups.
        cut_texts.sort_by_key(|&(place, ..)| place);
        for (group, ..) in &mut cut_texts {
            *group = order[*group] as usize;
        }
        let first_rows = if sorts_late {
            GroupRows::unsorted(self.first_rows, self.numbers)
        } else if grouped {
            GroupRows::first(self.first_rows, order)
        } else {
            // One group, which can be without a row.
            let order = (0..self.first_rows.len() as u32).collect();
            let mut rows = GroupRows::first(self.first_rows, order);
            GroupRows::All(vec![rows.all().iter().flatten().cloned().collect()])
        };
        Ok(GroupedRows {
            memory: self.memory,
            first_rows,
            aggregates: WindowResults {
                values,
                last_order: None,
                are_aggregates: true,
                cut_texts,
            },
        })
    }
}

/// The rows of a table that pass a filter, or the groups they form.
pub(super) enum ScannedRows {
    Rows(Vec<Vec<Value>>),
    Groups(Box<GroupedRows>),
    /// The result of the query.
    Projected(Projected),
}

pub(super) struct Scanned<'e> {
    pub(super) rows: ScannedRows,
    /// `WHERE` terms that the rows have not been checked against.
    pub(super) unchecked: Vec<&'e Expr<'e>>,
    /// Rows read.
    pub(super) read: u64,
    /// Rows that passed the filter.
    pub(super) kept: u64,
    /// The result was asked for, and only the normal path can compute it.
    pub(super) unprojectable: bool,
}

/// Rows read to see whether there are enough of them to run a subquery once for all.
const FIRST_TRIAL_ROWS: usize = 2;
/// How much longer each trial is than the one before.
const TRIAL_GROWTH: usize = 8;

/// The `WHERE` clause of a query over one table, for rows that are read outside of a [`Scan`].
pub(super) struct TableFilter<'e> {
    filter: RowFilter<'e>,
    env: Env<'e>,
    needed: Option<u64>,
    width: usize,
    starts: std::cell::RefCell<Vec<u32>>,
    /// Rows that have been found to match since they were last counted.
    passed: std::cell::Cell<usize>,
}

impl<'e> TableFilter<'e> {
    /// `None` if a condition has no compiled form.
    pub(super) fn new(clause: &'e Expr<'e>, needed: Option<u64>, env: Env<'e>) -> Option<Self> {
        let mut terms = Vec::new();
        flatten_and_terms(clause, &mut terms);
        let compiler = Compiler::new(env);
        let filter = compiler.filter(None, &terms)?;
        Some(Self {
            filter,
            env,
            needed,
            width: compiler.width(),
            starts: std::cell::RefCell::default(),
            passed: std::cell::Cell::default(),
        })
    }

    pub(super) fn matches(&self, row: &[Value]) -> Result<bool, SqlError> {
        self.filter.matches(&RowRef::values(row), &self.env)
    }

    /// Whether a stored row may match. A row that cannot be judged counts as one that does:
    /// [`Self::matches`] then reports why.
    pub(super) fn may_match(&self, bytes: &[u8], columns: &[ColumnDef]) -> bool {
        let mut starts = self.starts.borrow_mut();
        let matches = RowRef::encoded(bytes, columns, self.needed, self.width, &mut starts)
            .and_then(|row| self.filter.matches(&row, &self.env));
        self.passed
            .set(self.passed.get() + usize::from(matches == Ok(true)));
        matches.unwrap_or(true)
    }

    /// Whether [`Self::may_match`] has found since the last call that `rows` rows match. They need
    /// not be looked at again, which would repeat their warnings.
    pub(super) fn have_passed(&self, rows: usize) -> bool {
        self.passed.replace(0) == rows
    }
}

/// Reads the first table of a query, filters its rows and, if the select list is given, groups
/// them. Without grouping at most `limit` rows are returned. Returns `None` if the normal path has
/// to do it.
#[allow(clippy::too_many_arguments)]
pub(super) fn scan_base_table<'e>(
    sq: &mut SubqueryExecCtx<'_, '_>,
    stmt: &'e SelectStmt<'e>,
    grouped_items: Option<&[ExpandedSelectItem<'e>]>,
    scan: &Scan<'_>,
    pushed_filter: Option<RowColFilter>,
    terms: &[&'e Expr<'e>],
    limit: Option<usize>,
    output: Option<Output<'e>>,
    env: Env<'e>,
) -> Result<Option<Scanned<'e>>, SqlError> {
    // Virtual columns are computed when rows are decoded, which the compiled scan skips.
    if scan.bt.schema.has_virtual_column() {
        return Ok(None);
    }
    let is_table_scan = matches!(
        scan.method,
        AccessMethod::FullScan | AccessMethod::CoveringPkScan | AccessMethod::PrimaryRange { .. }
    );
    if !is_table_scan && scan.index().is_none() {
        return Ok(None);
    }
    // The caller only wants to have the column of its `NULL` check if something else reads it, but
    // the values of an index entry that are not wanted are `NULL`.
    let checked = match pushed_filter {
        Some(RowColFilter::IsNull(c) | RowColFilter::IsNotNull(c)) => 1u64.checked_shl(c as u32),
        None => Some(0),
    };
    let scan = &Scan {
        needed: scan.needed.zip(checked).map(|(mask, column)| mask | column),
        ..*scan
    };
    let compiler = Compiler::new(env);
    let (with_subquery, simple): (Vec<_>, Vec<_>) =
        terms.iter().partition(|term| expr_has_subquery(term));
    let Some(mut filter) = compiler.filter(pushed_filter, &simple) else {
        return Ok(None);
    };

    let mut unchecked = Vec::new();
    let mut candidates = Vec::new();
    let mut known_values = Vec::new();
    for term in with_subquery {
        if let Some(known) = KnownValues::new(term, sq) {
            known_values.push((term, known));
        } else if let Some(candidate) = Candidate::new(term, sq, &env) {
            candidates.push((term, candidate));
        } else {
            unchecked.push(term);
        }
    }
    let reads_all = matches!(
        scan.method,
        AccessMethod::FullScan
            | AccessMethod::CoveringPkScan
            | AccessMethod::CoveringIndexScan { .. }
    );
    if !candidates.is_empty() || !known_values.is_empty() {
        let mut trial = FIRST_TRIAL_ROWS;
        loop {
            let found = scan.filtered(sq.store, &compiler, &filter, Some(trial))?;
            let Some(FilteredRows { rows, read }) = found else {
                return Ok(None);
            };
            if rows.len() < trial {
                unchecked.extend(candidates.iter().map(|(term, _)| *term));
                unchecked.extend(known_values.iter().map(|(term, _)| *term));
                return Ok(Some(Scanned {
                    kept: rows.len() as u64,
                    rows: ScannedRows::Rows(rows),
                    unchecked,
                    read,
                    unprojectable: false,
                }));
            }
            let outer_rows = if filter.0.is_empty() && scan.bt.is_user_table() && reads_all {
                sq.store
                    .estimated_row_count(&scan.bt.table_name)?
                    .max(trial as u64)
            } else {
                trial as u64
            };
            let mut enough = true;
            for (_, candidate) in &candidates {
                enough = enough && candidate.pays_off(outer_rows, sq.store)?;
            }
            if enough {
                break;
            }
            trial *= TRIAL_GROWTH;
        }
        for (term, known) in known_values {
            match known.build(sq, &compiler)? {
                Some(pred) => filter.0.push(pred),
                None => unchecked.push(term),
            }
        }
        for (term, candidate) in candidates {
            match candidate.build(sq, &compiler)? {
                Some(pred) => filter.0.push(pred),
                None => unchecked.push(term),
            }
        }
    }

    // Rows that come in the order of an index have to keep it, unless they become one row.
    let order_is_free = matches!(
        scan.method,
        AccessMethod::FullScan | AccessMethod::CoveringPkScan
    ) || matches!(scan.method, AccessMethod::CoveringIndexScan { .. })
        && grouped_items.is_some_and(|items| !has_group_concat(stmt, items))
        && stmt.group_by.is_empty();
    let found_keys = if order_is_free {
        scan.only_found_keys(sq.store, &filter)?
    } else {
        None
    };
    let scan = &Scan {
        method: found_keys.as_ref().unwrap_or(scan.method),
        ..*scan
    };

    if let Some(items) = grouped_items
        && unchecked.is_empty()
        && let Some(plan) = GroupPlan::new(&compiler, stmt, items)
    {
        let warnings = Warnings::so_far(env.ctx);
        let mut groups = Groups::new(&plan, env.ctx);
        let mut supported = true;
        let (mut read, mut kept) = (0, 0);
        let scanned = scan.run(sq.store, env.ctx, compiler.width(), &mut |row| {
            read += 1;
            if filter.matches(&row, &env)? {
                kept += 1;
                supported = groups.add(&row, &env)?;
            }
            Ok(supported)
        })?;
        if scanned && supported {
            return Ok(Some(Scanned {
                rows: ScannedRows::Groups(Box::new(groups.finish(env.ctx)?)),
                unchecked,
                read,
                kept,
                unprojectable: false,
            }));
        }
        warnings.forget_later(env.ctx);
    }
    let output = output.filter(|_| unchecked.is_empty());
    if let Some(output) = output {
        let warnings = Warnings::so_far(env.ctx);
        if let Some(scanned) = scan.project(sq.store, &compiler, &filter, output)? {
            return Ok(Some(scanned));
        }
        warnings.forget_later(env.ctx);
    }
    if filter.0.len() == usize::from(pushed_filter.is_some()) {
        // Every row is needed as it is.
        return Ok(None);
    }
    let limit = limit.filter(|_| unchecked.is_empty());
    let found = scan.filtered(sq.store, &compiler, &filter, limit)?;
    Ok(found.map(|FilteredRows { rows, read }| Scanned {
        kept: rows.len() as u64,
        rows: ScannedRows::Rows(rows),
        unchecked,
        read,
        unprojectable: false,
    }))
}

/// Computes the result of a query from rows that have been read already. Returns `None` if the
/// normal path has to do that.
pub(super) fn project_rows(
    rows: &[Vec<Value>],
    plan: &Projection<'_>,
    env: &Env<'_>,
) -> Result<Option<Projected>, SqlError> {
    let warnings = Warnings::so_far(env.ctx);
    let mut result = ProjectedRows::new(plan, env.ctx);
    for (i, row) in rows.iter().enumerate() {
        if (i as u64).is_multiple_of(CANCEL_CHECK_ROWS) {
            env.ctx.check_cancelled()?;
        }
        match result.add(&RowRef::values(row), env)? {
            Added::More => {}
            Added::Enough => break,
            Added::Unsupported => {
                warnings.forget_later(env.ctx);
                return Ok(None);
            }
        }
    }
    let projected = result.finish(env)?;
    if projected.is_none() {
        warnings.forget_later(env.ctx);
    }
    Ok(projected)
}

/// Groups rows that have been read already. Returns `None` if the normal path has to do it.
pub(super) fn group_rows(
    rows: &[Vec<Value>],
    plan: &GroupPlan<'_>,
    env: &Env<'_>,
) -> Result<Option<GroupedRows>, SqlError> {
    let warnings = Warnings::so_far(env.ctx);
    let mut groups = Groups::new(plan, env.ctx);
    for (i, row) in rows.iter().enumerate() {
        if (i as u64).is_multiple_of(CANCEL_CHECK_ROWS) {
            env.ctx.check_cancelled()?;
        }
        if !groups.add(&RowRef::values(row), env)? {
            warnings.forget_later(env.ctx);
            return Ok(None);
        }
    }
    groups.finish(env.ctx).map(Some)
}

/// Whether `expr` calls a function that must be evaluated each time.
pub(crate) fn expr_is_volatile(expr: &Expr<'_>) -> bool {
    expr_any(expr, &|kind| {
        matches!(kind, ExprKind::FuncCall { name, args }
            if functions::is_volatile(name, args.len()))
    })
}
