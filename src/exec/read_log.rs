//! What a statement that writes reads from its source tables.
//!
//! Under `REPEATABLE READ` and `SERIALIZABLE`, `INSERT ... SELECT` and the subqueries of a DML
//! statement lock the rows they read. The executor does not lock while it reads, because it reads
//! a consistent view: it notes the rows here, and the session locks them afterwards.

use super::*;

/// More rows of one table than this are locked by locking the table.
const MAX_ROWS: usize = 10_000;

/// What was read of one table.
#[derive(Debug, Default)]
pub(crate) struct TableReads {
    /// Every row, or more of them than are worth a lock each.
    pub(crate) whole: bool,
    /// Canonical keys, also of rows that were looked for and are not there.
    pub(crate) keys: NotedKeys,
    /// Where a scan from the start of the table has got to.
    read_to: Option<Vec<u8>>,
}

/// A set of keys. Most reads go through a table in the order of its keys, so those that come in
/// order are just appended.
#[derive(Debug, Default)]
pub(crate) struct NotedKeys {
    in_order: Vec<Vec<u8>>,
    others: BTreeSet<Vec<u8>>,
}

impl NotedKeys {
    fn len(&self) -> usize {
        self.in_order.len() + self.others.len()
    }

    fn clear(&mut self) {
        *self = Self::default();
    }

    /// Whether `key` comes after every key of `in_order`.
    fn is_next(&self, key: &[u8]) -> bool {
        (self.in_order.last()).is_none_or(|last| last.as_slice() < key)
    }

    fn contains(&self, key: &[u8]) -> bool {
        let is_in_order = !self.is_next(key)
            && (self.in_order)
                .binary_search_by(|noted| noted.as_slice().cmp(key))
                .is_ok();
        is_in_order || (!self.others.is_empty() && self.others.contains(key))
    }

    /// Adds a key that is not there yet.
    fn insert(&mut self, key: &[u8]) {
        if self.is_next(key) {
            self.in_order.push(key.to_vec());
        } else {
            self.others.insert(key.to_vec());
        }
    }

    /// The keys in their order.
    pub(crate) fn into_sorted(self) -> Vec<Vec<u8>> {
        let mut keys = self.in_order;
        if !self.others.is_empty() {
            keys.extend(self.others);
            keys.sort_unstable();
        }
        keys
    }
}

/// The reads of a statement by storage key of the table.
#[derive(Debug, Default)]
pub(crate) struct ReadLog {
    pub(crate) tables: BTreeMap<String, TableReads>,
}

thread_local! {
    static LOG: RefCell<Option<ReadLog>> = const { RefCell::new(None) };
}

/// Puts a log back when a part of the statement with another log, or with none, is over.
struct PutBack(Option<ReadLog>);

impl Drop for PutBack {
    fn drop(&mut self) {
        LOG.set(self.0.take());
    }
}

/// Runs `f` and returns what it read as well.
pub(crate) fn record<R>(f: impl FnOnce() -> R) -> (R, ReadLog) {
    let _outer = PutBack(LOG.replace(Some(ReadLog::default())));
    let out = f();
    (out, LOG.take().unwrap_or_default())
}

pub(crate) fn recording() -> bool {
    LOG.with_borrow(Option::is_some)
}

impl ReadLog {
    fn table(&mut self, name: &str) -> &mut TableReads {
        if !self.tables.contains_key(name) {
            self.tables.insert(name.to_owned(), TableReads::default());
        }
        self.tables.get_mut(name).expect("just added")
    }

    fn note_key(&mut self, name: &str, key: &[u8]) {
        let table = self.table(name);
        if table.whole || table.keys.contains(key) {
            return;
        }
        if table.keys.len() >= MAX_ROWS {
            table.set_whole();
        } else {
            table.keys.insert(key);
        }
    }
}

impl TableReads {
    fn set_whole(&mut self) {
        self.whole = true;
        self.keys.clear();
        self.read_to = None;
    }
}

fn with_table(name: &str, f: impl FnOnce(&mut TableReads)) {
    LOG.with_borrow_mut(|log| {
        if let Some(log) = log {
            f(log.table(name));
        }
    });
}

pub(super) fn note_whole(name: &str) {
    with_table(name, TableReads::set_whole);
}

pub(super) fn note_key(name: &str, key: &[u8]) {
    LOG.with_borrow_mut(|log| {
        if let Some(log) = log {
            log.note_key(name, key);
        }
    });
}

/// A scan of the table from `start`, or from its first row, ended: at `stopped_at`, or because
/// there are no more rows.
pub(super) fn note_scan(name: &str, start: Option<&[u8]>, stopped_at: Option<&[u8]>) {
    with_table(name, |table| {
        let from_first = start.is_none() || table.read_to.as_deref() == start;
        if !from_first || table.whole {
            return;
        }
        match stopped_at {
            Some(key) => table.read_to = Some(key.to_vec()),
            None => table.set_whole(),
        }
    });
}

/// Whether the rows of a table can be locked one by one. A row without a primary key has no name
/// that a lock could use, and a `TIMESTAMP` is read in the time zone of the session.
pub(super) fn has_row_keys(schema: &TableSchema) -> bool {
    schema.has_pk()
        && (schema.pk_cols().iter())
            .all(|&c| schema.columns[c].col_type != ColumnType::Timestamp && c < 64)
}

/// Notes a row that has its key columns.
pub(super) fn note_row(
    name: &str,
    schema: &TableSchema,
    row: &[Value],
) -> Result<(), StorageError> {
    if let Some(key) = encode_raw_pk(schema, row)? {
        note_key(name, &key);
    }
    Ok(())
}

/// How a read of the rows of a range is limited.
#[derive(Clone, Copy)]
pub(super) struct RowLimits {
    /// Columns that are wanted.
    pub(super) needed: Option<u64>,
    pub(super) filter: Option<RowColFilter>,
    pub(super) limit: Option<usize>,
}

/// While this lives nothing is noted but what its owner notes.
pub(super) struct Paused(PutBack);

/// Stops the log, if there is one.
pub(super) fn pause() -> Option<Paused> {
    LOG.take().map(|log| Paused(PutBack(Some(log))))
}

impl Paused {
    fn log(&mut self) -> &mut ReadLog {
        self.0.0.get_or_insert_default()
    }

    /// Runs `read`, which gives the rows of a range of `name`, or of all of it for `all`, and
    /// notes the rows that it passes over or returns.
    pub(super) fn read<'s>(
        mut self,
        store: &mut QueryStore<'s>,
        name: &str,
        all: bool,
        limits: RowLimits,
        read: impl FnOnce(&mut QueryStore<'s>, RowLimits) -> Result<Vec<Vec<Value>>, SqlError>,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        let key_mask = store
            .table_schema(name)
            .filter(|schema| has_row_keys(schema))
            .map(|schema| schema.pk_cols().iter().fold(0u64, |mask, &c| mask | 1 << c));
        let Some(key_mask) = key_mask.filter(|_| !all || limits.limit.is_some()) else {
            self.log().table(name).set_whole();
            return read(store, limits);
        };
        let filter_mask = match limits.filter {
            Some(RowColFilter::IsNull(c) | RowColFilter::IsNotNull(c)) if c < 64 => 1 << c,
            _ => 0,
        };
        let wider = RowLimits {
            needed: limits.needed.map(|mask| mask | key_mask | filter_mask),
            filter: None,
            // The rows that the filter drops were read too.
            limit: limits.limit.filter(|_| limits.filter.is_none()),
        };
        let rows = read(store, wider)?;
        if all && limits.limit.is_some_and(|limit| rows.len() < limit) {
            self.log().table(name).set_whole();
        }
        let Some(schema) = store.table_schema(name) else {
            return Ok(rows);
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            if limits
                .limit
                .is_some_and(|limit| limits.filter.is_some() && out.len() >= limit)
            {
                break;
            }
            if let Some(key) = encode_raw_pk(schema, &row)? {
                self.log().note_key(name, &key);
            }
            if row_matches_col_filter(&row, limits.filter) {
                out.push(row);
            }
        }
        Ok(out)
    }
}

impl QueryStore<'_> {
    pub(super) fn table_schema(&self, name: &str) -> Option<&TableSchema> {
        match self {
            Self::Persistent { store, overlay, .. } => store
                .get_entry_in_tx(*overlay, name)
                .map(|e| e.schema.as_ref()),
            Self::InMemory { tables, .. } => tables.get(name).map(|t| &t.schema),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noted_keys_are_a_sorted_set() {
        let mut log = ReadLog::default();
        for key in [5u8, 7, 7, 3, 9, 5, 8, 3, 10, 8] {
            log.note_key("t", &[key]);
        }
        let reads = log.tables.remove("t").unwrap();
        assert_eq!(reads.keys.len(), 6);
        let sorted = [3u8, 5, 7, 8, 9, 10].map(|key| vec![key]);
        assert_eq!(reads.keys.into_sorted(), sorted);
    }
}
