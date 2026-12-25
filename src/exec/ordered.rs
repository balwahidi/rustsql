//! `ORDER BY`, `OFFSET`, `MIN`, `MAX` and `DISTINCT` answered from an index, reading only the
//! entries the result needs.

use std::collections::VecDeque;

use super::*;
use crate::fast_hash::FastSet;
use crate::storage::btree::ScanBounds;
use crate::storage::format::decode_index_col;
use crate::storage::ordered::{IndexBatch, IndexRead, RowTest, read_index_in_memory};
use crate::storage::text_key::LongTexts;

/// A key bound and whether the key itself belongs to the range.
type Bound = Option<(Vec<u8>, bool)>;

/// What to read, in primary key order (`index: None`) or in the order of a secondary index.
pub(super) struct CursorSpec {
    table: String,
    index: Option<usize>,
    lower: Bound,
    upper: Bound,
    reverse: bool,
    covering: bool,
    needed_mask: Option<u64>,
    /// `Some(n)`: one row per distinct value of the first `n` key columns.
    distinct_cols: Option<usize>,
    /// Rows to pass over first.
    skip: u64,
}

/// A read of one table in index order, in the statement's own view of the table: committed rows,
/// overlaid with the versions its snapshot sees and with its own uncommitted writes.
pub(super) struct IndexCursor {
    spec: CursorSpec,
    /// Every entry of the range has been read from the store.
    done: bool,
    merge: Option<Box<Merge>>,
}

struct Merge {
    schema: Arc<TableSchema>,
    /// Canonical keys of the rows whose committed version the statement must not see.
    hidden: HashSet<Vec<u8>>,
    /// The rows it sees instead, with their index keys, in scan order.
    added: VecDeque<(Vec<u8>, Vec<Value>)>,
    /// Committed rows read ahead.
    committed: VecDeque<(Vec<u8>, Vec<Value>)>,
    noted: Noted,
    /// See [`Rows::misplaced`].
    misplaced: bool,
}

/// What goes into the [`read_log`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Noted {
    /// There is no log, or it has the whole table already.
    Nothing,
    /// Every row returned.
    Rows,
    /// Every row returned, and the table once all have been.
    Table,
}

impl Noted {
    fn of(spec: &CursorSpec, schema: &TableSchema) -> Self {
        if !read_log::recording() {
            Self::Nothing
        } else if !read_log::has_row_keys(schema) {
            read_log::note_whole(&spec.table);
            Self::Nothing
        } else if spec.lower.is_none() && spec.upper.is_none() {
            Self::Table
        } else {
            Self::Rows
        }
    }
}

impl CursorSpec {
    /// Has the primary key read too: the canonical key of a row is computed from the row.
    fn read_keys(&mut self, schema: &TableSchema, layout_mode: TableLayoutMode) {
        if let Some(mask) = self.needed_mask.as_mut() {
            for &col in schema.pk_cols() {
                *mask |= 1 << col;
            }
        }
        if layout_mode == TableLayoutMode::RowId && schema.has_pk() && self.index.is_some() {
            self.covering = false;
        }
    }
}

impl QueryStore<'_> {
    pub(super) fn read_index(
        &mut self,
        table: &str,
        read: &IndexRead<'_>,
    ) -> Result<IndexBatch, SqlError> {
        if let Some(batch) = self.elsewhere(table, |s, key| s.read_index(key, read)) {
            return batch;
        }
        match self {
            Self::Persistent { store, overlay, .. } => store
                .read_index_in_tx(*overlay, table, read)
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                let table = tables
                    .get(table)
                    .ok_or_else(|| SqlError::unknown_table(table, None))?;
                read_index_in_memory(table, read).map_err(SqlError::from)
            }
        }
    }

    /// Number of rows of `table`, cheaply enough to bound how much of an index is worth reading.
    fn primary_entries(&mut self, table: &str) -> Result<u64, SqlError> {
        if let Some(count) = self.elsewhere(table, |s, key| s.primary_entries(key)) {
            return count;
        }
        match self {
            Self::Persistent { store, overlay, .. } => store
                .primary_entries_in_tx(*overlay, table)
                .map_err(SqlError::from),
            Self::InMemory { tables, .. } => {
                Ok(tables.get(table).map_or(0, |t| t.rows.len() as u64))
            }
        }
    }
}

impl IndexCursor {
    /// `None` when the statement's view of the table cannot be read in index order.
    pub(super) fn open(
        store: &mut QueryStore<'_>,
        mut spec: CursorSpec,
    ) -> Result<Option<Self>, SqlError> {
        if key_elsewhere(&spec.table).is_some() {
            return Ok((!store.has_changes(&spec.table)?).then_some(Self {
                spec,
                done: false,
                merge: None,
            }));
        }
        let changes = store.snapshot_change_flags(&spec.table)?;
        let changes = changes.filter(|&(_, local, history, _)| local || history);
        if changes.is_none() && read_log::recording() {
            return Self::open_noted(store, spec);
        }
        let Some((table_id, has_local, has_history, snap)) = changes else {
            return Ok(Some(Self {
                spec,
                done: false,
                merge: None,
            }));
        };
        // Skipping from one value to the next cannot tell whether the row behind an entry is
        // visible, and the committed rows are only read without a transaction's staged pages.
        if spec.distinct_cols.is_some()
            || matches!(
                store,
                QueryStore::Persistent {
                    overlay: Some(_),
                    ..
                }
            )
        {
            return Ok(None);
        }
        let Some((_, schema, layout_mode, _)) = store.snapshot_table_meta(&spec.table)? else {
            return Ok(None);
        };

        spec.read_keys(&schema, layout_mode);

        let local = snap.write_buf.filter(|_| has_local);
        let mut hidden = HashSet::new();
        let mut rows: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
        if has_history {
            for (ck, row) in snap.mvcc.historical_table_delta(table_id, snap.snap_seq) {
                if local.is_some_and(|wb| wb.get_mutation(table_id, &ck).is_some()) {
                    continue;
                }
                hidden.insert(ck.clone());
                let row = row.map(|row| session_row(Some(&schema), row)).transpose()?;
                rows.extend(row.map(|row| (ck, row)));
            }
        }
        for (ck, mutation) in local
            .and_then(|wb| wb.table_mutations(table_id))
            .into_iter()
            .flatten()
        {
            hidden.insert(ck.clone());
            if let RowMutation::Upsert { row, .. } = mutation {
                rows.push((ck.clone(), row.clone()));
            }
        }

        let mut added = Vec::with_capacity(rows.len());
        for (ck, row) in rows {
            let key = match spec.index {
                Some(i) => {
                    // A RowID is not part of the canonical key of a table with a primary key. It
                    // only orders rows with equal index values, so any stand-in will do.
                    let row_id = (layout_mode == TableLayoutMode::RowId).then(|| {
                        <[u8; 8]>::try_from(ck.as_slice())
                            .ok()
                            .filter(|_| !schema.has_pk())
                            .map_or(u64::MAX, u64::from_be_bytes)
                    });
                    let idx = &schema.indexes[i];
                    build_secondary_index_key_for_def(layout_mode, &schema, idx, &row, row_id)
                        .map_err(SqlError::from)?
                        .0
                }
                None => match encode_raw_pk(&schema, &row).map_err(SqlError::from)? {
                    Some(pk) => pk,
                    None => ck,
                },
            };
            let lower = spec.lower.as_ref();
            let upper = spec.upper.as_ref();
            if key_in_bounds(
                &key,
                lower.map(|(k, _)| k.as_slice()),
                lower.is_some_and(|&(_, inclusive)| inclusive),
                upper.map(|(k, _)| k.as_slice()),
                upper.is_some_and(|&(_, inclusive)| inclusive),
            ) {
                added.push((key, row));
            }
        }
        let index = spec.index.map(|i| &schema.indexes[i]);
        let mut misplaced = false;
        if let Some(long) = LongTexts::of(&schema, layout_mode, index) {
            for (key, _) in &added {
                misplaced |= long.may_misplace(key).map_err(SqlError::from)?;
            }
        }
        added.sort_by(|a, b| a.0.cmp(&b.0));
        if spec.reverse {
            added.reverse();
        }

        let noted = Noted::of(&spec, &schema);
        Ok(Some(Self {
            spec,
            done: false,
            merge: Some(Box::new(Merge {
                schema: Arc::new(schema),
                hidden,
                added: added.into(),
                committed: VecDeque::new(),
                noted,
                misplaced,
            })),
        }))
    }

    /// A cursor on a table without changes that the snapshot must not see, with the rows it
    /// returns noted.
    fn open_noted(
        store: &mut QueryStore<'_>,
        mut spec: CursorSpec,
    ) -> Result<Option<Self>, SqlError> {
        let Some(info) = store.get_table_info(&spec.table) else {
            return Ok(None);
        };
        if spec.distinct_cols.is_some() {
            return Ok(None);
        }
        spec.read_keys(&info.schema, info.layout_mode);
        let noted = Noted::of(&spec, &info.schema);
        Ok(Some(Self {
            spec,
            done: false,
            merge: Some(Box::new(Merge {
                schema: info.schema,
                hidden: HashSet::new(),
                added: VecDeque::new(),
                committed: VecDeque::new(),
                noted,
                misplaced: false,
            })),
        }))
    }

    /// One read of the store from where the last one ended.
    fn read(
        &mut self,
        store: &mut QueryStore<'_>,
        limit: Option<u64>,
        skip: u64,
        keep_keys: bool,
        test: Option<RowTest<'_>>,
    ) -> Result<IndexBatch, SqlError> {
        let spec = &mut self.spec;
        let lower = spec.lower.as_ref();
        let upper = spec.upper.as_ref();
        let batch = store.read_index(
            &spec.table,
            &IndexRead {
                index: spec.index,
                bounds: ScanBounds {
                    lower: lower.map(|(k, _)| k.as_slice()),
                    lower_inclusive: lower.is_some_and(|&(_, inclusive)| inclusive),
                    upper: upper.map(|(k, _)| k.as_slice()),
                    upper_inclusive: upper.is_some_and(|&(_, inclusive)| inclusive),
                },
                reverse: spec.reverse,
                skip,
                limit,
                test,
                covering: spec.covering,
                needed_mask: spec.needed_mask,
                distinct_cols: spec.distinct_cols,
                keep_keys,
            },
        )?;
        // A read of distinct values is not resumed: the next one would repeat the last value.
        self.done = spec.distinct_cols.is_some() || limit.is_none_or(|limit| batch.read < limit);
        if let Some(last) = &batch.last_key {
            let after = Some((last.clone(), false));
            if spec.reverse {
                spec.upper = after;
            } else {
                spec.lower = after;
            }
        }
        Ok(batch)
    }

    /// The next rows in index order: at most `want` of them, or all of them for `None`. Rows that
    /// fail `test` may be left out.
    pub(super) fn next_rows(
        &mut self,
        store: &mut QueryStore<'_>,
        want: Option<u64>,
        test: Option<RowTest<'_>>,
    ) -> Result<Rows, SqlError> {
        if self.merge.is_none() {
            if self.done {
                return Ok(Rows::default());
            }
            let skip = std::mem::take(&mut self.spec.skip);
            let batch = self.read(store, want, skip, false, test)?;
            return Ok(Rows {
                read: batch.read,
                rows: batch.rows,
                last: self.done,
                misplaced: batch.misplaced,
            });
        }

        let want = want.unwrap_or(u64::MAX);
        let mut out = Vec::new();
        while (out.len() as u64) < want {
            if !self.done && self.merge.as_ref().is_some_and(|m| m.committed.is_empty()) {
                let batch = self.read(store, Some(want.clamp(64, 1024)), 0, true, None)?;
                let merge = self.merge.as_mut().expect("merged read");
                merge.misplaced |= batch.misplaced;
                for (key, row) in batch.keys.into_iter().zip(batch.rows) {
                    // Without a primary key a row is known by its RowID, the end of every key.
                    let ck = match encode_raw_pk(&merge.schema, &row).map_err(SqlError::from)? {
                        Some(pk) => pk,
                        None => key[key.len().saturating_sub(8)..].to_vec(),
                    };
                    if !merge.hidden.contains(&ck) {
                        merge.committed.push_back((key, row));
                    }
                }
                continue;
            }
            let reverse = self.spec.reverse;
            let merge = self.merge.as_mut().expect("merged read");
            let from_added = match (merge.committed.front(), merge.added.front()) {
                (Some(committed), Some(added)) => {
                    if reverse {
                        added.0 > committed.0
                    } else {
                        added.0 < committed.0
                    }
                }
                (None, Some(_)) => true,
                (Some(_), None) => false,
                (None, None) => {
                    if merge.noted == Noted::Table {
                        read_log::note_whole(&self.spec.table);
                    }
                    break;
                }
            };
            let queue = if from_added {
                &mut merge.added
            } else {
                &mut merge.committed
            };
            let (_, row) = queue.pop_front().expect("a front row");
            if merge.noted != Noted::Nothing {
                read_log::note_row(&self.spec.table, &merge.schema, &row)?;
            }
            if self.spec.skip > 0 {
                self.spec.skip -= 1;
            } else {
                out.push(row);
            }
        }
        Ok(Rows {
            read: out.len() as u64,
            last: (out.len() as u64) < want,
            rows: out,
            misplaced: self.merge.as_ref().is_some_and(|merge| merge.misplaced),
        })
    }
}

/// Rows read from an [`IndexCursor`].
#[derive(Default)]
pub(super) struct Rows {
    pub(super) rows: Vec<Vec<Value>>,
    /// Entries read for them.
    pub(super) read: u64,
    /// The range is used up.
    pub(super) last: bool,
    /// They may not be in the order of their values, as a text has a shortened key.
    pub(super) misplaced: bool,
}

/// Fewer row lookups than this are never a reason to leave an index.
const LOOKUP_FLOOR: u64 = 1000;

/// Rows read from the store at a time.
const MAX_CHUNK: u64 = 4096;

/// The `SELECT` being executed.
pub(super) struct Select<'q> {
    pub stmt: &'q SelectStmt<'q>,
    pub plan: &'q QueryPlan<'q>,
    pub expanded: &'q [ExpandedSelectItem<'q>],
    pub aliases: &'q AliasMap<'q>,
    pub ctx: EvalCtx<'q>,
    pub params: &'q [Value],
}

/// A table to read in the order of one of its keys.
pub(super) struct Target<'q> {
    pub bt: &'q BoundTable,
    /// Its position in the scope.
    pub idx: usize,
    pub needed: &'q FastSet<usize>,
    /// How the planner reads it to find the rows that meet `terms`.
    pub method: &'q AccessMethod,
    /// Conditions that all its rows in the result meet.
    pub terms: Vec<&'q Expr<'q>>,
    pub scope: &'q QueryScope,
    pub ctx: EvalCtx<'q>,
    pub params: &'q [Value],
}

impl Select<'_> {
    fn table(&self) -> &BoundTable {
        &self.plan.scope.tables[0]
    }

    fn target(&self) -> Target<'_> {
        let mut terms = Vec::new();
        if let Some(w) = &self.stmt.where_clause {
            flatten_and_terms(w, &mut terms);
        }
        Target {
            bt: self.table(),
            idx: 0,
            needed: &self.plan.needed[0],
            method: &self.plan.base.method,
            terms,
            scope: &self.plan.scope,
            ctx: self.ctx,
            params: self.params,
        }
    }

    /// Whether the statement reads one table and leaving rows of it unread cannot be observed.
    fn may_stop_early(&self) -> bool {
        let unobserved = |e: &Expr<'_>| !expr_has_subquery(e) && !expr_has_user_var_assign(e);
        !self.ctx.config.force_full_scan
            && self.stmt.joins.is_empty()
            && self.stmt.lock.is_none()
            && self.stmt.group_by.is_empty()
            && self.stmt.having.is_none()
            && !self.plan.has_window
            && self.table().is_user_table()
            && self.stmt.where_clause.as_ref().is_none_or(unobserved)
            && self.expanded.iter().all(|item| match item.kind {
                ExpandedSelectKind::Expr(e) => unobserved(e),
                ExpandedSelectKind::ColumnGlobal(_) | ExpandedSelectKind::Coalesced(_) => true,
            })
    }
}

/// A value that is the same for every row of the statement.
fn is_stable_constant(expr: &Expr<'_>) -> bool {
    match &expr.kind {
        ExprKind::NullLit
        | ExprKind::BoolLit(_)
        | ExprKind::IntLit(_)
        | ExprKind::DecLit(_)
        | ExprKind::StrLit(_)
        | ExprKind::HexLit(_)
        | ExprKind::BitLit(_)
        | ExprKind::Placeholder(_) => true,
        ExprKind::UnaryNeg(e) | ExprKind::UnaryPos(e) => is_stable_constant(e),
        ExprKind::Binary { left, right, .. } => {
            is_stable_constant(left) && is_stable_constant(right)
        }
        ExprKind::DateAddSub { base, amount, .. } => {
            is_stable_constant(base) && is_stable_constant(amount)
        }
        ExprKind::FuncCall { name, args } => {
            [
                "NOW",
                "CURRENT_TIMESTAMP",
                "CURDATE",
                "CURRENT_DATE",
                "UTC_DATE",
                "UTC_TIMESTAMP",
            ]
            .iter()
            .any(|f| name.eq_ignore_ascii_case(f))
                && args.iter().all(is_stable_constant)
        }
        _ => false,
    }
}

/// A condition that the index bounds may be built from: a column against constants.
fn compares_with_constant(term: &Expr<'_>) -> bool {
    match &term.kind {
        ExprKind::IsNull { .. } => true,
        ExprKind::Between {
            low,
            high,
            negated: false,
            ..
        } => is_stable_constant(low) && is_stable_constant(high),
        ExprKind::InList {
            list,
            negated: false,
            ..
        } => list.iter().all(is_stable_constant),
        ExprKind::Binary {
            op: BinaryOp::Eq | BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq,
            left,
            right,
        } => is_stable_constant(left) || is_stable_constant(right),
        _ => false,
    }
}

/// Whether a column of this type and this constant compare exactly as their index keys do.
fn constant_of_type(expr: &Expr<'_>, col_type: ColumnType, params: &[Value]) -> bool {
    let (expr, negated) = match &expr.kind {
        ExprKind::UnaryNeg(e) => (e.as_ref(), true),
        _ => (expr, false),
    };
    let param = match expr.kind {
        ExprKind::Placeholder(i) => params.get(i),
        _ => None,
    };
    let integer = matches!(expr.kind, ExprKind::IntLit(_))
        || matches!(
            param,
            Some(
                Value::TinyInt(_)
                    | Value::SmallInt(_)
                    | Value::Int(_)
                    | Value::BigInt(_)
                    | Value::UInt(_)
            )
        );
    let text = !negated
        && (matches!(expr.kind, ExprKind::StrLit(_)) || matches!(param, Some(Value::Text(_))));
    match col_type {
        ColumnType::TinyInt
        | ColumnType::SmallInt
        | ColumnType::MediumInt
        | ColumnType::Int
        | ColumnType::BigInt
        | ColumnType::TinyIntUnsigned
        | ColumnType::SmallIntUnsigned
        | ColumnType::MediumIntUnsigned
        | ColumnType::IntUnsigned
        | ColumnType::BigIntUnsigned => integer,
        ColumnType::Decimal { .. } => {
            // A literal with an exponent is a `DOUBLE`.
            integer
                || matches!(&expr.kind, ExprKind::DecLit(raw)
                    if matches!(numeric_literal(raw.as_ref()), EvalValue::Decimal(_)))
                || matches!(param, Some(Value::Decimal(_)))
        }
        ColumnType::Char(_)
        | ColumnType::Varchar(_)
        | ColumnType::Text
        | ColumnType::Date
        | ColumnType::DateTime
        | ColumnType::Timestamp => text,
        _ => false,
    }
}

/// What the conditions on a table say about single columns.
pub(super) struct Conditions {
    columns: BTreeMap<usize, ColConstraint>,
    /// The columns of the conditions, when `columns` expresses all of them exactly.
    exact: Option<BTreeSet<usize>>,
}

impl Conditions {
    pub(super) fn of(table: &Target<'_>) -> Result<Self, SqlError> {
        let schema = &table.bt.schema;
        let mut predicates: BTreeMap<usize, Vec<ColPred>> = BTreeMap::new();
        let mut exact = Some(BTreeSet::new());
        for &term in &table.terms {
            if !compares_with_constant(term) {
                exact = None;
                continue;
            }
            let found =
                extract_table_predicates(term, table.scope, table.idx, table.ctx, table.params)?;
            // A condition that yields fewer predicates than it has was not fully understood.
            let (constants, expected): (Vec<&Expr<'_>>, usize) = match &term.kind {
                ExprKind::IsNull { .. } => (Vec::new(), 1),
                ExprKind::Between { low, high, .. } => (vec![low, high], 2),
                ExprKind::Binary { left, right, .. } if is_stable_constant(right) => {
                    (vec![right], 1)
                }
                ExprKind::Binary { left, .. } => (vec![left], 1),
                _ => (Vec::new(), 0),
            };
            let column = found.iter().next().filter(|&(&col, list)| {
                list.len() == expected
                    && constants
                        .iter()
                        .all(|c| constant_of_type(c, schema.columns[col].col_type, table.params))
            });
            match (column, exact.as_mut()) {
                (Some((&col, _)), Some(exact)) => {
                    exact.insert(col);
                }
                _ => exact = None,
            }
            for (col, mut list) in found {
                predicates.entry(col).or_default().append(&mut list);
            }
        }
        let columns = predicates
            .into_iter()
            .map(|(col, list)| {
                (
                    col,
                    summarize_col_preds(&list, schema.columns[col].collation),
                )
            })
            .collect();
        Ok(Self { columns, exact })
    }

    /// Columns that have one value (or NULL) in every row the statement returns.
    fn fixed(&self) -> BTreeSet<usize> {
        self.columns
            .iter()
            .filter(|(_, c)| matches!(c, ColConstraint::Eq(_) | ColConstraint::IsNull))
            .map(|(&col, _)| col)
            .collect()
    }
}

/// The key of the primary tree (`index: None`) or of a secondary index.
struct Key {
    index: Option<usize>,
    /// Columns in key order, including the primary key that ends a clustered secondary key.
    cols: Vec<usize>,
    /// How many of them are the index's own.
    own: usize,
}

impl Key {
    /// How many leading columns of its own have one value in every row.
    fn fixed_prefix(&self, fixed: &BTreeSet<usize>) -> usize {
        self.cols[..self.own]
            .iter()
            .take_while(|c| fixed.contains(c))
            .count()
    }
}

/// The keys of `bt` that hold rows in a useful order.
fn keys_of(bt: &BoundTable) -> Vec<Key> {
    let pk_cols = bt.schema.pk_cols();
    let mut keys = Vec::with_capacity(bt.schema.indexes.len() + 1);
    if !pk_cols.is_empty() && !bt.banned_order.contains(&usize::MAX) {
        keys.push(Key {
            index: None,
            cols: pk_cols.to_vec(),
            own: pk_cols.len(),
        });
    }
    for (i, idx) in bt.schema.indexes.iter().enumerate() {
        // A prefix, expression or full-text index does not hold the column values.
        if !idx.is_plain_col_index() {
            continue;
        }
        let mut cols = idx.columns.clone();
        if bt.layout_mode == TableLayoutMode::Clustered
            && let Some(pk) = bt.schema.pk_index
            && !cols.contains(&pk)
        {
            cols.push(pk);
        }
        if bt.banned_order.contains(&i) {
            continue;
        }
        keys.push(Key {
            index: Some(i),
            cols,
            own: idx.columns.len(),
        });
    }
    keys
}

/// Whether rows that agree on `cols` are one row.
fn identifies_a_row(schema: &TableSchema, cols: &BTreeSet<usize>) -> bool {
    let pk_cols = schema.pk_cols();
    (!pk_cols.is_empty()
        && schema.repeated_rows().is_empty()
        && pk_cols.iter().all(|c| cols.contains(c)))
        || schema.indexes.iter().any(|idx| {
            idx.unique
                && !idx.has_expr_part()
                && idx
                    .columns
                    .iter()
                    .all(|&c| cols.contains(&c) && schema.columns[c].not_null)
        })
}

/// Whether reading `key` returns rows in the `ORDER BY` order, and in which direction
/// (`Some(true)`: backwards). Columns in `fixed` do not affect the order.
fn key_order(
    schema: &TableSchema,
    key: &Key,
    fixed: &BTreeSet<usize>,
    order: &[(usize, bool)],
) -> Option<bool> {
    let mut covered = fixed.clone();
    let mut at = 0;
    let mut descending = None;
    for &(col, desc) in order {
        if identifies_a_row(schema, &covered) {
            break;
        }
        if covered.contains(&col) {
            continue;
        }
        while key.cols.get(at).is_some_and(|c| fixed.contains(c)) {
            at += 1;
        }
        if key.cols.get(at) != Some(&col) || descending.is_some_and(|d| d != desc) {
            return None;
        }
        descending = Some(desc);
        covered.insert(col);
        at += 1;
    }
    Some(descending.unwrap_or(false))
}

/// The key range that holds the rows with the values of `conditions` in the first `fixed`
/// columns of `key`, narrowed by a range on the next one.
fn key_range(
    schema: &TableSchema,
    key: &Key,
    conditions: &Conditions,
    fixed: usize,
    range: Option<&ColConstraint>,
) -> Option<(Bound, Bound)> {
    let (low, high) = match range {
        Some(ColConstraint::Range { low, high, .. }) => (low.as_ref(), high.as_ref()),
        _ => (None, None),
    };
    // A single-column primary key is stored as it is; every other key tags each column.
    if key.index.is_none() && schema.pk_cols().len() == 1 {
        let col = &schema.columns[key.cols[0]];
        let bound = |limit: Option<&(Value, bool)>| match limit {
            Some((v, _)) if !can_bound(col, v) => None,
            Some((v, inclusive)) => encode_raw_pk_val(col, v)
                .ok()
                .map(|k| Some((k, *inclusive))),
            None => Some(None),
        };
        return Some((bound(low)?, bound(high)?));
    }
    let mut prefix = Vec::new();
    for &col in &key.cols[..fixed] {
        let value = match conditions.columns.get(&col) {
            Some(ColConstraint::Eq(value)) => value,
            _ => &Value::Null,
        };
        encode_index_col(&mut prefix, &schema.columns[col], value).ok()?;
    }
    let after_prefix = next_prefix_key(&prefix).map(|k| (k, false));
    if range.is_none() {
        let start = (!prefix.is_empty()).then(|| (prefix.clone(), true));
        return Some((start, after_prefix));
    }
    let col = &schema.columns[key.cols[fixed]];
    let with = |value: &Value| {
        if !can_bound(col, value) {
            return None;
        }
        let mut k = prefix.clone();
        encode_index_col(&mut k, col, value).ok().map(|()| k)
    };
    let lower = match low {
        Some((v, true)) => with(v)?,
        Some((v, false)) => next_prefix_key(&with(v)?)?,
        // A range never holds NULL, which sorts first.
        None => [prefix.as_slice(), &[INDEX_NON_NULL_PREFIX]].concat(),
    };
    let upper = match high {
        Some((v, true)) => next_prefix_key(&with(v)?).map(|k| (k, false)),
        Some((v, false)) => Some((with(v)?, false)),
        None => after_prefix,
    };
    Some((Some((lower, true)), upper))
}

/// The key the planner reads for the `WHERE` clause or as a covering index (`Some(None)`: the
/// primary key), and how many of its leading columns it uses to narrow the read. `None` when the
/// planner finds at most one row.
fn planner_use(method: &AccessMethod) -> Option<(Option<Option<usize>>, usize)> {
    Some(match method {
        AccessMethod::Impossible
        | AccessMethod::PrimaryConst { .. }
        | AccessMethod::UniqueIndexConst { .. } => return None,
        AccessMethod::SecondaryRef {
            idx_pos,
            matched_cols,
            ..
        }
        | AccessMethod::SecondaryRange {
            idx_pos,
            matched_cols,
            ..
        } => (Some(Some(*idx_pos)), *matched_cols),
        AccessMethod::PrimaryRange { matched_cols, .. } => (Some(None), *matched_cols),
        AccessMethod::CoveringIndexScan { idx_pos } => (Some(Some(*idx_pos)), 0),
        AccessMethod::CoveringPkScan => (Some(None), 0),
        AccessMethod::FullScan => (None, 0),
        AccessMethod::Fulltext { .. } => return None,
    })
}

/// How an index returns the rows of a `SELECT` in the wanted order.
pub(super) struct OrderedPlan {
    /// Position of the secondary index, or `None` for the primary key.
    pub index: Option<usize>,
    pub reverse: bool,
    pub covering: bool,
    /// Leading key columns fixed by `=` or `IS NULL`.
    pub fixed: usize,
    /// Whether a range narrows the column after them.
    pub range: bool,
    lower: Bound,
    upper: Bound,
    /// The bounds hold exactly the rows that the `WHERE` clause accepts.
    pub exact: bool,
    /// Each entry costs a read of the primary tree.
    lookups: bool,
    /// The planner reads the same key.
    by_planner: bool,
    key: Key,
    /// Leading key columns that tell values apart, for `DISTINCT`; 0 reads every entry.
    prefix: usize,
}

impl OrderedPlan {
    pub(super) fn cursor(&self, bt: &BoundTable, needed: &FastSet<usize>, skip: u64) -> CursorSpec {
        CursorSpec {
            table: bt.table_name.clone(),
            index: self.index,
            lower: self.lower.clone(),
            upper: self.upper.clone(),
            reverse: self.reverse,
            covering: self.covering,
            needed_mask: needed_cols_to_mask(needed, bt.schema.columns.len()),
            distinct_cols: (self.prefix > 0).then_some(self.prefix),
            skip,
        }
    }

    /// The column after the fixed ones.
    fn next_column(&self, schema: &TableSchema) -> Option<usize> {
        // A single-column primary key is stored untagged and holds no NULL.
        if self.index.is_none() && schema.pk_cols().len() == 1 {
            return None;
        }
        self.key.cols.get(self.fixed).copied()
    }

    /// Leaves out the NULLs that sort first in the column after the fixed ones: `MIN` and `MAX`
    /// ignore them.
    fn skip_nulls(&mut self, schema: &TableSchema) {
        if !self.range
            && let Some(col) = self.next_column(schema)
            && !schema.columns[col].not_null
        {
            let mut start = self.lower.take().map_or_else(Vec::new, |(k, _)| k);
            start.push(INDEX_NON_NULL_PREFIX);
            self.lower = Some((start, true));
        }
    }

    /// Reads forward from the first row whose next column is `value`.
    fn restart_at(&mut self, schema: &TableSchema, value: &Value) -> bool {
        let Some(col) = self.next_column(schema) else {
            return false;
        };
        let mut key = match (self.fixed, &self.lower) {
            (0, _) => Vec::new(),
            // With fixed columns, every key of the range starts with their values.
            (_, Some((lower, _))) => {
                let mut pos = 0;
                for &fixed in &self.key.cols[..self.fixed] {
                    if decode_index_col(lower, &mut pos, &schema.columns[fixed]).is_err() {
                        return false;
                    }
                }
                lower[..pos].to_vec()
            }
            (_, None) => return false,
        };
        if encode_index_col(&mut key, &schema.columns[col], value).is_err() {
            return false;
        }
        self.upper = next_prefix_key(&key).map(|k| (k, false));
        self.lower = Some((key, true));
        self.reverse = false;
        true
    }
}

/// The key, if any, that `direction` accepts (`Some(true)`: read it backwards) and that keeps
/// whatever the planner uses to narrow the read. `direction` also sees the columns that have one
/// value in every row.
fn choose_key(
    table: &Target<'_>,
    conditions: &Conditions,
    direction: impl Fn(&Key, &BTreeSet<usize>) -> Option<bool>,
) -> Option<OrderedPlan> {
    let bt = table.bt;
    let schema = &bt.schema;
    let (planner_key, used) = planner_use(table.method)?;
    let used: &[usize] = match planner_key {
        Some(Some(i)) => schema.indexes.get(i)?.columns.get(..used)?,
        Some(None) => schema.pk_cols().get(..used)?,
        None => &[],
    };
    let fixed_cols = conditions.fixed();
    let needed = table.needed;
    let mut best: Option<OrderedPlan> = None;
    for key in keys_of(bt) {
        let Some(reverse) = direction(&key, &fixed_cols) else {
            continue;
        };
        let fixed = key.fixed_prefix(&fixed_cols);
        let range = key.cols[..key.own].get(fixed).and_then(|col| {
            conditions
                .columns
                .get(col)
                .filter(|c| matches!(c, ColConstraint::Range { .. }))
        });
        let bounded = &key.cols[..fixed + usize::from(range.is_some())];
        if !used.iter().all(|c| bounded.contains(c)) {
            continue;
        }
        let Some((lower, upper)) = key_range(schema, &key, conditions, fixed, range) else {
            continue;
        };
        let covering = match key.index {
            Some(i) => is_secondary_covering(bt, &schema.indexes[i], needed),
            None => is_pk_map_covering(bt, needed),
        };
        let lookups =
            !covering && !(key.index.is_none() && bt.layout_mode == TableLayoutMode::Clustered);
        let candidate = OrderedPlan {
            index: key.index,
            reverse,
            covering,
            fixed,
            range: range.is_some(),
            lower,
            upper,
            exact: conditions
                .exact
                .as_ref()
                .is_some_and(|cols| cols.iter().all(|c| bounded.contains(c))),
            lookups,
            by_planner: planner_key == Some(key.index),
            key,
            prefix: 0,
        };
        let rank = |p: &OrderedPlan| (p.fixed, p.range, p.by_planner, !p.lookups);
        if best.as_ref().is_none_or(|b| rank(&candidate) > rank(b)) {
            best = Some(candidate);
        }
    }
    best
}

/// The columns and directions of `ORDER BY`, when all of it is plain columns.
fn order_columns(q: &Select<'_>) -> Option<Vec<(usize, bool)>> {
    q.stmt
        .order_by
        .iter()
        .map(|item| {
            let col = resolve_order_by_base_col(item, &q.plan.scope, q.aliases)?;
            Some((col, item.direction == SortDirection::Desc))
        })
        .collect()
}

/// The key that returns the rows of a table sorted by the columns of `order`, which are given
/// with whether each is descending.
pub(super) fn choose_order(
    table: &Target<'_>,
    conditions: &Conditions,
    order: &[(usize, bool)],
) -> Option<OrderedPlan> {
    choose_key(table, conditions, |key, fixed| {
        key_order(&table.bt.schema, key, fixed, order)
    })
}

/// How to answer the `ORDER BY` of `q` from an index instead of sorting.
pub(super) fn plan_order(q: &Select<'_>) -> Result<Option<OrderedPlan>, SqlError> {
    // Keys of a virtual column are computed when rows are decoded, which this path skips.
    if q.table().schema.has_virtual_column() {
        return Ok(None);
    }
    if q.stmt.order_by.is_empty()
        || q.stmt.distinct
        || q.plan.has_group_or_agg
        || !q.may_stop_early()
    {
        return Ok(None);
    }
    let Some(order) = order_columns(q) else {
        return Ok(None);
    };
    let table = q.target();
    Ok(choose_order(&table, &Conditions::of(&table)?, &order)
        // Without a LIMIT every row in the range is read: looking each one up is only worth it
        // when the planner would do the same.
        .filter(|p| q.stmt.limit.is_some() || !p.lookups || p.by_planner))
}

/// Whether equal values of the column can differ, so that it matters which row supplies one.
fn text_that_folds(col: &ColumnDef) -> bool {
    col.col_type.is_text_like() && !col.collation.is_binary()
}

/// Rows that share a value are read in RowID order, not in the order a scan of this table finds
/// them: with [`text_that_folds`] the value shown could be another row's spelling.
fn ties_out_of_scan_order(bt: &BoundTable) -> bool {
    bt.layout_mode == TableLayoutMode::RowId && bt.schema.has_pk()
}

/// The column of this table that `expr` names.
fn plain_column(q: &Select<'_>, expr: &Expr<'_>) -> Option<usize> {
    let ExprKind::Column {
        schema,
        table,
        column,
    } = &expr.kind
    else {
        return None;
    };
    match q
        .plan
        .scope
        .resolve_column(schema.as_deref(), table.as_ref(), column, "field list")
    {
        Ok((0, col, _)) => Some(col),
        _ => None,
    }
}

/// Collects the `MIN`s and `MAX`es of single columns in `expr` as `(column, is MAX)`. False when
/// `expr` reads rows in any other way.
fn collect_extremes(q: &Select<'_>, expr: &Expr<'_>, out: &mut Vec<(usize, bool)>) -> bool {
    match &expr.kind {
        ExprKind::Aggregate {
            func: func @ (AggFunc::Min | AggFunc::Max),
            args,
            ..
        } => {
            let [arg] = args.as_slice() else {
                return false;
            };
            let Some(col) = plain_column(q, arg) else {
                return false;
            };
            // MySQL compares ENUM and SET values as strings here, not in index order.
            if matches!(
                q.table().schema.columns[col].col_type,
                ColumnType::Enum | ColumnType::Set
            ) {
                return false;
            }
            out.push((col, *func == AggFunc::Max));
            true
        }
        ExprKind::UnaryPos(e)
        | ExprKind::UnaryNeg(e)
        | ExprKind::Not(e)
        | ExprKind::IsNull { expr: e, .. }
        | ExprKind::Cast { expr: e, .. } => collect_extremes(q, e, out),
        ExprKind::Binary { left, right, .. } => {
            collect_extremes(q, left, out) && collect_extremes(q, right, out)
        }
        ExprKind::FuncCall { args, .. } => args.iter().all(|a| collect_extremes(q, a, out)),
        _ => !expr_has_any_column(expr) && !expr_has_aggregate(expr) && !expr_has_window(expr),
    }
}

/// A select list that an index answers without reading every row.
enum Summary {
    /// Aggregates over `MIN` and `MAX` of single columns: `(column, is MAX)` and how to find it.
    Extremes(Vec<((usize, bool), OrderedPlan)>),
    /// `COUNT(DISTINCT ...)` items: the counted columns of each and the index that holds them.
    Counts(Vec<(Vec<usize>, OrderedPlan)>),
    /// `DISTINCT` over plain columns: how many leading key columns tell the values apart.
    Values(usize, OrderedPlan, Vec<usize>),
}

/// The index that holds the values of `cols` next to each other, after the columns that `WHERE`
/// fixes, and in the `order` wanted. Also returns how many key columns that is.
fn distinct_key(
    q: &Select<'_>,
    conditions: &Conditions,
    cols: &[usize],
    order: &[(usize, bool)],
) -> Option<(usize, OrderedPlan)> {
    let bt = q.table();
    let schema = &bt.schema;
    let fixed_cols = conditions.fixed();
    let wanted: BTreeSet<usize> = cols
        .iter()
        .copied()
        .filter(|c| !fixed_cols.contains(c))
        .collect();
    let folds = cols.iter().any(|&c| text_that_folds(&schema.columns[c]));
    if wanted.is_empty() || (folds && ties_out_of_scan_order(bt)) {
        return None;
    }
    let plan = choose_key(&q.target(), conditions, |key, fixed_cols| {
        // A single-column primary key has no values to skip.
        if key.index.is_none() && schema.pk_cols().len() == 1 {
            return None;
        }
        let from = key.fixed_prefix(fixed_cols);
        let part = key.cols[..key.own].get(from..from + wanted.len())?;
        if !part.iter().all(|c| wanted.contains(c)) {
            return None;
        }
        if order
            .iter()
            .any(|(c, _)| !wanted.contains(c) && !fixed_cols.contains(c))
        {
            return None;
        }
        let reverse = key_order(schema, key, fixed_cols, order)?;
        // Backwards, the first entry of a value is its last row.
        (!(reverse && folds)).then_some(reverse)
    })
    // Rows that the bounds let through and `WHERE` rejects would leave holes.
    .filter(|p| p.exact)?;
    Some((plan.fixed + wanted.len(), plan))
}

/// How to answer an aggregate or `DISTINCT` query from an index.
fn plan_summary(q: &Select<'_>) -> Result<Option<Summary>, SqlError> {
    if q.table().schema.has_virtual_column() {
        return Ok(None);
    }
    let stmt = q.stmt;
    if !q.may_stop_early() {
        return Ok(None);
    }
    if stmt.distinct && !q.plan.has_group_or_agg {
        let cols: Option<Vec<usize>> = q
            .expanded
            .iter()
            .map(|item| match item.kind {
                ExpandedSelectKind::ColumnGlobal(col) => Some(col),
                ExpandedSelectKind::Expr(e) => plain_column(q, e),
                ExpandedSelectKind::Coalesced(_) => None,
            })
            .collect();
        let (Some(cols), Some(order)) = (cols, order_columns(q)) else {
            return Ok(None);
        };
        let conditions = Conditions::of(&q.target())?;
        return Ok(distinct_key(q, &conditions, &cols, &order)
            .map(|(prefix, plan)| Summary::Values(prefix, plan, cols)));
    }
    if !q.plan.has_group_or_agg || !stmt.order_by.is_empty() {
        return Ok(None);
    }

    let counted: Option<Vec<Vec<usize>>> = q
        .expanded
        .iter()
        .map(|item| match item.kind {
            ExpandedSelectKind::Expr(Expr {
                kind:
                    ExprKind::Aggregate {
                        func: AggFunc::Count,
                        distinct: true,
                        args,
                    },
                ..
            }) => args.iter().map(|a| plain_column(q, a)).collect(),
            _ => None,
        })
        .collect();
    if let Some(counted) = counted {
        let conditions = Conditions::of(&q.target())?;
        let fixed = conditions.fixed();
        let counts = counted
            .into_iter()
            .map(|cols| {
                // A counted column with one value is left to the usual path.
                if cols.iter().any(|c| fixed.contains(c)) {
                    return None;
                }
                let (prefix, mut plan) = distinct_key(q, &conditions, &cols, &[])?;
                // Only the keys are looked at.
                plan.covering = true;
                plan.lookups = false;
                plan.prefix = prefix;
                Some((cols, plan))
            })
            .collect::<Option<Vec<_>>>();
        return Ok(counts.map(Summary::Counts));
    }

    let mut extremes = Vec::new();
    let only_extremes = q.expanded.iter().all(|item| match item.kind {
        ExpandedSelectKind::Expr(e) => collect_extremes(q, e, &mut extremes),
        ExpandedSelectKind::ColumnGlobal(_) | ExpandedSelectKind::Coalesced(_) => false,
    });
    if !only_extremes || extremes.is_empty() {
        return Ok(None);
    }
    let bt = q.table();
    let schema = &bt.schema;
    // With folded text the group has to hold the very row a scan would have kept, which two
    // columns' rows together need not.
    if extremes
        .iter()
        .any(|&(c, _)| text_that_folds(&schema.columns[c]))
        && (ties_out_of_scan_order(bt) || extremes.iter().any(|&(c, _)| c != extremes[0].0))
    {
        return Ok(None);
    }
    let conditions = Conditions::of(&q.target())?;
    let fixed = conditions.fixed();
    let plans = extremes
        .into_iter()
        .map(|(col, max)| {
            if fixed.contains(&col) {
                return None;
            }
            let mut plan = choose_key(&q.target(), &conditions, |key, fixed| {
                key_order(schema, key, fixed, &[(col, max)])
            })?;
            plan.skip_nulls(schema);
            Some(((col, max), plan))
        })
        .collect::<Option<Vec<_>>>();
    Ok(plans.map(Summary::Extremes))
}

/// Looking up a large part of the table row by row is slower than reading all of it: whether the
/// read would do that to find `count` rows after `offset`.
fn too_many_lookups(
    store: &mut QueryStore<'_>,
    q: &Select<'_>,
    plan: &OrderedPlan,
    offset: u64,
    count: Option<u64>,
) -> Result<bool, SqlError> {
    let Some(count) = count.filter(|_| plan.lookups && !plan.by_planner) else {
        return Ok(false);
    };
    let fetched = count.saturating_add(if plan.exact { 0 } else { offset });
    Ok(fetched > LOOKUP_FLOOR && fetched > store.primary_entries(&q.table().table_name)? / 4)
}

/// Reads rows in the order of `plan` and passes those that meet `WHERE` to `emit`, after the
/// first `offset` of them, at most `count`. Returns how many rows were read and how many of them
/// met `WHERE`, or `None` when the statement has to be answered the usual way.
fn read_matching(
    store: &mut QueryStore<'_>,
    q: &Select<'_>,
    plan: &OrderedPlan,
    offset: u64,
    count: Option<u64>,
    emit: &mut dyn FnMut(&[Value]) -> Result<(), SqlError>,
) -> Result<Option<(u64, u64)>, SqlError> {
    let bt = q.table();
    if too_many_lookups(store, q, plan, offset, count)? {
        return Ok(None);
    }
    let unnarrowed_lookups = plan.lookups && !plan.by_planner;

    // The store can skip rows unseen only when every entry of the range is a result row.
    let (skipped_by_store, mut to_skip) = if plan.exact { (offset, 0) } else { (0, offset) };
    let Some(mut cursor) = IndexCursor::open(
        store,
        plan.cursor(q.table(), &q.plan.needed[0], skipped_by_store),
    )?
    else {
        return Ok(None);
    };
    let filter = q.stmt.where_clause.as_ref().and_then(|w| {
        let env = scan::Env {
            scope: &q.plan.scope,
            outer: None,
            ctx: q.ctx,
            params: q.params,
        };
        let needed = needed_cols_to_mask(&q.plan.needed[0], bt.schema.columns.len());
        scan::TableFilter::new(w, needed, env)
    });
    // The offset of an exact range counts entries, so none may go missing unseen.
    let may_match = |bytes: &[u8], columns: &[ColumnDef]| {
        filter
            .as_ref()
            .is_none_or(|filter| filter.may_match(bytes, columns))
    };
    let known_warnings = q.ctx.config.functions.warning_count();
    let test: Option<RowTest<'_>> = (filter.is_some() && !plan.exact).then_some(&may_match);
    let mut wanted = count;
    let mut examined = 0u64;
    let mut matched = 0u64;
    let mut budget = None;
    let mut chunk = count.map_or(MAX_CHUNK, |c| c.saturating_add(to_skip).clamp(1, MAX_CHUNK));
    while wanted != Some(0) {
        q.ctx.check_cancelled()?;
        let Rows {
            rows,
            read,
            last,
            misplaced,
        } = cursor.next_rows(store, Some(chunk), test)?;
        if misplaced {
            q.ctx.config.functions.truncate_warnings(known_warnings);
            return Ok(None);
        }
        examined += read;
        let have_passed = filter
            .as_ref()
            .is_some_and(|filter| filter.have_passed(rows.len()));
        for row in rows {
            let matches = match (&filter, &q.stmt.where_clause) {
                (Some(_), _) if have_passed => true,
                (Some(filter), _) => filter.matches(&row)?,
                (None, Some(w)) => conditions::Conditions {
                    scope: Some(&q.plan.scope),
                    aliases: None,
                    ctx: q.ctx,
                    params: q.params,
                    context: "where clause",
                }
                .are_met(w, EvalSource::Row(&row), None)?,
                (None, None) => true,
            };
            if !matches {
                // The store skipped by key alone, so the offset would be wrong.
                if plan.exact {
                    return Ok(None);
                }
                continue;
            }
            matched += 1;
            if to_skip > 0 {
                to_skip -= 1;
                continue;
            }
            emit(&row)?;
            if let Some(wanted) = wanted.as_mut() {
                *wanted -= 1;
                if *wanted == 0 {
                    break;
                }
            }
        }
        if last {
            break;
        }
        // A condition that few rows meet: reading the table once is cheaper than looking up
        // most of it through the index.
        if unnarrowed_lookups && !plan.exact && examined > LOOKUP_FLOOR {
            let budget = match budget {
                Some(budget) => budget,
                None => {
                    *budget.insert((store.primary_entries(&bt.table_name)? / 8).max(LOOKUP_FLOOR))
                }
            };
            if examined > budget {
                q.ctx.config.functions.truncate_warnings(known_warnings);
                return Ok(None);
            }
        }
        chunk = chunk.saturating_mul(2).min(MAX_CHUNK);
    }
    Ok(Some((examined, matched)))
}

/// The columns `cols` of `row`, in the memory of the row where their order allows it.
fn only_columns(mut row: Vec<Value>, cols: &[usize]) -> Vec<Value> {
    if !cols.is_sorted_by(|a, b| a < b) {
        return cols.iter().map(|&col| row[col].clone()).collect();
    }
    for (to, &from) in cols.iter().enumerate() {
        row.swap(to, from);
    }
    row.truncate(cols.len());
    row
}

/// Result rows and how many index entries were read for them.
type RowsRead = (Vec<Vec<Value>>, u64);

/// The rows of an aggregate or `DISTINCT` query before `LIMIT`.
fn summarize(
    store: &mut QueryStore<'_>,
    q: &Select<'_>,
    summary: Summary,
) -> Result<Option<RowsRead>, SqlError> {
    let bt = q.table();
    let mut read = 0u64;
    let project = |src| eval_expanded_row(q.expanded, &q.plan.scope, src, q.ctx, q.params, None);
    let rows = match summary {
        Summary::Extremes(extremes) => {
            // The rows that hold the extreme values are all the aggregates need to see.
            let mut group: Vec<Vec<Value>> = Vec::with_capacity(extremes.len());
            for ((col, max), mut plan) in extremes {
                let mut found = None;
                let Some((examined, _)) = read_matching(store, q, &plan, 0, Some(1), &mut |row| {
                    found = Some(row.to_vec());
                    Ok(())
                })?
                else {
                    return Ok(None);
                };
                read += examined;
                // Of the rows with the greatest value, a scan keeps the first.
                if max
                    && text_that_folds(&bt.schema.columns[col])
                    && let Some(last) = found.take()
                {
                    if !plan.restart_at(&bt.schema, &last[col]) {
                        return Ok(None);
                    }
                    let Some((examined, _)) =
                        read_matching(store, q, &plan, 0, Some(1), &mut |row| {
                            found = Some(row.to_vec());
                            Ok(())
                        })?
                    else {
                        return Ok(None);
                    };
                    read += examined;
                }
                group.extend(found);
            }
            vec![project(EvalSource::Group(&group))?]
        }
        Summary::Counts(counts) => {
            let mut row = Vec::with_capacity(counts.len());
            for (cols, plan) in counts {
                let Some(mut cursor) =
                    IndexCursor::open(store, plan.cursor(q.table(), &q.plan.needed[0], 0))?
                else {
                    return Ok(None);
                };
                q.ctx.check_cancelled()?;
                let rows = cursor.next_rows(store, None, None)?.rows;
                read += rows.len() as u64;
                let values = rows
                    .iter()
                    .filter(|r| cols.iter().all(|&c| !matches!(r[c], Value::Null)));
                row.push(Value::BigInt(values.count() as i64));
            }
            vec![row]
        }
        Summary::Values(prefix, mut plan, cols) => {
            let limit = q.stmt.limit.map(|l| l.resolve(q.params)).transpose()?;
            let wanted = limit.map(|l| (l.offset as u64).saturating_add(l.count as u64));
            // Each value looked up is a random read: with very many, a scan is cheaper.
            let most = if plan.lookups {
                Some((store.primary_entries(&bt.table_name)? / 8).max(LOOKUP_FLOOR))
            } else {
                None
            };
            let ask = match (wanted, most) {
                (Some(w), Some(m)) => Some(w.min(m + 1)),
                (Some(w), None) => Some(w),
                (None, m) => m.map(|m| m + 1),
            };
            if ask == Some(0) {
                return Ok(Some((Vec::new(), 0)));
            }
            plan.prefix = prefix;
            let Some(mut cursor) =
                IndexCursor::open(store, plan.cursor(q.table(), &q.plan.needed[0], 0))?
            else {
                return Ok(None);
            };
            let Rows {
                rows, misplaced, ..
            } = cursor.next_rows(store, ask, None)?;
            if misplaced && !q.stmt.order_by.is_empty() {
                return Ok(None);
            }
            read = rows.len() as u64;
            if most.is_some_and(|m| read > m) {
                return Ok(None);
            }
            rows.into_iter()
                .map(|row| only_columns(row, &cols))
                .collect()
        }
    };
    Ok(Some((rows, read)))
}

/// Runs a `SELECT` from an index, reading no more than the result needs. `None`: the statement
/// has to be answered the usual way.
pub(super) fn try_select(
    store: &mut QueryStore<'_>,
    q: &Select<'_>,
    telemetry: Option<&mut QueryExecTelemetry>,
    started: Option<Instant>,
) -> Result<Option<Vec<Vec<Value>>>, SqlError> {
    let limit = q.stmt.limit.map(|l| l.resolve(q.params)).transpose()?;
    let offset = limit.map_or(0, |l| l.offset);
    let count = limit.map(|l| l.count);
    let mut matched = 0;
    let mut aggregated = None;
    let (out, examined) = if let Some(plan) = plan_order(q)? {
        let mut out = Vec::new();
        let mut memory = memory_charge(q.ctx);
        let examined = if count == Some(0) {
            0
        } else {
            let count = count.map(|c| c as u64);
            let Some((examined, met)) =
                read_matching(store, q, &plan, offset as u64, count, &mut |row| {
                    let row = eval_expanded_row(
                        q.expanded,
                        &q.plan.scope,
                        EvalSource::Row(row),
                        q.ctx,
                        q.params,
                        None,
                    )?;
                    memory.add(estimate_row_bytes(&row))?;
                    out.push(row);
                    Ok(())
                })?
            else {
                return Ok(None);
            };
            matched = met;
            examined
        };
        (out, examined)
    } else if let Some(summary) = plan_summary(q)? {
        let Some((rows, examined)) = summarize(store, q, summary)? else {
            return Ok(None);
        };
        if q.plan.has_group_or_agg {
            aggregated = Some(rows.len() as u64);
        }
        let rows = rows
            .into_iter()
            .skip(offset)
            .take(count.unwrap_or(usize::MAX))
            .collect();
        (rows, examined)
    } else {
        return Ok(None);
    };
    if let Some(telemetry) = telemetry {
        let elapsed = started.map_or(Duration::ZERO, |s| s.elapsed());
        telemetry.used_index_order = true;
        telemetry.base_scan = OpTiming::from_elapsed(elapsed, examined, 1);
        telemetry.base_filter = q
            .stmt
            .where_clause
            .as_ref()
            .map(|_| OpTiming::from_elapsed(elapsed, matched, 1));
        telemetry.group_agg = aggregated.map(|rows| OpTiming::from_elapsed(elapsed, rows, 1));
        telemetry.limit = q
            .stmt
            .limit
            .map(|_| OpTiming::from_elapsed(elapsed, out.len() as u64, 1));
        telemetry.total_output_rows = out.len() as u64;
        telemetry.total_ms = duration_ms(elapsed);
    }
    Ok(Some(out))
}

/// The read that `EXPLAIN` shows for a `SELECT` that [`try_select`] answers from an index.
enum Read {
    /// `MIN` and `MAX` read off the ends of indexes.
    OptimizedAway,
    /// Rows in index order.
    InOrder(OrderedPlan),
    /// One entry per distinct value.
    SkipScan(OrderedPlan),
}

fn shown_read(store: &mut QueryStore<'_>, q: &Select<'_>) -> Result<Option<Read>, SqlError> {
    if let Some(plan) = plan_order(q)? {
        let limit = q.stmt.limit.map(|l| l.resolve(q.params)).transpose()?;
        let too_many = limit.is_some_and(|l| l.count > 0)
            && too_many_lookups(
                store,
                q,
                &plan,
                limit.map_or(0, |l| l.offset as u64),
                limit.map(|l| l.count as u64),
            )?;
        return Ok((!too_many).then_some(Read::InOrder(plan)));
    }
    let read = match plan_summary(q)? {
        None => None,
        Some(Summary::Extremes(mut plans)) => {
            if plans.iter().all(|(_, p)| p.exact) {
                Some(Read::OptimizedAway)
            } else {
                plans.pop().map(|(_, p)| Read::InOrder(p))
            }
        }
        Some(Summary::Counts(mut plans)) => plans.pop().map(|(_, p)| Read::SkipScan(p)),
        Some(Summary::Values(_, plan, _)) => Some(Read::SkipScan(plan)),
    };
    // With uncommitted or newer versions of its rows the table is not skip-scanned.
    if matches!(read, Some(Read::SkipScan(_))) && store.has_changes(&q.table().table_name)? {
        return Ok(None);
    }
    Ok(read)
}

/// What the plan reads, in the terms of `EXPLAIN`.
struct Described {
    access_type: &'static str,
    key: String,
    key_len: usize,
    /// How many leading key columns are compared with a constant.
    refs: usize,
    /// Whether some rows that are read are dropped by `WHERE`.
    filtered: bool,
    covering: bool,
}

impl Described {
    /// `filtered`: there are conditions on the rows.
    fn of(bt: &BoundTable, needed: &FastSet<usize>, plan: &OrderedPlan, filtered: bool) -> Self {
        let schema = &bt.schema;
        let bounded = plan.fixed + usize::from(plan.range);
        let used = if bounded > 0 { bounded } else { plan.key.own };
        let primary_holds_all = plan.index.is_none()
            && bt.layout_mode == TableLayoutMode::Clustered
            && needed.iter().all(|c| schema.pk_cols().contains(c));
        Self {
            access_type: if plan.range {
                "range"
            } else if plan.fixed > 0 {
                "ref"
            } else {
                "index"
            },
            key: plan
                .index
                .map_or_else(|| "PRIMARY".to_owned(), |i| schema.indexes[i].name.clone()),
            key_len: plan.key.cols[..used]
                .iter()
                .map(|&c| col_type_key_len(&schema.columns[c]))
                .sum(),
            refs: if plan.range { 0 } else { plan.fixed },
            // A range is checked against its rows again, as MySQL reports it.
            filtered: filtered && (!plan.exact || plan.range),
            covering: plan.covering || primary_holds_all,
        }
    }

    /// The last column of the `EXPLAIN` row.
    fn extras(&self, plan: &OrderedPlan) -> Vec<&'static str> {
        let mut extras = Vec::new();
        if self.filtered {
            extras.push("Using where");
        }
        if plan.reverse {
            extras.push("Backward index scan");
        }
        if self.covering {
            extras.push("Using index");
        }
        extras
    }

    /// The columns `key`, `key_len` and `ref`.
    fn key_columns(&self) -> [Value; 3] {
        [
            Value::Text(self.key.clone()),
            Value::Text(self.key_len.to_string()),
            if self.refs > 0 {
                Value::Text(vec!["const"; self.refs].join(","))
            } else {
                Value::Null
            },
        ]
    }

    fn node(self, alias: &str, plan: &OrderedPlan, rows: f64, skip_scan: bool) -> PlanNode {
        let index = if self.covering {
            "Covering index"
        } else {
            "Index"
        };
        let read = match self.access_type {
            _ if skip_scan => "skip scan for deduplication",
            "range" => "range scan",
            "ref" => "lookup",
            _ => "scan",
        };
        let reverse = if plan.reverse { " (reverse)" } else { "" };
        let op = format!("{index} {read} on {alias} using {}{reverse}", self.key);
        PlanNode::new(op, 0.35 + rows * 0.1, rows).with_table_meta(
            alias.to_owned(),
            self.access_type,
            Some(self.key),
            Some(self.key_len.to_string()),
        )
    }
}

/// How `EXPLAIN` shows the first table of a join that is read in the order of the result: the
/// columns from `type` to `Extra`.
pub(super) fn describe_first_table(
    bt: &BoundTable,
    needed: &FastSet<usize>,
    plan: &OrderedPlan,
    wanted: usize,
    filtered: bool,
) -> (&'static str, Value, Value, Value, Value, Vec<&'static str>) {
    let described = Described::of(bt, needed, plan, filtered);
    let [key, key_len, refs] = described.key_columns();
    let rows = Value::BigInt(wanted as i64);
    let extras = described.extras(plan);
    (described.access_type, key, key_len, refs, rows, extras)
}

/// The same for `EXPLAIN FORMAT=TREE`.
pub(super) fn first_table_node(
    bt: &BoundTable,
    needed: &FastSet<usize>,
    plan: &OrderedPlan,
    wanted: usize,
) -> PlanNode {
    let described = Described::of(bt, needed, plan, false);
    let extras = described.extras(plan);
    described
        .node(&bt.alias, plan, wanted as f64, false)
        .with_extra(extras.into_iter().map(str::to_owned).collect())
}

/// How many entries the read is expected to visit.
fn expected_rows(
    store: &mut QueryStore<'_>,
    q: &Select<'_>,
    plan: &OrderedPlan,
) -> Result<u64, SqlError> {
    if plan.by_planner
        && let Some(rows) = q.plan.base.est_rows
    {
        return Ok(rows.round().max(0.0) as u64);
    }
    let table = bound_table_row_count(store, q.table())?;
    let limit = q.stmt.limit.map(|l| l.resolve(q.params)).transpose()?;
    Ok(limit.map_or(table, |l| {
        table.min((l.offset.saturating_add(l.count)) as u64)
    }))
}

/// The `EXPLAIN` row of a `SELECT` answered from an index, if this one is.
pub(super) fn explain_row(
    store: &mut QueryStore<'_>,
    q: &Select<'_>,
    id: i64,
    select_type: &str,
    possible_keys: &Value,
) -> Result<Option<Vec<Value>>, SqlError> {
    let Some(read) = shown_read(store, q)? else {
        return Ok(None);
    };
    let text = |s: &str| Value::Text(s.to_owned());
    let (plan, skip_scan) = match &read {
        Read::OptimizedAway => {
            let mut row = vec![Value::BigInt(id), text(select_type)];
            row.resize(9, Value::Null);
            row.push(text("Select tables optimized away"));
            return Ok(Some(row));
        }
        Read::InOrder(plan) => (plan, false),
        Read::SkipScan(plan) => (plan, true),
    };
    let filtered = q.stmt.where_clause.is_some();
    let mut described = Described::of(q.table(), &q.plan.needed[0], plan, filtered);
    let mut extras = described.extras(plan);
    if skip_scan {
        described.access_type = "range";
        described.refs = 0;
        if described.covering {
            extras.pop();
            extras.push("Using index for group-by");
        }
    }
    let [key, key_len, refs] = described.key_columns();
    Ok(Some(vec![
        Value::BigInt(id),
        text(select_type),
        text(&q.table().alias),
        text(described.access_type),
        possible_keys.clone(),
        key,
        key_len,
        refs,
        Value::BigInt(expected_rows(store, q, plan)? as i64),
        if extras.is_empty() {
            Value::Null
        } else {
            text(&extras.join("; "))
        },
    ]))
}

/// The `EXPLAIN FORMAT=TREE` of a `SELECT` answered from an index, if this one is. With
/// `telemetry`, as the statement actually ran.
pub(super) fn explain_tree(
    store: &mut QueryStore<'_>,
    q: &Select<'_>,
    telemetry: Option<&QueryExecTelemetry>,
) -> Result<Option<PlanNode>, SqlError> {
    if telemetry.is_some_and(|t| !t.used_index_order) {
        return Ok(None);
    }
    let Some(read) = shown_read(store, q)? else {
        return Ok(None);
    };
    let alias = &q.table().alias;
    let actual = telemetry.map(|t| t.base_scan.to_actual_stats());
    let mut node = match &read {
        Read::OptimizedAway => PlanNode::new("Rows fetched before execution", 0.0, 1.0)
            .with_extra(vec!["Select tables optimized away".to_owned()])
            .with_actual_opt(telemetry.map(|t| {
                OpTiming {
                    rows: 1,
                    ..t.base_scan
                }
                .to_actual_stats()
            })),
        Read::InOrder(plan) | Read::SkipScan(plan) => {
            let skip_scan = matches!(read, Read::SkipScan(_));
            let where_clause = q.stmt.where_clause.as_ref();
            let mut described =
                Described::of(q.table(), &q.plan.needed[0], plan, where_clause.is_some());
            let filtered = described.filtered;
            let rows = expected_rows(store, q, plan)? as f64;
            if skip_scan {
                described.access_type = "range";
            }
            let mut node = described
                .node(alias, plan, rows, skip_scan)
                .with_actual_opt(actual);
            if filtered && let Some(w) = where_clause {
                let condition = format_expr_brief(w, Some(&q.plan.scope));
                node = PlanNode::new(format!("Filter: ({condition})"), node.cost, rows)
                    .with_attached_condition(condition)
                    .with_actual_opt(
                        telemetry
                            .and_then(|t| t.base_filter.as_ref().map(OpTiming::to_actual_stats)),
                    )
                    .with_child(node);
            }
            node
        }
    };
    if q.plan.has_group_or_agg {
        node = PlanNode::new("Aggregate", node.cost, 1.0)
            .with_actual_opt(
                telemetry.and_then(|t| t.group_agg.as_ref().map(OpTiming::to_actual_stats)),
            )
            .with_child(node);
    }
    if let Some(limit) = q.stmt.limit.map(|l| l.resolve(q.params)).transpose()? {
        let op = if limit.offset > 0 {
            format!("Limit/Offset: {}/{} row(s)", limit.count, limit.offset)
        } else {
            format!("Limit: {} row(s)", limit.count)
        };
        node = PlanNode::new(op, node.cost, node.est_rows.min(limit.count as f64))
            .with_actual_opt(
                telemetry.and_then(|t| t.limit.as_ref().map(OpTiming::to_actual_stats)),
            )
            .with_child(node);
    }
    Ok(Some(node))
}
