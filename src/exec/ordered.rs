//! `ORDER BY`, `OFFSET`, `MIN`, `MAX` and `DISTINCT` answered from an index, reading only the
//! entries the result needs.

use std::collections::VecDeque;

use super::*;
use crate::storage::btree::ScanBounds;
use crate::storage::ordered::{IndexBatch, IndexRead, read_index_in_memory};

/// A key bound and whether the key itself belongs to the range.
type Bound = Option<(Vec<u8>, bool)>;

/// What to read, in primary key order (`index: None`) or in the order of a secondary index.
struct CursorSpec {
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
struct IndexCursor {
    spec: CursorSpec,
    /// Every entry of the range has been read from the store.
    done: bool,
    merge: Option<Box<Merge>>,
}

struct Merge {
    schema: TableSchema,
    /// Canonical keys of the rows whose committed version the statement must not see.
    hidden: HashSet<Vec<u8>>,
    /// The rows it sees instead, with their index keys, in scan order.
    added: VecDeque<(Vec<u8>, Vec<Value>)>,
    /// Committed rows read ahead.
    committed: VecDeque<(Vec<u8>, Vec<Value>)>,
}

impl QueryStore<'_> {
    fn read_index(&mut self, table: &str, read: &IndexRead<'_>) -> Result<IndexBatch, SqlError> {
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
    fn open(store: &mut QueryStore<'_>, mut spec: CursorSpec) -> Result<Option<Self>, SqlError> {
        let changes = store.snapshot_change_flags(&spec.table)?;
        let Some((table_id, has_local, has_history, snap)) =
            changes.filter(|&(_, local, history, _)| local || history)
        else {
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

        // The canonical key of a committed row is computed from the row.
        if let Some(mask) = spec.needed_mask.as_mut() {
            for &col in schema.pk_cols() {
                *mask |= 1 << col;
            }
        }
        if layout_mode == TableLayoutMode::RowId && schema.has_pk() && spec.index.is_some() {
            spec.covering = false;
        }

        let local = snap.write_buf.filter(|_| has_local);
        let mut hidden = HashSet::new();
        let mut rows: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
        if has_history {
            for (ck, row) in snap.mvcc.historical_table_delta(table_id, snap.snap_seq) {
                if local.is_some_and(|wb| wb.get_mutation(table_id, &ck).is_some()) {
                    continue;
                }
                hidden.insert(ck.clone());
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
                    let cols = &schema.indexes[i].columns;
                    build_secondary_index_key(layout_mode, &schema, cols, &row, row_id)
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
        added.sort_by(|a, b| a.0.cmp(&b.0));
        if spec.reverse {
            added.reverse();
        }

        Ok(Some(Self {
            spec,
            done: false,
            merge: Some(Box::new(Merge {
                schema,
                hidden,
                added: added.into(),
                committed: VecDeque::new(),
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
                covering: spec.covering,
                needed_mask: spec.needed_mask,
                distinct_cols: spec.distinct_cols,
                keep_keys,
            },
        )?;
        // A read of distinct values is not resumed: the next one would repeat the last value.
        self.done = spec.distinct_cols.is_some()
            || limit.is_none_or(|limit| (batch.rows.len() as u64) < limit);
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

    /// The next rows in index order: at most `want` of them, or all of them for `None`. Fewer
    /// than `want` means the range is used up.
    fn next_rows(
        &mut self,
        store: &mut QueryStore<'_>,
        want: Option<u64>,
    ) -> Result<Vec<Vec<Value>>, SqlError> {
        if self.merge.is_none() {
            if self.done {
                return Ok(Vec::new());
            }
            let skip = std::mem::take(&mut self.spec.skip);
            return Ok(self.read(store, want, skip, false)?.rows);
        }

        let want = want.unwrap_or(u64::MAX);
        let mut out = Vec::new();
        while (out.len() as u64) < want {
            if !self.done && self.merge.as_ref().is_some_and(|m| m.committed.is_empty()) {
                let batch = self.read(store, Some(want.clamp(64, 1024)), 0, true)?;
                let merge = self.merge.as_mut().expect("merged read");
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
                (None, None) => break,
            };
            let queue = if from_added {
                &mut merge.added
            } else {
                &mut merge.committed
            };
            let (_, row) = queue.pop_front().expect("a front row");
            if self.spec.skip > 0 {
                self.spec.skip -= 1;
            } else {
                out.push(row);
            }
        }
        Ok(out)
    }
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

impl Select<'_> {
    fn table(&self) -> &BoundTable {
        &self.plan.scope.tables[0]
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
        | ExprKind::BitLit(..)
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
            integer
                || matches!(expr.kind, ExprKind::DecLit(_))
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

/// What the `WHERE` clause says about single columns.
struct Conditions {
    columns: BTreeMap<usize, ColConstraint>,
    /// The columns of the conditions, when `columns` expresses the whole clause exactly.
    exact: Option<BTreeSet<usize>>,
}

impl Conditions {
    fn of(q: &Select<'_>) -> Result<Self, SqlError> {
        let schema = &q.table().schema;
        let mut predicates: BTreeMap<usize, Vec<ColPred>> = BTreeMap::new();
        let mut exact = Some(BTreeSet::new());
        let mut terms = Vec::new();
        if let Some(w) = &q.stmt.where_clause {
            flatten_and_terms(w, &mut terms);
        }
        for term in terms {
            if !compares_with_constant(term) {
                exact = None;
                continue;
            }
            let found = extract_table_predicates(term, &q.plan.scope, 0, q.ctx, q.params)?;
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
                        .all(|c| constant_of_type(c, schema.columns[col].col_type, q.params))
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

/// The keys of `bt` that hold rows in a useful order.
fn keys_of(bt: &BoundTable) -> Vec<Key> {
    let pk_cols = bt.schema.pk_cols();
    let mut keys = Vec::with_capacity(bt.schema.indexes.len() + 1);
    if !pk_cols.is_empty() {
        keys.push(Key {
            index: None,
            cols: pk_cols.to_vec(),
            own: pk_cols.len(),
        });
    }
    for (i, idx) in bt.schema.indexes.iter().enumerate() {
        let mut cols = idx.columns.clone();
        if bt.layout_mode == TableLayoutMode::Clustered
            && let Some(pk) = bt.schema.pk_index
            && !cols.contains(&pk)
        {
            cols.push(pk);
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
    (!pk_cols.is_empty() && pk_cols.iter().all(|c| cols.contains(c)))
        || schema.indexes.iter().any(|idx| {
            idx.unique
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
}

/// The index, if any, that returns rows in the `order` of `(column, descending)` pairs and keeps
/// whatever the planner uses to narrow the read.
fn choose_key(
    q: &Select<'_>,
    conditions: &Conditions,
    order: &[(usize, bool)],
) -> Option<OrderedPlan> {
    let bt = q.table();
    let schema = &bt.schema;
    let (planner_key, used) = planner_use(&q.plan.base.method)?;
    let used: &[usize] = match planner_key {
        Some(Some(i)) => schema.indexes.get(i)?.columns.get(..used)?,
        Some(None) => schema.pk_cols().get(..used)?,
        None => &[],
    };
    let fixed_cols = conditions.fixed();
    let needed = &q.plan.needed[0];
    let mut best: Option<OrderedPlan> = None;
    for key in keys_of(bt) {
        let Some(reverse) = key_order(schema, &key, &fixed_cols, order) else {
            continue;
        };
        let fixed = key.cols[..key.own]
            .iter()
            .take_while(|c| fixed_cols.contains(c))
            .count();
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
        };
        let rank = |p: &OrderedPlan| (p.fixed, p.range, p.by_planner, !p.lookups);
        if best.as_ref().is_none_or(|b| rank(&candidate) > rank(b)) {
            best = Some(candidate);
        }
    }
    best
}

/// How to answer the `ORDER BY` of `q` from an index instead of sorting.
pub(super) fn plan_order(q: &Select<'_>) -> Result<Option<OrderedPlan>, SqlError> {
    if q.stmt.order_by.is_empty()
        || q.stmt.distinct
        || q.plan.has_group_or_agg
        || !q.may_stop_early()
    {
        return Ok(None);
    }
    let mut order = Vec::with_capacity(q.stmt.order_by.len());
    for item in &q.stmt.order_by {
        let Some(col) = resolve_order_by_base_col(item, &q.plan.scope, q.aliases) else {
            return Ok(None);
        };
        order.push((col, item.direction == SortDirection::Desc));
    }
    let conditions = Conditions::of(q)?;
    Ok(choose_key(q, &conditions, &order)
        // Without a LIMIT every row in the range is read: looking each one up is only worth it
        // when the planner would do the same.
        .filter(|p| q.stmt.limit.is_some() || !p.lookups || p.by_planner))
}

/// Runs a `SELECT ... ORDER BY` from an index, reading no more than the result needs. `None`:
/// the statement has to be answered the usual way.
pub(super) fn try_select(
    store: &mut QueryStore<'_>,
    q: &Select<'_>,
    telemetry: Option<&mut QueryExecTelemetry>,
    started: Option<Instant>,
) -> Result<Option<Vec<Vec<Value>>>, SqlError> {
    let Some(ordered) = plan_order(q)? else {
        return Ok(None);
    };
    let bt = q.table();
    let limit = q.stmt.limit.map(|l| l.resolve(q.params)).transpose()?;
    let offset = limit.map_or(0, |l| l.offset as u64);
    let count = limit.map(|l| l.count as u64);
    if count == Some(0) {
        return Ok(Some(Vec::new()));
    }
    // Looking up a large part of the table row by row is slower than reading all of it.
    let unnarrowed_lookups = ordered.lookups && !ordered.by_planner;
    if unnarrowed_lookups && let Some(count) = count {
        let fetched = count.saturating_add(if ordered.exact { 0 } else { offset });
        if fetched > LOOKUP_FLOOR && fetched > store.primary_entries(&bt.table_name)? / 4 {
            return Ok(None);
        }
    }

    // The store can skip rows unseen only when every entry of the range is a result row.
    let (skipped_by_store, mut to_skip) = if ordered.exact {
        (offset, 0)
    } else {
        (0, offset)
    };
    let Some(mut cursor) = IndexCursor::open(
        store,
        CursorSpec {
            table: bt.table_name.clone(),
            index: ordered.index,
            lower: ordered.lower,
            upper: ordered.upper,
            reverse: ordered.reverse,
            covering: ordered.covering,
            needed_mask: needed_cols_to_mask(&q.plan.needed[0], bt.schema.columns.len()),
            distinct_cols: None,
            skip: skipped_by_store,
        },
    )?
    else {
        return Ok(None);
    };
    let mut out = Vec::new();
    let mut examined = 0u64;
    let mut budget = None;
    let mut chunk = count.map_or(MAX_CHUNK, |c| c.saturating_add(to_skip).clamp(1, MAX_CHUNK));
    'read: loop {
        q.ctx.check_cancelled()?;
        let rows = cursor.next_rows(store, Some(chunk))?;
        let last = (rows.len() as u64) < chunk;
        for row in rows {
            examined += 1;
            let src = EvalSource::Row(&row);
            if let Some(w) = &q.stmt.where_clause
                && !eval_bool_with_upsert(
                    w,
                    Some(&q.plan.scope),
                    src,
                    None,
                    q.ctx,
                    q.params,
                    "where clause",
                    None,
                    None,
                )?
                .is_true()
            {
                // The store skipped by key alone, so the offset would be wrong.
                if ordered.exact {
                    return Ok(None);
                }
                continue;
            }
            if to_skip > 0 {
                to_skip -= 1;
                continue;
            }
            out.push(eval_expanded_row(
                q.expanded,
                &q.plan.scope,
                src,
                q.ctx,
                q.params,
                None,
            )?);
            if count == Some(out.len() as u64) {
                break 'read;
            }
        }
        if last {
            break;
        }
        // A condition that few rows meet: reading the table once is cheaper than looking up
        // most of it through the index.
        if unnarrowed_lookups && !ordered.exact && examined > LOOKUP_FLOOR {
            let budget = match budget {
                Some(budget) => budget,
                None => {
                    *budget.insert((store.primary_entries(&bt.table_name)? / 8).max(LOOKUP_FLOOR))
                }
            };
            if examined > budget {
                return Ok(None);
            }
        }
        chunk = chunk.saturating_mul(2).min(MAX_CHUNK);
    }
    if let Some(telemetry) = telemetry {
        let elapsed = started.map_or(Duration::ZERO, |s| s.elapsed());
        telemetry.base_scan = OpTiming::from_elapsed(elapsed, examined, 1);
        telemetry.total_output_rows = out.len() as u64;
        telemetry.total_ms = duration_ms(elapsed);
    }
    Ok(Some(out))
}
