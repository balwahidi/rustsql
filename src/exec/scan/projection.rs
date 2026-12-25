//! `HAVING`, the select list, `DISTINCT`, `ORDER BY` and `LIMIT` of a query without groups, for
//! rows that come one at a time. Nothing but the result is kept of them, unless there are window
//! functions, which need all rows first.

use super::batches::NO_SPAN;
use super::windows::{WindowPlan, WindowRows};
use super::*;
use crate::ast::ResolvedLimit;
use crate::exec::sort::{KeySorter, SortTerm, sort_rows, take_rows};
use crate::exec::text_rows::{append_row, append_value};
use crate::exec::unique_rows::{UniqueRows, column_collations};
use crate::row_stream::RowStream;
use std::cell::RefMut;

/// What a query makes of its rows.
#[derive(Clone, Copy)]
pub(in crate::exec) struct Output<'e> {
    pub(in crate::exec) stmt: &'e SelectStmt<'e>,
    pub(in crate::exec) has_window: bool,
    pub(in crate::exec) items: &'e [ExpandedSelectItem<'e>],
    pub(in crate::exec) columns: &'e [ColumnMeta],
    pub(in crate::exec) aliases: &'e AliasMap<'e>,
    /// The `ORDER BY` items, or nothing if the rows come in the order wanted.
    pub(in crate::exec) order: &'e [SortTerm],
    pub(in crate::exec) limit: Option<ResolvedLimit>,
    /// Nothing can fail in a row that `LIMIT` leaves out, so it need not be computed.
    pub(in crate::exec) skips_rows: bool,
    /// Bytes that the different rows of a `DISTINCT` may take here, with their keys.
    pub(in crate::exec) max_distinct_bytes: Option<usize>,
    /// Where to leave the rows as text.
    pub(in crate::exec) text: Option<&'e TextRows>,
    /// Conditions on the finished rows, in the scope of a table of them. A row for which one is
    /// not true may be left out.
    pub(in crate::exec) wanted: Option<(&'e QueryScope, &'e [&'e Expr<'e>])>,
}

/// The compiled conditions of [`Output::wanted`].
struct Wanted<'e> {
    env: Env<'e>,
    filter: RowFilter<'e>,
    /// Those that need nothing but results of window functions, if the other items can be left out.
    early: Option<EarlyFilter<'e>>,
}

struct EarlyFilter<'e> {
    filter: RowFilter<'e>,
    /// Positions in the select list and in the row with the results.
    columns: Vec<(usize, usize)>,
}

impl<'e> Wanted<'e> {
    /// `first_result` is where a row begins to have results of window functions.
    fn new(
        compiler: &Compiler<'e>,
        output: &Output<'e>,
        items: &[Item<'e>],
        first_result: Option<usize>,
    ) -> Option<Self> {
        let (scope, terms) = output.wanted?;
        let env = Env {
            scope,
            outer: None,
            ..compiler.env
        };
        let early = first_result.and_then(|first| {
            // Computing any other item could fail or give a warning.
            let columns: Vec<usize> = items
                .iter()
                .map(|item| match item {
                    Item::Column(column) => Some(*column),
                    _ => None,
                })
                .collect::<Option<_>>()?;
            let mut used = BTreeSet::new();
            let terms: Vec<&Expr<'_>> = terms
                .iter()
                .copied()
                .filter(|&term| {
                    let compiler = Compiler::new(env);
                    let is_early = compiler.pred(term).is_some()
                        && !compiler.interprets.get()
                        && compiler
                            .columns
                            .borrow()
                            .iter()
                            .all(|&c| columns[c] >= first);
                    if is_early {
                        used.append(&mut compiler.columns.borrow_mut());
                    }
                    is_early
                })
                .collect();
            if terms.is_empty() {
                return None;
            }
            Some(EarlyFilter {
                filter: Compiler::new(env).filter(None, &terms)?,
                columns: used.into_iter().map(|item| (item, columns[item])).collect(),
            })
        });
        Some(Self {
            env,
            filter: Compiler::new(env).filter(None, terms)?,
            early,
        })
    }
}

/// An item of the select list.
enum Item<'e> {
    Column(usize),
    /// The first of these that is not `NULL`: a column of a `USING` join, or `COALESCE`.
    Coalesced(Cow<'e, [usize]>),
    Expr(Node<'e>, Span),
}

/// An `ORDER BY` item.
enum Key<'e> {
    /// A position in the select list.
    Item(usize),
    Expr(Node<'e>, Span),
}

/// The compiled form of an [`Output`].
pub(in crate::exec) struct Projection<'e> {
    output: Output<'e>,
    items: Vec<Item<'e>>,
    keys: Vec<Key<'e>>,
    /// The keys do not need the items of the select list that have to be calculated.
    keys_first: bool,
    windows: Option<WindowPlan<'e>>,
    wanted: Option<Wanted<'e>>,
}

impl Item<'_> {
    fn eval<'r>(
        &'r self,
        row: &'r RowRef<'_>,
        env: &'r Env<'_>,
    ) -> Result<EvalValue<'r>, SqlError> {
        match self {
            Self::Column(column) => row.column(*column),
            Self::Coalesced(columns) => row.column(coalesced(columns, row)?),
            Self::Expr(node, span) => node.eval(row, env)?.into_result(*span),
        }
    }

    /// The value that [`Self::eval`] gave, as it is kept.
    fn store(&self, value: &EvalValue<'_>, row: &RowRef<'_>) -> Result<Value, SqlError> {
        match self {
            Self::Column(column) => row.column_value(*column, NO_SPAN),
            Self::Coalesced(columns) => row.column_value(coalesced(columns, row)?, NO_SPAN),
            Self::Expr(_, span) => value.to_sql_value(*span),
        }
    }
}

fn coalesced(columns: &[usize], row: &RowRef<'_>) -> Result<usize, SqlError> {
    for &column in columns {
        if !matches!(row.column(column)?, EvalValue::Null) {
            return Ok(column);
        }
    }
    Ok(columns[0])
}

impl<'e> Projection<'e> {
    /// Returns `None` if some part of the query needs more than the row at hand, and a result of
    /// window functions that can be computed here.
    pub(in crate::exec) fn new(compiler: &Compiler<'e>, output: Output<'e>) -> Option<Self> {
        if !output.has_window {
            let plan = Self::of_rows(compiler, output)?;
            return Some(Self {
                wanted: Wanted::new(compiler, &output, &plan.items, None),
                ..plan
            });
        }
        if output.stmt.having.is_some() {
            return None;
        }
        let mut windows = WindowPlan::new(compiler, &output)?;
        let after = Compiler::after_windows(compiler.env, windows.results());
        let plan = Self::of_rows(&after, output)?;
        let columns = if after.interprets.get() {
            (0..compiler.env.scope.total_cols).collect()
        } else {
            after.columns.into_inner().into_iter().collect::<Vec<_>>()
        };
        columns.iter().for_each(|&c| drop(compiler.column(c)));
        windows.keep_columns(columns);
        let first_result = Some(windows.first_result());
        Some(Self {
            wanted: Wanted::new(compiler, &output, &plan.items, first_result),
            windows: Some(windows),
            ..plan
        })
    }

    fn of_rows(compiler: &Compiler<'e>, output: Output<'e>) -> Option<Self> {
        let Output { stmt, order, .. } = output;
        if let Some(having) = &stmt.having
            && !(is_per_row(having) && compiler.has_columns_of(having))
        {
            return None;
        }
        let scope = compiler.env.scope;
        let read = |columns: &[usize]| columns.iter().for_each(|&c| drop(compiler.column(c)));
        let items = output.items.iter().map(|item| match item.kind {
            ExpandedSelectKind::ColumnGlobal(column) => {
                read(&[column]);
                Some(Item::Column(column))
            }
            ExpandedSelectKind::Coalesced(idx) => {
                let columns = scope.coalesced_cols[idx].phys_globals.as_slice();
                read(columns);
                (!columns.is_empty()).then_some(Item::Coalesced(Cow::Borrowed(columns)))
            }
            ExpandedSelectKind::Expr(expr) => match compiler.node(expr)? {
                Node::Column(column) => Some(Item::Column(column)),
                node => Some(match coalesced_columns(compiler, expr) {
                    Some(columns) => Item::Coalesced(Cow::Owned(columns)),
                    None => Item::Expr(node, expr.span),
                }),
            },
        });
        let items: Vec<Item<'e>> = items.collect::<Option<_>>()?;
        let keys = stmt.order_by.iter().take(order.len()).map(|by| {
            if let ExprKind::SelectRef(item) = by.expr.kind {
                return Some(Key::Item(item));
            }
            let node = compiler.node(&by.expr)?;
            let same = items.iter().position(
                |item| matches!((item, &node), (Item::Column(a), Node::Column(b)) if a == b),
            );
            Some(same.map_or(Key::Expr(node, by.expr.span), Key::Item))
        });
        let keys: Vec<Key<'e>> = keys.collect::<Option<_>>()?;
        // Equal rows are one row, which has to have one place in the order.
        if stmt.distinct && !keys.iter().all(|key| matches!(key, Key::Item(_))) {
            return None;
        }
        let keys_first = !keys
            .iter()
            .any(|key| matches!(key, Key::Item(i) if matches!(items[*i], Item::Expr(..))));
        Some(Self {
            output,
            items,
            keys,
            keys_first,
            windows: None,
            wanted: None,
        })
    }

    /// Rows that are wanted from the beginning of the result.
    fn keep(&self) -> Option<usize> {
        let limit = self.output.limit?;
        Some(limit.offset.saturating_add(limit.count))
    }
}

/// The columns of a `COALESCE` whose result is one of them as it is.
fn coalesced_columns(compiler: &Compiler<'_>, expr: &Expr<'_>) -> Option<Vec<usize>> {
    let ExprKind::FuncCall { name, args } = &expr.kind else {
        return None;
    };
    if !name.eq_ignore_ascii_case("COALESCE") {
        return None;
    }
    let mut columns = Vec::with_capacity(args.len());
    let mut types = Vec::with_capacity(args.len());
    for arg in args {
        let node = compiler.node(arg)?;
        let column_type = compiler.column_type(&node)?;
        // These become plain strings.
        if matches!(column_type, ColumnType::Enum | ColumnType::Set) {
            return None;
        }
        let Node::Column(column) = node else {
            return None;
        };
        columns.push(column);
        types.push(column_type);
    }
    // The result of `BIT` columns is a number.
    if types.iter().any(|t| matches!(t, ColumnType::Bit(_))) {
        return None;
    }
    // Values of different types are converted to the type they have in common, unless the client
    // sees no difference.
    let is_binary = |t: &ColumnType| {
        matches!(
            t,
            ColumnType::Binary(_) | ColumnType::VarBinary(_) | ColumnType::Blob
        )
    };
    (types.iter().all(|t| *t == types[0])
        || types.iter().all(|t| t.is_text_like())
        || types.iter().all(is_binary)
        || types.iter().all(|t| t.is_integer()))
    .then_some(columns)
}

/// Whether nothing in `expr` needs more than the row at hand.
fn is_per_row(expr: &Expr<'_>) -> bool {
    !expr_any(expr, &|kind| {
        matches!(
            kind,
            ExprKind::Aggregate { .. }
                | ExprKind::GroupConcat { .. }
                | ExprKind::ScalarSubquery(_)
                | ExprKind::Exists { .. }
                | ExprKind::InSubquery { .. }
                | ExprKind::QuantifiedSubquery { .. }
                | ExprKind::AssignUserVar { .. }
                | ExprKind::Window { .. }
                // Needs the index, not only the row.
                | ExprKind::MatchAgainst { .. }
        )
    })
}

/// What became of a row.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::exec) enum Added {
    More,
    /// The result is complete.
    Enough,
    /// The general path has to do this query.
    Unsupported,
}

/// Rows of the result, as values or as text.
enum Rows {
    Values(Vec<Vec<Value>>),
    Text(WireTextRowBatch),
}

/// The rows of a `DISTINCT` that have come already.
struct SeenRows {
    collations: Vec<Collation>,
    kinds: Vec<Option<KeyKind>>,
    rows: KeyTable,
    /// The key of the row at hand.
    key: Vec<u8>,
    memory: Charge,
}

impl SeenRows {
    fn new(columns: &[ColumnMeta], ctx: EvalCtx<'_>) -> Self {
        Self {
            collations: column_collations(columns),
            kinds: vec![None; columns.len()],
            rows: KeyTable::default(),
            key: Vec::new(),
            memory: memory_charge(ctx),
        }
    }

    /// Whether the row is new, or `None` if it has a value that has no key.
    fn insert(&mut self, row: &[EvalValue<'_>]) -> Result<Option<bool>, SqlError> {
        self.key.clear();
        let mut columns = row.iter().zip(&self.collations).zip(&mut self.kinds);
        if !columns.all(|((v, &collation), kind)| append_key(v, collation, kind, &mut self.key)) {
            return Ok(None);
        }
        let Some((_, is_new)) = self.rows.insert(&self.key) else {
            return Ok(None);
        };
        if is_new {
            self.memory.grow_to(self.rows.bytes())?;
        }
        Ok(Some(is_new))
    }
}

/// The result of a query while its rows come in.
pub(in crate::exec) struct ProjectedRows<'p, 'e> {
    plan: &'p Projection<'e>,
    /// The rows so far, if they have to be complete for the window functions.
    windows: Option<WindowRows<'p, 'e>>,
    rows: Rows,
    /// For a `DISTINCT` of values that have keys.
    seen: Option<SeenRows>,
    /// The rows of any other `DISTINCT`, in place of `rows`.
    unique: Option<UniqueRows>,
    /// `ORDER BY`, unless `unique` is in use.
    sorter: Option<KeySorter<'p>>,
    /// Where rows go at once instead of to `rows`.
    client: Option<RefMut<'e, RowStream>>,
    /// Rows that passed `HAVING`.
    arrived: usize,
    /// Bytes that the values take.
    bytes: usize,
    charge: Charge,
}

/// The result of a query.
pub(in crate::exec) struct Projected {
    /// Empty if the rows were left as text.
    pub(in crate::exec) rows: Vec<Vec<Value>>,
    pub(in crate::exec) sorted: bool,
    pub(in crate::exec) used_top_k: bool,
}

impl<'p, 'e> ProjectedRows<'p, 'e> {
    pub(in crate::exec) fn new(plan: &'p Projection<'e>, ctx: EvalCtx<'p>) -> Self {
        let Output { stmt, columns, .. } = plan.output;
        let has_json = columns.iter().any(|c| c.col_type == ColumnType::Json);
        let seen = (stmt.distinct && !has_json).then(|| SeenRows::new(columns, ctx));
        let unique =
            (stmt.distinct && has_json).then(|| UniqueRows::new(column_collations(columns), ctx));
        Self {
            plan,
            windows: plan.windows.as_ref().map(|w| WindowRows::new(w, ctx)),
            rows: match plan.output.text {
                Some(_) => Rows::Text(WireTextRowBatch {
                    arena: Vec::new(),
                    rows: Vec::new(),
                }),
                None => Rows::Values(Vec::new()),
            },
            sorter: (!plan.keys.is_empty() && unique.is_none())
                .then(|| KeySorter::new(plan.output.order, plan.keep(), ctx)),
            seen,
            unique,
            client: None,
            arrived: 0,
            bytes: 0,
            charge: memory_charge(ctx),
        }
    }

    /// Sends rows to the client as they come, if that is possible. Only for a caller that will not
    /// give up once it has added a row.
    pub(super) fn send_at_once(&mut self) {
        let is_final = self.windows.is_none()
            && self.seen.is_none()
            && self.unique.is_none()
            && self.sorter.is_none();
        if is_final {
            self.client = self.plan.output.text.and_then(TextRows::stream);
        }
    }

    /// Writes the select list of `row` to the client.
    fn send(&mut self, row: &RowRef<'_>, env: &Env<'_>) -> Result<(), SqlError> {
        let Some(client) = &mut self.client else {
            return Ok(());
        };
        let columns = self.plan.output.columns;
        client.row(columns, |out| {
            for (item, meta) in self.plan.items.iter().zip(columns) {
                append_value(out, Some(meta), &item.eval(row, env)?);
            }
            Ok(())
        })?;
        if client.is_broken() {
            return Err(SqlError::query_interrupted());
        }
        self.charge.grow_to(client.pending())
    }

    pub(in crate::exec) fn add(
        &mut self,
        row: &RowRef<'_>,
        env: &Env<'_>,
    ) -> Result<Added, SqlError> {
        let plan = self.plan;
        if plan.output.limit.is_some_and(|limit| limit.count == 0) {
            return Ok(Added::Enough);
        }
        if let Some(windows) = &mut self.windows {
            let supported = windows.add(row, env)?;
            return Ok(if supported {
                Added::More
            } else {
                Added::Unsupported
            });
        }
        if let Some(having) = &plan.output.stmt.having {
            let passes = eval_bool_with_upsert(
                having,
                Some(env.scope),
                EvalSource::Row(row.decoded()?),
                Some(plan.output.aliases),
                env.ctx,
                env.params,
                "having clause",
                None,
                None,
            )?;
            if !passes.is_true() {
                return Ok(Added::More);
            }
        }
        self.arrived += 1;
        if self.seen.is_some() {
            return self.add_unseen(row, env);
        }
        if self.unique.is_some() {
            return self.add_distinct(row, env);
        }
        if self.sorter.is_some() {
            return self.add_sorted(row, env, None);
        }
        let offset = plan.output.limit.map_or(0, |limit| limit.offset);
        if self.arrived > offset {
            if self.client.is_some() {
                self.send(row, env)?;
            } else {
                self.compute(row, env)?;
            }
        }
        Ok(match plan.keep() {
            Some(keep) if self.arrived >= keep => Added::Enough,
            _ => Added::More,
        })
    }

    /// Adds the select list of `row` to the result.
    fn compute(&mut self, row: &RowRef<'_>, env: &Env<'_>) -> Result<(), SqlError> {
        let items = &self.plan.items;
        match &mut self.rows {
            Rows::Values(rows) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(match item {
                        Item::Expr(node, span) => node.eval(row, env)?.to_sql_value(*span)?,
                        column => column.store(&EvalValue::Null, row)?,
                    });
                }
                if let Some(wanted) = &self.plan.wanted
                    && !wanted.filter.matches(&RowRef::values(&out), &wanted.env)?
                {
                    return Ok(());
                }
                rows.push(out);
            }
            Rows::Text(batch) => {
                let start = batch.arena.len();
                for (item, meta) in items.iter().zip(self.plan.output.columns) {
                    if let Item::Column(column) = item {
                        row.append_text(*column, meta, &mut batch.arena)?;
                    } else {
                        append_value(&mut batch.arena, Some(meta), &item.eval(row, env)?);
                    }
                }
                batch.rows.push((start, batch.arena.len() - start));
            }
        }
        self.charge_last()
    }

    /// Adds a row whose select list has been computed.
    fn push(&mut self, values: &[EvalValue<'_>], row: &RowRef<'_>) -> Result<(), SqlError> {
        let items = self.plan.items.iter().zip(values);
        match &mut self.rows {
            Rows::Values(rows) => {
                rows.push(
                    items
                        .map(|(item, v)| item.store(v, row))
                        .collect::<Result<_, _>>()?,
                );
            }
            Rows::Text(batch) => {
                let start = batch.arena.len();
                for (value, meta) in values.iter().zip(self.plan.output.columns) {
                    append_value(&mut batch.arena, Some(meta), value);
                }
                batch.rows.push((start, batch.arena.len() - start));
            }
        }
        self.charge_last()
    }

    /// Counts the memory of the row that was added last.
    fn charge_last(&mut self) -> Result<(), SqlError> {
        match &self.rows {
            Rows::Values(rows) => {
                let bytes = rows.last().map_or(0, |row| estimate_row_bytes(row));
                self.bytes += bytes;
                self.charge.add(bytes)
            }
            Rows::Text(batch) => self.charge.grow_to(text_bytes(batch)),
        }
    }

    /// Adds a row unless one that is equal has come before.
    fn add_unseen(&mut self, row: &RowRef<'_>, env: &Env<'_>) -> Result<Added, SqlError> {
        let (plan, Some(seen)) = (self.plan, &mut self.seen) else {
            return Ok(Added::Unsupported);
        };
        let items = plan.items.as_slice();
        let mut few = [const { EvalValue::Null }; 4];
        let many: Vec<EvalValue<'_>>;
        let values: &[EvalValue<'_>] = if let Some(few) = few.get_mut(..items.len()) {
            for (value, item) in few.iter_mut().zip(items) {
                *value = with_all_digits(item.eval(row, env)?);
            }
            few
        } else {
            let values = items.iter().map(|item| item.eval(row, env));
            many = values
                .map(|value| value.map(with_all_digits))
                .collect::<Result<_, _>>()?;
            &many
        };
        match seen.insert(values)? {
            Some(true) => {}
            Some(false) => return Ok(Added::More),
            None => return Ok(Added::Unsupported),
        }
        let (count, key_bytes) = (seen.rows.len(), seen.rows.bytes());
        if self.sorter.is_some() {
            if self.add_sorted(row, env, Some(values))? == Added::Unsupported {
                return Ok(Added::Unsupported);
            }
        } else if count > plan.output.limit.map_or(0, |limit| limit.offset) {
            self.push(values, row)?;
        }
        let bytes = match &self.rows {
            Rows::Values(_) => self.bytes,
            Rows::Text(batch) => text_bytes(batch),
        };
        let max_bytes = plan.output.max_distinct_bytes;
        if max_bytes.is_some_and(|max| key_bytes + bytes > max) {
            return Ok(Added::Unsupported);
        }
        Ok(match plan.keep() {
            Some(keep) if plan.keys.is_empty() && count >= keep => Added::Enough,
            _ => Added::More,
        })
    }

    fn add_distinct(&mut self, row: &RowRef<'_>, env: &Env<'_>) -> Result<Added, SqlError> {
        let (plan, Some(unique)) = (self.plan, &mut self.unique) else {
            return Ok(Added::Unsupported);
        };
        let one;
        let many: Vec<EvalValue<'_>>;
        let values = if let [item] = plan.items.as_slice() {
            one = item.eval(row, env)?;
            std::slice::from_ref(&one)
        } else {
            let items = plan.items.iter();
            many = items
                .map(|item| item.eval(row, env))
                .collect::<Result<_, _>>()?;
            &many
        };
        if !unique.is_new(values)? {
            return Ok(Added::More);
        }
        let items = plan.items.iter().zip(values);
        let stored: Vec<Value> = items
            .map(|(item, v)| item.store(v, row))
            .collect::<Result<_, _>>()?;
        let bytes = estimate_row_bytes(&stored);
        // The row and its key.
        self.charge.add(bytes.saturating_mul(2))?;
        self.bytes += bytes;
        unique.push(stored);
        if plan
            .output
            .max_distinct_bytes
            .is_some_and(|max| self.bytes > max)
        {
            return Ok(Added::Unsupported);
        }
        Ok(match plan.keep() {
            Some(keep) if plan.keys.is_empty() && unique.rows().len() >= keep => Added::Enough,
            _ => Added::More,
        })
    }

    /// Adds a row to those that will be sorted. The values of its select list are given if they
    /// have been computed.
    fn add_sorted(
        &mut self,
        row: &RowRef<'_>,
        env: &Env<'_>,
        values: Option<&[EvalValue<'_>]>,
    ) -> Result<Added, SqlError> {
        let (plan, Some(sorter)) = (self.plan, &mut self.sorter) else {
            return Ok(Added::Unsupported);
        };
        let computed: Vec<EvalValue<'_>>;
        let values = if values.is_none() && !plan.keys_first {
            let items = plan.items.iter();
            computed = items
                .map(|item| item.eval(row, env))
                .collect::<Result<_, _>>()?;
            Some(computed.as_slice())
        } else {
            values
        };
        sorter.start();
        for (term, key) in plan.keys.iter().enumerate() {
            let value = match (key, values) {
                (Key::Item(i), Some(values)) => values[*i].reborrow(),
                (Key::Item(i), None) => plan.items[*i].eval(row, env)?,
                (Key::Expr(node, span), _) => node.eval(row, env)?.into_result(*span)?,
            };
            if !sorter.append(term, value) {
                return Ok(Added::Unsupported);
            }
        }
        if !sorter.is_wanted() {
            if values.is_none() && !plan.output.skips_rows {
                for item in &plan.items {
                    item.eval(row, env)?;
                }
            }
            return Ok(Added::More);
        }
        let number = match &self.rows {
            Rows::Values(rows) => rows.len(),
            Rows::Text(batch) => batch.rows.len(),
        };
        let Ok(number) = u32::try_from(number) else {
            return Ok(Added::Unsupported);
        };
        let left = sorter.push(number)?.then(|| sorter.renumber());
        match values {
            Some(values) => self.push(values, row)?,
            None => self.compute(row, env)?,
        }
        if let Some(left) = left {
            self.keep_only(&left);
        }
        Ok(Added::More)
    }

    /// Drops all rows but those at the positions given, which are in ascending order.
    fn keep_only(&mut self, positions: &[u32]) {
        match &mut self.rows {
            Rows::Values(rows) => {
                *rows = take_rows(rows, positions);
                let bytes = rows.iter().map(|row| estimate_row_bytes(row)).sum();
                self.charge.sub(self.bytes.saturating_sub(bytes));
                self.bytes = bytes;
            }
            Rows::Text(batch) => {
                let mut end = 0;
                for (to, &from) in positions.iter().enumerate() {
                    let (start, len) = batch.rows[from as usize];
                    batch.arena.copy_within(start..start + len, end);
                    batch.rows[to] = (end, len);
                    end += len;
                }
                batch.arena.truncate(end);
                batch.rows.truncate(positions.len());
            }
        }
    }

    /// The rows of the result, unless they were wanted as text. `None` if the general path has to
    /// do this query.
    pub(in crate::exec) fn finish(mut self, env: &Env<'_>) -> Result<Option<Projected>, SqlError> {
        if let Some(windows) = self.windows.take() {
            let mut added = Added::More;
            let wanted = self.plan.wanted.as_ref();
            let early = wanted.and_then(|wanted| Some((wanted.early.as_ref()?, &wanted.env)));
            let mut out = vec![Value::Null; self.plan.items.len()];
            let is_wanted = |row: &[Value]| {
                let Some((early, env)) = early else {
                    return Ok(true);
                };
                for &(item, column) in &early.columns {
                    out[item] = row[column].clone();
                }
                early.filter.matches(&RowRef::values(&out), env)
            };
            windows.finish(is_wanted, |row| {
                added = self.add(row, env)?;
                Ok(added == Added::More)
            })?;
            if added == Added::Unsupported {
                return Ok(None);
            }
        }
        self.result(env.ctx).map(Some)
    }

    fn result(self, ctx: EvalCtx<'_>) -> Result<Projected, SqlError> {
        let plan = self.plan;
        let limit = plan.output.limit;
        let (offset, count) = limit.map_or((0, usize::MAX), |limit| (limit.offset, limit.count));
        let keep = plan.keep();
        let mut projected = Projected {
            rows: Vec::new(),
            sorted: !plan.keys.is_empty(),
            used_top_k: false,
        };
        if let Some(unique) = self.unique {
            let mut rows = unique.into_rows();
            if projected.sorted {
                plan.sort_distinct(&mut rows, ctx)?;
            }
            projected.rows = rows.into_iter().skip(offset).take(count).collect();
            if let Some(text) = plan.output.text {
                let mut batch = WireTextRowBatch {
                    arena: Vec::new(),
                    rows: Vec::with_capacity(projected.rows.len()),
                };
                for row in std::mem::take(&mut projected.rows) {
                    let start = batch.arena.len();
                    append_row(&mut batch.arena, plan.output.columns, &row);
                    batch.rows.push((start, batch.arena.len() - start));
                }
                text.set(batch);
            }
            return Ok(projected);
        }
        let order = match self.sorter {
            Some(sorter) => {
                projected.used_top_k = keep.is_some_and(|k| should_use_top_k(self.arrived, k));
                let mut order = sorter.finish(keep)?;
                order.drain(..offset.min(order.len()));
                Some(order)
            }
            None => None,
        };
        match self.rows {
            Rows::Values(mut rows) => {
                projected.rows = match order {
                    Some(order) => take_rows(&mut rows, &order),
                    None => rows,
                };
            }
            Rows::Text(mut batch) => {
                if let Some(order) = order {
                    batch.rows = order.iter().map(|&row| batch.rows[row as usize]).collect();
                }
                if let Some(text) = plan.output.text {
                    text.set(batch);
                }
            }
        }
        Ok(projected)
    }
}

/// A value as the temporary table for a `DISTINCT` prints it.
fn with_all_digits(value: EvalValue<'_>) -> EvalValue<'_> {
    match value {
        EvalValue::Decimal(d) => EvalValue::Decimal(d.with_all_digits()),
        value => value,
    }
}

fn text_bytes(batch: &WireTextRowBatch) -> usize {
    batch.arena.len() + batch.rows.len() * size_of::<(usize, usize)>()
}

impl Projection<'_> {
    /// Sorts the rows of a `DISTINCT`, whose keys are among their values.
    fn sort_distinct(&self, rows: &mut Vec<Vec<Value>>, ctx: EvalCtx<'_>) -> Result<(), SqlError> {
        let keys: Vec<usize> = self
            .keys
            .iter()
            .filter_map(|key| match key {
                Key::Item(item) => Some(*item),
                Key::Expr(..) => None,
            })
            .collect();
        let (order, keep) = (self.output.order, self.keep());
        let sorted = sort_rows(rows.len(), order, keep, ctx, |row, term| {
            &rows[row][keys[term]]
        })?;
        if let Some(sorted) = sorted {
            *rows = take_rows(rows, &sorted.order);
            return Ok(());
        }
        let mut pairs: Vec<SortPair> = std::mem::take(rows)
            .into_iter()
            .map(|row| {
                let keys = keys.iter().map(|&key| row[key].clone()).collect();
                (row, keys)
            })
            .collect();
        sort_query_pairs(&mut pairs, keep, ctx, order)?;
        *rows = pairs.into_iter().map(|(row, _)| row).collect();
        Ok(())
    }
}
