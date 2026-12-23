//! Push-based join executor.
//!
//! Joined rows are not stored between join steps. A source row is written into one row buffer;
//! each step writes its table's columns into the same buffer and hands it to the next step,
//! depth first, so rows arrive in nested-loop order. What happens to a finished row is up to a
//! [`Sink`]. Only join inputs, and what a sink has to keep, are held in memory, and both are
//! charged to the statement's memory limit.

use std::borrow::Cow;
use std::ops::Range;

use super::*;
use crate::hash_join::canonicalize_hash_key_from_slice;
use crate::spill::{GracePartitions, SpillBudget};

mod sinks;
pub(super) use sinks::{AggregateSink, CollectSink, ProjectSink, streamable_aggregates};

/// Whether the producer should keep going.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Flow {
    Continue,
    Stop,
}

/// Consumer of joined rows.
pub(super) trait Sink {
    fn push(&mut self, env: &mut Env<'_, '_>, row: &[Value]) -> Result<Flow, SqlError>;

    /// True when only the number of rows matters, so [`Sink::add`] may replace `push`.
    fn counts_only(&self) -> bool {
        false
    }

    fn add(&mut self, _rows: usize) {}
}

/// Bytes a SELECT is holding, charged to the statement's budget and released on drop.
pub(super) struct Charge<'b> {
    budget: &'b SpillBudget,
    bytes: u64,
}

impl<'b> Charge<'b> {
    pub(super) fn new(budget: &'b SpillBudget) -> Self {
        Self { budget, bytes: 0 }
    }

    pub(super) fn add(&mut self, bytes: usize) -> Result<(), SqlError> {
        self.budget.charge_memory(bytes as u64)?;
        self.bytes += bytes as u64;
        Ok(())
    }

    pub(super) fn sub(&mut self, bytes: usize) {
        let bytes = (bytes as u64).min(self.bytes);
        self.budget.release_memory(bytes);
        self.bytes -= bytes;
    }

    pub(super) fn rows(&mut self, rows: &[Vec<Value>]) -> Result<(), SqlError> {
        self.add(estimate_rows_bytes(rows))
    }
}

impl Drop for Charge<'_> {
    fn drop(&mut self) {
        self.budget.release_memory(self.bytes);
    }
}

/// Everything expression evaluation and table access need while rows flow.
pub(super) struct Env<'e, 's> {
    pub(super) store: &'e mut QueryStore<'s>,
    pub(super) outer_ctx: Option<&'e OuterCtx<'e>>,
    pub(super) active_ctes: Option<&'e CteScope>,
    pub(super) depth: usize,
    pub(super) subq_cache: &'e mut HashMap<(usize, usize), CachedSubquery>,
    pub(super) uncorrelated: &'e HashSet<(usize, usize)>,
    pub(super) ctx: EvalCtx<'e>,
    pub(super) params: &'e [Value],
    pub(super) scope: &'e QueryScope,
    pub(super) ticks: u32,
}

impl<'e, 's> Env<'e, 's> {
    /// Honors KILL QUERY and the statement deadline inside long loops.
    #[inline]
    pub(super) fn tick(&mut self) -> Result<(), SqlError> {
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks & 0xFF == 0 {
            self.ctx.check_cancelled()?;
        }
        Ok(())
    }

    pub(super) fn sq(&mut self) -> SubqueryExecCtx<'_, 's> {
        SubqueryExecCtx {
            store: &mut *self.store,
            outer: self.outer_ctx,
            ctes: self.active_ctes,
            depth: self.depth,
            cache: &mut *self.subq_cache,
            uncorrelated: self.uncorrelated,
        }
    }

    pub(super) fn is_true(
        &mut self,
        expr: &Expr<'_>,
        scope: &QueryScope,
        src: EvalSource<'_>,
        aliases: Option<&AliasMap<'_>>,
        clause: &str,
    ) -> Result<bool, SqlError> {
        let (ctx, params) = (self.ctx, self.params);
        let mut sq = self.sq();
        Ok(eval_bool_with_upsert(
            expr,
            Some(scope),
            src,
            aliases,
            ctx,
            params,
            clause,
            None,
            Some(&mut sq),
        )?
        .is_true())
    }
}

/// A predicate, compiled to column indexes when it is plain integer arithmetic and comparisons.
pub(super) struct Cond<'p> {
    expr: &'p Expr<'p>,
    fast: Option<Fast>,
}

impl<'p> Cond<'p> {
    fn new(expr: &'p Expr<'p>, scope: &QueryScope) -> Self {
        Self {
            expr,
            fast: Fast::compile(expr, scope),
        }
    }

    #[inline]
    fn passes(
        &self,
        env: &mut Env<'_, '_>,
        scope: &QueryScope,
        row: &[Value],
        clause: &str,
    ) -> Result<bool, SqlError> {
        if let Some(value) = self.fast.as_ref().and_then(|f| f.eval(row)) {
            return Ok(value.is_some_and(|v| v != 0));
        }
        env.is_true(self.expr, scope, EvalSource::Row(row), None, clause)
    }
}

enum Fast {
    Col(usize),
    Int(i64),
    Binary(BinaryOp, Box<Fast>, Box<Fast>),
    /// `a + b + ... <op> n`, the columns added left to right.
    Sum(Box<[usize]>, BinaryOp, i64),
    /// `a <op> b`
    Cols(usize, BinaryOp, usize),
}

/// The value of an integer column, `Some(None)` for NULL, `None` for any other value.
#[inline]
fn int_at(row: &[Value], col: usize) -> Option<Option<i64>> {
    match row[col] {
        Value::Null => Some(None),
        Value::TinyInt(v) => Some(Some(v.into())),
        Value::SmallInt(v) => Some(Some(v.into())),
        Value::Int(v) => Some(Some(v.into())),
        Value::BigInt(v) => Some(Some(v)),
        _ => None,
    }
}

fn is_comparison(op: BinaryOp) -> bool {
    matches!(
        op,
        BinaryOp::Eq
            | BinaryOp::Neq
            | BinaryOp::Lt
            | BinaryOp::LtEq
            | BinaryOp::Gt
            | BinaryOp::GtEq
    )
}

#[inline]
fn compare(op: BinaryOp, a: i64, b: i64) -> bool {
    match op {
        BinaryOp::Eq => a == b,
        BinaryOp::Neq => a != b,
        BinaryOp::Lt => a < b,
        BinaryOp::LtEq => a <= b,
        BinaryOp::Gt => a > b,
        _ => a >= b,
    }
}

impl Fast {
    fn compile(expr: &Expr<'_>, scope: &QueryScope) -> Option<Self> {
        match &expr.kind {
            ExprKind::IntLit(n) => i64::try_from(*n).ok().map(Self::Int),
            ExprKind::Column {
                schema,
                table,
                column,
            } => match scope.resolve_column_or_coalesced(
                schema.as_deref(),
                table.as_ref(),
                column,
                "where clause",
            ) {
                Ok(ResolvedCol::Physical {
                    table_idx,
                    local_idx,
                    global_idx,
                }) if matches!(
                    scope.tables[table_idx].schema.columns[local_idx].col_type,
                    ColumnType::TinyInt
                        | ColumnType::SmallInt
                        | ColumnType::Int
                        | ColumnType::BigInt
                ) =>
                {
                    Some(Self::Col(global_idx))
                }
                _ => None,
            },
            ExprKind::Binary { op, left, right }
                if matches!(
                    op,
                    BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::And | BinaryOp::Or
                ) || is_comparison(*op) =>
            {
                let left = Self::compile(left, scope)?;
                let right = Self::compile(right, scope)?;
                if !is_comparison(*op) {
                    return Some(Self::Binary(*op, Box::new(left), Box::new(right)));
                }
                Some(match (left, right) {
                    (Self::Col(a), Self::Col(b)) => Self::Cols(a, *op, b),
                    (left, Self::Int(n)) => match left.added_columns() {
                        Some(cols) => Self::Sum(cols.into(), *op, n),
                        None => Self::Binary(*op, Box::new(left), Box::new(Self::Int(n))),
                    },
                    (left, right) => Self::Binary(*op, Box::new(left), Box::new(right)),
                })
            }
            _ => None,
        }
    }

    /// The columns of `a`, `a + b`, `(a + b) + c`, ... in the order they are added.
    fn added_columns(&self) -> Option<Vec<usize>> {
        match self {
            Self::Col(c) => Some(vec![*c]),
            Self::Binary(BinaryOp::Add, left, right) => match **right {
                Self::Col(c) => {
                    let mut cols = left.added_columns()?;
                    cols.push(c);
                    Some(cols)
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// The same predicate over one table's own rows, or `None` when it reads other columns.
    fn local(mut self, table: &Range<usize>) -> Option<Self> {
        let shift = |col: &mut usize| {
            let inside = table.contains(col);
            if inside {
                *col -= table.start;
            }
            inside
        };
        let inside = match &mut self {
            Self::Col(c) => shift(c),
            Self::Int(_) => true,
            Self::Cols(a, _, b) => shift(a) && shift(b),
            Self::Sum(cols, ..) => cols.iter_mut().all(shift),
            Self::Binary(op, left, right) => {
                let left = std::mem::replace(&mut **left, Self::Int(0)).local(table)?;
                let right = std::mem::replace(&mut **right, Self::Int(0)).local(table)?;
                return Some(Self::Binary(*op, Box::new(left), Box::new(right)));
            }
        };
        inside.then_some(self)
    }

    /// A walk over integer columns and literals; no code is run.
    /// `None` leaves the row to the general evaluator: a value is not a signed integer, or
    /// arithmetic left the BIGINT range. `Some(None)` is SQL NULL.
    fn eval(&self, row: &[Value]) -> Option<Option<i64>> {
        match self {
            Self::Int(n) => Some(Some(*n)),
            Self::Col(i) => int_at(row, *i),
            Self::Cols(a, op, b) => Some(match (int_at(row, *a)?, int_at(row, *b)?) {
                (Some(a), Some(b)) => Some(compare(*op, a, b).into()),
                _ => None,
            }),
            Self::Sum(cols, op, n) => {
                let mut sum = Some(0_i64);
                for &col in cols.iter() {
                    sum = match (sum, int_at(row, col)?) {
                        (Some(sum), Some(v)) => Some(sum.checked_add(v)?),
                        _ => None,
                    };
                }
                Some(sum.map(|sum| compare(*op, sum, *n).into()))
            }
            Self::Binary(op, left, right) => {
                let (a, b) = (left.eval(row)?, right.eval(row)?);
                if matches!(op, BinaryOp::And | BinaryOp::Or) {
                    // The value that decides the result on its own: FALSE for AND, TRUE for OR.
                    let decides = i64::from(*op == BinaryOp::Or);
                    let decided = |v: Option<i64>| v.is_some_and(|v| i64::from(v != 0) == decides);
                    return Some(if decided(a) || decided(b) {
                        Some(decides)
                    } else if a.is_none() || b.is_none() {
                        None
                    } else {
                        Some(1 - decides)
                    });
                }
                let (Some(a), Some(b)) = (a, b) else {
                    return Some(None);
                };
                match op {
                    BinaryOp::Add => a.checked_add(b).map(Some),
                    BinaryOp::Sub => a.checked_sub(b).map(Some),
                    BinaryOp::Mul => a.checked_mul(b).map(Some),
                    _ => Some(Some(compare(*op, a, b).into())),
                }
            }
        }
    }
}

/// Drops the rows of a join's table that an `ON` conjunct on that table alone rules out.
/// The condition is still checked for every pair; this only spares the pairs.
fn prefilter(rows: &mut Vec<Vec<Value>>, terms: &[Fast]) {
    if !terms.is_empty() {
        rows.retain(|row| {
            terms
                .iter()
                .all(|term| !matches!(term.eval(row), Some(None | Some(0))))
        });
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Inner,
    /// Keeps unmatched incoming rows.
    Left,
    /// `LEFT JOIN ... WHERE inner.pk IS NULL`: emits only the unmatched incoming rows.
    Anti,
    /// Keeps unmatched rows of this step's table.
    Right,
}

/// The join condition: a NATURAL/USING pair list, or ON conjuncts.
struct On<'p> {
    using: Option<&'p JoinUsingCond>,
    terms: Vec<Cond<'p>>,
    scope: ScopeRef<'p>,
}

impl On<'_> {
    fn is_empty(&self) -> bool {
        self.using.is_none() && self.terms.is_empty()
    }

    #[inline]
    fn matches(&self, env: &mut Env<'_, '_>, row: &[Value]) -> Result<bool, SqlError> {
        if let Some(using) = self.using {
            return eval_join_using_cond(using, row);
        }
        for term in &self.terms {
            if !term.passes(env, self.scope.as_ref(), row, "on clause")? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct HashOp<'p> {
    /// Rows of this step's table.
    rows: Vec<Vec<Value>>,
    table: HashJoinTable,
    /// Key columns in the incoming row buffer, or `None` when the keys are expressions.
    probe_cols: Option<Vec<usize>>,
    keys: &'p [HashJoinKeySpec<'p>],
    domains: Vec<HashJoinDomain>,
    /// The hash keys cover the whole condition.
    exact: bool,
    /// Every probe value has the column's declared type, so a miss needs no second look.
    typed_probe: bool,
    probe_vals: Vec<Value>,
}

struct PkOp<'p> {
    table_name: &'p str,
    columns: &'p [ColumnDef],
    pk_type: ColumnType,
    pk_col: usize,
    roots: Option<ResolvedPkLookup>,
    needed: Option<u64>,
    covering: bool,
    outer_expr: &'p Expr<'p>,
    outer_col: Option<usize>,
    exact: bool,
    probes: u32,
    /// Rows already fetched, by key, so a long probe side does not walk the tree for each.
    cache: HashMap<Vec<u8>, Option<Vec<Value>>>,
    cache_bytes: usize,
}

/// A statement probing this often is likely to meet keys again.
const PK_CACHE_AFTER: u32 = 1024;
/// Room for one step's fetched rows.
const PK_CACHE_BYTES: usize = 4 << 20;

struct SecOp<'p> {
    bt: &'p BoundTable,
    idx_pos: usize,
    key_sources: &'p [JoinKeySource<'p>],
    needed: Option<u64>,
    covering: bool,
    /// Existence probe of an anti join: the outer column and the index roots.
    anti: Option<(usize, Option<ResolvedSecLookup>)>,
    prefix: Vec<u8>,
}

/// Hash join whose build side went to disk: probe rows are partitioned as they arrive and
/// joined partition by partition once the input is complete.
struct GraceOp<'a> {
    parts: GracePartitions<'a>,
    /// RIGHT JOIN rows whose key is NULL.
    unkeyed: Vec<Vec<Value>>,
    build_cols: Vec<usize>,
    probe_cols: Vec<usize>,
    domains: Vec<HashJoinDomain>,
    exact: bool,
    mem_limit: usize,
    /// Leading columns of the row buffer that are set when a row reaches this step.
    live: usize,
}

enum Op<'p> {
    Loop(Vec<Vec<Value>>),
    Hash(Box<HashOp<'p>>),
    Pk(Box<PkOp<'p>>),
    Sec(Box<SecOp<'p>>),
    Lateral {
        query: &'p QueryBody<'p>,
        prefix: ScopeRef<'p>,
    },
    Grace(Box<GraceOp<'p>>),
}

#[derive(Default)]
struct Counts {
    /// Rows the join condition produced.
    joined: u64,
    /// Rows that also passed the step's WHERE conjuncts.
    kept: u64,
}

#[derive(Default)]
struct Stats {
    counts: Counts,
    inner_hits: u64,
    probes: u64,
    build: Option<OpTiming>,
    scan: Option<OpTiming>,
    distinct_keys: usize,
    built_on_left: bool,
    fell_back: bool,
}

struct Step<'p> {
    /// Position of this step in the join list (execution order).
    join_idx: usize,
    /// Columns this step writes.
    cols: Range<usize>,
    /// Columns set to NULL when a row is kept without a match.
    nulls: Range<usize>,
    kind: Kind,
    on: On<'p>,
    /// WHERE conjuncts whose columns are all set once this step has run.
    filters: Vec<Cond<'p>>,
    op: Op<'p>,
    matched: Vec<bool>,
    /// Set on a comma join that starts a chain containing RIGHT JOIN: how many of the
    /// following steps belong to it.
    chain: Option<usize>,
    /// RIGHT JOIN LATERAL after a comma: its rows depend on the tables before the comma.
    refresh: Option<Refresh<'p>>,
    stats: Stats,
}

struct Refresh<'p> {
    query: &'p QueryBody<'p>,
    prefix: ScopeRef<'p>,
    /// Columns of the tables before the comma.
    width: usize,
}

/// Re-reads the lateral tables of a comma chain for the row about to enter it.
fn refresh_chain(
    steps: &mut [Step<'_>],
    row: &[Value],
    env: &mut Env<'_, '_>,
) -> Result<(), SqlError> {
    for step in steps {
        let Some(refresh) = &step.refresh else {
            continue;
        };
        let outer = OuterCtx {
            scope: refresh.prefix.as_ref(),
            src: EvalSource::Row(&row[..refresh.width]),
            parent: env.outer_ctx,
        };
        let rows = execute_query_body_inner(
            env.store,
            refresh.query,
            env.ctx,
            env.params,
            Some(&outer),
            env.active_ctes,
            env.depth + 1,
            false,
        )?
        .rows;
        step.stats.inner_hits += rows.len() as u64;
        step.matched = vec![false; rows.len()];
        step.op = Op::Loop(rows);
    }
    Ok(())
}

/// Copies `src` into `dst`, reusing string buffers.
#[inline]
fn assign(dst: &mut [Value], src: &[Value]) {
    for (d, s) in dst.iter_mut().zip(src) {
        match (d, s) {
            (Value::Text(d), Value::Text(s)) => d.clone_from(s),
            (d, s) => *d = s.clone(),
        }
    }
}

impl Counts {
    /// Rows counted without being materialized; nothing filters them.
    fn add_unfiltered(&mut self, rows: usize) {
        self.joined += rows as u64;
        self.kept += rows as u64;
    }
}

fn set_null(cols: &mut [Value]) {
    for v in cols {
        *v = Value::Null;
    }
}

/// Passes a row produced by one step through that step's filters and on to the rest.
fn emit(
    filters: &[Cond<'_>],
    counts: &mut Counts,
    rest: &mut [Step<'_>],
    row: &mut [Value],
    env: &mut Env<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    counts.joined += 1;
    let scope = env.scope;
    for filter in filters {
        if !filter.passes(env, scope, row, "where clause")? {
            return Ok(Flow::Continue);
        }
    }
    counts.kept += 1;
    feed(rest, row, env, sink)
}

/// Runs the incoming row through the next step.
fn feed(
    steps: &mut [Step<'_>],
    row: &mut [Value],
    env: &mut Env<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    let Some((step, rest)) = steps.split_first_mut() else {
        return sink.push(env, row);
    };
    let Step {
        cols,
        nulls,
        kind,
        on,
        filters,
        op,
        matched,
        chain,
        stats,
        ..
    } = step;
    let kind = *kind;
    if let Some(chain) = *chain {
        refresh_chain(&mut rest[..chain], row, env)?;
    }
    stats.probes += 1;
    let mut found = false;

    /* One candidate row of this step's table, already written into `row[cols]`. */
    macro_rules! candidate {
        ($index:expr, $on:expr) => {{
            env.tick()?;
            if $on.matches(env, row)? {
                found = true;
                if kind == Kind::Right {
                    matched[$index] = true;
                }
                if kind == Kind::Anti {
                    break;
                }
                if emit(filters, &mut stats.counts, rest, row, env, sink)? == Flow::Stop {
                    return Ok(Flow::Stop);
                }
            }
        }};
    }
    let unfiltered = rest.is_empty() && filters.is_empty() && sink.counts_only();

    match op {
        Op::Loop(rows) => {
            if unfiltered && on.is_empty() && matches!(kind, Kind::Inner | Kind::Left) {
                // Nothing looks at the columns: count the combinations.
                found = !rows.is_empty();
                stats.counts.add_unfiltered(rows.len());
                sink.add(rows.len());
            } else {
                for (i, cand) in rows.iter().enumerate() {
                    assign(&mut row[cols.clone()], cand);
                    candidate!(i, on);
                }
            }
        }
        Op::Hash(hash) => {
            let hits = match &hash.probe_cols {
                Some(probe_cols) => hash.table.probe_from_slice(row, probe_cols, &hash.domains),
                None => {
                    let (outer_ctx, active_ctes) = (env.outer_ctx, env.active_ctes);
                    eval_hash_probe_keys(
                        hash.keys,
                        row,
                        on.scope.as_ref(),
                        env.scope,
                        env.store,
                        outer_ctx,
                        active_ctes,
                        env.depth,
                        env.subq_cache,
                        env.uncorrelated,
                        env.ctx,
                        env.params,
                        &mut hash.probe_vals,
                    )?;
                    hash.table
                        .probe_from_values(&hash.probe_vals, &hash.domains)
                }
            };
            let unexpected = hits.is_empty()
                && !hash.typed_probe
                && match &hash.probe_cols {
                    Some(probe_cols) => {
                        slice_has_unexpected_non_null_key(row, probe_cols, &hash.domains)
                    }
                    None => values_have_unexpected_non_null_key(&hash.probe_vals, &hash.domains),
                };
            if unexpected {
                // A value the hash cannot represent: compare this row with every candidate.
                stats.fell_back = true;
                for (i, cand) in hash.rows.iter().enumerate() {
                    assign(&mut row[cols.clone()], cand);
                    candidate!(i, on);
                }
            } else if unfiltered && hash.exact && matches!(kind, Kind::Inner | Kind::Left) {
                found = !hits.is_empty();
                stats.counts.add_unfiltered(hits.len());
                sink.add(hits.len());
            } else if hash.exact && kind == Kind::Anti {
                found = !hits.is_empty();
            } else {
                for &i in hits {
                    assign(&mut row[cols.clone()], &hash.rows[i]);
                    if hash.exact {
                        env.tick()?;
                        found = true;
                        if kind == Kind::Right {
                            matched[i] = true;
                        }
                        if kind == Kind::Anti {
                            break;
                        }
                        if emit(filters, &mut stats.counts, rest, row, env, sink)? == Flow::Stop {
                            return Ok(Flow::Stop);
                        }
                    } else {
                        candidate!(i, on);
                    }
                }
            }
        }
        Op::Pk(pk) => {
            env.tick()?;
            if kind == Kind::Anti
                && pk.exact
                && let Some(outer) = pk.outer_col
            {
                // Existence probe only: the row is never decoded.
                found = match encode_raw_pk_zero_alloc(pk.pk_type, &row[outer]) {
                    Some(key) => match pk.roots {
                        Some(roots) => env.store.pk_exists_by_roots(roots, key.as_slice())?,
                        None => env
                            .store
                            .pk_get_projected(pk.table_name, key.as_slice(), Some(0))?
                            .is_some(),
                    },
                    None => false,
                };
                stats.inner_hits += u64::from(found);
            } else {
                let exact = pk.exact;
                let cand = pk_lookup(pk, on, row, env)?;
                let Some(cand) = cand else {
                    return unmatched(
                        kind,
                        filters,
                        &mut stats.counts,
                        nulls,
                        chain,
                        rest,
                        row,
                        env,
                        sink,
                    );
                };
                stats.inner_hits += 1;
                assign(&mut row[cols.clone()], &cand);
                if exact || on.matches(env, row)? {
                    found = true;
                    if kind != Kind::Anti
                        && emit(filters, &mut stats.counts, rest, row, env, sink)? == Flow::Stop
                    {
                        return Ok(Flow::Stop);
                    }
                }
            }
        }
        Op::Sec(sec) => {
            env.tick()?;
            if let Some((outer, roots)) = sec.anti {
                let idx_col = sec.bt.schema.indexes[sec.idx_pos].columns[0];
                found = if encode_sec_prefix_val(
                    &mut sec.prefix,
                    &sec.bt.schema.columns[idx_col],
                    &row[outer],
                ) {
                    match roots {
                        Some(roots) => env.store.sec_prefix_exists_by_root(roots, &sec.prefix)?,
                        None => {
                            let end = next_prefix_key(&sec.prefix);
                            !env.store
                                .sec_range_projected(
                                    &sec.bt.table_name,
                                    sec.idx_pos,
                                    Some(&sec.prefix),
                                    true,
                                    end.as_deref(),
                                    false,
                                    true,
                                    Some(0),
                                    None,
                                    Some(1),
                                    false,
                                )?
                                .is_empty()
                        }
                    }
                } else {
                    false
                };
                stats.inner_hits += u64::from(found);
            } else {
                let hits = sec_lookup(sec, on, row, env)?;
                stats.inner_hits += hits.len() as u64;
                for cand in &hits {
                    assign(&mut row[cols.clone()], cand);
                    candidate!(0, on);
                }
            }
        }
        Op::Lateral { query, prefix } => {
            let lateral_rows = {
                let outer = OuterCtx {
                    scope: prefix.as_ref(),
                    src: EvalSource::Row(&row[..cols.start]),
                    parent: env.outer_ctx,
                };
                execute_query_body_inner(
                    env.store,
                    query,
                    env.ctx,
                    env.params,
                    Some(&outer),
                    env.active_ctes,
                    env.depth + 1,
                    false,
                )?
                .rows
            };
            stats.inner_hits += lateral_rows.len() as u64;
            for cand in &lateral_rows {
                assign(&mut row[cols.clone()], cand);
                candidate!(0, on);
            }
        }
        Op::Grace(grace) => {
            let key = canonicalize_hash_key_from_slice(row, &grace.probe_cols, &grace.domains);
            if grace.parts.push_probe(&row[..grace.live], key)? {
                return Ok(Flow::Continue);
            }
        }
    }

    if found {
        return end_chain(*chain, rest, row, env, sink);
    }
    unmatched(
        kind,
        filters,
        &mut stats.counts,
        nulls,
        chain,
        rest,
        row,
        env,
        sink,
    )
}

/// Ends the incoming row of a step that found no match for it.
#[allow(clippy::too_many_arguments)]
fn unmatched(
    kind: Kind,
    filters: &[Cond<'_>],
    counts: &mut Counts,
    nulls: &Range<usize>,
    chain: &Option<usize>,
    rest: &mut [Step<'_>],
    row: &mut [Value],
    env: &mut Env<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    if matches!(kind, Kind::Left | Kind::Anti) {
        set_null(&mut row[nulls.clone()]);
        if emit(filters, counts, rest, row, env, sink)? == Flow::Stop {
            return Ok(Flow::Stop);
        }
    }
    end_chain(*chain, rest, row, env, sink)
}

fn end_chain(
    chain: Option<usize>,
    rest: &mut [Step<'_>],
    row: &mut [Value],
    env: &mut Env<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    match chain {
        Some(chain) => finish(rest, chain, row, env, sink),
        None => Ok(Flow::Continue),
    }
}

/// The inner row of a primary-key probe, if any.
fn pk_lookup<'c>(
    pk: &'c mut PkOp<'_>,
    on: &On<'_>,
    row: &[Value],
    env: &mut Env<'_, '_>,
) -> Result<Option<Cow<'c, [Value]>>, SqlError> {
    if let Some(outer) = pk.outer_col
        && pk.exact
        && !pk.covering
    {
        let Some(key) = encode_raw_pk_zero_alloc(pk.pk_type, &row[outer]) else {
            return Ok(None);
        };
        let key = key.as_slice();
        pk.probes = pk.probes.saturating_add(1);
        let caching = pk.probes > PK_CACHE_AFTER;
        if caching && pk.cache.contains_key(key) {
            return Ok(pk.cache[key].as_deref().map(Cow::Borrowed));
        }
        let found = match pk.roots {
            Some(roots) => env
                .store
                .pk_get_by_roots_projected(roots, pk.columns, key, pk.needed)?,
            None => env.store.pk_get_projected(pk.table_name, key, pk.needed)?,
        };
        if caching && pk.cache_bytes < PK_CACHE_BYTES {
            pk.cache_bytes += key.len() + 32 + found.as_deref().map_or(0, estimate_row_bytes);
            pk.cache.insert(key.to_vec(), found.clone());
        }
        return Ok(found.map(Cow::Owned));
    }
    let bound = {
        let (ctx, params) = (env.ctx, env.params);
        let mut sq = env.sq();
        let value = eval_expr_with_upsert(
            pk.outer_expr,
            Some(on.scope.as_ref()),
            EvalSource::Row(row),
            None,
            ctx,
            params,
            "on clause",
            None,
            Some(&mut sq),
        )?;
        classify_bound_const(pk.pk_type, &value, pk.outer_expr.span)?
    };
    let BoundConst::Exact(value) = bound else {
        return Ok(None);
    };
    let Ok(raw) = encode_raw_pk_val(&pk.columns[pk.pk_col], &value) else {
        return Ok(None);
    };
    let found = if pk.covering {
        env.store
            .pk_range(pk.table_name, Some(&raw), true, Some(&raw), true, true)?
            .into_iter()
            .next()
    } else if let Some(roots) = pk.roots {
        env.store
            .pk_get_by_roots_projected(roots, pk.columns, &raw, pk.needed)?
    } else {
        env.store.pk_get_projected(pk.table_name, &raw, pk.needed)?
    };
    Ok(found.map(Cow::Owned))
}

/// The inner rows of a secondary-index probe.
fn sec_lookup(
    sec: &SecOp<'_>,
    on: &On<'_>,
    row: &[Value],
    env: &mut Env<'_, '_>,
) -> Result<Vec<Vec<Value>>, SqlError> {
    let schema = &sec.bt.schema;
    let index = &schema.indexes[sec.idx_pos];
    let mut prefix = Vec::new();
    for (k, source) in sec.key_sources.iter().enumerate() {
        let col = &schema.columns[index.columns[k]];
        let value = match source {
            JoinKeySource::ConstVal(v) => v.clone(),
            JoinKeySource::OuterExpr(expr) => {
                let (ctx, params) = (env.ctx, env.params);
                let mut sq = env.sq();
                let value = eval_expr_with_upsert(
                    expr,
                    Some(on.scope.as_ref()),
                    EvalSource::Row(row),
                    None,
                    ctx,
                    params,
                    "on clause",
                    None,
                    Some(&mut sq),
                )?;
                match classify_bound_const(col.col_type, &value, expr.span)? {
                    BoundConst::Exact(v) => v,
                    _ => return Ok(Vec::new()),
                }
            }
        };
        if encode_index_col(&mut prefix, col, &value).is_err() {
            return Ok(Vec::new());
        }
    }
    let end = next_prefix_key(&prefix);
    env.store.sec_range_projected(
        &sec.bt.table_name,
        sec.idx_pos,
        Some(&prefix),
        true,
        end.as_deref(),
        false,
        sec.covering,
        sec.needed,
        None,
        None,
        false,
    )
}

/// Ends the input of the first `count` steps: joins spilled partitions and emits the unmatched
/// rows of RIGHT joins, in step order.
fn finish(
    steps: &mut [Step<'_>],
    count: usize,
    row: &mut [Value],
    env: &mut Env<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    for j in 0..count {
        let Some((step, rest)) = steps[j..].split_first_mut() else {
            break;
        };
        if matches!(step.op, Op::Grace(_)) {
            if finish_grace(step, rest, row, env, sink)? == Flow::Stop {
                return Ok(Flow::Stop);
            }
            continue;
        }
        if step.kind != Kind::Right {
            continue;
        }
        let rows = match &step.op {
            Op::Loop(rows) => rows,
            Op::Hash(hash) => &hash.rows,
            _ => continue,
        };
        for (i, cand) in rows.iter().enumerate() {
            env.tick()?;
            if std::mem::replace(&mut step.matched[i], false) {
                continue;
            }
            set_null(&mut row[step.nulls.clone()]);
            assign(&mut row[step.cols.clone()], cand);
            if emit(&step.filters, &mut step.stats.counts, rest, row, env, sink)? == Flow::Stop {
                return Ok(Flow::Stop);
            }
        }
    }
    Ok(Flow::Continue)
}

/// What a spilled hash join does with each loaded partition.
struct GraceJoin<'x, 'p> {
    cols: Range<usize>,
    nulls: Range<usize>,
    kind: Kind,
    on: &'x On<'p>,
    filters: &'x [Cond<'p>],
    counts: &'x mut Counts,
}

impl GraceJoin<'_, '_> {
    fn emit(
        &mut self,
        rest: &mut [Step<'_>],
        row: &mut [Value],
        env: &mut Env<'_, '_>,
        sink: &mut dyn Sink,
    ) -> Result<Flow, SqlError> {
        emit(self.filters, self.counts, rest, row, env, sink)
    }

    fn unmatched_build(
        &mut self,
        build: &[Value],
        rest: &mut [Step<'_>],
        row: &mut [Value],
        env: &mut Env<'_, '_>,
        sink: &mut dyn Sink,
    ) -> Result<Flow, SqlError> {
        set_null(&mut row[self.nulls.clone()]);
        assign(&mut row[self.cols.clone()], build);
        self.emit(rest, row, env, sink)
    }

    #[allow(clippy::too_many_arguments)]
    fn partitions(
        &mut self,
        parts: &mut GracePartitions<'_>,
        keys: (&[usize], &[usize], &[HashJoinDomain]),
        exact: bool,
        mem_limit: usize,
        depth: usize,
        rest: &mut [Step<'_>],
        row: &mut [Value],
        env: &mut Env<'_, '_>,
        sink: &mut dyn Sink,
    ) -> Result<Flow, SqlError> {
        let (build_cols, probe_cols, domains) = keys;
        let ctx = env.ctx;
        let budget = ctx.spill_arena.expect("spilled join has an arena").budget();
        while let Some(part) = parts.next_partition(mem_limit, &mut || ctx.check_cancelled())? {
            let mut charge = Charge::new(budget);
            charge.rows(&part.build_rows)?;
            let Some(mut probe) = part.probe else {
                if self.kind == Kind::Right {
                    for build in &part.build_rows {
                        env.tick()?;
                        if self.unmatched_build(build, rest, row, env, sink)? == Flow::Stop {
                            return Ok(Flow::Stop);
                        }
                    }
                }
                continue;
            };
            if part.can_split {
                drop(charge);
                let arena = ctx.spill_arena.expect("spilled join has an arena");
                let mut split = GracePartitions::new(
                    arena,
                    part.build_rows,
                    depth + 1,
                    &|r| canonicalize_hash_key_from_slice(r, build_cols, domains),
                    &mut |_| Ok(()),
                    &mut || ctx.check_cancelled(),
                )?;
                while let Some(p_row) = probe.read_row()? {
                    env.tick()?;
                    assign(&mut row[..p_row.len()], &p_row);
                    let key = canonicalize_hash_key_from_slice(&p_row, probe_cols, domains);
                    if !split.push_probe(&p_row, key)?
                        && matches!(self.kind, Kind::Left | Kind::Anti)
                    {
                        set_null(&mut row[self.nulls.clone()]);
                        if self.emit(rest, row, env, sink)? == Flow::Stop {
                            return Ok(Flow::Stop);
                        }
                    }
                }
                let flow = self.partitions(
                    &mut split,
                    keys,
                    exact,
                    mem_limit,
                    depth + 1,
                    rest,
                    row,
                    env,
                    sink,
                )?;
                if flow == Flow::Stop {
                    return Ok(Flow::Stop);
                }
                continue;
            }
            let mut table = HashJoinTable::with_domains(domains, part.build_rows.len());
            for (i, build) in part.build_rows.iter().enumerate() {
                env.tick()?;
                let _ = table.insert_from_slice(build, build_cols, domains, i);
            }
            let mut matched = vec![false; part.build_rows.len()];
            while let Some(p_row) = probe.read_row()? {
                env.tick()?;
                let hits = table.probe_from_slice(&p_row, probe_cols, domains);
                let mut found = false;
                if !(self.kind == Kind::Anti && exact && !hits.is_empty()) {
                    assign(&mut row[..p_row.len()], &p_row);
                    for &i in hits {
                        env.tick()?;
                        assign(&mut row[self.cols.clone()], &part.build_rows[i]);
                        if exact || self.on.matches(env, row)? {
                            found = true;
                            matched[i] = true;
                            if self.kind == Kind::Anti {
                                break;
                            }
                            if self.emit(rest, row, env, sink)? == Flow::Stop {
                                return Ok(Flow::Stop);
                            }
                        }
                    }
                    if !found && matches!(self.kind, Kind::Left | Kind::Anti) {
                        set_null(&mut row[self.nulls.clone()]);
                        if self.emit(rest, row, env, sink)? == Flow::Stop {
                            return Ok(Flow::Stop);
                        }
                    }
                }
            }
            if self.kind == Kind::Right {
                for (build, _) in part.build_rows.iter().zip(&matched).filter(|(_, m)| !**m) {
                    env.tick()?;
                    if self.unmatched_build(build, rest, row, env, sink)? == Flow::Stop {
                        return Ok(Flow::Stop);
                    }
                }
            }
        }
        Ok(Flow::Continue)
    }
}

fn finish_grace(
    step: &mut Step<'_>,
    rest: &mut [Step<'_>],
    row: &mut [Value],
    env: &mut Env<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    let Op::Grace(grace) = &mut step.op else {
        return Ok(Flow::Continue);
    };
    let mut join = GraceJoin {
        cols: step.cols.clone(),
        nulls: step.nulls.clone(),
        kind: step.kind,
        on: &step.on,
        filters: &step.filters,
        counts: &mut step.stats.counts,
    };
    for build in &grace.unkeyed {
        env.tick()?;
        if join.unmatched_build(build, rest, row, env, sink)? == Flow::Stop {
            return Ok(Flow::Stop);
        }
    }
    join.partitions(
        &mut grace.parts,
        (&grace.build_cols, &grace.probe_cols, &grace.domains),
        grace.exact,
        grace.mem_limit,
        0,
        rest,
        row,
        env,
        sink,
    )
}

/// The parts of a planned SELECT the pipeline reads.
pub(super) struct JoinQuery<'q> {
    pub(super) stmt: &'q SelectStmt<'q>,
    pub(super) expanded: &'q [ExpandedSelectItem<'q>],
    pub(super) plan: &'q QueryPlan<'q>,
    /// Single-table WHERE conjuncts applied while loading each join's table.
    pub(super) inner_only_terms: &'q [Vec<&'q Expr<'q>>],
    /// WHERE conjuncts that need joined rows, with their positions in the WHERE clause.
    pub(super) post_terms: &'q [(usize, &'q Expr<'q>)],
    /// Keep nested-loop row order (user variables are assigned along the way).
    pub(super) preserve_order: bool,
    pub(super) collect_timing: bool,
}

/// What `run_join` needs to build one step.
struct StepBuild<'b> {
    collect_timing: bool,
    charge: Charge<'b>,
    tmp_limit: usize,
    /// Spilling would break a RIGHT chain that is replayed for every preceding row.
    can_spill: bool,
}

impl StepBuild<'_> {
    /// Hash-join operator for `keys`, or `None` when the table holds a value the hash cannot
    /// represent. `rows` belong to this step; `probe_cols` point into the incoming row.
    #[allow(clippy::too_many_arguments)]
    fn hash_op<'p>(
        &mut self,
        env: &mut Env<'_, '_>,
        rows: Vec<Vec<Value>>,
        keys: &'p [HashJoinKeySpec<'p>],
        build_cols: Vec<usize>,
        probe_cols: Option<Vec<usize>>,
        exact: bool,
        typed_build: bool,
        typed_probe: bool,
        spill: Option<(&'p SpillArena, usize, bool)>,
        stats: &mut Stats,
    ) -> Result<Result<Op<'p>, Vec<Vec<Value>>>, SqlError> {
        let domains: Vec<HashJoinDomain> = keys.iter().map(|k| k.domain).collect();
        let ctx = env.ctx;
        if let Some((arena, live, keep_unkeyed)) = spill
            && typed_build
            && typed_probe
            && let Some(probe_cols) = probe_cols.clone()
            && estimate_rows_bytes(&rows) > self.tmp_limit
        {
            let start = self.collect_timing.then(Instant::now);
            let mut unkeyed = Vec::new();
            let bytes = estimate_rows_bytes(&rows);
            let parts = GracePartitions::new(
                arena,
                rows,
                0,
                &|r| canonicalize_hash_key_from_slice(r, &build_cols, &domains),
                &mut |r| {
                    if keep_unkeyed {
                        unkeyed.push(r);
                    }
                    Ok(())
                },
                &mut || ctx.check_cancelled(),
            )?;
            // The rows are on disk now.
            self.charge.sub(bytes);
            self.charge.rows(&unkeyed)?;
            stats.build = start.map(|s| OpTiming::from_elapsed(s.elapsed(), 0, 1));
            return Ok(Ok(Op::Grace(Box::new(GraceOp {
                parts,
                unkeyed,
                build_cols,
                probe_cols,
                domains,
                exact,
                mem_limit: self.tmp_limit,
                live,
            }))));
        }
        let start = self.collect_timing.then(Instant::now);
        let mut table = HashJoinTable::with_domains(&domains, rows.len());
        for (i, cand) in rows.iter().enumerate() {
            env.tick()?;
            if !table.insert_from_slice(cand, &build_cols, &domains, i)
                && !typed_build
                && slice_has_unexpected_non_null_key(cand, &build_cols, &domains)
            {
                return Ok(Err(rows));
            }
        }
        // Index entries, on top of the rows themselves.
        self.charge.add(rows.len().saturating_mul(32))?;
        stats.build =
            start.map(|s| OpTiming::from_elapsed(s.elapsed(), table.indexed_rows() as u64, 1));
        stats.distinct_keys = table.distinct_keys();
        Ok(Ok(Op::Hash(Box::new(HashOp {
            rows,
            table,
            probe_cols,
            keys,
            domains,
            exact,
            typed_probe,
            probe_vals: Vec::new(),
        }))))
    }
}

fn is_typed_table(bt: &BoundTable) -> bool {
    matches!(
        bt.source,
        BoundTableSource::UserTable | BoundTableSource::VirtualTable
    )
}

/// Joins the planned tables and pushes every joined row into `sink`.
///
/// `source` holds the first table's rows with its WHERE conjuncts applied; it is `None` for a
/// reordered join, whose driving table is read here. Returns the WHERE positions that hash
/// keys or pushed filters already enforce.
pub(super) fn run_join<'q>(
    env: &mut Env<'_, '_>,
    q: &JoinQuery<'q>,
    source: Option<Vec<Vec<Value>>>,
    sink: &mut dyn Sink,
    mut telemetry: Option<&mut QueryExecTelemetry>,
    budget: &SpillBudget,
) -> Result<(), SqlError> {
    let plan = q.plan;
    let stmt = q.stmt;
    let ctx = env.ctx;
    let params = env.params;
    let tmp_limit = ctx
        .config
        .tmp_table_size
        .min(ctx.config.max_heap_table_size);

    let reordered = !is_identity_order(&plan.exec_order);
    // Planned data for a reordered join; steps borrow from both.
    let rplan;
    let mut reordered_methods = Vec::new();
    // The first step's table must not take over as the driving table.
    let mut drive_as_written = false;
    if reordered {
        rplan = Some(build_reordered_join_plan(
            env.store, stmt, plan, ctx, params,
        )?);
        let rplan = rplan.as_ref().expect("just set");
        for (join_idx, step) in rplan.steps.iter().enumerate() {
            let plan_step = |scope: &QueryScope| {
                plan_join_step(
                    join_idx,
                    0,
                    step.compact_idx,
                    JoinType::Inner,
                    step.synth_on.as_ref(),
                    scope,
                    scope,
                    true,
                    true,
                    &[],
                    &plan.needed[step.orig_table_idx],
                    ctx,
                    params,
                )
            };
            let mut planned = plan_step(&step.compact_scope)?;
            // A primary-key probe finds at most one row, but a secondary-index probe would
            // return rows in index order. Plan such a step without secondary indexes, so that
            // a hash join or a scan keeps table order.
            if matches!(planned.method, JoinAccessMethod::SecondaryRef { .. }) {
                let mut scope = step.compact_scope.clone();
                scope.tables[step.compact_idx].schema.indexes.clear();
                planned = plan_step(&scope)?;
                if join_idx == 0 {
                    drive_as_written = true;
                }
            }
            // Key columns are numbered in the permuted scope; the row buffer is not permuted.
            let canonical = |col: &mut Option<usize>| {
                if let Some(col) = col.as_mut() {
                    let (compact, table) = step
                        .compact_scope
                        .tables
                        .iter()
                        .enumerate()
                        .rfind(|(_, t)| t.col_offset <= *col)
                        .expect("column belongs to a joined table");
                    *col = plan.scope.tables[plan.exec_order[compact]].col_offset + *col
                        - table.col_offset;
                }
            };
            match &mut planned.method {
                JoinAccessMethod::HashJoin { keys, .. } => {
                    for key in keys {
                        canonical(&mut key.outer_col_global);
                    }
                }
                JoinAccessMethod::PrimaryEqRef {
                    outer_col_global, ..
                } => canonical(outer_col_global),
                JoinAccessMethod::SecondaryRef { .. } | JoinAccessMethod::NestedLoopScan => {}
            }
            reordered_methods.push(planned);
        }
    } else {
        rplan = None;
    }

    let t_start = q.collect_timing.then(Instant::now);
    let mut source_charge = Charge::new(budget);
    let t0 = plan.exec_order.first().copied().unwrap_or(0);
    let t0_bt = &plan.scope.tables[t0];
    let mut source_cols = t0_bt.col_offset..t0_bt.col_offset + t0_bt.schema.columns.len();

    let mut source = match (source, &rplan) {
        (Some(rows), _) => rows,
        (None, Some(rplan)) => {
            let needed = needed_cols_to_mask(&plan.needed[t0], source_cols.len());
            let start = q.collect_timing.then(Instant::now);
            let mut rows = execute_base_access(
                env.store,
                t0_bt,
                &rplan.driving_plan.method,
                needed,
                None,
                None,
                false,
            )?;
            if let (Some(tel), Some(s)) = (telemetry.as_deref_mut(), start) {
                tel.base_scan = OpTiming::from_elapsed(s.elapsed(), rows.len() as u64, 1);
            }
            if !rplan.driving_terms.is_empty() {
                let local = single_table_eval_scope(t0_bt);
                let start = q.collect_timing.then(Instant::now);
                let mut kept = Vec::with_capacity(rows.len());
                for row in rows {
                    env.tick()?;
                    let mut keep = true;
                    for term in &rplan.driving_terms {
                        if !env.is_true(
                            term,
                            &local,
                            EvalSource::Row(&row),
                            None,
                            "where clause",
                        )? {
                            keep = false;
                            break;
                        }
                    }
                    if keep {
                        kept.push(row);
                    }
                }
                rows = kept;
                if let (Some(tel), Some(s)) = (telemetry.as_deref_mut(), start) {
                    tel.base_filter =
                        Some(OpTiming::from_elapsed(s.elapsed(), rows.len() as u64, 1));
                }
            }
            rows
        }
        (None, None) => Vec::new(),
    };
    source_charge.rows(&source)?;

    let join_types: Vec<JoinType> = if reordered {
        vec![JoinType::Inner; stmt.joins.len()]
    } else {
        plan.joins.iter().map(|s| s.join_type).collect()
    };
    let has_right = join_types.contains(&JoinType::Right);
    // Nothing can come out: do not read (or lock) the other tables.
    if source.is_empty() && !has_right {
        if let Some(tel) = telemetry {
            for join_idx in 0..stmt.joins.len() {
                tel.joins.push(JoinExecTelemetry {
                    join_idx,
                    build_timing: None,
                    probe_timing: OpTiming::from_elapsed(Duration::ZERO, 0, 1),
                    inner_scan_timing: OpTiming::default(),
                    built_on_left: false,
                    hash_distinct_keys: 0,
                    fell_back_to_nested_loop: false,
                });
            }
        }
        return Ok(());
    }

    // Comma joins that start a chain with a RIGHT JOIN: `a, b RIGHT JOIN c` is `a, (b RIGHT
    // JOIN c)`, so that chain ends once for every row of `a`.
    let mut chain_starts: Vec<usize> = Vec::new();
    if !reordered {
        for (j, join_type) in join_types.iter().enumerate() {
            if *join_type == JoinType::Right
                && let Some(start) = (0..j).rev().find(|&i| stmt.joins[i].is_comma)
                && chain_starts.last() != Some(&start)
            {
                chain_starts.push(start);
            }
        }
    }
    let first_chain_end = chain_starts.first().copied().unwrap_or(stmt.joins.len());

    let mut build = StepBuild {
        collect_timing: q.collect_timing,
        charge: Charge::new(budget),
        tmp_limit,
        can_spill: chain_starts.is_empty() && !q.preserve_order,
    };
    let mut enforced: HashSet<usize> = HashSet::new();
    let mut steps: Vec<Step<'_>> = Vec::with_capacity(stmt.joins.len());
    let mut live = source_cols.end;

    for join_idx in 0..stmt.joins.len() {
        let (target, method) = match &rplan {
            Some(r) => (
                r.steps[join_idx].orig_table_idx,
                &reordered_methods[join_idx].method,
            ),
            None => (join_idx + 1, &plan.joins[join_idx].method),
        };
        let bt = &plan.scope.tables[target];
        let width = bt.schema.columns.len();
        let cols = bt.col_offset..bt.col_offset + width;
        let join_clause = &stmt.joins[join_idx];
        let join_type = join_types[join_idx];
        let lateral = join_clause.table.lateral;
        let chain_start = if reordered {
            0
        } else {
            plan.joins[join_idx].on_chain_start
        };
        let has_later_right = join_types[join_idx + 1..].contains(&JoinType::Right);
        let anti = join_type == JoinType::Left
            && !lateral
            && !has_later_right
            && detect_anti_join_term(
                &q.post_terms.iter().map(|&(_, e)| e).collect::<Vec<_>>(),
                target,
                bt,
                &plan.scope,
            )
            .is_some();
        let mut kind = match join_type {
            JoinType::Inner | JoinType::Cross => Kind::Inner,
            JoinType::Left if anti => Kind::Anti,
            JoinType::Left => Kind::Left,
            JoinType::Right => Kind::Right,
        };
        let mut nulls = if kind == Kind::Right {
            plan.scope.tables[chain_start].col_offset..bt.col_offset
        } else {
            cols.clone()
        };
        // A probe does not load the table, so a reordered step's single-table conjuncts, which
        // loading would apply, join the condition.
        let probes = matches!(method, JoinAccessMethod::PrimaryEqRef { .. });
        let probe_terms: &[&Expr<'_>] = match &rplan {
            Some(r) if probes => &r.steps[join_idx].ti_only_terms,
            _ => &[],
        };
        let on = match &rplan {
            Some(r) => On {
                using: None,
                terms: r.steps[join_idx]
                    .ready_join_terms
                    .iter()
                    .chain(probe_terms)
                    .map(|&t| Cond::new(t, &plan.scope))
                    .collect(),
                scope: ScopeRef::Borrowed(&plan.scope),
            },
            None => {
                let scope = if join_clause.on.is_some() {
                    on_clause_scope(&plan.scope, chain_start..=target)
                } else {
                    ScopeRef::Borrowed(&plan.scope)
                };
                On {
                    using: plan.scope.using_conds[join_idx].as_ref(),
                    terms: join_clause
                        .on
                        .iter()
                        .map(|e| Cond::new(e, scope.as_ref()))
                        .collect(),
                    scope,
                }
            }
        };
        // A row of this table that fails such a conjunct matches nothing, which an inner or left
        // join may act on before pairing rows.
        let mut on_local: Vec<Fast> = Vec::new();
        if rplan.is_none()
            && !matches!(kind, Kind::Right)
            && let Some(expr) = &join_clause.on
        {
            let mut terms = Vec::new();
            flatten_and_terms(expr, &mut terms);
            on_local = terms
                .into_iter()
                .filter_map(|t| Fast::compile(t, on.scope.as_ref())?.local(&cols))
                .collect();
        }
        let needed = needed_cols_to_mask(&plan.needed[target], width);
        let load_terms: &[&Expr<'_>] = match &rplan {
            Some(r) => &r.steps[join_idx].ti_only_terms,
            None => &q.inner_only_terms[join_idx],
        };
        let load_scope = match &rplan {
            Some(r) => &r.steps[join_idx].compact_scope,
            None => &plan.scope,
        };
        let load_idx = rplan
            .as_ref()
            .map_or(target, |r| r.steps[join_idx].compact_idx);
        let mut stats = Stats::default();
        let mut refresh = None;

        let load = |env: &mut Env<'_, '_>,
                    build: &mut StepBuild<'_>,
                    stats: &mut Stats|
         -> Result<Vec<Vec<Value>>, SqlError> {
            let (rows, timing) = load_and_filter_inner_rows(
                env.store,
                bt,
                load_idx,
                needed,
                load_terms,
                load_scope,
                env.ctx,
                env.params,
                q.collect_timing,
            )?;
            build.charge.rows(&rows)?;
            stats.scan = Some(timing);
            Ok(rows)
        };

        let op = if lateral {
            let TableSource::Derived(ref query) = join_clause.table.source else {
                return Err(SqlError::syntax(
                    "LATERAL is only supported for derived tables",
                    Some(join_clause.table.span),
                ));
            };
            let comma = (0..join_idx).rev().find(|&i| stmt.joins[i].is_comma);
            if join_type == JoinType::Right
                && let Some(comma) = comma
            {
                // Read for every row that enters the chain.
                refresh = Some(Refresh {
                    query,
                    prefix: on_clause_scope(&plan.scope, 0..=comma),
                    width: plan.scope.tables[comma + 1].col_offset,
                });
                Op::Loop(Vec::new())
            } else if join_type == JoinType::Right {
                // A RIGHT JOIN's lateral table cannot use the left side: read it once.
                let rows = execute_query_body_inner(
                    env.store,
                    query,
                    env.ctx,
                    env.params,
                    env.outer_ctx,
                    env.active_ctes,
                    env.depth + 1,
                    false,
                )?
                .rows;
                build.charge.rows(&rows)?;
                stats.scan = Some(OpTiming::from_elapsed(Duration::ZERO, rows.len() as u64, 1));
                Op::Loop(rows)
            } else {
                Op::Lateral {
                    query,
                    prefix: on_clause_scope(&plan.scope, 0..=join_idx),
                }
            }
        } else {
            match method {
                JoinAccessMethod::HashJoin {
                    keys,
                    exact_on,
                    from_where_terms,
                } => {
                    let mut rows = load(env, &mut build, &mut stats)?;
                    let float = keys.iter().any(|k| k.domain == HashJoinDomain::Float);
                    let typed_inner = !float && is_typed_table(bt);
                    let mut build_cols: Vec<usize> = keys.iter().map(|k| k.inner_col_idx).collect();
                    let mut probe_cols: Option<Vec<usize>> =
                        keys.iter().map(|k| k.outer_col_global).collect();
                    let mut typed_outer = !float
                        && probe_cols.is_some()
                        && keys.iter().all(|k| k.outer_is_schema_typed);
                    let mut typed_build = typed_inner;

                    // For the first join, hash the smaller side and drive from the other.
                    let loaded = rows.len();
                    prefilter(&mut rows, &on_local);
                    if join_idx == 0
                        && !q.preserve_order
                        && !drive_as_written
                        && matches!(kind, Kind::Inner | Kind::Right)
                        && first_chain_end > 0
                        && let Some(left) = &probe_cols
                        && (source.len() < loaded
                            || (kind == Kind::Right && source.len() == loaded))
                    {
                        let local: Vec<usize> =
                            left.iter().map(|&c| c - source_cols.start).collect();
                        let domains: Vec<HashJoinDomain> = keys.iter().map(|k| k.domain).collect();
                        if typed_outer
                            || !source
                                .iter()
                                .any(|r| slice_has_unexpected_non_null_key(r, &local, &domains))
                        {
                            let inner_probe = build_cols.iter().map(|&c| c + cols.start).collect();
                            std::mem::swap(&mut rows, &mut source);
                            probe_cols = Some(inner_probe);
                            build_cols = local;
                            std::mem::swap(&mut typed_build, &mut typed_outer);
                            stats.built_on_left = true;
                            // This step now writes the first table and the source this one.
                            if kind == Kind::Right {
                                kind = Kind::Left;
                            }
                            nulls = source_cols.clone();
                        }
                    }
                    let (step_cols, driving_cols) = if stats.built_on_left {
                        (source_cols.clone(), cols.clone())
                    } else {
                        (cols.clone(), source_cols.clone())
                    };
                    source_cols = driving_cols;
                    live = live.max(source_cols.end);
                    let subquery = join_clause.on.as_ref().is_some_and(expr_has_subquery);
                    let spill = ctx
                        .spill_arena
                        .filter(|_| build.can_spill && !subquery)
                        .map(|arena| (arena, live, kind == Kind::Right));
                    let exact = *exact_on;
                    match build.hash_op(
                        env,
                        rows,
                        keys,
                        build_cols,
                        probe_cols,
                        exact,
                        typed_build,
                        typed_outer,
                        spill,
                        &mut stats,
                    )? {
                        Ok(op) => {
                            if typed_build && typed_outer {
                                enforced.extend(from_where_terms.iter().copied());
                            }
                            steps.push(Step {
                                join_idx,
                                cols: step_cols.clone(),
                                nulls,
                                kind,
                                on,
                                filters: Vec::new(),
                                matched: Vec::new(),
                                chain: None,
                                refresh: None,
                                op,
                                stats,
                            });
                            live = live.max(cols.end);
                            continue;
                        }
                        Err(rows) => {
                            stats.fell_back = true;
                            Op::Loop(rows)
                        }
                    }
                }
                JoinAccessMethod::PrimaryEqRef {
                    outer_expr,
                    outer_col_global,
                    exact_on,
                    covering,
                    ..
                } => {
                    let pk_col = bt.schema.pk_index.expect("PrimaryEqRef has PK");
                    let exact = *exact_on && probe_terms.is_empty();
                    let anti_probe = kind == Kind::Anti && exact;
                    let needed = if exact && !reordered {
                        let without_on = collect_inner_needed_without_this_on(
                            stmt,
                            q.expanded,
                            &plan.scope,
                            join_idx,
                            target,
                        );
                        needed_cols_to_mask(&without_on, width)
                    } else {
                        needed
                    };
                    let roots = if !*covering || anti_probe {
                        env.store.resolve_fast_pk_lookup(&bt.table_name)?
                    } else {
                        None
                    };
                    Op::Pk(Box::new(PkOp {
                        table_name: &bt.table_name,
                        columns: &bt.schema.columns,
                        pk_type: bt.schema.columns[pk_col].col_type,
                        pk_col,
                        roots,
                        needed,
                        covering: *covering,
                        outer_expr,
                        outer_col: *outer_col_global,
                        exact,
                        probes: 0,
                        cache: HashMap::new(),
                        cache_bytes: 0,
                    }))
                }
                JoinAccessMethod::SecondaryRef {
                    idx_pos,
                    key_sources,
                    outer_col_global,
                    exact_on,
                    covering,
                    ..
                } => {
                    let anti_probe = match (kind, outer_col_global) {
                        (Kind::Anti, Some(outer)) if *exact_on => Some((
                            *outer,
                            env.store
                                .resolve_fast_sec_lookup(&bt.table_name, *idx_pos)?,
                        )),
                        _ => None,
                    };
                    Op::Sec(Box::new(SecOp {
                        bt,
                        idx_pos: *idx_pos,
                        key_sources,
                        needed,
                        covering: *covering,
                        anti: anti_probe,
                        prefix: Vec::with_capacity(64),
                    }))
                }
                _ => {
                    let mut rows = load(env, &mut build, &mut stats)?;
                    prefilter(&mut rows, &on_local);
                    Op::Loop(rows)
                }
            }
        };
        let matched = match &op {
            Op::Loop(rows) if kind == Kind::Right => vec![false; rows.len()],
            _ => Vec::new(),
        };
        steps.push(Step {
            join_idx,
            cols,
            nulls,
            kind,
            on,
            filters: Vec::new(),
            matched,
            op,
            chain: None,
            refresh,
            stats,
        });
        live = live.max(plan.scope.tables[target].col_offset + width);
    }

    for step in &mut steps {
        if step.kind == Kind::Right
            && let Op::Hash(hash) = &step.op
        {
            step.matched = vec![false; hash.rows.len()];
        }
    }
    for (i, &start) in chain_starts.iter().enumerate() {
        let end = chain_starts.get(i + 1).copied().unwrap_or(steps.len());
        steps[start].chain = Some(end - start - 1);
    }

    // Each WHERE conjunct runs at the first step that has all its columns, but never before
    // a RIGHT JOIN that can still NULL-extend them. Subqueries and variables stay at the end.
    let last = steps.len() - 1;
    let after_right = join_types
        .iter()
        .rposition(|t| *t == JoinType::Right)
        .unwrap_or(0);
    let mut position: Vec<usize> = vec![0; plan.scope.tables.len()];
    for (pos, &table) in plan.exec_order.iter().enumerate() {
        position[table] = pos;
    }
    let reordered_enforced = rplan.as_ref().map(|r| &r.enforced_where);
    for &(w_idx, term) in q.post_terms {
        if enforced.contains(&w_idx) || reordered_enforced.is_some_and(|e| e.contains(&w_idx)) {
            continue;
        }
        let mut tables = HashSet::new();
        let early = !q.preserve_order
            && cannot_fail(term, &plan.scope, params)
            && collect_expr_table_refs(term, &plan.scope, &mut tables, &mut Vec::new()).is_ok();
        let at = match tables.iter().map(|&t| position[t]).max() {
            Some(pos) if early => pos.saturating_sub(1).max(after_right),
            _ => last,
        };
        let filter = Cond::new(term, &plan.scope);
        steps[at].filters.push(filter);
    }

    let mut row = vec![Value::Null; plan.scope.total_cols];
    let mut flow = Flow::Continue;
    for src in source {
        env.tick()?;
        for (d, s) in row[source_cols.clone()].iter_mut().zip(src) {
            *d = s;
        }
        flow = feed(&mut steps, &mut row, env, sink)?;
        if flow == Flow::Stop {
            break;
        }
    }
    if flow == Flow::Continue {
        finish(&mut steps, first_chain_end, &mut row, env, sink)?;
    }

    if let (Some(tel), Some(start)) = (telemetry, t_start) {
        let elapsed = start.elapsed();
        if steps.iter().any(|s| !s.filters.is_empty()) {
            let kept = steps.last().map_or(0, |s| s.stats.counts.kept);
            tel.post_filter = Some(OpTiming::from_elapsed(elapsed, kept, 1));
        }
        for step in steps {
            let stats = step.stats;
            let per_probe = matches!(step.op, Op::Pk(_) | Op::Sec(_) | Op::Lateral { .. });
            tel.joins.push(JoinExecTelemetry {
                join_idx: step.join_idx,
                build_timing: stats.build,
                probe_timing: OpTiming::from_elapsed(elapsed, stats.counts.joined, 1),
                inner_scan_timing: match stats.scan {
                    Some(scan) if !per_probe => scan,
                    _ => OpTiming::from_elapsed(elapsed, stats.inner_hits, stats.probes),
                },
                built_on_left: stats.built_on_left,
                hash_distinct_keys: stats.distinct_keys,
                fell_back_to_nested_loop: stats.fell_back,
            });
        }
    }
    Ok(())
}
