//! Push-based join executor.
//!
//! Joined rows are not stored between join steps. A source row is written into one row buffer;
//! each step writes its table's columns into the same buffer and hands it to the next step,
//! depth first, so rows arrive in nested-loop order. What happens to a finished row is up to a
//! [`Sink`]. Only join inputs, and what a sink has to keep, are held in memory, and both are
//! charged to the statement's memory limit.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::ops::Range;

pub(super) use self::driver::expects_hash;
use self::driver::{Driver, Switch, lookups_worth_a_hash, read_table};
use super::ordered::IndexCursor;
use super::scan::RowRef;
use super::scan::batches::{TableRead, TableRows, write_columns};
use super::*;
use crate::fast_hash::{FastMap, FastSet};
use crate::hash_join::canonicalize_hash_key_from_slice;
use crate::spill::GracePartitions;

mod driver;
mod sinks;
pub(super) use sinks::{CollectSink, GroupSink, ProjectSink};

/// Whether the producer should keep going.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Flow {
    Continue,
    Stop,
}

/// Consumer of joined rows.
pub(super) trait Sink {
    fn push(&mut self, env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<Flow, SqlError>;

    /// True when only the number of rows matters, so [`Sink::add`] may replace `push`.
    fn counts_only(&self) -> bool {
        false
    }

    fn add(&mut self, _rows: usize) {}
}

/// Everything expression evaluation and table access need while rows flow.
pub(super) struct JoinEnv<'e, 's> {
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
    /// The join was given up because its first rows may not be in the order of the index.
    pub(super) misplaced: bool,
}

impl<'e, 's> JoinEnv<'e, 's> {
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

/// A condition on a joined row, compiled if it has a compiled form.
struct Cond<'p> {
    expr: &'p Expr<'p>,
    compiled: Option<scan::RowFilter<'p>>,
    env: scan::Env<'p>,
}

impl<'p> Cond<'p> {
    fn new(expr: &'p Expr<'p>, env: scan::Env<'p>) -> Self {
        Self {
            expr,
            compiled: scan::Compiler::new(env).filter(None, &[expr]),
            env,
        }
    }

    #[inline]
    fn passes(
        &self,
        env: &mut JoinEnv<'_, '_>,
        row: &[Value],
        clause: &str,
    ) -> Result<bool, SqlError> {
        match &self.compiled {
            Some(filter) => filter.matches(&RowRef::values(row), &self.env),
            None => env.is_true(
                self.expr,
                self.env.scope,
                EvalSource::Row(row),
                None,
                clause,
            ),
        }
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
    scope: &'p QueryScope,
}

impl On<'_> {
    fn is_empty(&self) -> bool {
        self.using.is_none() && self.terms.is_empty()
    }

    #[inline]
    fn matches(&self, env: &mut JoinEnv<'_, '_>, row: &[Value]) -> Result<bool, SqlError> {
        if let Some(using) = self.using {
            return eval_join_using_cond(using, row, env.ctx);
        }
        for term in &self.terms {
            if !term.passes(env, row, "on clause")? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct HashOp<'p> {
    /// Rows of this step's table.
    rows: TableRows,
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
    /// For the rows, if they were read while others were already joined.
    memory: Option<Charge>,
}

struct PkOp<'p> {
    table_name: &'p str,
    schema: &'p TableSchema,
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
    cache: FastMap<Vec<u8>, Option<Vec<Value>>>,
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
    /// The outer column that the index column has to equal, if that is the whole condition.
    outer_col: Option<usize>,
    prefix: Vec<u8>,
    /// Room for what the index has for one incoming row, if it has all that is needed.
    entries: Option<TableRows>,
    memory: Charge,
}

impl SecOp<'_> {
    /// Sets the key to look for. Returns whether there can be a row with it, and whether every
    /// row that has it meets the join condition.
    fn set_key(
        &mut self,
        on: &On<'_>,
        row: &[Value],
        env: &mut JoinEnv<'_, '_>,
    ) -> Result<(bool, bool), SqlError> {
        let schema = &self.bt.schema;
        let index = &schema.indexes[self.idx_pos];
        if let Some(outer) = self.outer_col {
            let value = &row[outer];
            if matches!(value, Value::Null) {
                return Ok((false, true));
            }
            let column = &schema.columns[index.columns[0]];
            if encode_sec_prefix_val(&mut self.prefix, column, value) {
                // The key of a text need not be all of it.
                return Ok((true, column.col_type.is_integer()));
            }
        }
        self.prefix.clear();
        for (k, source) in self.key_sources.iter().enumerate() {
            let col = &schema.columns[index.columns[k]];
            let value = match source {
                JoinKeySource::ConstVal(v) => v.clone(),
                JoinKeySource::OuterExpr(expr) => {
                    let (ctx, params) = (env.ctx, env.params);
                    let mut sq = env.sq();
                    let value = eval_expr_with_upsert(
                        expr,
                        Some(on.scope),
                        EvalSource::Row(row),
                        None,
                        ctx,
                        params,
                        "on clause",
                        None,
                        Some(&mut sq),
                    )?;
                    match classify_bound_const(col.col_type, &value, env.ctx, expr.span)? {
                        BoundConst::Exact(v) => v,
                        _ => return Ok((false, false)),
                    }
                }
            };
            if encode_index_col(&mut self.prefix, col, &value).is_err() {
                return Ok((false, false));
            }
        }
        Ok((true, false))
    }

    /// Reads the index entries that have the key into `entries`, which are given.
    fn read_entries(
        &mut self,
        entries: &mut TableRows,
        env: &mut JoinEnv<'_, '_>,
    ) -> Result<(), SqlError> {
        entries.clear();
        let QueryStore::Persistent { store, overlay, .. } = &mut *env.store else {
            return Err(SqlError::storage("index entries of a table in memory"));
        };
        let end = next_prefix_key(&self.prefix);
        let mut failure = None;
        store.visit_index_rows(
            *overlay,
            &self.bt.table_name,
            self.idx_pos,
            Some(&self.prefix),
            true,
            end.as_deref(),
            false,
            None,
            &mut |row| {
                let read = entries.push(&RowRef::values(row)).and_then(|()| {
                    if entries.len().is_multiple_of(256) {
                        env.ctx.check_cancelled()?;
                    }
                    self.memory.grow_to(entries.bytes())
                });
                failure = read.err();
                Ok(failure.is_none())
            },
        )?;
        failure.map_or(Ok(()), Err)
    }
}

/// Hash join whose build side went to disk: probe rows are partitioned as they arrive and
/// joined partition by partition once the input is complete.
struct GraceOp<'a> {
    parts: GracePartitions<'a>,
    /// Columns of this step's table that its rows hold.
    columns: Vec<usize>,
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
    Loop(TableRows),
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
    starts_left_pair: bool,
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
    /// Set while rows are looked up in an index and hashing the table is another way.
    switch: Option<Box<Switch<'p>>>,
    stats: Stats,
}

struct Refresh<'p> {
    query: &'p QueryBody<'p>,
    prefix: ScopeRef<'p>,
    /// Columns of the tables before the comma.
    width: usize,
    /// For the rows that were read last.
    memory: Charge,
}

/// Re-reads the lateral tables of a comma chain for the row about to enter it.
fn refresh_chain(
    steps: &mut [Step<'_>],
    row: &[Value],
    env: &mut JoinEnv<'_, '_>,
) -> Result<(), SqlError> {
    for step in steps {
        let Some(refresh) = &mut step.refresh else {
            continue;
        };
        let outer = OuterCtx {
            scope: refresh.prefix.as_ref(),
            src: EvalSource::Row(&row[..refresh.width]),
            parent: env.outer_ctx,
        };
        let rows = derived::execute(
            env.store,
            refresh.query,
            env.ctx,
            env.params,
            Some(&outer),
            env.active_ctes,
            env.depth + 1,
        )?
        .rows;
        refresh.memory = memory_charge(env.ctx);
        refresh.memory.rows(&rows)?;
        step.stats.inner_hits += rows.len() as u64;
        step.matched = vec![false; rows.len()];
        step.op = Op::Loop(TableRows::of(rows, step.cols.len()));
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
    env: &mut JoinEnv<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    counts.joined += 1;
    for filter in filters {
        if !filter.passes(env, row, "where clause")? {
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
    env: &mut JoinEnv<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    let Some((step, rest)) = steps.split_first_mut() else {
        return sink.push(env, row);
    };
    if !step.starts_left_pair {
        return probe_step(step, rest, row, env, sink);
    }

    // Only complete pairs count. Check the second step before WHERE filters
    // so filtering out a real match cannot manufacture a NULL row.
    let before = rest[0].stats.counts.joined;
    let flow = probe_step(step, rest, row, env, sink)?;
    if flow == Flow::Stop || rest[0].stats.counts.joined != before {
        return Ok(flow);
    }
    let (second, tail) = rest.split_first_mut().unwrap();
    set_null(&mut row[step.cols.start..second.cols.end]);
    emit(
        &second.filters,
        &mut second.stats.counts,
        tail,
        row,
        env,
        sink,
    )
}

fn probe_step<'p>(
    step: &mut Step<'p>,
    rest: &mut [Step<'p>],
    row: &mut [Value],
    env: &mut JoinEnv<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    if step
        .switch
        .as_ref()
        .is_some_and(|s| step.stats.probes >= s.after)
        && let Some(switch) = step.switch.take()
        && let Some(op) = switch.hash(env, &mut step.stats)?
    {
        step.op = op;
    }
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
                    write_columns(rows.columns(), cand, &mut row[cols.clone()]);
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
                        on.scope,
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
                    write_columns(hash.rows.columns(), cand, &mut row[cols.clone()]);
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
                    hash.rows.write(i, &mut row[cols.clone()]);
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
            } else if let (true, meets_condition) = sec.set_key(on, row, env)? {
                let nothing = On {
                    using: None,
                    terms: Vec::new(),
                    scope: on.scope,
                };
                let on = if meets_condition { &nothing } else { &*on };
                if let Some(mut entries) = sec.entries.take() {
                    sec.read_entries(&mut entries, env)?;
                    stats.inner_hits += entries.len() as u64;
                    let entries = sec.entries.insert(entries);
                    if unfiltered && meets_condition && matches!(kind, Kind::Inner | Kind::Left) {
                        found = !entries.is_empty();
                        stats.counts.add_unfiltered(entries.len());
                        sink.add(entries.len());
                    } else {
                        for i in 0..entries.len() {
                            entries.write(i, &mut row[cols.clone()]);
                            candidate!(0, on);
                        }
                    }
                } else {
                    let hits = sec_lookup(sec, env)?;
                    stats.inner_hits += hits.len() as u64;
                    for cand in &hits {
                        assign(&mut row[cols.clone()], cand);
                        candidate!(0, on);
                    }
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
                super::lateral_rows(
                    env.store,
                    query,
                    env.ctx,
                    env.params,
                    &outer,
                    env.active_ctes,
                    env.depth + 1,
                )?
            };
            let mut memory = memory_charge(env.ctx);
            memory.rows(&lateral_rows)?;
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
    env: &mut JoinEnv<'_, '_>,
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
    env: &mut JoinEnv<'_, '_>,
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
    env: &mut JoinEnv<'_, '_>,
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
                .pk_get_by_roots_projected(roots, pk.schema, key, pk.needed)?,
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
            Some(on.scope),
            EvalSource::Row(row),
            None,
            ctx,
            params,
            "on clause",
            None,
            Some(&mut sq),
        )?;
        classify_bound_const(pk.pk_type, &value, env.ctx, pk.outer_expr.span)?
    };
    let BoundConst::Exact(value) = bound else {
        return Ok(None);
    };
    let Ok(raw) = encode_raw_pk_val(&pk.schema.columns[pk.pk_col], &value) else {
        return Ok(None);
    };
    let found = if pk.covering {
        env.store
            .pk_range(pk.table_name, Some(&raw), true, Some(&raw), true, true)?
            .into_iter()
            .next()
    } else if let Some(roots) = pk.roots {
        env.store
            .pk_get_by_roots_projected(roots, pk.schema, &raw, pk.needed)?
    } else {
        env.store.pk_get_projected(pk.table_name, &raw, pk.needed)?
    };
    Ok(found.map(Cow::Owned))
}

/// The inner rows of a secondary-index probe.
fn sec_lookup(sec: &SecOp<'_>, env: &mut JoinEnv<'_, '_>) -> Result<Vec<Vec<Value>>, SqlError> {
    let end = next_prefix_key(&sec.prefix);
    env.store.sec_range_projected(
        &sec.bt.table_name,
        sec.idx_pos,
        Some(&sec.prefix),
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
    env: &mut JoinEnv<'_, '_>,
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
        for i in 0..rows.len() {
            env.tick()?;
            if std::mem::replace(&mut step.matched[i], false) {
                continue;
            }
            set_null(&mut row[step.nulls.clone()]);
            rows.write(i, &mut row[step.cols.clone()]);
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
    /// Columns of this step's table that its rows hold.
    columns: &'x [usize],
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
        env: &mut JoinEnv<'_, '_>,
        sink: &mut dyn Sink,
    ) -> Result<Flow, SqlError> {
        emit(self.filters, self.counts, rest, row, env, sink)
    }

    fn unmatched_build(
        &mut self,
        build: &[Value],
        rest: &mut [Step<'_>],
        row: &mut [Value],
        env: &mut JoinEnv<'_, '_>,
        sink: &mut dyn Sink,
    ) -> Result<Flow, SqlError> {
        set_null(&mut row[self.nulls.clone()]);
        write_columns(self.columns, build, &mut row[self.cols.clone()]);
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
        env: &mut JoinEnv<'_, '_>,
        sink: &mut dyn Sink,
    ) -> Result<Flow, SqlError> {
        let (build_cols, probe_cols, domains) = keys;
        let ctx = env.ctx;
        while let Some(part) = parts.next_partition(mem_limit, &mut || ctx.check_cancelled())? {
            let mut charge = memory_charge(ctx);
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
                        let build = &part.build_rows[i];
                        write_columns(self.columns, build, &mut row[self.cols.clone()]);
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
    env: &mut JoinEnv<'_, '_>,
    sink: &mut dyn Sink,
) -> Result<Flow, SqlError> {
    let Op::Grace(grace) = &mut step.op else {
        return Ok(Flow::Continue);
    };
    let mut join = GraceJoin {
        cols: step.cols.clone(),
        columns: &grace.columns,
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
    /// The driving table's rows come in the order of the result.
    pub(super) keep_order: bool,
    /// The sink is likely to stop after the first rows.
    pub(super) first_rows: bool,
    /// The conditions on the first table alone, for the case that it is read here.
    pub(super) base_terms: &'q [&'q Expr<'q>],
    pub(super) collect_timing: bool,
}

/// What `run_join` needs to build one step.
struct StepBuild {
    collect_timing: bool,
    charge: Charge,
    tmp_limit: usize,
    /// Spilling would break a RIGHT chain that is replayed for every preceding row.
    can_spill: bool,
}

impl StepBuild {
    /// Hash-join operator for `keys`, or `None` when the table holds a value the hash cannot
    /// represent. `rows` belong to this step; `probe_cols` point into the incoming row.
    #[allow(clippy::too_many_arguments)]
    fn hash_op<'p>(
        &mut self,
        env: &mut JoinEnv<'_, '_>,
        rows: TableRows,
        keys: &'p [HashJoinKeySpec<'p>],
        side: HashSide,
        exact: bool,
        spill: Option<(&'p SpillArena, usize, bool)>,
        stats: &mut Stats,
    ) -> Result<Result<Op<'p>, TableRows>, SqlError> {
        let HashSide {
            build_cols,
            probe_cols,
            typed_build,
            typed_probe,
        } = side;
        // Where the rows have the key.
        let build_cols: Vec<usize> = build_cols
            .into_iter()
            .map(|c| rows.position(c).expect("key columns are read"))
            .collect();
        let domains: Vec<HashJoinDomain> = keys.iter().map(|k| k.domain).collect();
        let ctx = env.ctx;
        if let Some((arena, live, keep_unkeyed)) = spill
            && typed_build
            && typed_probe
            && let Some(probe_cols) = probe_cols.clone()
            && rows.bytes() > self.tmp_limit
        {
            let start = self.collect_timing.then(Instant::now);
            let mut unkeyed = Vec::new();
            let bytes = rows.bytes();
            let columns = rows.columns().to_vec();
            let parts = GracePartitions::new(
                arena,
                rows.into_rows(),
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
                columns,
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
        for i in 0..rows.len() {
            let cand = rows.row(i);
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
            memory: None,
        }))))
    }
}

fn is_typed_table(bt: &BoundTable) -> bool {
    matches!(
        bt.source,
        BoundTableSource::UserTable | BoundTableSource::VirtualTable
    )
}

/// Which columns of a hash join are compared.
struct HashSide {
    /// Columns of the hashed table.
    build_cols: Vec<usize>,
    /// Columns of the incoming row, or `None` when the keys are expressions.
    probe_cols: Option<Vec<usize>>,
    /// Every value has the type its column declares.
    typed_build: bool,
    typed_probe: bool,
}

impl HashSide {
    /// For hashing the table that the keys call the inner one.
    fn new(bt: &BoundTable, keys: &[HashJoinKeySpec<'_>]) -> Self {
        let float = keys
            .iter()
            .any(|k| matches!(k.domain, HashJoinDomain::Float | HashJoinDomain::Numeric));
        let probe_cols: Option<Vec<usize>> = keys.iter().map(|k| k.outer_col_global).collect();
        Self {
            build_cols: keys.iter().map(|k| k.inner_col_idx).collect(),
            typed_build: !float && is_typed_table(bt),
            typed_probe: !float
                && probe_cols.is_some()
                && keys.iter().all(|k| k.outer_is_schema_typed),
            probe_cols,
        }
    }
}

/// Where the rows of the first table come from.
pub(super) enum Source {
    /// They have been read, and meet the conditions on that table.
    Rows(Vec<Vec<Value>>),
    /// The table, by the planned method.
    Table,
    /// An index that has them in the order of the result.
    Index(IndexCursor),
}

/// Joins the planned tables and pushes every joined row into `sink`.
///
/// Rows that have been read are only given if the join is not reordered.
pub(super) fn run_join<'q>(
    env: &mut JoinEnv<'_, '_>,
    q: &JoinQuery<'q>,
    source: Source,
    sink: &mut dyn Sink,
    telemetry: Option<&mut QueryExecTelemetry>,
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
            for method in planned.hash.iter_mut().chain([&mut planned.method]) {
                match method {
                    JoinAccessMethod::HashJoin { keys, .. } => {
                        for key in keys {
                            canonical(&mut key.outer_col_global);
                        }
                    }
                    JoinAccessMethod::PrimaryEqRef {
                        outer_col_global, ..
                    }
                    | JoinAccessMethod::SecondaryRef {
                        outer_col_global, ..
                    } => canonical(outer_col_global),
                    JoinAccessMethod::NestedLoopScan => {}
                }
            }
            reordered_methods.push(planned);
        }
    } else {
        rplan = None;
    }

    let t_start = q.collect_timing.then(Instant::now);
    let t0 = plan.exec_order.first().copied().unwrap_or(0);
    let t0_bt = &plan.scope.tables[t0];
    let mut source_cols = t0_bt.col_offset..t0_bt.col_offset + t0_bt.schema.columns.len();

    // Scopes of a single table, for conditions on that table alone.
    let (first_scope, streamed_scope) = (OnceCell::new(), OnceCell::new());
    let first_env = scan::Env {
        scope: &plan.scope,
        outer: env.outer_ctx,
        ctx,
        params,
    };
    let mut driver = match source {
        Source::Rows(rows) => Driver::of(TableRows::of(rows, source_cols.len()), ctx)?,
        source => {
            let (method, terms, scope) = match &rplan {
                Some(rplan) => (
                    &rplan.driving_plan.method,
                    rplan.driving_terms.as_slice(),
                    first_scope.get_or_init(|| single_table_eval_scope(t0_bt)),
                ),
                None => (&plan.base.method, q.base_terms, &plan.scope),
            };
            // An index that has all columns is read as a whole.
            let method = match method {
                AccessMethod::CoveringIndexScan { .. } if q.first_rows => &AccessMethod::FullScan,
                _ => method,
            };
            let table = TableRead {
                bt: t0_bt,
                method,
                needed: &plan.needed[t0],
                terms,
                env: scan::Env { scope, ..first_env },
            };
            match (source, &plan.first_rows) {
                (Source::Index(cursor), Some(first)) => {
                    Driver::in_order(cursor, &table, first.wanted)
                }
                _ => Driver::open(env, &table, q.first_rows)?,
            }
        }
    };
    let filtered_source = rplan
        .as_ref()
        .map_or(!q.base_terms.is_empty(), |r| !r.driving_terms.is_empty());
    let started = driver.start(env)?;

    let join_types: Vec<JoinType> = if reordered {
        vec![JoinType::Inner; stmt.joins.len()]
    } else {
        plan.joins.iter().map(|s| s.join_type).collect()
    };
    let has_right = join_types.contains(&JoinType::Right);
    // Nothing can come out: do not read (or lock) the other tables.
    if !started && !has_right {
        if let Some(tel) = telemetry {
            let planned_hash = |step: usize| {
                let planned = if reordered {
                    &reordered_methods[step]
                } else {
                    &plan.joins[step]
                };
                matches!(planned.method, JoinAccessMethod::HashJoin { .. })
            };
            record_source(tel, &driver, filtered_source);
            for join_idx in 0..stmt.joins.len() {
                tel.joins.push(JoinExecTelemetry {
                    join_idx,
                    build_timing: None,
                    probe_timing: OpTiming::from_elapsed(Duration::ZERO, 0, 1),
                    inner_scan_timing: OpTiming::default(),
                    built_on_left: false,
                    hash_distinct_keys: 0,
                    fell_back_to_nested_loop: false,
                    hashed: planned_hash(join_idx),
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
        charge: memory_charge(ctx),
        tmp_limit,
        can_spill: chain_starts.is_empty() && !q.preserve_order,
    };
    let mut enforced: FastSet<usize> = FastSet::default();
    let where_env = scan::Env {
        scope: &plan.scope,
        outer: env.outer_ctx,
        ctx,
        params,
    };
    // What each ON clause sees.
    let on_scopes: Vec<ScopeRef<'_>> = (0..stmt.joins.len())
        .map(|join_idx| match (&rplan, &stmt.joins[join_idx].on) {
            (None, Some(_)) => {
                let chain_start = plan.joins[join_idx].on_chain_start;
                on_clause_scope(&plan.scope, chain_start..=join_idx + 1)
            }
            _ => ScopeRef::Borrowed(&plan.scope),
        })
        .collect();
    let mut steps: Vec<Step<'_>> = Vec::with_capacity(stmt.joins.len());
    let mut live = source_cols.end;
    // About how many rows are going to be joined with each table.
    let source_rows = if driver.is_done() {
        driver.rows.len() as f64
    } else if q.first_rows || filtered_source || !t0_bt.is_user_table() {
        0.0
    } else {
        env.store.estimated_row_count(&t0_bt.table_name)? as f64
    };
    // The first table while the rows of the second one are driving.
    let mut hashed_source = None;

    for join_idx in 0..stmt.joins.len() {
        let (target, planned) = match &rplan {
            Some(r) => (
                r.steps[join_idx].orig_table_idx,
                &reordered_methods[join_idx],
            ),
            None => (join_idx + 1, &plan.joins[join_idx]),
        };
        let bt = &plan.scope.tables[target];
        let needed = &plan.needed[target];
        let worth_a_hash = match &planned.hash {
            Some(_) if !q.preserve_order => {
                lookups_worth_a_hash(env.store, bt, &planned.method, needed.len(), tmp_limit)?
            }
            _ => f64::INFINITY,
        };
        let method = match &planned.hash {
            Some(hash) if source_rows > worth_a_hash => hash,
            _ => &planned.method,
        };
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
        let starts_left_pair = join_clause.starts_left_pair;
        let in_pair =
            starts_left_pair || (join_idx > 0 && stmt.joins[join_idx - 1].starts_left_pair);
        let anti = !in_pair
            && join_type == JoinType::Left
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
            JoinType::Left if in_pair => Kind::Inner,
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
        let probes = matches!(
            method,
            JoinAccessMethod::PrimaryEqRef { .. } | JoinAccessMethod::SecondaryRef { .. }
        );
        let probe_terms: &[&Expr<'_>] = match &rplan {
            Some(r) if probes => &r.steps[join_idx].ti_only_terms,
            _ => &[],
        };
        let on_env = scan::Env {
            scope: on_scopes[join_idx].as_ref(),
            ..where_env
        };
        let on = match &rplan {
            Some(r) => On {
                using: None,
                terms: r.steps[join_idx]
                    .ready_join_terms
                    .iter()
                    .chain(probe_terms)
                    .map(|&t| Cond::new(t, on_env))
                    .collect(),
                scope: on_env.scope,
            },
            None => On {
                using: plan.scope.using_conds[join_idx].as_ref(),
                terms: join_clause
                    .on
                    .iter()
                    .map(|e| Cond::new(e, on_env))
                    .collect(),
                scope: on_env.scope,
            },
        };
        let needed_mask = needed_cols_to_mask(needed, width);
        let mut load_terms: Vec<&Expr<'_>> = match &rplan {
            Some(r) => r.steps[join_idx].ti_only_terms.clone(),
            None => q.inner_only_terms[join_idx].clone(),
        };
        // A row of this table that fails an ON conjunct on that table alone matches nothing,
        // which an inner or left join may act on before pairing rows.
        if rplan.is_none()
            && kind != Kind::Right
            && let Some(expr) = &join_clause.on
        {
            let mut terms = Vec::new();
            flatten_and_terms(expr, &mut terms);
            load_terms.extend(terms.into_iter().filter(|term| {
                let mut tables = FastSet::default();
                collect_expr_table_refs(term, on_env.scope, &mut tables, &mut Vec::new()).is_ok()
                    && tables.iter().eq([&target])
                    && cannot_fail(term, on_env.scope, params)
            }));
        }
        // WHERE conjuncts on this table alone are kept for joined rows when it is planned for
        // lookups. Reading all of it applies them first.
        if !in_pair
            && rplan.is_none()
            && kind == Kind::Inner
            && !has_right
            && !probes
            && planned.hash.is_some()
        {
            for &(w_idx, term) in q.post_terms {
                let mut tables = FastSet::default();
                if cannot_fail(term, &plan.scope, params)
                    && collect_expr_table_refs(term, &plan.scope, &mut tables, &mut Vec::new())
                        .is_ok()
                    && tables.iter().eq([&target])
                {
                    load_terms.push(term);
                    enforced.insert(w_idx);
                }
            }
        }
        let mut stats = Stats::default();
        let mut refresh = None;

        let load = |env: &mut JoinEnv<'_, '_>,
                    build: &mut StepBuild,
                    stats: &mut Stats|
         -> Result<TableRows, SqlError> {
            let start = Instant::now();
            let scope = single_table_eval_scope(bt);
            let table = TableRead {
                bt,
                method: &AccessMethod::FullScan,
                needed,
                terms: &load_terms,
                env: scan::Env {
                    scope: &scope,
                    ..first_env
                },
            };
            let (rows, _) = read_table(env, &table, usize::MAX)?;
            build.charge.add(rows.bytes())?;
            stats.scan = Some(OpTiming::from_elapsed(
                start.elapsed(),
                rows.len() as u64,
                1,
            ));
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
                    memory: memory_charge(ctx),
                });
                Op::Loop(TableRows::new([]))
            } else if join_type == JoinType::Right {
                // A RIGHT JOIN's lateral table cannot use the left side: read it once.
                let rows = derived::execute(
                    env.store,
                    query,
                    env.ctx,
                    env.params,
                    env.outer_ctx,
                    env.active_ctes,
                    env.depth + 1,
                )?
                .rows;
                build.charge.rows(&rows)?;
                stats.scan = Some(OpTiming::from_elapsed(Duration::ZERO, rows.len() as u64, 1));
                Op::Loop(TableRows::of(rows, width))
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
                    let mut side = HashSide::new(bt, keys);
                    // For the first join, hash the smaller side and drive from the other.
                    let mut rows = None;
                    if join_idx == 0
                        && !in_pair
                        && !q.preserve_order
                        && !q.keep_order
                        && !q.first_rows
                        && matches!(kind, Kind::Inner | Kind::Right)
                        && first_chain_end > 0
                        && let Some(left) = &side.probe_cols
                    {
                        let inner_rows = if bt.is_user_table() {
                            env.store.estimated_row_count(&bt.table_name)?
                        } else {
                            bound_table_row_count(env.store, bt)?
                        } as usize;
                        if source_rows <= inner_rows as f64 {
                            driver.fill(env, inner_rows + 1)?;
                        }
                        let local: Vec<usize> = left
                            .iter()
                            .filter_map(|&c| driver.rows.position(c - source_cols.start))
                            .collect();
                        let domains: Vec<HashJoinDomain> = keys.iter().map(|k| k.domain).collect();
                        if driver.is_done()
                            && driver.rows.len() <= inner_rows
                            && (side.typed_probe
                                || !driver.rows.iter().any(|r| {
                                    slice_has_unexpected_non_null_key(r, &local, &domains)
                                }))
                        {
                            side = HashSide {
                                probe_cols: Some(
                                    side.build_cols.iter().map(|&c| c + cols.start).collect(),
                                ),
                                build_cols: left.iter().map(|&c| c - source_cols.start).collect(),
                                typed_build: side.typed_probe,
                                typed_probe: side.typed_build,
                            };
                            let scope = streamed_scope.get_or_init(|| single_table_eval_scope(bt));
                            let table = TableRead {
                                bt,
                                method: &AccessMethod::FullScan,
                                needed,
                                terms: &load_terms,
                                env: scan::Env { scope, ..first_env },
                            };
                            let streamed = Driver::open(env, &table, false)?;
                            let mut first = std::mem::replace(&mut driver, streamed);
                            let taken = first.take_rows();
                            build.charge.add(taken.bytes())?;
                            rows = Some(taken);
                            hashed_source = Some(first);
                            stats.built_on_left = true;
                            // This step now writes the first table and the source this one.
                            if kind == Kind::Right {
                                kind = Kind::Left;
                            }
                            nulls = source_cols.clone();
                        }
                    }
                    let rows = match rows {
                        Some(rows) => rows,
                        None => load(env, &mut build, &mut stats)?,
                    };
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
                        .filter(|_| !in_pair && build.can_spill && !q.first_rows && !subquery)
                        .map(|arena| (arena, live, kind == Kind::Right));
                    let typed = side.typed_build && side.typed_probe;
                    match build.hash_op(env, rows, keys, side, *exact_on, spill, &mut stats)? {
                        Ok(op) => {
                            if typed {
                                enforced.extend(from_where_terms.iter().copied());
                            }
                            steps.push(Step {
                                starts_left_pair,
                                join_idx,
                                cols: step_cols.clone(),
                                nulls,
                                kind,
                                on,
                                filters: Vec::new(),
                                matched: Vec::new(),
                                chain: None,
                                refresh: None,
                                switch: None,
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
                        let mut without_on = collect_inner_needed_without_this_on(
                            stmt,
                            q.expanded,
                            &plan.scope,
                            join_idx,
                            target,
                        );
                        expand_virtual_needed_cols(&mut without_on, &bt.schema);
                        needed_cols_to_mask(&without_on, width)
                    } else {
                        needed_mask
                    };
                    let roots = if !*covering || anti_probe {
                        env.store.resolve_fast_pk_lookup(&bt.table_name)?
                    } else {
                        None
                    };
                    Op::Pk(Box::new(PkOp {
                        table_name: &bt.table_name,
                        schema: &bt.schema,
                        pk_type: bt.schema.columns[pk_col].col_type,
                        pk_col,
                        roots,
                        needed,
                        covering: *covering,
                        outer_expr,
                        outer_col: *outer_col_global,
                        exact,
                        probes: 0,
                        cache: FastMap::default(),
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
                    let unchanged = env
                        .store
                        .snapshot_change_flags(&bt.table_name)?
                        .is_none_or(|(_, has_local, has_history, _)| !has_local && !has_history);
                    let reads_entries = *covering
                        && unchanged
                        && !read_log::recording()
                        && matches!(env.store, QueryStore::Persistent { .. })
                        && key_elsewhere(&bt.table_name).is_none()
                        && !bt.schema.has_virtual_column();
                    Op::Sec(Box::new(SecOp {
                        bt,
                        idx_pos: *idx_pos,
                        key_sources,
                        needed: needed_mask,
                        covering: *covering,
                        anti: anti_probe,
                        outer_col: outer_col_global.filter(|_| *exact_on && probe_terms.is_empty()),
                        prefix: Vec::with_capacity(64),
                        entries: reads_entries.then(|| TableRows::new(needed.iter().copied())),
                        memory: memory_charge(ctx),
                    }))
                }
                _ => Op::Loop(load(env, &mut build, &mut stats)?),
            }
        };
        let matched = match &op {
            Op::Loop(rows) if kind == Kind::Right => vec![false; rows.len()],
            _ => Vec::new(),
        };
        let switch = match (&planned.hash, &op) {
            (Some(JoinAccessMethod::HashJoin { keys, exact_on, .. }), Op::Pk(_) | Op::Sec(_))
                if worth_a_hash.is_finite() =>
            {
                Some(Box::new(Switch {
                    after: worth_a_hash as u64,
                    bt,
                    needed,
                    keys,
                    exact: *exact_on && probe_terms.is_empty(),
                    terms: load_terms,
                    max_bytes: tmp_limit,
                }))
            }
            _ => None,
        };
        steps.push(Step {
            starts_left_pair,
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
            switch,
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
        let mut tables = FastSet::default();
        let early = !q.preserve_order
            && cannot_fail(term, &plan.scope, params)
            && collect_expr_table_refs(term, &plan.scope, &mut tables, &mut Vec::new()).is_ok();
        let at = match tables.iter().map(|&t| position[t]).max() {
            Some(pos) if early => pos.saturating_sub(1).max(after_right),
            _ => last,
        };
        let at = if steps[at].starts_left_pair {
            at + 1
        } else {
            at
        };
        let filter = Cond::new(term, where_env);
        steps[at].filters.push(filter);
    }

    let mut row = vec![Value::Null; plan.scope.total_cols];
    let mut flow = Flow::Continue;
    // The rows of a table that took the place of the first one are still to be read.
    let mut goes_on = driver.start(env)?;
    'rows: while goes_on {
        for i in 0..driver.rows.len() {
            env.tick()?;
            driver.rows.take(i, &mut row[source_cols.clone()]);
            flow = feed(&mut steps, &mut row, env, sink)?;
            if flow == Flow::Stop {
                break 'rows;
            }
        }
        goes_on = driver.next_batch(env)?;
    }
    if flow == Flow::Continue {
        finish(&mut steps, first_chain_end, &mut row, env, sink)?;
    }

    if let (Some(tel), Some(start)) = (telemetry, t_start) {
        let elapsed = start.elapsed();
        if let Some(first) = &hashed_source {
            steps[0].stats.scan = Some(driver.timing().1);
            record_source(tel, first, filtered_source);
        } else {
            record_source(tel, &driver, filtered_source);
        }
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
                hashed: matches!(step.op, Op::Hash(_) | Op::Grace(_)),
            });
        }
    }
    Ok(())
}

/// Notes how the first table was read, if that was done here.
fn record_source(tel: &mut QueryExecTelemetry, source: &Driver<'_, '_>, filtered: bool) {
    let (read, kept) = source.timing();
    tel.base_scan = read;
    if filtered {
        tel.base_filter = Some(kept);
    }
}
