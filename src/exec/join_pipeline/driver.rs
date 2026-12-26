//! How the tables of a join are read: the first one a batch at a time, the others by looking up
//! each row or by hashing the whole table.

use super::super::scan::TableFilter;
use super::super::scan::batches::{BatchScan, TableRead};
use super::*;
use crate::fast_hash::FastSet;

/// Rows in the first batch when the result needs only the first rows, and in every one otherwise.
const FIRST_BATCH_ROWS: usize = 64;
const BATCH_ROWS: usize = 4096;

/// A read that can go on where it stopped.
enum More<'e, 's> {
    Scan(BatchScan<'e, 's>),
    /// Rows in the order of an index.
    Index {
        cursor: IndexCursor,
        filter: Option<TableFilter<'e>>,
        terms: Vec<&'e Expr<'e>>,
        scope: &'e QueryScope,
    },
}

/// The rows that enter the first step.
pub(super) struct Driver<'e, 's> {
    pub(super) rows: TableRows,
    /// Reads the rows after those.
    more: Option<More<'e, 's>>,
    batch: usize,
    charge: Charge,
    /// Rows read and rows that met the conditions.
    read: u64,
    kept: u64,
    elapsed: Duration,
}

impl<'e, 's> Driver<'e, 's> {
    pub(super) fn of(rows: TableRows, ctx: EvalCtx<'_>) -> Result<Self, SqlError> {
        let mut charge = memory_charge(ctx);
        charge.add(rows.bytes())?;
        Ok(Self {
            read: rows.len() as u64,
            kept: rows.len() as u64,
            rows,
            more: None,
            batch: 0,
            charge,
            elapsed: Duration::ZERO,
        })
    }

    /// Starts to read `table`. Unless that has to be read at once, no row has been read yet.
    pub(super) fn open(
        env: &mut JoinEnv<'_, 's>,
        table: &TableRead<'e, '_>,
        first_rows: bool,
    ) -> Result<Self, SqlError> {
        let rows = TableRows::new(table.needed.iter().copied());
        let Some(more) = BatchScan::open(env.store, table, &rows)? else {
            let start = Instant::now();
            let (rows, read) = read_table(env, table, usize::MAX)?;
            let mut driver = Self::of(rows, env.ctx)?;
            driver.read = read;
            driver.elapsed = start.elapsed();
            return Ok(driver);
        };
        Ok(Self {
            rows,
            more: Some(More::Scan(more)),
            batch: if first_rows {
                FIRST_BATCH_ROWS
            } else {
                BATCH_ROWS
            },
            charge: memory_charge(env.ctx),
            read: 0,
            kept: 0,
            elapsed: Duration::ZERO,
        })
    }

    /// Reads `table` in the order of `cursor`.
    pub(super) fn in_order(cursor: IndexCursor, table: &TableRead<'e, '_>, wanted: usize) -> Self {
        let batch = wanted.clamp(1, BATCH_ROWS);
        Self {
            rows: TableRows::new(table.needed.iter().copied()),
            more: Some(More::Index {
                cursor,
                filter: table.filter(),
                terms: table.terms.to_vec(),
                scope: table.env.scope,
            }),
            batch,
            charge: memory_charge(table.env.ctx),
            read: 0,
            kept: 0,
            elapsed: Duration::ZERO,
        }
    }

    /// Reads until `rows` has at least `want` or all that are left.
    pub(super) fn fill(&mut self, env: &mut JoinEnv<'_, 's>, want: usize) -> Result<(), SqlError> {
        while self.rows.len() < want
            && let Some(more) = &mut self.more
        {
            let start = Instant::now();
            let before = self.rows.len();
            let goes_on = match more {
                More::Scan(scan) => {
                    let target = want.min(before + BATCH_ROWS);
                    let goes_on = scan.read(env.store, &mut self.rows, target)?;
                    self.read = scan.read;
                    goes_on
                }
                More::Index {
                    cursor,
                    filter,
                    terms,
                    scope,
                } => {
                    env.ctx.check_cancelled()?;
                    let may_match = |bytes: &[u8], columns: &[ColumnDef]| {
                        filter
                            .as_ref()
                            .is_none_or(|filter| filter.may_match(bytes, columns))
                    };
                    // As many entries as the rows so far needed, but not many more at once.
                    let missing = (want - before) as u64;
                    let entries = (missing * self.read / self.kept.max(1))
                        .clamp(missing, missing.max(self.read))
                        .min(BATCH_ROWS as u64);
                    let found = cursor.next_rows(env.store, Some(entries), Some(&may_match))?;
                    if found.misplaced {
                        env.misplaced = true;
                        return Err(SqlError::type_error("rows out of order", None));
                    }
                    self.read += found.read;
                    let have_passed = filter
                        .as_ref()
                        .is_some_and(|filter| filter.have_passed(found.rows.len()));
                    for row in found.rows {
                        let matches = match &filter {
                            Some(_) if have_passed => true,
                            Some(filter) => filter.matches(&row)?,
                            None => meets(env, terms, scope, &row)?,
                        };
                        if matches {
                            self.rows.push(&RowRef::values(&row))?;
                        }
                    }
                    !found.last
                }
            };
            self.kept += (self.rows.len() - before) as u64;
            if !goes_on {
                self.more = None;
            }
            self.elapsed += start.elapsed();
            self.charge.grow_to(self.rows.bytes())?;
        }
        Ok(())
    }

    /// Makes sure that there are rows. Returns `false` if there are none left.
    pub(super) fn start(&mut self, env: &mut JoinEnv<'_, 's>) -> Result<bool, SqlError> {
        if self.rows.is_empty() {
            self.fill(env, self.batch.max(1))?;
            self.batch = self.batch.saturating_mul(2).min(BATCH_ROWS);
        }
        Ok(!self.rows.is_empty())
    }

    /// Replaces the rows with the next ones. Returns `false` if there are none.
    pub(super) fn next_batch(&mut self, env: &mut JoinEnv<'_, 's>) -> Result<bool, SqlError> {
        self.rows.clear();
        self.start(env)
    }

    /// The rows, which have all been read. They no longer count as memory of the driver.
    pub(super) fn take_rows(&mut self) -> TableRows {
        self.charge.sub(usize::MAX);
        std::mem::replace(&mut self.rows, TableRows::new([]))
    }

    pub(super) fn is_done(&self) -> bool {
        self.more.is_none()
    }

    /// Time and rows of the reads, and of the rows that met the conditions.
    pub(super) fn timing(&self) -> (OpTiming, OpTiming) {
        (
            OpTiming::from_elapsed(self.elapsed, self.read, 1),
            OpTiming::from_elapsed(Duration::ZERO, self.kept, 1),
        )
    }
}

/// Whether a row of one table meets conditions that are not compiled.
fn meets(
    env: &mut JoinEnv<'_, '_>,
    terms: &[&Expr<'_>],
    scope: &QueryScope,
    row: &[Value],
) -> Result<bool, SqlError> {
    for term in terms {
        env.tick()?;
        if !env.is_true(term, scope, EvalSource::Row(row), None, "where clause")? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Reads the rows of a table that meet its conditions, until they take more than `max_bytes`, and
/// says how many rows were read for that.
pub(super) fn read_table(
    env: &mut JoinEnv<'_, '_>,
    table: &TableRead<'_, '_>,
    max_bytes: usize,
) -> Result<(TableRows, u64), SqlError> {
    let mut rows = TableRows::new(table.needed.iter().copied());
    if let Some(read) = table.read_all(env.store, &mut rows, max_bytes)? {
        return Ok((rows, read));
    }
    let width = table.bt.schema.columns.len();
    let needed = needed_cols_to_mask(table.needed, width);
    let full = execute_base_access(
        env.store,
        table.bt,
        table.method,
        needed,
        None,
        None,
        false,
        env.ctx,
    )?;
    let read = full.len() as u64;
    for row in full {
        if meets(env, table.terms, table.env.scope, &row)? {
            rows.push(&RowRef::values(&row))?;
        }
    }
    Ok((rows, read))
}

/// Fewer rows than this are always looked up when an index allows it.
const HASH_JOIN_ROWS: f64 = 1024.0;

/// For how many rows finding their matches through the index of `lookup` takes as long as reading
/// and hashing the whole table, of which `needed` columns are held. Infinite if the table would
/// take more memory than `max_bytes`.
pub(super) fn lookups_worth_a_hash(
    store: &mut QueryStore<'_>,
    bt: &BoundTable,
    lookup: &JoinAccessMethod<'_>,
    needed: usize,
    max_bytes: usize,
) -> Result<f64, SqlError> {
    // In units of reading one row in a scan and adding it to a hash table.
    const DESCENT: f64 = 2.0;
    const NEXT_ENTRY: f64 = 0.4;
    const HASH_PROBE: f64 = 0.3;
    if !bt.is_user_table() {
        return Ok(HASH_JOIN_ROWS);
    }
    let table_rows = store.estimated_row_count(&bt.table_name)? as f64;
    if table_rows * ((needed * size_of::<Value>()) as f64) > max_bytes as f64 {
        return Ok(f64::INFINITY);
    }
    let per_row = match lookup {
        JoinAccessMethod::SecondaryRef {
            idx_pos,
            is_eq_ref,
            covering,
            ..
        } => {
            let matches = if *is_eq_ref {
                1.0
            } else {
                let first = bt.schema.indexes[*idx_pos].columns[0];
                let stats = bt.table_stats.as_ref().and_then(|s| s.column_stats(first));
                stats.map_or(10.0, |s| table_rows / s.ndv.max(1) as f64)
            };
            DESCENT + matches * if *covering { NEXT_ENTRY } else { DESCENT }
        }
        _ => DESCENT,
    };
    Ok((table_rows / (per_row - HASH_PROBE)).max(HASH_JOIN_ROWS))
}

/// Whether `EXPLAIN` shows a step that has the choice as a hash join. The choice is made when the
/// rows arrive.
pub(in crate::exec) fn expects_hash(
    store: &mut QueryStore<'_>,
    stmt: &SelectStmt<'_>,
    plan: &QueryPlan<'_>,
    step: &JoinStepPlan<'_>,
    table: usize,
    first: &BaseTablePlan,
    ctx: EvalCtx<'_>,
) -> Result<bool, SqlError> {
    let stops_early = plan.first_rows.is_some()
        || stmt.order_by.is_empty() && first_rows::may_stop_early(stmt, plan);
    if step.hash.is_none() || stops_early {
        return Ok(false);
    }
    let reads_all = matches!(
        first.method,
        AccessMethod::FullScan
            | AccessMethod::CoveringPkScan
            | AccessMethod::CoveringIndexScan { .. }
    );
    let rows = bound_table_row_count(store, &plan.scope.tables[plan.exec_order[0]])?;
    if !reads_all || first.has_where && rows > BATCH_ROWS as u64 {
        return Ok(false);
    }
    let max_bytes = ctx
        .config
        .tmp_table_size
        .min(ctx.config.max_heap_table_size);
    let (bt, needed) = (&plan.scope.tables[table], plan.needed[table].len());
    let worth_a_hash = lookups_worth_a_hash(store, bt, &step.method, needed, max_bytes)?;
    Ok(rows as f64 > worth_a_hash)
}

/// The other way to find the matches of a step that looks rows up in an index: hash the table once
/// that would have been less work.
pub(super) struct Switch<'p> {
    /// Rows looked up until then.
    pub(super) after: u64,
    pub(super) bt: &'p BoundTable,
    pub(super) needed: &'p FastSet<usize>,
    pub(super) keys: &'p [HashJoinKeySpec<'p>],
    /// The keys cover the whole condition.
    pub(super) exact: bool,
    /// Conditions without which a row of the table matches nothing.
    pub(super) terms: Vec<&'p Expr<'p>>,
    pub(super) max_bytes: usize,
}

impl<'p> Switch<'p> {
    /// Returns `None` if the table takes too much memory or has a value that cannot be hashed.
    pub(super) fn hash(
        &self,
        env: &mut JoinEnv<'_, '_>,
        stats: &mut Stats,
    ) -> Result<Option<Op<'p>>, SqlError> {
        let scope = single_table_eval_scope(self.bt);
        let start = Instant::now();
        let table = TableRead {
            bt: self.bt,
            method: &AccessMethod::FullScan,
            needed: self.needed,
            terms: &self.terms,
            env: scan::Env {
                scope: &scope,
                outer: env.outer_ctx,
                ctx: env.ctx,
                params: env.params,
            },
        };
        let (rows, read) = read_table(env, &table, self.max_bytes)?;
        if rows.bytes() > self.max_bytes {
            return Ok(None);
        }
        let mut build = StepBuild {
            collect_timing: true,
            charge: memory_charge(env.ctx),
            tmp_limit: self.max_bytes,
            can_spill: false,
        };
        build.charge.add(rows.bytes())?;
        let hash = HashSide::new(self.bt, self.keys);
        // Without room for a table, the lookups go on.
        let domains: Vec<HashJoinDomain> = self.keys.iter().map(|k| k.domain).collect();
        let table_bytes = HashJoinTable::estimated_bytes(&domains, rows.len());
        if build.charge.add(table_bytes).is_err() {
            return Ok(None);
        }
        build.charge.sub(table_bytes);
        let scan = OpTiming::from_elapsed(start.elapsed(), read, 1);
        let op = build.hash_op(env, rows, self.keys, hash, self.exact, None, stats)?;
        Ok(op.ok().map(|mut op| {
            if let Op::Hash(hash) = &mut op {
                hash.memory = Some(build.charge);
            }
            stats.scan = Some(scan);
            op
        }))
    }
}
