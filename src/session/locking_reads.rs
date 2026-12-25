//! `SELECT ... FOR UPDATE` and `FOR SHARE`, with `OF`, `NOWAIT` and `SKIP LOCKED`.
//!
//! A table with a locking clause is read as it is now, and the rows that are returned or
//! aggregated get locked. Everything else that the query reads, such as a table that `OF` does not
//! name or a subquery, is read as by a plain `SELECT`: from the snapshot of the transaction.
//!
//! Rows are found on read views, so other sessions go on meanwhile. Whatever has changed until the
//! rows are locked is read again.

use super::*;
use crate::ast::SelectLockClause;
use crate::exec::lock_clauses::{clauses_by_table, has_shared_rows};
use crate::exec::{CteScope, KeyedJoinRow, read_log};

use super::read_locks::{ReadLocks, StateBefore, read_and_lock};

/// What a statement reads the tables at that it does not lock.
struct Snapshot {
    seq: u64,
    expired: Arc<AtomicBool>,
    /// Set if this is not the snapshot that the transaction had before.
    guard: Option<ReadViewGuard>,
}

impl Snapshot {
    fn open(tx: &ConcurrentTx, sc: &SharedCatalog, config: &SessionConfig) -> Self {
        let own = tx.read_view.as_ref();
        if let Some(view) = own.filter(|_| pins_snapshot(config)) {
            return Self {
                seq: view.snap_seq(),
                expired: view.expiry_flag(),
                guard: None,
            };
        }
        tx.await_seen_commits(sc);
        let guard = sc.mvcc().register_snapshot();
        Self {
            seq: guard.snap_seq(),
            expired: guard.expiry_flag(),
            guard: Some(guard),
        }
    }

    /// Whether a later one could show more.
    fn is_new(&self) -> bool {
        self.guard.is_some()
    }

    /// Ends the statement, which has read this snapshot. Later statements of the transaction may
    /// have to read the same one.
    fn used(self, tx: &mut ConcurrentTx, config: &SessionConfig) -> Result<(), SqlError> {
        if self.expired.load(std::sync::atomic::Ordering::Acquire) {
            return Err(SqlError::snapshot_expired());
        }
        if let Some(guard) = self.guard
            && pins_snapshot(config)
        {
            tx.read_view = Some(guard);
        }
        Ok(())
    }
}

/// Whether all plain reads of a transaction see the same snapshot. Under `SERIALIZABLE` they see
/// what is there now and lock it.
fn pins_snapshot(config: &SessionConfig) -> bool {
    config.isolation_level == IsolationLevel::RepeatableRead && !config.is_serializable()
}

/// Runs `f` on `view` with everything as it was at `seq`, and with the own changes of `tx`.
fn with_store_at<R>(
    env: &Env<'_>,
    tx: &ConcurrentTx,
    sc: &SharedCatalog,
    view: &mut SharedReadView<'_>,
    seq: u64,
    f: impl FnOnce(&mut QueryStore<'_>) -> Result<R, SqlError>,
) -> Result<R, SqlError> {
    let snapshot = SnapshotReadCtx {
        mvcc: sc.mvcc(),
        snap_seq: seq,
        write_buf: Some(&tx.write_buf),
    };
    let filter = Some(env.user_filter);
    with_catalog_query_store(
        view,
        Some(snapshot),
        env.needs_info,
        filter,
        Some(env.ctx),
        f,
    )
}

/// What stays the same for a locking read.
#[derive(Clone, Copy)]
struct Env<'a> {
    ctx: EvalCtx<'a>,
    params: &'a [Value],
    user_filter: UserTableFilter<'a>,
    needs_info: bool,
}

fn lock_mode(clause: SelectLockClause) -> LockMode {
    match clause.mode {
        SelectLockMode::Update => LockMode::Exclusive,
        SelectLockMode::Share => LockMode::Shared,
    }
}

/// How the tables of `FROM` are locked, if rows of any are.
///
/// Under `SERIALIZABLE` a table without a clause is locked too.
pub(super) fn row_locks_of(
    stmt: &SelectStmt<'_>,
    config: &SessionConfig,
    in_transaction: bool,
) -> Result<Option<Vec<Option<SelectLockClause>>>, SqlError> {
    if stmt.lock.is_none() {
        return Ok(None);
    }
    let session_db = config.database.as_deref();
    let mut clauses = clauses_by_table(stmt, session_db)?;
    let tables = (stmt.from.iter()).chain(stmt.joins.iter().map(|join| &join.table));
    for (table, clause) in tables.zip(&mut clauses) {
        if !has_shared_rows(stmt, table, session_db) {
            *clause = None;
        } else if in_transaction && config.is_serializable() {
            clause.get_or_insert(client_rules::share_lock());
        }
    }
    Ok(clauses.iter().any(Option::is_some).then_some(clauses))
}

impl Session {
    pub(super) fn exec_locking_select(
        &mut self,
        stmt: &SelectStmt<'_>,
        clauses: &[Option<SelectLockClause>],
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let reads_snapshot = reads_unlocked(stmt, clauses) && pins_snapshot(&self.config);
        let query = QueryRef::Select(stmt);
        let _env = crate::stmt_env::enter_query();
        self.exec_locking_query(
            query,
            params,
            reads_snapshot,
            |tx, sc, schema_cache, env| {
                exec_locking_select_on_tx(tx, sc, schema_cache, stmt, clauses, env)
            },
        )
    }

    /// A plain read under `SERIALIZABLE` in a transaction: takes shared locks on all rows that it
    /// reads, as they are now.
    pub(super) fn exec_serializable_query(
        &mut self,
        query: QueryRef<'_, '_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        self.exec_locking_query(query, params, false, |tx, sc, _, env| {
            read_and_lock(tx, sc, env.ctx, |tx| {
                let mut view = sc.open_read_view();
                let seq = view.visible_seq();
                with_store_at(env, tx, sc, &mut view, seq, |qs| match query {
                    QueryRef::Select(select) => execute_select(qs, select, env.ctx, params),
                    QueryRef::Union(union) => execute_union(qs, union, env.ctx, params),
                    QueryRef::Body(body) => {
                        execute_query_body(qs, body, env.ctx, params).map(|output| match output {
                            QueryOutput::Rows { columns, rows } => client_rows(columns, rows),
                            other => other,
                        })
                    }
                    QueryRef::Explain(options, body) => {
                        execute_explain_with_options(qs, body, options, env.ctx, params)
                    }
                })
            })
        })
    }

    /// Runs `f`, which locks rows, in the transaction of the session.
    fn exec_locking_query(
        &mut self,
        query: QueryRef<'_, '_>,
        params: &[Value],
        reads_snapshot: bool,
        mut f: impl FnMut(
            &mut ConcurrentTx,
            &SharedCatalog,
            &mut SessionSchemaCache,
            &Env<'_>,
        ) -> Result<QueryOutput, SqlError>,
    ) -> Result<QueryOutput, SqlError> {
        let CatalogBackend::Shared(sc_ref) = &self.catalog else {
            unreachable!("only a server has others to lock out");
        };
        let sc = sc_ref.clone();
        let needs = self.query_virtual_schema_needs(query);
        let perf_schema_denied = !self.caller_is_super_or_admin();
        let perf_tables =
            (needs.perf && !perf_schema_denied).then(|| self.build_perf_schema_tables());
        let spill_arena = SpillArena::new(self.config.max_spill_bytes);
        let deadline = self.compute_deadline();
        let ctx = EvalCtx {
            config: &self.config,
            autocommit: self.autocommit,
            cancel_flag: self.cancel_flag.as_deref(),
            deadline,
            last_insert_id: self.last_insert_id,
            now_utc_us: self.config.now_us(),
            active_views: &[],
            string_wire_params: &self.active_string_wire_params,
            user_vars: Some(&self.user_vars),
            dml_target_db: None,
            live_database: self.live_database_override.as_ref().map(|o| o.as_deref()),
            database_collation: self.active_database_collation(),
            spill_arena: Some(&spill_arena),
            text_rows: None,
            trigger_rows: self.active_trigger_ctx.as_ref(),
        };
        let env = Env {
            ctx,
            params,
            user_filter: UserTableFilter {
                account_store: self.account_store.as_ref(),
                user: self.config.current_user.as_deref(),
                host: self.config.current_host.as_str(),
                needs_info: needs.info,
                perf_tables: perf_tables.as_ref(),
                perf_schema_denied,
                info_triggers: None,
            },
            needs_info: needs.info,
        };

        // Autocommit: the locks are held for the duration of the statement.
        if self.active_tx.is_none() && self.autocommit {
            let mut tx = ConcurrentTx::new_autocommit(&sc);
            tx.ensure_schema_read(&sc);
            tx.write_buf.begin_statement();
            let res = f(&mut tx, &sc, &mut self.schema_cache, &env);
            let waited_us = tx.take_lock_wait_us();
            drop(tx);
            if waited_us > 0 {
                self.session_counters.record_lock_wait_us(waited_us);
            }
            return res;
        }

        if self.active_tx.is_none() {
            self.active_tx = Some(ActiveTx::concurrent(&sc));
        }
        let (res, waited_us) = {
            let Some(ActiveTx {
                state: ActiveTxState::Concurrent(tx),
                ..
            }) = self.active_tx.as_mut()
            else {
                unreachable!("SharedCatalog active_tx is always Concurrent");
            };
            let mut table_refs = Vec::new();
            query.collect_table_refs(&mut table_refs);
            let names = tx.begin_table_access(
                &sc,
                &mut self.schema_cache,
                &table_refs,
                self.config.database.as_deref(),
                TableAccess::Direct,
                ctx,
            )?;
            tx.write_buf.begin_statement();
            let out = (if reads_snapshot {
                tx.check_snapshot_covers(&names)
            } else {
                Ok(())
            })
            .and_then(|()| f(tx, &sc, &mut self.schema_cache, &env));
            match &out {
                Ok(_) => tx.write_buf.commit_statement(),
                Err(err) if err.category != ErrorCategory::Deadlock => {
                    tx.write_buf.rollback_statement(tx.tx_id, sc.lock_mgr());
                }
                Err(_) => {}
            }
            tx.end_table_access();
            (out, tx.take_lock_wait_us())
        };
        if waited_us > 0 {
            self.session_counters.record_lock_wait_us(waited_us);
        }

        // As in InnoDB, a deadlock (1213) rolls back the entire transaction.
        if let Err(ref err) = res
            && err.category == ErrorCategory::Deadlock
        {
            self.active_tx = None;
        }
        res
    }
}

/// Whether the statement reads tables that it does not lock.
fn reads_unlocked(stmt: &SelectStmt<'_>, clauses: &[Option<SelectLockClause>]) -> bool {
    let mut all = Vec::new();
    collect_select_table_refs(stmt, &mut all);
    all.len() > clauses.iter().flatten().count()
}

fn exec_locking_select_on_tx(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    schema_cache: &mut SessionSchemaCache,
    stmt: &SelectStmt<'_>,
    clauses: &[Option<SelectLockClause>],
    env: &Env<'_>,
) -> Result<QueryOutput, SqlError> {
    let Env { ctx, params, .. } = *env;
    // Everything is checked before the first lock.
    {
        let mut view = sc.open_read_view();
        let seq = view.visible_seq();
        with_store_at(env, tx, sc, &mut view, seq, |qs| {
            validate_select_and_columns(qs, stmt, ctx, params.len()).map(|_| ())
        })?;
    }

    // One table, of which rows are returned: locks no more of them than `LIMIT` asks for, and
    // finds them through an index.
    if let (Some(from), [Some(clause)]) = (&stmt.from, clauses)
        && let TableSource::Named { schema, name } = &from.source
        && stmt.ctes.is_empty()
        && !stmt.distinct
        && stmt.group_by.is_empty()
        && stmt.having.is_none()
        && !select_has_agg_or_window(stmt)
        && !crate::exec::order_by_refers_to_select_list(stmt)
    {
        let table = QualifiedTable {
            schema: schema.clone(),
            table: name.clone(),
        };
        let meta = schema_cache.get_or_load(sc, &table, ctx.config)?;
        let alias = from.alias.as_ref().map(|a| a.name.as_ref());
        let env = Env {
            ctx: EvalCtx {
                dml_target_db: Some(meta.db_name.as_str()),
                ..ctx
            },
            ..*env
        };
        let is_direct = |item: &OrderByItem<'_>| {
            validate_single_table_expr_with_alias(
                &item.expr,
                Some(&meta.schema),
                alias,
                env.ctx,
                params,
                "order clause",
            )
            .is_ok()
        };
        if stmt.order_by.iter().all(is_direct) {
            return select_from_one_table(tx, sc, &meta, alias, stmt, *clause, &env);
        }
    }
    select_from_tables(tx, sc, schema_cache, stmt, clauses, env)
}

fn projects_subquery(stmt: &SelectStmt<'_>) -> bool {
    stmt.projection.iter().any(|item| match item {
        SelectProjectionItem::Expr { expr, .. } => expr_has_subquery(expr),
        SelectProjectionItem::Wildcard { .. } => false,
    })
}

fn select_from_one_table(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    meta: &CachedTableMeta,
    alias: Option<&str>,
    stmt: &SelectStmt<'_>,
    clause: SelectLockClause,
    env: &Env<'_>,
) -> Result<QueryOutput, SqlError> {
    let Env { ctx, params, .. } = *env;
    let limit = stmt.limit.map(|l| l.resolve(params)).transpose()?;
    let offset = limit.map_or(0, |l| l.offset);
    let count = limit.map_or(usize::MAX, |l| l.count);
    let needed = limit.map(|l| l.offset.saturating_add(l.count));
    let has_subquery = stmt.where_clause.as_ref().is_some_and(expr_has_subquery);
    let locks_reads = ctx.config.is_serializable() && (has_subquery || projects_subquery(stmt));
    let before = StateBefore::of(ctx.config, ctx.user_vars);
    let mut read_locks = ReadLocks::default();
    let mut snapshot = (has_subquery && !locks_reads).then(|| Snapshot::open(tx, sc, ctx.config));
    loop {
        if locks_reads {
            read_locks.begin_attempt(tx, sc);
        }
        let waited_before = tx.lock_wait_us;
        let attempt = |tx: &mut ConcurrentTx, snapshot: &mut Option<Snapshot>| {
            let source = DmlRowSource {
                table_id: meta.table_id,
                storage_key: meta.storage_key.as_str(),
                schema: &meta.schema,
                alias,
                layout_mode: meta.layout_mode,
                where_clause: stmt.where_clause.as_ref(),
                has_subquery,
                ctx,
                params,
                user_filter: Some(env.user_filter),
                wait: clause.wait,
                subqueries_at: snapshot.as_ref().map(|s| s.seq),
            };
            let timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);
            let (order_by, mode) = (&stmt.order_by, lock_mode(clause));
            let rows = if count == 0 {
                Vec::new()
            } else if clause.wait == SelectLockWait::SkipLocked {
                source.select_and_lock_free(tx, sc, order_by, needed, mode)?
            } else {
                source.select_and_lock(tx, sc, order_by, needed, mode, timeout)?
            };
            if snapshot.as_ref().is_some_and(Snapshot::is_new) && tx.lock_wait_us > waited_before {
                // The subqueries of a transaction that has no snapshot yet show what those have
                // committed whose locks it had to wait for.
                return Ok(None);
            }
            if projects_subquery(stmt) && snapshot.is_none() && !locks_reads {
                *snapshot = Some(Snapshot::open(tx, sc, ctx.config));
            }
            if locks_reads {
                tx.await_seen_commits(sc);
            }
            let mut view = sc.open_read_view();
            let seq = (snapshot.as_ref()).map_or_else(|| view.visible_seq(), |s| s.seq);
            let rows = rows.into_iter().skip(offset).take(count);
            let rows: Vec<Vec<Value>> = rows.map(|(_, row)| row).collect();
            with_store_at(env, tx, sc, &mut view, seq, |qs| {
                let info = qs.get_table_info(&meta.storage_key);
                let scope = QueryScope::single_table_in_db_with_alias(
                    Some(meta.db_name.clone()),
                    (*meta.schema).clone(),
                    alias,
                    meta.layout_mode,
                    info.is_some_and(|info| info.has_pk_map),
                );
                project_locked_rows(qs, None, stmt, &scope, rows, ctx, params)
            })
            .map(Some)
        };
        let result = if locks_reads {
            let (result, log) = read_log::record(|| attempt(tx, &mut snapshot));
            if !read_locks.lock(tx, sc, ctx.config, ctx.cancel_flag, log)? {
                None
            } else {
                result?
            }
        } else {
            attempt(tx, &mut snapshot)?
        };
        if let Some(output) = result {
            if let Some(snapshot) = snapshot {
                snapshot.used(tx, ctx.config)?;
            }
            return Ok(output);
        }
        before.restore(ctx.config, ctx.user_vars);
        snapshot = (has_subquery && !locks_reads).then(|| Snapshot::open(tx, sc, ctx.config));
    }
}

impl DmlRowSource<'_> {
    /// Selects the rows that no other transaction has locked, the first `limit` in `ORDER BY`
    /// order, and locks them.
    fn select_and_lock_free(
        &self,
        tx: &mut ConcurrentTx,
        sc: &SharedCatalog,
        order_by: &[OrderByItem<'_>],
        limit: Option<usize>,
        lock_mode: LockMode,
    ) -> Result<Vec<KeyedRow>, SqlError> {
        let limit = limit.unwrap_or(usize::MAX);
        // Without an order, reading ends some rows after the last one that is wanted.
        let mut read_ahead =
            (order_by.is_empty() && limit != usize::MAX).then_some(limit.max(DML_INDEX_CHUNK));
        let mut locked: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut skipped: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut newly_locked: Vec<Vec<u8>> = Vec::new();
        let selected = loop {
            self.ctx.check_cancelled()?;
            let mut known: BTreeMap<_, _> = if locked.is_empty() {
                BTreeMap::new()
            } else {
                let latest = self.load_latest(tx, sc, locked.iter().cloned())?;
                latest.into_iter().collect()
            };
            // A row that another transaction has locked is as good as deleted.
            known.extend(skipped.iter().map(|ck| (ck.clone(), None)));
            let FoundRows {
                rows: mut found,
                seen_at,
                by_index,
            } = self.find(tx, sc, &known, read_ahead, &[])?;
            scan_order::sort_as_read(self.schema, by_index, &mut found)?;
            let is_all = read_ahead.is_none_or(|limit| {
                found
                    .iter()
                    .filter(|(ck, _)| !known.contains_key(ck))
                    .count()
                    < limit
            });
            sort_and_limit_dml_rows_with_alias(
                &mut found,
                self.schema,
                self.alias,
                order_by,
                None,
                self.ctx,
                self.params,
            )?;
            let mut selected: Vec<KeyedRow> = Vec::new();
            let mut is_settled = true;
            for (ck, row) in found {
                if selected.len() >= limit {
                    break;
                }
                let is_own = is_synthetic_heap_key(&ck)
                    || locked.contains(&ck)
                    || tx.write_buf.get_mutation(self.table_id, &ck).is_some();
                if !is_own {
                    let key = LockKey::PrimaryRow {
                        table_id: self.table_id,
                        key: ck.clone(),
                    };
                    match try_acquire_tx_lock_mode(tx, sc, key, lock_mode)? {
                        TryLockResult::Contended => {
                            skipped.insert(ck);
                            continue;
                        }
                        TryLockResult::NewlyAcquired => newly_locked.push(ck.clone()),
                        TryLockResult::AlreadyHeld | TryLockResult::Upgraded => {}
                    }
                    locked.insert(ck.clone());
                    is_settled = false;
                }
                selected.push((ck, row));
            }
            let is_enough = selected.len() >= limit || is_all;
            if is_enough && (is_settled || self.is_unchanged_since(tx, sc, seen_at)) {
                break selected;
            }
            if !is_enough {
                read_ahead = read_ahead.map(|n| n.saturating_mul(2));
            }
        };
        // Rows that no longer match since they were found.
        let kept: HashSet<&Vec<u8>> = selected.iter().map(|(ck, _)| ck).collect();
        release_new_locks(
            tx,
            sc,
            (newly_locked.into_iter())
                .filter(|ck| !kept.contains(ck))
                .map(|ck| (self.table_id, ck)),
        );
        Ok(selected)
    }
}

/// Releases locks of rows that the statement does not return after all.
fn release_new_locks(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    rows: impl Iterator<Item = (u32, Vec<u8>)>,
) {
    for (table_id, key) in rows {
        let key = LockKey::PrimaryRow { table_id, key };
        sc.lock_mgr().release_key(tx.tx_id, &key);
        tx.write_buf.unrecord_stmt_lock(&key);
    }
}

/// A row of a table that a query joins, as `(table id, canonical key)`.
type RowId = (u32, Vec<u8>);

/// The locks of one joined row that are not held yet, in the order to take them in.
type WantedLocks = Vec<(RowId, SelectLockClause)>;

enum Pass {
    /// All rows are locked. Comes with the rows that the result is made of.
    Done(QueryOutput, HashSet<RowId>),
    /// The locks that are missing, per row of the join.
    Missing(Vec<WantedLocks>),
}

/// A locking read of a join, or one that groups, is distinct or has aggregates or a `WITH` clause.
///
/// Evaluates the query, locks the rows that it is made of, and starts again until these are all
/// locked. A row that is skipped is left out of its table from then on, so that an outer join
/// has a row with `NULL`s instead, as in MySQL.
fn select_from_tables(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    schema_cache: &mut SessionSchemaCache,
    stmt: &SelectStmt<'_>,
    clauses: &[Option<SelectLockClause>],
    env: &Env<'_>,
) -> Result<QueryOutput, SqlError> {
    let Env { ctx, params, .. } = *env;
    let session_db = ctx.config.database.as_deref();
    let from = stmt.from.as_ref().expect("a table is locked");
    // The tables of the server among those in `FROM`. Views without a clause are not among them.
    let mut tables: Vec<Option<CachedTableMeta>> = Vec::with_capacity(clauses.len());
    let refs = std::iter::once(from).chain(stmt.joins.iter().map(|join| &join.table));
    for (tr, clause) in refs.zip(clauses) {
        let meta = match &tr.source {
            TableSource::Named { schema, name } if has_shared_rows(stmt, tr, session_db) => {
                let table = QualifiedTable {
                    schema: schema.clone(),
                    table: name.clone(),
                };
                match schema_cache.get_or_load(sc, &table, ctx.config) {
                    Ok(meta) => Some(meta),
                    Err(err) if err.errno == 1288 => match clause {
                        // Also refused by the validation.
                        Some(clause) => {
                            return Err(SqlError::unsupported(
                                "Locking reads on views are not supported",
                                Some(clause.span),
                            ));
                        }
                        None => None,
                    },
                    Err(err) => return Err(err),
                }
            }
            _ => None,
        };
        tables.push(meta);
    }

    let limit = stmt.limit.map(|l| l.resolve(params)).transpose()?;
    let offset = limit.map_or(0, |l| l.offset);
    let count = limit.map_or(usize::MAX, |l| l.count);
    let returns_rows = !stmt.distinct
        && stmt.group_by.is_empty()
        && stmt.having.is_none()
        && !select_has_agg_or_window(stmt);
    // Only so many joined rows get locked. Without rows to return nothing is.
    let needed = match limit {
        Some(l) if l.count == 0 => 0,
        Some(l) if returns_rows => l.offset.saturating_add(l.count),
        _ => usize::MAX,
    };
    let skips = (clauses.iter().flatten()).any(|c| c.wait == SelectLockWait::SkipLocked);
    let locks_reads = ctx.config.is_serializable();
    let timeout = Duration::from_millis(ctx.config.lock_wait_timeout_ms);

    let before = StateBefore::of(ctx.config, ctx.user_vars);
    let mut read_locks = ReadLocks::default();
    let mut locked: HashMap<RowId, LockMode> = HashMap::new();
    let mut newly_locked: Vec<RowId> = Vec::new();
    let mut skipped: HashSet<RowId> = HashSet::new();
    let is_locked = |locked: &HashMap<RowId, LockMode>, id: &RowId, mode: LockMode| {
        (locked.get(id)).is_some_and(|&held| held == LockMode::Exclusive || held == mode)
    };

    loop {
        ctx.check_cancelled()?;
        // What this transaction has met of other commits must show in all that it reads.
        read_locks.begin_attempt(tx, sc);
        let snapshot = (!locks_reads).then(|| Snapshot::open(tx, sc, ctx.config));
        let mut view = sc.open_read_view();
        let seq = (snapshot.as_ref()).map_or_else(|| view.visible_seq(), |s| s.seq);

        let mut rows_by_table: Vec<Option<Vec<KeyedRow>>> = Vec::with_capacity(tables.len());
        for (meta, clause) in tables.iter().zip(clauses) {
            let (Some(meta), Some(_)) = (meta, clause) else {
                rows_by_table.push(None);
                continue;
            };
            let mut rows = Vec::new();
            if needed > 0 {
                rows = scan_latest_canonical_rows(
                    &mut view,
                    &meta.storage_key,
                    &meta.schema,
                    meta.layout_mode,
                    meta.table_id,
                    &tx.write_buf,
                )?;
                if !skipped.is_empty() {
                    rows.retain(|(ck, _)| !skipped.contains(&(meta.table_id, ck.clone())));
                }
            }
            rows_by_table.push(Some(rows));
        }

        // The locks that `row` needs, each once and with its strongest mode.
        let locks_of = |row: &KeyedJoinRow| -> WantedLocks {
            let mut wanted: WantedLocks = Vec::new();
            for (key, (meta, clause)) in row.keys.iter().zip(tables.iter().zip(clauses)) {
                if let (Some(ck), Some(meta), Some(clause)) = (key, meta, clause)
                    && !is_synthetic_heap_key(ck)
                {
                    wanted.push(((meta.table_id, ck.clone()), *clause));
                }
            }
            wanted.sort_by(|a, b| {
                (a.0.cmp(&b.0)).then_with(|| {
                    let is_weaker = |c: &SelectLockClause| lock_mode(*c) != LockMode::Exclusive;
                    is_weaker(&a.1).cmp(&is_weaker(&b.1))
                })
            });
            wanted.dedup_by(|b, a| a.0 == b.0);
            wanted
        };

        let mut pass = || {
            with_store_at(env, tx, sc, &mut view, seq, |qs| {
                for (rows, meta) in rows_by_table.iter_mut().zip(&tables) {
                    if let (None, Some(meta)) = (&rows, meta) {
                        let unlocked = if needed > 0 {
                            qs.full_scan(&meta.storage_key)?
                        } else {
                            Vec::new()
                        };
                        *rows = Some(unlocked.into_iter().map(|row| (Vec::new(), row)).collect());
                    }
                }
                let ctes: Option<CteScope> =
                    materialize_ctes_for_select(qs, &stmt.ctes, ctx, params)?;
                let ctes = ctes.as_ref();
                let (scope, mut rows) = eval_keyed_join_with_store(
                    qs,
                    ctes,
                    from,
                    &stmt.joins,
                    stmt.where_clause.as_ref(),
                    &rows_by_table,
                    ctx,
                    params,
                )?;
                if returns_rows && !stmt.order_by.is_empty() && rows.len() > 1 {
                    let rows = &mut rows;
                    sort_keyed_join_rows_for_select(qs, ctes, stmt, &scope, rows, ctx, params)?;
                }
                let target = needed.min(rows.len());
                let is_done = rows[..target].iter().all(|row| {
                    (locks_of(row).iter()).all(|(id, c)| is_locked(&locked, id, lock_mode(*c)))
                });
                if !is_done {
                    // Further rows take the places of those that get skipped.
                    let candidates = if skips { rows.len() } else { target };
                    let missing = rows[..candidates].iter().map(|row| {
                        let mut wanted = locks_of(row);
                        wanted.retain(|(id, c)| !is_locked(&locked, id, lock_mode(*c)));
                        wanted
                    });
                    return Ok(Pass::Missing(missing.collect()));
                }
                rows.truncate(target);
                let used = rows.iter().flat_map(&locks_of).map(|(id, _)| id).collect();
                let rows = rows.into_iter().map(|row| row.row);
                let output = if returns_rows {
                    let rows = rows.skip(offset).take(count).collect();
                    project_locked_rows(qs, ctes, stmt, &scope, rows, ctx, params)?
                } else {
                    let rows = rows.collect();
                    execute_select_from_locked_rows(qs, ctes, stmt, &scope, rows, ctx, params)?
                };
                Ok(Pass::Done(output, used))
            })
        };
        let (pass, is_current) = if locks_reads {
            let (pass, log) = read_log::record(pass);
            let is_current = read_locks.lock(tx, sc, ctx.config, ctx.cancel_flag, log)?;
            (pass, is_current)
        } else {
            (pass(), true)
        };
        let missing = match pass? {
            Pass::Done(output, used) if is_current => {
                newly_locked.retain(|id| !used.contains(id));
                release_new_locks(tx, sc, newly_locked.into_iter());
                if let Some(snapshot) = snapshot
                    && reads_unlocked(stmt, clauses)
                {
                    snapshot.used(tx, ctx.config)?;
                }
                return Ok(output);
            }
            Pass::Done(..) => Vec::new(),
            Pass::Missing(missing) => missing,
        };
        // Not kept while waiting: others would have to keep history for it.
        drop(snapshot);
        drop(view);
        before.restore(ctx.config, ctx.user_vars);

        if !skips {
            // In one order for all rows, so that two such statements do not deadlock.
            let mut wanted: WantedLocks = missing.into_iter().flatten().collect();
            wanted.sort_by(|a, b| a.0.cmp(&b.0));
            for (id, clause) in wanted {
                let mode = lock_mode(clause);
                if !is_locked(&locked, &id, mode) {
                    if lock_joined_row(tx, sc, &id, clause, timeout, ctx)? == Some(true) {
                        newly_locked.push(id.clone());
                    }
                    locked.insert(id, mode);
                }
            }
            continue;
        }
        let mut complete = 0;
        for wanted in missing {
            if complete >= needed {
                break;
            }
            ctx.check_cancelled()?;
            let mut is_free = true;
            for (id, clause) in wanted {
                let mode = lock_mode(clause);
                if skipped.contains(&id) {
                    is_free = false;
                    break;
                }
                if is_locked(&locked, &id, mode) {
                    continue;
                }
                match lock_joined_row(tx, sc, &id, clause, timeout, ctx)? {
                    None => {
                        skipped.insert(id);
                        is_free = false;
                        break;
                    }
                    Some(is_new) => {
                        if is_new {
                            newly_locked.push(id.clone());
                        }
                        locked.insert(id, mode);
                    }
                }
            }
            complete += usize::from(is_free);
        }
    }
}

/// Locks a row as `clause` says. `None` if it is to be skipped, else whether the lock is new.
fn lock_joined_row(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    (table_id, ck): &RowId,
    clause: SelectLockClause,
    timeout: Duration,
    ctx: EvalCtx<'_>,
) -> Result<Option<bool>, SqlError> {
    let key = LockKey::PrimaryRow {
        table_id: *table_id,
        key: ck.clone(),
    };
    let mode = lock_mode(clause);
    if clause.wait == SelectLockWait::Wait {
        let got = acquire_tx_lock_mode(tx, sc, key, mode, timeout, ctx.cancel_flag)?;
        return Ok(Some(got == AcquireResult::NewlyAcquired));
    }
    match try_acquire_tx_lock_mode(tx, sc, key, mode)? {
        TryLockResult::Contended if clause.wait == SelectLockWait::NoWait => {
            Err(SqlError::lock_nowait())
        }
        TryLockResult::Contended => Ok(None),
        got => Ok(Some(got == TryLockResult::NewlyAcquired)),
    }
}
