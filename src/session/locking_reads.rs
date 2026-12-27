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

use super::locked_views::{Narrowed, RowId, Scanned, Source, ViewRows, place_of};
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
        let query = QueryRef::Select(stmt);
        let _env = crate::stmt_env::enter_query();
        self.exec_locking_query(query, params, |tx, sc, schemas, names, env| {
            exec_locking_select_on_tx(tx, sc, schemas, names, stmt, clauses, env)
        })
    }

    /// A plain read under `SERIALIZABLE` in a transaction: takes shared locks on all rows that it
    /// reads, as they are now.
    pub(super) fn exec_serializable_query(
        &mut self,
        query: QueryRef<'_, '_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        self.exec_locking_query(query, params, |tx, sc, _, _, env| {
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

    /// Runs `f`, which locks rows, in the transaction of the session. `f` also gets the names of
    /// all that the query reads.
    fn exec_locking_query(
        &mut self,
        query: QueryRef<'_, '_>,
        params: &[Value],
        mut f: impl FnMut(
            &mut ConcurrentTx,
            &SharedCatalog,
            &mut SessionSchemaCache,
            &[String],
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
            let res = f(&mut tx, &sc, &mut self.schema_cache, &[], &env);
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
            let out = f(tx, &sc, &mut self.schema_cache, &names, &env);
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
fn reads_unlocked(
    stmt: &SelectStmt<'_>,
    clauses: &[Option<SelectLockClause>],
    sources: &[Source],
) -> bool {
    let mut all = Vec::new();
    collect_select_table_refs(stmt, &mut all);
    let is_part = |(source, clause): (&Source, &Option<SelectLockClause>)| {
        clause.is_some() && source.reads_unlocked()
    };
    all.len() > clauses.iter().flatten().count() || sources.iter().zip(clauses).any(is_part)
}

fn exec_locking_select_on_tx(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    schema_cache: &mut SessionSchemaCache,
    names: &[String],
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
    let session_db = ctx.config.database.as_deref();
    let tables = (stmt.from.iter()).chain(stmt.joins.iter().map(|join| &join.table));
    let sources = tables
        .zip(clauses)
        .map(|(table, clause)| {
            if has_shared_rows(stmt, table, session_db) {
                Source::of(sc, schema_cache, table, clause.is_some(), ctx.config)
            } else {
                Ok(Source::Plain)
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let reads_unlocked = reads_unlocked(stmt, clauses, &sources);
    if reads_unlocked && pins_snapshot(ctx.config) {
        tx.check_snapshot_covers(names)?;
    }

    // One table, of which rows are returned: locks no more of them than `LIMIT` asks for, and
    // finds them through an index.
    if let (Some(from), [Some(clause)], [Source::Table(meta)]) = (&stmt.from, clauses, &*sources)
        && stmt.ctes.is_empty()
        && !stmt.distinct
        && stmt.group_by.is_empty()
        && stmt.having.is_none()
        && !select_has_agg_or_window(stmt)
        && !crate::exec::order_by_refers_to_select_list(stmt)
    {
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
            return select_from_one_table(tx, sc, meta, alias, stmt, *clause, &env);
        }
    }
    select_from_tables(tx, sc, stmt, clauses, &sources, reads_unlocked, env)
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
            .map(|(columns, rows)| Some(client_rows(columns, rows)))
        };
        let result = if locks_reads {
            let (result, log) = read_log::record(|| attempt(tx, &mut snapshot));
            if !read_locks.lock(tx, sc, ctx, log)? {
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
                        key: ck.as_slice().into(),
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
        let key = LockKey::PrimaryRow {
            table_id,
            key: key.into(),
        };
        sc.lock_mgr().release_key(tx.tx_id, &key);
        tx.write_buf.unrecord_stmt_lock(&key);
    }
}

/// The locks of one joined row that are not held yet, in the order to take them in.
type WantedLocks = Vec<(RowId, SelectLockClause)>;

enum Pass {
    /// All rows are locked. Comes with the rows that the result is made of.
    Done(QueryOutput, HashSet<RowId>),
    /// The locks that are missing, per row of the join.
    Missing(Vec<WantedLocks>),
    /// Locks that are missing for all rows of the join.
    MissingForAll(WantedLocks),
}

/// Sorts `locks`, and keeps each once and with its strongest mode.
fn in_lock_order(locks: &mut WantedLocks) {
    let is_shared = |clause: &SelectLockClause| lock_mode(*clause) == LockMode::Shared;
    locks.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| is_shared(&a.1).cmp(&is_shared(&b.1)))
    });
    locks.dedup_by(|b, a| a.0 == b.0);
}

/// For a locked pair selected by a primary key, fetch just the two candidates.
/// The ordinary join still binds and tests both predicates and acquires the locks.
/// Re-read both keys on every attempt: the foreign key may change during a wait.
struct PointJoin<'a> {
    left: &'a CachedTableMeta,
    right: &'a CachedTableMeta,
    key: Vec<u8>,
    foreign: usize,
    right_pk: usize,
}

impl<'a> PointJoin<'a> {
    fn plan(stmt: &SelectStmt<'_>, sources: &'a [Source], params: &[Value]) -> Option<Self> {
        use crate::ast::BinaryOp;
        let [Source::Table(left), Source::Table(right)] = sources else {
            return None;
        };
        let [join] = stmt.joins.as_slice() else {
            return None;
        };
        // Only the ordinary binder resolves index hints into access restrictions.
        let from = stmt.from.as_ref()?;
        if !from.index_hints.is_empty() || !join.table.index_hints.is_empty() {
            return None;
        }
        if !matches!(join.join_type, JoinType::Inner | JoinType::Left)
            || join.natural
            || !join.using_cols.is_empty()
            || !stmt.ctes.is_empty()
            || !stmt.order_by.is_empty()
            || projects_subquery(stmt)
            || left.schema.has_virtual_column()
            || right.schema.has_virtual_column()
            || !left.schema.has_usable_pk()
            || !right.schema.has_usable_pk()
        {
            return None;
        }
        let [left_pk] = *left.schema.pk_cols() else {
            return None;
        };
        let [right_pk] = *right.schema.pk_cols() else {
            return None;
        };
        let column = |expr: &Expr<'_>, table: &TableRef<'_>, meta: &CachedTableMeta| {
            let ExprKind::Column {
                schema: None,
                table: Some(name),
                column,
            } = &expr.kind
            else {
                return None;
            };
            let alias = table.alias.as_ref().or_else(|| table.table_name_ident())?;
            if !alias.name.eq_ignore_ascii_case(&name.name) {
                return None;
            }
            meta.schema.find_column(&column.name).map(|(i, _)| i)
        };
        // A trailing text filter (e.g. document kind) can only discard the
        // selected key. Leave its full SQL comparison to the normal evaluator.
        let mut predicate = stmt.where_clause.as_ref()?;
        if let ExprKind::Binary {
            op: BinaryOp::And,
            left: first,
            right: extra,
        } = &predicate.kind
        {
            let ExprKind::Binary {
                op: BinaryOp::Eq,
                left: field,
                right: literal,
            } = &extra.kind
            else {
                return None;
            };
            let index = column(field, from, left)?;
            if !left.schema.columns[index].col_type.is_text_like()
                || !matches!(literal.kind, ExprKind::StrLit(_))
            {
                return None;
            }
            predicate = first;
        }
        let ExprKind::Binary {
            op: BinaryOp::Eq,
            left: lhs,
            right: rhs,
        } = &predicate.kind
        else {
            return None;
        };
        let value = if column(lhs, from, left) == Some(left_pk) {
            rhs
        } else if column(rhs, from, left) == Some(left_pk) {
            lhs
        } else {
            return None;
        };
        let number = match value.kind {
            ExprKind::IntLit(n) => n,
            ExprKind::Placeholder(i) => params.get(i)?.as_i128()?,
            _ => return None,
        };
        let pk = &left.schema.columns[left_pk];
        let value = match pk.col_type {
            ColumnType::Int => Value::Int(number.try_into().ok()?),
            ColumnType::BigInt => Value::BigInt(number.try_into().ok()?),
            _ => return None,
        };
        let ExprKind::Binary {
            op: BinaryOp::Eq,
            left: lhs,
            right: rhs,
        } = &join.on.as_ref()?.kind
        else {
            return None;
        };
        let foreign = if column(lhs, &join.table, right) == Some(right_pk) {
            column(rhs, from, left)?
        } else if column(rhs, &join.table, right) == Some(right_pk) {
            column(lhs, from, left)?
        } else {
            return None;
        };
        let ty = right.schema.columns[right_pk].col_type;
        if !matches!(ty, ColumnType::Int | ColumnType::BigInt)
            || left.schema.columns[foreign].col_type != ty
        {
            return None;
        }
        Some(Self {
            left,
            right,
            key: encode_raw_pk_val(pk, &value).ok()?,
            foreign,
            right_pk,
        })
    }

    fn scan(
        &self,
        tx: &ConcurrentTx,
        view: &mut SharedReadView<'_>,
    ) -> Result<Vec<Scanned>, SqlError> {
        let mut lookup = |table: &CachedTableMeta, key: Vec<u8>| {
            get_latest_row_overlaid(
                view,
                tx,
                table.table_id,
                &table.storage_key,
                &table.schema,
                &key,
            )
            .map(|row| row.map(|row| (key, row)))
        };
        let left = lookup(self.left, self.key.clone())?;
        let right = match left.as_ref().map(|(_, row)| &row[self.foreign]) {
            None | Some(Value::Null) => None,
            Some(value) => {
                let pk = &self.right.schema.columns[self.right_pk];
                lookup(self.right, encode_raw_pk_val(pk, value)?)?
            }
        };
        Ok(vec![
            Scanned::Rows(left.into_iter().collect()),
            Scanned::Rows(right.into_iter().collect()),
        ])
    }
}

/// A locking read of a join or of a view, or one that groups, is distinct or has aggregates or a `WITH` clause.
///
/// Evaluates the query, locks the rows that it is made of, and starts again until these are all
/// locked. A row that is skipped is left out of its table from then on, so that an outer join
/// has a row with `NULL`s instead, as in MySQL.
fn select_from_tables(
    tx: &mut ConcurrentTx,
    sc: &SharedCatalog,
    stmt: &SelectStmt<'_>,
    clauses: &[Option<SelectLockClause>],
    sources: &[Source],
    reads_unlocked: bool,
    env: &Env<'_>,
) -> Result<QueryOutput, SqlError> {
    let Env { ctx, params, .. } = *env;
    let from = stmt.from.as_ref().expect("a table is locked");
    let narrowed = match sources {
        [source] => Narrowed::of(sc, stmt, source, ctx.config)?,
        _ => None,
    };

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
    let point_join = if !ctx.config.force_full_scan
        && returns_rows
        && needed > 0
        && !skips
        && clauses.iter().all(Option::is_some)
    {
        PointJoin::plan(stmt, sources, params)
    } else {
        None
    };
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
        // Has a read view of its own, and only one can be open.
        let mut found = None;
        if let (Some(narrowed), true) = (&narrowed, needed > 0) {
            found = Some(narrowed.scan(tx, sc, &sources[0], &skipped, ctx, params)?);
            before.restore(ctx.config, ctx.user_vars);
        }
        let mut view = sc.open_read_view();
        let seq = (snapshot.as_ref()).map_or_else(|| view.visible_seq(), |s| s.seq);

        let mut scanned = if let Some(plan) = &point_join {
            plan.scan(tx, &mut view)?
        } else if needed > 0 && sources.len() > 1 && found.is_none() {
            let mut join_slots = Vec::with_capacity(sources.len());
            for (i, (source, clause)) in sources.iter().zip(clauses).enumerate() {
                let table = if i == 0 {
                    from
                } else {
                    &stmt.joins[i - 1].table
                };
                let meta = match (clause, source) {
                    (Some(_), Source::Table(meta)) => Some(meta),
                    _ => None,
                };
                join_slots.push(super::indexed_join::JoinSlot { table, meta });
            }
            let loaded = super::indexed_join::load_join_slots(
                &mut view,
                sc,
                &tx.write_buf,
                &join_slots,
                &stmt.joins,
                stmt.where_clause.as_ref(),
                Some(&skipped),
                ctx,
                params,
            )?;
            let mut scanned = Vec::with_capacity(sources.len());
            for ((source, clause), rows) in sources.iter().zip(clauses).zip(loaded) {
                scanned.push(if clause.is_none() {
                    Scanned::Plain
                } else if let Some(rows) = rows {
                    Scanned::Rows(rows)
                } else {
                    source.scan(&mut view, &tx.write_buf, &skipped)?
                });
            }
            scanned
        } else {
            let mut scanned = Vec::with_capacity(sources.len());
            for (source, clause) in sources.iter().zip(clauses) {
                scanned.push(if clause.is_none() {
                    Scanned::Plain
                } else if needed == 0 {
                    source.no_rows()
                } else if let Some(found) = found.take() {
                    found
                } else {
                    source.scan(&mut view, &tx.write_buf, &skipped)?
                });
            }

            scanned
        };

        let mut pass = || {
            with_store_at(env, tx, sc, &mut view, seq, |qs| {
                let mut rows_by_table: Vec<Option<Vec<KeyedRow>>> = Vec::new();
                let mut views: Vec<Option<ViewRows>> = Vec::new();
                for (source, scanned) in sources.iter().zip(std::mem::take(&mut scanned)) {
                    let mut rows_of_view = None;
                    let rows = match (source, scanned) {
                        (Source::View(view), Scanned::View(scanned)) => {
                            let mut found = view.rows(qs, scanned, ctx)?;
                            let rows = std::mem::take(&mut found.rows);
                            rows_of_view = Some(found);
                            Some(rows)
                        }
                        (_, Scanned::Rows(rows)) => Some(rows),
                        // Not locked.
                        (Source::Table(_), _) if needed == 0 => Some(Vec::new()),
                        (Source::Table(meta), _) => {
                            let rows = qs.full_scan(&meta.storage_key)?;
                            Some(rows.into_iter().map(|row| (Vec::new(), row)).collect())
                        }
                        _ => None,
                    };
                    rows_by_table.push(rows);
                    views.push(rows_of_view);
                }

                let mut for_all: WantedLocks = Vec::new();
                for (view, clause) in views.iter().zip(clauses) {
                    if let (Some(view), Some(clause)) = (view, clause) {
                        for_all.extend(view.shared.iter().map(|id| (id.clone(), *clause)));
                    }
                }
                in_lock_order(&mut for_all);
                let is_held =
                    |(id, c): &(RowId, SelectLockClause)| is_locked(&locked, id, lock_mode(*c));
                if !for_all.iter().all(is_held) {
                    for_all.retain(|lock| !is_held(lock));
                    return Ok(Pass::MissingForAll(for_all));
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
                drop(rows_by_table);
                if returns_rows && !stmt.order_by.is_empty() && rows.len() > 1 {
                    let rows = &mut rows;
                    sort_keyed_join_rows_for_select(qs, ctes, stmt, &scope, rows, ctx, params)?;
                }

                // The locks that `row` needs, each once and with its strongest mode.
                let locks_of = |row: &KeyedJoinRow| -> WantedLocks {
                    let mut wanted: WantedLocks = Vec::new();
                    for (place, key) in row.keys.iter().enumerate() {
                        let (Some(key), Some(clause)) = (key, clauses[place]) else {
                            continue;
                        };
                        if let Some(view) = &views[place] {
                            let ids = view.made_of[place_of(key)].iter().cloned();
                            wanted.extend(ids.map(|id| (id, clause)));
                        } else if let Source::Table(meta) = &sources[place]
                            && !is_synthetic_heap_key(key)
                        {
                            wanted.push(((meta.table_id, key.clone()), clause));
                        }
                    }
                    in_lock_order(&mut wanted);
                    wanted
                };
                let target = needed.min(rows.len());
                let is_done = rows[..target]
                    .iter()
                    .all(|row| locks_of(row).iter().all(is_held));
                if !is_done {
                    // Further rows take the places of those that get skipped.
                    let candidates = if skips { rows.len() } else { target };
                    let missing = rows[..candidates].iter().map(|row| {
                        let mut wanted = locks_of(row);
                        wanted.retain(|lock| !is_held(lock));
                        wanted
                    });
                    return Ok(Pass::Missing(missing.collect()));
                }
                rows.truncate(target);
                let used = (rows.iter().flat_map(&locks_of))
                    .chain(for_all)
                    .map(|(id, _)| id)
                    .collect();
                let rows = rows.into_iter().map(|row| row.row);
                let (columns, rows) = if returns_rows {
                    let rows = rows.skip(offset).take(count).collect();
                    project_locked_rows(qs, ctes, stmt, &scope, rows, ctx, params)?
                } else {
                    let rows = rows.collect();
                    execute_select_from_locked_rows(qs, ctes, stmt, &scope, rows, ctx, params)?
                };
                Ok(Pass::Done(client_rows(columns, rows), used))
            })
        };
        let (pass, is_current) = if locks_reads {
            let (pass, log) = read_log::record(pass);
            // It may have to wait.
            drop(view);
            let is_current = read_locks.lock(tx, sc, ctx, log)?;
            (pass, is_current)
        } else {
            let pass = pass();
            drop(view);
            (pass, true)
        };
        // So many rows with all their locks are enough.
        let mut enough = needed;
        let missing = match pass? {
            Pass::Done(output, used) if is_current => {
                newly_locked.retain(|id| !used.contains(id));
                release_new_locks(tx, sc, newly_locked.into_iter());
                if let Some(snapshot) = snapshot
                    && reads_unlocked
                {
                    snapshot.used(tx, ctx.config)?;
                }
                return Ok(output);
            }
            Pass::Done(..) => Vec::new(),
            Pass::Missing(missing) => missing,
            Pass::MissingForAll(missing) => {
                enough = usize::MAX;
                missing.into_iter().map(|lock| vec![lock]).collect()
            }
        };
        // Not kept while waiting: others would have to keep history for it.
        drop(snapshot);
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
            if complete >= enough {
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
        key: ck.as_slice().into(),
    };
    let mode = lock_mode(clause);
    if clause.wait == SelectLockWait::Wait {
        let got = acquire_read_lock(tx, sc, key, mode, timeout, ctx)?;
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
