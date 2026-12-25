//! The tables below the views that a locking read names.
//!
//! As in MySQL, rows of the tables in the `FROM` of such a view are locked with those of the
//! view, and are read as they are now. A view that groups, limits or unites rows is read like a
//! derived table instead, without any locks. So is what else a view reads, in a subquery.

use super::*;
use crate::exec::lock_clauses::is_user_table;
use crate::exec::{
    expr_has_user_var_assign, expr_is_volatile, map_view_expand_err, view_cycle_key,
};
use crate::memory::Charge;
use crate::parser::enter_view;

/// A row of a table, as `(table id, canonical key)`.
pub(super) type RowId = (u32, Vec<u8>);

/// Where the rows of a table in `FROM` come from.
pub(super) enum Source {
    /// Not a table of the server, or a view that is read as by a plain `SELECT`.
    Plain,
    Table(CachedTableMeta),
    /// A view that is locked.
    View(Box<LockedView>),
}

pub(super) struct LockedView {
    db: String,
    name: String,
    body: SelectStmt<'static>,
    /// Height of the tree of `body`.
    height: usize,
    /// Of the tables in its `FROM`.
    sources: Vec<Source>,
}

/// Rows of a table before the query is evaluated.
pub(super) enum Scanned {
    Plain,
    Rows(Vec<KeyedRow>),
    /// By table of the view.
    View(Vec<Scanned>),
}

/// The rows of a [`LockedView`]. The key of each is its place in `made_of`.
pub(super) struct ViewRows {
    pub(super) rows: Vec<KeyedRow>,
    /// The rows of tables that each row is made of.
    pub(super) made_of: Vec<Vec<RowId>>,
    /// Those that every row of the view depends on.
    pub(super) shared: Vec<RowId>,
    _memory: Charge,
}

/// The place in [`ViewRows::made_of`] of the row with this key.
pub(super) fn place_of(key: &[u8]) -> usize {
    let bytes = key.try_into().expect("a key that a view has made");
    u64::from_be_bytes(bytes) as usize
}

fn named(table: &TableRef<'_>) -> Option<QualifiedTable<'static>> {
    match &table.source {
        TableSource::Named { schema, name } => Some(QualifiedTable {
            schema: schema.clone().map(Ident::into_owned),
            table: name.clone().into_owned(),
        }),
        TableSource::Derived(_) => None,
    }
}

impl Source {
    /// The source of a table or view of the server.
    pub(super) fn of(
        sc: &SharedCatalog,
        schemas: &mut SessionSchemaCache,
        table: &TableRef<'_>,
        is_locked: bool,
        config: &SessionConfig,
    ) -> Result<Self, SqlError> {
        let Some(name) = named(table) else {
            return Ok(Self::Plain);
        };
        match schemas.get_or_load(sc, &name, config) {
            Ok(meta) => Ok(Self::Table(meta)),
            Err(err) if err.errno == 1288 => {
                if !is_locked {
                    return Ok(Self::Plain);
                }
                let view = LockedView::open(sc, schemas, &name, config)?;
                Ok(view.map_or(Self::Plain, |view| Self::View(Box::new(view))))
            }
            Err(err) => Err(err),
        }
    }

    /// Whether locks on this source leave out some of what it reads.
    pub(super) fn reads_unlocked(&self) -> bool {
        match self {
            Self::Plain => true,
            Self::Table(_) => false,
            Self::View(view) => {
                let mut read = Vec::new();
                collect_select_table_refs(&view.body, &mut read);
                read.len() > view.sources.len() || view.sources.iter().any(Self::reads_unlocked)
            }
        }
    }

    /// What a query that returns nothing reads.
    pub(super) fn no_rows(&self) -> Scanned {
        match self {
            Self::Plain => Scanned::Plain,
            Self::Table(_) => Scanned::Rows(Vec::new()),
            Self::View(view) => Scanned::View(view.sources.iter().map(Self::no_rows).collect()),
        }
    }

    /// The latest rows of the tables, without those in `skipped`.
    pub(super) fn scan(
        &self,
        view: &mut SharedReadView<'_>,
        write_buf: &TxWriteBuffer,
        skipped: &HashSet<RowId>,
    ) -> Result<Scanned, SqlError> {
        match self {
            Self::Plain => Ok(Scanned::Plain),
            Self::Table(meta) => {
                let mut rows = scan_latest_canonical_rows(
                    view,
                    &meta.storage_key,
                    &meta.schema,
                    meta.layout_mode,
                    meta.table_id,
                    write_buf,
                )?;
                if !skipped.is_empty() {
                    rows.retain(|(ck, _)| !skipped.contains(&(meta.table_id, ck.clone())));
                }
                Ok(Scanned::Rows(rows))
            }
            Self::View(locked) => {
                let scan = |source: &Self| source.scan(view, write_buf, skipped);
                Ok(Scanned::View(
                    locked.sources.iter().map(scan).collect::<Result<_, _>>()?,
                ))
            }
        }
    }
}

impl LockedView {
    /// The view `name`, or `None` if a locking read of it locks nothing.
    fn open(
        sc: &SharedCatalog,
        schemas: &mut SessionSchemaCache,
        name: &QualifiedTable<'_>,
        config: &SessionConfig,
    ) -> Result<Option<Self>, SqlError> {
        let db = name.schema_name().or(config.database.as_deref());
        let found = {
            let cat = sc.lock();
            db.and_then(|db| cat.resolve_database(db)).and_then(|db| {
                let view = cat.get_view_in_db(&db, name.table_name()).cloned();
                view.map(|view| (db, view))
            })
        };
        let Some((db, view)) = found else {
            return Err(SqlError::unknown_table(
                name.table_name(),
                Some(name.span()),
            ));
        };
        if view.temptable {
            return Ok(None);
        }
        let config = Self::config_in(&db, config);
        let invalid = || SqlError::view_invalid(&view.name, Some(name.span()));
        let (body, height) =
            parse_view_body(&view.definition_sql, &config).map_err(|_| invalid())?;
        // Nested as deep as the views, like the validation.
        let _level = enter_view(height, &config, Some(name.span()))?;
        let body = match body {
            QueryBody::Select(body)
                if body.from.is_some()
                    && !body.distinct
                    && body.group_by.is_empty()
                    && body.having.is_none()
                    && body.limit.is_none() =>
            {
                body.into_owned()
            }
            _ => return Ok(None),
        };
        let tables = (body.from.iter()).chain(body.joins.iter().map(|join| &join.table));
        let sources = tables
            .map(|table| {
                if is_user_table(&body, table, Some(&db)) {
                    Source::of(sc, schemas, table, true, &config)
                } else {
                    Ok(Source::Plain)
                }
            })
            .collect::<Result<_, _>>()
            .map_err(|err| map_view_expand_err(&view.name, err, Some(name.span())))?;
        Ok(Some(Self {
            db,
            name: view.name,
            body,
            height,
            sources,
        }))
    }

    fn config_in(db: &str, config: &SessionConfig) -> SessionConfig {
        SessionConfig {
            database: Some(db.to_owned()),
            ..config.clone()
        }
    }

    /// The rows of the view if its tables have those of `scanned`.
    pub(super) fn rows(
        &self,
        store: &mut QueryStore<'_>,
        scanned: Vec<Scanned>,
        ctx: EvalCtx<'_>,
    ) -> Result<ViewRows, SqlError> {
        let config = Self::config_in(&self.db, ctx.config);
        let _level = enter_view(self.height, &config, None)?;
        let mut active_views = ctx.active_views.to_vec();
        active_views.push(view_cycle_key(&self.db, &self.name));
        let ctx = EvalCtx {
            config: &config,
            active_views: &active_views,
            live_database: Some(ctx.live_database.unwrap_or(ctx.config.database.as_deref())),
            ..ctx
        };
        self.rows_in(store, scanned, ctx)
            .map_err(|err| map_view_expand_err(&self.name, err, None))
    }

    fn rows_in(
        &self,
        store: &mut QueryStore<'_>,
        scanned: Vec<Scanned>,
        ctx: EvalCtx<'_>,
    ) -> Result<ViewRows, SqlError> {
        let mut shared = Vec::new();
        let mut inner_rows: Vec<Option<Vec<Vec<RowId>>>> = Vec::with_capacity(scanned.len());
        let mut rows = Vec::with_capacity(scanned.len());
        for (source, scanned) in self.sources.iter().zip(scanned) {
            let (scanned, made_of) = match (source, scanned) {
                (Source::View(view), Scanned::View(scanned)) => {
                    let inner = view.rows(store, scanned, ctx)?;
                    shared.extend(inner.shared);
                    (Some(inner.rows), Some(inner.made_of))
                }
                (_, Scanned::Rows(rows)) => (Some(rows), None),
                _ => (None, None),
            };
            rows.push(scanned);
            inner_rows.push(made_of);
        }

        let body = &self.body;
        let ctes = materialize_ctes_for_select(store, &body.ctes, ctx, &[])?;
        let ctes = ctes.as_ref();
        let (scope, mut joined) = eval_keyed_join_with_store(
            store,
            ctes,
            body.from.as_ref().expect("a view without has no locks"),
            &body.joins,
            body.where_clause.as_ref(),
            &rows,
            ctx,
            &[],
        )?;
        drop(rows);
        let made_of = |keys: &[Option<Vec<u8>>]| -> Vec<RowId> {
            let mut ids = Vec::with_capacity(keys.len());
            for ((key, source), inner) in keys.iter().zip(&self.sources).zip(&inner_rows) {
                let Some(key) = key else { continue };
                if let Some(inner) = inner {
                    ids.extend(inner[place_of(key)].iter().cloned());
                } else if let Source::Table(meta) = source
                    && !is_synthetic_heap_key(key)
                {
                    ids.push((meta.table_id, key.clone()));
                }
            }
            ids
        };

        let mut result = ViewRows {
            rows: Vec::new(),
            made_of: Vec::new(),
            shared,
            _memory: crate::memory::charge(),
        };
        let values = if select_has_agg_or_window(body) {
            let ids = joined.iter().flat_map(|row| made_of(&row.keys));
            result.shared.extend(ids);
            let rows = joined.into_iter().map(|row| row.row).collect();
            let (_, mut rows) =
                execute_select_from_locked_rows(store, ctes, body, &scope, rows, ctx, &[])?;
            // MySQL keeps them in a temporary table.
            for value in rows.iter_mut().flatten() {
                if let Value::Decimal(d) = value {
                    *d = d.materialized();
                }
            }
            result.made_of = vec![Vec::new(); rows.len()];
            rows
        } else {
            sort_keyed_join_rows_for_select(store, ctes, body, &scope, &mut joined, ctx, &[])?;
            result.made_of = joined.iter().map(|row| made_of(&row.keys)).collect();
            let rows = joined.into_iter().map(|row| row.row).collect();
            project_locked_rows(store, ctes, body, &scope, rows, ctx, &[])?.1
        };
        let bytes = |row: &Vec<Value>| size_of::<u64>() + estimate_row_bytes(row);
        result._memory.add(values.iter().map(bytes).sum())?;
        let keys = (0u64..).map(|place| place.to_be_bytes().to_vec());
        result.rows = keys.zip(values).collect();
        Ok(result)
    }
}

/// The condition on the table below a view, for a query whose only table is the view.
pub(super) struct Narrowed {
    /// Of the rows of that table.
    condition: Expr<'static>,
}

impl Narrowed {
    /// `None` if the rows that the query can use are not found any faster than all rows.
    pub(super) fn of(
        sc: &SharedCatalog,
        stmt: &SelectStmt<'_>,
        source: &Source,
        config: &SessionConfig,
    ) -> Result<Option<Self>, SqlError> {
        let (Some(from), Source::View(_), true) = (&stmt.from, source, stmt.joins.is_empty())
        else {
            return Ok(None);
        };
        let Some(name) = named(from) else {
            return Ok(None);
        };
        let Some(chain) = resolve_view_chain_from_shared(sc, &name, config)? else {
            return Ok(None);
        };
        let table = &chain.base_table_name;
        let columns = qualify_base_col_exprs(&chain.col_expr_map, table, table);
        let alias = from.alias.as_ref().map(|alias| alias.name.as_ref());
        let of_table = |condition: &Expr<'_>| {
            rewrite_expr_for_view(
                condition.clone().into_owned(),
                alias.unwrap_or(name.table_name()),
                alias.is_none().then_some(chain.outer_view_db.as_str()),
                &columns,
                true,
                true,
                None,
            )
            .ok()
        };
        let condition = match (&stmt.where_clause, &chain.visibility_where) {
            (None, None) => return Ok(None),
            (Some(own), None) => of_table(own),
            (None, Some(of_view)) => Some(of_view.clone()),
            (Some(own), Some(of_view)) => of_table(own).map(|own| Expr {
                span: own.span,
                kind: ExprKind::Binary {
                    op: crate::ast::BinaryOp::And,
                    left: Box::new(of_view.clone()),
                    right: Box::new(own),
                },
            }),
        };
        // The rows that are found are tested again.
        let is_stable = |c: &Expr<'_>| {
            !expr_has_subquery(c) && !expr_is_volatile(c) && !expr_has_user_var_assign(c)
        };
        let condition = condition.filter(is_stable);
        Ok(condition.map(|condition| Self { condition }))
    }

    /// The same as [`Source::scan`], but only rows that the query can use.
    pub(super) fn scan(
        &self,
        tx: &ConcurrentTx,
        sc: &SharedCatalog,
        source: &Source,
        skipped: &HashSet<RowId>,
        ctx: EvalCtx<'_>,
        params: &[Value],
    ) -> Result<Scanned, SqlError> {
        let meta = match source {
            Source::Plain => return Ok(Scanned::Plain),
            Source::Table(meta) => meta,
            Source::View(view) => {
                let scan = |source| self.scan(tx, sc, source, skipped, ctx, params);
                return Ok(Scanned::View(
                    view.sources.iter().map(scan).collect::<Result<_, _>>()?,
                ));
            }
        };
        let table = DmlRowSource {
            table_id: meta.table_id,
            storage_key: &meta.storage_key,
            schema: &meta.schema,
            alias: None,
            layout_mode: meta.layout_mode,
            where_clause: Some(&self.condition),
            has_subquery: false,
            ctx: EvalCtx {
                dml_target_db: Some(&meta.db_name),
                ..ctx
            },
            params,
            user_filter: None,
            wait: SelectLockWait::Wait,
            subqueries_at: None,
        };
        let mut found = table.find(tx, sc, &BTreeMap::new(), None, &[])?;
        scan_order::sort_as_read(&meta.schema, found.by_index, &mut found.rows)?;
        let is_skipped = |ck: &Vec<u8>| skipped.contains(&(meta.table_id, ck.clone()));
        if !skipped.is_empty() {
            found.rows.retain(|(ck, _)| !is_skipped(ck));
        }
        Ok(Scanned::Rows(found.rows))
    }
}
