//! `CREATE TEMPORARY TABLE`: tables that only their session knows.
//!
//! They are tables in memory, neither in the catalog nor in the log, and gone with the session.
//! While a statement runs, the binder finds them next to the tables of the server (see
//! `exec::other_tables`), and they hide a table or view of the same name.
//!
//! A statement that changes a temporary table or its definition runs in a [`Session`] of its own
//! around the temporary tables, which reads the tables of the server as they were for it. The one
//! exception is a multi-table `UPDATE` or `DELETE`: it needs the locks of the server's tables, so
//! it runs in this session and hands the rows of temporary tables over at its end.

use std::rc::Rc;
use std::sync::{Mutex, PoisonError};

use super::*;
use crate::ast::TableIndexAst;
use crate::catalog::MemoryTables;
use crate::exec::other_tables::{OtherTables, TemporaryTables};
use crate::memory::{Charge, SessionMemory};
use crate::stmt_env;

/// The least that `tmp_table_size` allows for the temporary tables of a session.
const MIN_MEMORY_LIMIT: usize = 1 << 30;

/// A table as it was before a transaction changed it.
#[derive(Debug)]
struct Undo {
    /// How many savepoints the transaction had when it first did.
    depth: usize,
    key: String,
    table: Table,
    /// What the table takes.
    bytes: usize,
}

#[derive(Debug, Default)]
struct Inner {
    stored: Arc<MemoryTables>,
    /// How many savepoints the running transaction has, or `None` outside a transaction.
    depth: Option<usize>,
    undo: Vec<Undo>,
    /// Whether the transaction created or dropped tables, which `ROLLBACK` does not undo.
    created: bool,
    dropped: bool,
    /// The tables that the running statement opened, and what it calls them.
    opened: HashMap<String, String>,
    /// `TIMESTAMP` values are local times at this offset from UTC.
    offset_us: i64,
    bytes: usize,
    /// How many rows the tables have when `bytes` is computed again.
    measure_at: usize,
    /// `Table::written_bytes` of all tables when it was.
    measured_written: usize,
    /// What the tables count for the memory of the server, which all sessions share.
    held: Option<Charge>,
    /// The server had no room for all of them.
    is_over: bool,
}

#[derive(Debug, Default)]
pub(super) struct TempTables(Mutex<Inner>);

impl Inner {
    /// Keeps the table `key` as it is for a rollback.
    fn save(&mut self, key: &str) {
        let Some(depth) = self.depth else {
            return;
        };
        let saved = |undo: &Undo| undo.depth == depth && undo.key == key;
        if !self.undo.iter().any(saved)
            && let Some(table) = self.stored.tables.get(key)
        {
            self.undo.push(Undo {
                depth,
                key: key.to_owned(),
                table: table.clone(),
                bytes: table.estimated_memory_bytes(),
            });
            self.count();
        }
    }

    /// The tables, to change them.
    fn stored_mut(&mut self) -> &mut MemoryTables {
        Arc::make_mut(&mut self.stored)
    }

    /// Undoes what happened since the transaction had `depth` savepoints.
    fn roll_back(&mut self, depth: usize) {
        while let Some(undo) = self.undo.pop_if(|undo| undo.depth >= depth) {
            if let Some(table) = self.stored_mut().tables.get_mut(&undo.key) {
                *table = undo.table;
            }
        }
    }

    /// Forgets the savepoint `index`: what followed it belongs to the one before.
    fn forget_savepoint(&mut self, index: usize) {
        let mut seen = HashSet::new();
        self.undo.retain_mut(|undo| {
            if undo.depth > index {
                undo.depth -= 1;
            }
            seen.insert((undo.depth, undo.key.clone()))
        });
    }

    fn measure(&mut self) {
        let rows: usize = self.stored.tables.values().map(|t| t.rows.len()).sum();
        let written: usize = self.stored.tables.values().map(|t| t.written_bytes).sum();
        // Large rows come in few, and a table takes several times what one row is written with.
        let has_grown = written.saturating_sub(self.measured_written) > self.bytes / 8 + (1 << 20);
        if rows >= self.measure_at || rows < self.measure_at / 4 || has_grown {
            self.measured_written = written;
            let tables = self.stored.tables.values();
            self.bytes = tables.map(Table::estimated_memory_bytes).sum();
            self.measure_at = rows + (rows / 8).max(4096);
        }
        self.count();
    }

    /// Counts the tables, and the copies kept for a rollback, for the memory of the server.
    fn count(&mut self) {
        let Some(held) = &mut self.held else {
            return;
        };
        let bytes = self.bytes + self.undo.iter().map(|undo| undo.bytes).sum::<usize>();
        // The estimate does not have what the allocator and the trees add.
        let bytes = bytes + bytes / 2;
        held.sub(held.bytes().saturating_sub(bytes));
        self.is_over = held.add(bytes.saturating_sub(held.bytes())).is_err();
    }
}

impl TempTables {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Counts what the tables take for the server that `memory` belongs to.
    fn count_for(&self, memory: &SessionMemory) {
        let mut inner = self.inner();
        (inner.held).get_or_insert_with(|| memory.of_server().charge(u64::MAX));
    }

    fn stored(&self) -> Arc<MemoryTables> {
        Arc::clone(&self.inner().stored)
    }

    /// The database and the storage key of a table.
    fn find(&self, db: &str, table: &str) -> Option<(String, String)> {
        let inner = self.inner();
        let db = resolve_database_in_set(&inner.stored.databases, db)?;
        let key = encode_storage_table_key(db, table, DEFAULT_DATABASE);
        let found = inner.stored.tables.contains_key(&key);
        found.then(|| (db.to_owned(), key))
    }

    /// Converts the `TIMESTAMP` values to local times at `offset_us` from UTC.
    fn set_offset(&self, offset_us: i64) -> Result<(), SqlError> {
        let mut inner = self.inner();
        let by_us = offset_us - inner.offset_us;
        if by_us == 0 {
            return Ok(());
        }
        let shift = |table: &mut Table| {
            if !stmt_env::has_timestamp(&table.schema.columns) {
                return Ok(());
            }
            let mut rows: Vec<Vec<Value>> = table.rows.values().cloned().collect();
            for row in &mut rows {
                stmt_env::shift_timestamps(&table.schema.columns, row, by_us);
            }
            let (schema, next) = (table.schema.clone(), table.next_auto_inc);
            table.rebuild_with_schema(schema, rows, next)
        };
        if (inner.stored.tables.values()).any(|t| stmt_env::has_timestamp(&t.schema.columns)) {
            inner.stored_mut().tables.values_mut().try_for_each(shift)?;
        }
        inner
            .undo
            .iter_mut()
            .try_for_each(|undo| shift(&mut undo.table))?;
        inner.offset_us = offset_us;
        Ok(())
    }
}

/// The temporary tables as the second store of a statement.
struct Visible(Arc<TempTables>);

impl OtherTables for Visible {
    fn read(
        &self,
        f: &mut dyn FnMut(&mut QueryStore<'_>) -> Result<(), SqlError>,
    ) -> Result<(), SqlError> {
        let stored = self.0.stored();
        f(&mut QueryStore::InMemory {
            tables: &stored.tables,
            views: None,
            databases: &stored.databases,
            default_db: None,
            snapshot: None,
            virtual_schemas: make_virtual_schemas(None, None),
            table_stats: Some(&stored.table_stats),
        })
    }

    fn temporary(&self) -> Option<&dyn TemporaryTables> {
        Some(self)
    }

    fn info_schema(&self) -> Option<BTreeMap<String, Table>> {
        None
    }
}

impl TemporaryTables for Visible {
    fn change(
        &self,
        key: &str,
        f: &mut dyn FnMut(&mut Table) -> Result<(), SqlError>,
    ) -> Result<(), SqlError> {
        let mut inner = self.0.inner();
        inner.save(key);
        let table = inner.stored_mut().tables.get_mut(key);
        f(table.ok_or_else(|| SqlError::unknown_table(key, None))?)?;
        inner.measure();
        Ok(())
    }
}

/// The tables of a shared catalog for a statement that changes a temporary table: the latest
/// committed rows and those of the session's own transaction.
struct SharedTables {
    catalog: SharedCatalog,
    snapshot: ReadViewGuard,
    /// Committed pages of the moment the statement began; without a data directory the catalog
    /// itself is read.
    pages: Option<RefCell<Catalog>>,
    write_buf: RefCell<TxWriteBuffer>,
    info_schema: Option<BTreeMap<String, Table>>,
}

impl OtherTables for SharedTables {
    fn read(
        &self,
        f: &mut dyn FnMut(&mut QueryStore<'_>) -> Result<(), SqlError>,
    ) -> Result<(), SqlError> {
        let write_buf = self.write_buf.borrow();
        let snapshot = Some(SnapshotReadCtx {
            mvcc: self.catalog.mvcc(),
            snap_seq: self.snapshot.snap_seq(),
            write_buf: Some(&write_buf),
        });
        match &self.pages {
            Some(pages) => {
                let mut pages = pages.borrow_mut();
                with_catalog_query_store(&mut pages, snapshot, false, None, None, |s| f(s))
            }
            None => {
                let mut catalog = self.catalog.lock();
                with_catalog_query_store(&mut catalog, snapshot, false, None, None, |s| f(s))
            }
        }
    }

    fn temporary(&self) -> Option<&dyn TemporaryTables> {
        None
    }

    fn info_schema(&self) -> Option<BTreeMap<String, Table>> {
        self.info_schema.clone()
    }
}

/// The tables of a catalog that only this session uses.
struct OwnedTables {
    catalog: RefCell<Catalog>,
    tx: RefCell<Option<ActiveTx>>,
    info_schema: Option<BTreeMap<String, Table>>,
}

impl OtherTables for OwnedTables {
    fn read(
        &self,
        f: &mut dyn FnMut(&mut QueryStore<'_>) -> Result<(), SqlError>,
    ) -> Result<(), SqlError> {
        let mut catalog = self.catalog.borrow_mut();
        let tx = self.tx.borrow();
        with_owned_query_store(&mut catalog, tx.as_ref(), false, None, None, |s| f(s))
    }

    fn temporary(&self) -> Option<&dyn TemporaryTables> {
        None
    }

    fn info_schema(&self) -> Option<BTreeMap<String, Table>> {
        self.info_schema.clone()
    }
}

/// Runs `f` on what the statements of `tx` see of a catalog without other sessions.
fn with_owned_query_store<R>(
    catalog: &mut Catalog,
    tx: Option<&ActiveTx>,
    needs_info: bool,
    user_filter: Option<UserTableFilter<'_>>,
    eval_ctx: Option<EvalCtx<'_>>,
    f: impl FnOnce(&mut QueryStore<'_>) -> Result<R, SqlError>,
) -> Result<R, SqlError> {
    match tx.map(|tx| &tx.state) {
        Some(ActiveTxState::InMemory { tables, .. }) => {
            let (_, views, databases, default_db) =
                catalog.in_memory_all_parts().expect("in-memory catalog");
            let info_schema = build_in_memory_info_schema_opt(
                needs_info,
                tables,
                Some(views),
                databases,
                catalog.in_memory_database_collations(),
                default_db,
                eval_ctx,
                user_filter,
                true,
            );
            f(&mut QueryStore::InMemory {
                tables,
                views: Some(views),
                databases,
                default_db,
                snapshot: None,
                virtual_schemas: make_virtual_schemas(info_schema.as_ref(), user_filter),
                table_stats: catalog.in_memory_table_stats(),
            })
        }
        Some(ActiveTxState::Persistent { overlay }) => {
            let store = catalog.persistent_store_mut().expect("persistent catalog");
            let info_schema = build_persistent_info_schema_opt(
                needs_info,
                store,
                Some(overlay),
                eval_ctx,
                user_filter,
                true,
            )?;
            f(&mut QueryStore::Persistent {
                store,
                overlay: Some(overlay),
                snapshot: None,
                virtual_schemas: make_virtual_schemas(info_schema.as_ref(), user_filter),
            })
        }
        _ => with_catalog_query_store(catalog, None, needs_info, user_filter, eval_ctx, f),
    }
}

/// The session that a statement on temporary tables runs for. Its privileges are checked there.
#[derive(Debug, Clone, Copy)]
pub(super) struct Caller {
    pub(super) is_admin: bool,
}

/// What a `CREATE TEMPORARY TABLE` takes from other tables.
#[derive(Debug, Default)]
pub(super) struct CreateInput {
    /// The table after `LIKE`.
    pub(super) like: Option<TableSchema>,
    /// The columns and rows of the query.
    pub(super) query: Option<(Vec<ctas::DerivedColumn>, Vec<Vec<Value>>)>,
}

fn temporary_error(code: u16, message: String) -> SqlError {
    SqlError::new(ErrorCategory::Unsupported, code, "HY000", message, None)
}

fn cannot_reopen(name: &str) -> SqlError {
    temporary_error(1137, format!("Can't reopen table: '{name}'"))
}

fn no_foreign_keys() -> SqlError {
    temporary_error(1215, "Cannot add foreign key constraint".to_owned())
}

fn no_fulltext() -> SqlError {
    temporary_error(
        1796,
        "Cannot create FULLTEXT index on temporary InnoDB table".to_owned(),
    )
}

const DONE: QueryOutput = QueryOutput::Exec {
    matched_rows: 0,
    changed_rows: 0,
    affected_rows: 0,
};

/// A table that a statement names, by its database, its name and what the statement calls it.
pub(super) type Named = (Option<String>, String, Option<String>);

/// The tables that `body` reads, once for each time they are opened. A `WITH` table stands for
/// what it reads.
fn opened_tables(body: &QueryBody<'_>, outer: &HashMap<String, Vec<Named>>) -> Vec<Named> {
    let ctes = match body {
        QueryBody::Select(select) => &select.ctes,
        QueryBody::Union(union) => &union.ctes,
    };
    let mut known = outer.clone();
    for cte in ctes {
        let tables = opened_tables(&cte.query, &known);
        known.insert(cte.name.name.to_ascii_lowercase(), tables);
    }
    let bare = (!ctes.is_empty()).then(|| {
        let mut bare = body.clone();
        match &mut bare {
            QueryBody::Select(select) => select.ctes.clear(),
            QueryBody::Union(union) => union.ctes.clear(),
        }
        bare
    });
    let body = bare.as_ref().unwrap_or(body);
    let mut refs = Vec::new();
    collect_query_table_refs(body, &mut refs);
    let mut aliases = Vec::new();
    if let QueryBody::Select(select) = body {
        aliases.extend(select.from.iter());
        aliases.extend(select.joins.iter().map(|j| &j.table));
    }
    let mut opened = Vec::new();
    for (schema, name) in refs {
        if schema.is_none()
            && let Some(tables) = known.get(&name.to_ascii_lowercase())
        {
            opened.extend(tables.iter().cloned());
            continue;
        }
        // The references come in the order of the tables, each once.
        let found = aliases.iter().position(|table| {
            table
                .table_name_ident()
                .is_some_and(|real| real.name == name)
        });
        let alias = found
            .and_then(|at| aliases.remove(at).alias.as_ref())
            .map(|a| a.name.to_string());
        opened.push((schema.map(str::to_owned), name.to_owned(), alias));
    }
    opened
}

/// The tables that the subqueries of expressions open.
pub(super) fn tables_of_expressions<'e, 's: 'e>(
    exprs: impl Iterator<Item = &'e Expr<'s>>,
) -> Vec<Named> {
    let mut refs = Vec::new();
    for expr in exprs {
        collect_expr_table_refs(expr, &mut refs);
    }
    refs.into_iter()
        .map(|(schema, name)| (schema.map(str::to_owned), name.to_owned(), None))
        .collect()
}

fn named_table(table: &QualifiedTable<'_>, alias: Option<&Ident<'_>>) -> Named {
    (
        table.schema_name().map(str::to_owned),
        table.table_name().to_owned(),
        alias.map(|a| a.name.to_string()),
    )
}

fn tables_of_joins(from: &TableRef<'_>, joins: &[JoinClause<'_>]) -> Vec<Named> {
    let mut opened = Vec::new();
    for table in std::iter::once(from).chain(joins.iter().map(|j| &j.table)) {
        match &table.source {
            TableSource::Named { schema, name } => opened.push((
                schema.as_ref().map(|s| s.name.to_string()),
                name.name.to_string(),
                table.alias.as_ref().map(|a| a.name.to_string()),
            )),
            TableSource::Derived(body) => opened.extend(opened_tables(body, &HashMap::new())),
        }
    }
    opened.extend(tables_of_expressions(
        joins.iter().filter_map(|j| j.on.as_ref()),
    ));
    opened
}

/// Every table that a statement opens, or nothing for a statement that reads no rows.
fn tables_of_statement(stmt: &Statement<'_>) -> Vec<Named> {
    let none = HashMap::new();
    match stmt {
        Statement::Select(s) => opened_tables(&QueryBody::Select(s.clone()), &none),
        Statement::Union(u) => opened_tables(&QueryBody::Union(u.clone()), &none),
        Statement::Explain { body, .. } => opened_tables(body, &none),
        Statement::CreateTable(c) => match &c.source {
            Some(source) => opened_tables(&source.query, &none),
            None => Vec::new(),
        },
        Statement::Insert(i) => {
            let mut opened = vec![named_table(&i.table, None)];
            match &i.source {
                InsertSource::Values(rows) => {
                    opened.extend(tables_of_expressions(rows.iter().flatten()));
                }
                InsertSource::Query(query) => opened.extend(opened_tables(query, &none)),
            }
            opened.extend(tables_of_expressions(
                i.on_duplicate.iter().map(|a| &a.value),
            ));
            opened
        }
        Statement::Update(u) => {
            let mut opened = vec![named_table(&u.table, u.alias.as_ref())];
            opened.extend(tables_of_expressions(
                (u.assignments.iter().map(|a| &a.value)).chain(&u.where_clause),
            ));
            opened
        }
        Statement::Delete(d) => {
            let mut opened = vec![named_table(&d.table, None)];
            opened.extend(tables_of_expressions(d.where_clause.iter()));
            opened
        }
        Statement::MultiUpdate(u) => {
            let mut opened = tables_of_joins(&u.from, &u.joins);
            opened.extend(tables_of_expressions(
                (u.assignments.iter().map(|a| &a.value)).chain(&u.where_clause),
            ));
            opened
        }
        Statement::MultiDelete(d) => {
            let mut opened = tables_of_joins(&d.from, &d.joins);
            opened.extend(tables_of_expressions(d.where_clause.iter()));
            opened
        }
        _ => Vec::new(),
    }
}

/// The accounts, as a statement of this session asks them: nobody needs a privilege for a
/// temporary table.
pub(super) struct Grants<'a> {
    pub(super) accounts: &'a AccountStore,
    temp: Option<&'a TempTables>,
}

impl Deref for Grants<'_> {
    type Target = AccountStore;

    fn deref(&self) -> &AccountStore {
        self.accounts
    }
}

impl Grants<'_> {
    pub(super) fn is_temporary(&self, db: Option<&str>, table: Option<&str>) -> bool {
        match (self.temp, db, table) {
            (Some(temp), Some(db), Some(table)) => temp.find(db, table).is_some(),
            _ => false,
        }
    }

    pub(super) fn check_privilege(
        &self,
        user: &str,
        host: &str,
        db: Option<&str>,
        table: Option<&str>,
        required: Privilege,
        command: &str,
    ) -> Result<(), SqlError> {
        if self.is_temporary(db, table) {
            return Ok(());
        }
        self.accounts
            .check_privilege(user, host, db, table, required, command)
    }

    pub(super) fn check_table(
        &self,
        user: &str,
        host: &str,
        (db, table): (&str, &str),
        needed: Privilege,
    ) -> Result<(), SqlError> {
        if self.is_temporary(Some(db), Some(table)) {
            return Ok(());
        }
        (self.accounts).check_table(user, host, (db, table), needed)
    }

    pub(super) fn check_column_update(
        &self,
        user: &str,
        host: &str,
        (db, table): (&str, &str),
        column: &str,
    ) -> Result<(), SqlError> {
        if self.is_temporary(Some(db), Some(table)) {
            return Ok(());
        }
        (self.accounts).check_column_update(user, host, (db, table), column)
    }

    pub(super) fn may_lock_rows(&self, user: &str, host: &str, (db, table): (&str, &str)) -> bool {
        self.is_temporary(Some(db), Some(table))
            || self.accounts.may_lock_rows(user, host, (db, table))
    }

    pub(super) fn may_lock_table(
        &self,
        user: &str,
        host: &str,
        (db, table): (&str, &str),
        write: bool,
        span: Option<Span>,
    ) -> Result<bool, SqlError> {
        if self.is_temporary(Some(db), Some(table)) {
            return Ok(true);
        }
        (self.accounts).may_lock_table(user, host, (db, table), write, span)
    }

    pub(super) fn has_privilege(
        &self,
        user: &str,
        host: &str,
        db: Option<&str>,
        table: Option<&str>,
        required: Privilege,
    ) -> bool {
        self.is_temporary(db, table) || self.accounts.has_privilege(user, host, db, table, required)
    }
}

impl Session {
    /// The accounts for the privileges of `stmt`.
    pub(super) fn grants_for<'a>(
        &'a self,
        accounts: &'a AccountStore,
        stmt: &Statement<'_>,
    ) -> Grants<'a> {
        // These name tables of the server, whatever temporary tables there are.
        let stored_only = matches!(
            stmt,
            Statement::RenameTables(_) | Statement::CreateView(_) | Statement::CreateTrigger(_)
        );
        Grants {
            accounts,
            temp: self.temp.as_deref().filter(|_| !stored_only),
        }
    }

    pub(super) fn grants<'a>(&'a self, accounts: &'a AccountStore) -> Grants<'a> {
        Grants {
            accounts,
            temp: self.temp.as_deref(),
        }
    }

    pub(super) fn is_temporary(&self, table: &QualifiedTable<'_>) -> bool {
        self.is_temporary_name(table.schema_name(), table.table_name())
    }

    pub(super) fn is_temporary_name(&self, db: Option<&str>, table: &str) -> bool {
        self.temp.as_ref().is_some_and(|temp| {
            let db = db.or(self.config.database.as_deref());
            db.is_some_and(|db| temp.find(db, table).is_some())
        })
    }

    fn is_temporary_ref(&self, table: &TableRef<'_>) -> bool {
        matches!(&table.source, TableSource::Named { schema, name }
            if self.is_temporary_name(schema.as_ref().map(|s| s.name.as_ref()), &name.name))
    }

    /// Whether `stmt` reads or changes a temporary table.
    pub(super) fn uses_temporary(&self, stmt: &Statement<'_>) -> bool {
        self.temp.is_some()
            && tables_of_statement(stmt)
                .iter()
                .any(|(db, table, _)| self.is_temporary_name(db.as_deref(), table))
    }

    /// The definition of a table: of a temporary one first.
    pub(super) fn lookup_table_schema(
        &self,
        target: &QualifiedTable<'_>,
        allow_info_schema: bool,
    ) -> Result<(String, String, TableSchema), SqlError> {
        if let Some(temp) = &self.temp
            && let Some(db) = target.schema_name().or(self.config.database.as_deref())
            && let Some((db, key)) = temp.find(db, target.table_name())
            && let Some(table) = temp.stored().tables.get(&key)
        {
            return Ok((db, key, table.schema.clone()));
        }
        self.lookup_stored_schema(target, allow_info_schema)
    }

    /// The definition that `CREATE TABLE ... LIKE table` copies.
    pub(super) fn schema_after_like(
        &self,
        table: &QualifiedTable<'_>,
    ) -> Result<TableSchema, SqlError> {
        if !self.is_temporary(table) {
            let session_db = self.config.database.clone();
            self.with_catalog(|cat| check_target_not_view(cat, table, session_db.as_deref()))?;
        }
        Ok(self.lookup_table_schema(table, false)?.2)
    }

    /// Whether a statement writes rows outside a transaction.
    pub(super) fn writes_at_once(&self) -> bool {
        self.active_tx.is_none() && (self.autocommit || self.only_temporary.is_some())
    }

    /// Prepares the temporary tables for the next statement and lets it see them.
    pub(super) fn enter_temporary(&mut self) -> Result<Option<other_tables::OtherGuard>, SqlError> {
        let Some(temp) = &self.temp else {
            return Ok(None);
        };
        {
            let mut inner = temp.inner();
            inner.opened.clear();
            if self.active_tx.is_none() {
                // A transaction that ended without a word was rolled back.
                inner.roll_back(0);
                inner.created = false;
                inner.dropped = false;
            }
            inner.depth = self.temporary_depth();
        }
        temp.set_offset(self.config.tz_offset_us())?;
        let visible = Rc::new(Visible(Arc::clone(temp)));
        Ok(Some(other_tables::enter(Some(visible))))
    }

    fn temporary_depth(&self) -> Option<usize> {
        match &self.active_tx {
            Some(tx) => Some(tx.savepoints.len()),
            None if self.autocommit => None,
            None => Some(0),
        }
    }

    /// Ends the part of a transaction that temporary tables have.
    pub(super) fn end_temporary(&mut self, committed: bool) {
        let Some(temp) = &self.temp else {
            return;
        };
        let mut inner = temp.inner();
        if committed {
            inner.undo.clear();
        } else {
            inner.roll_back(0);
            let mut warn = |happened: bool, code, message: &str| {
                if happened {
                    self.last_warnings.push(WarningEntry {
                        level: "Warning",
                        code,
                        message: message.to_owned(),
                    });
                }
            };
            warn(
                inner.created,
                1751,
                "The creation of some temporary tables could not be rolled back.",
            );
            warn(
                inner.dropped,
                1752,
                "Some temporary tables were dropped, but these operations could not be rolled back.",
            );
        }
        inner.created = false;
        inner.dropped = false;
        inner.depth = None;
    }

    /// Follows `ROLLBACK TO SAVEPOINT` for the savepoint `index`.
    pub(super) fn roll_back_temporary_to(&self, index: usize) {
        if let Some(temp) = &self.temp {
            temp.inner().roll_back(index + 1);
        }
    }

    /// Follows the end of the savepoint `index`.
    pub(super) fn forget_temporary_savepoint(&self, index: usize) {
        if let Some(temp) = &self.temp {
            temp.inner().forget_savepoint(index);
        }
    }

    fn are_temporary(&self, from: Option<&TableRef<'_>>, joins: &[JoinClause<'_>]) -> bool {
        (from.into_iter())
            .chain(joins.iter().map(|j| &j.table))
            .all(|table| self.is_temporary_ref(table))
    }

    /// Whether everything `stmt` changes or locks is a temporary table.
    pub(super) fn changes_only_temporary(&self, stmt: &Statement<'_>) -> bool {
        match stmt {
            Statement::CreateTable(c) => c.temporary,
            Statement::DropTable {
                temporary: true, ..
            } => true,
            _ if self.temp.is_none() => false,
            Statement::Insert(i) => self.is_temporary(&i.table),
            Statement::Update(u) => self.is_temporary(&u.table),
            Statement::Delete(d) => self.is_temporary(&d.table),
            Statement::LoadData(l) => self.is_temporary(&l.table),
            // As in MySQL, a table that is only read counts too.
            Statement::MultiUpdate(u) => self.are_temporary(Some(&u.from), &u.joins),
            Statement::Select(s) => self.are_temporary(s.from.as_ref(), &s.joins),
            Statement::MultiDelete(d) => d.targets.iter().all(|target| {
                std::iter::once(&d.from)
                    .chain(d.joins.iter().map(|j| &j.table))
                    .find(|table| is_called(table, &target.name.name))
                    .is_some_and(|table| self.is_temporary_ref(table))
            }),
            Statement::DropTable { tables, .. }
            | Statement::AnalyzeTable { tables, .. }
            | Statement::TableMaintenance { tables, .. } => {
                tables.iter().all(|table| self.is_temporary(table))
            }
            Statement::TruncateTable { table } => self.is_temporary(table),
            Statement::AlterTable(a) => self.is_temporary(&a.table),
            Statement::CreateIndex(c) => self.is_temporary(&c.table),
            Statement::DropIndex(d) => self.is_temporary(&d.table),
            _ => false,
        }
    }

    /// A statement can open each temporary table once.
    pub(super) fn check_temporary_reads(&self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        if self.temp.is_none() {
            return Ok(());
        }
        self.check_temporary_opens(tables_of_statement(stmt))
    }

    /// [`Self::check_temporary_reads`] for a statement that opens `tables`. The statements of
    /// triggers cannot open those of the statement that fires them.
    pub(super) fn check_temporary_opens(&self, tables: Vec<Named>) -> Result<(), SqlError> {
        let Some(temp) = &self.temp else {
            return Ok(());
        };
        let outermost = self.trigger_stack.depth == 0;
        let mut opened = if outermost {
            HashMap::new()
        } else {
            temp.inner().opened.clone()
        };
        for (db, table, alias) in tables {
            let Some(db) = db.as_deref().or(self.config.database.as_deref()) else {
                continue;
            };
            let Some((_, key)) = temp.find(db, &table) else {
                continue;
            };
            let called = alias.unwrap_or(table);
            if let Some(first) = opened.insert(key, called) {
                return Err(cannot_reopen(&first));
            }
        }
        if outermost {
            temp.inner().opened = opened;
        }
        Ok(())
    }

    /// Runs the statements about definitions of temporary tables. `None` for any other statement.
    pub(super) fn exec_on_temporary(
        &mut self,
        stmt: &Statement<'_>,
        params: &[Value],
    ) -> Option<Result<QueryOutput, SqlError>> {
        match stmt {
            Statement::CreateTable(c) if c.temporary => {
                return Some(self.create_temporary_table(c, params));
            }
            Statement::DropTable {
                if_exists,
                temporary: true,
                tables,
            } => return Some(self.drop_temporary_tables(*if_exists, tables)),
            _ if self.temp.is_none() => return None,
            _ => {}
        }
        let on = |table: &QualifiedTable<'_>| self.is_temporary(table);
        Some(match stmt {
            Statement::DropTable {
                if_exists, tables, ..
            } if tables.iter().any(on) => self.drop_some_temporary_tables(*if_exists, tables),
            Statement::TruncateTable { table } if on(table) => {
                self.change_temporary(|s| s.exec_truncate_table_stmt(table))
            }
            Statement::AlterTable(a) if on(&a.table) => self.alter_temporary_table(a),
            Statement::CreateIndex(c) if on(&c.table) => {
                if c.kind == IndexKind::Fulltext {
                    return Some(Err(no_fulltext()));
                }
                self.rebuild_temporary(&c.table, |s| s.create_index(c))
            }
            Statement::DropIndex(d) if on(&d.table) => {
                self.rebuild_temporary(&d.table, |s| s.drop_index(d))
            }
            Statement::ShowCreateTable(table) if on(table) => {
                let output = self.run_on_temporary(&[], |s| s.exec_show_create_table(table));
                output.map(|output| {
                    shown_as_temporary(output, 1, |ddl| {
                        ddl.replacen("CREATE TABLE", "CREATE TEMPORARY TABLE", 1)
                    })
                })
            }
            Statement::DescribeTable { table, full, like } if on(table) => self
                .run_on_temporary(&[], |s| {
                    s.exec_describe_table(table, *full, like.as_deref())
                }),
            Statement::ShowIndexes { table } if on(table) => {
                self.run_on_temporary(&[], |s| s.exec_show_indexes(table))
            }
            Statement::AnalyzeTable { tables, .. } if tables.iter().any(on) => self
                .for_each_table(tables, |s, table| {
                    s.exec_analyze_table(std::slice::from_ref(table))
                }),
            Statement::TableMaintenance { op, tables } if tables.iter().any(on) => self
                .for_each_table(tables, |s, table| {
                    s.exec_table_maintenance(*op, std::slice::from_ref(table))
                }),
            Statement::CreateView(view) => {
                let mut refs = Vec::new();
                collect_query_table_refs(&view.query, &mut refs);
                let (_, table) = refs
                    .into_iter()
                    .find(|(db, table)| self.is_temporary_name(*db, table))?;
                Err(temporary_error(
                    1352,
                    format!("View's SELECT refers to a temporary table '{table}'"),
                ))
            }
            Statement::CreateTrigger(trigger) if on(&trigger.table) => Err(temporary_error(
                1361,
                format!(
                    "Trigger's '{}' is view or temporary table",
                    trigger.table.table_name()
                ),
            )),
            _ => return None,
        })
    }

    /// Runs a maintenance statement on each of its tables, where they are.
    fn for_each_table(
        &mut self,
        tables: &[QualifiedTable<'_>],
        run: impl Fn(&mut Session, &QualifiedTable<'_>) -> Result<QueryOutput, SqlError>,
    ) -> Result<QueryOutput, SqlError> {
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }
        let mut all: Option<(Vec<ColumnMeta>, Vec<Vec<Value>>)> = None;
        for table in tables {
            let output = if self.is_temporary(table) {
                self.run_on_temporary(&[], |s| run(s, table))?
            } else {
                run(self, table)?
            };
            if let QueryOutput::Rows { columns, rows } = output {
                all.get_or_insert_with(|| (columns, Vec::new()))
                    .1
                    .extend(rows);
            }
        }
        let (columns, rows) = all.unwrap_or_default();
        Ok(QueryOutput::Rows { columns, rows })
    }

    fn create_temporary_table(
        &mut self,
        stmt: &CreateTableStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let span = stmt.table.span();
        let db = (stmt.table.schema_name().or(self.config.database.as_deref()))
            .ok_or_else(|| SqlError::no_database_selected(Some(span)))?;
        if is_reserved_database_name(db) {
            return Err(SqlError::db_access_denied(
                self.config.current_user.as_deref().unwrap_or("root"),
                &self.config.current_host,
                db,
                Some(span),
            ));
        }
        let (canonical, collation) =
            self.with_catalog(|cat| (cat.resolve_database(db), cat.database_collation(db)));
        let canonical = canonical.ok_or_else(|| SqlError::unknown_database(db, Some(span)))?;
        let exists = self.is_temporary(&stmt.table);
        if !exists && !stmt.foreign_keys.is_empty() {
            return Err(no_foreign_keys());
        }
        let is_fulltext = |index: &TableIndexAst<'_>| index.kind == IndexKind::Fulltext;
        if !exists && stmt.table_indexes.iter().any(is_fulltext) {
            return Err(no_fulltext());
        }
        let mut input = CreateInput::default();
        if let Some(source) = stmt.like.as_ref().filter(|_| !exists) {
            let schema = self.schema_after_like(source)?;
            if schema.indexes.iter().any(IndexDef::is_fulltext) {
                return Err(no_fulltext());
            }
            input.like = Some(schema);
        }
        if let Some(source) = stmt.source.as_ref().filter(|_| !exists) {
            let table_collation = stmt.default_collation.unwrap_or(collation.compares);
            let (columns, rows) = self.rows_for_write(&source.query, params)?;
            input.query = Some(self.derive_columns(source, table_collation, columns, rows));
        }
        let temp = Arc::clone(self.temp.get_or_insert_default());
        temp.count_for(&self.config.memory);
        {
            let mut inner = temp.inner();
            // The first table comes before the session tells its offset.
            if inner.stored.tables.is_empty() {
                inner.offset_us = self.config.tz_offset_us();
            }
            let stored = inner.stored_mut();
            stored.databases.insert(canonical.clone());
            stored
                .database_collations
                .insert(canonical.clone(), collation);
        }
        let filled = input
            .query
            .as_ref()
            .is_some_and(|(_, rows)| !rows.is_empty());
        let output = self.run_on_temporary(&[], |s| {
            s.create_input = input;
            s.exec_create_table_stmt(stmt, params)
        })?;
        if !exists {
            // The table stays after a rollback, without the rows of the query.
            if filled {
                self.begin_temporary_write();
            }
            let depth = self.temporary_depth();
            let mut inner = temp.inner();
            inner.created |= depth.is_some();
            let key =
                encode_storage_table_key(&canonical, stmt.table.table_name(), DEFAULT_DATABASE);
            if let Some(depth) = depth.filter(|_| filled)
                && let Some(table) = inner.stored.tables.get(&key)
            {
                let table = Table::with_id_and_auto_inc(table.table_id, table.schema.clone(), 1);
                let bytes = 0;
                inner.undo.push(Undo {
                    depth,
                    key,
                    table,
                    bytes,
                });
            }
        }
        // A table that the server has no room for is not created.
        if filled && temp.inner().is_over {
            let name = stmt.table.table_name().to_owned();
            self.forget_temporary_tables(std::slice::from_ref(&stmt.table));
            return Err(temporary_error(1114, format!("The table '{name}' is full")));
        }
        Ok(output)
    }

    fn drop_temporary_tables(
        &mut self,
        if_exists: bool,
        tables: &[QualifiedTable<'_>],
    ) -> Result<QueryOutput, SqlError> {
        let mut missing = Vec::new();
        for table in tables.iter().filter(|table| !self.is_temporary(table)) {
            let db = (table.schema_name().or(self.config.database.as_deref()))
                .ok_or_else(|| SqlError::no_database_selected(Some(table.span())))?;
            missing.push(format!("{db}.{}", table.table_name()));
        }
        if !if_exists && !missing.is_empty() {
            return Err(SqlError::unknown_table_drop(&missing.join(","), None));
        }
        self.forget_temporary_tables(tables);
        if self.config.sql_notes {
            for name in missing {
                self.last_warnings.push(WarningEntry {
                    level: "Note",
                    code: 1051,
                    message: format!("Unknown table '{name}'"),
                });
            }
        }
        Ok(DONE)
    }

    /// `DROP TABLE` with at least one temporary table.
    fn drop_some_temporary_tables(
        &mut self,
        if_exists: bool,
        tables: &[QualifiedTable<'_>],
    ) -> Result<QueryOutput, SqlError> {
        let stored: Vec<QualifiedTable<'_>> = (tables.iter())
            .filter(|table| !self.is_temporary(table))
            .cloned()
            .collect();
        if stored.is_empty() {
            if self.active_tx.is_some() {
                self.commit_active_tx()?;
            }
        } else {
            // First what can fail, so that a statement that does drops nothing.
            self.execute_statement_inner(
                &Statement::DropTable {
                    if_exists,
                    temporary: false,
                    tables: stored,
                },
                &[],
            )?;
        }
        self.forget_temporary_tables(tables);
        Ok(DONE)
    }

    fn forget_temporary_tables(&mut self, tables: &[QualifiedTable<'_>]) {
        let Some(temp) = &self.temp else {
            return;
        };
        let in_transaction = self.temporary_depth().is_some();
        for table in tables {
            let db = table.schema_name().or(self.config.database.as_deref());
            let Some((_, key)) = db.and_then(|db| temp.find(db, table.table_name())) else {
                continue;
            };
            let mut inner = temp.inner();
            inner.undo.retain(|undo| undo.key != key);
            inner.dropped |= in_transaction;
            let stored = inner.stored_mut();
            stored.tables.remove(&key);
            stored.table_stats.remove(&key);
            inner.measure_at = 0;
            inner.measure();
        }
    }

    fn alter_temporary_table(
        &mut self,
        stmt: &AlterTableStmt<'_>,
    ) -> Result<QueryOutput, SqlError> {
        for action in &stmt.actions {
            match action {
                AlterTableAction::AddForeignKey(_) => return Err(no_foreign_keys()),
                AlterTableAction::AddIndex {
                    kind: IndexKind::Fulltext,
                    ..
                } => return Err(no_fulltext()),
                AlterTableAction::RenameTable(name) => {
                    let db = name.schema_name().or(self.config.database.as_deref());
                    if let (Some(db), Some(temp)) = (db, &self.temp) {
                        let known = self.with_catalog(|cat| cat.resolve_database(db));
                        let known = known
                            .ok_or_else(|| SqlError::unknown_database(db, Some(name.span())))?;
                        temp.inner().stored_mut().databases.insert(known);
                    }
                }
                _ => {}
            }
        }
        self.rebuild_temporary(&stmt.table, |s| s.exec_alter_table_stmt(stmt))
    }

    /// Changes the definition of `table`. MySQL copies a temporary table for that and counts its
    /// rows.
    fn rebuild_temporary(
        &mut self,
        table: &QualifiedTable<'_>,
        f: impl FnOnce(&mut Session) -> Result<QueryOutput, SqlError>,
    ) -> Result<QueryOutput, SqlError> {
        let (_, key, _) = self.lookup_table_schema(table, false)?;
        let count = |temp: &Arc<TempTables>| temp.stored().tables.get(&key).map(|t| t.rows.len());
        let rows = self.temp.as_ref().and_then(count).unwrap_or(0) as u64;
        self.change_temporary(f)?;
        self.last_info = Some(format!(
            "Records: {rows}  Duplicates: 0  Warnings: {}",
            self.last_warnings.len()
        ));
        Ok(QueryOutput::Exec {
            matched_rows: rows,
            changed_rows: rows,
            affected_rows: rows,
        })
    }

    /// Runs a statement that commits on the temporary tables.
    fn change_temporary(
        &mut self,
        f: impl FnOnce(&mut Session) -> Result<QueryOutput, SqlError>,
    ) -> Result<QueryOutput, SqlError> {
        if self.active_tx.is_some() {
            self.commit_active_tx()?;
        }
        // Such statements compute with stored values, whose moments are in UTC.
        if let Some(temp) = &self.temp {
            temp.set_offset(stmt_env::tz_offset_us())?;
        }
        self.run_on_temporary(&[], f)
    }

    /// Starts the transaction that a change of rows belongs to, as for any other table.
    fn begin_temporary_write(&mut self) {
        if self.active_tx.is_none() && !self.autocommit {
            self.active_tx = Some(match &self.catalog {
                CatalogBackend::Owned(_) => ActiveTx::read_only(),
                CatalogBackend::Shared(sc) => ActiveTx::concurrent(sc),
            });
        }
    }

    /// Runs `f`, which changes rows of `target`, on the temporary tables. The statement also reads
    /// `reads`.
    pub(super) fn write_temporary<R>(
        &mut self,
        target: &QualifiedTable<'_>,
        reads: &[TableNameRef<'_>],
        f: impl FnOnce(&mut Session) -> Result<R, SqlError>,
    ) -> Result<R, SqlError> {
        self.begin_temporary_write();
        let limit = self.config.tmp_table_size.max(MIN_MEMORY_LIMIT);
        let depth = self.temporary_depth();
        if let Some(temp) = &self.temp
            && let Some(db) = target.schema_name().or(self.config.database.as_deref())
            && let Some((_, key)) = temp.find(db, target.table_name())
        {
            let mut inner = temp.inner();
            // Others may have freed what was missing.
            inner.count();
            if inner.bytes > limit || inner.is_over {
                let name = target.table_name();
                return Err(temporary_error(1114, format!("The table '{name}' is full")));
            }
            inner.depth = depth;
            inner.save(&key);
        }
        self.run_on_temporary(reads, f)
    }

    /// `INSERT` and `REPLACE` for a temporary table.
    pub(super) fn insert_temporary(
        &mut self,
        stmt: &InsertStmt<'_>,
        params: &[Value],
        rows: Option<(usize, Vec<Vec<Value>>)>,
    ) -> Result<InsertOutcome, SqlError> {
        let mut rows = rows;
        if let InsertSource::Query(query) = &stmt.source
            && rows.is_none()
        {
            let (_, _, schema) = self.lookup_table_schema(&stmt.table, false)?;
            let targets = resolve_insert_column_indices(&schema, stmt)?;
            let (columns, mut found) = self.rows_for_write(query, params)?;
            assign_query_rows(&mut found, &columns, query, &schema, &targets);
            rows = Some((columns.len(), found));
        }
        let mut reads = Vec::new();
        for assignment in &stmt.on_duplicate {
            collect_expr_table_refs(&assignment.value, &mut reads);
        }
        if let InsertSource::Values(values) = &stmt.source {
            for expr in values.iter().flatten() {
                collect_expr_table_refs(expr, &mut reads);
            }
        }
        self.write_temporary(&stmt.table, &reads, |s| {
            s.exec_insert_outcome(stmt, params, rows)
        })
    }

    pub(super) fn update_temporary(
        &mut self,
        stmt: &UpdateStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let mut reads = Vec::new();
        for expr in (stmt.assignments.iter().map(|a| &a.value))
            .chain(&stmt.where_clause)
            .chain(stmt.order_by.iter().map(|o| &o.expr))
        {
            collect_expr_table_refs(expr, &mut reads);
        }
        self.write_temporary(&stmt.table, &reads, |s| s.exec_update_stmt(stmt, params))
    }

    pub(super) fn delete_temporary(
        &mut self,
        stmt: &DeleteStmt<'_>,
        params: &[Value],
    ) -> Result<QueryOutput, SqlError> {
        let mut reads = Vec::new();
        for expr in (stmt.where_clause.iter()).chain(stmt.order_by.iter().map(|o| &o.expr)) {
            collect_expr_table_refs(expr, &mut reads);
        }
        self.write_temporary(&stmt.table, &reads, |s| s.exec_delete_stmt(stmt, params))
    }

    /// Runs a multi-table statement, which may change temporary tables together with others.
    pub(super) fn multi_table_change(
        &mut self,
        stmt: &Statement<'_>,
        f: impl FnOnce(&mut Self) -> Result<QueryOutput, SqlError>,
    ) -> Result<QueryOutput, SqlError> {
        let _env = crate::stmt_env::enter_query();
        if !self.uses_temporary(stmt) {
            return f(self);
        }
        self.begin_temporary_write();
        let before = self.keep_temporary();
        let result = f(self);
        if result.is_err() {
            self.restore_temporary(before);
        }
        result
    }

    /// The temporary tables before a statement that may change them together with others.
    pub(super) fn keep_temporary(&self) -> Option<Arc<MemoryTables>> {
        let depth = self.temporary_depth();
        let mut inner = self.temp.as_ref()?.inner();
        inner.depth = depth;
        Some(Arc::clone(&inner.stored))
    }

    /// Undoes what a failed statement did since [`Self::keep_temporary`].
    pub(super) fn restore_temporary(&self, before: Option<Arc<MemoryTables>>) {
        if let (Some(temp), Some(before)) = (&self.temp, before) {
            temp.inner().stored = before;
        }
    }

    /// Runs `f` in a session around the temporary tables. The statement also reads `reads`.
    fn run_on_temporary<R>(
        &mut self,
        reads: &[TableNameRef<'_>],
        f: impl FnOnce(&mut Session) -> Result<R, SqlError>,
    ) -> Result<R, SqlError> {
        let session_db = self.config.database.clone();
        let needs = self.virtual_schema_needs_for_refs(reads, session_db.as_deref());
        let stored: Vec<TableNameRef<'_>> = (reads.iter().copied())
            .filter(|(db, table)| !self.is_temporary_name(*db, table))
            .filter(|(db, _)| !is_virtual_schema_name(db.or(session_db.as_deref())))
            .collect();
        let temp = Arc::clone(self.temp.get_or_insert_default());
        temp.count_for(&self.config.memory);
        let mut inner = self.open_temporary(&temp);
        let result = if stored.is_empty() && !needs.info {
            let _own = other_tables::enter(None);
            f(&mut inner)
        } else {
            let inner = &mut inner;
            self.with_stored_tables(&stored, needs.info, || f(inner))
        };
        self.close_temporary(&temp, inner);
        result
    }

    /// A session whose catalog is the temporary tables, with the state of this one.
    fn open_temporary(&mut self, temp: &TempTables) -> Session {
        let mut stored = Arc::unwrap_or_clone(std::mem::take(&mut temp.inner().stored));
        if let Some(db) = &self.config.database {
            stored
                .database_collations
                .entry(db.clone())
                .or_insert_with(|| self.database_collation_for(db));
        }
        let mut inner = Session::with_config(SessionConfig::default());
        inner.config = self.config.clone();
        inner.catalog = CatalogBackend::Owned(Catalog::from_memory(stored));
        inner.autocommit = self.autocommit;
        inner.only_temporary = Some(Caller {
            is_admin: self.caller_is_super_or_admin(),
        });
        inner.last_insert_id = self.last_insert_id;
        inner.cancel_flag.clone_from(&self.cancel_flag);
        inner.cancel_registry.clone_from(&self.cancel_registry);
        inner.observability.clone_from(&self.observability);
        inner.runtime_config.clone_from(&self.runtime_config);
        inner.load_deadline = self.load_deadline;
        inner
            .live_database_override
            .clone_from(&self.live_database_override);
        std::mem::swap(&mut inner.user_vars, &mut self.user_vars);
        std::mem::swap(&mut inner.active_trigger_ctx, &mut self.active_trigger_ctx);
        std::mem::swap(
            &mut inner.active_string_wire_params,
            &mut self.active_string_wire_params,
        );
        inner
    }

    fn close_temporary(&mut self, temp: &TempTables, mut inner: Session) {
        std::mem::swap(&mut inner.user_vars, &mut self.user_vars);
        std::mem::swap(&mut inner.active_trigger_ctx, &mut self.active_trigger_ctx);
        std::mem::swap(
            &mut inner.active_string_wire_params,
            &mut self.active_string_wire_params,
        );
        self.last_insert_id = inner.last_insert_id;
        self.last_ok_insert_id = inner.last_ok_insert_id;
        self.last_info = inner.last_info.take();
        self.last_warnings.append(&mut inner.last_warnings);
        if let CatalogBackend::Owned(catalog) = inner.catalog {
            let mut inner = temp.inner();
            inner.stored = Arc::new(catalog.into_memory());
            inner.measure();
        }
    }

    /// Runs `f` with the tables of the server as the second store.
    fn with_stored_tables<R>(
        &mut self,
        reads: &[TableNameRef<'_>],
        needs_info: bool,
        f: impl FnOnce() -> Result<R, SqlError>,
    ) -> Result<R, SqlError> {
        let accounts = self.account_store.clone();
        let user = self.config.current_user.clone();
        let host = self.config.current_host.clone();
        let filter = UserTableFilter {
            account_store: accounts.as_ref(),
            user: user.as_deref(),
            host: &host,
            needs_info,
            perf_tables: None,
            perf_schema_denied: false,
            info_triggers: None,
        };
        let info_schema = |store: &mut QueryStore<'_>| {
            Ok(needs_info
                .then(|| store.virtual_schemas().info_schema.cloned())
                .flatten())
        };
        let mut f = Some(f);
        if matches!(self.catalog, CatalogBackend::Shared(_)) {
            return self.exec_shared_dml(
                &[],
                reads,
                TableAccess::Direct,
                false,
                |tx, sc, _, ctx| {
                    tx.await_seen_commits(sc);
                    let snapshot = sc.mvcc().register_snapshot();
                    let expired = snapshot.expiry_flag();
                    let pages = sc.open_frozen_pages();
                    let write_buf = std::mem::take(&mut tx.write_buf);
                    let mut tables = SharedTables {
                        catalog: sc.clone(),
                        snapshot,
                        pages: pages.map(RefCell::new),
                        write_buf: RefCell::new(write_buf),
                        info_schema: None,
                    };
                    if needs_info {
                        let mut view = sc.open_read_view();
                        tables.info_schema = with_catalog_query_store(
                            &mut view,
                            None,
                            true,
                            Some(filter),
                            Some(ctx),
                            info_schema,
                        )?;
                    }
                    let tables = Rc::new(tables);
                    let result = {
                        let _other = other_tables::enter(Some(tables.clone()));
                        let f = f
                            .take()
                            .expect("without locks on what is read this runs once");
                        f()
                    };
                    tx.write_buf = tables.write_buf.take();
                    if expired.load(std::sync::atomic::Ordering::Acquire) {
                        return Err(SqlError::snapshot_expired());
                    }
                    result
                },
            );
        }
        let empty = CatalogBackend::Owned(Catalog::new());
        let CatalogBackend::Owned(mut catalog) = std::mem::replace(&mut self.catalog, empty) else {
            unreachable!("a shared catalog was handled above");
        };
        let tx = self.active_tx.take();
        let ctx = self.make_eval_ctx();
        let info_schema = with_owned_query_store(
            &mut catalog,
            tx.as_ref(),
            needs_info,
            Some(filter),
            Some(ctx),
            info_schema,
        );
        let mut tables = OwnedTables {
            catalog: RefCell::new(catalog),
            tx: RefCell::new(tx),
            info_schema: None,
        };
        let result = match info_schema {
            Ok(info_schema) => {
                tables.info_schema = info_schema;
                Ok(())
            }
            Err(err) => Err(err),
        };
        let tables = Rc::new(tables);
        let result = result.and_then(|()| {
            let _other = other_tables::enter(Some(tables.clone()));
            f.take().expect("runs once")()
        });
        self.catalog = CatalogBackend::Owned(tables.catalog.take());
        self.active_tx = tables.tx.take();
        result
    }

    /// The rows of a query that a temporary table gets: like those of any `INSERT ... SELECT`,
    /// the latest committed ones.
    fn rows_for_write(
        &mut self,
        query: &QueryBody<'_>,
        params: &[Value],
    ) -> Result<(Vec<ColumnMeta>, Vec<Vec<Value>>), SqlError> {
        let mut refs = Vec::new();
        collect_query_table_refs(query, &mut refs);
        let session_db = self.config.database.clone();
        let needs = self.virtual_schema_needs_for_refs(&refs, session_db.as_deref());
        let stored: Vec<TableNameRef<'_>> = (refs.iter().copied())
            .filter(|(db, table)| !self.is_temporary_name(*db, table))
            .filter(|(db, _)| !is_virtual_schema_name(db.or(session_db.as_deref())))
            .collect();
        let output = if stored.is_empty() || !matches!(self.catalog, CatalogBackend::Shared(_)) {
            let text_rows = self.text_rows.take();
            let output = self.exec_query_stmt(QueryRef::Body(query), params);
            self.text_rows = text_rows;
            output?
        } else {
            let accounts = self.account_store.clone();
            let user = self.config.current_user.clone();
            let host = self.config.current_host.clone();
            let perf_schema_denied = !self.caller_is_super_or_admin();
            let perf_tables =
                (needs.perf && !perf_schema_denied).then(|| self.build_perf_schema_tables());
            let info_triggers = self.info_triggers_if_needed(needs.info);
            let filter = UserTableFilter {
                account_store: accounts.as_ref(),
                user: user.as_deref(),
                host: &host,
                needs_info: needs.info,
                perf_tables: perf_tables.as_ref(),
                perf_schema_denied,
                info_triggers: info_triggers.as_deref(),
            };
            self.exec_shared_dml(&[], &stored, TableAccess::Direct, true, |tx, sc, _, ctx| {
                tx.await_seen_commits(sc);
                let snapshot = sc.mvcc().register_snapshot();
                let mut read = StatementRead {
                    view: sc.open_read_view(),
                    snap_seq: Some(snapshot.snap_seq()),
                    expired: Some(snapshot.expiry_flag()),
                    snapshot_guard: Some(snapshot),
                };
                read.run(
                    sc,
                    Some(&tx.write_buf),
                    needs.info,
                    Some(filter),
                    Some(ctx),
                    |store| execute_query_body(store, query, ctx, params),
                )
            })?
        };
        match output {
            QueryOutput::Rows { columns, rows } => Ok((columns, rows)),
            QueryOutput::Exec { .. } => Err(SqlError::unsupported("a query without rows", None)),
        }
    }
}

/// Changes the rows of temporary tables in `pending` and returns those of other tables.
pub(super) fn update_temporary_rows(
    pending: PendingTableUpdates,
    ctx: EvalCtx<'_>,
) -> Result<PendingTableUpdates, SqlError> {
    let mut others = PendingTableUpdates::new();
    for (key, rows) in pending {
        if other_tables::key_elsewhere(&key).is_none() {
            others.insert(key, rows);
            continue;
        }
        let mut rows = Some(rows);
        other_tables::change_temporary(&key, &mut |table| {
            let updates = prepare_in_memory_updates(table, rows.take().unwrap_or_default(), ctx)?;
            let updates = updates
                .into_iter()
                .map(|u| (u.old_primary_key, u.old_row, u.new_row, u.changed))
                .collect();
            table.apply_updates(updates).map_err(SqlError::from)
        })?;
    }
    Ok(others)
}

/// Deletes the rows of temporary tables among `rows` and returns those of other tables.
pub(super) fn delete_temporary_rows(
    rows: Vec<(String, Vec<KeyedRow>)>,
) -> Result<Vec<(String, Vec<KeyedRow>)>, SqlError> {
    let (temporary, others): (Vec<_>, Vec<_>) =
        (rows.into_iter()).partition(|(key, _)| other_tables::key_elsewhere(key).is_some());
    for (key, rows) in temporary {
        other_tables::change_temporary(&key, &mut |table| {
            table.delete_rows(&rows).map_err(SqlError::from)
        })?;
    }
    Ok(others)
}

/// Whether a statement calls `table` by the name `name`.
fn is_called(table: &TableRef<'_>, name: &str) -> bool {
    (table.alias.as_ref())
        .or_else(|| table.table_name_ident())
        .is_some_and(|called| called.name.eq_ignore_ascii_case(name))
}

/// The rows of `output` with the text of one column changed.
fn shown_as_temporary(
    mut output: QueryOutput,
    column: usize,
    change: impl Fn(&str) -> String,
) -> QueryOutput {
    if let QueryOutput::Rows { rows, .. } = &mut output {
        for row in rows {
            if let Some(Value::Text(text)) = row.get_mut(column) {
                *text = change(text);
            }
        }
    }
    output
}
