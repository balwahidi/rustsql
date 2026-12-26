//! A `DELETE` of one table decides about each row when it comes to it, where MySQL reads the table
//! in the order in which it deletes. Then a condition can see what the foreign keys have done with
//! the rows before it. It does not where MySQL finds all rows first: because it sorts them, or turns
//! a subquery into a join that reads the table of the subquery first. Which of the two it does for a
//! join depends on its estimates; here it follows from the sizes of the tables, as for small ones.
//! In the same way the rows of `REPLACE` and of an upsert are read one by one: those of its query,
//! and what the subqueries in `VALUES` find.

use super::*;
use crate::ast::{BinaryOp, SortDirection};
use crate::exec::{
    DmlSubqueryCache, eval_single_table_where_with_cache_and_alias, expr_has_subquery, has_part,
};

/// The rows that a `DELETE` which reads live looks at.
pub(super) struct LiveRead {
    /// What a row must match when the statement starts: the foreign keys cannot make that true.
    pub(super) candidates: Option<Expr<'static>>,
}

/// The table of a `DELETE` whose foreign keys change tables.
struct Target<'s> {
    db: &'s str,
    schema: &'s TableSchema,
    storage_key: &'s str,
    /// The database, in lower case, and name of each table that the keys change.
    changed: HashSet<(String, String)>,
}

impl Session {
    /// Whether the foreign keys can change what the condition of the `DELETE` finds for the rows
    /// that it has not come to yet.
    pub(super) fn live_delete_read(
        &mut self,
        stmt: &DeleteStmt<'_>,
        db: &str,
        schema: &TableSchema,
        storage_key: &str,
        params: &[Value],
    ) -> Result<Option<LiveRead>, SqlError> {
        let Some(condition) = &stmt.where_clause else {
            return Ok(None);
        };
        let has_subquery = expr_has_subquery(condition);
        let refers_to_itself =
            (schema.foreign_keys.iter()).any(|fk| fk.ref_table.eq_ignore_ascii_case(&schema.name));
        // Without a subquery only a key of the table itself can change what the condition reads.
        if !self.config.foreign_key_checks
            || !has_subquery && !refers_to_itself
            || !self.with_catalog(|cat| catalog_has_referencing_fks(cat, db, &schema.name))
        {
            return Ok(None);
        }
        // Reading a secondary index instead of sorting pays only for a `LIMIT` below the size of
        // the table.
        let is_limited = match stmt.limit.map(|limit| limit.resolve(params)).transpose()? {
            Some(_) if stmt.order_by.is_empty() => true,
            Some(limit) => {
                let key = storage_key.to_owned();
                let rows = self.with_latest_store(VirtualSchemaNeeds::default(), |store, _| {
                    store.table_row_count(&key)
                })?;
                is_primary_order(&stmt.order_by, schema) || (limit as u64) < rows
            }
            None => false,
        };
        if !sorts_no_rows(stmt, is_limited, schema, condition) {
            return Ok(None);
        }
        let target = Target {
            db,
            schema,
            storage_key,
            changed: self.with_catalog(|cat| {
                tables_changed_by_keys(cat, db, &schema.name, |fk| fk.on_delete.changes_children())
            }),
        };
        // A key sets a column of a row to `NULL` that the condition reads.
        let changes_rows = target.changed.contains(&table_id(db, &schema.name))
            && schema.foreign_keys.iter().any(|fk| {
                fk.on_delete == OnDeleteAction::SetNull
                    && fk.ref_table.eq_ignore_ascii_case(&schema.name)
                    && (fk.columns.iter())
                        .any(|&column| names_column(condition, &schema.columns[column].name))
            });
        let mut terms = Vec::new();
        and_terms(condition, &mut terms);
        let is_join = stmt.limit.is_none() && stmt.order_by.is_empty();
        let mut reads_changes = false;
        for term in terms {
            if expr_has_subquery(term)
                && !(is_join && self.is_read_first(term, &target)?)
                && !self.sees_no_change(term, &target, true)
            {
                reads_changes = true;
            }
        }
        if !changes_rows && !reads_changes {
            return Ok(None);
        }
        let candidates = (!changes_rows)
            .then(|| terms_without_subquery(condition))
            .flatten();
        Ok(Some(LiveRead {
            candidates: candidates.map(Expr::into_owned),
        }))
    }

    /// Whether what `REPLACE` or an upsert reads can be changed by the keys before it has read it
    /// all, so that it has to store each row before it computes the next one.
    pub(super) fn insert_reads_live(&mut self, stmt: &InsertStmt<'_>) -> Result<bool, SqlError> {
        let is_replace = stmt.mode == InsertMode::Replace;
        if !is_replace && stmt.on_duplicate.is_empty() || !self.config.foreign_key_checks {
            return Ok(false);
        }
        let mut refs = Vec::new();
        match &stmt.source {
            InsertSource::Values(rows) => {
                for expr in rows.iter().flatten().filter(|e| expr_has_subquery(e)) {
                    collect_expr_table_refs(expr, &mut refs);
                }
            }
            InsertSource::Query(query) => collect_query_table_refs(query, &mut refs),
        }
        if refs.is_empty() {
            return Ok(false);
        }
        let Ok((db, _, schema)) = self.lookup_table_schema(&stmt.table, false) else {
            return Ok(false);
        };
        if !self.with_catalog(|cat| catalog_has_referencing_fks(cat, &db, &schema.name)) {
            return Ok(false);
        }
        let changed = self.with_catalog(|cat| {
            tables_changed_by_keys(cat, &db, &schema.name, |fk| {
                is_replace && fk.on_delete.changes_children()
                    || !stmt.on_duplicate.is_empty() && fk.on_update.changes_children()
            })
        });
        let read = self.tables_used(&refs);
        let reads = |(db, name): &(String, String)| changed.contains(&table_id(db, name));
        let target = table_id(&db, &schema.name);
        Ok(read.iter().any(reads)
            && match &stmt.source {
                InsertSource::Values(_) => true,
                // A query that reads the table it writes finds all rows first.
                InsertSource::Query(query) => {
                    !(read.iter()).any(|(db, name)| table_id(db, name) == target)
                        && self.query_reads_live(query)
                }
            })
    }

    /// Whether MySQL reads the rows of this query one by one while it stores them: it is of one
    /// table, and nothing in it takes all rows first.
    fn query_reads_live(&mut self, query: &QueryBody<'_>) -> bool {
        let QueryBody::Select(select) = query else {
            return false;
        };
        let is_plain = !select.distinct
            && select.joins.is_empty()
            && select.group_by.is_empty()
            && select.having.is_none()
            && select.limit.is_none()
            && select.ctes.is_empty()
            && !select.projection.iter().any(|item| {
                matches!(item, SelectProjectionItem::Expr { expr, .. } if is_of_all_rows(expr))
            });
        let Some(from) = select.from.as_ref().filter(|_| is_plain) else {
            return false;
        };
        let TableSource::Named { schema, name } = &from.source else {
            return false;
        };
        let table = QualifiedTable {
            schema: schema.clone(),
            table: name.clone(),
        };
        let Ok((_, _, schema)) = self.lookup_table_schema(&table, false) else {
            return false;
        };
        schema.has_pk() && is_index_order(&select.order_by, &schema).is_some()
    }

    /// The rows of a query that [`Self::insert_reads_live`] is true for, to be read one by one.
    pub(super) fn live_rows(
        &mut self,
        query: &QueryBody<'_>,
        params: &[Value],
    ) -> Result<LiveRows, SqlError> {
        let QueryBody::Select(select) = query else {
            unreachable!("a live query is a SELECT");
        };
        let mut select = (**select).clone().into_owned();
        // A subquery that takes nothing from the rows is computed once.
        for item in &mut select.projection {
            if let SelectProjectionItem::Expr { expr, .. } = item {
                self.compute_fixed_subqueries(expr, params)?;
            }
        }
        if let Some(condition) = &mut select.where_clause {
            self.compute_fixed_subqueries(condition, params)?;
        }
        let from = select.from.as_ref().expect("a live query reads a table");
        let TableSource::Named { schema, name } = &from.source else {
            unreachable!("a live query reads a table");
        };
        let table = QualifiedTable {
            schema: schema.clone(),
            table: name.clone(),
        };
        let (_, _, schema) = self.lookup_table_schema(&table, false)?;
        // A secondary index that has all the query reads is read instead of the table. A row
        // that the keys move in it has been passed by then.
        let index = match select.order_by.is_empty() {
            true => covering_index(&select, &schema),
            false => &[],
        };
        let span = name.span;
        let ident = |name: &str| Ident {
            name: Cow::Owned(name.to_owned()),
            quoted: true,
            span,
        };
        let key: Vec<Expr<'static>> = (index.iter().chain(schema.pk_cols()))
            .map(|&column| Expr {
                kind: ExprKind::Column {
                    schema: None,
                    table: None,
                    column: ident(&schema.columns[column].name),
                },
                span,
            })
            .collect();
        let mut keys = select.clone();
        keys.where_clause = None;
        if !index.is_empty() {
            keys.order_by = (key.iter())
                .map(|column| OrderByItem {
                    expr: column.clone(),
                    direction: SortDirection::Asc,
                })
                .collect();
        }
        keys.projection = (key.iter())
            .map(|column| SelectProjectionItem::Expr {
                expr: column.clone(),
                alias: None,
                raw_text: Cow::Borrowed(""),
            })
            .collect();
        let keys = self
            .query_output(&QueryBody::Select(Box::new(keys)), params)?
            .1;
        // The query for one row, which is named by its key.
        for (at, column) in key.into_iter().enumerate() {
            let is_it = Expr {
                kind: ExprKind::Binary {
                    op: BinaryOp::NullSafeEq,
                    left: Box::new(column),
                    right: Box::new(Expr {
                        kind: ExprKind::Placeholder(params.len() + at),
                        span,
                    }),
                },
                span,
            };
            select.where_clause = Some(match select.where_clause.take() {
                None => is_it,
                Some(condition) => Expr {
                    kind: ExprKind::Binary {
                        op: BinaryOp::And,
                        left: Box::new(condition),
                        right: Box::new(is_it),
                    },
                    span,
                },
            });
        }
        select.order_by.clear();
        Ok(LiveRows {
            keys: keys.into_iter(),
            query: QueryBody::Select(Box::new(select)),
            params: params.to_vec(),
        })
    }

    fn query_output(
        &mut self,
        query: &QueryBody<'_>,
        params: &[Value],
    ) -> Result<(Vec<ColumnMeta>, Vec<Vec<Value>>), SqlError> {
        let output = self.read_and_lock(|sess| sess.exec_latest_query_body(query, params))?;
        let QueryOutput::Rows { columns, rows } = output else {
            unreachable!("QueryBody always returns Rows");
        };
        Ok((columns, rows))
    }

    fn compute_fixed_subqueries(
        &mut self,
        expr: &mut Expr<'static>,
        params: &[Value],
    ) -> Result<(), SqlError> {
        if matches!(expr.kind, ExprKind::ScalarSubquery(_)) {
            if !self.reads_outer_columns(expr) {
                let value = self.eval_expr_standalone(expr, params, "field list", false)?;
                *expr = dml_syntax::literal(value, expr);
            }
            return Ok(());
        }
        expr.for_each_child_mut(&mut |child| self.compute_fixed_subqueries(child, params))
    }

    /// Whether no subquery in `expr` can find something else for a row because of what the keys did
    /// with the rows before it.
    fn sees_no_change(&mut self, expr: &Expr<'_>, target: &Target<'_>, is_term: bool) -> bool {
        let (query, column, negated) = match &expr.kind {
            ExprKind::ScalarSubquery(query) => (query, None, false),
            ExprKind::Exists { query, negated } => (query, None, *negated),
            ExprKind::InSubquery {
                expr,
                query,
                negated,
            } => (query, Some(&**expr), *negated || !is_term),
            ExprKind::QuantifiedSubquery { .. } => return !self.reads_changed(expr, target),
            ExprKind::Not(inner) => return self.sees_no_change(inner, target, false),
            _ => {
                let mut unseen = true;
                let _ = expr.clone().for_each_child_mut::<()>(&mut |child| {
                    unseen &= self.sees_no_change(child, target, false);
                    Ok(())
                });
                return unseen;
            }
        };
        // MySQL computes a subquery that takes nothing from the row once. `IN` is another matter.
        !self.reads_changed(expr, target)
            || column.is_none() && !self.reads_outer_columns(expr)
            || self.reads_own_children(query, column, negated, target)
    }

    fn reads_changed(&self, expr: &Expr<'_>, target: &Target<'_>) -> bool {
        let mut refs = Vec::new();
        collect_expr_table_refs(expr, &mut refs);
        (self.tables_used(&refs).iter())
            .any(|(db, name)| target.changed.contains(&table_id(db, name)))
    }

    /// Whether the subquery reads nothing that the keys change but the rows that refer to the row
    /// it is run for. Those are changed only when that row is deleted.
    fn reads_own_children(
        &mut self,
        query: &QueryBody<'_>,
        column: Option<&Expr<'_>>,
        negated: bool,
        target: &Target<'_>,
    ) -> bool {
        let Some(inner) = self.single_table(query, target) else {
            return false;
        };
        // Its changes come from one key only, which refers to a unique key of the table.
        let parents: Vec<&ForeignKeyDef> = (inner.schema.foreign_keys.iter())
            .filter(|fk| fk.on_delete.changes_children())
            .collect();
        let [fk] = parents[..] else {
            return false;
        };
        if !fk.ref_table.eq_ignore_ascii_case(&target.schema.name)
            || negated && column.is_some() && fk.on_delete != OnDeleteAction::Cascade
        {
            return false;
        }
        let referenced: Vec<usize> = (fk.ref_columns.iter())
            .filter_map(|name| target.schema.find_column(name).map(|(at, _)| at))
            .collect();
        let is_unique = target.schema.pk_cols() == referenced
            || (target.schema.indexes.iter())
                .any(|index| index.unique && index.columns == referenced);
        let mut pairs = Vec::new();
        if let Some(column) = column {
            pairs.extend(inner.selected().zip(target.column(column)));
        }
        let mut terms = Vec::new();
        if let Some(condition) = &inner.select.where_clause {
            and_terms(condition, &mut terms);
        }
        for term in terms {
            if let ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } = &term.kind
            {
                for (a, b) in [(left, right), (right, left)] {
                    pairs.extend(inner.column(a).zip(inner.outer_column(b, target)));
                }
            }
        }
        is_unique
            && (fk.columns.iter().zip(&referenced))
                .all(|(&child, &parent)| pairs.contains(&(child, parent)))
    }

    /// Whether MySQL reads the table of this term first and looks up the rows of the target for it.
    fn is_read_first(&mut self, term: &Expr<'_>, target: &Target<'_>) -> Result<bool, SqlError> {
        let (query, column) = match &term.kind {
            ExprKind::Exists {
                query,
                negated: false,
            } => (query, None),
            ExprKind::InSubquery {
                expr,
                query,
                negated: false,
            } => (query, Some(&**expr)),
            _ => return Ok(false),
        };
        let Some(inner) = self.single_table(query, target) else {
            return Ok(false);
        };
        // What the subquery compares of its table, and whether with `=`.
        let mut compared = None;
        if column.is_some() {
            let QueryBody::Select(select) = &**query else {
                return Ok(false);
            };
            if let [SelectProjectionItem::Expr { .. }] = &select.projection[..] {
                compared = Some((inner.selected(), true));
            }
        } else if let Some(condition) = &inner.select.where_clause {
            let mut terms = Vec::new();
            and_terms(condition, &mut terms);
            for term in terms {
                if let ExprKind::Binary { op, left, right } = &term.kind {
                    for (a, b) in [(left, right), (right, left)] {
                        let is_outer = has_part(b, &|kind| matches!(kind, ExprKind::Column { .. }))
                            && inner.column(b).is_none();
                        if is_outer && !compared.is_some_and(|(_, is_equal)| is_equal) {
                            compared = Some((inner.column(a), *op == BinaryOp::Eq));
                        }
                    }
                }
            }
        }
        let (compared, is_equal) = compared.unwrap_or((None, false));
        let is_indexed = compared.is_some_and(|column| {
            inner.schema.pk_cols().first() == Some(&column)
                || (inner.schema.indexes.iter()).any(|index| index.columns.first() == Some(&column))
        });
        let (own, other) = (target.storage_key.to_owned(), inner.storage_key.clone());
        let (rows, inner_rows) = self
            .with_latest_store(VirtualSchemaNeeds::default(), |store, _| {
                Ok((store.table_row_count(&own)?, store.table_row_count(&other)?))
            })?;
        Ok(inner_rows <= rows && (is_equal || !is_indexed) && (inner_rows < rows || !is_indexed))
    }

    /// The `SELECT` of one table that `query` is, without anything that keeps MySQL from merging it.
    fn single_table<'q, 'a>(
        &mut self,
        query: &'q QueryBody<'a>,
        target: &Target<'_>,
    ) -> Option<Inner<'q, 'a>> {
        let QueryBody::Select(select) = query else {
            return None;
        };
        let is_plain = select.joins.is_empty()
            && select.group_by.is_empty()
            && select.having.is_none()
            && select.limit.is_none()
            && select.ctes.is_empty();
        let from = select.from.as_ref().filter(|_| is_plain)?;
        let TableSource::Named { schema, name } = &from.source else {
            return None;
        };
        let has_subquery = select.where_clause.as_ref().is_some_and(expr_has_subquery)
            || select.projection.iter().any(|item| {
                matches!(item, SelectProjectionItem::Expr { expr, .. } if expr_has_subquery(expr))
            });
        if has_subquery {
            return None;
        }
        let table = QualifiedTable {
            schema: Some(schema.clone().unwrap_or_else(|| Ident {
                name: Cow::Owned(target.db.to_owned()),
                quoted: true,
                span: name.span,
            })),
            table: name.clone(),
        };
        let (_, storage_key, schema) = self.lookup_table_schema(&table, false).ok()?;
        let alias = from.alias.as_ref().unwrap_or(name);
        Some(Inner {
            select,
            alias: alias.name.to_string(),
            schema,
            storage_key,
        })
    }

    /// Whether the condition of the `DELETE` holds for `row` with the rows as they are now.
    pub(super) fn holds_now(
        &mut self,
        condition: &Expr<'_>,
        target_db: &str,
        schema: &TableSchema,
        row: &[Value],
        params: &[Value],
    ) -> Result<bool, SqlError> {
        self.read_and_lock(|sess| {
            let needs = sess.expr_virtual_schema_needs(condition);
            sess.with_latest_store(needs, |store, ctx| {
                let ctx = EvalCtx {
                    dml_target_db: Some(target_db),
                    ..ctx
                };
                let cache = &mut DmlSubqueryCache::default();
                eval_single_table_where_with_cache_and_alias(
                    store, condition, schema, None, row, ctx, params, cache,
                )
            })
        })
    }
}

/// The rows of a query that are read one by one.
pub(super) struct LiveRows {
    /// The primary key of each row that there is at the start.
    keys: std::vec::IntoIter<Vec<Value>>,
    query: QueryBody<'static>,
    params: Vec<Value>,
}

impl LiveRows {
    pub(super) fn len(&self) -> usize {
        self.keys.len()
    }

    /// The next row as it is now, for the columns `targets`. `None` if the keys have deleted it,
    /// or changed it so that the query leaves it out.
    pub(super) fn next(
        &mut self,
        session: &mut Session,
        schema: &TableSchema,
        targets: &[usize],
    ) -> Result<Option<Vec<Value>>, SqlError> {
        let Some(key) = self.keys.next() else {
            return Ok(None);
        };
        let params: Vec<Value> = self.params.iter().cloned().chain(key).collect();
        let (columns, mut rows) = session.query_output(&self.query, &params)?;
        assign_query_rows(&mut rows, &columns, &self.query, schema, targets);
        Ok(rows.pop())
    }
}

/// The table that a subquery reads.
struct Inner<'q, 'a> {
    select: &'q SelectStmt<'a>,
    alias: String,
    schema: TableSchema,
    storage_key: String,
}

impl Inner<'_, '_> {
    /// The column of its table that `expr` names.
    fn column(&self, expr: &Expr<'_>) -> Option<usize> {
        let ExprKind::Column { table, column, .. } = &expr.kind else {
            return None;
        };
        if (table.as_ref()).is_some_and(|table| !table.name.eq_ignore_ascii_case(&self.alias)) {
            return None;
        }
        self.schema.find_column(&column.name).map(|(at, _)| at)
    }

    /// The column of the target that `expr` names inside the subquery.
    fn outer_column(&self, expr: &Expr<'_>, target: &Target<'_>) -> Option<usize> {
        let ExprKind::Column { table, .. } = &expr.kind else {
            return None;
        };
        let is_outer = match table {
            Some(table) => !table.name.eq_ignore_ascii_case(&self.alias),
            None => self.column(expr).is_none(),
        };
        is_outer.then(|| target.column(expr)).flatten()
    }

    /// The column that is all the subquery selects.
    fn selected(&self) -> Option<usize> {
        match &self.select.projection[..] {
            [SelectProjectionItem::Expr { expr, .. }] => self.column(expr),
            _ => None,
        }
    }
}

impl Target<'_> {
    fn column(&self, expr: &Expr<'_>) -> Option<usize> {
        let ExprKind::Column { table, column, .. } = &expr.kind else {
            return None;
        };
        if (table.as_ref()).is_some_and(|t| !t.name.eq_ignore_ascii_case(&self.schema.name)) {
            return None;
        }
        self.schema.find_column(&column.name).map(|(at, _)| at)
    }
}

/// The tables whose rows the foreign keys change when rows of `db`.`table` are changed.
/// `changes` says whether a key does that.
fn tables_changed_by_keys(
    cat: &Catalog,
    db: &str,
    table: &str,
    changes: impl Fn(&ForeignKeyDef) -> bool,
) -> HashSet<(String, String)> {
    let metas = catalog_all_table_metas(cat);
    let mut changed = HashSet::new();
    let mut parents = vec![(db.to_owned(), table.to_owned())];
    while let Some((parent_db, parent)) = parents.pop() {
        for (_, child_db, _, child, _) in &metas {
            let cascades = (child.foreign_keys.iter()).any(|fk| {
                changes(fk) && fk_targets_table_in_metas(&metas, child_db, fk, &parent_db, &parent)
            });
            if cascades && changed.insert(table_id(child_db, &child.name)) {
                parents.push((child_db.clone(), child.name.clone()));
            }
        }
    }
    changed
}

/// Whether a delete of a row of the table may take other rows of it: it can only with a
/// cascading key of its own.
pub(super) fn may_cascade_to_itself(schema: &TableSchema, ctx: EvalCtx<'_>) -> bool {
    ctx.config.foreign_key_checks
        && (schema.foreign_keys.iter()).any(|fk| fk.on_delete == OnDeleteAction::Cascade)
}

/// Whether it can, directly or through other tables. Such rows do not count to the `LIMIT` of the
/// statement.
pub(super) fn cascades_to_itself(
    cat: &Catalog,
    db: &str,
    schema: &TableSchema,
    ctx: EvalCtx<'_>,
) -> bool {
    may_cascade_to_itself(schema, ctx)
        && tables_changed_by_keys(cat, db, &schema.name, |fk| {
            fk.on_delete == OnDeleteAction::Cascade
        })
        .contains(&table_id(db, &schema.name))
}

fn table_id(db: &str, table: &str) -> (String, String) {
    (db.to_ascii_lowercase(), table.to_ascii_lowercase())
}

/// Whether the value of `expr` comes from more rows than one.
fn is_of_all_rows(expr: &Expr<'_>) -> bool {
    if matches!(
        expr.kind,
        ExprKind::Aggregate { .. } | ExprKind::GroupConcat { .. } | ExprKind::Window { .. }
    ) {
        return true;
    }
    let mut is_so = false;
    let _ = expr.clone().for_each_child_mut::<()>(&mut |child| {
        is_so |= is_of_all_rows(child);
        Ok(())
    });
    is_so
}

/// The columns of the first secondary index of `schema` that has all that `select` reads of it,
/// none if there is no such index.
fn covering_index<'s>(select: &SelectStmt<'_>, schema: &'s TableSchema) -> &'s [usize] {
    let mut exprs: Vec<&Expr<'_>> = Vec::new();
    for item in &select.projection {
        let SelectProjectionItem::Expr { expr, .. } = item else {
            return &[];
        };
        exprs.push(expr);
    }
    exprs.extend(&select.where_clause);
    let is_read =
        |column: usize| (exprs.iter()).any(|expr| names_column(expr, &schema.columns[column].name));
    let covers = |index: &&IndexDef| {
        (0..schema.columns.len()).all(|column| {
            !is_read(column)
                || index.columns.contains(&column)
                || schema.pk_cols().contains(&column)
        })
    };
    if exprs.iter().any(|expr| expr_has_subquery(expr)) {
        return &[];
    }
    (schema.indexes.iter().find(covers)).map_or(&[], |index| &index.columns)
}

/// The columns of `order_by`, if it is the order of an index in one direction.
fn is_index_order(order_by: &[OrderByItem<'_>], schema: &TableSchema) -> Option<Vec<usize>> {
    let order = (order_by.iter())
        .map(|item| match &item.expr.kind {
            ExprKind::Column { column, .. } if item.direction == order_by[0].direction => {
                schema.find_column(&column.name).map(|(at, _)| at)
            }
            _ => None,
        })
        .collect::<Option<Vec<usize>>>()?;
    let primary = schema.pk_cols();
    let secondary = schema.indexes.iter().map(|index| &index.columns[..]);
    std::iter::once(&[] as &[usize])
        .chain(secondary)
        // The primary key comes after the columns of an index.
        .any(|columns| {
            let key: Vec<usize> = columns.iter().chain(primary).copied().collect();
            key.starts_with(&order)
        })
        .then_some(order)
}

fn is_primary_order(order_by: &[OrderByItem<'_>], schema: &TableSchema) -> bool {
    is_index_order(order_by, schema).is_some_and(|order| schema.pk_cols().starts_with(&order))
}

/// Whether MySQL deletes the rows while it reads them in the order of the statement: it has none,
/// or that of an index, which it reads instead of sorting where a `LIMIT` or a range of the index
/// makes that pay.
fn sorts_no_rows(
    stmt: &DeleteStmt<'_>,
    is_limited: bool,
    schema: &TableSchema,
    condition: &Expr<'_>,
) -> bool {
    if stmt.order_by.is_empty() {
        return true;
    }
    let Some(order) = is_index_order(&stmt.order_by, schema) else {
        return false;
    };
    let mut terms = Vec::new();
    and_terms(condition, &mut terms);
    let is_first = |expr: &Expr<'_>| {
        matches!(&expr.kind, ExprKind::Column { column, .. }
            if schema.find_column(&column.name).map(|(at, _)| at) == order.first().copied())
    };
    // For the order of the primary key and a `LIMIT`, MySQL still takes a range that the condition
    // has on another index, and sorts what it finds there.
    let has_other_range = schema.pk_cols().starts_with(&order)
        && (terms.iter()).any(|term| {
            range_column(term, schema).is_some_and(|at| {
                schema.pk_cols().first() != Some(&at)
                    && (schema.indexes.iter()).any(|index| index.columns.first() == Some(&at))
            })
        });
    is_limited && !has_other_range
        || terms.iter().any(|term| match &term.kind {
            ExprKind::Binary { op, left, right } => {
                matches!(
                    op,
                    BinaryOp::Eq | BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq
                ) && (is_first(left) || is_first(right))
            }
            ExprKind::Between { expr, .. } | ExprKind::InList { expr, .. } => is_first(expr),
            _ => false,
        })
}

/// The column of which `term` asks for a range of values.
fn range_column(term: &Expr<'_>, schema: &TableSchema) -> Option<usize> {
    let column = |expr: &Expr<'_>| match &expr.kind {
        ExprKind::Column { column, .. } => schema.find_column(&column.name).map(|(at, _)| at),
        _ => None,
    };
    match &term.kind {
        ExprKind::Binary { op, left, right } => match op {
            BinaryOp::Or => {
                range_column(left, schema).filter(|&at| range_column(right, schema) == Some(at))
            }
            BinaryOp::Neq | BinaryOp::Lt | BinaryOp::LtEq | BinaryOp::Gt | BinaryOp::GtEq => {
                match (column(left), column(right)) {
                    (Some(at), None) | (None, Some(at)) => Some(at),
                    _ => None,
                }
            }
            _ => None,
        },
        ExprKind::IsNull { expr, .. } => column(expr),
        ExprKind::Between {
            expr,
            negated: false,
            ..
        } => column(expr),
        ExprKind::InList {
            expr,
            list,
            negated: false,
        } if list.len() > 1 => column(expr),
        _ => None,
    }
}

fn and_terms<'e, 'a>(condition: &'e Expr<'a>, terms: &mut Vec<&'e Expr<'a>>) {
    match &condition.kind {
        ExprKind::Binary {
            op: BinaryOp::And,
            left,
            right,
        } => {
            and_terms(left, terms);
            and_terms(right, terms);
        }
        _ => terms.push(condition),
    }
}

fn names_column(expr: &Expr<'_>, name: &str) -> bool {
    has_part(
        expr,
        &|kind| matches!(kind, ExprKind::Column { column, .. } if column.name.eq_ignore_ascii_case(name)),
    )
}

/// The terms of the condition without a subquery.
fn terms_without_subquery<'a>(condition: &Expr<'a>) -> Option<Expr<'a>> {
    let mut terms = Vec::new();
    and_terms(condition, &mut terms);
    (terms.into_iter())
        .filter(|term| !expr_has_subquery(term))
        .cloned()
        .reduce(|left, right| Expr {
            span: left.span,
            kind: ExprKind::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            },
        })
}
