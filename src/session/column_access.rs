//! Rights on single columns: which columns of which table a statement reads and writes.
//!
//! [`Session::check_object_privileges`] lets a table pass if the account has the right on the table
//! or on some column of it. This module then finds the columns. A name that could belong to
//! several tables counts for each of them, so a doubt never gives access.

use super::*;

/// A table, view or subquery in `FROM`, or the target of a change.
struct Source {
    /// What the statement calls it.
    name: String,
    db: Option<String>,
    table: String,
    /// `None` if they are not known.
    columns: Option<Vec<String>>,
    /// The columns that the account may read, or `None` for all of them.
    readable: Option<Vec<String>>,
}

impl Source {
    fn is(&self, db: Option<&str>, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
            && db.is_none_or(|db| {
                (self.db.as_deref()).is_some_and(|own| own.eq_ignore_ascii_case(db))
            })
    }

    fn may_have(&self, column: &str) -> bool {
        (self.columns.as_deref()).is_none_or(|columns| contains(columns, column))
    }

    fn unreadable(&self, column: &str) -> bool {
        (self.readable.as_deref()).is_some_and(|columns| !contains(columns, column))
    }
}

fn contains(columns: &[String], column: &str) -> bool {
    columns.iter().any(|name| name.eq_ignore_ascii_case(column))
}

/// The tables that a part of a statement sees, and those of the queries around it.
struct Scope<'p> {
    sources: Vec<Source>,
    /// The names that the select list gives its columns.
    aliases: Vec<String>,
    outer: Option<&'p Scope<'p>>,
}

/// The names of the columns of a query, if all of them are known.
type Columns = Option<Vec<String>>;

struct Check<'s> {
    session: &'s mut Session,
    store: AccountStore,
    user: String,
    host: String,
    /// The common table expressions in sight, the innermost last.
    ctes: Vec<(String, Columns)>,
}

impl Session {
    /// Whether the caller has rights on single columns of some table.
    pub(super) fn has_column_privileges(&self) -> bool {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return false;
        };
        store.has_column_privileges(user, &self.config.current_host)
    }

    /// Checks each column that `stmt` reads or writes in a table on which the caller has rights
    /// for some columns only. The tables have been checked before.
    pub(super) fn check_columns(&mut self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        let (Some(store), Some(user)) =
            (self.account_store.clone(), self.config.current_user.clone())
        else {
            return Ok(());
        };
        let host = self.config.current_host.clone();
        let mut check = Check {
            session: self,
            store,
            user,
            host,
            ctes: Vec::new(),
        };
        // The walk over the children of an expression wants them mutable.
        check.statement(&mut stmt.clone())
    }
}

impl Check<'_> {
    fn statement(&mut self, stmt: &mut Statement<'_>) -> Result<(), SqlError> {
        let nothing = Scope {
            sources: Vec::new(),
            aliases: Vec::new(),
            outer: None,
        };
        match stmt {
            Statement::Select(s) => self.select(s, None, false).map(drop),
            Statement::Union(u) => self.set_operation(u, None).map(drop),
            Statement::Explain { body, .. } => self.query(body, None, false).map(drop),
            Statement::CreateView(v) => self.query(&mut v.query, None, false).map(drop),
            Statement::CreateTable(c) => match &mut c.source {
                Some(source) => self.query(&mut source.query, None, false).map(drop),
                None => Ok(()),
            },
            Statement::Insert(i) => self.insert(i),
            Statement::Update(u) => {
                let target = self.target(&u.table, u.alias.as_ref())?;
                for a in &u.assignments {
                    self.may_write(&target, &a.column.name, Privilege::UPDATE, "UPDATE")?;
                }
                let scope = Scope {
                    sources: vec![target],
                    ..nothing
                };
                for a in &mut u.assignments {
                    self.expr(&mut a.value, &scope)?;
                }
                self.exprs(&mut u.where_clause, &scope)?;
                self.exprs(u.order_by.iter_mut().map(|o| &mut o.expr), &scope)
            }
            Statement::Delete(d) => {
                let scope = Scope {
                    sources: vec![self.target(&d.table, None)?],
                    ..nothing
                };
                self.exprs(&mut d.where_clause, &scope)?;
                self.exprs(d.order_by.iter_mut().map(|o| &mut o.expr), &scope)
            }
            Statement::MultiUpdate(u) => {
                let scope = self.from(Some(&mut u.from), &mut u.joins, None)?;
                for a in &u.assignments {
                    let targets = (scope.sources.iter()).filter(|source| match &a.table {
                        Some(table) => source.is(None, &table.name),
                        None => source.may_have(&a.column.name),
                    });
                    for target in targets {
                        self.may_write(target, &a.column.name, Privilege::UPDATE, "UPDATE")?;
                    }
                }
                for a in &mut u.assignments {
                    self.expr(&mut a.value, &scope)?;
                }
                self.exprs(&mut u.where_clause, &scope)
            }
            Statement::MultiDelete(d) => {
                let scope = self.from(Some(&mut d.from), &mut d.joins, None)?;
                self.exprs(&mut d.where_clause, &scope)
            }
            Statement::LoadData(l) => {
                let mut target = self.target(&l.table, None)?;
                let columns: Vec<_> = (l.targets.iter())
                    .filter_map(|target| match target {
                        LoadDataTarget::Column(column) => Some(&column.name),
                        LoadDataTarget::UserVar(..) => None,
                    })
                    .collect();
                if l.targets.is_empty() {
                    self.may_write_all(&target, Privilege::INSERT, "INSERT")?;
                }
                let set = l.set_assignments.iter().map(|a| &a.column.name);
                for column in columns.into_iter().chain(set) {
                    self.may_write(&target, column, Privilege::INSERT, "INSERT")?;
                }
                // Its columns stand for what the file says.
                target.readable = None;
                let scope = Scope {
                    sources: vec![target],
                    ..nothing
                };
                self.exprs(l.set_assignments.iter_mut().map(|a| &mut a.value), &scope)
            }
            Statement::Set(SetStmt::Assignments(items)) => {
                let values = items.iter_mut().filter_map(|item| match &mut item.value {
                    SetAssignmentValue::Expr(expr) => Some(expr),
                    _ => None,
                });
                self.exprs(values, &nothing)
            }
            Statement::KillQuery { connection_id, .. }
            | Statement::KillConnection { connection_id, .. } => self.expr(connection_id, &nothing),
            Statement::ShowWhere { filter, .. } => self.expr(filter, &nothing),
            // These read no table, or need the right on all of it.
            _ => Ok(()),
        }
    }

    fn insert(&mut self, i: &mut InsertStmt<'_>) -> Result<(), SqlError> {
        let target = self.target(&i.table, None)?;
        if i.columns.is_empty() {
            self.may_write_all(&target, Privilege::INSERT, "INSERT")?;
        }
        for column in &i.columns {
            self.may_write(&target, &column.name, Privilege::INSERT, "INSERT")?;
        }
        for a in &i.on_duplicate {
            self.may_write(&target, &a.column.name, Privilege::UPDATE, "UPDATE")?;
        }
        let mut sources = vec![target];
        if let Some(alias) = &i.row_alias {
            let columns = match (&i.row_columns[..], &sources[0].columns) {
                ([], all) => all.clone(),
                (named, _) => Some(named.iter().map(|c| c.name.to_string()).collect()),
            };
            sources.push(Source {
                name: alias.name.to_string(),
                db: None,
                table: alias.name.to_string(),
                columns,
                readable: None,
            });
        }
        match &mut i.source {
            InsertSource::Values(rows) => {
                let scope = Scope {
                    sources,
                    aliases: Vec::new(),
                    outer: None,
                };
                self.exprs(rows.iter_mut().flatten(), &scope)?;
                self.exprs(i.on_duplicate.iter_mut().map(|a| &mut a.value), &scope)
            }
            InsertSource::Query(query) => {
                self.query(query, None, false)?;
                if i.on_duplicate.is_empty() {
                    return Ok(());
                }
                // The new values may name the tables of the query too.
                let mut aliases = Vec::new();
                if let QueryBody::Select(s) = &mut **query {
                    let seen = self.ctes.len();
                    self.with(&mut s.ctes, None)?;
                    let inner = self.from(s.from.as_mut(), &mut s.joins, None)?;
                    self.ctes.truncate(seen);
                    sources.extend(inner.sources);
                    aliases = names_given(&s.projection);
                }
                let scope = Scope {
                    sources,
                    aliases,
                    outer: None,
                };
                self.exprs(i.on_duplicate.iter_mut().map(|a| &mut a.value), &scope)
            }
        }
    }

    fn query(
        &mut self,
        query: &mut QueryBody<'_>,
        outer: Option<&Scope<'_>>,
        only_exists: bool,
    ) -> Result<Columns, SqlError> {
        match query {
            QueryBody::Select(s) => self.select(s, outer, only_exists),
            QueryBody::Union(u) => self.set_operation(u, outer),
        }
    }

    fn set_operation(
        &mut self,
        u: &mut SetOpQuery<'_>,
        outer: Option<&Scope<'_>>,
    ) -> Result<Columns, SqlError> {
        let seen = self.ctes.len();
        self.with(&mut u.ctes, outer)?;
        let columns = self.query(&mut u.first, outer, false)?;
        for branch in &mut u.branches {
            self.query(&mut branch.body, outer, false)?;
        }
        self.ctes.truncate(seen);
        // `ORDER BY` names the columns of the result.
        let result = Scope {
            sources: vec![Source {
                name: String::new(),
                db: None,
                table: String::new(),
                columns: columns.clone(),
                readable: None,
            }],
            aliases: Vec::new(),
            outer,
        };
        self.exprs(u.order_by.iter_mut().map(|o| &mut o.expr), &result)?;
        Ok(columns)
    }

    /// Checks the queries of `WITH` and puts them in sight.
    fn with(&mut self, ctes: &mut [CteDef<'_>], outer: Option<&Scope<'_>>) -> Result<(), SqlError> {
        for cte in ctes {
            let name = cte.name.name.to_string();
            let listed: Vec<String> = cte.columns.iter().map(|c| c.name.to_string()).collect();
            let listed = (!listed.is_empty()).then_some(listed);
            let seen = self.ctes.len();
            if cte.recursive {
                self.ctes.push((name.clone(), listed.clone()));
            }
            let found = self.query(&mut cte.query, outer, false)?;
            self.ctes.truncate(seen);
            self.ctes.push((name, listed.or(found)));
        }
        Ok(())
    }

    fn select(
        &mut self,
        s: &mut SelectStmt<'_>,
        outer: Option<&Scope<'_>>,
        only_exists: bool,
    ) -> Result<Columns, SqlError> {
        let seen = self.ctes.len();
        self.with(&mut s.ctes, outer)?;
        let mut scope = self.from(s.from.as_mut(), &mut s.joins, outer)?;
        let mut columns = Some(Vec::new());
        for item in &mut s.projection {
            match item {
                SelectProjectionItem::Wildcard { schema, table, .. } => {
                    let of = (schema.as_ref(), table.as_ref());
                    let found = self.wildcard(&scope, of, only_exists)?;
                    match (&mut columns, found) {
                        (Some(columns), Some(found)) => columns.extend(found),
                        _ => columns = None,
                    }
                }
                SelectProjectionItem::Expr {
                    expr,
                    alias,
                    raw_text,
                } => {
                    self.expr(expr, &scope)?;
                    if let Some(columns) = &mut columns {
                        columns.push(match (alias, &expr.kind) {
                            (Some(alias), _) => alias.name.to_string(),
                            (None, ExprKind::Column { column, .. }) => column.name.to_string(),
                            _ => raw_text.to_string(),
                        });
                    }
                }
            }
        }
        self.exprs(&mut s.where_clause, &scope)?;
        // From here on a name that no table has may be one of the select list.
        scope.aliases = names_given(&s.projection);
        self.exprs(&mut s.group_by, &scope)?;
        if let Some(having) = &mut s.having {
            self.having(having, &scope)?;
        }
        for item in &mut s.order_by {
            // As a whole, such a name comes before the columns of the tables.
            let given = match &item.expr.kind {
                ExprKind::Column {
                    table: None,
                    column,
                    ..
                } => contains(&scope.aliases, &column.name),
                _ => false,
            };
            if !given {
                self.expr(&mut item.expr, &scope)?;
            }
        }
        self.ctes.truncate(seen);
        Ok(columns)
    }

    /// `*` or `t.*`: every column has to be readable. `EXISTS (SELECT * ...)` reads none.
    fn wildcard(
        &self,
        scope: &Scope<'_>,
        (db, table): (Option<&Ident<'_>>, Option<&Ident<'_>>),
        only_exists: bool,
    ) -> Result<Columns, SqlError> {
        let mut all = Some(Vec::new());
        let named = |source: &&Source| {
            table.is_none_or(|table| source.is(db.map(|db| db.name.as_ref()), &table.name))
        };
        for source in scope.sources.iter().filter(named) {
            let readable = match (&source.readable, &source.columns) {
                (None, _) => true,
                (Some(readable), Some(columns)) => columns.iter().all(|c| contains(readable, c)),
                (Some(_), None) => false,
            };
            if !readable && !only_exists {
                return Err(self.denied("SELECT", source));
            }
            match (&mut all, &source.columns) {
                (Some(all), Some(columns)) => all.extend(columns.iter().cloned()),
                _ => all = None,
            }
        }
        Ok(all)
    }

    /// The tables of `FROM`, with the conditions of the joins checked.
    fn from<'p>(
        &mut self,
        first: Option<&mut TableRef<'_>>,
        joins: &mut [JoinClause<'_>],
        outer: Option<&'p Scope<'p>>,
    ) -> Result<Scope<'p>, SqlError> {
        let mut scope = Scope {
            sources: Vec::new(),
            aliases: Vec::new(),
            outer,
        };
        if let Some(table) = first {
            let source = self.source(table, &scope)?;
            scope.sources.push(source);
        }
        for join in joins.iter_mut() {
            let source = self.source(&mut join.table, &scope)?;
            for column in &join.using_cols {
                for side in scope.sources.iter().chain([&source]) {
                    self.may_read(side, &column.name)?;
                }
            }
            if join.natural {
                for side in &scope.sources {
                    self.may_read_common(side, &source)?;
                    self.may_read_common(&source, side)?;
                }
            }
            scope.sources.push(source);
        }
        for join in joins {
            self.exprs(&mut join.on, &scope)?;
        }
        Ok(scope)
    }

    fn may_read_common(&self, source: &Source, other: &Source) -> Result<(), SqlError> {
        let hidden = (source.columns.iter().flatten()).filter(|c| source.unreadable(c));
        for column in hidden {
            if other.may_have(column) {
                return Err(self.column_denied("SELECT", column, source));
            }
        }
        Ok(())
    }

    fn source(&mut self, table: &mut TableRef<'_>, before: &Scope<'_>) -> Result<Source, SqlError> {
        let alias = table.alias.as_ref().map(|alias| alias.name.to_string());
        match &mut table.source {
            TableSource::Derived(query) => {
                let outer = if table.lateral {
                    Some(before)
                } else {
                    before.outer
                };
                let columns = self.query(query, outer, false)?;
                let name = alias.unwrap_or_default();
                Ok(Source {
                    table: name.clone(),
                    name,
                    db: None,
                    // `AS q (x, y)` may name them anew.
                    columns,
                    readable: None,
                })
            }
            TableSource::Named { schema, name } => {
                let cte = (self.ctes.iter().rev())
                    .find(|(cte, _)| schema.is_none() && cte.eq_ignore_ascii_case(&name.name));
                if let Some((_, columns)) = cte {
                    let table = name.name.to_string();
                    return Ok(Source {
                        name: alias.unwrap_or_else(|| table.clone()),
                        db: None,
                        table,
                        columns: columns.clone(),
                        readable: None,
                    });
                }
                let schema = schema.as_ref().map(|schema| schema.name.as_ref());
                self.named(schema, &name.name, alias)
            }
        }
    }

    fn target(
        &mut self,
        table: &QualifiedTable<'_>,
        alias: Option<&Ident<'_>>,
    ) -> Result<Source, SqlError> {
        let alias = alias.map(|alias| alias.name.to_string());
        self.named(table.schema_name(), table.table_name(), alias)
    }

    fn named(
        &mut self,
        schema: Option<&str>,
        table: &str,
        alias: Option<String>,
    ) -> Result<Source, SqlError> {
        let db = (schema.map(str::to_owned)).or_else(|| self.session.config.database.clone());
        let mut source = Source {
            name: alias.unwrap_or_else(|| table.to_owned()),
            db,
            table: table.to_owned(),
            columns: None,
            readable: None,
        };
        let Some(db) = &source.db else {
            return Ok(source);
        };
        if !is_reserved_database_name(db) {
            source.columns = (self.session)
                .column_names_of(db, table, Span::new(0, 0, 1, 1))
                .ok();
            source.readable = self.allowed(&source, Privilege::SELECT);
        }
        Ok(source)
    }

    /// The columns for which the account has `privilege`, or `None` for the whole table.
    fn allowed(&self, source: &Source, privilege: Privilege) -> Option<Vec<String>> {
        let db = source.db.as_deref()?;
        if self.session.is_temporary_name(Some(db), &source.table) {
            return None;
        }
        let on_table =
            (self.store).privileges_on(&self.user, &self.host, Some(db), Some(&source.table));
        if on_table.contains(privilege) {
            return None;
        }
        let on_columns = (self.store).column_privileges(&self.user, &self.host, db, &source.table);
        let columns = (on_columns.into_iter())
            .filter(|(_, privs)| privs.contains(privilege))
            .map(|(name, _)| name);
        Some(columns.collect())
    }

    fn may_write(
        &self,
        source: &Source,
        column: &str,
        privilege: Privilege,
        command: &str,
    ) -> Result<(), SqlError> {
        match self.allowed(source, privilege) {
            Some(columns) if !contains(&columns, column) => {
                Err(self.column_denied(command, column, source))
            }
            _ => Ok(()),
        }
    }

    fn may_write_all(
        &self,
        source: &Source,
        privilege: Privilege,
        command: &str,
    ) -> Result<(), SqlError> {
        let Some(allowed) = self.allowed(source, privilege) else {
            return Ok(());
        };
        match &source.columns {
            Some(columns) if columns.iter().all(|c| contains(&allowed, c)) => Ok(()),
            _ => Err(self.denied(command, source)),
        }
    }

    fn may_read(&self, source: &Source, column: &str) -> Result<(), SqlError> {
        if source.may_have(column) && source.unreadable(column) {
            return Err(self.column_denied("SELECT", column, source));
        }
        Ok(())
    }

    fn exprs<'e, 'a: 'e>(
        &mut self,
        exprs: impl IntoIterator<Item = &'e mut Expr<'a>>,
        scope: &Scope<'_>,
    ) -> Result<(), SqlError> {
        (exprs.into_iter()).try_for_each(|expr| self.expr(expr, scope))
    }

    fn expr(&mut self, expr: &mut Expr<'_>, scope: &Scope<'_>) -> Result<(), SqlError> {
        match &mut expr.kind {
            ExprKind::Column {
                schema,
                table,
                column,
            } => {
                let db = schema.as_ref().map(|db| db.name.as_ref());
                let table = table.as_ref().map(|table| table.name.as_ref());
                return self.column(db, table, &column.name, scope);
            }
            ExprKind::MatchAgainst { columns, .. } => {
                for c in columns {
                    let db = c.schema.as_ref().map(|db| db.name.as_ref());
                    let table = c.table.as_ref().map(|table| table.name.as_ref());
                    self.column(db, table, &c.column.name, scope)?;
                }
            }
            ExprKind::Exists { query, .. } => {
                self.query(query, Some(scope), true)?;
            }
            ExprKind::ScalarSubquery(query)
            | ExprKind::InSubquery { query, .. }
            | ExprKind::QuantifiedSubquery { query, .. } => {
                self.query(query, Some(scope), false)?;
            }
            _ => {}
        }
        expr.for_each_child_mut(&mut |child| self.expr(child, scope))
    }

    /// In `HAVING`, outside of aggregates, the names of the select list come before the columns.
    fn having(&mut self, expr: &mut Expr<'_>, scope: &Scope<'_>) -> Result<(), SqlError> {
        match &expr.kind {
            ExprKind::Column {
                table: None,
                column,
                ..
            } if contains(&scope.aliases, &column.name) => Ok(()),
            ExprKind::Column { .. }
            | ExprKind::Aggregate { .. }
            | ExprKind::GroupConcat { .. }
            | ExprKind::Window { .. }
            | ExprKind::MatchAgainst { .. }
            | ExprKind::Exists { .. }
            | ExprKind::ScalarSubquery(_)
            | ExprKind::InSubquery { .. }
            | ExprKind::QuantifiedSubquery { .. } => self.expr(expr, scope),
            _ => expr.for_each_child_mut(&mut |child| self.having(child, scope)),
        }
    }

    /// Looks for a column from the inside out, as the query itself does.
    fn column(
        &self,
        db: Option<&str>,
        table: Option<&str>,
        column: &str,
        scope: &Scope<'_>,
    ) -> Result<(), SqlError> {
        let mut at = Some(scope);
        while let Some(scope) = at {
            let mut found = false;
            for source in &scope.sources {
                if let Some(table) = table {
                    if !source.is(db, table) {
                        continue;
                    }
                    found = true;
                } else if source.may_have(column) {
                    found |= source.columns.is_some();
                } else {
                    continue;
                }
                if source.unreadable(column) {
                    return Err(self.column_denied("SELECT", column, source));
                }
            }
            if found || (table.is_none() && contains(&scope.aliases, column)) {
                return Ok(());
            }
            at = scope.outer;
        }
        // Not a column at all: that is not told to an account that may not see them all.
        match scope.sources.iter().find(|s| s.readable.is_some()) {
            Some(source) if scope.sources.iter().all(|s| s.columns.is_some()) => {
                Err(self.column_denied("SELECT", column, source))
            }
            _ => Ok(()),
        }
    }

    fn denied(&self, command: &str, source: &Source) -> SqlError {
        (self.store).command_denied(command, &self.user, &self.host, &source.table)
    }

    fn column_denied(&self, command: &str, column: &str, source: &Source) -> SqlError {
        let host = self.store.client_host(&self.user, &self.host);
        SqlError::column_denied(command, &self.user, host, column, &source.table)
    }
}

fn names_given(projection: &[SelectProjectionItem<'_>]) -> Vec<String> {
    let given = projection.iter().filter_map(|item| match item {
        SelectProjectionItem::Expr {
            alias: Some(alias), ..
        } => Some(alias.name.to_string()),
        _ => None,
    });
    given.collect()
}
