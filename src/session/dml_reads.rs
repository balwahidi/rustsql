//! `UPDATE`, `DELETE` and `INSERT` need `SELECT` on their target as soon as they read a column of
//! it. Without that, an account that may only write could find out the values one condition at a
//! time.

use super::*;

/// The parts of a statement that can read its target.
struct Reads<'s, 'a> {
    target: &'s QualifiedTable<'a>,
    /// What the statement calls the target, and the row to be inserted.
    names: [Option<&'s Ident<'a>>; 2],
    exprs: Vec<&'s Expr<'a>>,
    /// An unqualified name may also be a column of the query that gives the rows.
    from_query: bool,
}

impl<'s, 'a> Reads<'s, 'a> {
    fn of(stmt: &'s Statement<'a>) -> Option<Self> {
        Some(match stmt {
            Statement::Update(u) => Self {
                target: &u.table,
                names: [Some(u.alias.as_ref().unwrap_or(&u.table.table)), None],
                exprs: (u.assignments.iter().map(|a| &a.value))
                    .chain(&u.where_clause)
                    .chain(u.order_by.iter().map(|o| &o.expr))
                    .collect(),
                from_query: false,
            },
            Statement::Delete(d) => Self {
                target: &d.table,
                names: [Some(&d.table.table), None],
                exprs: (d.where_clause.iter())
                    .chain(d.order_by.iter().map(|o| &o.expr))
                    .collect(),
                from_query: false,
            },
            Statement::Insert(i) => Self {
                target: &i.table,
                names: [Some(&i.table.table), i.row_alias.as_ref()],
                exprs: match &i.source {
                    InsertSource::Values(rows) => rows.iter().flatten().collect(),
                    InsertSource::Query(_) => Vec::new(),
                }
                .into_iter()
                .chain(i.on_duplicate.iter().map(|a| &a.value))
                .collect(),
                from_query: matches!(i.source, InsertSource::Query(_)),
            },
            _ => return None,
        })
    }
}

impl Session {
    pub(super) fn check_stmt_privileges(&mut self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        self.check_password_is_set(stmt)?;
        self.check_object_privileges(stmt)?;
        if self.has_column_privileges() {
            self.check_columns(stmt)?;
        }
        self.check_dml_reads(stmt)
    }

    fn check_dml_reads(&mut self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        let target = match stmt {
            Statement::Update(u) => &u.table,
            Statement::Delete(d) => &d.table,
            Statement::Insert(i) => &i.table,
            _ => return Ok(()),
        };
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return Ok(());
        };
        let db = target.schema_name().or(self.config.database.as_deref());
        let host = self.config.current_host.as_str();
        let table = target.table_name();
        let may_select =
            (self.grants(store)).has_privilege(user, host, db, Some(table), Privilege::SELECT);
        let through_view = self.check_invoker_view(db.unwrap_or_default(), table);
        if may_select && through_view.is_ok() {
            return Ok(());
        }
        // The condition of the view is read too.
        if !matches!(stmt, Statement::Insert(_)) {
            through_view.clone()?;
        }
        if !may_select && self.has_column_privileges() {
            // Each column has been checked.
            return Ok(());
        }
        let Some(reads) = Reads::of(stmt) else {
            return Ok(());
        };
        for expr in &reads.exprs {
            if let Some(column) = self.column_read(expr, &reads)? {
                if may_select {
                    through_view?;
                }
                return Err(SqlError::column_denied(
                    "SELECT",
                    self.config.current_user.as_deref().unwrap_or_default(),
                    &self.config.current_host,
                    &column,
                    reads.target.table_name(),
                ));
            }
        }
        Ok(())
    }

    /// A column of the target that `expr` reads.
    fn column_read(
        &mut self,
        expr: &Expr<'_>,
        reads: &Reads<'_, '_>,
    ) -> Result<Option<String>, SqlError> {
        let named = |table: &Ident<'_>| {
            (reads.names.iter().flatten()).any(|name| name.name.eq_ignore_ascii_case(&table.name))
        };
        match &expr.kind {
            ExprKind::Column { table, column, .. } => {
                let of_target = match table {
                    Some(table) => named(table),
                    None => !reads.from_query || self.target_has_column(reads.target, &column.name),
                };
                return Ok(of_target.then(|| column.name.to_string()));
            }
            ExprKind::MatchAgainst { columns, .. } => {
                if let Some(column) = columns.first() {
                    return Ok(Some(column.column.name.to_string()));
                }
            }
            ExprKind::ScalarSubquery(query)
            | ExprKind::Exists { query, .. }
            | ExprKind::InSubquery { query, .. }
            | ExprKind::QuantifiedSubquery { query, .. } => {
                if let Some(column) = self.outer_column_read(query)? {
                    return Ok(Some(column));
                }
            }
            _ => {}
        }
        let mut found = None;
        expr.clone().for_each_child_mut(&mut |child| {
            if found.is_none() {
                found = self.column_read(child, reads)?;
            }
            Ok::<_, SqlError>(())
        })?;
        Ok(found)
    }

    /// A column that `query` cannot find in its own tables, so that it is one of the statement
    /// around it.
    fn outer_column_read(&mut self, query: &QueryBody<'_>) -> Result<Option<String>, SqlError> {
        match self.validate_query_prepare(QueryRef::Body(query), usize::from(u16::MAX)) {
            Ok(_) => Ok(None),
            Err(e) if e.errno == 1054 => {
                let name = e.message.split('\'').nth(1).unwrap_or_default();
                let column = name.rsplit('.').next().unwrap_or(name);
                Ok(Some(column.to_owned()))
            }
            Err(e) => Err(e),
        }
    }

    fn target_has_column(&self, target: &QualifiedTable<'_>, column: &str) -> bool {
        match self.lookup_table_schema(target, false) {
            Ok((_, _, schema)) => {
                (schema.columns.iter()).any(|c| c.name.eq_ignore_ascii_case(column))
            }
            // A view: its columns are not looked up, so the name counts as one of them.
            Err(_) => true,
        }
    }
}
