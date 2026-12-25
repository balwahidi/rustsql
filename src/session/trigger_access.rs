//! What a trigger may do with its table. MySQL requires the definer to have `TRIGGER` on the table
//! when the trigger fires, `SELECT` on each column that the body reads through `NEW` or `OLD`, and
//! `UPDATE` on each column of `NEW` that it assigns.

use super::*;

/// The columns of `NEW` and `OLD` that a statement uses and the privilege that each use needs, in the
/// order in which MySQL checks them.
#[derive(Default)]
struct RowUses(Vec<(Privilege, String)>);

impl RowUses {
    fn statement_of_body(&mut self, stmt: &mut TriggerStmt<'_>) {
        match stmt {
            TriggerStmt::Set(items) => items.iter_mut().for_each(|item| match item {
                TriggerSetTarget::New { column, value, .. } => {
                    self.expr(value);
                    self.0.push((Privilege::UPDATE, column.name.to_string()));
                }
                TriggerSetTarget::UserVar { value, .. } => self.expr(value),
                TriggerSetTarget::Old { .. } => {}
            }),
            TriggerStmt::If { .. } => {}
            TriggerStmt::Signal {
                message_text,
                mysql_errno,
                ..
            } => self.exprs(message_text.iter_mut().chain(mysql_errno)),
            TriggerStmt::Dml(stmt) => self.statement(stmt),
        }
    }

    fn statement(&mut self, stmt: &mut Statement<'_>) {
        match stmt {
            Statement::Insert(i) => {
                match &mut i.source {
                    InsertSource::Values(rows) => self.exprs(rows.iter_mut().flatten()),
                    InsertSource::Query(query) => self.query(query),
                }
                self.exprs(i.on_duplicate.iter_mut().map(|a| &mut a.value));
            }
            Statement::Update(u) => {
                self.exprs(&mut u.where_clause);
                self.exprs(u.assignments.iter_mut().map(|a| &mut a.value));
                self.exprs(u.order_by.iter_mut().map(|o| &mut o.expr));
            }
            Statement::MultiUpdate(u) => {
                self.derived_tables(Some(&mut u.from), &mut u.joins);
                self.exprs(&mut u.where_clause);
                self.exprs(u.joins.iter_mut().filter_map(|join| join.on.as_mut()));
                self.exprs(u.assignments.iter_mut().map(|a| &mut a.value));
            }
            Statement::Delete(d) => {
                self.exprs(&mut d.where_clause);
                self.exprs(d.order_by.iter_mut().map(|o| &mut o.expr));
            }
            Statement::MultiDelete(d) => {
                self.derived_tables(Some(&mut d.from), &mut d.joins);
                self.exprs(&mut d.where_clause);
                self.exprs(d.joins.iter_mut().filter_map(|join| join.on.as_mut()));
            }
            // A body has no other statements.
            _ => {}
        }
    }

    fn query(&mut self, query: &mut QueryBody<'_>) {
        match query {
            QueryBody::Select(s) => {
                self.with(&mut s.ctes);
                self.derived_tables(s.from.as_mut(), &mut s.joins);
                self.exprs(s.projection.iter_mut().filter_map(|item| match item {
                    SelectProjectionItem::Expr { expr, .. } => Some(expr),
                    SelectProjectionItem::Wildcard { .. } => None,
                }));
                self.exprs(&mut s.where_clause);
                self.exprs(s.joins.iter_mut().filter_map(|join| join.on.as_mut()));
                self.exprs(&mut s.group_by);
                self.exprs(&mut s.having);
                self.exprs(s.order_by.iter_mut().map(|o| &mut o.expr));
            }
            QueryBody::Union(u) => {
                self.with(&mut u.ctes);
                self.query(&mut u.first);
                for branch in &mut u.branches {
                    self.query(&mut branch.body);
                }
                self.exprs(u.order_by.iter_mut().map(|o| &mut o.expr));
            }
        }
    }

    fn with(&mut self, ctes: &mut [CteDef<'_>]) {
        for cte in ctes {
            self.query(&mut cte.query);
        }
    }

    fn derived_tables<'a>(
        &mut self,
        first: Option<&mut TableRef<'a>>,
        joins: &mut [JoinClause<'a>],
    ) {
        for table in (first.into_iter()).chain(joins.iter_mut().map(|join| &mut join.table)) {
            if let TableSource::Derived(query) = &mut table.source {
                self.query(query);
            }
        }
    }

    fn exprs<'e, 'a: 'e>(&mut self, exprs: impl IntoIterator<Item = &'e mut Expr<'a>>) {
        exprs.into_iter().for_each(|expr| self.expr(expr));
    }

    fn expr(&mut self, expr: &mut Expr<'_>) {
        match &mut expr.kind {
            ExprKind::Column {
                schema: None,
                table: Some(table),
                column,
            } => self.read(table, column),
            ExprKind::MatchAgainst { columns, .. } => {
                for c in columns {
                    if let (None, Some(table)) = (&c.schema, &c.table) {
                        self.read(table, &c.column);
                    }
                }
            }
            ExprKind::ScalarSubquery(query)
            | ExprKind::Exists { query, .. }
            | ExprKind::InSubquery { query, .. }
            | ExprKind::QuantifiedSubquery { query, .. } => self.query(query),
            _ => {}
        }
        let Ok(()) = expr.for_each_child_mut(&mut |child| {
            self.expr(child);
            Ok::<(), std::convert::Infallible>(())
        });
    }

    fn read(&mut self, table: &Ident<'_>, column: &Ident<'_>) {
        if ["NEW", "OLD"]
            .iter()
            .any(|row| table.name.eq_ignore_ascii_case(row))
        {
            self.0.push((Privilege::SELECT, column.name.to_string()));
        }
    }
}

impl Session {
    /// Checks that the definer, who is the current user, still has `TRIGGER` on `table`.
    pub(super) fn check_trigger_right(&self, db: &str, table: &str) -> Result<(), SqlError> {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return Ok(());
        };
        let host = &self.config.current_host;
        let required = Privilege::TRIGGER;
        store.check_privilege(user, host, Some(db), Some(table), required, "TRIGGER")
    }

    /// Checks the columns of the rows that a statement of the running trigger uses. The parts of
    /// an `IF` are checked when they run.
    pub(super) fn check_row_uses(&self, stmt: &TriggerStmt<'_>) -> Result<(), SqlError> {
        // The walk over the children of an expression wants them mutable.
        self.check_uses(|uses| uses.statement_of_body(&mut stmt.clone()))
    }

    /// The same for the condition of an `IF`.
    pub(super) fn check_row_uses_of(&self, condition: &Expr<'_>) -> Result<(), SqlError> {
        self.check_uses(|uses| uses.expr(&mut condition.clone()))
    }

    fn check_uses(&self, collect: impl FnOnce(&mut RowUses)) -> Result<(), SqlError> {
        let (Some(store), Some(user)) = (&self.account_store, self.config.current_user.as_deref())
        else {
            return Ok(());
        };
        let (Some(db), Some(rows)) = (self.config.database.as_deref(), &self.active_trigger_ctx)
        else {
            return Ok(());
        };
        let (host, table) = (&self.config.current_host, &rows.schema.name);
        let on_table = store.privileges_on(user, host, Some(db), Some(table));
        if on_table.contains(Privilege::SELECT | Privilege::UPDATE) {
            return Ok(());
        }
        let mut uses = RowUses::default();
        collect(&mut uses);
        let on_columns = store.column_privileges(user, host, db, table);
        for (privilege, column) in uses.0 {
            let allowed = on_table.contains(privilege)
                || (on_columns.iter()).any(|(name, privs)| {
                    name.eq_ignore_ascii_case(&column) && privs.contains(privilege)
                });
            if !allowed {
                let host = store.client_host(user, host);
                let command = match privilege == Privilege::UPDATE {
                    true => "UPDATE",
                    false => "SELECT",
                };
                return Err(SqlError::column_denied(command, user, host, &column, table));
            }
        }
        Ok(())
    }
}
