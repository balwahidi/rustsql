//! Names of view columns in the subqueries of a statement that changes a view. The statement is
//! rewritten for the table of the view, where a column may have another name: what a subquery
//! reads from the row of the view has to say so.

use super::*;

impl Session {
    /// `stmt` with such names in full. `None` if there are none.
    pub(super) fn insert_on_view<'a>(
        &self,
        stmt: &InsertStmt<'a>,
    ) -> Result<Option<InsertStmt<'a>>, SqlError> {
        if !dml_syntax::assignments_have_subquery(&stmt.on_duplicate) {
            return Ok(None);
        }
        let Some(columns) = self.columns_of_target_view(&stmt.table) else {
            return Ok(None);
        };
        let mut named = stmt.clone();
        for assignment in &mut named.on_duplicate {
            self.name_view_columns(&stmt.table.table, &columns, &mut assignment.value)?;
        }
        Ok(Some(named))
    }

    /// As [`Self::insert_on_view`].
    pub(super) fn update_on_view<'a>(
        &self,
        stmt: &UpdateStmt<'a>,
    ) -> Result<Option<UpdateStmt<'a>>, SqlError> {
        if !dml_syntax::assignments_have_subquery(&stmt.assignments)
            && !stmt.where_clause.as_ref().is_some_and(expr_has_subquery)
        {
            return Ok(None);
        }
        let Some(columns) = self.columns_of_target_view(&stmt.table) else {
            return Ok(None);
        };
        let name = stmt.alias.as_ref().unwrap_or(&stmt.table.table);
        let mut named = stmt.clone();
        for expr in (named.assignments.iter_mut())
            .map(|assignment| &mut assignment.value)
            .chain(&mut named.where_clause)
        {
            self.name_view_columns(name, &columns, expr)?;
        }
        Ok(Some(named))
    }

    /// As [`Self::insert_on_view`].
    pub(super) fn delete_on_view<'a>(
        &self,
        stmt: &DeleteStmt<'a>,
    ) -> Result<Option<DeleteStmt<'a>>, SqlError> {
        if !stmt.where_clause.as_ref().is_some_and(expr_has_subquery) {
            return Ok(None);
        }
        let Some(columns) = self.columns_of_target_view(&stmt.table) else {
            return Ok(None);
        };
        let mut named = stmt.clone();
        if let Some(expr) = &mut named.where_clause {
            self.name_view_columns(&stmt.table.table, &columns, expr)?;
        }
        Ok(Some(named))
    }

    fn columns_of_target_view(&self, target: &QualifiedTable<'_>) -> Option<Vec<String>> {
        if self.lookup_table_schema(target, true).is_ok() {
            return None;
        }
        self.columns_of_table(target)
    }

    fn name_view_columns<'a>(
        &self,
        view: &Ident<'a>,
        columns: &[String],
        expr: &mut Expr<'a>,
    ) -> Result<(), SqlError> {
        self.each_outer_name(expr, &mut |expr, place| {
            if !place.in_subquery || place.is_inner {
                return Ok(());
            }
            let name = match &mut expr.kind {
                ExprKind::FuncCall { args, .. } => args.first_mut().map(|arg| &mut arg.kind),
                kind => Some(kind),
            };
            if let Some(ExprKind::Column { table, column, .. }) = name
                && table.is_none()
                && columns.iter().any(|c| c.eq_ignore_ascii_case(&column.name))
            {
                *table = Some(Ident {
                    span: column.span,
                    ..view.clone()
                });
            }
            Ok(())
        })
    }
}
