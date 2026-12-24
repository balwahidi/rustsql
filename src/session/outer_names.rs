//! Walks the names that an expression of a statement reads from outside its own subqueries: from
//! the tables of the statement, or from the rows of an `INSERT`.

use super::*;

/// The names of columns, or `None` if they are not known here.
type Columns = Option<Vec<String>>;

/// The `WITH` tables that a query may name, in lower case.
type WithTables = HashMap<String, Columns>;

/// A table of a query around the expression.
struct InnerTable {
    name: String,
    columns: Columns,
}

/// Where a visited name stands.
#[derive(Clone, Copy)]
pub(super) struct Place {
    /// In a subquery of the expression.
    pub(super) in_subquery: bool,
    /// The argument of `VALUES()` is a column of a table of the subqueries around it.
    pub(super) is_inner: bool,
    /// The clause of that subquery, as errors name it.
    pub(super) clause: &'static str,
}

type Visit<'v, 'a> = dyn FnMut(&mut Expr<'a>, Place) -> Result<(), SqlError> + 'v;

const FIELD_LIST: &str = "field list";

impl Session {
    /// Calls `visit` on every column reference of `expr`, also in its subqueries, that these do
    /// not resolve themselves, on every call of `VALUES()` and on every parameter.
    pub(super) fn each_outer_name<'a>(
        &self,
        expr: &mut Expr<'a>,
        visit: &mut Visit<'_, 'a>,
    ) -> Result<(), SqlError> {
        let place = Place {
            in_subquery: false,
            is_inner: false,
            clause: FIELD_LIST,
        };
        self.names_of_expr(expr, &mut Vec::new(), place, visit)
    }

    fn names_of_expr<'a>(
        &self,
        expr: &mut Expr<'a>,
        inner: &mut Vec<InnerTable>,
        mut place: Place,
        visit: &mut Visit<'_, 'a>,
    ) -> Result<(), SqlError> {
        let is_inner = |table: Option<&Ident<'_>>, column: &Ident<'_>| {
            inner.iter().any(|t| match table {
                Some(table) => t.name.eq_ignore_ascii_case(&table.name),
                // A name that may be one of theirs is left to them.
                None => (t.columns.as_ref())
                    .is_none_or(|c| c.iter().any(|c| c.eq_ignore_ascii_case(&column.name))),
            })
        };
        match &mut expr.kind {
            ExprKind::Column { table, column, .. } => {
                if is_inner(table.as_ref(), column) {
                    return Ok(());
                }
                return visit(expr, place);
            }
            ExprKind::Placeholder(_) => return visit(expr, place),
            ExprKind::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("VALUES") => {
                place.is_inner = matches!(
                    args.first().map(|arg| &arg.kind),
                    Some(ExprKind::Column { table, column, .. }) if is_inner(table.as_ref(), column)
                );
                return visit(expr, place);
            }
            ExprKind::ScalarSubquery(query)
            | ExprKind::Exists { query, .. }
            | ExprKind::InSubquery { query, .. }
            | ExprKind::QuantifiedSubquery { query, .. } => {
                self.names_of_query(query, &HashMap::new(), inner, visit)?;
            }
            _ => {}
        }
        expr.for_each_child_mut(&mut |child| self.names_of_expr(child, inner, place, visit))
    }

    /// Visits the names of a query and returns its columns.
    fn names_of_query<'a>(
        &self,
        query: &mut QueryBody<'a>,
        with: &WithTables,
        inner: &mut Vec<InnerTable>,
        visit: &mut Visit<'_, 'a>,
    ) -> Result<Columns, SqlError> {
        match query {
            QueryBody::Select(select) => {
                let with = self.names_of_with(&mut select.ctes, with, inner, visit)?;
                self.names_of_select(select, &with, inner, visit)
            }
            QueryBody::Union(union) => {
                let with = self.names_of_with(&mut union.ctes, with, inner, visit)?;
                let columns = self.names_of_query(&mut union.first, &with, inner, visit)?;
                for branch in &mut union.branches {
                    self.names_of_query(&mut branch.body, &with, inner, visit)?;
                }
                Ok(columns)
            }
        }
    }

    fn names_of_select<'a>(
        &self,
        select: &mut SelectStmt<'a>,
        with: &WithTables,
        inner: &mut Vec<InnerTable>,
        visit: &mut Visit<'_, 'a>,
    ) -> Result<Columns, SqlError> {
        let around = inner.len();
        let mut tables = Vec::new();
        for table in
            (select.from.iter_mut()).chain(select.joins.iter_mut().map(|join| &mut join.table))
        {
            tables.push(self.inner_table(table, with, inner, visit)?);
        }
        let columns = selected_columns(select, &tables);
        inner.extend(tables);
        let at = |clause| Place {
            in_subquery: true,
            is_inner: false,
            clause,
        };
        for item in &mut select.projection {
            if let SelectProjectionItem::Expr { expr, .. } = item {
                self.names_of_expr(expr, inner, at(FIELD_LIST), visit)?;
            }
        }
        for expr in select.joins.iter_mut().filter_map(|join| join.on.as_mut()) {
            self.names_of_expr(expr, inner, at("on clause"), visit)?;
        }
        if let Some(expr) = &mut select.where_clause {
            self.names_of_expr(expr, inner, at("where clause"), visit)?;
        }
        // These may also name what the query selects.
        inner.push(InnerTable {
            name: String::new(),
            columns: Some(
                (select.projection.iter())
                    .filter_map(|item| match item {
                        SelectProjectionItem::Expr { alias, .. } => alias.as_ref(),
                        SelectProjectionItem::Wildcard { .. } => None,
                    })
                    .map(|alias| alias.name.to_string())
                    .collect(),
            ),
        });
        for expr in &mut select.group_by {
            self.names_of_expr(expr, inner, at("group statement"), visit)?;
        }
        if let Some(expr) = &mut select.having {
            self.names_of_expr(expr, inner, at("having clause"), visit)?;
        }
        for item in &mut select.order_by {
            self.names_of_expr(&mut item.expr, inner, at("order clause"), visit)?;
        }
        inner.truncate(around);
        Ok(columns)
    }

    fn names_of_with<'a>(
        &self,
        defined: &mut [CteDef<'a>],
        around: &WithTables,
        inner: &mut Vec<InnerTable>,
        visit: &mut Visit<'_, 'a>,
    ) -> Result<WithTables, SqlError> {
        let mut with = around.clone();
        for cte in defined {
            let name = cte.name.name.to_ascii_lowercase();
            let named = (!cte.columns.is_empty())
                .then(|| cte.columns.iter().map(|c| c.name.to_string()).collect());
            // A recursive one names itself.
            with.insert(
                name.clone(),
                named.clone().or_else(|| first_names(&cte.query)),
            );
            let columns = self.names_of_query(&mut cte.query, &with, inner, visit)?;
            with.insert(name, named.or(columns));
        }
        Ok(with)
    }

    fn inner_table<'a>(
        &self,
        table: &mut TableRef<'a>,
        with: &WithTables,
        inner: &mut Vec<InnerTable>,
        visit: &mut Visit<'_, 'a>,
    ) -> Result<InnerTable, SqlError> {
        let alias = table.alias.as_ref().map(|alias| alias.name.to_string());
        Ok(match &mut table.source {
            TableSource::Named { schema, name } => {
                let with = (with.get(&name.name.to_ascii_lowercase())).filter(|_| schema.is_none());
                let columns = match with {
                    Some(columns) => columns.clone(),
                    None => self.columns_of_table(&QualifiedTable {
                        schema: schema.clone(),
                        table: name.clone(),
                    }),
                };
                InnerTable {
                    name: alias.unwrap_or_else(|| name.name.to_string()),
                    columns,
                }
            }
            TableSource::Derived(query) => InnerTable {
                name: alias.unwrap_or_default(),
                columns: self.names_of_query(query, with, inner, visit)?,
            },
        })
    }

    /// The columns of a table or view.
    pub(super) fn columns_of_table(&self, table: &QualifiedTable<'_>) -> Columns {
        if let Ok((_, _, found)) = self.lookup_table_schema(table, true) {
            return Some(found.columns.iter().map(|c| c.name.clone()).collect());
        }
        let db = table.schema_name().or(self.config.database.as_deref())?;
        if let Some(columns) = other_tables::columns_elsewhere(db, table.table_name()) {
            return Some(columns);
        }
        let (_, view) = self.lookup_view_def_in_db(db, table.table_name())?;
        if !view.columns.is_empty() {
            return Some(view.columns);
        }
        // `CREATE VIEW` has replaced every `*` by the columns.
        first_names(&parse_query_body_standalone(&view.definition_sql, &self.config).ok()?)
    }
}

/// The columns of `select`, which reads `tables`.
fn selected_columns(select: &SelectStmt<'_>, tables: &[InnerTable]) -> Columns {
    let mut columns = Vec::new();
    for item in &select.projection {
        match item {
            SelectProjectionItem::Expr {
                expr,
                alias,
                raw_text,
            } => columns.push(selected_name(expr, alias.as_ref(), raw_text)),
            SelectProjectionItem::Wildcard { table, .. } => {
                for of in tables.iter().filter(|t| {
                    (table.as_ref()).is_none_or(|table| t.name.eq_ignore_ascii_case(&table.name))
                }) {
                    columns.extend(of.columns.clone()?);
                }
            }
        }
    }
    Some(columns)
}

fn selected_name(expr: &Expr<'_>, alias: Option<&Ident<'_>>, raw_text: &str) -> String {
    match (alias, &expr.kind) {
        (Some(alias), _) => alias.name.to_string(),
        (None, ExprKind::Column { column, .. }) => column.name.to_string(),
        (None, _) => raw_text.to_owned(),
    }
}

/// The columns of a query that has no `*`.
fn first_names(query: &QueryBody<'_>) -> Columns {
    match query {
        QueryBody::Select(select) => (select.projection.iter())
            .map(|item| match item {
                SelectProjectionItem::Expr {
                    expr,
                    alias,
                    raw_text,
                } => Some(selected_name(expr, alias.as_ref(), raw_text)),
                SelectProjectionItem::Wildcard { .. } => None,
            })
            .collect(),
        QueryBody::Union(union) => first_names(&union.first),
    }
}
