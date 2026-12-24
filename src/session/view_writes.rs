//! Multi-table `UPDATE` and `DELETE` through views.
//!
//! A view that the statement changes is replaced by its table before the statement runs: its
//! columns by what they stand for, and its `WHERE` becomes part of the statement's.

use super::*;
use crate::ast::{BinaryOp, ViewCheck};
use crate::exec::NamedColumn;

/// A table of the statement.
struct Named {
    alias: String,
    /// The view, if this is one that the statement changes.
    view: Option<ResolvedViewChain>,
    /// What the names of its columns become. Others stay as they are.
    columns: Vec<(String, Expr<'static>)>,
    /// Where the statement names a column of it.
    places: HashSet<(usize, usize)>,
}

/// The statement's tables with the views replaced.
struct OfTables {
    named: Vec<Named>,
    from: TableRef<'static>,
    joins: Vec<JoinClause<'static>>,
    where_clause: Option<Expr<'static>>,
}

const NOWHERE: Span = Span {
    start: 0,
    end: 0,
    line: 1,
    column: 1,
};

fn ident(name: &str, span: Span) -> Ident<'static> {
    Ident {
        name: Cow::Owned(name.to_owned()),
        quoted: true,
        span,
    }
}

fn column(table: &str, name: &str) -> Expr<'static> {
    Expr {
        kind: ExprKind::Column {
            schema: None,
            table: Some(ident(table, NOWHERE)),
            column: ident(name, NOWHERE),
        },
        span: NOWHERE,
    }
}

fn binary(op: BinaryOp, left: Expr<'static>, right: Expr<'static>) -> Expr<'static> {
    Expr {
        span: right.span,
        kind: ExprKind::Binary {
            op,
            left: Box::new(left),
            right: Box::new(right),
        },
    }
}

fn add_condition(to: &mut Option<Expr<'static>>, condition: Expr<'static>) {
    *to = Some(match to.take() {
        Some(earlier) => binary(BinaryOp::And, condition, earlier),
        None => condition,
    });
}

fn tables_of<'s, 'a>(
    from: &'s TableRef<'a>,
    joins: &'s [JoinClause<'a>],
) -> impl Iterator<Item = &'s TableRef<'a>> {
    std::iter::once(from).chain(joins.iter().map(|join| &join.table))
}

fn qualified<'a>(table: &TableRef<'a>) -> Option<QualifiedTable<'a>> {
    match &table.source {
        TableSource::Named { schema, name } => Some(QualifiedTable {
            schema: schema.clone(),
            table: name.clone(),
        }),
        TableSource::Derived(_) => None,
    }
}

/// Whether a view joins tables and would be updatable otherwise.
fn is_join(view: &ViewDef, config: &SessionConfig) -> bool {
    let body = parse_view_body(&view.definition_sql, config);
    !view.temptable
        && matches!(&body, Ok((body, _)) if matches!(body, QueryBody::Select(select)
            if !select.joins.is_empty()
                && !select.distinct
                && select.group_by.is_empty()
                && select.having.is_none()
                && select.limit.is_none()))
}

impl OfTables {
    fn rewrite(&self, expr: Expr<'static>) -> Result<Expr<'static>, SqlError> {
        let mut expr = expr;
        for named in &self.named {
            if named.columns.is_empty() || named.places.is_empty() {
                continue;
            }
            let places = Some(&named.places);
            let columns = &named.columns;
            expr = rewrite_expr_for_view(expr, &named.alias, None, columns, true, true, places)?;
        }
        Ok(expr)
    }

    /// Makes `NATURAL` and `USING` of a join an `ON`, as the table may name its columns otherwise.
    fn compare_by_expression(&mut self, position: usize, pairs: &[(NamedColumn, NamedColumn)]) {
        let side = |(table, name): &NamedColumn| {
            let named = &self.named[*table];
            let known = named
                .columns
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name));
            known.map_or_else(|| column(&named.alias, name), |(_, expr)| expr.clone())
        };
        let mut on = None;
        for (left, right) in pairs {
            add_condition(&mut on, binary(BinaryOp::Eq, side(left), side(right)));
        }
        let join = &mut self.joins[position];
        join.natural = false;
        join.using_cols = Vec::new();
        join.on = Some(on.unwrap_or(Expr {
            kind: ExprKind::IntLit(1),
            span: NOWHERE,
        }));
    }

    /// Adds the `WHERE` of the view at `position`, where it leaves out only rows of the view.
    fn filter(&mut self, position: usize, is_nullable: bool, condition: Expr<'static>) {
        let is_left = |join: &JoinClause<'_>| join.join_type == JoinType::Left;
        let join = if !is_nullable {
            None
        } else if position > 0 && is_left(&self.joins[position - 1]) {
            Some(position - 1)
        } else {
            (position..self.joins.len()).find(|&j| self.joins[j].join_type == JoinType::Right)
        };
        let to = match join {
            Some(join) => &mut self.joins[join].on,
            None => &mut self.where_clause,
        };
        add_condition(to, condition);
    }
}

impl Session {
    fn names_a_view(
        &self,
        from: &TableRef<'_>,
        joins: &[JoinClause<'_>],
    ) -> Result<bool, SqlError> {
        for table in tables_of(from, joins) {
            if let Some(name) = qualified(table)
                && self.lookup_view_def_qualified(&name)?.is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Replaces the views at the positions `written`, or gives `None` if none of them is one.
    fn of_tables(
        &self,
        scope: &NamesOfWrite,
        (from, joins, where_clause): (&TableRef<'_>, &[JoinClause<'_>], Option<&Expr<'_>>),
        written: &BTreeSet<usize>,
        operation: &str,
    ) -> Result<Option<OfTables>, SqlError> {
        let mut named = Vec::new();
        for (position, table) in tables_of(from, joins).enumerate() {
            let alias = scope.aliases[position].clone();
            let mut view = None;
            if written.contains(&position)
                && let Some(name) = qualified(table)
                && let Some((db, def)) = self.lookup_view_def_qualified(&name)?
            {
                let chain = self.resolve_view_chain_in_session(&db, &def);
                view = Some(chain.ok_or_else(|| {
                    if operation == "DELETE" && is_join(&def, &self.config) {
                        SqlError::delete_from_join_view(&format!("{db}.{}", def.name))
                    } else {
                        SqlError::non_updatable_view(&alias, operation, Some(table.span))
                    }
                })?);
            }
            let columns = view.as_ref().map_or_else(Vec::new, |chain| {
                qualify_base_col_exprs(&chain.col_expr_map, &chain.base_table_name, &alias)
            });
            named.push(Named {
                alias,
                view,
                columns,
                places: scope.places.get(&position).cloned().unwrap_or_default(),
            });
        }
        let hidden: HashSet<String> = named
            .iter()
            .filter_map(|n| n.view.as_ref())
            .flat_map(|chain| &chain.base_schema.columns)
            .map(|column| column.name.to_ascii_lowercase())
            .collect();
        if named.iter().all(|n| n.view.is_none()) {
            return Ok(None);
        }
        // A column that a view hides must not make the name of another table's column ambiguous.
        for (n, columns) in named.iter_mut().zip(&scope.columns) {
            if n.view.is_none() {
                let clashes = |c: &&String| hidden.contains(&c.to_ascii_lowercase());
                let qualify = |c: &String| (c.clone(), column(&n.alias, c));
                n.columns = columns.iter().filter(clashes).map(qualify).collect();
            }
        }
        let mut out = OfTables {
            named,
            from: from.clone().into_owned(),
            joins: joins.iter().map(|j| j.clone().into_owned()).collect(),
            where_clause: None,
        };
        out.where_clause = where_clause
            .map(|w| out.rewrite(w.clone().into_owned()))
            .transpose()?;
        for position in 0..out.joins.len() {
            if let Some(on) = out.joins[position].on.take() {
                out.joins[position].on = Some(out.rewrite(on)?);
            }
            if let Some(pairs) = &scope.compared[position] {
                out.compare_by_expression(position, pairs);
            }
        }
        for position in 0..out.named.len() {
            let n = &out.named[position];
            let Some(chain) = &n.view else {
                continue;
            };
            let condition = chain.visibility_where.clone();
            let condition =
                condition.map(|c| qualify_visibility_where(c, &chain.base_table_name, &n.alias));
            let alias = n.alias.clone();
            let table = match position.checked_sub(1) {
                None => &mut out.from,
                Some(join) => &mut out.joins[join].table,
            };
            table.source = TableSource::Named {
                schema: Some(ident(&chain.base_db, table.span)),
                name: ident(&chain.base_table_name, table.span),
            };
            table.alias = Some(ident(&alias, table.span));
            if let Some(condition) = condition {
                out.filter(position, scope.nullable[position], condition);
            }
        }
        Ok(Some(out))
    }

    /// Checks the statement about the views' tables as the one about the views was.
    fn check_statement_of_tables(&mut self, stmt: &Statement<'_>) -> Result<(), SqlError> {
        self.check_stmt_privileges(stmt)?;
        dml_forms::check_target_not_read(stmt, self.config.database.as_deref())
    }

    /// `stmt` with the views that it changes replaced, or `None` if it changes only tables.
    pub(super) fn multi_update_of_tables(
        &mut self,
        stmt: &MultiUpdateStmt<'_>,
        params: &[Value],
    ) -> Result<Option<MultiUpdateStmt<'static>>, SqlError> {
        if !self.names_a_view(&stmt.from, &stmt.joins)? {
            return Ok(None);
        }
        let where_clause = stmt.where_clause.as_ref();
        let (scope, written) = self.with_multi_dml_scope(
            &stmt.from,
            &stmt.joins,
            &stmt.assignments,
            where_clause,
            params,
            |scope, qs, ctx, _| {
                let mut written = Vec::new();
                for assign in &stmt.assignments {
                    if !matches!(assign.value.kind, ExprKind::DefaultVal) {
                        validate_multi_table_expr_with_store(
                            &assign.value,
                            &scope,
                            qs,
                            ctx,
                            params,
                            "field list",
                        )?;
                    }
                    written.push(scope.table_of_assigned(assign.table.as_ref(), &assign.column)?);
                }
                Ok((NamesOfWrite::new(&scope), written))
            },
        )?;
        let tables = (&stmt.from, &*stmt.joins, where_clause);
        let positions = written.iter().copied().collect();
        let Some(new) = self.of_tables(&scope, tables, &positions, "UPDATE")? else {
            return Ok(None);
        };
        let mut assignments = Vec::with_capacity(stmt.assignments.len());
        for (assign, &position) in stmt.assignments.iter().zip(&written) {
            let named = &new.named[position];
            let mut assign = assign.clone().into_owned();
            if let Some(chain) = &named.view {
                let (name, span) = (assign.column.name.clone(), assign.column.span);
                let of_table = chain
                    .col_map
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                    .and_then(|&(_, at)| at)
                    .ok_or_else(|| SqlError::view_column_not_updatable(&name, Some(span)))?;
                assign.column = ident(&chain.base_schema.columns[of_table].name, span);
            }
            let is_named_twice = scope
                .aliases
                .iter()
                .filter(|a| a.eq_ignore_ascii_case(&named.alias));
            if is_named_twice.count() == 1 {
                assign.table = Some(ident(&named.alias, assign.column.span));
            }
            assign.value = new.rewrite(assign.value)?;
            assignments.push(assign);
        }
        let view_checks = new
            .named
            .iter()
            .filter_map(|n| Some((n, n.view.as_ref()?)))
            .flat_map(|(n, chain)| {
                chain
                    .view_checks
                    .iter()
                    .map(|(database, view, condition)| ViewCheck {
                        alias: n.alias.clone(),
                        table: (chain.base_db.clone(), chain.base_table_name.clone()),
                        database: database.clone(),
                        view: view.clone(),
                        condition: condition.clone(),
                    })
            })
            .collect();
        let new = Statement::MultiUpdate(Box::new(MultiUpdateStmt {
            ignore: stmt.ignore,
            from: new.from,
            joins: new.joins,
            assignments,
            where_clause: new.where_clause,
            view_checks,
        }));
        self.check_statement_of_tables(&new)?;
        let Statement::MultiUpdate(new) = new else {
            unreachable!()
        };
        Ok(Some(*new))
    }

    /// The same for `DELETE`.
    pub(super) fn multi_delete_of_tables(
        &mut self,
        stmt: &MultiDeleteStmt<'_>,
        params: &[Value],
    ) -> Result<Option<MultiDeleteStmt<'static>>, SqlError> {
        if !self.names_a_view(&stmt.from, &stmt.joins)? {
            return Ok(None);
        }
        let active_db = self.config.database.clone();
        let candidates: Vec<MultiDeleteCandidate<'_>> = tables_of(&stmt.from, &stmt.joins)
            .map(|table| {
                let name = table.table_name_ident().map_or("", |n| n.name.as_ref());
                MultiDeleteCandidate {
                    db: table.schema_name().or(active_db.as_deref()),
                    table_name: name,
                    exposed_alias: table.alias.as_ref().map_or(name, |a| a.name.as_ref()),
                    has_explicit_alias: table.alias.is_some(),
                    is_user_table: table.table_name_ident().is_some(),
                }
            })
            .collect();
        let written: Vec<Option<usize>> = stmt
            .targets
            .iter()
            .map(|t| match_multi_delete_target_slot(&candidates, t, active_db.as_deref()))
            .collect();
        let where_clause = stmt.where_clause.as_ref();
        let (from, joins) = (&stmt.from, &*stmt.joins);
        let scope =
            self.with_multi_dml_scope(from, joins, &[], where_clause, params, |scope, _, _, _| {
                Ok(NamesOfWrite::new(&scope))
            })?;
        let positions = written.iter().copied().flatten().collect();
        let tables = (from, joins, where_clause);
        let Some(new) = self.of_tables(&scope, tables, &positions, "DELETE")? else {
            return Ok(None);
        };
        let targets = stmt.targets.iter().zip(&written).map(|(target, position)| {
            let mut target = target.clone();
            if let Some(position) = position
                && new.named[*position].view.is_some()
            {
                target.schema = None;
            }
            MultiDeleteTarget {
                schema: target.schema.map(Ident::into_owned),
                name: target.name.into_owned(),
            }
        });
        let new = Statement::MultiDelete(Box::new(MultiDeleteStmt {
            ignore: stmt.ignore,
            targets: targets.collect(),
            from: new.from,
            joins: new.joins,
            where_clause: new.where_clause,
        }));
        self.check_statement_of_tables(&new)?;
        let Statement::MultiDelete(new) = new else {
            unreachable!()
        };
        Ok(Some(*new))
    }
}

/// What the validation found out about the names in a statement, by position in `FROM`.
struct NamesOfWrite {
    aliases: Vec<String>,
    columns: Vec<Vec<String>>,
    nullable: Vec<bool>,
    places: HashMap<usize, HashSet<(usize, usize)>>,
    /// The columns that each join compares without an `ON`.
    compared: Vec<Option<Vec<(NamedColumn, NamedColumn)>>>,
}

impl NamesOfWrite {
    fn new(scope: &QueryScope) -> Self {
        let columns = |t: &crate::exec::BoundTable| {
            let names = t.schema.columns.iter().map(|c| c.name.clone());
            names.collect()
        };
        Self {
            aliases: scope.tables.iter().map(|t| t.alias.clone()).collect(),
            columns: scope.tables.iter().map(columns).collect(),
            nullable: (0..scope.tables.len())
                .map(|t| scope.is_nullable(t))
                .collect(),
            places: scope.column_places(),
            compared: (1..scope.tables.len())
                .map(|join| scope.compared_by_join(join - 1))
                .collect(),
        }
    }
}

type Check = (String, String, Expr<'static>);

fn checks_that(checks: &[ViewCheck<'_>], apply: impl Fn(&ViewCheck<'_>) -> bool) -> Vec<Check> {
    let owned = |check: &ViewCheck<'_>| {
        let condition = check.condition.clone().into_owned();
        (check.database.clone(), check.view.clone(), condition)
    };
    checks.iter().filter(|c| apply(c)).map(owned).collect()
}

/// What `CHECK OPTION` demands of the new rows of the table `name`.
pub(super) fn checks_of_table(checks: &[ViewCheck<'_>], db: &str, name: &str) -> Vec<Check> {
    checks_that(checks, |check| {
        check.table.0.eq_ignore_ascii_case(db) && check.table.1.eq_ignore_ascii_case(name)
    })
}

/// Error 1369 if the new row of `table` is not in a view with `CHECK OPTION` that it was
/// written through.
pub(super) fn check_new_row(
    store: &mut QueryStore<'_>,
    checks: &[ViewCheck<'_>],
    table: &crate::exec::BoundTable,
    row: &[Value],
    ctx: EvalCtx<'_>,
) -> Result<(), SqlError> {
    if checks.is_empty() {
        return Ok(());
    }
    let checks = checks_that(checks, |c| c.alias.eq_ignore_ascii_case(&table.alias));
    eval_view_check_options_with_store(store, &checks, &table.schema, row, ctx)
}
