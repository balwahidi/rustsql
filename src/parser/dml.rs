//! `DELETE FROM t AS x`, `WITH ... UPDATE` / `DELETE`, index hints, and the statements that are
//! not queries: `PREPARE`, `EXECUTE`, `DEALLOCATE PREPARE`, `DO`, `CALL`.

use std::borrow::Cow;

use super::{Parser, bare_select};
use crate::ast::{
    CteDef, DeleteStmt, ExplainDml, ExplainOptions, Expr, ExprKind, Ident, IndexHint,
    IndexHintKind, IndexHintScope, InsertMode, InsertSource, LimitClause, LimitParam,
    MultiDeleteStmt, MultiDeleteTarget, MultiUpdateStmt, OrderByItem, PrepareSource,
    QualifiedTable, QueryBody, SelectProjectionItem, SetOpBranch, SetOpKind, SetOpQuery, Statement,
    TableRef, TableSource,
};
use crate::error::{Span, SqlError};
use crate::lexer::TokenKind;

/// `DELETE FROM t AS x` deletes the rows of `x`, which is what `DELETE x FROM t AS x` says.
/// Only the single-table form takes `ORDER BY` and `LIMIT`; there the alias becomes the name.
pub(super) fn aliased_delete<'a>(
    ignore: bool,
    table: MultiDeleteTarget<'a>,
    alias: Ident<'a>,
    mut where_clause: Option<Expr<'a>>,
    mut order_by: Vec<OrderByItem<'a>>,
    limit: Option<LimitParam>,
) -> Statement<'a> {
    let span = alias.span;
    if order_by.is_empty() && limit.is_none() {
        return Statement::MultiDelete(Box::new(MultiDeleteStmt {
            ignore,
            targets: vec![MultiDeleteTarget {
                schema: None,
                name: alias.clone(),
            }],
            from: TableRef {
                source: TableSource::Named {
                    schema: table.schema,
                    name: table.name,
                },
                alias: Some(alias),
                lateral: false,
                index_hints: Vec::new(),
                span,
            },
            joins: Vec::new(),
            where_clause,
        }));
    }
    for expr in where_clause
        .iter_mut()
        .chain(order_by.iter_mut().map(|item| &mut item.expr))
    {
        rename_table(expr, &alias.name, &table.name);
    }
    Statement::Delete(Box::new(DeleteStmt {
        ignore,
        table: QualifiedTable {
            schema: table.schema,
            table: table.name,
        },
        where_clause,
        order_by,
        limit,
    }))
}

fn rename_table<'a>(expr: &mut Expr<'a>, from: &str, to: &Ident<'a>) {
    if let ExprKind::Column {
        table: Some(table), ..
    } = &mut expr.kind
        && table.name.eq_ignore_ascii_case(from)
    {
        *table = to.clone();
    }
    let _ = expr.for_each_child_mut::<()>(&mut |child| {
        rename_table(child, from, to);
        Ok(())
    });
}

/// Puts `ctes` in front of those of `body`, so that its tables can name them.
fn give_ctes<'a>(body: &mut QueryBody<'a>, ctes: &[CteDef<'a>]) {
    let own = match body {
        QueryBody::Select(select) => &mut select.ctes,
        QueryBody::Union(union) => &mut union.ctes,
    };
    let mut all: Vec<CteDef<'a>> = ctes
        .iter()
        .filter(|c| {
            !own.iter()
                .any(|o| o.name.name.eq_ignore_ascii_case(&c.name.name))
        })
        .cloned()
        .collect();
    all.append(own);
    *own = all;
}

fn give_subqueries_ctes<'a>(expr: &mut Expr<'a>, ctes: &[CteDef<'a>]) {
    match &mut expr.kind {
        ExprKind::ScalarSubquery(body) => give_ctes(body, ctes),
        ExprKind::Exists { query, .. }
        | ExprKind::InSubquery { query, .. }
        | ExprKind::QuantifiedSubquery { query, .. } => give_ctes(query, ctes),
        _ => {}
    }
    let _ = expr.for_each_child_mut::<()>(&mut |child| {
        give_subqueries_ctes(child, ctes);
        Ok(())
    });
}

/// A join that reads a `WITH` table reads it as a derived table.
fn read_cte_as_derived<'a>(table: &mut TableRef<'a>, ctes: &[CteDef<'a>]) {
    let TableSource::Named { schema: None, name } = &table.source else {
        return;
    };
    if !ctes
        .iter()
        .any(|c| c.name.name.eq_ignore_ascii_case(&name.name))
    {
        return;
    }
    let name = name.clone();
    let mut select = bare_select(vec![SelectProjectionItem::Wildcard {
        schema: None,
        table: None,
        span: name.span,
    }]);
    select.from = Some(TableRef {
        source: TableSource::Named {
            schema: None,
            name: name.clone(),
        },
        alias: None,
        lateral: false,
        index_hints: Vec::new(),
        span: name.span,
    });
    select.ctes = ctes.to_vec();
    table.alias.get_or_insert(name);
    table.source = TableSource::Derived(Box::new(QueryBody::Select(Box::new(select))));
}

impl<'a> Parser<'a> {
    /// A statement that starts with `WITH`: a query, `UPDATE` or `DELETE`.
    pub(super) fn parse_with_statement(&mut self) -> Result<Statement<'a>, SqlError> {
        let ctes = self.parse_with_clause()?;
        let update = self.is_kw("UPDATE");
        if !update && !self.is_kw("DELETE") {
            self.pending_ctes = Some(ctes);
            return self.parse_query_statement();
        }
        let mut statement = if update {
            self.parse_update()?
        } else {
            self.parse_delete()?
        };
        // A single-table form that reads a `WITH` table in a join takes the multi-table path.
        match &mut statement {
            Statement::Update(u) => {
                for assignment in &mut u.assignments {
                    give_subqueries_ctes(&mut assignment.value, &ctes);
                }
                for expr in u
                    .where_clause
                    .iter_mut()
                    .chain(u.order_by.iter_mut().map(|item| &mut item.expr))
                {
                    give_subqueries_ctes(expr, &ctes);
                }
            }
            Statement::Delete(d) => {
                for expr in d
                    .where_clause
                    .iter_mut()
                    .chain(d.order_by.iter_mut().map(|item| &mut item.expr))
                {
                    give_subqueries_ctes(expr, &ctes);
                }
            }
            Statement::MultiUpdate(mu) => {
                let MultiUpdateStmt {
                    from,
                    joins,
                    assignments,
                    where_clause,
                    ..
                } = &mut **mu;
                read_cte_as_derived(from, &ctes);
                for join in joins {
                    read_cte_as_derived(&mut join.table, &ctes);
                    if let Some(on) = &mut join.on {
                        give_subqueries_ctes(on, &ctes);
                    }
                }
                for expr in where_clause
                    .iter_mut()
                    .chain(assignments.iter_mut().map(|a| &mut a.value))
                {
                    give_subqueries_ctes(expr, &ctes);
                }
            }
            Statement::MultiDelete(md) => {
                read_cte_as_derived(&mut md.from, &ctes);
                for join in &mut md.joins {
                    read_cte_as_derived(&mut join.table, &ctes);
                    if let Some(on) = &mut join.on {
                        give_subqueries_ctes(on, &ctes);
                    }
                }
                if let Some(expr) = &mut md.where_clause {
                    give_subqueries_ctes(expr, &ctes);
                }
            }
            _ => {}
        }
        Ok(statement)
    }

    /// `USE | IGNORE | FORCE {INDEX | KEY} [FOR ...] (name, ...)`, any number of them.
    pub(super) fn parse_index_hints(&mut self) -> Result<Vec<IndexHint<'a>>, SqlError> {
        let mut hints = Vec::new();
        loop {
            let kind = if self.is_kw("USE") {
                IndexHintKind::Use
            } else if self.is_kw("IGNORE") {
                IndexHintKind::Ignore
            } else if self.is_kw("FORCE") {
                IndexHintKind::Force
            } else {
                return Ok(hints);
            };
            if !matches!(self.peek()?.kind, TokenKind::Word(w)
                if w.eq_ignore_ascii_case("INDEX") || w.eq_ignore_ascii_case("KEY"))
            {
                return Ok(hints);
            }
            self.advance()?;
            self.advance()?;
            let scope = if self.consume_kw("FOR")? {
                if self.consume_kw("JOIN")? {
                    IndexHintScope::Join
                } else {
                    let order = self.consume_kw("ORDER")?;
                    if !order {
                        self.expect_kw("GROUP")?;
                    }
                    self.expect_kw("BY")?;
                    if order {
                        IndexHintScope::OrderBy
                    } else {
                        IndexHintScope::GroupBy
                    }
                }
            } else {
                IndexHintScope::All
            };
            self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let mut names = Vec::new();
            while !matches!(self.current.kind, TokenKind::RParen) {
                names.push(if self.is_kw("PRIMARY") {
                    let span = self.advance()?.span;
                    Ident {
                        name: Cow::Borrowed("PRIMARY"),
                        quoted: false,
                        span,
                    }
                } else {
                    self.parse_ident()?
                });
                if !matches!(self.current.kind, TokenKind::Comma) {
                    break;
                }
                self.advance()?;
            }
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            // Only `USE INDEX` may name no index.
            if names.is_empty() && kind != IndexHintKind::Use {
                return Err(SqlError::syntax(
                    "You have an error in your SQL syntax; expected an index name",
                    Some(close.span),
                ));
            }
            hints.push(IndexHint { kind, scope, names });
        }
    }

    pub(super) fn parse_prepare(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("PREPARE")?;
        let name = self.parse_ident()?;
        self.expect_kw("FROM")?;
        let source = match &self.current.kind {
            TokenKind::StrLit(_) => {
                let TokenKind::StrLit(text) = self.advance()?.kind else {
                    unreachable!();
                };
                PrepareSource::Text(text)
            }
            TokenKind::At => PrepareSource::Variable(self.parse_user_var_name()?.0),
            _ => return Err(self.unexpected_token("a string or a user variable")),
        };
        Ok(Statement::Prepare { name, source })
    }

    pub(super) fn parse_execute(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("EXECUTE")?;
        let name = self.parse_ident()?;
        let mut using = Vec::new();
        if self.consume_kw("USING")? {
            loop {
                using.push(self.parse_user_var_name()?.0);
                if !matches!(self.current.kind, TokenKind::Comma) {
                    break;
                }
                self.advance()?;
            }
        }
        Ok(Statement::Execute { name, using })
    }

    /// `DEALLOCATE PREPARE name`; `DROP PREPARE name` comes here after `DROP`.
    pub(super) fn parse_deallocate(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("PREPARE")?;
        let name = self.parse_ident()?;
        Ok(Statement::Deallocate { name })
    }

    pub(super) fn parse_do(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("DO")?;
        let mut exprs = Vec::new();
        loop {
            exprs.push(self.parse_expr()?);
            // MySQL allows the alias of a select item and ignores it.
            let _ = self.try_parse_optional_alias()?;
            if !matches!(self.current.kind, TokenKind::Comma) {
                break;
            }
            self.advance()?;
        }
        Ok(Statement::Do(exprs))
    }

    /// `CALL name[(...)]`. No routine exists, so only the name matters.
    pub(super) fn parse_call(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("CALL")?;
        let name = self.parse_qualified_table()?;
        if matches!(self.current.kind, TokenKind::LParen) {
            self.advance()?;
            while !matches!(self.current.kind, TokenKind::RParen) {
                self.parse_expr()?;
                if !matches!(self.current.kind, TokenKind::Comma) {
                    break;
                }
                self.advance()?;
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        }
        Ok(Statement::MissingRoutine {
            kind: "PROCEDURE",
            name,
            if_exists: false,
        })
    }

    /// `DROP PROCEDURE | FUNCTION | EVENT [IF EXISTS] name`, after `DROP`.
    pub(super) fn parse_drop_routine(&mut self) -> Result<Option<Statement<'a>>, SqlError> {
        let Some(kind) = ["PROCEDURE", "FUNCTION", "EVENT"]
            .into_iter()
            .find(|kind| self.is_kw(kind))
        else {
            return Ok(None);
        };
        self.advance()?;
        let if_exists = self.consume_kw("IF")?;
        if if_exists {
            self.expect_kw("EXISTS")?;
        }
        let name = self.parse_qualified_table()?;
        Ok(Some(Statement::MissingRoutine {
            kind,
            name,
            if_exists,
        }))
    }

    pub(super) fn unsupported_statement(&self, what: &str, span: Span) -> SqlError {
        SqlError::unsupported(format!("{what} is not supported"), Some(span))
    }
}

impl<'a> Parser<'a> {
    /// `EXPLAIN` of a data change. What is explained is how its rows are found, so it becomes
    /// the query that finds them, marked with the kind of statement.
    pub(super) fn parse_explain_dml(
        &mut self,
        options: ExplainOptions,
    ) -> Result<Option<Statement<'a>>, SqlError> {
        if !["INSERT", "REPLACE", "UPDATE", "DELETE"]
            .iter()
            .any(|verb| self.is_kw(verb))
        {
            return Ok(None);
        }
        let scan = |from: TableRef<'a>| {
            let mut select = bare_select(vec![SelectProjectionItem::Wildcard {
                schema: None,
                table: None,
                span: from.span,
            }]);
            select.from = Some(from);
            select
        };
        let named = |table: QualifiedTable<'a>, alias: Option<Ident<'a>>| TableRef {
            span: table.span(),
            source: TableSource::Named {
                schema: table.schema,
                name: table.table,
            },
            alias,
            lateral: false,
            index_hints: Vec::new(),
        };
        let (kind, body) = match self.parse_stmt()? {
            Statement::Insert(insert) => {
                let kind = if insert.mode == InsertMode::Replace {
                    ExplainDml::Replace
                } else {
                    ExplainDml::Insert
                };
                let span = insert.table.span();
                let target = scan(named(insert.table, None));
                let body = match insert.source {
                    InsertSource::Values(_) => QueryBody::Select(Box::new(target)),
                    // The first branch stands for the table written, the second for the rows.
                    InsertSource::Query(source) => QueryBody::Union(Box::new(SetOpQuery {
                        ctes: Vec::new(),
                        first: Box::new(QueryBody::Select(Box::new(target))),
                        branches: vec![SetOpBranch {
                            op: SetOpKind::Union,
                            all: true,
                            span,
                            body: *source,
                        }],
                        order_by: Vec::new(),
                        limit: None,
                        nested: false,
                    })),
                };
                (kind, body)
            }
            Statement::Update(update) => {
                let mut select = scan(named(update.table, update.alias));
                select.where_clause = update.where_clause;
                select.order_by = update.order_by;
                select.limit = update.limit.map(|count| LimitClause {
                    count,
                    offset: LimitParam::Lit(0),
                });
                (ExplainDml::Update, QueryBody::Select(Box::new(select)))
            }
            Statement::Delete(delete) => {
                let mut select = scan(named(delete.table, None));
                select.where_clause = delete.where_clause;
                select.order_by = delete.order_by;
                select.limit = delete.limit.map(|count| LimitClause {
                    count,
                    offset: LimitParam::Lit(0),
                });
                (ExplainDml::Delete, QueryBody::Select(Box::new(select)))
            }
            Statement::MultiUpdate(update) => {
                let mut select = scan(update.from);
                select.joins = update.joins;
                select.where_clause = update.where_clause;
                (ExplainDml::Update, QueryBody::Select(Box::new(select)))
            }
            Statement::MultiDelete(delete) => {
                let mut select = scan(delete.from);
                select.joins = delete.joins;
                select.where_clause = delete.where_clause;
                (ExplainDml::Delete, QueryBody::Select(Box::new(select)))
            }
            _ => return Err(self.unexpected_token("a data change statement")),
        };
        Ok(Some(Statement::Explain {
            options: ExplainOptions {
                dml: Some(kind),
                ..options
            },
            body: Box::new(body),
        }))
    }
}
