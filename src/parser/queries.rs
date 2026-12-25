//! `TABLE t`, `VALUES ROW(...)`, `SELECT ... INTO @var` and named windows.

use std::borrow::Cow;

use super::{Parser, is_reserved_keyword};
use crate::ast::{
    Expr, ExprKind, Ident, InsertSource, OrderByItem, QueryBody, SelectProjectionItem, SelectStmt,
    SetOpBranch, SetOpKind, SetOpQuery, Statement, TableRef, TableSource, WindowSpec,
};
use crate::error::{ErrorCategory, Span, SqlError};
use crate::lexer::TokenKind;

/// The named windows of one `SELECT`, as in MySQL.
const MAX_WINDOWS: usize = 127;

type Windows<'a> = Vec<(Ident<'a>, WindowSpec<'a>)>;

fn window_error(errno: u16, message: String, span: Span) -> SqlError {
    SqlError::new(
        ErrorCategory::Unsupported,
        errno,
        "HY000",
        message,
        Some(span),
    )
}

/// Whether the first `SELECT` of the statement's own query says `SQL_CALC_FOUND_ROWS`, which no
/// other may.
pub(super) fn counts_found_rows(stmt: &Statement<'_>) -> bool {
    fn first(query: &QueryBody<'_>) -> bool {
        match query {
            QueryBody::Select(select) => select.calc_found_rows,
            QueryBody::Union(union) => first(&union.first),
        }
    }
    match stmt {
        Statement::Select(select) => select.calc_found_rows,
        Statement::Union(union) => first(&union.first),
        Statement::Explain { body, .. } => first(body),
        Statement::Insert(insert) => {
            matches!(&insert.source, InsertSource::Query(query) if first(query))
        }
        Statement::CreateTable(create) => {
            (create.source.as_ref()).is_some_and(|source| first(&source.query))
        }
        Statement::CreateView(view) => first(&view.query),
        _ => false,
    }
}

pub(super) fn misplaced_found_rows() -> SqlError {
    SqlError::new(
        ErrorCategory::Syntax,
        1234,
        "42000",
        "Incorrect usage/placement of 'SQL_CALC_FOUND_ROWS'",
        None,
    )
}

/// A `SELECT` of nothing but its projection.
pub(crate) fn bare_select<'a>(projection: Vec<SelectProjectionItem<'a>>) -> SelectStmt<'a> {
    SelectStmt {
        ctes: Vec::new(),
        distinct: false,
        projection,
        from: None,
        joins: Vec::new(),
        where_clause: None,
        group_by: Vec::new(),
        having: None,
        order_by: Vec::new(),
        limit: None,
        lock: None,
        rollup: false,
        into: Vec::new(),
        json_table: None,
        outfile: None,
        calc_found_rows: false,
        into_before_lock: false,
        lock_of: Vec::new(),
    }
}

/// Replaces `spec` by what it means, following the named windows it builds on.
fn resolve_window<'a>(
    spec: &WindowSpec<'a>,
    windows: &Windows<'a>,
    seen: &mut Vec<usize>,
) -> Result<WindowSpec<'a>, SqlError> {
    let Some((name, bare)) = spec.base.as_deref() else {
        return Ok(spec.clone());
    };
    let index = windows
        .iter()
        .position(|(n, _)| n.name.eq_ignore_ascii_case(&name.name))
        .ok_or_else(|| {
            window_error(
                3579,
                format!("Window name '{}' is not defined.", name.name),
                name.span,
            )
        })?;
    if seen.contains(&index) {
        return Err(window_error(
            3580,
            "There is a circularity in the window dependency graph.".into(),
            name.span,
        ));
    }
    seen.push(index);
    let parent = resolve_window(&windows[index].1, windows, seen)?;
    if *bare {
        return Ok(parent);
    }
    if !spec.partition_by.is_empty() {
        return Err(window_error(
            3581,
            "A window which depends on another cannot define partitioning.".into(),
            name.span,
        ));
    }
    if parent.frame.is_some() {
        return Err(window_error(
            3582,
            format!(
                "Window '{}' has a frame definition, so cannot be referenced by another window.",
                name.name
            ),
            name.span,
        ));
    }
    if !spec.order_by.is_empty() && !parent.order_by.is_empty() {
        return Err(window_error(
            3583,
            format!(
                "Window '<unnamed window>' cannot inherit '{}' since both contain an ORDER BY clause.",
                name.name
            ),
            name.span,
        ));
    }
    Ok(WindowSpec {
        base: None,
        partition_by: parent.partition_by,
        order_by: if spec.order_by.is_empty() {
            parent.order_by
        } else {
            spec.order_by.clone()
        },
        frame: spec.frame.clone(),
    })
}

fn resolve_in_expr<'a>(expr: &mut Expr<'a>, windows: &Windows<'a>) -> Result<(), SqlError> {
    if let ExprKind::Window { over, .. } = &mut expr.kind
        && over.base.is_some()
    {
        *over = resolve_window(over, windows, &mut Vec::new())?;
    }
    expr.for_each_child_mut(&mut |child| resolve_in_expr(child, windows))
}

impl<'a> Parser<'a> {
    /// Whether `word`, the current or a peeked token, begins a query.
    pub(super) fn word_starts_query(&self, word: &str) -> bool {
        word.eq_ignore_ascii_case("SELECT")
            || word.eq_ignore_ascii_case("WITH")
            || word.eq_ignore_ascii_case("TABLE")
            || (word.eq_ignore_ascii_case("VALUES") && self.row_follows(word))
    }

    pub(super) fn at_query_start(&self) -> bool {
        matches!(self.current.kind, TokenKind::Word(w) if self.word_starts_query(w))
    }

    /// Whether the source continues with `ROW` after `word`, which is a slice of it. This tells
    /// `VALUES ROW(...)` from the function `VALUES(column)`.
    fn row_follows(&self, word: &str) -> bool {
        let end = word.as_ptr() as usize - self.lexer.source().as_ptr() as usize + word.len();
        self.lexer.source()[end..]
            .trim_start()
            .get(..3)
            .is_some_and(|w| w.eq_ignore_ascii_case("ROW"))
    }

    /// A statement that is a query, which may store its row with `INTO`.
    pub(super) fn parse_query_statement(&mut self) -> Result<Statement<'a>, SqlError> {
        self.into_allowed = true;
        let body = self.parse_query_body()?;
        self.into_allowed = false;
        Ok(match body {
            QueryBody::Select(mut select) => {
                if self.is_kw("INTO") {
                    if !select.into.is_empty() || select.outfile.is_some() {
                        return Err(SqlError::new(
                            ErrorCategory::Syntax,
                            3953,
                            "HY000",
                            "Multiple INTO clauses in one query block.",
                            Some(self.current.span),
                        ));
                    }
                    if self.at_into_file()? {
                        select.outfile = Some(Box::new(self.parse_into_file()?));
                    } else {
                        select.into = self.parse_into_variables()?;
                    }
                    if select.lock.is_none() && (self.is_kw("FOR") || self.is_kw("LOCK")) {
                        (select.lock, select.lock_of) = self.parse_lock_clauses()?;
                        select.into_before_lock = true;
                    }
                }
                Statement::Select(select)
            }
            QueryBody::Union(union) => Statement::Union(union),
        })
    }

    pub(super) fn parse_into_variables(&mut self) -> Result<Vec<Cow<'a, str>>, SqlError> {
        self.expect_kw("INTO")?;
        let mut names = Vec::new();
        loop {
            let target = self.parse_expr()?;
            let ExprKind::UserVar(name) = target.kind else {
                return Err(SqlError::unsupported(
                    "Only user variables are supported after INTO",
                    Some(target.span),
                ));
            };
            names.push(name);
            if !matches!(self.current.kind, TokenKind::Comma) {
                return Ok(names);
            }
            self.advance()?;
        }
    }

    /// `TABLE t`, which is `SELECT * FROM t`.
    pub(super) fn parse_table_statement(&mut self) -> Result<SelectStmt<'a>, SqlError> {
        let start = self.advance()?.span;
        let table = self.parse_qualified_table()?;
        let span = table.span();
        let mut select = bare_select(vec![SelectProjectionItem::Wildcard {
            schema: None,
            table: None,
            span: start,
        }]);
        select.from = Some(TableRef {
            source: TableSource::Named {
                schema: table.schema,
                name: table.table,
            },
            alias: None,
            index_hints: Vec::new(),
            lateral: false,
            span,
        });
        self.windows.clear();
        Ok(select)
    }

    /// `VALUES ROW(1, 'a'), ROW(2, 'b')`: one `SELECT` per row, its columns named `column_N`.
    pub(super) fn parse_values_rows(&mut self) -> Result<QueryBody<'a>, SqlError> {
        let start = self.advance()?.span;
        let mut rows: Vec<SelectStmt<'a>> = Vec::new();
        loop {
            self.expect_kw("ROW")?;
            self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let mut row = Vec::new();
            while !matches!(self.current.kind, TokenKind::RParen) {
                let expr = self.parse_expr()?;
                let name = format!("column_{}", row.len());
                row.push(SelectProjectionItem::Expr {
                    alias: Some(Ident {
                        name: Cow::Owned(name.clone()),
                        quoted: false,
                        span: expr.span,
                    }),
                    raw_text: Cow::Owned(name),
                    expr,
                });
                if !matches!(self.current.kind, TokenKind::Comma) {
                    break;
                }
                self.advance()?;
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            if row.is_empty() {
                return Err(window_error(
                    3942,
                    "Each row of a VALUES clause must have at least one column, unless when used \
                     as source in an INSERT statement."
                        .into(),
                    start,
                ));
            }
            if rows
                .first()
                .is_some_and(|first| first.projection.len() != row.len())
            {
                return Err(SqlError::column_count_mismatch(rows.len() + 1));
            }
            rows.push(bare_select(row));
            if !matches!(self.current.kind, TokenKind::Comma) {
                break;
            }
            self.advance()?;
        }
        self.windows.clear();
        let mut rows = rows.into_iter().map(|r| QueryBody::Select(Box::new(r)));
        let first = rows.next().expect("at least one row");
        let branches: Vec<SetOpBranch<'a>> = rows
            .map(|body| SetOpBranch {
                op: SetOpKind::Union,
                all: true,
                body,
                span: start,
            })
            .collect();
        Ok(if branches.is_empty() {
            first
        } else {
            QueryBody::Union(Box::new(SetOpQuery {
                ctes: Vec::new(),
                first: Box::new(first),
                branches,
                order_by: Vec::new(),
                limit: None,
                nested: false,
            }))
        })
    }

    /// The column names after a derived table's alias, `AS v (x, y)`, which rename what its first
    /// `SELECT` returns. Returns where the list ends.
    pub(super) fn parse_derived_columns(
        &mut self,
        query: &mut QueryBody<'a>,
    ) -> Result<Option<usize>, SqlError> {
        if !matches!(self.current.kind, TokenKind::LParen) {
            return Ok(None);
        }
        let open = self.current.span;
        let names = self.parse_ident_list_parens()?;
        let mut first = query;
        while let QueryBody::Union(union) = first {
            first = &mut union.first;
        }
        let QueryBody::Select(select) = first else {
            unreachable!("the loop ends at a SELECT");
        };
        if names.len() != select.projection.len()
            || select
                .projection
                .iter()
                .any(|item| matches!(item, SelectProjectionItem::Wildcard { .. }))
        {
            return Err(SqlError::unsupported(
                "A derived column list needs one name for each listed SELECT expression",
                Some(open),
            ));
        }
        let end = names.last().map_or(open.end, |n| n.span.end + 1);
        for (item, name) in select.projection.iter_mut().zip(names) {
            if let SelectProjectionItem::Expr { alias, .. } = item {
                *alias = Some(name);
            }
        }
        Ok(Some(end))
    }

    /// Whether `OVER (...)` or `OVER name` comes next.
    pub(super) fn at_over_clause(&mut self) -> Result<bool, SqlError> {
        Ok(self.is_kw("OVER")
            && match self.peek()?.kind {
                TokenKind::LParen | TokenKind::QuotedIdent(_) => true,
                TokenKind::Word(w) => !is_reserved_keyword(w),
                _ => false,
            })
    }

    /// The name of `OVER name`.
    pub(super) fn parse_over_name(&mut self) -> Result<(WindowSpec<'a>, Span), SqlError> {
        let name = self.parse_ident()?;
        let span = name.span;
        self.window_names_used = true;
        Ok((
            WindowSpec {
                base: Some(Box::new((name, true))),
                partition_by: Vec::new(),
                order_by: Vec::new(),
                frame: None,
            },
            span,
        ))
    }

    /// The window a definition builds on, written first inside its parentheses.
    pub(super) fn parse_window_base(&mut self) -> Result<Option<Box<(Ident<'a>, bool)>>, SqlError> {
        let named = match self.current.kind {
            TokenKind::QuotedIdent(_) => true,
            TokenKind::Word(w) => {
                !is_reserved_keyword(w)
                    && !["PARTITION", "ORDER", "ROWS", "RANGE"]
                        .iter()
                        .any(|k| w.eq_ignore_ascii_case(k))
            }
            _ => false,
        };
        if !named {
            return Ok(None);
        }
        self.window_names_used = true;
        Ok(Some(Box::new((self.parse_ident()?, false))))
    }

    /// `WINDOW w AS (...), ...`.
    pub(super) fn parse_window_clause(&mut self) -> Result<Windows<'a>, SqlError> {
        let mut windows: Windows<'a> = Vec::new();
        if !self.is_kw("WINDOW") {
            return Ok(windows);
        }
        let start = self.advance()?.span;
        let mut count = 0;
        loop {
            let name = self.parse_ident()?;
            self.expect_kw("AS")?;
            let (spec, _) = self.parse_window_definition()?;
            count += 1;
            if windows
                .iter()
                .any(|(n, _)| n.name.eq_ignore_ascii_case(&name.name))
            {
                return Err(window_error(
                    3591,
                    format!("Window '{}' is defined twice.", name.name),
                    name.span,
                ));
            }
            if count <= MAX_WINDOWS {
                windows.push((name, spec));
            }
            if !matches!(self.current.kind, TokenKind::Comma) {
                break;
            }
            self.advance()?;
        }
        if count > MAX_WINDOWS {
            return Err(window_error(
                4086,
                format!(
                    "Too many windows in SELECT: {count}. Maximum allowed is {MAX_WINDOWS}. Use \
                     named windows to share windows between window functions."
                ),
                start,
            ));
        }
        // A window that nothing uses must still make sense.
        for (_, spec) in &windows {
            resolve_window(spec, &windows, &mut Vec::new())?;
        }
        Ok(windows)
    }

    pub(super) fn resolve_projection_windows(
        &mut self,
        projection: &mut [SelectProjectionItem<'a>],
        windows: &Windows<'a>,
    ) -> Result<(), SqlError> {
        if self.window_names_used {
            for item in projection {
                if let SelectProjectionItem::Expr { expr, .. } = item {
                    resolve_in_expr(expr, windows)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn resolve_order_windows(
        &mut self,
        order_by: &mut [OrderByItem<'a>],
        windows: &Windows<'a>,
    ) -> Result<(), SqlError> {
        if self.window_names_used {
            for item in order_by {
                resolve_in_expr(&mut item.expr, windows)?;
            }
        }
        Ok(())
    }
}
