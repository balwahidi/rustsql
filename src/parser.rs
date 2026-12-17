use std::borrow::Cow;

use crate::ast::{
    AggFunc, Assignment, AutocommitValue, BinaryOp, ColumnDefAst, CreateIndexStmt, CreateTableStmt,
    DeleteStmt, DropIndexStmt, Expr, ExprKind, Ident, InsertStmt, JoinClause, JoinType,
    LimitClause, OrderByItem, SelectProjectionItem, SelectStmt, SetStmt, SortDirection, Statement,
    SysVarScope, TableIndexAst, TableRef, UpdateStmt,
};
use crate::error::{Span, SqlError};
use crate::lexer::{Lexer, Token, TokenKind, is_reserved_keyword};
use crate::session::SessionConfig;
use crate::types::ColumnType;

/// Parses a single SQL statement under the provided `SessionConfig` bounds and SQL modes.
///
/// Enforces `max_sql_bytes`, `max_nesting`, single-statement input (optional single trailing `;`),
/// and full consumption of all tokens.
pub fn parse_statement<'a>(
    sql: &'a str,
    config: &SessionConfig,
) -> Result<Statement<'a>, SqlError> {
    if sql.len() > config.max_sql_bytes {
        return Err(SqlError::limit_exceeded(
            format!(
                "SQL statement exceeds maximum allowed size of {} bytes (got {} bytes)",
                config.max_sql_bytes,
                sql.len()
            ),
            Some(Span::new(0, sql.len(), 1, 1)),
        ));
    }

    let mut parser = Parser::new(sql, config)?;
    let stmt = parser.parse_stmt()?;

    // Allow at most one optional trailing semicolon.
    if matches!(parser.current.kind, TokenKind::Semicolon) {
        parser.advance()?;
    }

    if !matches!(parser.current.kind, TokenKind::Eof) {
        return Err(parser.unexpected_token("end of statement"));
    }

    Ok(stmt)
}

struct Parser<'a> {
    lexer: Lexer<'a>,
    current: Token<'a>,
    peeked: Option<Token<'a>>,
    max_nesting: usize,
    depth: usize,
    next_placeholder: usize,
}

impl<'a> Parser<'a> {
    fn new(sql: &'a str, config: &SessionConfig) -> Result<Self, SqlError> {
        let mut lexer = Lexer::new(sql, config.no_backslash_escapes);
        let current = lexer.next_token()?;
        Ok(Self {
            lexer,
            current,
            peeked: None,
            max_nesting: config.max_nesting,
            depth: 0,
            next_placeholder: 0,
        })
    }

    fn advance(&mut self) -> Result<Token<'a>, SqlError> {
        let next = match self.peeked.take() {
            Some(tok) => tok,
            None => self.lexer.next_token()?,
        };
        Ok(std::mem::replace(&mut self.current, next))
    }

    fn peek(&mut self) -> Result<&Token<'a>, SqlError> {
        if self.peeked.is_none() {
            self.peeked = Some(self.lexer.next_token()?);
        }
        Ok(self.peeked.as_ref().expect("peeked initialized"))
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.current.kind, TokenKind::Word(w) if w.eq_ignore_ascii_case(kw))
    }

    fn consume_kw(&mut self, kw: &str) -> Result<bool, SqlError> {
        if self.is_kw(kw) {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn expect_kw(&mut self, kw: &str) -> Result<Span, SqlError> {
        if self.is_kw(kw) {
            let tok = self.advance()?;
            Ok(tok.span)
        } else {
            Err(self.unexpected_token(kw))
        }
    }

    fn expect_kind(
        &mut self,
        expected: &str,
        check: impl FnOnce(&TokenKind<'a>) -> bool,
    ) -> Result<Token<'a>, SqlError> {
        if check(&self.current.kind) {
            self.advance()
        } else {
            Err(self.unexpected_token(expected))
        }
    }

    fn unexpected_token(&self, expected: &str) -> SqlError {
        let near = match &self.current.kind {
            TokenKind::Eof => "end of input".to_string(),
            TokenKind::Word(w) => format!("'{w}'"),
            TokenKind::QuotedIdent(id) => format!("'`{id}`'"),
            TokenKind::IntLit(n) => format!("'{n}'"),
            TokenKind::StrLit(_) => "string literal".to_string(),
            TokenKind::LParen => "'('".to_string(),
            TokenKind::RParen => "')'".to_string(),
            TokenKind::Comma => "','".to_string(),
            TokenKind::Semicolon => "';'".to_string(),
            TokenKind::Eq => "'='".to_string(),
            TokenKind::Neq => "'!='".to_string(),
            TokenKind::Lt => "'<'".to_string(),
            TokenKind::LtEq => "'<='".to_string(),
            TokenKind::Gt => "'>'".to_string(),
            TokenKind::GtEq => "'>='".to_string(),
            TokenKind::Plus => "'+'".to_string(),
            TokenKind::Minus => "'-'".to_string(),
            TokenKind::Star => "'*'".to_string(),
            TokenKind::Question => "'?'".to_string(),
            TokenKind::AtAt => "'@@'".to_string(),
            TokenKind::Dot => "'.'".to_string(),
        };
        SqlError::syntax(
            format!(
                "You have an error in your SQL syntax; expected {expected} near {near} at line {} column {}",
                self.current.span.line, self.current.span.column
            ),
            Some(self.current.span),
        )
    }

    fn parse_ident(&mut self) -> Result<Ident<'a>, SqlError> {
        match &self.current.kind {
            TokenKind::Word(w) => {
                if is_reserved_keyword(w) {
                    return Err(SqlError::syntax(
                        format!(
                            "Reserved keyword '{w}' cannot be used as an unquoted identifier at line {} column {}",
                            self.current.span.line, self.current.span.column
                        ),
                        Some(self.current.span),
                    ));
                }
                let tok = self.advance()?;
                let TokenKind::Word(name) = tok.kind else {
                    unreachable!();
                };
                Ok(Ident {
                    name: Cow::Borrowed(name),
                    quoted: false,
                    span: tok.span,
                })
            }
            TokenKind::QuotedIdent(_) => {
                let tok = self.advance()?;
                let TokenKind::QuotedIdent(name) = tok.kind else {
                    unreachable!();
                };
                Ok(Ident {
                    name,
                    quoted: true,
                    span: tok.span,
                })
            }
            _ => Err(self.unexpected_token("identifier")),
        }
    }

    fn try_parse_optional_alias(&mut self) -> Result<Option<Ident<'a>>, SqlError> {
        if self.consume_kw("AS")? {
            return self.parse_ident().map(Some);
        }
        match &self.current.kind {
            TokenKind::Word(w) if !is_reserved_keyword(w) => self.parse_ident().map(Some),
            TokenKind::QuotedIdent(_) => self.parse_ident().map(Some),
            _ => Ok(None),
        }
    }

    fn parse_stmt(&mut self) -> Result<Statement<'a>, SqlError> {
        match self.current.kind {
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SELECT") => {
                self.parse_select().map(|s| Statement::Select(Box::new(s)))
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("EXPLAIN") => {
                self.advance()?;
                self.parse_select().map(|s| Statement::Explain(Box::new(s)))
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("CREATE") => self.parse_create(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("DROP") => self.parse_drop(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("INSERT") => {
                self.parse_insert().map(Statement::Insert)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("UPDATE") => {
                self.parse_update().map(Statement::Update)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("DELETE") => {
                self.parse_delete().map(Statement::Delete)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SET") => {
                self.parse_set().map(Statement::Set)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SHOW") => self.parse_show(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("USE") => self.parse_use(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("BEGIN") => self.parse_begin(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("START") => self.parse_start_transaction(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("COMMIT") => self.parse_commit(),
            TokenKind::Word(w) if w.eq_ignore_ascii_case("ROLLBACK") => self.parse_rollback(),
            _ => Err(self.unexpected_token(
                "SQL statement (SELECT, EXPLAIN, CREATE, DROP, INSERT, UPDATE, DELETE, SET, SHOW, USE, BEGIN, START TRANSACTION, COMMIT, ROLLBACK)",
            )),
        }
    }

    fn parse_create(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("CREATE")?;
        if self.is_kw("TABLE") {
            self.parse_create_table_body().map(Statement::CreateTable)
        } else if self.is_kw("UNIQUE") || self.is_kw("INDEX") {
            self.parse_create_index_body().map(Statement::CreateIndex)
        } else {
            Err(self.unexpected_token("TABLE, UNIQUE, or INDEX"))
        }
    }

    fn parse_drop(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("DROP")?;
        self.expect_kw("INDEX")?;
        let name = self.parse_ident()?;
        self.expect_kw("ON")?;
        let table = self.parse_ident()?;
        Ok(Statement::DropIndex(DropIndexStmt { name, table }))
    }

    fn parse_create_index_body(&mut self) -> Result<CreateIndexStmt<'a>, SqlError> {
        let unique = self.consume_kw("UNIQUE")?;
        self.expect_kw("INDEX")?;
        let name = self.parse_ident()?;
        self.expect_kw("ON")?;
        let table = self.parse_ident()?;
        let columns = self.parse_ident_list_parens()?;
        Ok(CreateIndexStmt {
            name,
            table,
            columns,
            unique,
        })
    }

    fn parse_ident_list_parens(&mut self) -> Result<Vec<Ident<'a>>, SqlError> {
        self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
        let mut cols = Vec::with_capacity(2);
        loop {
            cols.push(self.parse_ident()?);
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        Ok(cols)
    }

    fn parse_select(&mut self) -> Result<SelectStmt<'a>, SqlError> {
        self.expect_kw("SELECT")?;
        let distinct = self.consume_kw("DISTINCT")?;

        let mut projection = Vec::with_capacity(4);
        loop {
            if matches!(self.current.kind, TokenKind::Star) {
                let star = self.advance()?;
                projection.push(SelectProjectionItem::Wildcard {
                    table: None,
                    span: star.span,
                });
            } else {
                let is_table_wildcard = matches!(
                    &self.current.kind,
                    TokenKind::Word(w) if !is_reserved_keyword(w)
                ) || matches!(self.current.kind, TokenKind::QuotedIdent(_));
                if is_table_wildcard && matches!(self.peek()?.kind, TokenKind::Dot) {
                    // Check if it is `table.*` or `table.col ...`
                    let table_ident = self.parse_ident()?;
                    self.advance()?; // '.'
                    if matches!(self.current.kind, TokenKind::Star) {
                        let star = self.advance()?;
                        let span = Span::new(
                            table_ident.span.start,
                            star.span.end,
                            table_ident.span.line,
                            table_ident.span.column,
                        );
                        projection.push(SelectProjectionItem::Wildcard {
                            table: Some(table_ident),
                            span,
                        });
                    } else {
                        let item_start = table_ident.span.start;
                        let col_ident = self.parse_ident()?;
                        let span = Span::new(
                            table_ident.span.start,
                            col_ident.span.end,
                            table_ident.span.line,
                            table_ident.span.column,
                        );
                        let lhs = Expr {
                            kind: ExprKind::Column {
                                table: Some(table_ident),
                                column: col_ident,
                            },
                            span,
                        };
                        let expr = self.parse_expr_with_lhs(lhs)?;
                        let item_end = expr.span.end;
                        let raw_text = self.lexer.source()[item_start..item_end].trim();
                        let alias = self.try_parse_optional_alias()?;
                        projection.push(SelectProjectionItem::Expr {
                            expr,
                            alias,
                            raw_text,
                        });
                    }
                } else {
                    let item_start = self.current.span.start;
                    let expr = self.parse_expr()?;
                    let item_end = expr.span.end;
                    let raw_text = self.lexer.source()[item_start..item_end].trim();
                    let alias = self.try_parse_optional_alias()?;
                    projection.push(SelectProjectionItem::Expr {
                        expr,
                        alias,
                        raw_text,
                    });
                }
            }

            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }

        let from = if self.consume_kw("FROM")? {
            Some(self.parse_table_ref()?)
        } else {
            None
        };

        let mut joins = Vec::new();
        if from.is_some() {
            loop {
                let join_type = if self.consume_kw("INNER")? {
                    self.expect_kw("JOIN")?;
                    Some(JoinType::Inner)
                } else if self.consume_kw("LEFT")? {
                    let _ = self.consume_kw("OUTER")?;
                    self.expect_kw("JOIN")?;
                    Some(JoinType::Left)
                } else if self.consume_kw("JOIN")? {
                    Some(JoinType::Inner)
                } else {
                    None
                };
                let Some(jt) = join_type else {
                    break;
                };
                let table = self.parse_table_ref()?;
                self.expect_kw("ON")?;
                let on = self.parse_expr()?;
                joins.push(JoinClause {
                    join_type: jt,
                    table,
                    on,
                });
            }
        }

        let where_clause = if from.is_some() && self.consume_kw("WHERE")? {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut group_by = Vec::new();
        if from.is_some() && self.consume_kw("GROUP")? {
            self.expect_kw("BY")?;
            loop {
                group_by.push(self.parse_expr()?);
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
        }

        let having = if from.is_some() && self.consume_kw("HAVING")? {
            Some(self.parse_expr()?)
        } else {
            None
        };

        let mut order_by = Vec::new();
        if from.is_some() && self.consume_kw("ORDER")? {
            self.expect_kw("BY")?;
            loop {
                let expr = self.parse_expr()?;
                let direction = if self.consume_kw("ASC")? {
                    SortDirection::Asc
                } else if self.consume_kw("DESC")? {
                    SortDirection::Desc
                } else {
                    SortDirection::Asc
                };
                order_by.push(OrderByItem { expr, direction });
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
        }

        let limit = if self.consume_kw("LIMIT")? {
            let first = self.parse_usize_lit("LIMIT")?;
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
                let count = self.parse_usize_lit("LIMIT")?;
                Some(LimitClause {
                    count,
                    offset: first,
                })
            } else if self.consume_kw("OFFSET")? {
                let offset = self.parse_usize_lit("OFFSET")?;
                Some(LimitClause {
                    count: first,
                    offset,
                })
            } else {
                Some(LimitClause {
                    count: first,
                    offset: 0,
                })
            }
        } else {
            None
        };

        Ok(SelectStmt {
            distinct,
            projection,
            from,
            joins,
            where_clause,
            group_by,
            having,
            order_by,
            limit,
        })
    }

    fn parse_table_ref(&mut self) -> Result<TableRef<'a>, SqlError> {
        let name = self.parse_ident()?;
        let alias = self.try_parse_optional_alias()?;
        Ok(TableRef { name, alias })
    }

    fn parse_usize_lit(&mut self, label: &str) -> Result<usize, SqlError> {
        let tok = self.expect_kind("non-negative integer", |k| {
            matches!(k, TokenKind::IntLit(_))
        })?;
        let TokenKind::IntLit(raw) = tok.kind else {
            unreachable!();
        };
        usize::try_from(raw).map_err(|_| {
            SqlError::scalar_out_of_range(
                format!("{label} value out of range: {raw}"),
                Some(tok.span),
            )
        })
    }

    fn parse_create_table_body(&mut self) -> Result<CreateTableStmt<'a>, SqlError> {
        self.expect_kw("TABLE")?;
        let table = self.parse_ident()?;
        self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;

        if matches!(self.current.kind, TokenKind::RParen) {
            return Err(SqlError::syntax(
                "Table must define at least one column",
                Some(self.current.span),
            ));
        }

        let mut columns = Vec::with_capacity(4);
        let mut table_pk: Option<Ident<'a>> = None;
        let mut table_indexes = Vec::new();

        loop {
            if self.is_kw("PRIMARY") {
                let span = self.advance()?.span;
                self.expect_kw("KEY")?;
                let pk_cols = self.parse_ident_list_parens()?;
                if pk_cols.len() != 1 {
                    return Err(SqlError::unsupported(
                        "Composite PRIMARY KEY is not supported; use a single-column PRIMARY KEY",
                        Some(span),
                    ));
                }
                if table_pk.is_some() {
                    return Err(SqlError::multiple_primary_keys(Some(span)));
                }
                table_pk = pk_cols.into_iter().next();
            } else if self.is_kw("UNIQUE") || self.is_kw("INDEX") || self.is_kw("KEY") {
                let start_span = self.current.span;
                let unique = self.consume_kw("UNIQUE")?;
                if unique {
                    let _ = self.consume_kw("INDEX")? || self.consume_kw("KEY")?;
                } else {
                    self.advance()?; // INDEX or KEY
                }
                let name = if matches!(self.current.kind, TokenKind::LParen) {
                    None
                } else {
                    Some(self.parse_ident()?)
                };
                let idx_cols = self.parse_ident_list_parens()?;
                table_indexes.push(TableIndexAst {
                    name,
                    columns: idx_cols,
                    unique,
                    span: start_span,
                });
            } else {
                columns.push(self.parse_column_def()?);
            }

            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }

        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        if columns.is_empty() {
            return Err(SqlError::syntax(
                "Table must define at least one column",
                Some(table.span),
            ));
        }
        Ok(CreateTableStmt {
            table,
            columns,
            table_pk,
            table_indexes,
        })
    }

    fn parse_column_def(&mut self) -> Result<ColumnDefAst<'a>, SqlError> {
        let name = self.parse_ident()?;
        let col_type = self.parse_column_type()?;
        let mut explicit_not_null = false;
        let mut explicit_null = false;
        let mut primary_key = false;
        let mut unique = false;

        loop {
            if self.consume_kw("PRIMARY")? {
                let key_span = self.expect_kw("KEY")?;
                if primary_key {
                    return Err(SqlError::syntax(
                        "Duplicate PRIMARY KEY constraint on column",
                        Some(key_span),
                    ));
                }
                primary_key = true;
            } else if self.consume_kw("NOT")? {
                let null_span = self.expect_kw("NULL")?;
                if explicit_not_null {
                    return Err(SqlError::syntax(
                        "Duplicate NOT NULL constraint on column",
                        Some(null_span),
                    ));
                }
                if explicit_null {
                    return Err(SqlError::syntax(
                        "Conflicting NULL and NOT NULL constraints on column",
                        Some(null_span),
                    ));
                }
                explicit_not_null = true;
            } else if self.consume_kw("NULL")? {
                if explicit_not_null {
                    return Err(SqlError::syntax(
                        "Conflicting NOT NULL and NULL constraints on column",
                        Some(self.current.span),
                    ));
                }
                explicit_null = true;
            } else if self.consume_kw("UNIQUE")? {
                let _ = self.consume_kw("KEY")?;
                unique = true;
            } else {
                break;
            }
        }

        Ok(ColumnDefAst {
            name,
            col_type,
            not_null: explicit_not_null || primary_key,
            primary_key,
            unique,
        })
    }

    fn parse_column_type(&mut self) -> Result<ColumnType, SqlError> {
        if self.consume_kw("INT")? || self.consume_kw("INTEGER")? {
            Ok(ColumnType::Int)
        } else if self.consume_kw("BIGINT")? {
            Ok(ColumnType::BigInt)
        } else if self.consume_kw("VARCHAR")? {
            self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let tok = self.expect_kind("positive integer length", |k| {
                matches!(k, TokenKind::IntLit(_))
            })?;
            let TokenKind::IntLit(raw_len) = tok.kind else {
                unreachable!();
            };
            if raw_len == 0 || raw_len > 65_535 {
                return Err(SqlError::syntax(
                    format!("Invalid VARCHAR length {raw_len}; expected 1..=65535"),
                    Some(tok.span),
                ));
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            Ok(ColumnType::Varchar(raw_len as u32))
        } else {
            Err(SqlError::syntax(
                format!(
                    "Unsupported or unknown column type near line {} column {}; expected INT, BIGINT, or VARCHAR(N)",
                    self.current.span.line, self.current.span.column
                ),
                Some(self.current.span),
            ))
        }
    }

    fn parse_insert(&mut self) -> Result<InsertStmt<'a>, SqlError> {
        self.expect_kw("INSERT")?;
        self.expect_kw("INTO")?;
        let table = self.parse_ident()?;

        let columns = if matches!(self.current.kind, TokenKind::LParen) {
            self.parse_ident_list_parens()?
        } else {
            Vec::new()
        };

        self.expect_kw("VALUES")?;

        let mut rows = Vec::with_capacity(1);
        loop {
            self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let mut values = Vec::with_capacity(columns.len().max(2));
            loop {
                values.push(self.parse_expr()?);
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            rows.push(values);

            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }

        Ok(InsertStmt {
            table,
            columns,
            rows,
        })
    }

    fn parse_update(&mut self) -> Result<UpdateStmt<'a>, SqlError> {
        self.expect_kw("UPDATE")?;
        let table = self.parse_ident()?;
        self.expect_kw("SET")?;

        let mut assignments = Vec::with_capacity(2);
        loop {
            let column = self.parse_ident()?;
            self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
            let value = self.parse_expr()?;
            assignments.push(Assignment { column, value });

            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }

        let where_clause = if self.consume_kw("WHERE")? {
            Some(self.parse_expr()?)
        } else {
            None
        };

        Ok(UpdateStmt {
            table,
            assignments,
            where_clause,
        })
    }

    fn parse_delete(&mut self) -> Result<DeleteStmt<'a>, SqlError> {
        self.expect_kw("DELETE")?;
        self.expect_kw("FROM")?;
        let table = self.parse_ident()?;
        let where_clause = if self.consume_kw("WHERE")? {
            Some(self.parse_expr()?)
        } else {
            None
        };
        Ok(DeleteStmt {
            table,
            where_clause,
        })
    }

    fn parse_word_or_str(&mut self, expected: &str) -> Result<(Cow<'a, str>, Span), SqlError> {
        match &self.current.kind {
            TokenKind::Word(_) => {
                let tok = self.advance()?;
                let TokenKind::Word(w) = tok.kind else {
                    unreachable!();
                };
                Ok((Cow::Borrowed(w), tok.span))
            }
            TokenKind::StrLit(_) => {
                let tok = self.advance()?;
                let TokenKind::StrLit(s) = tok.kind else {
                    unreachable!();
                };
                Ok((s, tok.span))
            }
            _ => Err(self.unexpected_token(expected)),
        }
    }

    fn parse_set(&mut self) -> Result<SetStmt<'a>, SqlError> {
        let set_span = self.expect_kw("SET")?;

        if self.consume_kw("NAMES")? {
            let (charset, cs_span) = self.parse_word_or_str("character set name")?;
            let collation = if self.consume_kw("COLLATE")? {
                let (coll, _) = self.parse_word_or_str("collation name")?;
                Some(coll)
            } else {
                None
            };
            return Ok(SetStmt::Names {
                charset,
                collation,
                span: cs_span,
            });
        }

        if self.is_kw("GLOBAL") {
            let span = self.current.span;
            return Err(SqlError::unsupported(
                "SET GLOBAL is not supported",
                Some(span),
            ));
        }
        let _had_session = self.consume_kw("SESSION")?;

        if self.consume_kw("TRANSACTION")? {
            self.expect_kw("ISOLATION")?;
            self.expect_kw("LEVEL")?;
            let level_span = self.current.span;
            let level = if self.consume_kw("REPEATABLE")? {
                self.expect_kw("READ")?;
                "REPEATABLE READ".to_owned()
            } else if self.consume_kw("READ")? {
                if self.consume_kw("COMMITTED")? {
                    "READ COMMITTED".to_owned()
                } else if self.consume_kw("UNCOMMITTED")? {
                    "READ UNCOMMITTED".to_owned()
                } else {
                    return Err(self.unexpected_token("COMMITTED or UNCOMMITTED"));
                }
            } else if self.consume_kw("SERIALIZABLE")? {
                "SERIALIZABLE".to_owned()
            } else {
                return Err(self.unexpected_token(
                    "isolation level (REPEATABLE READ, READ COMMITTED, READ UNCOMMITTED, SERIALIZABLE)",
                ));
            };
            return Ok(SetStmt::TransactionIsolation {
                level,
                span: level_span,
            });
        }

        if matches!(self.current.kind, TokenKind::AtAt) {
            self.advance()?;
            if self.is_kw("GLOBAL") {
                let span = self.current.span;
                return Err(SqlError::unsupported(
                    "SET @@GLOBAL is not supported",
                    Some(span),
                ));
            }
            if self.is_kw("SESSION") {
                self.advance()?;
                self.expect_kind("'.'", |k| matches!(k, TokenKind::Dot))?;
            }
        }

        let var_tok =
            self.expect_kind("system variable name", |k| matches!(k, TokenKind::Word(_)))?;
        let TokenKind::Word(var_name) = var_tok.kind else {
            unreachable!();
        };
        self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;

        if var_name.eq_ignore_ascii_case("sql_mode") {
            let tok = self.expect_kind("string literal", |k| matches!(k, TokenKind::StrLit(_)))?;
            let TokenKind::StrLit(value) = tok.kind else {
                unreachable!();
            };
            Ok(SetStmt::SqlMode {
                value,
                span: tok.span,
            })
        } else if var_name.eq_ignore_ascii_case("time_zone") {
            let tok = self.expect_kind("string literal", |k| matches!(k, TokenKind::StrLit(_)))?;
            let TokenKind::StrLit(value) = tok.kind else {
                unreachable!();
            };
            Ok(SetStmt::TimeZone {
                value,
                span: tok.span,
            })
        } else if var_name.eq_ignore_ascii_case("autocommit") {
            let val_span = self.current.span;
            let value = match &self.current.kind {
                TokenKind::IntLit(_) => {
                    let tok = self.advance()?;
                    let TokenKind::IntLit(n) = tok.kind else {
                        unreachable!();
                    };
                    let n = i128::try_from(n).unwrap_or(i128::MAX);
                    AutocommitValue::Int(n)
                }
                TokenKind::Minus => {
                    self.advance()?;
                    let tok = self.expect_kind("integer", |k| matches!(k, TokenKind::IntLit(_)))?;
                    let TokenKind::IntLit(n) = tok.kind else {
                        unreachable!();
                    };
                    let n = i128::try_from(n).unwrap_or(i128::MAX).saturating_neg();
                    AutocommitValue::Int(n)
                }
                TokenKind::Word(_) => {
                    let tok = self.advance()?;
                    let TokenKind::Word(w) = tok.kind else {
                        unreachable!();
                    };
                    AutocommitValue::Ident(w)
                }
                TokenKind::StrLit(_) => {
                    let tok = self.advance()?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    AutocommitValue::Str(s)
                }
                _ => return Err(self.unexpected_token("autocommit value (1, 0, ON, OFF)")),
            };
            Ok(SetStmt::Autocommit {
                value,
                span: val_span,
            })
        } else if var_name.eq_ignore_ascii_case("innodb_lock_wait_timeout") {
            let val_span = self.current.span;
            let value = match &self.current.kind {
                TokenKind::IntLit(_) => {
                    let tok = self.advance()?;
                    let TokenKind::IntLit(n) = tok.kind else {
                        unreachable!();
                    };
                    let n = i128::try_from(n).unwrap_or(i128::MAX);
                    AutocommitValue::Int(n)
                }
                TokenKind::Minus => {
                    self.advance()?;
                    let tok = self.expect_kind("integer", |k| matches!(k, TokenKind::IntLit(_)))?;
                    let TokenKind::IntLit(n) = tok.kind else {
                        unreachable!();
                    };
                    let n = i128::try_from(n).unwrap_or(i128::MAX).saturating_neg();
                    AutocommitValue::Int(n)
                }
                TokenKind::Word(_) => {
                    let tok = self.advance()?;
                    let TokenKind::Word(w) = tok.kind else {
                        unreachable!();
                    };
                    AutocommitValue::Ident(w)
                }
                TokenKind::StrLit(_) => {
                    let tok = self.advance()?;
                    let TokenKind::StrLit(s) = tok.kind else {
                        unreachable!();
                    };
                    AutocommitValue::Str(s)
                }
                _ => return Err(self.unexpected_token("positive integer seconds")),
            };
            Ok(SetStmt::LockWaitTimeout {
                value,
                span: val_span,
            })
        } else {
            let _ = set_span;
            Err(SqlError::unsupported(
                format!("Setting system variable '{var_name}' is not supported"),
                Some(var_tok.span),
            ))
        }
    }

    fn parse_show(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("SHOW")?;
        if self.consume_kw("WARNINGS")? {
            Ok(Statement::ShowWarnings)
        } else if self.consume_kw("CREATE")? {
            self.expect_kw("TABLE")?;
            let table = self.parse_ident()?;
            Ok(Statement::ShowCreateTable(table))
        } else {
            Err(SqlError::unsupported(
                "Unsupported SHOW statement; supported: SHOW WARNINGS, SHOW CREATE TABLE",
                Some(self.current.span),
            ))
        }
    }

    fn parse_use(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("USE")?;
        let db = self.parse_ident()?;
        Ok(Statement::Use(db))
    }

    fn parse_begin(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("BEGIN")?;
        let _ = self.consume_kw("WORK")?;
        Ok(Statement::Begin)
    }

    fn parse_start_transaction(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("START")?;
        self.expect_kw("TRANSACTION")?;
        Ok(Statement::Begin)
    }

    fn parse_commit(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("COMMIT")?;
        let _ = self.consume_kw("WORK")?;
        Ok(Statement::Commit)
    }

    fn parse_rollback(&mut self) -> Result<Statement<'a>, SqlError> {
        self.expect_kw("ROLLBACK")?;
        let _ = self.consume_kw("WORK")?;
        Ok(Statement::Rollback)
    }

    fn enter_nesting(&mut self, span: Span) -> Result<(), SqlError> {
        self.depth += 1;
        if self.depth > self.max_nesting {
            return Err(SqlError::limit_exceeded(
                format!(
                    "Expression nesting exceeds maximum depth of {}",
                    self.max_nesting
                ),
                Some(span),
            ));
        }
        Ok(())
    }

    fn leave_nesting(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_expr(&mut self) -> Result<Expr<'a>, SqlError> {
        self.parse_or()
    }

    /// Continues parsing a full expression when the initial primary `lhs` (e.g. `t.col`) was
    /// already consumed during `SELECT` wildcard disambiguation.
    fn parse_expr_with_lhs(&mut self, primary: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        let mul = self.parse_multiplicative_tail(primary)?;
        let add = self.parse_additive_tail(mul)?;
        let cmp = self.parse_comparison_tail(add)?;
        let and = self.parse_and_tail(cmp)?;
        self.parse_or_tail(and)
    }

    fn parse_or(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_and()?;
        self.parse_or_tail(lhs)
    }

    fn parse_or_tail(&mut self, mut lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        while self.consume_kw("OR")? {
            let rhs = self.parse_and()?;
            let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
            lhs = Expr {
                kind: ExprKind::Binary {
                    op: BinaryOp::Or,
                    left: Box::new(lhs),
                    right: Box::new(rhs),
                },
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_not()?;
        self.parse_and_tail(lhs)
    }

    fn parse_and_tail(&mut self, mut lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        while self.consume_kw("AND")? {
            let rhs = self.parse_not()?;
            let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
            lhs = Expr {
                kind: ExprKind::Binary {
                    op: BinaryOp::And,
                    left: Box::new(lhs),
                    right: Box::new(rhs),
                },
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_not(&mut self) -> Result<Expr<'a>, SqlError> {
        if self.is_kw("NOT") {
            let not_tok = self.advance()?;
            self.enter_nesting(not_tok.span)?;
            let res = self.parse_not();
            self.leave_nesting();
            let inner = res?;
            let span = Span::new(
                not_tok.span.start,
                inner.span.end,
                not_tok.span.line,
                not_tok.span.column,
            );
            Ok(Expr {
                kind: ExprKind::Not(Box::new(inner)),
                span,
            })
        } else {
            self.parse_comparison()
        }
    }

    fn parse_comparison(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_additive()?;
        self.parse_comparison_tail(lhs)
    }

    fn parse_comparison_tail(&mut self, lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        if self.consume_kw("IS")? {
            let negated = self.consume_kw("NOT")?;
            let null_span = self.expect_kw("NULL")?;
            let span = Span::new(
                lhs.span.start,
                null_span.end,
                lhs.span.line,
                lhs.span.column,
            );
            return Ok(Expr {
                kind: ExprKind::IsNull {
                    expr: Box::new(lhs),
                    negated,
                },
                span,
            });
        }

        if self.is_kw("NOT") {
            let next_is_between_or_in = matches!(
                self.peek()?.kind,
                TokenKind::Word(w) if w.eq_ignore_ascii_case("BETWEEN") || w.eq_ignore_ascii_case("IN")
            );
            if next_is_between_or_in {
                self.advance()?; // NOT
                return self.parse_between_or_in(lhs, true);
            }
        }

        if self.is_kw("BETWEEN") || self.is_kw("IN") {
            return self.parse_between_or_in(lhs, false);
        }

        let op = match self.current.kind {
            TokenKind::Eq => BinaryOp::Eq,
            TokenKind::Neq => BinaryOp::Neq,
            TokenKind::Lt => BinaryOp::Lt,
            TokenKind::LtEq => BinaryOp::LtEq,
            TokenKind::Gt => BinaryOp::Gt,
            TokenKind::GtEq => BinaryOp::GtEq,
            _ => return Ok(lhs),
        };
        self.advance()?;
        let rhs = self.parse_additive()?;
        let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
        Ok(Expr {
            kind: ExprKind::Binary {
                op,
                left: Box::new(lhs),
                right: Box::new(rhs),
            },
            span,
        })
    }

    fn parse_between_or_in(&mut self, lhs: Expr<'a>, negated: bool) -> Result<Expr<'a>, SqlError> {
        if self.consume_kw("BETWEEN")? {
            let low = self.parse_additive()?;
            self.expect_kw("AND")?;
            let high = self.parse_additive()?;
            let span = Span::new(
                lhs.span.start,
                high.span.end,
                lhs.span.line,
                lhs.span.column,
            );
            Ok(Expr {
                kind: ExprKind::Between {
                    expr: Box::new(lhs),
                    low: Box::new(low),
                    high: Box::new(high),
                    negated,
                },
                span,
            })
        } else {
            self.expect_kw("IN")?;
            self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let mut list = Vec::with_capacity(4);
            loop {
                list.push(self.parse_expr()?);
                if matches!(self.current.kind, TokenKind::Comma) {
                    self.advance()?;
                } else {
                    break;
                }
            }
            let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
            let span = Span::new(
                lhs.span.start,
                close.span.end,
                lhs.span.line,
                lhs.span.column,
            );
            Ok(Expr {
                kind: ExprKind::InList {
                    expr: Box::new(lhs),
                    list,
                    negated,
                },
                span,
            })
        }
    }

    fn parse_additive(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_multiplicative()?;
        self.parse_additive_tail(lhs)
    }

    fn parse_additive_tail(&mut self, mut lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        loop {
            let op = match self.current.kind {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.advance()?;
            let rhs = self.parse_multiplicative()?;
            let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
            lhs = Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(lhs),
                    right: Box::new(rhs),
                },
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr<'a>, SqlError> {
        let lhs = self.parse_unary()?;
        self.parse_multiplicative_tail(lhs)
    }

    fn parse_multiplicative_tail(&mut self, mut lhs: Expr<'a>) -> Result<Expr<'a>, SqlError> {
        while matches!(self.current.kind, TokenKind::Star) {
            self.advance()?;
            let rhs = self.parse_unary()?;
            let span = Span::new(lhs.span.start, rhs.span.end, lhs.span.line, lhs.span.column);
            lhs = Expr {
                kind: ExprKind::Binary {
                    op: BinaryOp::Mul,
                    left: Box::new(lhs),
                    right: Box::new(rhs),
                },
                span,
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr<'a>, SqlError> {
        match self.current.kind {
            TokenKind::Minus => {
                let op_tok = self.advance()?;
                self.enter_nesting(op_tok.span)?;
                let res = self.parse_unary();
                self.leave_nesting();
                let operand = res?;
                let span = Span::new(
                    op_tok.span.start,
                    operand.span.end,
                    op_tok.span.line,
                    op_tok.span.column,
                );
                Ok(Expr {
                    kind: ExprKind::UnaryNeg(Box::new(operand)),
                    span,
                })
            }
            TokenKind::Plus => {
                let op_tok = self.advance()?;
                self.enter_nesting(op_tok.span)?;
                let res = self.parse_unary();
                self.leave_nesting();
                let operand = res?;
                let span = Span::new(
                    op_tok.span.start,
                    operand.span.end,
                    op_tok.span.line,
                    op_tok.span.column,
                );
                Ok(Expr {
                    kind: ExprKind::UnaryPos(Box::new(operand)),
                    span,
                })
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr<'a>, SqlError> {
        if self.is_kw("NULL") {
            let tok = self.advance()?;
            return Ok(Expr {
                kind: ExprKind::NullLit,
                span: tok.span,
            });
        }
        if self.is_kw("TRUE") {
            let tok = self.advance()?;
            return Ok(Expr {
                kind: ExprKind::BoolLit(true),
                span: tok.span,
            });
        }
        if self.is_kw("FALSE") {
            let tok = self.advance()?;
            return Ok(Expr {
                kind: ExprKind::BoolLit(false),
                span: tok.span,
            });
        }

        // Check for aggregate function calls: COUNT(*), COUNT(e), SUM(e), MIN(e), MAX(e), AVG(e).
        if let TokenKind::Word(w) = self.current.kind
            && matches!(self.peek()?.kind, TokenKind::LParen)
        {
            let func_kind = if w.eq_ignore_ascii_case("COUNT") {
                Some("COUNT")
            } else if w.eq_ignore_ascii_case("SUM") {
                Some("SUM")
            } else if w.eq_ignore_ascii_case("MIN") {
                Some("MIN")
            } else if w.eq_ignore_ascii_case("MAX") {
                Some("MAX")
            } else if w.eq_ignore_ascii_case("AVG") {
                Some("AVG")
            } else {
                None
            };
            if let Some(fname) = func_kind {
                let fn_tok = self.advance()?;
                let open = self.advance()?; // '('
                self.enter_nesting(open.span)?;
                let res: Result<(AggFunc, Option<Box<Expr<'a>>>), SqlError> =
                    if fname == "COUNT" && matches!(self.current.kind, TokenKind::Star) {
                        self.advance()?;
                        Ok((AggFunc::CountStar, None))
                    } else {
                        let arg = self.parse_expr()?;
                        let func = match fname {
                            "COUNT" => AggFunc::Count,
                            "SUM" => AggFunc::Sum,
                            "MIN" => AggFunc::Min,
                            "MAX" => AggFunc::Max,
                            "AVG" => AggFunc::Avg,
                            _ => unreachable!(),
                        };
                        Ok((func, Some(Box::new(arg))))
                    };
                self.leave_nesting();
                let (func, arg) = res?;
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                return Ok(Expr {
                    kind: ExprKind::Aggregate { func, arg },
                    span: Span::new(
                        fn_tok.span.start,
                        close.span.end,
                        fn_tok.span.line,
                        fn_tok.span.column,
                    ),
                });
            }
        }

        match &self.current.kind {
            TokenKind::IntLit(_) => {
                let tok = self.advance()?;
                let TokenKind::IntLit(raw) = tok.kind else {
                    unreachable!();
                };
                let val = i128::try_from(raw).map_err(|_| {
                    SqlError::scalar_out_of_range(
                        format!("Integer literal out of range: {raw}"),
                        Some(tok.span),
                    )
                })?;
                Ok(Expr {
                    kind: ExprKind::IntLit(val),
                    span: tok.span,
                })
            }
            TokenKind::StrLit(_) => {
                let tok = self.advance()?;
                let TokenKind::StrLit(s) = tok.kind else {
                    unreachable!();
                };
                Ok(Expr {
                    kind: ExprKind::StrLit(s),
                    span: tok.span,
                })
            }
            TokenKind::Question => {
                let tok = self.advance()?;
                let idx = self.next_placeholder;
                self.next_placeholder += 1;
                Ok(Expr {
                    kind: ExprKind::Placeholder(idx),
                    span: tok.span,
                })
            }
            TokenKind::AtAt => {
                let at_tok = self.advance()?;
                let first_tok =
                    self.expect_kind("system variable name", |k| matches!(k, TokenKind::Word(_)))?;
                let TokenKind::Word(first) = first_tok.kind else {
                    unreachable!();
                };
                if matches!(self.current.kind, TokenKind::Dot) {
                    let scope = if first.eq_ignore_ascii_case("SESSION") {
                        SysVarScope::Session
                    } else if first.eq_ignore_ascii_case("GLOBAL") {
                        SysVarScope::Global
                    } else {
                        return Err(SqlError::syntax(
                            format!(
                                "Unknown system variable scope '{first}'; expected SESSION or GLOBAL"
                            ),
                            Some(first_tok.span),
                        ));
                    };
                    self.advance()?;
                    let name_tok = self
                        .expect_kind("system variable name", |k| matches!(k, TokenKind::Word(_)))?;
                    let TokenKind::Word(name) = name_tok.kind else {
                        unreachable!();
                    };
                    let span = Span::new(
                        at_tok.span.start,
                        name_tok.span.end,
                        at_tok.span.line,
                        at_tok.span.column,
                    );
                    Ok(Expr {
                        kind: ExprKind::SysVar {
                            scope: Some(scope),
                            name,
                        },
                        span,
                    })
                } else {
                    let span = Span::new(
                        at_tok.span.start,
                        first_tok.span.end,
                        at_tok.span.line,
                        at_tok.span.column,
                    );
                    Ok(Expr {
                        kind: ExprKind::SysVar {
                            scope: None,
                            name: first,
                        },
                        span,
                    })
                }
            }
            TokenKind::Word(_) | TokenKind::QuotedIdent(_) => {
                let first = self.parse_ident()?;
                if matches!(self.current.kind, TokenKind::Dot) {
                    self.advance()?;
                    let col = self.parse_ident()?;
                    let span = Span::new(
                        first.span.start,
                        col.span.end,
                        first.span.line,
                        first.span.column,
                    );
                    Ok(Expr {
                        kind: ExprKind::Column {
                            table: Some(first),
                            column: col,
                        },
                        span,
                    })
                } else {
                    let span = first.span;
                    Ok(Expr {
                        kind: ExprKind::Column {
                            table: None,
                            column: first,
                        },
                        span,
                    })
                }
            }
            TokenKind::LParen => {
                let open = self.advance()?;
                self.enter_nesting(open.span)?;
                let inner_res = self.parse_expr();
                self.leave_nesting();
                let inner = inner_res?;
                let close = self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
                Ok(Expr {
                    kind: inner.kind,
                    span: Span::new(
                        open.span.start,
                        close.span.end,
                        open.span.line,
                        open.span.column,
                    ),
                })
            }
            _ => Err(self.unexpected_token("expression")),
        }
    }
}
