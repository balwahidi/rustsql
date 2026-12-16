use std::borrow::Cow;

use crate::ast::{
    Assignment, AutocommitValue, BinaryOp, ColumnDefAst, CreateTableStmt, DeleteStmt, Expr,
    ExprKind, Ident, InsertStmt, OrderBy, SelectItem, SelectStmt, SetStmt, SortDirection,
    Statement, SysVarScope, UpdateStmt, WhereEq,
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
            max_nesting: config.max_nesting,
            depth: 0,
            next_placeholder: 0,
        })
    }

    fn advance(&mut self) -> Result<Token<'a>, SqlError> {
        let next = self.lexer.next_token()?;
        Ok(std::mem::replace(&mut self.current, next))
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
            TokenKind::Plus => "'+'".to_string(),
            TokenKind::Minus => "'-'".to_string(),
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

    fn parse_stmt(&mut self) -> Result<Statement<'a>, SqlError> {
        match self.current.kind {
            TokenKind::Word(w) if w.eq_ignore_ascii_case("SELECT") => {
                self.parse_select().map(Statement::Select)
            }
            TokenKind::Word(w) if w.eq_ignore_ascii_case("CREATE") => {
                self.parse_create_table().map(Statement::CreateTable)
            }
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
                "SQL statement (SELECT, CREATE, INSERT, UPDATE, DELETE, SET, SHOW, USE, BEGIN, START TRANSACTION, COMMIT, ROLLBACK)",
            )),
        }
    }

    fn parse_select(&mut self) -> Result<SelectStmt<'a>, SqlError> {
        self.expect_kw("SELECT")?;

        let mut projection = Vec::with_capacity(4);
        loop {
            let item_start = self.current.span.start;
            let expr = self.parse_expr()?;
            let item_end = expr.span.end;
            let raw_text = self.lexer.source()[item_start..item_end].trim();
            projection.push(SelectItem { expr, raw_text });

            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }

        let from = if self.consume_kw("FROM")? {
            Some(self.parse_ident()?)
        } else {
            None
        };

        let where_clause = if from.is_some() && self.consume_kw("WHERE")? {
            Some(self.parse_where_eq()?)
        } else {
            None
        };

        let order_by = if from.is_some() && self.consume_kw("ORDER")? {
            self.expect_kw("BY")?;
            let column = self.parse_ident()?;
            let direction = if self.consume_kw("ASC")? {
                SortDirection::Asc
            } else if self.consume_kw("DESC")? {
                SortDirection::Desc
            } else {
                SortDirection::Asc
            };
            Some(OrderBy { column, direction })
        } else {
            None
        };

        let limit = if self.consume_kw("LIMIT")? {
            let tok = self.expect_kind("non-negative integer", |k| {
                matches!(k, TokenKind::IntLit(_))
            })?;
            let TokenKind::IntLit(raw) = tok.kind else {
                unreachable!();
            };
            let limit = usize::try_from(raw).map_err(|_| {
                SqlError::scalar_out_of_range(
                    format!("LIMIT value out of range: {raw}"),
                    Some(tok.span),
                )
            })?;
            Some(limit)
        } else {
            None
        };

        Ok(SelectStmt {
            projection,
            from,
            where_clause,
            order_by,
            limit,
        })
    }

    fn parse_where_eq(&mut self) -> Result<WhereEq<'a>, SqlError> {
        let column = self.parse_ident()?;
        self.expect_kind("'='", |k| matches!(k, TokenKind::Eq))?;
        let value = self.parse_expr()?;
        Ok(WhereEq { column, value })
    }

    fn parse_create_table(&mut self) -> Result<CreateTableStmt<'a>, SqlError> {
        self.expect_kw("CREATE")?;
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
        loop {
            columns.push(self.parse_column_def()?);
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }

        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        Ok(CreateTableStmt { table, columns })
    }

    fn parse_column_def(&mut self) -> Result<ColumnDefAst<'a>, SqlError> {
        let name = self.parse_ident()?;
        let col_type = self.parse_column_type()?;
        let mut explicit_not_null = false;
        let mut primary_key = false;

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
                explicit_not_null = true;
            } else {
                break;
            }
        }

        Ok(ColumnDefAst {
            name,
            col_type,
            not_null: explicit_not_null || primary_key,
            primary_key,
        })
    }

    fn parse_column_type(&mut self) -> Result<ColumnType, SqlError> {
        if self.consume_kw("INT")? {
            Ok(ColumnType::Int)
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
                    "Unsupported or unknown column type near line {} column {}; expected INT or VARCHAR(N)",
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
        self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;

        let mut columns = Vec::with_capacity(4);
        loop {
            columns.push(self.parse_ident()?);
            if matches!(self.current.kind, TokenKind::Comma) {
                self.advance()?;
            } else {
                break;
            }
        }
        self.expect_kind("')'", |k| matches!(k, TokenKind::RParen))?;
        self.expect_kw("VALUES")?;

        let mut rows = Vec::with_capacity(1);
        loop {
            self.expect_kind("'('", |k| matches!(k, TokenKind::LParen))?;
            let mut values = Vec::with_capacity(columns.len());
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
            Some(self.parse_where_eq()?)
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
            Some(self.parse_where_eq()?)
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
        let mut lhs = self.parse_unary()?;

        loop {
            let op = match self.current.kind {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.advance()?;
            let rhs = self.parse_unary()?;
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
                let ident = self.parse_ident()?;
                let span = ident.span;
                Ok(Expr {
                    kind: ExprKind::Column(ident),
                    span,
                })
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
